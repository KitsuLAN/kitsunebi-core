// SPDX-License-Identifier: AGPL-3.0-or-later
use super::super::Journal;
use super::super::history::{Hints, Traffic};
use super::super::{
    Coverage, Run, Verified,
    cost::{self, Offer, Policy, Quote, Source, Transport},
    plan,
};
use super::*;
use crate::selection::delivery::global::Measurement;
use crate::{InstallPlan, source::FileSource};
use std::time::Instant;
use std::{
    io::{Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
};

pub enum RouteInput<'a> {
    #[cfg(feature = "bittorrent")]
    Peer(&'a crate::PeerRoute),
    Cache(&'a [Range<u64>]),
    Local(&'a FileSource, &'a [Range<u64>]),
    /// Open only if this candidate wins. No file descriptors retained by a preview.
    LocalPath(&'a Path, Option<&'a Path>, &'a [Range<u64>]),
    /// A pinned whole-file plan and a scratch directory, never a live destination.
    Install {
        plan: &'a InstallPlan,
        scratch: &'a Path,
        disk_read: u64,
        seeks: u64,
    },
}
#[derive(Clone, Copy)]
pub struct Routing<'a> {
    pub target: Target,
    pub policy: Policy,
    pub inputs: &'a [RouteInput<'a>],
    pub max_replans: u32,
}
#[derive(Default, Debug)]
pub struct RoutedReport {
    pub delivery: Report,
    pub choices: Vec<Quote>,
    /// Reserved body bytes including paid metadata and ambiguous failed attempts.
    pub charged: u64,
    pub replans: u32,
    /// Verified input groups processed in this invocation, not proof of durable writes.
    pub completed: Vec<Verified>,
    /// Cheapest additional body reservation when no network route fits.
    pub needed: Option<u64>,
}

struct Sink<'a, F> {
    journal: Option<&'a Journal>,
    queue: &'a InstallQueue,
    tokens: &'a BTreeMap<u64, Cancellation>,
    write: F,
    report: &'a mut RoutedReport,
    original: &'a Plan,
    order: Vec<(u64, usize)>,
    target: Target,
}
impl<'a, F: FnMut(Target, Slice, &[u8]) -> Result<()>> Sink<'a, F> {
    fn stopped(&self) -> bool {
        self.report.delivery.consumers.iter().all(|(id, o)| {
            o.error.is_some() || self.tokens.get(id).is_some_and(Cancellation::cancelled)
        })
    }
    fn send(&mut self, at: u64, data: &[u8]) -> Result<()> {
        let n = self.order.partition_point(|(start, _)| *start <= at);
        let &(start, i) = self
            .order
            .get(n.checked_sub(1).ok_or(Error::Integrity)?)
            .ok_or(Error::Integrity)?;
        let group = self
            .original
            .window(i, (at - start) / G, 1)?
            .next()
            .ok_or(Error::Integrity)?;
        if group.offset != at || group.len != data.len() as u64 {
            return Err(Error::Integrity);
        }
        let _writer = self.queue.writer(self.original.revision().generation)?;
        if let Some(journal) = self.journal {
            if self.stopped() {
                return Err(Error::Cancelled);
            }
            journal.store(self.target, at, data)?;
        }
        for s in group.slices() {
            let out = self.report.delivery.consumers.get_mut(&s.consumer).unwrap();
            if out.error.is_some()
                || self
                    .tokens
                    .get(&s.consumer)
                    .is_some_and(Cancellation::cancelled)
            {
                continue;
            }
            let pos = (s.offset - at) as usize;
            match (self.write)(self.target, s, &data[pos..pos + s.len as usize]) {
                Ok(()) => out.delivered += s.len,
                Err(e) => out.error = Some(Arc::new(e)),
            }
        }
        let done = &mut self.report.completed;
        if let Some(last) = done.last_mut().filter(|v| v.offset + v.len == at) {
            last.len += group.len
        } else {
            done.push(Verified {
                target: self.target,
                offset: at,
                len: group.len,
            })
        }
        Ok(())
    }
    fn permit(&self, r: Run, len: u64) -> Result<Permit<'a>> {
        self.queue.route_permit(
            Job {
                offset: r.offset,
                len,
                generation: self.original.revision().generation,
                class: if r.required { 1 } else { 2 },
                rank: r.rank,
            },
            &|_| self.stopped(),
        )
    }
    // The outer result propagates HTTP, queue and accounting failures.
    // Only the inner peer result may trigger an alternate-source retry.
    #[cfg(feature = "bittorrent")]
    #[allow(clippy::too_many_arguments)]
    fn peer_attempt(
        &mut self,
        s: &Session,
        at: u64,
        permit: Permit<'_>,
        read: &mut (impl FnMut(&Session, u64) -> Result<Arc<[u8]>> + Send),
        parallel: Option<&mut Run>,
        policy: Policy,
        trace: Option<&mut Trace>,
    ) -> Result<Result<Arc<[u8]>>> {
        // Charge an attempted group in full, even on a truncated response.
        self.charge(G.min(self.target.size - at), policy.network_budget)?;
        self.report.delivery.reads += 1;
        let Some(other) = parallel else {
            return Ok(read(s, at));
        };
        let packet = Run {
            len: other.len.min(window(policy)),
            ..*other
        };
        other.offset += packet.len;
        other.len -= packet.len;
        std::thread::scope(|scope| {
            // Drop this permit in the worker, even if the HTTP leg is waiting
            // for queue admission. No callback is invoked on the peer thread.
            let task = std::thread::Builder::new().spawn_scoped(scope, move || {
                let _guard = permit;
                read(s, at)
            })?;
            let http = self.packet(s, &[packet], policy, &[], &mut 0, trace);
            let peer = task
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            http?;
            Ok(peer)
        })
    }

    fn packet(
        &mut self,
        s: &Session,
        packet: &[Run],
        policy: Policy,
        covered: &[Range<u64>],
        gap_left: &mut u64,
        trace: Option<&mut Trace>,
    ) -> Result<()> {
        let cap = window(policy);
        let batch = packet.len() > 1;
        let mut sample = trace.map(|t| (&mut t.sample, &mut t.links[usize::from(batch)]));
        let wire = if batch {
            cost::batch(packet, cap, |_| {})?.0.transfer
        } else {
            cost::verified(&packet[0], cap)?.transfer
        };
        let mut reader = None;
        let mut opened = Duration::ZERO;
        for (i, &r) in packet.iter().enumerate() {
            let _permit = self.permit(r, r.len)?;
            if i == 0 {
                self.charge(wire, policy.network_budget)?;
                self.report.delivery.reads += 1;
                let start = sample.as_ref().map(|_| Instant::now());
                match s.route_open(packet) {
                    Ok(stream) => reader = Some(stream),
                    Err(e @ Error::Status(404 | 405 | 501)) if batch => {
                        if let Some((m, l)) = sample.as_mut() {
                            l.failures += 1;
                            l.unsupported = true;
                            m.unsupported_batch = true;
                        }
                        // Unsupported endpoint. The POST body has already been sent.
                        self.report.charged -= wire - (6 + 16 * packet.len() as u64);
                        return Err(e);
                    }
                    Err(e) => {
                        if matches!(e, Error::Transport | Error::Status(500..=599)) {
                            if let Some((_, l)) = sample.as_mut() {
                                l.failures += 1;
                            }
                        }
                        return Err(e);
                    }
                }
                if let (Some((m, _)), Some(start)) = (sample.as_mut(), start) {
                    opened = start.elapsed();
                    m.open_time += opened;
                    m.opens += 1;
                }
            }
            let start = sample.as_ref().map(|_| Instant::now());
            let chunks = s
                .route_part(reader.as_mut().unwrap(), &r, batch, i + 1 == packet.len())
                .inspect_err(|e| {
                    if matches!(e, Error::Transport) {
                        if let Some((_, l)) = sample.as_mut() {
                            l.failures += 1;
                        }
                    }
                })?;
            if let (Some((m, l)), Some(start)) = (sample.as_mut(), start) {
                let elapsed = start.elapsed();
                // Credit an opening only once the entire response verified.
                if i + 1 == packet.len() {
                    l.elapsed += opened;
                    l.opens += 1;
                }
                l.reading += elapsed;
                m.network_time += elapsed;
                let bytes = if batch {
                    cost::verified(&r, cap)?.transfer + 24
                } else {
                    wire
                };
                l.bytes += bytes;
                m.network_bytes = m.network_bytes.saturating_add(bytes);
            }
            for (n, data) in chunks.iter().enumerate() {
                let at = r.offset + n as u64 * G;
                let k = covered.partition_point(|v| v.end <= at);
                if covered.get(k).is_some_and(|v| v.start <= at) {
                    *gap_left = gap_left
                        .checked_sub(data.len() as u64)
                        .ok_or(Error::Limit)?;
                } else {
                    self.send(at, data)?
                }
            }
        }
        Ok(())
    }

    fn charge(&mut self, n: u64, limit: u64) -> Result<()> {
        let total = self.report.charged.checked_add(n).ok_or(Error::Limit)?;
        if total > limit {
            return Err(Error::Limit);
        }
        self.report.charged = total;
        Ok(())
    }
}

fn window(policy: Policy) -> u64 {
    G << (policy.buffer_budget.min(1 << 20) / G).max(1).ilog2()
}

fn packets(
    runs: &[Run],
    mode: Transport,
    policy: Policy,
    covered: &[Range<u64>],
) -> Result<Vec<Vec<Run>>> {
    let mut groups = Vec::new();
    let cap = window(policy);
    match mode {
        Transport::Knr1 => {
            cost::batch(runs, cap, |batch| groups.push(batch.to_vec()))?;
        }
        Transport::Bridge => {
            cost::bridge(runs, covered, policy.bridge_budget, cap, |r| {
                groups.push(vec![r])
            })?;
        }
        _ => groups.extend(runs.iter().map(|r| vec![*r])),
    }
    Ok(groups)
}

mod set;
#[derive(Default)]
struct Trace {
    sample: Measurement,
    links: [Traffic; 2],
}
struct Fixed<'a, 'pool> {
    credit: Option<&'a mut set::Credit<'pool>>,
    quote: Option<&'a Quote>,
    batch_failed: &'a mut bool,
    phase: Option<bool>,
}
fn measurement<'a>(fixed: &'a mut Option<Fixed<'_, '_>>) -> Option<&'a mut Measurement> {
    Some(&mut fixed.as_mut()?.credit.as_mut()?.sample.as_mut()?.sample)
}
impl<'a> Executor<'a> {
    /// Compare the same bindings, generation and queue limits used at execution.
    pub fn preview_routed(&self, original: &Plan, route: &Routing<'_>) -> Result<cost::Comparison> {
        let (s, policy, offers) = self.prepare(original, route)?;
        original.compare_with_hints(route.target, policy, &offers, self.hints(s, route.target)?)
    }
    fn hints(&self, s: &Session, t: Target) -> Result<Hints> {
        match self.history {
            Some(h) => h.hints(s, t),
            None => Ok(Hints::default()),
        }
    }

    fn prepare(
        &self,
        original: &Plan,
        route: &Routing<'_>,
    ) -> Result<(&'a Session, Policy, Vec<Offer>)> {
        let t = route.target;
        let s = *self.sessions.get(&t).ok_or(Error::Invalid)?;
        if original.revision() != self.revision {
            return Err(Error::Stale);
        }
        if !s.route_http() {
            return Err(Error::Invalid);
        }

        drop(self.queue.writer(self.revision.generation)?);
        let mut policy = route.policy;
        policy.buffer_budget = policy.buffer_budget.min(self.queue.route_budget());
        let mut offers = Vec::new();
        let mut metadata = 0;
        for input in route.inputs {
            offers.push(match input {
                #[cfg(feature = "bittorrent")]
                RouteInput::Peer(peer) => {
                    let (offer, paid) = peer.offer(s, t, self.revision)?;
                    super::super::add(&mut metadata, paid)?;
                    offer
                }
                RouteInput::Cache(r) => Offer::local(self.revision, t, Source::Cache, r.to_vec())?,
                RouteInput::Local(_, r) | RouteInput::LocalPath(_, _, r) => {
                    Offer::local(self.revision, t, Source::Local, r.to_vec())?
                }
                RouteInput::Install {
                    plan,
                    disk_read,
                    seeks,
                    ..
                } => {
                    if !plan.routed_full(s) {
                        return Err(Error::Stale);
                    }
                    plan.chain_binding(self.revision.installation, t)?;
                    let e = plan.estimate();
                    if e.strategy == 1
                        && !original
                            .requests()
                            .iter()
                            .any(|q| q.target == t && q.offset == 0 && q.len == t.size)
                    {
                        return Err(Error::Invalid);
                    }
                    super::super::add(&mut metadata, e.metadata_bytes)?;
                    let mut o = Offer::installation(self.revision, t, e, *disk_read, *seeks)?;
                    for (_, to, patch) in plan.chain_steps() {
                        if to.0 != t.root {
                            super::super::add(&mut o.work.decode, to.1)?;
                            super::super::add(&mut o.work.verify, to.1)?;
                        }
                        super::super::add(&mut o.work.verify, patch.1)?;
                    }
                    o.work.buffer = o.work.buffer.max(G.min(t.size));
                    o
                }
            });
        }
        if metadata > policy.paid_metadata {
            return Err(Error::Invalid);
        }
        Ok((s, policy, offers))
    }

    /// Execute one target. The caller retains the report on every error.
    /// The budget is per invocation. Resume with revalidated coverage and remaining credit.
    pub fn execute_routed(
        &self,
        original: &Plan,
        route: Routing<'_>,
        tokens: &BTreeMap<u64, Cancellation>,
        report: &mut RoutedReport,
        write: impl FnMut(Target, Slice, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.drive(original, route, tokens, report, write, None)
    }

    fn drive(
        &self,
        original: &Plan,
        route: Routing<'_>,
        tokens: &BTreeMap<u64, Cancellation>,
        report: &mut RoutedReport,
        write: impl FnMut(Target, Slice, &[u8]) -> Result<()>,
        mut fixed: Option<Fixed<'_, '_>>,
    ) -> Result<()> {
        *report = RoutedReport::default();
        let (s, mut policy, mut offers) = self.prepare(original, &route)?;
        let _guard = s.route_guard()?;
        let t = route.target;
        let requests: Vec<_> = original
            .requests()
            .iter()
            .filter(|q| q.target == t)
            .copied()
            .collect();
        if requests.is_empty() {
            return Err(Error::Invalid);
        }
        *report = RoutedReport {
            charged: policy.paid_metadata,
            ..Default::default()
        };
        for q in &requests {
            report.delivery.consumers.entry(q.consumer).or_default();
        }
        let mut order: Vec<_> = original
            .runs()
            .iter()
            .enumerate()
            .filter(|(_, r)| r.target == t)
            .map(|(i, r)| (r.offset, i))
            .collect();
        order.sort_unstable();
        let mut sink = Sink {
            journal: self.journal,
            queue: self.queue,
            tokens,
            write,
            report,
            original,
            order,
            target: t,
        };
        let initial: Vec<_> = original
            .runs()
            .iter()
            .filter(|r| r.target == t && r.verified)
            .map(|r| Verified {
                target: t,
                offset: r.offset,
                len: r.len,
            })
            .collect();
        let mut bindings: Vec<_> = (0..offers.len()).collect();
        'retry: loop {
            let mut have = initial.clone();
            have.extend_from_slice(&sink.report.completed);
            // On a retry quote only the unfinished part of the current phase.
            // Opposite-phase spans are exclusions, never permission to bridge.
            let phase = fixed.as_ref().and_then(|f| f.phase);
            if sink.report.replans > 0 || fixed.as_ref().is_some_and(|f| f.quote.is_none()) {
                if let Some(required) = phase {
                    policy.bridge_budget = 0;
                    have.extend(
                        original
                            .runs()
                            .iter()
                            .filter(|r| r.target == t && !r.verified && r.required != required)
                            .map(|r| Verified {
                                target: t,
                                offset: r.offset,
                                len: r.len,
                            }),
                    );
                    for i in (0..offers.len()).rev() {
                        if matches!(route.inputs[bindings[i]], RouteInput::Install { .. }) {
                            offers.remove(i);
                            bindings.remove(i);
                        }
                    }
                }
            }
            let current = plan(
                self.revision,
                &requests,
                Coverage {
                    revision: self.revision,
                    ranges: &have,
                },
            )?;
            policy.paid_metadata = sink.report.charged;
            let mut choice = if let Some(q) = fixed
                .as_ref()
                .and_then(|f| f.quote)
                .filter(|_| sink.report.replans == 0)
            {
                q.clone()
            } else {
                // Lock only while pricing and reserving the replacement. Never
                // hold the shared credit during queue waits, I/O or callbacks.
                let credit = fixed.as_mut().and_then(|f| f.credit.as_deref_mut());
                let mut free = credit.as_ref().map(|c| c.pool.lock().unwrap());
                if let (Some(c), Some(n)) = (credit.as_ref(), free.as_ref()) {
                    policy.network_budget = c.limit.min(c.held.saturating_add(**n));
                    policy.buffer_budget = c.buffer;
                    policy.temporary_budget = c.temporary;
                }
                let comparison =
                    current.compare_with_hints(t, policy, &offers, self.hints(s, t)?)?;
                let Some(choice) = comparison.best().cloned() else {
                    sink.report.needed = comparison
                        .alternatives
                        .iter()
                        .filter(|q| {
                            q.rejected == Some(cost::Rejection::Network)
                                && q.work.buffer <= policy.buffer_budget
                                && q.work.temporary <= policy.temporary_budget
                        })
                        .filter_map(|q| q.work.network().ok())
                        .min();
                    return Err(Error::Limit);
                };
                if let (Some(c), Some(n)) = (credit, free.as_mut()) {
                    let needed = policy
                        .paid_metadata
                        .checked_add(choice.work.network()?)
                        .ok_or(Error::Limit)?;
                    c.resize(needed, n)?;
                    policy.network_budget = needed;
                }
                choice
            };
            let cap = window(policy);
            let index = choice.offer;
            choice.offer = index.map(|i| bindings[i]);
            sink.report.choices.push(choice.clone());
            let pending: Vec<_> = current
                .runs()
                .iter()
                .filter(|r| !r.verified && phase.is_none_or(|required| r.required == required))
                .copied()
                .collect();
            let mut covered: Vec<_> = have.iter().map(|v| v.offset..v.offset + v.len).collect();
            cost::normalize(&mut covered);
            let mut left = pending.clone();
            if let Some(i) = index {
                let offer = &offers[i];
                let input = &route.inputs[bindings[i]];
                left = cost::residual(&pending, offer)?;
                if let RouteInput::Install { plan, scratch, .. } = input {
                    let r = *pending.first().ok_or(Error::Invalid)?;
                    let _permit = sink.permit(r, offer.work.buffer)?;
                    let dir = tempfile::tempdir_in(scratch)?;
                    let path = dir.path().join("object");
                    let commit = plan.chain_commit()?;
                    let result = if plan.route_source_available()? {
                        sink.charge(offer.work.network()?, policy.network_budget)?;
                        plan.execute_timed(
                            s,
                            Some(&path),
                            None,
                            |_, _| !sink.stopped(),
                            measurement(&mut fixed)
                                .map(|m| (&mut m.apply_time, &mut m.decoded_bytes)),
                        )
                    } else {
                        Err(Error::Stale)
                    };
                    if matches!(result, Err(Error::Stale | Error::Status(404 | 405 | 501))) {
                        if sink.report.replans >= route.max_replans {
                            return Err(Error::Stale);
                        }
                        sink.report.replans += 1;
                        offers.remove(i);
                        bindings.remove(i);
                        continue 'retry;
                    }
                    result?;
                    let mut f = std::fs::File::open(path)?;
                    let mut buf = vec![0; G.min(t.size) as usize];
                    for r in &pending {
                        f.seek(SeekFrom::Start(r.offset))?;
                        for at in (r.offset..r.offset + r.len).step_by(G as usize) {
                            if sink.stopped() {
                                return Err(Error::Cancelled);
                            }
                            let dst = &mut buf[..G.min(t.size - at) as usize];
                            f.read_exact(dst)?;
                            sink.send(at, dst)?;
                        }
                    }
                    commit();
                    break;
                }
            }
            #[cfg(feature = "bittorrent")]
            let mut peer_reader = index.and_then(|i| match &route.inputs[bindings[i]] {
                RouteInput::Peer(p) => Some(p.reader()),
                _ => None,
            });
            let mut local_file = None;
            let mut gap_left = policy.bridge_budget;
            for required in [true, false] {
                if let Some(i) = index {
                    let input = &route.inputs[bindings[i]];
                    for &r in pending.iter().filter(|r| r.required == required) {
                        let ranges = &offers[i].ranges;
                        for span in ranges
                            .iter()
                            .skip(ranges.partition_point(|v| v.end <= r.offset))
                            .take_while(|v| v.start < r.offset + r.len)
                        {
                            for at in (r.offset.max(span.start)..span.end.min(r.offset + r.len))
                                .step_by(G as usize)
                            {
                                let _permit = sink.permit(r, G.min(t.size - at))?;
                                #[cfg(feature = "bittorrent")]
                                if let Some(read) = &mut peer_reader {
                                    let overlap = fixed
                                        .as_ref()
                                        .and_then(|f| f.credit.as_ref())
                                        .is_some_and(|c| c.overlap)
                                        && choice.transport == Transport::Verified;
                                    let parallel = if overlap {
                                        left.iter_mut()
                                            .find(|r| r.required == required && r.len != 0)
                                    } else {
                                        None
                                    };
                                    let result = sink.peer_attempt(
                                        s,
                                        at,
                                        _permit,
                                        read,
                                        parallel,
                                        policy,
                                        fixed
                                            .as_mut()
                                            .and_then(|f| f.credit.as_mut()?.sample.as_mut()),
                                    )?;
                                    match result {
                                        Ok(bytes) => sink.send(at, &bytes)?,
                                        Err(Error::Transport | Error::Integrity)
                                            if sink.report.replans < route.max_replans =>
                                        {
                                            policy.bridge_budget = gap_left;
                                            sink.report.replans += 1;
                                            offers.remove(i);
                                            bindings.remove(i);
                                            continue 'retry;
                                        }
                                        Err(e) => return Err(e),
                                    }
                                    continue;
                                }
                                let start = measurement(&mut fixed).map(|_| Instant::now());
                                let bytes: Result<Arc<[u8]>> = match input {
                                    RouteInput::Cache(_) => s.route_cached(at),
                                    RouteInput::Local(source, _) => {
                                        s.route_local(source, at).map(Into::into)
                                    }
                                    RouteInput::LocalPath(data, tree, _) => {
                                        if local_file.is_none() {
                                            match FileSource::new(data, *tree, t.size) {
                                                Ok(file) => local_file = Some(file),
                                                Err(Error::Io(e))
                                                    if e.kind() == std::io::ErrorKind::NotFound => {
                                                }
                                                Err(e) => return Err(e),
                                            }
                                        }
                                        local_file
                                            .as_ref()
                                            .ok_or(Error::Stale)
                                            .and_then(|f| s.route_local(f, at))
                                            .map(Into::into)
                                    }
                                    _ => unreachable!(),
                                };
                                match bytes {
                                    Ok(data) => {
                                        if let (Some(m), Some(start)) =
                                            (measurement(&mut fixed), start)
                                        {
                                            m.local_time += start.elapsed();
                                            m.local_bytes += data.len() as u64;
                                        }
                                        sink.send(at, &data)?
                                    }
                                    Err(e)
                                        if matches!(e, Error::Stale)
                                            || matches!(&e,Error::Io(io) if matches!(io.kind(),std::io::ErrorKind::NotFound|std::io::ErrorKind::UnexpectedEof)) =>
                                    {
                                        if sink.report.replans >= route.max_replans {
                                            return Err(e);
                                        }
                                        policy.bridge_budget = gap_left;
                                        sink.report.replans += 1;
                                        offers.remove(i);
                                        bindings.remove(i);
                                        continue 'retry;
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "bittorrent")]
                left.retain(|r| r.len != 0);
                let split = left.partition_point(|r| r.required);
                let part = if required {
                    &left[..split]
                } else {
                    &left[split..]
                };
                for mut packet in packets(
                    part,
                    choice.transport,
                    Policy {
                        bridge_budget: gap_left,
                        ..policy
                    },
                    &covered,
                )? {
                    let batch = packet.len() > 1;
                    let mut cursor = packet[0].offset;
                    let end = cursor + packet[0].len;
                    while cursor < end {
                        if !batch {
                            packet[0].offset = cursor;
                            packet[0].len = cap.min(end - cursor)
                        }
                        match sink.packet(
                            s,
                            &packet,
                            policy,
                            &covered,
                            &mut gap_left,
                            fixed
                                .as_mut()
                                .and_then(|f| f.credit.as_mut()?.sample.as_mut()),
                        ) {
                            Err(e @ (Error::Status(404 | 405 | 501) | Error::Transport))
                                if batch =>
                            {
                                if sink.report.replans >= route.max_replans {
                                    return Err(e);
                                }
                                policy.knr1 = false;
                                if let Some(f) = &mut fixed {
                                    *f.batch_failed = true;
                                }
                                policy.bridge_budget = gap_left;
                                sink.report.replans += 1;
                                continue 'retry;
                            }
                            result => result?,
                        }
                        cursor += packet[0].len;
                    }
                }
            }
            break;
        }
        Ok(())
    }
}
impl<F> Drop for Sink<'_, F> {
    fn drop(&mut self) {
        for (id, o) in &mut self.report.delivery.consumers {
            if o.error.is_none() && self.tokens.get(id).is_some_and(Cancellation::cancelled) {
                o.error = Some(Arc::new(Error::Cancelled))
            }
        }
    }
}
