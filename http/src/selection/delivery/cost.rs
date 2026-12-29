// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline comparison for one pinned target. A quote is not authority to fetch.
use super::{G, Plan, Revision, Run, Target, add, direct_window};
use crate::{Error, InstallEstimate, Result};
use std::ops::Range;

const MIB: u64 = 1 << 20;
const MAX_RESPONSE: u64 = 4 * MIB + 256 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// Transfer bodies (including proofs), excluding separately priced metadata.
    pub transfer: u64,
    pub metadata: u64,
    /// All future requests, including metadata requests.
    pub requests: u64,
    pub disk_read: u64,
    pub seeks: u64,
    pub decode: u64,
    pub verify: u64,
    pub buffer: u64,
    pub temporary: u64,
}
impl Work {
    fn append(&mut self, w: Work) -> Result<()> {
        add(&mut self.transfer, w.transfer)?;
        add(&mut self.metadata, w.metadata)?;
        add(&mut self.requests, w.requests)?;
        add(&mut self.disk_read, w.disk_read)?;
        add(&mut self.seeks, w.seeks)?;
        add(&mut self.decode, w.decode)?;
        add(&mut self.verify, w.verify)?;
        self.buffer = self.buffer.max(w.buffer);
        self.temporary = self.temporary.max(w.temporary);
        Ok(())
    }
    pub fn network(self) -> Result<u64> {
        self.transfer.checked_add(self.metadata).ok_or(Error::Limit)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub network_bps: u64,
    pub disk_bps: u64,
    pub decode_bps: u64,
    pub verify_bps: u64,
    pub latency_us: u64,
    pub seek_us: u64,
    pub network_budget: u64,
    pub buffer_budget: u64,
    pub temporary_budget: u64,
    /// Shared sunk cost, deducted once from this target's budget.
    pub paid_metadata: u64,
    /// Only after successful feature discovery on this node.
    pub knr1: bool,
    /// Explicit permission to reread already covered groups in the selection.
    pub bridge_budget: u64,
}

impl Policy {
    fn time(&self, w: Work) -> Result<u64> {
        let duration = |n: u64, r: u64| (n as u128 * 1_000_000).div_ceil(r as u128);
        let mut time = duration(w.network()?, self.network_bps)
            + duration(w.disk_read, self.disk_bps)
            + duration(w.decode, self.decode_bps)
            + duration(w.verify, self.verify_bps);
        for (n, price) in [(w.requests, self.latency_us), (w.seeks, self.seek_us)] {
            time = time
                .checked_add(n as u128 * price as u128)
                .ok_or(Error::Limit)?;
        }
        time.try_into().map_err(|_| Error::Limit)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Local,
    Cache,
    Kbi1,
    Knd1,
    Knm1,
    Bootstrap,
    #[cfg(feature = "bittorrent")]
    Peer {
        bps: u64,
        latency_us: u64,
    },
}
impl Source {
    fn peer_price(self) -> Option<(u64, u64)> {
        match self {
            #[cfg(feature = "bittorrent")]
            Self::Peer { bps, latency_us } => Some((bps, latency_us)),
            _ => None,
        }
    }
    fn full(self) -> bool {
        matches!(self, Self::Knd1 | Self::Knm1 | Self::Bootstrap)
    }
}

/// An indivisible source operation. Ranges are sorted, disjoint, group-aligned.
/// Supply only authenticated candidates and account for all reads and verification.
#[derive(Clone, Debug)]
pub struct Offer {
    pub revision: Revision,
    pub target: Target,
    pub source: Source,
    pub ranges: Vec<Range<u64>>,
    pub work: Work,
}
/// Validated KBI1 entry. Coordinates are relative to the output and patch respectively.
#[derive(Clone, Debug)]
pub struct Frame {
    pub output: Range<u64>,
    pub encoded: Range<u64>,
}

impl Offer {
    /// Price cold frames in index order, retaining the shared last Bao group.
    /// Add outstanding index and output-proof costs to work.metadata and work.requests.
    pub fn frames(
        revision: Revision,
        target: Target,
        patch_size: u64,
        frames: &[Frame],
    ) -> Result<Self> {
        let mut work = Work::default();
        let mut ranges = Vec::with_capacity(frames.len());
        let mut previous = 0;
        let mut fetched = 0;
        for f in frames {
            if f.encoded.start < previous
                || f.encoded.end > patch_size
                || f.encoded.start >= f.encoded.end
                || f.output.start >= f.output.end
                || f.output.end > target.size
            {
                return Err(Error::Invalid);
            }
            let first = (f.encoded.start / G * G).max(fetched);
            let end = f.encoded.end.div_ceil(G).saturating_mul(G).min(patch_size);
            let len = f.output.end - f.output.start;
            if first < end {
                let wire = verified(
                    &Run {
                        target: Target {
                            size: patch_size,
                            ..target
                        },
                        offset: first,
                        len: end - first,
                        required: false,
                        rank: 0,
                        verified: false,
                    },
                    MIB,
                )?;
                work.append(wire)?;
            }
            add(&mut work.decode, len)?;
            add(&mut work.verify, len)?;
            let encoded = end - f.encoded.start / G * G;
            work.buffer = work
                .buffer
                .max(encoded.checked_add(len).ok_or(Error::Limit)?);
            ranges.push(f.output.clone());
            previous = f.encoded.end;
            fetched = end;
        }
        let offer = Self {
            revision,
            target,
            source: Source::Kbi1,
            ranges,
            work,
        };
        residual(&[], &offer)?;
        Ok(offer)
    }

    /// Priced as complete reads of all supplied extents, one seek per extent.
    /// Split the map into physical extents when the backing file is fragmented.
    pub fn local(
        revision: Revision,
        target: Target,
        source: Source,
        ranges: Vec<Range<u64>>,
    ) -> Result<Self> {
        if !matches!(source, Source::Local | Source::Cache) {
            return Err(Error::Invalid);
        }
        let mut work = Work::default();
        for r in &ranges {
            let len = r.end.checked_sub(r.start).ok_or(Error::Invalid)?;
            add(&mut work.disk_read, len)?;
            work.buffer = work.buffer.max(len.min(G));
        }
        work.seeks = ranges.len() as u64;
        work.verify = work.disk_read;
        let offer = Self {
            revision,
            target,
            source,
            ranges,
            work,
        };
        residual(&[], &offer)?;
        Ok(offer)
    }

    /// Adapt the selected whole-file alternative from Session::plan_install.
    /// Its planning costs are sunk. Include them in Policy::paid_metadata.
    pub fn installation(
        revision: Revision,
        target: Target,
        e: InstallEstimate,
        disk_read: u64,
        seeks: u64,
    ) -> Result<Self> {
        let source = match e.strategy {
            1 if e.frames > 0 && e.temp_bytes >= target.size => Source::Kbi1,
            2 | 5 => Source::Knd1,
            3 => Source::Knm1,
            4 => Source::Bootstrap,
            _ => return Err(Error::Invalid),
        };
        if e.fits == 0 || e.selected_bytes != target.size {
            return Err(Error::Invalid);
        }
        Ok(Self {
            revision,
            target,
            source,
            ranges: if source == Source::Kbi1 {
                std::iter::once(0..target.size).collect()
            } else {
                Vec::new()
            },
            work: Work {
                transfer: e.transfer_bytes,
                requests: e.transfer_requests,
                disk_read,
                seeks,
                decode: if source == Source::Knm1 {
                    0
                } else {
                    target.size
                },
                verify: target.size,
                buffer: e.memory_bytes,
                temporary: e.temp_bytes,
                ..Work::default()
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    None,
    Verified,
    Knr1,
    Bridge,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Network,
    Buffer,
    Temporary,
    WholeFileOnly,
}
#[derive(Clone, Debug)]
pub struct Quote {
    /// Index into the submitted offers. None means network only.
    pub offer: Option<usize>,
    pub source: Option<Source>,
    pub transport: Transport,
    pub supplied: u64,
    pub extra: u64,
    pub batches: u64,
    pub work: Work,
    pub total_us: u64,
    pub required_us: u64,
    /// Subsets of work.network() and extra, reserved for the launch phase.
    pub required_network: u64,
    pub required_extra: u64,
    pub rejected: Option<Rejection>,
}
#[derive(Debug)]
pub struct Comparison {
    pub target: Target,
    pub revision: Revision,
    pub pending: u64,
    pub paid_metadata: u64,
    pub alternatives: Vec<Quote>,
    pub selected: Option<usize>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    NoFeasibleRoute,
    OnlyFeasibleRoute,
    FasterCompletion,
    EarlierLaunch,
    LessTraffic,
    TieBreak,
}
impl Comparison {
    pub fn reason(&self) -> Reason {
        let Some(choice) = self.best() else {
            return Reason::NoFeasibleRoute;
        };
        let Some(next) = self
            .alternatives
            .iter()
            .enumerate()
            .filter(|(i, q)| Some(*i) != self.selected && q.rejected.is_none())
            .map(|(_, q)| q)
            .min_by_key(|q| (q.total_us, q.required_us, q.work.transfer + q.work.metadata))
        else {
            return Reason::OnlyFeasibleRoute;
        };
        if choice.total_us < next.total_us {
            Reason::FasterCompletion
        } else if choice.required_us < next.required_us {
            Reason::EarlierLaunch
        } else if choice.work.transfer + choice.work.metadata
            < next.work.transfer + next.work.metadata
        {
            Reason::LessTraffic
        } else {
            Reason::TieBreak
        }
    }

    pub fn best(&self) -> Option<&Quote> {
        self.selected.and_then(|i| self.alternatives.get(i))
    }
}

pub(super) fn residual(runs: &[Run], offer: &Offer) -> Result<Vec<Run>> {
    if offer.source.full() {
        if !offer.ranges.is_empty() {
            return Err(Error::Invalid);
        }
        return Ok(Vec::new());
    }
    let mut last = 0;
    for r in &offer.ranges {
        if r.start < last
            || r.start >= r.end
            || r.end > offer.target.size
            || r.start % G != 0
            || (r.end != offer.target.size && r.end % G != 0)
        {
            return Err(Error::Invalid);
        }
        last = r.end;
    }
    let mut out = Vec::new();
    for &run in runs {
        let mut at = run.offset;
        let end = at + run.len;
        let i = offer.ranges.partition_point(|r| r.end <= at);
        for r in &offer.ranges[i..] {
            if r.start >= end {
                break;
            }
            if at < r.start {
                out.push(Run {
                    offset: at,
                    len: r.start - at,
                    ..run
                })
            }
            at = r.end.min(end);
        }
        if at < end {
            out.push(Run {
                offset: at,
                len: end - at,
                ..run
            })
        }
    }
    Ok(out)
}

pub(super) fn verified(run: &Run, cap: u64) -> Result<Work> {
    let (requests, proof) = direct_window(run, cap / G);
    Ok(Work {
        transfer: run.len.checked_add(proof).ok_or(Error::Limit)?,
        requests,
        verify: run.len,
        buffer: run.len.min(cap),
        ..Work::default()
    })
}
fn same(a: &Run, b: &Run) -> bool {
    a.rank == b.rank && a.required == b.required
}
pub(super) fn batch(runs: &[Run], cap: u64, mut visit: impl FnMut(&[Run])) -> Result<(Work, u64)> {
    let mut w = Work::default();
    let mut batches = 0;
    let mut i = 0;
    while i < runs.len() {
        let mut j = i;
        let (mut payload, mut response) = (0, 38);
        while j < runs.len() && j - i < 64 && same(&runs[i], &runs[j]) {
            let r = &runs[j];
            if r.len > cap
                || payload + r.len > 4 * MIB
                || (j > i && runs[j - 1].offset + runs[j - 1].len >= r.offset)
            {
                break;
            }
            let size = verified(r, cap)?.transfer + 24;
            if response + size > MAX_RESPONSE {
                break;
            }
            response += size;
            payload += r.len;
            j += 1;
        }
        if j - i >= 2 {
            visit(&runs[i..j]);
            w.append(Work {
                transfer: response + 6 + 16 * (j - i) as u64,
                requests: 1,
                verify: payload,
                buffer: runs[i..j].iter().map(|r| r.len).max().unwrap(),
                ..Work::default()
            })?;
            batches += 1;
            i = j;
        } else {
            visit(&runs[i..i + 1]);
            w.append(verified(&runs[i], cap)?)?;
            i += 1;
        }
    }
    Ok((w, batches))
}

pub(super) fn bridge(
    runs: &[Run],
    covered: &[Range<u64>],
    budget: u64,
    buffer: u64,
    mut visit: impl FnMut(Run),
) -> Result<(Work, u64)> {
    let mut w = Work::default();
    let mut extra = 0;
    let mut i = 0;
    while i < runs.len() {
        let mut r = runs[i];
        i += 1;
        while i < runs.len() {
            let next = runs[i];
            let end = r.offset + r.len;
            let gap = next.offset - end;
            let len = next.offset + next.len - r.offset;
            if !same(&r, &next) || len > buffer.min(MIB) || gap > budget - extra {
                break;
            }
            let k = covered.partition_point(|x| x.end <= end);
            if !covered
                .get(k)
                .is_some_and(|x| x.start <= end && x.end >= next.offset)
            {
                break;
            }
            extra += gap;
            r.len = len;
            i += 1;
        }
        visit(r);
        w.append(verified(&r, buffer)?)?;
    }
    Ok((w, extra))
}

impl Plan {
    /// Compare serial completion times per target. Required work precedes optional work.
    pub fn compare_routes(
        &self,
        target: Target,
        p: Policy,
        offers: &[Offer],
    ) -> Result<Comparison> {
        self.compare_with_hints(target, p, offers, Default::default())
    }
    pub(super) fn compare_with_hints(
        &self,
        target: Target,
        p: Policy,
        offers: &[Offer],
        hints: super::history::Hints,
    ) -> Result<Comparison> {
        if [p.network_bps, p.disk_bps, p.verify_bps, p.decode_bps].contains(&0)
            || !self.requests().iter().any(|q| q.target == target)
        {
            return Err(Error::Invalid);
        }
        // Preserve the logarithmic proof model for large objects. Use the
        // largest power-of-two number of whole groups fitting this budget.
        let cap = G << (p.buffer_budget.min(MIB) / G).max(1).ilog2();
        let mut runs = Vec::new();
        let mut covered = Vec::new();
        // Whole-file routes require exact byte coverage before Bao rounding.
        let mut selected = 0;
        for q in self.requests().iter().filter(|q| q.target == target) {
            if q.offset > selected {
                break;
            }
            selected = selected.max(q.offset + q.len);
        }
        for &r in self.runs().iter().filter(|r| r.target == target) {
            if r.verified {
                covered.push(r.offset..r.offset + r.len)
            } else {
                runs.push(r)
            }
        }
        normalize(&mut covered);
        let pending = runs.iter().map(|r| r.len).sum::<u64>();
        let required = runs
            .iter()
            .filter(|r| r.required)
            .map(|r| r.len)
            .sum::<u64>();
        let mut report = Comparison {
            target,
            revision: self.revision(),
            pending,
            paid_metadata: p.paid_metadata,
            alternatives: vec![],
            selected: None,
        };
        let mut best = None;
        for index in std::iter::once(None).chain((0..offers.len()).map(Some)) {
            let offer = index.map(|i| &offers[i]);
            let rest;
            let left = if let Some(o) = offer {
                if o.target != target || o.revision != self.revision() {
                    return Err(Error::Stale);
                }
                rest = residual(&runs, o)?;
                &rest
            } else {
                &runs
            };
            let supplied = pending - left.iter().map(|r| r.len).sum::<u64>();
            if index.is_some() && supplied == 0 {
                continue;
            }
            let split = left.partition_point(|r| r.required);
            let source = offer.map(|o| o.source);
            let peer = source.and_then(Source::peer_price);
            let launch_bytes = required - left[..split].iter().map(|r| r.len).sum::<u64>();
            // A peer supplies only pending groups. Split its reservation at
            // the launch barrier, including a possible short last group.
            let supplied_work = |n: u64| {
                if n == 0 {
                    Work::default()
                } else if peer.is_some() {
                    Work {
                        transfer: n,
                        requests: n.div_ceil(G),
                        verify: n,
                        buffer: n.min(G),
                        ..Default::default()
                    }
                } else {
                    offer.map(|o| o.work).unwrap_or_default()
                }
            };
            let base = supplied_work(supplied);
            let first = supplied_work(launch_bytes);
            for mode in [Transport::Verified, Transport::Knr1, Transport::Bridge] {
                let mut work = base;
                let mut launch = first;
                let mut extra = 0;
                let mut batches = 0;
                let mut required_extra = 0;
                for (mandatory, part) in [(true, &left[..split]), (false, &left[split..])] {
                    let cost = match mode {
                        Transport::Verified => {
                            let mut w = Work::default();
                            for r in part {
                                w.append(verified(r, cap)?)?
                            }
                            w
                        }
                        Transport::Knr1 if p.knr1 => {
                            let (w, n) = batch(part, cap, |_| {})?;
                            batches += n;
                            w
                        }
                        Transport::Bridge if p.bridge_budget > 0 => {
                            let (w, n) =
                                bridge(part, &covered, p.bridge_budget - extra, cap, |_| {})?;
                            extra += n;
                            w
                        }
                        _ => continue,
                    };
                    work.append(cost)?;
                    if mandatory {
                        required_extra = extra;
                        launch.append(cost)?
                    }
                }
                if (mode == Transport::Knr1 && batches == 0)
                    || (mode == Transport::Bridge && extra == 0)
                {
                    continue;
                }
                let bytes = work.network()?;
                let rejected = if source.is_some_and(Source::full) && selected != target.size {
                    Some(Rejection::WholeFileOnly)
                } else if p.paid_metadata > p.network_budget
                    || bytes > p.network_budget - p.paid_metadata
                {
                    Some(Rejection::Network)
                } else if work.buffer > p.buffer_budget {
                    Some(Rejection::Buffer)
                } else if work.temporary > p.temporary_budget {
                    Some(Rejection::Temporary)
                } else {
                    None
                };
                let price = hints.price(p, source, mode);
                let elapsed = |mut w: Work, part: Work| -> Result<u64> {
                    let Some((bps, latency_us)) = peer else {
                        return price.time(w);
                    };
                    if bps == 0 {
                        return Err(Error::Invalid);
                    }
                    // Keep verification in the common work; price TCP separately.
                    w.transfer -= part.transfer;
                    w.requests -= part.requests;
                    let tcp = Policy {
                        network_bps: bps,
                        latency_us,
                        ..price
                    };
                    price
                        .time(w)?
                        .checked_add(tcp.time(Work { verify: 0, ..part })?)
                        .ok_or(Error::Limit)
                };
                let total_us = elapsed(work, base)?;
                let required_us = elapsed(launch, first)?;
                let score = (
                    total_us,
                    required_us,
                    bytes,
                    work.requests,
                    work.disk_read,
                    work.seeks,
                    work.decode,
                    work.verify,
                    work.buffer,
                    work.temporary,
                    extra,
                );
                if rejected.is_none() && best.is_none_or(|b| score < b) {
                    best = Some(score);
                    report.selected = Some(report.alternatives.len());
                }
                report.alternatives.push(Quote {
                    offer: index,
                    source,
                    transport: if left.is_empty() {
                        Transport::None
                    } else {
                        mode
                    },
                    supplied,
                    extra,
                    batches,
                    work,
                    total_us,
                    required_us,
                    required_network: launch.network()?,
                    required_extra,
                    rejected,
                });
            }
        }
        Ok(report)
    }
}

pub(super) fn normalize(covered: &mut Vec<Range<u64>>) {
    covered.sort_by_key(|r| r.start);
    covered.dedup_by(|b, a| {
        if a.end == b.start {
            a.end = b.end;
            true
        } else {
            false
        }
    });
}
