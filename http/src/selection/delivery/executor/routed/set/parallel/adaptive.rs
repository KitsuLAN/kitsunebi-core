// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::collections::BTreeSet;

#[derive(Default)]
struct Live {
    network: [bool; 2],
    disk: bool,
    decode: bool,
}

pub(super) struct Feedback {
    live: BTreeMap<Target, Live>,
    options: Adaptive,
    started: BTreeSet<Target>,
    pub(super) traffic: Vec<[Traffic; 2]>,
    pub(super) samples: Vec<Measurement>,
    pub(super) updates: Vec<Reprice>,
}

impl Feedback {
    pub(super) fn new(options: Adaptive) -> Self {
        Self {
            options,
            live: Default::default(),
            started: BTreeSet::new(),
            traffic: vec![],
            samples: vec![],
            updates: vec![],
        }
    }
    pub(super) fn begin(&mut self, t: Target) -> Trace {
        self.started.insert(t);
        Trace::default()
    }
}

// Smooth cost per byte (the reciprocal of throughput), not raw rates.
fn rate(previous: u64, bytes: u64, elapsed: Duration) -> u64 {
    if bytes == 0 || elapsed.is_zero() {
        return previous;
    }
    let measured =
        ((bytes as u128 * 1_000_000_000) / elapsed.as_nanos()).clamp(1, u64::MAX as u128);
    let old = previous as u128;
    ((old * measured) / (old + measured).div_ceil(2)).max(1) as u64
}

impl State<'_> {
    pub(super) fn observe(
        &mut self,
        ex: &Executor<'_>,
        original: &Plan,
        completed: Target,
        trace: Trace,
        pool: &Mutex<u64>,
        limits: Limits,
    ) -> Result<()> {
        let f = self.feedback.as_mut().unwrap();
        let sample = trace.sample;
        if ex.history.is_some() {
            f.traffic.push(trace.links);
        }
        f.samples.push(sample);
        if self.error.is_some()
            || f.updates.len() >= f.options.max_updates
            || self.pending.is_empty()
        {
            return Ok(());
        }
        let endpoint = ex.sessions[&completed].route_endpoint()?;
        for (&target, route) in &mut self.routes {
            if f.started.contains(&target)
                || target.scope != completed.scope
                || target.representation != completed.representation
            {
                continue;
            }
            let same = ex.sessions[&target].route_endpoint()? == endpoint;
            if ex.history.is_some() {
                let live = f.live.entry(target).or_default();
                live.disk |= sample.local_bytes > 0;
                live.decode |= sample.decoded_bytes > 0;
                if same {
                    for (flag, link) in live.network.iter_mut().zip(f.traffic.last().unwrap()) {
                        *flag |= link.opens > 0;
                    }
                }
            }
            let p = &mut route.policy;
            p.disk_bps = rate(p.disk_bps, sample.local_bytes, sample.local_time);
            p.decode_bps = rate(p.decode_bps, sample.decoded_bytes, sample.apply_time);
            if same {
                p.network_bps = rate(p.network_bps, sample.network_bytes, sample.network_time);
                if sample.opens > 0 {
                    let observed = sample.open_time.as_micros() / sample.opens as u128;
                    p.latency_us =
                        ((p.latency_us as u128 + observed.min(u64::MAX as u128)) / 2) as u64;
                }
                p.knr1 &= !sample.unsupported_batch;
            }
        }
        if f.samples.len() % f.options.every_steps != 0 && !sample.unsupported_batch {
            return Ok(());
        }
        let untouched: BTreeSet<_> = self
            .pending
            .iter()
            .map(|item| item.2)
            .filter(|t| !f.started.contains(t))
            .collect();
        if untouched.is_empty() {
            return Ok(());
        }
        let requests: Vec<_> = original
            .requests()
            .iter()
            .filter(|r| untouched.contains(&r.target))
            .copied()
            .collect();
        let coverage: Vec<_> = original
            .runs()
            .iter()
            .filter(|r| r.verified && untouched.contains(&r.target))
            .map(|r| Verified {
                target: r.target,
                offset: r.offset,
                len: r.len,
            })
            .collect();
        let remaining = plan(
            original.revision(),
            &requests,
            Coverage {
                revision: original.revision(),
                ranges: &coverage,
            },
        )?;
        let mut comparisons = Vec::new();
        let mut before = 0u64;
        let mut paid = 0u64;
        for t in &untouched {
            let route = &self.routes[t];
            let (session, policy, offers) = ex.prepare(&remaining, route)?;
            let mut hints = ex.hints(session, *t)?;
            if let Some(live) = f.live.get(t) {
                hints.prefer_live(live.network, live.disk, live.decode);
            }
            let mut c = remaining.compare_with_hints(*t, policy, &offers, hints)?;
            // A missing file is a hint only. Successful reads still require verification.
            c.alternatives
                .retain(|q| match q.offer.map(|i| &route.inputs[i]) {
                    Some(RouteInput::LocalPath(data, tree, _)) => {
                        !matches!(data.try_exists(), Ok(false))
                            && !tree.is_some_and(|p| matches!(p.try_exists(), Ok(false)))
                    }
                    Some(RouteInput::Install { plan, .. }) => {
                        !matches!(plan.route_source_available(), Ok(false))
                    }
                    _ => true,
                });
            before = before
                .checked_add(self.quotes[t].work.network()?)
                .ok_or(Error::Limit)?;
            paid = paid.checked_add(c.paid_metadata).ok_or(Error::Limit)?;
            comparisons.push(c);
        }
        let mut event = Reprice {
            after_steps: f.samples.len(),
            targets: untouched.len(),
            changed: 0,
            before,
            after: before,
            skipped: true,
        };
        // Active workers may have resized their own credits during comparison.
        // Lock the slack only for the final bounded search and atomic exchange.
        let mut free = pool.lock().unwrap();
        let budget = before
            .checked_add(*free)
            .and_then(|v| v.checked_add(paid))
            .ok_or(Error::Limit)?;
        let selection = match remaining.optimize_set(
            &comparisons,
            Limits {
                network: budget,
                ..limits
            },
        ) {
            Ok(p) => p.selected,
            Err(Error::Limit) => None,
            Err(e) => return Err(e),
        };
        if let Some(selected) = selection {
            let new = schedule(&remaining, &selected, &self.routes)?;
            self.pending.retain(|item| !untouched.contains(&item.2));
            self.pending.extend(new);
            self.pending.make_contiguous().sort_unstable();
            *free = budget - selected.network;
            event.after = selected.network - paid;
            event.skipped = false;
            for (target, q) in selected.routes {
                let old = self.quotes.insert(target, q.clone()).unwrap();
                event.changed += usize::from((old.offer, old.transport) != (q.offer, q.transport));
            }
        }
        f.updates.push(event);
        Ok(())
    }
}
