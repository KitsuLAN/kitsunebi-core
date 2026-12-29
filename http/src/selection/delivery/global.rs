// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exact selection among per-object quotes, with a bounded search and a serial schedule.
use super::{
    Plan, Revision, Target, add,
    cost::{Comparison, Quote},
};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Goal {
    Launch,
    Complete,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Total body bytes, including metadata already paid for every target.
    pub network: u64,
    /// Peak reservations for a serial schedule. Destination space is external.
    pub buffer: u64,
    pub temporary: u64,
    pub goal: Goal,
    /// Upper bound on retained backpointers plus the live candidate map.
    pub max_states: usize,
}

#[derive(Debug)]
pub struct Selection {
    pub routes: BTreeMap<Target, Quote>,
    pub network: u64,
    pub required_us: u64,
    pub total_us: u64,
    pub requests: u64,
    pub peak_buffer: u64,
    pub peak_temporary: u64,
}

#[derive(Debug)]
pub struct Preview {
    pub revision: Revision,
    pub paid_metadata: u64,
    /// None when some target has no admissible alternative under its own limits.
    pub minimum_network: Option<u64>,
    pub blocked: Vec<Target>,
    pub selected: Option<Selection>,
    pub states: usize,
}

#[derive(Clone, Copy, Default)]
struct Score {
    launch: u64,
    complete: u64,
    calls: u64,
}
impl Score {
    fn key(self, goal: Goal) -> (u64, u64, u64) {
        match goal {
            Goal::Launch => (self.launch, self.complete, self.calls),
            Goal::Complete => (self.complete, self.launch, self.calls),
        }
    }
    fn plus(mut self, q: &Quote) -> Result<Self> {
        add(&mut self.launch, q.required_us)?;
        add(&mut self.complete, q.total_us)?;
        add(&mut self.calls, q.work.requests)?;
        Ok(self)
    }
}

impl Plan {
    /// Supply exactly one comparison per distinct target from this plan.
    /// This offline result is advisory. Execution derives fresh quotes from live bindings.
    pub fn optimize_set(&self, comparisons: &[Comparison], limits: Limits) -> Result<Preview> {
        if limits.max_states == 0 {
            return Err(Error::Invalid);
        }
        let targets: BTreeSet<_> = self.requests().iter().map(|q| q.target).collect();
        let mut pending = BTreeMap::new();
        for r in self.runs().iter().filter(|r| !r.verified) {
            add(pending.entry(r.target).or_default(), r.len)?;
        }
        let mut ordered = BTreeMap::new();
        let mut preview = Preview {
            revision: self.revision(),
            paid_metadata: 0,
            minimum_network: None,
            blocked: vec![],
            selected: None,
            states: 0,
        };
        for c in comparisons {
            if c.revision != self.revision() || c.pending != *pending.get(&c.target).unwrap_or(&0) {
                return Err(Error::Stale);
            }
            if !targets.contains(&c.target) || ordered.insert(c.target, c).is_some() {
                return Err(Error::Invalid);
            }
            add(&mut preview.paid_metadata, c.paid_metadata)?;
        }
        if ordered.len() != targets.len() {
            return Err(Error::Invalid);
        }
        let eligible = |q: &Quote| {
            q.rejected.is_none()
                && q.work.buffer <= limits.buffer
                && q.work.temporary <= limits.temporary
        };
        let mut minimum = preview.paid_metadata;
        let mut fastest = Some(minimum);
        let mut bounds = Vec::new();
        for c in ordered.values() {
            let mut min = None;
            let mut best = None;
            for q in c.alternatives.iter().filter(|q| eligible(q)) {
                let bytes = q.work.network()?;
                min = Some(bytes.min(min.unwrap_or(u64::MAX)));
                let key = (Score::default().plus(q)?.key(limits.goal), bytes);
                best = Some(key.min(best.unwrap_or(key)));
            }
            if let Some(n) = min {
                add(&mut minimum, n)?;
                let key = best.ok_or(Error::Invalid)?;
                fastest = fastest.and_then(|total| total.checked_add(key.1));
                bounds.push((n, key));
            } else {
                preview.blocked.push(c.target)
            }
        }
        if !preview.blocked.is_empty() {
            return Ok(preview);
        }
        preview.minimum_network = Some(minimum);
        if minimum > limits.network {
            return Ok(preview);
        }

        // Multiple-choice knapsack. At each cost keep only the best prefix.
        // A cheaper prefix with an equal or better lexicographic score dominates
        // since every suffix adds exactly the same costs to either prefix.
        // If the independent minima fit, no trade-off is necessary.
        let unrestricted = fastest.is_some_and(|n| n <= limits.network);
        let mut suffix = minimum - preview.paid_metadata;
        let mut links = Vec::new();
        let mut frontier = vec![(preview.paid_metadata, Score::default(), None)];
        for (c, (least, best)) in ordered.values().zip(bounds) {
            suffix -= least;
            let mut next = BTreeMap::new();
            for (index, q) in c
                .alternatives
                .iter()
                .enumerate()
                .filter(|(_, q)| eligible(q))
            {
                let bytes = q.work.network()?;
                if unrestricted && (Score::default().plus(q)?.key(limits.goal), bytes) != best {
                    continue;
                }
                for &(spent, score, parent) in &frontier {
                    if bytes > limits.network - suffix - spent {
                        continue;
                    }
                    let total = spent + bytes;
                    let score = score.plus(q)?;
                    if let Some((old, _, _)) = next.get(&total) {
                        if Score::key(*old, limits.goal) <= score.key(limits.goal) {
                            continue;
                        }
                    } else if links.len() + next.len() >= limits.max_states {
                        return Err(Error::Limit);
                    }
                    next.insert(total, (score, parent, index));
                }
            }
            frontier.clear();
            let mut best = None;
            for (spent, (score, parent, index)) in next {
                let key = score.key(limits.goal);
                if best.is_some_and(|b| b <= key) {
                    continue;
                }
                best = Some(key);
                frontier.push((spent, score, Some(links.len())));
                links.push((parent, index));
            }
        }
        preview.states = links.len();
        let (network, score, mut node) = frontier.pop().ok_or(Error::Limit)?;
        let mut choice = Selection {
            routes: BTreeMap::new(),
            network,
            required_us: score.launch,
            total_us: score.complete,
            requests: score.calls,
            peak_buffer: 0,
            peak_temporary: 0,
        };
        for (&target, c) in ordered.iter().rev() {
            let (parent, i) = links[node.ok_or(Error::Invalid)?];
            let q = &c.alternatives[i];
            choice.peak_buffer = choice.peak_buffer.max(q.work.buffer);
            choice.peak_temporary = choice.peak_temporary.max(q.work.temporary);
            choice.routes.insert(target, q.clone());
            node = parent;
        }
        preview.selected = Some(choice);
        Ok(preview)
    }
}

/// Per-phase results. The same target can occur twice, with separate delivery counts.
#[derive(Debug)]
pub struct Step {
    pub target: Target,
    pub required: bool,
    pub reserved: u64,
    pub charged: u64,
    pub result: super::RoutedReport,
}

#[derive(Default, Debug)]
pub struct SetReport {
    pub preview: Option<Preview>,
    /// Paid metadata plus new reservations, including failed attempts.
    pub charged: u64,
    pub steps: Vec<Step>,
}

/// Bounded workers for execution of a serial-cost selection.
#[derive(Clone, Copy, Debug)]
pub struct Parallel {
    pub limits: Limits,
    pub workers: usize,
}

#[derive(Default, Debug)]
pub struct ParallelReport {
    pub set: SetReport,
    /// Concurrent reservations, not measured RSS or filesystem usage.
    pub peak_active: usize,
    pub peak_buffer: u64,
    pub peak_temporary: u64,
}

/// Opt-in repricing of unstarted targets after successful delivery steps.
#[derive(Clone, Copy, Debug)]
pub struct Adaptive {
    pub parallel: Parallel,
    pub every_steps: usize,
    pub max_updates: usize,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Measurement {
    pub network_bytes: u64,
    pub network_time: std::time::Duration,
    pub opens: u64,
    pub open_time: std::time::Duration,
    pub local_bytes: u64,
    pub local_time: std::time::Duration,
    pub decoded_bytes: u64,
    pub apply_time: std::time::Duration,
    pub unsupported_batch: bool,
}

#[derive(Default, Debug)]
pub struct AdaptiveReport {
    pub parallel: ParallelReport,
    /// One sample per completed step in completion order.
    pub samples: Vec<Measurement>,
    pub updates: Vec<Reprice>,
}

#[derive(Debug)]
pub struct Reprice {
    pub after_steps: usize,
    pub targets: usize,
    pub changed: usize,
    /// Outstanding body reservations excluding paid metadata.
    pub before: u64,
    pub after: u64,
    /// The original schedule remains in force when the bounded search fails.
    pub skipped: bool,
}
