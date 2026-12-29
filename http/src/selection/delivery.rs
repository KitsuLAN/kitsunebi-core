// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure shadow planning. Coverage is caller-supplied evidence, never authority to serve bytes.
use super::ResolvedSet;
use crate::{Error, Result};
use kitsunebi_core::tree::GROUP;
use std::collections::{BTreeMap, BTreeSet};

const G: u64 = GROUP as u64;
const WINDOW: u64 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub snapshot: [u8; 32],
    pub installation: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Target {
    pub scope: [u8; 32],
    pub root: [u8; 32],
    pub size: u64,
    pub representation: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Request {
    pub target: Target,
    pub offset: u64,
    pub len: u64,
    pub consumer: u64,
    pub required: bool,
    pub rank: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Verified {
    pub target: Target,
    pub offset: u64,
    pub len: u64,
}
pub struct Coverage<'a> {
    pub revision: Revision,
    pub ranges: &'a [Verified],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Run {
    pub target: Target,
    pub offset: u64,
    pub len: u64,
    pub required: bool,
    pub rank: u32,
    pub verified: bool,
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Estimate {
    pub unique_payload: u64,
    pub local_verified: u64,
    pub pending: u64,
    pub required_payload: u64,
    pub required_pending: u64,
    /// Direct verified GETs, at most 64 contiguous groups per request.
    pub requests: u64,
    /// Includes the eight-byte size prefix per verified body.
    pub proof: u64,
    pub transport_body: u64,
    /// These require an execution strategy. None means unknown, not zero.
    pub metadata: Option<u64>,
    pub staged_disk: Option<u64>,
    pub peak_buffers: Option<u64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    revision: Revision,
    requests: Vec<Request>,
    prefix_end: Vec<u64>,
    runs: Vec<Run>,
    estimate: Estimate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slice {
    pub consumer: u64,
    pub offset: u64,
    pub len: u64,
    pub required: bool,
    pub rank: u32,
}

pub struct Work<'a> {
    pub offset: u64,
    pub len: u64,
    pub run: &'a Run,
    requests: &'a [Request],
}
impl Work<'_> {
    /// Absolute offsets. Emit only the requested portion of a verified group.
    pub fn slices(&self) -> impl Iterator<Item = Slice> + '_ {
        self.requests.iter().filter_map(|q| {
            let start = q.offset.max(self.offset);
            let end = (q.offset + q.len).min(self.offset + self.len);
            (start < end).then(|| Slice {
                consumer: q.consumer,
                offset: start,
                len: end - start,
                required: q.required,
                rank: q.rank,
            })
        })
    }
}

impl ResolvedSet {
    /// Consumer IDs are indices into files() for this exact selection.
    pub fn delivery_requests(
        &self,
        rev: Revision,
        scope: [u8; 32],
        representation: u32,
    ) -> Result<Vec<Request>> {
        if self.snapshot != rev.snapshot {
            return Err(Error::Stale);
        }
        Ok(self
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| Request {
                target: Target {
                    root: f.root,
                    size: f.size,
                    scope,
                    representation,
                },
                offset: 0,
                len: f.size,
                consumer: i as u64,
                required: f.required,
                rank: 0,
            })
            .collect())
    }
}

impl Plan {
    pub fn revision(&self) -> Revision {
        self.revision
    }
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }
    pub fn estimate(&self) -> Estimate {
        self.estimate
    }
    pub fn requests(&self) -> &[Request] {
        &self.requests
    }

    /// Group index is relative to the run. Limit is 1..=64.
    pub fn window(
        &self,
        run: usize,
        first: u64,
        limit: usize,
    ) -> Result<impl Iterator<Item = Work<'_>>> {
        let run = self.runs.get(run).ok_or(Error::Invalid)?;
        let count = run.len.div_ceil(G);
        if first > count || !(1..=WINDOW as usize).contains(&limit) {
            return Err(Error::Invalid);
        }
        let a = self.requests.partition_point(|q| q.target < run.target);
        let b = self.requests.partition_point(|q| q.target <= run.target);
        Ok((first..count.min(first + limit as u64)).map(move |i| {
            let offset = run.offset + i * G;
            let len = G.min(run.len - i * G);
            // Skip disjoint prefixes and suffixes without copying any consumers.
            let left = a + self.prefix_end[a..b].partition_point(|end| *end <= offset);
            let right = a + self.requests[a..b].partition_point(|q| q.offset < offset + len);
            Work {
                offset,
                len,
                run,
                requests: &self.requests[left..right],
            }
        }))
    }
}

fn add(total: &mut u64, n: u64) -> Result<()> {
    *total = total.checked_add(n).ok_or(Error::Limit)?;
    Ok(())
}

// At each tree level count intersecting parents, excluding a final subtree
// with no right child. Each request boundary strictly inside such a parent
// requires one additional copy. No per-group or per-request expansion.
fn direct(run: &Run) -> (u64, u64) {
    direct_window(run, WINDOW)
}

fn direct_window(run: &Run, window: u64) -> (u64, u64) {
    debug_assert!(window.is_power_of_two() && window <= WINDOW);
    let first = run.offset / G;
    let end = first + run.len.div_ceil(G);
    let leaves = run.target.size.div_ceil(G);
    let calls = (end - first).div_ceil(window);
    let mut pairs = 0;
    let mut width = 2;
    while width / 2 < leaves {
        let valid = (leaves - width / 2).div_ceil(width);
        let stop = end.div_ceil(width).min(valid);
        let start = first / width;
        if stop > start {
            pairs += stop - start;
            let last = (end - 1).min(stop * width - 1);
            let splits = (last - first) / window;
            let aligned = if first % width.min(window) != 0 {
                0
            } else if width <= window {
                splits
            } else {
                last / width - first / width
            };
            pairs += splits - aligned;
        }
        width *= 2;
    }
    (calls, pairs * 64 + calls * 8)
}

fn estimate(runs: &[Run]) -> Result<Estimate> {
    let mut e = Estimate::default();
    for run in runs {
        add(&mut e.unique_payload, run.len)?;
        if run.required {
            add(&mut e.required_payload, run.len)?
        }
        if run.verified {
            add(&mut e.local_verified, run.len)?;
            continue;
        }
        add(&mut e.pending, run.len)?;
        if run.required {
            add(&mut e.required_pending, run.len)?
        }
        let (calls, proof) = direct(run);
        add(&mut e.requests, calls)?;
        add(&mut e.proof, proof)?;
    }
    e.transport_body = e.pending.checked_add(e.proof).ok_or(Error::Limit)?;
    Ok(e)
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
struct Event {
    pos: u64,
    enter: bool,
    request: Option<usize>,
}

fn edges(
    events: &mut BTreeMap<Target, Vec<Event>>,
    t: Target,
    at: u64,
    len: u64,
    id: Option<usize>,
) -> Result<()> {
    let end = at.checked_add(len).ok_or(Error::Invalid)?;
    if end > t.size || (len == 0 && t.size != 0) {
        return Err(Error::Invalid);
    }
    if len == 0 {
        return Ok(());
    }
    if id.is_none() && (at % G != 0 || (end != t.size && end % G != 0)) {
        return Err(Error::Invalid);
    }
    let list = events.entry(t).or_default();
    list.push(Event {
        pos: at / G * G,
        enter: true,
        request: id,
    });
    list.push(Event {
        pos: end.div_ceil(G).saturating_mul(G).min(t.size),
        enter: false,
        request: id,
    });
    Ok(())
}

/// No session, network or filesystem access. Input order is immaterial.
pub fn plan(revision: Revision, requests: &[Request], coverage: Coverage<'_>) -> Result<Plan> {
    if revision != coverage.revision {
        return Err(Error::Stale);
    }
    let mut requests = requests.to_vec();
    requests.sort_unstable();
    requests.dedup();
    let mut events = BTreeMap::new();
    let mut prefix_end = Vec::with_capacity(requests.len());
    let mut farthest = 0;

    for (i, q) in requests.iter().enumerate() {
        edges(&mut events, q.target, q.offset, q.len, Some(i))?;
        if i == 0 || requests[i - 1].target != q.target {
            farthest = 0
        }
        farthest = farthest.max(q.offset + q.len);
        prefix_end.push(farthest);
    }
    for v in coverage.ranges {
        edges(&mut events, v.target, v.offset, v.len, None)?;
    }
    let mut runs: Vec<Run> = Vec::new();
    for (target, mut points) in events {
        points.sort_unstable();
        let mut active = BTreeSet::<(bool, u32, usize)>::new();
        let mut covered = 0usize;
        let mut prev = 0;
        for event in points {
            if event.pos > prev {
                if let Some(&(optional, rank, _)) = active.first() {
                    let verified = covered > 0;
                    let len = event.pos - prev;
                    if let Some(last) = runs.last_mut().filter(|r| {
                        r.target == target
                            && r.offset + r.len == prev
                            && r.required != optional
                            && r.rank == rank
                            && r.verified == verified
                    }) {
                        last.len += len;
                    } else {
                        runs.push(Run {
                            target,
                            offset: prev,
                            len,
                            required: !optional,
                            rank,
                            verified,
                        });
                    }
                }
                prev = event.pos;
            }
            if let Some(i) = event.request {
                let q = &requests[i];
                let key = (!q.required, q.rank, i);
                if event.enter {
                    active.insert(key);
                } else {
                    active.remove(&key);
                }
            } else if event.enter {
                covered += 1
            } else {
                covered -= 1
            }
        }
    }
    let estimate = estimate(&runs)?;
    runs.sort_unstable_by_key(|r| (r.verified, !r.required, r.rank, r.target, r.offset));
    Ok(Plan {
        revision,
        requests,
        prefix_end,
        runs,
        estimate,
    })
}

mod executor;
pub use executor::{Cancellation, Executor, Outcome, Report, RouteInput, RoutedReport, Routing};

pub mod cost;
pub mod global;
mod history;
pub use history::History;

mod journal;
pub use journal::Journal;
pub(crate) use journal::checkpoints::Checkpoints;
