// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{G, Plan, Revision, Slice, Target};
use crate::{
    Error, Result, Session,
    queue::{InstallQueue, Job, Permit},
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    sync::{
        Arc, Condvar, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);
impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default, Debug)]
pub struct Outcome {
    pub delivered: u64,
    pub error: Option<Arc<Error>>,
}

#[derive(Default, Debug)]
pub struct Report {
    pub consumers: BTreeMap<u64, Outcome>,
    pub reads: u64,
    pub joins: u64,
}

type Key = (Target, u64);
type Registry<'a> = Arc<Mutex<BTreeMap<Key, (u64, Weak<Flight<'a>>)>>>;
type Buffer<'a> = (Vec<u8>, Permit<'a>);
enum Completion<'a> {
    Ready(std::result::Result<Buffer<'a>, Arc<Error>>),
    Retry,
}
// A launch request can replace queued background work until admission.
// Once admitted, the result must be shared, including any verification error.
const WAITING: u8 = 0;
const CLAIMED: u8 = 1;
const REPLACED: u8 = 2;
struct Flight<'a> {
    registry: Registry<'a>,
    key: Key,
    end: u64,
    state: AtomicU8,
    done: OnceLock<Completion<'a>>,
    lock: Mutex<()>,
    changed: Condvar,
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut map = self.registry.lock().unwrap();
        if map
            .get(&self.key)
            .is_some_and(|(_, p)| std::ptr::eq(p.as_ptr(), self))
        {
            map.remove(&self.key);
        }
    }
}
impl<'a> Flight<'a> {
    fn finish(&self, value: Completion<'a>) {
        let _lock = self.lock.lock().unwrap();
        let _ = self.done.set(value);
        self.changed.notify_all();
    }
    fn wait(&self, cancelled: impl Fn() -> bool) -> Option<&Completion<'a>> {
        let mut lock = self.lock.lock().unwrap();
        loop {
            if let Some(value) = self.done.get() {
                return Some(value);
            }
            if cancelled() {
                return None;
            }
            lock = self
                .changed
                .wait_timeout(lock, Duration::from_millis(10))
                .unwrap()
                .0;
        }
    }
}
// Wake every subscriber even if an external source unwinds.
struct Leader<'f, 'a>(&'f Flight<'a>);
impl Drop for Leader<'_, '_> {
    fn drop(&mut self) {
        if self.0.done.get().is_none() {
            self.0
                .finish(Completion::Ready(Err(Arc::new(Error::Transport))));
        }
    }
}

/// One pinned installation and a unique public Session binding per target.
/// Concurrent calls may share buffers. Callbacks must not reenter the queue.
pub struct Executor<'a> {
    queue: &'a InstallQueue,
    history: Option<&'a super::History>,
    journal: Option<&'a super::Journal>,
    revision: Revision,
    sessions: BTreeMap<Target, &'a Session>,
    active: Registry<'a>,
    joins: AtomicU64,
}
impl<'a> Executor<'a> {
    pub fn new(
        queue: &'a InstallQueue,
        revision: Revision,
        bindings: impl IntoIterator<Item = (Target, &'a Session)>,
    ) -> Result<Self> {
        let mut sessions = BTreeMap::new();
        let mut seen = std::collections::HashSet::new();
        for (t, s) in bindings {
            if !s.matches_public(t.root, t.size)
                || !seen.insert(std::ptr::from_ref(s))
                || sessions.insert(t, s).is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            queue,
            revision,
            sessions,
            history: None,
            journal: None,
            active: Default::default(),
            joins: AtomicU64::new(0),
        })
    }

    /// Use saved estimates for quotes. Only adaptive set execution collects new observations.
    pub fn with_history(mut self, history: &'a super::History) -> Self {
        self.history = Some(history);
        self
    }

    /// Includes subscriptions to queued work that subsequently retried admission.
    pub fn joins(&self) -> u64 {
        self.joins.load(Ordering::Relaxed)
    }

    // Reserve only the prefix before another flight. No worker holds two permits.
    fn claim(&self, key: Key, mut end: u64, required: bool) -> (Arc<Flight<'a>>, bool) {
        let mut replaced = None;
        let mut map = self.active.lock().unwrap();
        if let Some(f) = map
            .range((key.0, 0)..=key)
            .rev()
            .find(|(_, (_, w))| w.strong_count() != 0)
            .and_then(|(_, (end, w))| if *end > key.1 { w.upgrade() } else { None })
        {
            if !required
                || f.state
                    .compare_exchange(WAITING, REPLACED, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return (f, false);
            }
            map.remove(&f.key);
            replaced = Some(f);
        }
        if let Some((&(_, at), _)) = map
            .range(key..(key.0, end))
            .find(|(_, (_, w))| w.strong_count() != 0)
        {
            end = at;
        }
        let f = Arc::new(Flight {
            registry: self.active.clone(),
            key,
            end,
            state: AtomicU8::new(if required { CLAIMED } else { WAITING }),
            done: OnceLock::new(),
            lock: Mutex::new(()),
            changed: Condvar::new(),
        });
        map.insert(key, (end, Arc::downgrade(&f)));
        drop(map);
        drop(replaced);
        (f, true)
    }

    /// Deliver only missing groups. An Ok report can contain individual failures.
    pub fn execute(
        &self,
        plan: &Plan,
        tokens: &BTreeMap<u64, Cancellation>,
        mut write: impl FnMut(Target, Slice, &[u8]) -> Result<()>,
    ) -> Result<Report> {
        if plan.revision() != self.revision {
            return Err(Error::Stale);
        }
        let generation = self.revision.generation;
        drop(self.queue.writer(generation)?);
        let budget = self.queue.delivery_budget();
        let mut report = Report::default();
        for q in plan.requests() {
            if !self.sessions.contains_key(&q.target) {
                return Err(Error::Invalid);
            }
            report.consumers.entry(q.consumer).or_default();
        }
        for r in plan.runs().iter().filter(|r| !r.verified) {
            if r.len.min(G) > budget {
                return Err(Error::Limit);
            }
        }
        let cancelled = |id: &u64| tokens.get(id).is_some_and(Cancellation::cancelled);
        for (index, r) in plan.runs().iter().enumerate().filter(|(_, r)| !r.verified) {
            let mut first = 0;
            let limit = budget.div_ceil(G) as usize;
            while first < r.len.div_ceil(G) {
                if report
                    .consumers
                    .iter()
                    .all(|(id, o)| o.error.is_some() || cancelled(id))
                {
                    break;
                }
                let mut end = r.offset + first * G;
                let start = end;
                let mut ids = std::collections::BTreeSet::new();
                for group in plan.window(index, first, limit)? {
                    if end - start + group.len > budget {
                        break;
                    }
                    let before = ids.len();
                    let mut needed = false;
                    for s in group.slices() {
                        if report.consumers[&s.consumer].error.is_none() && !cancelled(&s.consumer)
                        {
                            ids.insert(s.consumer);
                            needed = true;
                        }
                    }
                    if !needed {
                        if before == 0 {
                            first += 1;
                        }
                        break;
                    }
                    end += group.len;
                }
                if ids.is_empty() {
                    continue;
                }
                let (flight, leader) = self.claim((r.target, start), end, r.required);
                end = end.min(flight.end);
                let stopped = || ids.iter().all(&cancelled);
                if leader {
                    let guard = Leader(&flight);
                    let job = Job {
                        offset: start,
                        len: end - start,
                        generation,
                        class: if r.required { 1 } else { 2 },
                        rank: r.rank,
                    };
                    let interrupted = Cell::new(false);
                    let result =
                        self.queue
                            .delivery_read(self.sessions[&r.target], job, &|admitting| {
                                let replaced = if r.required {
                                    false
                                } else if admitting {
                                    flight
                                        .state
                                        .compare_exchange(
                                            WAITING,
                                            CLAIMED,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        )
                                        .is_err()
                                } else {
                                    flight.state.load(Ordering::Acquire) == REPLACED
                                };
                                interrupted.set(stopped() || replaced);
                                interrupted.get()
                            });
                    if interrupted.get() {
                        let mut map = self.active.lock().unwrap();
                        if map
                            .get(&flight.key)
                            .is_some_and(|(_, w)| w.as_ptr() == Arc::as_ptr(&flight))
                        {
                            map.remove(&flight.key);
                        }
                        drop(map);
                        flight.finish(Completion::Retry);
                    } else {
                        report.reads += 1;
                        flight.finish(Completion::Ready(result.map_err(Arc::new)));
                    }
                    drop(guard);
                } else {
                    self.joins.fetch_add(1, Ordering::Relaxed);
                    report.joins += 1;
                }
                let Some(Completion::Ready(result)) = flight.wait(stopped) else {
                    continue;
                };
                let n = (end - start).div_ceil(G);
                for group in plan.window(index, first, n as usize)? {
                    for slice in group.slices() {
                        let outcome = report.consumers.get_mut(&slice.consumer).unwrap();
                        if outcome.error.is_some() || cancelled(&slice.consumer) {
                            continue;
                        }
                        match result {
                            Err(e) => outcome.error = Some(e.clone()),
                            Ok((data, _)) => {
                                let i = (slice.offset - flight.key.1) as usize;
                                let _writer = self.queue.writer(generation)?;
                                match write(r.target, slice, &data[i..i + slice.len as usize]) {
                                    Ok(()) => outcome.delivered += slice.len,
                                    Err(e) => outcome.error = Some(Arc::new(e)),
                                }
                            }
                        }
                    }
                }
                first += n;
            }
        }
        for (id, o) in &mut report.consumers {
            if o.error.is_none() && cancelled(id) {
                o.error = Some(Arc::new(Error::Cancelled))
            }
        }
        Ok(report)
    }
}

mod routed;
pub use routed::{RouteInput, RoutedReport, Routing};
