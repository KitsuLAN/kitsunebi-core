// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blocking admission across sessions. Call from application worker threads.
mod adaptive;
mod balance;
use crate::{Error, Result, Session};
pub use adaptive::AdaptiveStats;
pub(crate) use adaptive::Sample;
use adaptive::Window;
pub use balance::BalanceStats;
use balance::Pacer;
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{Seek, SeekFrom, Write},
    path::Path,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub offset: u64,
    pub len: u64,
    pub generation: u64,
    /// 0 interactive, 1 launch, 2 background. Lower ranks win within a class.
    pub class: u32,
    pub rank: u32,
}
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct QueueStats {
    pub calls: [u64; 3],
    pub bytes: [u64; 3],
    pub peak_bytes: u64,
    pub peak_jobs: u64,
}
#[derive(Default)]
struct State {
    pending: BTreeSet<(u32, u32, u64)>,
    next: u64,
    active: u64,
    urgent: u64,
    window: Window,
    ahead_waiting: bool,
    used: u64,
    stats: QueueStats,
    paused: bool,
    frozen: bool,
    cancelled: bool,
    writers: u64,
    generation: u64,
    pacer: Pacer,
}
pub struct InstallQueue {
    parallel: u64,
    budget: u64,
    rate: u64,
    state: Mutex<State>,
    changed: Condvar,
}
pub(crate) struct Permit<'a> {
    queue: &'a InstallQueue,
    bytes: u64,
    class: u32,
    sample: Sample,
}
pub(crate) struct Writer<'a>(&'a InstallQueue);
impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap();
        s.writers -= 1;
        self.0.changed.notify_all();
    }
}

impl State {
    fn permit<'a>(&mut self, queue: &'a InstallQueue, len: u64, class: u32) -> Permit<'a> {
        self.active += 1;
        self.used += len;
        self.stats.peak_bytes = self.stats.peak_bytes.max(self.used);
        self.stats.peak_jobs = self.stats.peak_jobs.max(self.active);
        self.stats.calls[class as usize] += 1;
        let mut sample = Sample::default();
        if class == 0 {
            self.urgent += 1;
        }
        if class == 2 {
            sample.background = true;
            self.window.stats.active_background += 1;
            if self.window.stats.minimum > 0 && self.urgent == 0 {
                sample.epoch = Some(self.window.epoch);
            }
        }
        Permit {
            queue,
            bytes: len,
            class,
            sample,
        }
    }
    fn background_full(&self) -> bool {
        self.window.stats.active_background >= self.window.stats.limit
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut s = self.queue.state.lock().unwrap();
        if self.class == 0 {
            s.urgent -= 1;
            if s.urgent == 0 {
                s.pacer.quiet_since(Instant::now());
            }
        }
        if self.class == 2 {
            let ahead = std::mem::take(&mut s.ahead_waiting);
            let now = Instant::now();
            let demand = s.background_full()
                && (ahead || s.pending.first().is_some_and(|t| t.0 == 2))
                && s.pacer.stats(self.queue.rate, s.urgent, now).phase != 2
                && s.pacer.wait(self.queue.rate, s.urgent, now).is_none();
            if !s.paused && !s.cancelled {
                s.window.observe(&self.sample, self.queue.parallel, demand);
            }
            s.window.stats.active_background -= 1;
        }
        s.active -= 1;
        s.used -= self.bytes;
        self.queue.changed.notify_all();
    }
}
impl InstallQueue {
    pub fn new(parallel: u64, budget: u64, rate: u64) -> Result<Self> {
        Self::new_adaptive(parallel, budget, rate, 0)
    }
    /// A zero minimum retains fixed admission. The global hard limit is parallel.
    pub fn new_adaptive(parallel: u64, budget: u64, rate: u64, minimum: u64) -> Result<Self> {
        if parallel == 0 || budget == 0 || minimum > parallel {
            return Err(Error::Invalid);
        }
        let mut state = State::default();
        state.window.stats.minimum = minimum;
        state.window.stats.limit = if minimum == 0 { parallel } else { minimum };
        Ok(Self {
            parallel,
            budget,
            rate,
            state: Mutex::new(state),
            changed: Condvar::new(),
        })
    }
    /// Pace class 2 during interactive reads and restore the original rate after quiet.
    /// Pass three zeros to disable without affecting manual pause or the hard rate.
    pub fn set_balance(&self, interactive_rate: u64, hold_ms: u32, ramp_ms: u32) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.pacer
            .configure(self.rate, interactive_rate, hold_ms, ramp_ms)?;
        self.changed.notify_all();
        Ok(())
    }
    pub fn balance_stats(&self) -> BalanceStats {
        let s = self.state.lock().unwrap();
        s.pacer.stats(self.rate, s.urgent, Instant::now())
    }
    pub(crate) fn seed_limit(&self, limit: u64) -> bool {
        let mut s = self.state.lock().unwrap();
        let minimum = s.window.stats.minimum;
        if minimum == 0
            || limit == 0
            || s.next != 0
            || s.active != 0
            || s.stats.calls[2] != 0
            || s.cancelled
        {
            return false;
        }
        s.window.stats.limit = limit.clamp(minimum, self.parallel);
        true
    }
    pub fn adaptive_stats(&self) -> AdaptiveStats {
        self.state.lock().unwrap().window.stats
    }
    pub fn stats(&self) -> QueueStats {
        self.state.lock().unwrap().stats
    }
    pub fn pause(&self, paused: bool) {
        self.state.lock().unwrap().paused = paused;
        self.changed.notify_all();
    }
    pub fn cancel(&self) {
        self.state.lock().unwrap().cancelled = true;
        self.changed.notify_all();
    }
    pub fn freeze(&self) -> u64 {
        let mut s = self.state.lock().unwrap();
        s.frozen = true;
        self.changed.notify_all();
        while s.writers != 0 {
            s = self.changed.wait(s).unwrap();
        }
        s.generation
    }
    /// The caller imports its refreshed presence map while frozen. Replan old writes.
    pub fn resume(&self, generation: u64) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if !s.frozen || s.writers != 0 || generation <= s.generation {
            return Err(Error::Stale);
        }
        s.generation = generation;
        s.frozen = false;
        self.changed.notify_all();
        Ok(())
    }
    pub(crate) fn delivery_budget(&self) -> u64 {
        self.budget.min(1 << 20)
    }

    pub(crate) fn writer(&self, generation: u64) -> Result<Writer<'_>> {
        let mut s = self.state.lock().unwrap();
        if s.cancelled {
            return Err(Error::Cancelled);
        }
        if s.frozen || generation != s.generation {
            return Err(Error::Stale);
        }
        s.writers += 1;
        Ok(Writer(self))
    }

    pub(crate) fn delivery_read(
        &self,
        session: &Session,
        j: Job,
        stop: &dyn Fn(bool) -> bool,
    ) -> Result<(Vec<u8>, Permit<'_>)> {
        let mut permit = self.enter_until(j, true, Some(stop))?;
        let data = session.read_measured(
            j.offset..j.offset + j.len,
            None,
            false,
            None,
            &mut permit.sample,
        )?;
        self.state.lock().unwrap().stats.bytes[j.class as usize] += j.len;
        Ok((data, permit))
    }

    fn enter(&self, j: Job, writing: bool) -> Result<Permit<'_>> {
        self.enter_until(j, writing, None)
    }

    pub(crate) fn route_parallel(&self) -> usize {
        usize::try_from(self.parallel).unwrap_or(usize::MAX)
    }
    pub(crate) fn route_budget(&self) -> u64 {
        self.budget
    }
    pub(crate) fn route_permit(&self, job: Job, stop: &dyn Fn(bool) -> bool) -> Result<Permit<'_>> {
        self.enter_bounded(job, true, Some(stop), self.budget)
    }
    fn enter_until(
        &self,
        j: Job,
        writing: bool,
        stop: Option<&dyn Fn(bool) -> bool>,
    ) -> Result<Permit<'_>> {
        self.enter_bounded(j, writing, stop, 1 << 20)
    }
    fn enter_bounded(
        &self,
        j: Job,
        writing: bool,
        stop: Option<&dyn Fn(bool) -> bool>,
        maximum: u64,
    ) -> Result<Permit<'_>> {
        if j.class > 2 || j.len == 0 || j.len > maximum || j.offset.checked_add(j.len).is_none() {
            return Err(Error::Invalid);
        }
        if j.len > self.budget {
            return Err(Error::Limit);
        }
        let mut s = self.state.lock().unwrap();
        let ticket = (j.class, j.rank, s.next);
        s.next += 1;
        s.pending.insert(ticket);
        if j.class == 0 && !s.cancelled && (!writing || (!s.frozen && s.generation == j.generation))
        {
            s.window.urgent();
        }
        loop {
            if writing && (s.frozen || s.generation != j.generation) {
                s.pending.remove(&ticket);
                self.changed.notify_all();
                return Err(Error::Stale);
            }
            if s.cancelled || stop.is_some_and(|f| f(false)) {
                s.pending.remove(&ticket);
                self.changed.notify_all();
                return Err(Error::Cancelled);
            }
            if s.pending.first() == Some(&ticket)
                && s.active < self.parallel
                && j.len <= self.budget - s.used
                && !(j.class == 2 && (s.paused || s.background_full()))
            {
                if j.class == 2 {
                    let now = Instant::now();
                    if let Some(wait) = s.pacer.wait(self.rate, s.urgent, now) {
                        s = self
                            .changed
                            .wait_timeout(
                                s,
                                if stop.is_some() {
                                    wait.min(Duration::from_millis(10))
                                } else {
                                    wait
                                },
                            )
                            .unwrap()
                            .0;
                        continue;
                    }
                    if stop.is_some_and(|f| f(true)) {
                        s.pending.remove(&ticket);
                        self.changed.notify_all();
                        return Err(Error::Cancelled);
                    }
                    let urgent = s.urgent;
                    s.pacer.charge(self.rate, urgent, now, j.len);
                }
                s.pending.remove(&ticket);
                let permit = s.permit(self, j.len, j.class);
                self.changed.notify_all();
                return Ok(permit);
            }
            s = if stop.is_some() {
                self.changed
                    .wait_timeout(s, Duration::from_millis(10))
                    .unwrap()
                    .0
            } else {
                self.changed.wait(s).unwrap()
            };
        }
    }
    /// Opportunistic class-2 work. Never wait for a permit or bypass pending jobs.
    pub fn readahead(&self, session: &Session, token: Option<&str>) -> Result<u64> {
        let mut s = self.state.lock().unwrap();
        if s.cancelled {
            return Err(Error::Cancelled);
        }
        let now = Instant::now();
        if s.paused
            || s.active >= self.parallel
            || !s.pending.is_empty()
            || s.pacer.wait(self.rate, s.urgent, now).is_some()
        {
            return Ok(0);
        }
        let n = session.ahead_size(self.budget - s.used);
        if n == 0 {
            return Ok(0);
        }
        if s.background_full() {
            // Nonblocking callers never enter pending. Remember real unsatisfied demand once.
            s.ahead_waiting = true;
            return Ok(0);
        }
        let urgent = s.urgent;
        s.pacer.charge(self.rate, urgent, now, n);
        let mut permit = s.permit(self, n, 2);
        drop(s);
        let done = session.drive_ahead(0, n, token, &mut permit.sample)?;
        self.state.lock().unwrap().stats.bytes[2] += done;
        Ok(done)
    }
    pub fn read(&self, session: &Session, j: Job, token: Option<&str>) -> Result<Vec<u8>> {
        let mut permit = self.enter(j, false)?;
        let data = session.read_measured(
            j.offset..j.offset + j.len,
            token,
            j.class == 0,
            None,
            &mut permit.sample,
        )?;
        self.state.lock().unwrap().stats.bytes[j.class as usize] += j.len;
        Ok(data)
    }
    /// Writes only into the application's staging area. Never use a live file here.
    pub fn stage(&self, session: &Session, j: Job, token: Option<&str>, path: &Path) -> Result<()> {
        let mut permit = self.enter(j, true)?;
        let check = |s: &State| {
            if s.cancelled {
                return Err(Error::Cancelled);
            }
            if s.frozen || s.generation != j.generation {
                return Err(Error::Stale);
            }
            Ok(())
        };
        check(&self.state.lock().unwrap())?;
        let data = session.read_measured(
            j.offset..j.offset + j.len,
            token,
            false,
            None,
            &mut permit.sample,
        )?;
        {
            let mut s = self.state.lock().unwrap();
            check(&s)?;
            s.writers += 1;
        }
        let result = (|| -> Result<()> {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)?;
            f.seek(SeekFrom::Start(j.offset))?;
            f.write_all(&data)?;
            Ok(())
        })();
        let mut s = self.state.lock().unwrap();
        s.writers -= 1;
        if result.is_ok() {
            s.stats.bytes[j.class as usize] += j.len;
        }
        self.changed.notify_all();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn balance_overlapping_reads_wake_and_cancel() {
        let q = InstallQueue::new(4, 4096, 0).unwrap();
        q.set_balance(1, 20, 80).unwrap();
        let bg = Job {
            class: 2,
            offset: 0,
            len: 1024,
            generation: 0,
            rank: 0,
        };
        let urgent = Job { class: 0, ..bg };
        let first = q.enter(urgent, false).unwrap();
        let second = q.enter(urgent, false).unwrap();
        drop(q.enter(bg, false).unwrap());
        std::thread::scope(|scope| {
            let wait_pending = || {
                while q.state.lock().unwrap().pending.is_empty() {
                    std::thread::yield_now();
                }
            };
            let worker = scope.spawn(|| q.enter(bg, false));
            wait_pending();
            drop(first);
            assert_eq!(q.balance_stats().active_urgent, 1);
            drop(q.enter(Job { class: 1, ..bg }, false).unwrap());
            assert!(!worker.is_finished());
            let start = Instant::now();
            drop(second);
            // The original 1024 s wait must expire as soon as the ramp ends.
            let (send, recv) = std::sync::mpsc::channel();
            scope.spawn(move || {
                drop(worker.join().unwrap().unwrap());
                send.send(()).unwrap();
            });
            if recv.recv_timeout(Duration::from_secs(3)).is_err() {
                q.cancel();
                panic!("worker did not wake after the ramp");
            }
            assert!(start.elapsed() >= Duration::from_millis(100));
            assert_eq!(q.balance_stats().bytes_per_second, 0);
            q.set_balance(1, 5000, 1000).unwrap();
            drop(q.enter(urgent, false).unwrap());
            let blocked = scope.spawn(|| q.enter(bg, false));
            wait_pending();
            q.pause(true);
            q.set_balance(0, 0, 0).unwrap();
            assert!(!blocked.is_finished());
            q.cancel();
            assert!(matches!(blocked.join().unwrap(), Err(Error::Cancelled)));
        });
    }
    #[test]
    fn urgent_cuts_window_without_cancelling_existing_work() {
        assert!(matches!(
            InstallQueue::new_adaptive(3, 64, 0, 4),
            Err(Error::Invalid)
        ));
        let q = InstallQueue::new_adaptive(3, 64, 0, 1).unwrap();
        let j = Job {
            class: 2,
            rank: 0,
            offset: 0,
            len: 16,
            generation: 0,
        };
        q.state.lock().unwrap().window.stats.limit = 3;
        let a = q.enter(j, false).unwrap();
        let b = q.enter(j, false).unwrap();
        let c = q.enter(j, false).unwrap();
        std::thread::scope(|scope| {
            let urgent = scope.spawn(|| q.enter(Job { class: 0, ..j }, false).unwrap());
            while q.state.lock().unwrap().pending.is_empty() {
                std::thread::yield_now();
            }
            let stats = q.adaptive_stats();
            assert_eq!(
                (stats.limit, stats.urgent_cuts, stats.active_background),
                (1, 1, 3)
            );
            drop(a);
            let urgent = urgent.join().unwrap();
            let background = scope.spawn(|| q.enter(j, false));
            while q.state.lock().unwrap().pending.is_empty() {
                std::thread::yield_now();
            }
            drop((urgent, b));
            let launch = q.enter(Job { class: 1, ..j }, false).unwrap();
            assert!(!background.is_finished());
            drop((launch, c));
            drop(background.join().unwrap().unwrap());
        });
        assert_eq!(q.adaptive_stats().active_background, 0);
    }
    #[test]
    fn pause_epoch_and_admission() {
        let q = InstallQueue::new(2, 32, 0).unwrap();
        let j = Job {
            offset: 0,
            len: 16,
            generation: 0,
            class: 2,
            rank: 0,
        };
        assert!(matches!(
            q.enter(Job { len: 33, ..j }, false),
            Err(Error::Limit)
        ));
        q.pause(true);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| q.enter(j, false));
            while q.state.lock().unwrap().pending.is_empty() {
                std::thread::yield_now();
            }
            let urgent = q.enter(Job { class: 0, ..j }, false).unwrap();
            let launch = q.enter(Job { class: 1, ..j }, false).unwrap();
            assert_eq!(q.stats().peak_bytes, 32);
            assert_eq!(q.stats().peak_jobs, 2);
            q.freeze();
            assert!(matches!(q.enter(j, true), Err(Error::Stale)));
            q.resume(1).unwrap();
            drop((urgent, launch));
            assert!(!waiting.is_finished());
            q.cancel();
            assert!(matches!(waiting.join().unwrap(), Err(Error::Cancelled)));
        });
    }
}
