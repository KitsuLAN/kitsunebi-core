// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blocking admission across sessions. Call from application worker threads.
use crate::{Error, Result, Session};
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
    used: u64,
    stats: QueueStats,
    paused: bool,
    frozen: bool,
    cancelled: bool,
    writers: u64,
    generation: u64,
    ready: Option<Instant>,
}
pub struct InstallQueue {
    parallel: u64,
    budget: u64,
    rate: u64,
    state: Mutex<State>,
    changed: Condvar,
}
struct Permit<'a>(&'a InstallQueue, u64);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap();
        s.active -= 1;
        s.used -= self.1;
        self.0.changed.notify_all();
    }
}
impl InstallQueue {
    pub fn new(parallel: u64, budget: u64, rate: u64) -> Result<Self> {
        if parallel == 0 || budget == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            parallel,
            budget,
            rate,
            state: Mutex::default(),
            changed: Condvar::new(),
        })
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
    fn enter(&self, j: Job, writing: bool) -> Result<Permit<'_>> {
        if j.class > 2 || j.len == 0 || j.len > 1 << 20 || j.offset.checked_add(j.len).is_none() {
            return Err(Error::Invalid);
        }
        if j.len > self.budget {
            return Err(Error::Limit);
        }
        let mut s = self.state.lock().unwrap();
        let ticket = (j.class, j.rank, s.next);
        s.next += 1;
        s.pending.insert(ticket);
        loop {
            if writing && (s.frozen || s.generation != j.generation) {
                s.pending.remove(&ticket);
                self.changed.notify_all();
                return Err(Error::Stale);
            }
            if s.cancelled {
                s.pending.remove(&ticket);
                return Err(Error::Cancelled);
            }
            if s.pending.first() == Some(&ticket)
                && s.active < self.parallel
                && j.len <= self.budget - s.used
                && !(j.class == 2 && s.paused)
            {
                if j.class == 2 && self.rate > 0 {
                    let now = Instant::now();
                    if let Some(t) = s.ready.filter(|t| *t > now) {
                        s = self.changed.wait_timeout(s, t - now).unwrap().0;
                        continue;
                    }
                    s.ready = Some(now + Duration::from_secs_f64(j.len as f64 / self.rate as f64));
                }
                s.pending.remove(&ticket);
                s.active += 1;
                s.used += j.len;
                s.stats.peak_bytes = s.stats.peak_bytes.max(s.used);
                s.stats.peak_jobs = s.stats.peak_jobs.max(s.active);
                s.stats.calls[j.class as usize] += 1;
                self.changed.notify_all();
                return Ok(Permit(self, j.len));
            }
            s = self.changed.wait(s).unwrap();
        }
    }
    pub fn read(&self, session: &Session, j: Job, token: Option<&str>) -> Result<Vec<u8>> {
        let _permit = self.enter(j, false)?;
        let data = session.read_checked(j.offset..j.offset + j.len, token, j.class == 0, None)?;
        self.state.lock().unwrap().stats.bytes[j.class as usize] += j.len;
        Ok(data)
    }
    /// Writes only into the application's staging area. Never use a live file here.
    pub fn stage(&self, session: &Session, j: Job, token: Option<&str>, path: &Path) -> Result<()> {
        let _permit = self.enter(j, true)?;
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
        let data = session.read_checked(j.offset..j.offset + j.len, token, false, None)?;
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
