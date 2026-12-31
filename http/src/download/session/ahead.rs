// SPDX-License-Identifier: AGPL-3.0-or-later
//! Demand-driven sequential readahead, serviced by application workers.
use super::*;
use std::time::Duration;

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct ReadaheadStats {
    pub window_bytes: u64,
    pub remaining_bytes: u64,
    pub requests: u64,
    pub requested_bytes: u64,
    pub verified_bytes: u64,
    pub used_bytes: u64,
    pub evicted_bytes: u64,
    pub resets: u64,
    pub errors: u64,
}

#[derive(Default)]
pub(super) struct Ahead {
    cap: u64,
    serial: u64,
    generation: u64,
    last: u64,
    streak: u64,
    sequential: u64,
    credit: u64,
    frontier: u64,
    fetching: bool,
    pending: HashMap<u64, u64>,
    stats: ReadaheadStats,
}
impl Ahead {
    pub(super) fn enabled(&self) -> bool {
        self.cap != 0
    }
    pub(super) fn reset(&mut self) {
        if self.streak >= 3 {
            self.stats.resets += 1;
        }
        self.generation = self.generation.wrapping_add(1);
        self.streak = 0;
        self.sequential = 0;
        self.credit = 0;
        self.frontier = 0;
        self.stats.window_bytes = 0;
    }
    pub(super) fn needs_proof(&self, at: u64) -> bool {
        self.fetching || self.pending.contains_key(&at)
    }
    pub(super) fn observe(&mut self, r: &Range<u64>, paused: bool) -> u64 {
        if !self.enabled() {
            return 0;
        }
        let mut used = 0;
        for at in (r.start / G * G..r.end).step_by(G as usize) {
            if let Some(len) = self.pending.remove(&at) {
                used += len;
            }
        }
        self.stats.used_bytes += used;
        if paused {
            return used;
        }
        let contiguous = self.streak > 0 && self.last == r.start;
        if !contiguous {
            self.reset();
        }
        self.generation = self.generation.wrapping_add(1);
        self.last = r.end;
        self.streak += 1;
        self.sequential += r.end - r.start;
        if contiguous && self.stats.window_bytes > 0 {
            self.credit += used;
        }
        if self.streak >= 3 && self.sequential >= G {
            let w = &mut self.stats.window_bytes;
            if *w == 0 {
                *w = G;
            } else if self.credit >= *w {
                self.credit = 0;
                *w = (*w * 2).min(self.cap);
            }
        }
        used
    }
    pub(super) fn verified(&mut self, at: u64, n: u64) {
        if self.fetching {
            self.stats.verified_bytes += n;
            self.pending.insert(at, n);
        }
    }
    pub(super) fn evicted(&mut self, at: u64) -> u64 {
        if let Some(n) = self.pending.remove(&at) {
            self.stats.evicted_bytes += n;
            return n;
        }
        0
    }
    fn next(&self, size: u64, cap: u64, ceiling: u64) -> Option<Range<u64>> {
        let window = self.stats.window_bytes.min(ceiling);
        if window == 0 {
            return None;
        }
        let consumed = self.last.div_ceil(G) * G;
        let start = consumed.max(self.frontier);
        if start - consumed > window / 2 || start >= size {
            return None;
        }
        let limit = (consumed + window)
            .min(start + cap.min(self.stats.remaining_bytes))
            .min(size);
        let end = if limit == size { size } else { limit / G * G };
        (start < end).then_some(start..end)
    }
}
impl Session {
    /// Enable with a whole-group window up to 1 MiB. (0,0) disables and wakes waiters.
    pub fn set_readahead(&self, max_window: u64, budget: u64) -> Result<()> {
        if max_window > BLOCK || max_window % G != 0 || (max_window == 0) != (budget == 0) {
            return Err(Error::Invalid);
        }
        let mut s = self.state.lock().unwrap();
        s.ahead = Ahead {
            cap: max_window,
            serial: s.ahead.serial.wrapping_add(1),
            stats: ReadaheadStats {
                remaining_bytes: budget,
                ..Default::default()
            },
            ..Default::default()
        };
        self.changed.notify_all();
        Ok(())
    }
    pub fn readahead_stats(&self) -> ReadaheadStats {
        self.state.lock().unwrap().ahead.stats
    }

    /// Wait at most wait_ms for an idle lane and perform one bounded step.
    /// Returns the number of groups' bytes processed, including local hits.
    pub fn readahead(&self, wait_ms: u32, token: Option<&str>) -> Result<u64> {
        self.drive_ahead(wait_ms, BLOCK, token, &mut Sample::default())
    }
    pub(crate) fn ahead_size(&self, cap: u64) -> u64 {
        let s = self.state.lock().unwrap();
        if s.busy || s.paused || s.stats.active_reads != 0 {
            return 0;
        }
        s.ahead
            .next(self.size, cap, s.sizing.ahead_limit())
            .map_or(0, |r| r.end - r.start)
    }
    pub(crate) fn drive_ahead(
        &self,
        wait_ms: u32,
        cap: u64,
        token: Option<&str>,
        sample: &mut Sample,
    ) -> Result<u64> {
        self.authorize(token)?;
        let mut s = self.state.lock().unwrap();
        let serial = s.ahead.serial;
        let start = Instant::now();
        let timeout = Duration::from_millis(wait_ms as u64);
        let range = loop {
            if s.ahead.serial != serial || !s.ahead.enabled() || s.ahead.stats.remaining_bytes == 0
            {
                return Ok(0);
            }
            if !s.busy && !s.paused && s.stats.active_reads == 0 {
                if let Some(r) = s.ahead.next(self.size, cap, s.sizing.ahead_limit()) {
                    break r;
                }
            }
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(0);
            }
            s = self.changed.wait_timeout(s, left).unwrap().0;
        };
        s.busy = true;
        let generation = s.ahead.generation;
        drop(s);
        let _lane = sparse::Lane(self);
        let current = |s: &State| {
            s.ahead.serial == serial
                && s.ahead.generation == generation
                && !s.paused
                && s.stats.active_reads == 0
        };
        let result = (|| {
            if self.private {
                self.check_proof(&self.path, self.root, self.size, token)?;
                for old in &self.sources {
                    old.check_access(self, token)?;
                }
            }
            let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
            let wanted = [scan::Extent {
                offset: range.start,
                len: range.end - range.start,
                status: 0,
            }];
            let mut missing = None;
            let mut end = range.end;
            for at in (range.start..range.end).step_by(G as usize) {
                if !current(&self.state.lock().unwrap()) {
                    return Ok(0);
                }
                if self.cached(at, &mut file)? || self.reuse(at, token, &mut file, &wanted)? {
                    if missing.is_some() {
                        end = at;
                        break;
                    }
                } else {
                    missing.get_or_insert(at);
                }
            }
            if let Some(at) = missing {
                let mut s = self.state.lock().unwrap();
                if !current(&s) {
                    return Ok(0);
                }
                s.ahead.fetching = true;
                let stats = &mut s.ahead.stats;
                stats.remaining_bytes -= end - at;
                stats.requests += 1;
                stats.requested_bytes += end - at;
                drop(s);
                sample.measure(end - at, || {
                    self.fetch_range(
                        at..end,
                        token,
                        false,
                        true,
                        &mut file,
                        crate::MirrorClass::Background,
                    )
                })?;
            }
            Ok(end - range.start)
        })();
        let mut s = self.state.lock().unwrap();
        if s.ahead.serial == serial {
            s.ahead.fetching = false;
            if result.is_err() {
                s.ahead.stats.errors += 1;
            }
            if s.ahead.generation == generation {
                match result {
                    Ok(n) if n > 0 => s.ahead.frontier = range.start + n,
                    Err(_) => s.ahead.reset(),
                    _ => (),
                }
            }
        }
        result
    }
}
