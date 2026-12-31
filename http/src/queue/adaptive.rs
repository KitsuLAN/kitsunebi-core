// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Error, Instant, Result};

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct AdaptiveStats {
    pub minimum: u64,
    pub limit: u64,
    pub active_background: u64,
    pub samples: u64,
    pub increases: u64,
    pub slowdowns: u64,
    pub errors: u64,
    pub urgent_cuts: u64,
}

/// Record only verified GETs made by this job, never concurrent Session traffic.
#[derive(Default)]
pub(crate) struct Sample {
    pub(crate) background: bool,
    pub(super) epoch: Option<u64>,
    bytes: u64,
    micros: u64,
    failed: bool,
}
impl Sample {
    pub(crate) fn measure(&mut self, bytes: u64, fetch: impl FnOnce() -> Result<()>) -> Result<()> {
        if self.epoch.is_none() {
            return fetch();
        }
        let start = Instant::now();
        let result = fetch();
        match &result {
            Ok(()) if bytes > 0 => {
                self.bytes += bytes;
                self.micros += start.elapsed().as_micros().max(1) as u64;
            }
            Err(Error::Transport | Error::Integrity | Error::Status(408 | 429 | 500..=599)) => {
                self.failed = true
            }
            Err(_) => self.epoch = None,
            _ => (),
        }
        result
    }
}

#[derive(Default)]
pub(super) struct Window {
    pub stats: AdaptiveStats,
    pub epoch: u64,
    // Separate service times for one Bao group, two, four, ... up to a MiB.
    baseline: [u64; 8],
    good: u64,
    slow: u64,
}

impl Window {
    fn reset(&mut self, limit: u64) {
        self.stats.limit = limit;
        self.epoch += 1;
        self.good = 0;
        self.slow = 0;
    }
    pub fn urgent(&mut self) {
        if self.stats.minimum == 0 {
            return;
        }
        if self.stats.limit > self.stats.minimum {
            self.stats.urgent_cuts += 1;
        }
        self.reset(self.stats.minimum);
    }
    pub fn observe(&mut self, s: &Sample, max: u64, saturated: bool) {
        if s.epoch != Some(self.epoch) {
            return;
        }
        let limit = self.stats.limit;
        let reduced = (limit / 2).max(self.stats.minimum);
        if s.failed {
            self.stats.errors += 1;
            self.reset(reduced);
            return;
        }
        if s.bytes == 0 {
            return;
        }
        self.stats.samples += 1;
        let bucket = s.bytes.div_ceil(16384).next_power_of_two().ilog2() as usize;
        let base = &mut self.baseline[bucket.min(7)];
        // Learn sustained changes slowly, including after a cut to the floor.
        let slow = *base > 0 && s.micros > base.saturating_mul(2).saturating_add(5_000);
        *base = if *base == 0 {
            s.micros
        } else {
            base.saturating_mul(7).saturating_add(s.micros) / 8
        };
        if slow {
            self.good = 0;
            self.slow += 1;
            if self.slow >= 2 {
                self.stats.slowdowns += 1;
                self.reset(reduced);
            }
        } else {
            self.slow = 0;
            if saturated && limit < max {
                self.good += 1;
                if self.good >= limit.saturating_mul(2) {
                    self.stats.increases += 1;
                    self.reset(limit + 1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn growth_latency_error_and_stale_samples() {
        let mut w = Window::default();
        w.stats.minimum = 1;
        w.stats.limit = 1;
        let mut s = Sample {
            background: true,
            epoch: Some(0),
            bytes: 16384,
            micros: 10_000,
            failed: false,
        };
        for _ in 0..5 {
            w.observe(&s, 4, false);
        }
        assert_eq!(w.stats.limit, 1);
        for n in 1..4 {
            s.epoch = Some(w.epoch);
            for _ in 0..2 * n {
                w.observe(&s, 4, true);
            }
            assert_eq!(w.stats.limit, n + 1);
        }
        s.epoch = Some(w.epoch);
        s.micros = 45_000;
        w.observe(&s, 4, true);
        assert_eq!(w.stats.limit, 4);
        w.observe(&s, 4, true);
        assert_eq!((w.stats.limit, w.stats.slowdowns), (2, 1));
        s.failed = true;
        w.observe(&s, 4, true);
        assert_eq!(w.stats.limit, 2);
        s.epoch = Some(w.epoch);
        w.observe(&s, 4, true);
        assert_eq!((w.stats.limit, w.stats.errors), (1, 1));
    }
}
