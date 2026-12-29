// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{BLOCK, Error, G, Result, Session};

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct RangeStats {
    pub limit_bytes: u64,
    pub ahead_limit_bytes: u64,
    pub latency_us: u64,
    pub bytes_per_second: u64,
    pub samples: u64,
    pub increases: u64,
    pub decreases: u64,
    pub waste_cuts: u64,
}

#[derive(Default)]
pub(super) struct Sizing {
    maximum: u64,
    target_us: u64,
    pub serial: u64,
    stats: RangeStats,
    ahead_cap: u64,
    credit: u64,
}
impl Sizing {
    pub fn seed(&mut self, limit: u64, latency: u64, rate: u64) -> bool {
        if !self.enabled() || self.stats.samples != 0 || rate == 0 {
            return false;
        }
        let target = (rate.saturating_mul(self.target_us) / 1_000_000 / G * G).max(G);
        self.stats.limit_bytes = limit.min(target).min(self.maximum);
        self.stats.latency_us = latency;
        self.stats.bytes_per_second = rate;
        true
    }
    pub fn enabled(&self) -> bool {
        self.maximum != 0
    }
    pub fn limit(&self) -> u64 {
        if self.enabled() {
            self.stats.limit_bytes
        } else {
            BLOCK
        }
    }
    pub fn ahead_limit(&self) -> u64 {
        if self.enabled() {
            self.limit().min(self.ahead_cap)
        } else {
            BLOCK
        }
    }
    pub fn feedback(&mut self, used: u64, wasted: u64) {
        if !self.enabled() {
            return;
        }
        if wasted > 0 {
            self.ahead_cap = (self.ahead_limit() / 2 / G * G).max(G);
            self.credit = 0;
            self.stats.waste_cuts += 1;
        } else if self.ahead_cap < self.maximum {
            self.credit += used;
            if self.credit >= 2 * self.ahead_cap {
                self.ahead_cap = (self.ahead_cap * 2).min(self.maximum);
                self.credit = 0;
            }
        }
    }
    pub fn observe(&mut self, n: u64, latency_us: u64, body_us: u64) {
        if !self.enabled() || n < G {
            return;
        }
        let rate = n.saturating_mul(1_000_000) / body_us.max(1);
        let s = &mut self.stats;
        let cold = s.samples == 0 && s.bytes_per_second == 0;
        let smooth = |old: u64, value: u64| {
            if cold {
                value
            } else {
                (old.saturating_mul(3).saturating_add(value)) / 4
            }
        };
        s.latency_us = smooth(s.latency_us, latency_us);
        s.bytes_per_second = smooth(s.bytes_per_second, rate);
        s.samples += 1;
        // Aim to spend four times the first-byte delay on payload, up to the
        // application's service-time target. Limit each adjustment to 2x.
        let us = s
            .latency_us
            .saturating_mul(4)
            .max(10_000)
            .min(self.target_us);
        let bytes = (s.bytes_per_second.saturating_mul(us) / 1_000_000).min(self.maximum);
        let old = s.limit_bytes;
        s.limit_bytes =
            (bytes / G * G).clamp((old / 2 / G * G).max(G), (old * 2).min(self.maximum));
        s.increases += u64::from(s.limit_bytes > old);
        s.decreases += u64::from(s.limit_bytes < old);
    }
}
impl Session {
    /// Configure an aligned ceiling and target payload duration. (0,0) disables.
    pub fn set_adaptive_ranges(&self, maximum: u64, target_ms: u32) -> Result<()> {
        if maximum > BLOCK || maximum % G != 0 || (maximum == 0) != (target_ms == 0) {
            return Err(Error::Invalid);
        }
        let mut s = self.state.lock().unwrap();
        s.sizing = Sizing {
            maximum,
            target_us: u64::from(target_ms) * 1000,
            serial: s.sizing.serial.wrapping_add(1),
            stats: RangeStats {
                limit_bytes: maximum.min(4 * G),
                ..Default::default()
            },
            ahead_cap: maximum,
            ..Default::default()
        };
        self.changed.notify_all();
        Ok(())
    }
    pub fn range_stats(&self) -> RangeStats {
        let s = self.state.lock().unwrap();
        let mut stats = s.sizing.stats;
        if s.sizing.enabled() {
            stats.ahead_limit_bytes = s.sizing.ahead_limit();
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizing_link_and_waste() {
        let mut s = Sizing {
            maximum: BLOCK,
            target_us: 80_000,
            ahead_cap: BLOCK,
            stats: RangeStats {
                limit_bytes: 4 * G,
                ..Default::default()
            },
            ..Default::default()
        };
        s.observe(4 * G, 20_000, 4_000);
        assert_eq!(s.limit(), 8 * G);
        s.feedback(0, G);
        assert_eq!(s.ahead_limit(), 4 * G);
        assert_eq!(s.limit(), 8 * G);
        s.feedback(8 * G, 0);
        assert_eq!(s.ahead_limit(), 8 * G);
        for _ in 0..40 {
            s.observe(G, 1_000, 100_000);
        }
        assert_eq!(s.limit(), G);
        assert_eq!(s.stats.waste_cuts, 1);
        assert!(s.stats.decreases > 0);
        let samples = s.stats.samples;
        s.observe(731, 1, 1);
        assert_eq!(s.stats.samples, samples);
    }
}
