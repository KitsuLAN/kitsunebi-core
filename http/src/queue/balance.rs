// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Duration, Error, Instant, Result};

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct BalanceStats {
    /// 0 disabled, 1 idle, 2 interactive or holding, 3 recovering.
    pub phase: u64,
    pub bytes_per_second: u64,
    pub active_urgent: u64,
    pub limited_jobs: u64,
    pub limited_bytes: u64,
}

#[derive(Default)]
pub(super) struct Pacer {
    interactive: u64,
    hold: Duration,
    ramp: Duration,
    quiet: Option<Instant>,
    last: Option<(Instant, u64)>,
    jobs: u64,
    bytes: u64,
}

const STEPS: u64 = 16;

impl Pacer {
    pub fn configure(
        &mut self,
        base: u64,
        interactive: u64,
        hold_ms: u32,
        ramp_ms: u32,
    ) -> Result<()> {
        if (interactive == 0 && (hold_ms != 0 || ramp_ms != 0))
            || (interactive != 0 && (ramp_ms == 0 || (base != 0 && interactive > base)))
        {
            return Err(Error::Invalid);
        }
        self.interactive = interactive;
        self.hold = Duration::from_millis(hold_ms.into());
        self.ramp = Duration::from_millis(ramp_ms.into());
        if interactive == 0 {
            self.quiet = None;
            if base == 0 {
                self.last = None;
            }
        }
        Ok(())
    }

    pub fn quiet_since(&mut self, now: Instant) {
        if self.interactive != 0 {
            self.quiet = Some(now);
        }
    }

    // Interpolate time per byte so the idle endpoint can be unlimited.
    // Return the next transition as well, so even a very low temporary
    // rate cannot leave a waiter asleep after recovery.
    fn policy(&self, base: u64, urgent: u64, now: Instant) -> (u64, u64, Option<Instant>) {
        if self.interactive == 0 {
            return (0, base, None);
        }
        if urgent != 0 {
            return (2, self.interactive, None);
        }
        let Some(end) = self.quiet.map(|t| t + self.hold) else {
            return (1, base, None);
        };
        if now < end {
            return (2, self.interactive, Some(end));
        }
        let elapsed = now - end;
        if elapsed >= self.ramp {
            return (1, base, None);
        }
        let step = (elapsed.as_nanos() * u128::from(STEPS) / self.ramp.as_nanos()) as u64;
        let next = end + Duration::from_nanos(self.ramp.as_nanos() as u64 / STEPS * (step + 1));
        let rate = if base == 0 {
            (u128::from(self.interactive) * u128::from(STEPS) / u128::from(STEPS - step))
                .min(u128::from(u64::MAX)) as u64
        } else {
            let fraction = step as f64 / STEPS as f64;
            ((1.0 / ((1.0 - fraction) / self.interactive as f64 + fraction / base as f64)) as u64)
                .clamp(self.interactive, base)
        };
        (3, rate, Some(next))
    }

    pub fn stats(&self, base: u64, urgent: u64, now: Instant) -> BalanceStats {
        let (phase, bytes_per_second, _) = self.policy(base, urgent, now);
        BalanceStats {
            phase,
            bytes_per_second,
            active_urgent: urgent,
            limited_jobs: self.jobs,
            limited_bytes: self.bytes,
        }
    }

    pub fn wait(&self, base: u64, urgent: u64, now: Instant) -> Option<Duration> {
        let (last, n) = self.last?;
        let (_, rate, next) = self.policy(base, urgent, now);
        if rate == 0 {
            return None;
        }
        let due = last + Duration::from_secs_f64(n as f64 / rate as f64);
        if due <= now {
            return None;
        }
        Some(next.map_or(due, |t| t.min(due)) - now)
    }

    pub fn charge(&mut self, base: u64, urgent: u64, now: Instant, n: u64) {
        if base != 0 || self.interactive != 0 {
            self.last = Some((now, n));
        }
        if self.policy(base, urgent, now).1 != base {
            self.jobs += 1;
            self.bytes += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn balance_curve_and_reactivation() {
        let mut p = Pacer::default();
        let start = Instant::now();
        for (rate, hold, ramp) in [(0, 1, 1), (1025, 0, 1), (128, 10, 0)] {
            assert!(matches!(
                p.configure(1024, rate, hold, ramp),
                Err(Error::Invalid)
            ));
        }
        p.configure(1024, 128, 100, 160).unwrap();
        assert_eq!(p.stats(1024, 0, start).phase, 1);
        p.quiet_since(start);
        let mut prev = 128;
        for ms in 0..=260 {
            let now = start + Duration::from_millis(ms);
            let report = p.stats(1024, 0, now);
            assert_eq!(
                report.phase,
                match ms {
                    0..=99 => 2,
                    100..=259 => 3,
                    _ => 1,
                }
            );
            assert!((prev..=1024).contains(&report.bytes_per_second));
            prev = report.bytes_per_second;
        }
        assert_eq!(prev, 1024);
        let later = start + Duration::from_millis(220);
        assert_eq!(p.stats(1024, 2, later).bytes_per_second, 128);
        p.quiet_since(later);
        assert_eq!(p.stats(1024, 0, later + Duration::from_millis(50)).phase, 2);
        p.charge(1024, 0, later, 1024);
        p.configure(1024, 0, 0, 0).unwrap();
        assert_eq!(p.wait(1024, 0, later), Some(Duration::from_secs(1)));
    }
    #[test]
    fn balance_unlimited_restores_without_debt() {
        let mut p = Pacer::default();
        let now = Instant::now();
        p.configure(0, 1, 20, 160).unwrap();
        p.charge(0, 1, now, 1 << 20);
        p.quiet_since(now);
        assert_eq!(p.wait(0, 0, now), Some(Duration::from_millis(20)));
        let half = now + Duration::from_millis(100);
        assert_eq!(p.stats(0, 0, half).bytes_per_second, 2);
        assert_eq!(p.wait(0, 0, half), Some(Duration::from_millis(10)));
        assert_eq!(p.wait(0, 0, now + Duration::from_millis(180)), None);
    }
}
