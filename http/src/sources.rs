// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result};
use std::{
    io::Read,
    ops::Range,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct MirrorStats {
    pub requests: u64,
    pub successes: u64,
    pub failures: u64,
    pub verified_bytes: u64,
    pub header_us: u64,
    pub bytes_per_second: u64,
    pub active: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Recovery {
    attempts: u32,
    budget: Duration,
}

#[derive(Default)]
struct Node {
    stats: MirrorStats,
    last: Option<Instant>,
    retry: Option<Instant>,
    streak: u32,
    missing: Option<(String, Instant)>,
}

impl Node {
    fn cost(&self, bytes: u64, now: Instant) -> u64 {
        let s = self.stats;
        if s.active == 0
            && (s.bytes_per_second == 0
                || self
                    .last
                    .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(30)))
        {
            return 0;
        }
        let transfer = bytes.saturating_mul(1_000_000) / s.bytes_per_second.max(1);
        (1 + s.header_us + transfer).saturating_mul(1 + s.active)
    }
    fn timeout(&self, bytes: u64, remaining: Duration) -> Duration {
        let estimate = if let Some(transfer) = bytes
            .saturating_mul(1_000_000)
            .checked_div(self.stats.bytes_per_second)
        {
            Duration::from_micros(self.stats.header_us.saturating_add(transfer))
                .saturating_mul(4)
                .max(Duration::from_secs(1))
        } else {
            Duration::from_secs(5)
        };
        estimate
            .saturating_mul(1 << self.streak)
            .min(Duration::from_secs(30))
            .min(remaining)
    }

    fn finish(&mut self, start: Instant, headers: Instant, bytes: u64, error: Option<&Error>) {
        let s = &mut self.stats;
        s.active -= 1;
        s.verified_bytes += bytes;
        if let Some(e) = error {
            s.failures += 1;
            if matches!(
                e,
                Error::Transport | Error::Integrity | Error::Status(408 | 429 | 500..=599)
            ) {
                self.streak = (self.streak + 1).min(6);
                let seconds = if matches!(e, Error::Integrity) {
                    60
                } else {
                    1 << (self.streak - 1)
                };
                self.retry = Some(Instant::now() + Duration::from_secs(seconds));
            }
            return;
        }
        self.streak = 0;
        self.retry = None;
        s.successes += 1;
        let smooth = |old: u64, value: u64| {
            if old == 0 {
                value
            } else {
                (3 * old + value) / 4
            }
        };
        s.header_us = smooth(
            s.header_us,
            headers.duration_since(start).as_micros().max(1) as u64,
        );
        if bytes > 0 {
            let us = headers.elapsed().as_micros().max(1);
            s.bytes_per_second = smooth(
                s.bytes_per_second,
                (bytes as u128 * 1_000_000 / us).max(1) as u64,
            );
        }
    }
}

pub(crate) struct Pool {
    clients: Vec<Client>,
    nodes: Mutex<Vec<Node>>,
}

impl Client {
    /// New independent routing history for public Session ranges. Primary first.
    pub fn with_mirrors(&self, mirrors: &[&str]) -> Result<Self> {
        if mirrors.len() > 7 {
            return Err(Error::Invalid);
        }
        let mut client = self.clone();
        client.pool = None;
        let mut clients = vec![client.clone()];
        for url in mirrors {
            let mirror = self.mirror_client(url)?;
            if clients.iter().any(|c| c.base == mirror.base) {
                return Err(Error::Invalid);
            }
            clients.push(mirror);
        }
        let nodes = Mutex::new((0..clients.len()).map(|_| Node::default()).collect());
        client.pool = Some(Arc::new(Pool { clients, nodes }));
        Ok(client)
    }
    /// Bound public Session range requests, including the first attempt and backoff.
    pub fn with_recovery(&self, attempts: u32, budget_ms: u32) -> Result<Self> {
        if !(1..=16).contains(&attempts) || !(1..=120_000).contains(&budget_ms) {
            return Err(Error::Invalid);
        }
        let mut client = if self.pool.is_some() {
            self.clone()
        } else {
            self.with_mirrors(&[])?
        };
        client.recovery = Some(Recovery {
            attempts,
            budget: Duration::from_millis(budget_ms.into()),
        });
        Ok(client)
    }

    pub fn source_stats(&self) -> Vec<MirrorStats> {
        self.pool
            .as_ref()
            .map(|p| p.nodes.lock().unwrap().iter().map(|n| n.stats).collect())
            .unwrap_or_default()
    }
}

struct TrackedBody<R> {
    inner: R,
    eof: bool,
}
impl<R: Read> Read for TrackedBody<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.eof = n == 0 && !buf.is_empty();
        Ok(n)
    }
}

impl Pool {
    pub(crate) fn endpoints(&self) -> impl Iterator<Item = &str> {
        self.clients.iter().map(|c| c.base.as_str())
    }
    pub(crate) fn seed_sources(&self, hints: &[(u64, u64)]) -> bool {
        let mut nodes = self.nodes.lock().unwrap();
        if nodes.len() != hints.len() || nodes.iter().any(|n| n.stats.requests != 0) {
            return false;
        }
        let mut applied = false;
        for (node, &(latency, rate)) in nodes.iter_mut().zip(hints) {
            if rate != 0 {
                node.stats.header_us = latency;
                node.stats.bytes_per_second = rate;
                node.last = Some(Instant::now());
                applied = true;
            }
        }
        applied
    }

    pub(crate) fn fetch(
        &self,
        path: &str,
        range: Range<u64>,
        once: bool,
        recovery: Option<Recovery>,
        mut receive: impl FnMut(&mut dyn Read, &mut u64, Instant) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = range.start;
        let mut excluded = 0u8;
        let mut last = None;
        let deadline = recovery.map(|r| Instant::now() + r.budget);
        let limit = if once {
            1
        } else {
            recovery.map_or(self.clients.len() as u32, |r| r.attempts)
        };
        let mut attempts = 0;
        loop {
            let (i, timeout) = {
                let mut nodes = self.nodes.lock().unwrap();
                let now = Instant::now();
                if attempts >= limit || deadline.is_some_and(|d| now >= d) {
                    return Err(last.unwrap_or(Error::Transport));
                }
                let best = nodes
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| excluded & (1 << i) == 0)
                    .min_by_key(|(_, n)| {
                        let wait = n.retry.filter(|t| *t > now);
                        let missing = n
                            .missing
                            .as_ref()
                            .is_some_and(|(key, until)| key == path && now < *until);
                        (wait, missing, n.cost(range.end - cursor, now))
                    });
                let Some((i, node)) = best else {
                    return Err(last.unwrap_or(Error::Transport));
                };
                if attempts > 0 {
                    if let Some(until) = node.retry.filter(|t| *t > now) {
                        if deadline.is_none_or(|d| until >= d) {
                            return Err(last.unwrap_or(Error::Transport));
                        }
                        // Re-evaluate the shared source history after sleeping, without holding the lock.
                        drop(nodes);
                        std::thread::sleep(until.duration_since(now));
                        continue;
                    }
                }
                let timeout = deadline.map(|d| {
                    let mut remaining = d.duration_since(now);
                    // Leave a second available source time to serve a stalled request.
                    if attempts + 1 < limit
                        && nodes.iter().enumerate().any(|(j, n)| {
                            j != i && excluded & (1 << j) == 0 && n.retry.is_none_or(|t| t <= now)
                        })
                    {
                        remaining = (remaining / 2).max(Duration::from_nanos(1));
                    }
                    node.timeout(range.end - cursor, remaining)
                });
                nodes[i].last = Some(now);
                nodes[i].stats.requests += 1;
                nodes[i].stats.active += 1;
                (i, timeout)
            };
            attempts += 1;
            let start = Instant::now();
            let at = cursor;
            let header = (range.end > 0).then(|| format!("bytes={at}-{}", range.end - 1));
            let response = self.clients[i].open_get_timed(path, None, header.as_deref(), timeout);
            let headers = Instant::now();
            let result = response.and_then(|mut r| {
                let mut body = TrackedBody {
                    inner: r.body_mut().as_reader(),
                    eof: false,
                };
                match receive(&mut body, &mut cursor, start) {
                    // A clean but premature EOF is distinct from a failed Bao proof.
                    Err(Error::Integrity) if recovery.is_some() && body.eof => {
                        Err(Error::Transport)
                    }
                    result => result,
                }
            });
            if recovery.is_none()
                || !matches!(
                    result,
                    Err(Error::Transport | Error::Status(408 | 429 | 500..=599))
                )
            {
                excluded |= 1 << i;
            }
            {
                let mut nodes = self.nodes.lock().unwrap();
                let node = &mut nodes[i];
                node.finish(start, headers, cursor - at, result.as_ref().err());
                if matches!(result, Err(Error::Status(404))) {
                    node.missing =
                        Some((path.to_owned(), Instant::now() + Duration::from_secs(30)));
                } else if result.is_ok()
                    && node.missing.as_ref().is_some_and(|(key, _)| key == path)
                {
                    node.missing = None;
                }
            }
            match result {
                Err(
                    e @ (Error::Transport
                    | Error::Integrity
                    | Error::Status(404 | 408 | 429 | 500..=599)),
                ) if !once && (cursor < range.end || range.is_empty()) => last = Some(e),
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adaptive_timeout_is_bounded() {
        let mut node = Node::default();
        let budget = Duration::from_secs(60);
        assert_eq!(node.timeout(16384, budget), Duration::from_secs(5));
        node.stats.bytes_per_second = 1_000_000;
        node.stats.header_us = 50_000;
        assert_eq!(node.timeout(16384, budget), Duration::from_secs(1));
        assert_eq!(node.timeout(1_000_000, budget), Duration::from_millis(4200));
        node.streak = 1;
        assert_eq!(node.timeout(1_000_000, budget), Duration::from_millis(8400));
        node.streak = 6;
        assert_eq!(node.timeout(1_000_000, budget), Duration::from_secs(30));
        assert_eq!(
            node.timeout(1_000_000, Duration::from_millis(200)),
            Duration::from_millis(200)
        );
    }
    #[test]
    fn size_and_load_change_preference() {
        let now = Instant::now();
        let node = |header_us, bytes_per_second| Node {
            stats: MirrorStats {
                successes: 1,
                header_us,
                bytes_per_second,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut near = node(1000, 2_000_000);
        let fast = node(15000, 100_000_000);
        assert!(near.cost(16384, now) < fast.cost(16384, now));
        assert!(near.cost(1048576, now) > fast.cost(1048576, now));
        near.stats.active = 1;
        assert!(near.cost(16384, now) > fast.cost(16384, now));
        near.finish(now, now, 0, Some(&Error::Transport));
        assert!(near.retry.unwrap() > now);
        assert_eq!(near.stats.bytes_per_second, 2_000_000);
    }
}
