// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result};
use std::{
    hash::{BuildHasher, RandomState},
    io::Read,
    ops::Range,
    sync::{Arc, Condvar, Mutex},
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

/// Foreground includes interactive and launch reads. Both classes share outages and load.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MirrorClass {
    #[default]
    Foreground,
    Background,
}

#[derive(Default)]
struct Node {
    stats: MirrorStats,
    classes: [MirrorStats; 2],
    last: [Option<Instant>; 2],
    retry: Option<Instant>,
    streak: u32,
    missing: Option<(String, Instant)>,
}

impl MirrorStats {
    fn start(&mut self) {
        self.requests += 1;
        self.active += 1;
    }

    fn finish(&mut self, latency: u64, body_us: u64, bytes: u64, ok: bool) {
        self.active -= 1;
        self.verified_bytes += bytes;
        if !ok {
            self.failures += 1;
            return;
        }
        self.successes += 1;
        let smooth = |old: u64, value: u64| {
            if old == 0 {
                value
            } else {
                (3 * old + value) / 4
            }
        };
        self.header_us = smooth(self.header_us, latency);
        if bytes > 0 {
            self.bytes_per_second = smooth(
                self.bytes_per_second,
                (bytes.saturating_mul(1_000_000) / body_us).max(1),
            );
        }
    }
}

impl Node {
    fn estimate(&self, class: MirrorClass) -> MirrorStats {
        let local = self.classes[class as usize];
        if local.bytes_per_second != 0 {
            local
        } else {
            self.stats
        }
    }
    fn cost(&self, bytes: u64, now: Instant, class: MirrorClass) -> u64 {
        let s = self.estimate(class);
        if self.stats.active == 0
            && (self.retry.is_some()
                || s.bytes_per_second == 0
                || self.last[class as usize]
                    .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30)))
        {
            return 0;
        }
        let transfer = bytes.saturating_mul(1_000_000) / s.bytes_per_second.max(1);
        // Prefer leaving capacity for interactive work on the same origin.
        let busy = self.stats.active
            + if class == MirrorClass::Background {
                self.classes[MirrorClass::Foreground as usize].active
            } else {
                0
            };
        (1 + s.header_us + transfer).saturating_mul(1 + busy)
    }
    fn timeout(&self, bytes: u64, remaining: Duration, class: MirrorClass) -> Duration {
        let s = self.estimate(class);
        let estimate = if let Some(transfer) = bytes
            .saturating_mul(1_000_000)
            .checked_div(s.bytes_per_second)
        {
            Duration::from_micros(s.header_us.saturating_add(transfer))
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
    fn start(&mut self, now: Instant, class: MirrorClass) {
        self.last[class as usize] = Some(now);
        self.stats.start();
        self.classes[class as usize].start();
    }
    fn finish(
        &mut self,
        class: MirrorClass,
        start: Instant,
        headers: Instant,
        bytes: u64,
        error: Option<&Error>,
        jitter_ms: u64,
    ) {
        let latency = headers.duration_since(start).as_micros().max(1) as u64;
        let body_us = headers.elapsed().as_micros().max(1) as u64;
        for stats in [&mut self.stats, &mut self.classes[class as usize]] {
            stats.finish(latency, body_us, bytes, error.is_none());
        }
        // An older request finishing late cannot cancel a newer quarantine.
        let stale = self.retry.is_some_and(|until| start < until);
        if let Some(e) = error {
            if matches!(e, Error::Integrity)
                || (!stale && matches!(e, Error::Transport | Error::Status(408 | 429 | 500..=599)))
            {
                self.streak = (self.streak + 1).min(6);
                let seconds = if matches!(e, Error::Integrity) {
                    60
                } else {
                    1 << (self.streak - 1)
                };
                self.retry = Some(
                    Instant::now()
                        + Duration::from_secs(seconds)
                        + Duration::from_millis(jitter_ms),
                );
            }
        } else if !stale {
            self.streak = 0;
            self.retry = None;
        }
    }
}

pub(crate) struct Pool {
    pub(crate) live: Option<crate::discovery::Discovery>,
    clients: Vec<Client>,
    nodes: Mutex<Vec<Node>>,
    spread: RandomState,
    available: Condvar,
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
        client.pool = Some(Arc::new(Pool {
            clients,
            nodes,
            spread: RandomState::new(),
            available: Condvar::new(),
            live: None,
        }));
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

    /// Per-class counters in the same primary/mirror order as source_stats.
    pub fn source_stats_for(&self, class: MirrorClass) -> Vec<MirrorStats> {
        self.pool
            .as_ref()
            .map(|p| {
                p.nodes
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|n| n.classes[class as usize])
                    .collect()
            })
            .unwrap_or_default()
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
    pub(crate) fn discovered(clients: Vec<Client>, live: crate::discovery::Discovery) -> Self {
        let nodes = Mutex::new((0..clients.len()).map(|_| Node::default()).collect());
        Self {
            clients,
            nodes,
            spread: RandomState::new(),
            available: Condvar::new(),
            live: Some(live),
        }
    }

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
                node.last = [Some(Instant::now()); 2];
                applied = true;
            }
        }
        applied
    }

    fn select(
        &self,
        nodes: &[Node],
        eligible: u16,
        path: &str,
        bytes: u64,
        now: Instant,
        class: MirrorClass,
    ) -> Option<usize> {
        let candidates = nodes
            .iter()
            .enumerate()
            .filter(|(i, n)| {
                eligible & (1 << i) != 0
                    && !(nodes.len() > 1 && n.retry.is_some() && n.stats.active != 0)
            })
            .map(|(i, n)| {
                let wait = n.retry.filter(|t| *t > now);
                let missing = n
                    .missing
                    .as_ref()
                    .is_some_and(|(key, until)| key == path && now < *until);
                (i, (wait, missing, n.cost(bytes, now, class)))
            });
        let (first, (wait, missing, best)) = candidates.clone().min_by_key(|(_, rank)| *rank)?;
        let turn = nodes.iter().map(|n| n.stats.requests).sum::<u64>();
        // Keep the first cold request on the primary. Subsequent close calls
        // use a per-pool salt so independent clients do not all fail over to #1.
        // Discovery also preserves provider order while sampling cold contacts.
        if turn == 0 || (self.live.is_some() && best == 0) {
            return Some(first);
        }
        candidates
            .filter(|(_, (w, m, cost))| {
                *w == wait && *m == missing && *cost <= best.saturating_add(best / 5)
            })
            .min_by_key(|(i, _)| self.spread.hash_one((turn, i)))
            .map(|(i, _)| i)
    }

    pub(crate) fn fetch(
        &self,
        path: &str,
        range: Range<u64>,
        class: MirrorClass,
        once: bool,
        recovery: Option<Recovery>,
        mut receive: impl FnMut(&mut dyn Read, &mut u64, Instant) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = range.start;
        let mut excluded = 0u16;
        let mut last = None;
        let mut deadline = recovery.map(|r| Instant::now() + r.budget);
        if let Some(manager) = &self.live {
            let end = Instant::now() + manager.budget();
            deadline = Some(deadline.map_or(end, |d| d.min(end)));
        }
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
                let live = self
                    .live
                    .as_ref()
                    .map(|m| m.live_mask())
                    .transpose()?
                    .unwrap_or(u16::MAX);
                if live == 0 {
                    return Err(last.unwrap_or(Error::NoRelease));
                }
                let eligible = live & !excluded;
                let choice = self.select(&nodes, eligible, path, range.end - cursor, now, class);
                let until = choice
                    .and_then(|i| nodes[i].retry)
                    .filter(|t| *t > now && (attempts > 0 || nodes.len() > 1));
                if choice.is_none() || until.is_some() {
                    let Some(end) = deadline else {
                        return Err(last.unwrap_or(Error::Transport));
                    };
                    // A probe may release a source before the next cooldown ends.
                    let probing = nodes.iter().enumerate().any(|(i, n)| {
                        eligible & (1 << i) != 0 && n.retry.is_some() && n.stats.active != 0
                    });
                    if !probing && until.is_none_or(|t| t >= end) {
                        return Err(last.unwrap_or(Error::Transport));
                    }
                    let mut wake = until.unwrap_or(end).min(end);
                    if let Some(manager) = &self.live {
                        drop(nodes);
                        if probing {
                            wake = wake.min(now + Duration::from_millis(50));
                        }
                        manager.wait_retry(wake)?;
                    } else {
                        drop(
                            self.available
                                .wait_timeout(nodes, wake.duration_since(now))
                                .unwrap(),
                        );
                    }
                    continue;
                }
                let i = choice.expect("selected an available source");
                let node = &nodes[i];
                let timeout = deadline.map(|d| {
                    let mut remaining = d.duration_since(now);
                    // Leave a second available source time to serve a stalled request.
                    if attempts + 1 < limit
                        && nodes.iter().enumerate().any(|(j, n)| {
                            j != i
                                && live & !excluded & (1 << j) != 0
                                && n.retry.is_none_or(|t| t <= now)
                        })
                    {
                        remaining = (remaining / 2).max(Duration::from_nanos(1));
                    }
                    node.timeout(range.end - cursor, remaining, class)
                });
                if nodes.len() == 1 && attempts == 0 {
                    // A standalone origin keeps the existing immediate first attempt.
                    nodes[i].retry = None;
                }
                nodes[i].start(now, class);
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
                let jitter_ms = if self.clients.len() > 1 && result.is_err() {
                    self.spread.hash_one((i, node.stats.requests)) % 251
                } else {
                    0
                };
                node.finish(
                    class,
                    start,
                    headers,
                    cursor - at,
                    result.as_ref().err(),
                    jitter_ms,
                );
                if node.stats.active == 0 {
                    self.available.notify_all();
                }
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
    use MirrorClass::{Background, Foreground};
    #[test]
    fn adaptive_timeout_is_bounded() {
        let mut node = Node::default();
        let budget = Duration::from_secs(60);
        assert_eq!(
            node.timeout(16384, budget, Foreground),
            Duration::from_secs(5)
        );
        node.stats.bytes_per_second = 1_000_000;
        node.stats.header_us = 50_000;
        assert_eq!(
            node.timeout(16384, budget, Foreground),
            Duration::from_secs(1)
        );
        assert_eq!(
            node.timeout(1_000_000, budget, Foreground),
            Duration::from_millis(4200)
        );
        node.streak = 1;
        assert_eq!(
            node.timeout(1_000_000, budget, Foreground),
            Duration::from_millis(8400)
        );
        node.streak = 6;
        assert_eq!(
            node.timeout(1_000_000, budget, Foreground),
            Duration::from_secs(30)
        );
        assert_eq!(
            node.timeout(1_000_000, Duration::from_millis(200), Foreground),
            Duration::from_millis(200)
        );
    }
    #[test]
    fn size_and_load_change_preference() {
        let now = Instant::now();
        let node = |header_us, bytes_per_second| Node {
            last: [Some(now); 2],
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
        assert!(near.cost(16384, now, Foreground) < fast.cost(16384, now, Foreground));
        assert!(near.cost(1048576, now, Foreground) > fast.cost(1048576, now, Foreground));
        near.start(now, Foreground);
        assert!(near.cost(16384, now, Foreground) > fast.cost(16384, now, Foreground));
        near.finish(Foreground, now, now, 0, Some(&Error::Transport), 0);
        assert!(near.retry.unwrap() > now);
        assert_eq!(near.stats.bytes_per_second, 2_000_000);
    }

    fn pair() -> Client {
        Client::new("http://127.0.0.1:8080")
            .unwrap()
            .with_mirrors(&["http://127.0.0.1:8081"])
            .unwrap()
    }

    #[test]
    fn separate_costs_and_shared_load() {
        let c = pair();
        let p = c.pool.as_ref().unwrap();
        let mut nodes = p.nodes.lock().unwrap();
        let now = Instant::now();
        for (i, n) in nodes.iter_mut().enumerate() {
            n.last = [Some(now); 2];
            n.stats.requests = 2;
            for (j, m) in n.classes.iter_mut().enumerate() {
                m.header_us = if i == j { 1000 } else { 20000 };
                m.bytes_per_second = 100_000_000;
            }
        }
        let pick = |nodes: &[Node], class| p.select(nodes, 3, "x", 16384, now, class);
        assert_eq!(pick(&nodes, Foreground), Some(0));
        assert_eq!(pick(&nodes, Background), Some(1));
        nodes[0].classes[1].header_us = 1900;
        nodes[1].start(now, Foreground);
        assert_eq!(pick(&nodes, Background), Some(0));
        assert_eq!(p.select(&nodes, 2, "x", 16384, now, Foreground), Some(1));
    }

    #[test]
    fn stale_success_does_not_cancel_quarantine_and_one_request_probes() {
        let c = pair();
        let p = c.pool.as_ref().unwrap();
        let mut nodes = p.nodes.lock().unwrap();
        let now = Instant::now();
        for n in nodes.iter_mut() {
            n.start(now, Foreground);
            n.finish(Foreground, now, now, 16384, None, 0);
        }
        let n = &mut nodes[0];
        n.start(now, Background);
        n.start(now, Foreground);
        n.finish(Background, now, now, 0, Some(&Error::Status(429)), 100);
        let until = n.retry.unwrap();
        n.finish(Foreground, now, now, 16384, None, 0);
        assert_eq!(n.retry, Some(until));
        let pick = |nodes: &[Node], t| p.select(nodes, 3, "x", 16384, t, Foreground);
        assert_eq!(pick(&nodes, now), Some(1));
        assert_eq!(pick(&nodes, until), Some(0));
        nodes[0].start(until, Foreground);
        assert_eq!(pick(&nodes, until), Some(1));
        nodes[0].finish(Foreground, until, until, 16384, None, 0);
        assert!(nodes[0].retry.is_none());
        assert_eq!(nodes[0].streak, 0);
        assert_eq!(nodes[0].stats.active, 0);
    }
}
