// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in, bounded timing hints. Never authority to use a source or increase a budget.
use super::{
    Target,
    cost::{Policy, Source, Transport},
    global::Measurement,
};
use crate::{Error, Result, Session};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const LIMIT: usize = 128;
const MAX_FILE: u64 = 256 * 1024;
const MAX_RATE: u64 = 1 << 44;
const MAX_DELAY: u64 = 120_000_000;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
struct Estimate {
    at: u64,
    value: u64,
}
impl Estimate {
    fn fresh(self, time: u64, ttl: u64) -> bool {
        self.at != 0 && time.checked_sub(self.at).is_some_and(|age| age < ttl)
    }
    fn add(&mut self, v: u64, time: u64, ttl: u64) {
        let value = if self.fresh(time, ttl) {
            // Winsorize before smoothing. Latencies can legitimately be zero.
            let base = self.value.max(1);
            (3 * self.value + v.clamp(base / 4, base * 4)) / 4
        } else {
            v
        };
        *self = Self { at: time, value };
    }
    fn speed(&mut self, n: u64, d: Duration, time: u64, ttl: u64) {
        if n > 0 && !d.is_zero() {
            self.add(
                (u128::from(n) * 1_000_000_000 / d.as_nanos()).clamp(1, MAX_RATE as u128) as u64,
                time,
                ttl,
            );
            self.value = self.value.max(1);
        }
    }
    fn blend(self, default: u64, time: u64, ttl: u64) -> u64 {
        if !self.fresh(time, ttl) {
            return default;
        }
        let age = time - self.at;
        ((self.value as u128 * (ttl - age) as u128 + default as u128 * age as u128) / ttl as u128)
            as u64
    }
}
#[derive(Default, Copy, Clone, Serialize, Deserialize)]
struct Link {
    rate: Estimate,
    delay: Estimate,
    penalty: Estimate,
    failures: u64,
    successes: u64,
}
#[derive(Default, Copy, Clone, Serialize, Deserialize)]
struct Entry {
    links: [Link; 2],
    disk: Estimate,
    patch: Estimate,
    bootstrap: Estimate,
    frame: Estimate,
}
impl Entry {
    fn latest(self) -> u64 {
        let [a, b] = self.links;
        [
            a.rate,
            a.delay,
            a.penalty,
            b.rate,
            b.delay,
            b.penalty,
            self.disk,
            self.patch,
            self.bootstrap,
            self.frame,
        ]
        .into_iter()
        .map(|e| e.at)
        .max()
        .unwrap()
    }
    fn valid(self, time: u64, ttl: u64) -> bool {
        let at = self.latest();
        at > 0
            && at <= time
            && time - at < ttl
            && [
                self.disk,
                self.patch,
                self.bootstrap,
                self.frame,
                self.links[0].rate,
                self.links[1].rate,
            ]
            .iter()
            .all(|e| e.value <= MAX_RATE && (e.at == 0 || e.value != 0))
            && self
                .links
                .iter()
                .all(|l| l.delay.value <= MAX_DELAY && l.penalty.value <= 1_000_000)
    }
}
#[derive(Default)]
pub(super) struct Traffic {
    pub opens: u64,
    pub elapsed: Duration,
    pub bytes: u64,
    pub reading: Duration,
    pub failures: u64,
    pub unsupported: bool,
}
impl Traffic {
    fn record(&self, link: &mut Link, time: u64, ttl: u64) {
        if self.opens > 0 {
            link.delay.add(
                (self.elapsed.as_micros() / self.opens as u128).min(MAX_DELAY as u128) as u64,
                time,
                ttl,
            );
            link.rate.speed(self.bytes, self.reading, time, ttl);
            link.successes = link.successes.saturating_add(self.opens);
        }
        if self.failures > 0 || self.opens > 0 {
            link.failures = link.failures.saturating_add(self.failures);
            let penalty = if self.unsupported {
                1_000_000
            } else if self.failures > 0 {
                100_000
            } else {
                0
            };
            link.penalty = Estimate {
                at: time,
                value: penalty,
            };
        }
    }
}
#[derive(Default, Copy, Clone)]
pub(super) struct Hints {
    entry: Entry,
    time: u64,
    ttl: u64,
}
impl Hints {
    pub fn prefer_live(&mut self, network: [bool; 2], disk: bool, decode: bool) {
        for (used, link) in network.into_iter().zip(&mut self.entry.links) {
            if used {
                *link = Link::default();
            }
        }
        if disk {
            self.entry.disk = Estimate::default();
        }
        if decode {
            self.entry.patch = Estimate::default();
            self.entry.frame = Estimate::default();
            self.entry.bootstrap = Estimate::default();
        }
    }
    pub fn price(&self, mut p: Policy, source: Option<Source>, transport: Transport) -> Policy {
        if self.ttl == 0 {
            return p;
        }
        let e = &self.entry;
        let link = e.links[usize::from(transport == Transport::Knr1)];
        let blend = |v: Estimate, base| v.blend(base, self.time, self.ttl);
        p.disk_bps = blend(e.disk, p.disk_bps);
        p.network_bps = blend(link.rate, p.network_bps);
        p.latency_us = blend(link.delay, p.latency_us).saturating_add(blend(link.penalty, 0));
        let decode = match source {
            Some(Source::Knd1) => e.patch,
            Some(Source::Bootstrap) => e.bootstrap,
            Some(Source::Kbi1) => e.frame,
            _ => Estimate::default(),
        };
        p.decode_bps = blend(decode, p.decode_bps);
        p
    }
}
type Entries = BTreeMap<String, Entry>;
/// Share one handle per application profile. Explicit save, last writer wins across processes.
pub struct History {
    file: PathBuf,
    ttl: u64,
    entries: Mutex<Entries>,
}
impl History {
    /// Missing, damaged and expired profiles are cold starts. TTL is 1..=86400 seconds.
    pub fn open(dir: &Path, ttl_seconds: u32) -> Result<Self> {
        if dir.as_os_str().is_empty() || !(1..=86400).contains(&ttl_seconds) {
            return Err(Error::Invalid);
        }
        let ttl = u64::from(ttl_seconds);
        let file = dir.join("delivery-history.v1");
        let mut bytes = Vec::new();
        match fs::File::open(&file) {
            Ok(f) => {
                f.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let time = now();
        let mut entries = Entries::new();
        if (32..=MAX_FILE as usize).contains(&bytes.len())
            && blake3::hash(&bytes[32..]).as_bytes() == &bytes[..32]
        {
            entries = serde_json::from_slice(&bytes[32..]).unwrap_or_default();
            entries.retain(|k, v| {
                k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) && v.valid(time, ttl)
            });
            if entries.len() > LIMIT {
                entries.clear()
            }
        }
        Ok(Self {
            file,
            ttl,
            entries: Mutex::new(entries),
        })
    }
    /// Atomically replace the file in an application-owned directory.
    pub fn save(&self) -> Result<usize> {
        let dir = self.file.parent().ok_or(Error::Invalid)?;
        let mut entries = self.entries.lock().unwrap();
        let time = now();
        entries.retain(|_, e| e.valid(time, self.ttl));
        let data = serde_json::to_vec(&*entries).map_err(|_| Error::Invalid)?;
        if data.len() + 32 > MAX_FILE as usize {
            return Err(Error::Limit);
        }
        fs::create_dir_all(dir)?;
        let mut tmp = NamedTempFile::new_in(dir)?;
        tmp.write_all(blake3::hash(&data).as_bytes())?;
        tmp.write_all(&data)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.file).map_err(|e| Error::Io(e.error))?;
        Ok(entries.len())
    }
    fn key(s: &Session, t: Target) -> Result<String> {
        let mut h = blake3::Hasher::new_derive_key("kitsunebi-http/delivery/history/v1");
        h.update(&s.tuning_scope()?);
        h.update(&t.scope);
        h.update(&t.representation.to_le_bytes());
        Ok(h.finalize().to_hex().to_string())
    }
    pub(super) fn hints(&self, s: &Session, t: Target) -> Result<Hints> {
        let key = Self::key(s, t)?;
        Ok(Hints {
            entry: self
                .entries
                .lock()
                .unwrap()
                .get(&key)
                .copied()
                .unwrap_or_default(),
            time: now(),
            ttl: self.ttl,
        })
    }
    pub(super) fn record(
        &self,
        s: &Session,
        t: Target,
        m: &Measurement,
        links: &[Traffic; 2],
        source: Option<Source>,
    ) {
        let Ok(key) = Self::key(s, t) else { return };
        let mut entries = self.entries.lock().unwrap();
        let time = now();
        let mut e = entries.get(&key).copied().unwrap_or_default();
        for (sample, link) in links.iter().zip(&mut e.links) {
            sample.record(link, time, self.ttl)
        }
        e.disk.speed(m.local_bytes, m.local_time, time, self.ttl);
        let decode = match source {
            Some(Source::Knd1) => Some(&mut e.patch),
            Some(Source::Bootstrap) => Some(&mut e.bootstrap),
            Some(Source::Kbi1) => Some(&mut e.frame),
            _ => None,
        };
        if let Some(rate) = decode {
            rate.speed(m.decoded_bytes, m.apply_time, time, self.ttl)
        }
        if e.latest() == 0 {
            return;
        }
        if entries.len() == LIMIT && !entries.contains_key(&key) {
            let oldest = entries
                .iter()
                .min_by_key(|(_, e)| e.latest())
                .unwrap()
                .0
                .clone();
            entries.remove(&oldest);
        }
        entries.insert(key, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_decoders_and_transport_samples() {
        let p = Policy {
            network_bps: 500,
            disk_bps: 100,
            decode_bps: 200,
            verify_bps: 100,
            latency_us: 7,
            seek_us: 1,
            network_budget: 0,
            buffer_budget: 0,
            temporary_budget: 0,
            paid_metadata: 0,
            knr1: false,
            bridge_budget: 0,
        };
        let mut h = Hints {
            time: 100,
            ttl: 60,
            ..Default::default()
        };
        h.entry.patch.add(1000, 100, 60);
        h.entry.bootstrap.add(2000, 100, 60);
        h.entry.frame.add(3000, 100, 60);
        h.entry.links[1].rate.add(800, 100, 60);
        for (src, rate) in [
            (Source::Knd1, 1000),
            (Source::Bootstrap, 2000),
            (Source::Kbi1, 3000),
            (Source::Local, 200),
        ] {
            let q = h.price(p, Some(src), Transport::Verified);
            assert_eq!((q.decode_bps, q.network_bps), (rate, 500));
        }
        assert_eq!(h.price(p, None, Transport::Knr1).network_bps, 800);
        h.prefer_live([false, true], false, true);
        let live = h.price(p, Some(Source::Knd1), Transport::Knr1);
        assert_eq!((live.decode_bps, live.network_bps), (200, 500));
    }

    #[test]
    fn decay_clipping_and_clock_rollback() {
        let mut v = Estimate::default();
        v.add(100, 100, 60);
        v.add(u64::MAX, 101, 60);
        assert_eq!(v.value, 175);
        assert_eq!(v.blend(25, 131, 60), 100);
        assert_eq!(v.blend(25, 161, 60), 25);
        assert_eq!(v.blend(25, 99, 60), 25);
        v.add(1234, 161, 60);
        assert_eq!(v.value, 1234);
    }

    #[test]
    fn malformed_expired_and_oversized_profiles_are_cold() {
        let dir = tempfile::tempdir().unwrap();
        let open = || History::open(dir.path(), 300).unwrap();
        assert!(History::open(dir.path(), 0).is_err());
        assert!(History::open(dir.path(), 86401).is_err());
        let h = open();
        for (at, value) in [
            (now() - 301, 1),
            (now() + 3600, 1),
            (now(), MAX_RATE + 1),
            (now(), 0),
        ] {
            let entries = BTreeMap::from([(
                "a".repeat(64),
                Entry {
                    disk: Estimate { at, value },
                    ..Default::default()
                },
            )]);
            let data = serde_json::to_vec(&entries).unwrap();
            fs::write(
                &h.file,
                [blake3::hash(&data).as_bytes().as_slice(), &data].concat(),
            )
            .unwrap();
            assert!(open().entries.lock().unwrap().is_empty());
        }
        fs::write(&h.file, vec![1; MAX_FILE as usize + 1]).unwrap();
        assert_eq!(open().save().unwrap(), 0);
    }
}
