// SPDX-License-Identifier: AGPL-3.0-or-later
//! Optional bounded performance hints. No object identity or authorization state.
use super::*;
use crate::queue::InstallQueue;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE: u64 = 4096;
const MAX_TTL: u32 = 86400;
const SOURCES: u32 = 1;
const RANGE: u32 = 2;
const QUEUE: u32 = 4;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u32,
    scope: [u8; 32],
    saved: u64,
    sources: Vec<(u64, u64)>,
    range: (u64, u64, u64),
    parallel: u64,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs())
}

impl Profile {
    fn valid(&self, scope: [u8; 32], time: u64, ttl: u32) -> bool {
        let valid_pair = |(delay, rate): (u64, u64)| delay <= 120_000_000 && rate <= 1 << 44;
        let (limit, delay, rate) = self.range;
        self.version == 1
            && self.scope == scope
            && self.sources.len() <= 8
            && time
                .checked_sub(self.saved)
                .is_some_and(|age| age < u64::from(ttl))
            && self.sources.iter().copied().all(valid_pair)
            && limit <= BLOCK
            && limit % G == 0
            && (limit == 0) == (rate == 0)
            && valid_pair((delay, rate))
    }
}

impl Session {
    pub(crate) fn tuning_scope(&self) -> Result<[u8; 32]> {
        if self.private {
            return Err(Error::Invalid);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kitsunebi-http/tuning/v1");
        let mut add = |url: &str| {
            hasher.update(&(url.len() as u64).to_le_bytes());
            hasher.update(url.as_bytes());
        };
        if self.http()?.negotiating() {
            add("alpn/h2");
        }
        if let Some(route) = self.http()?.proxy_scope() {
            add(&route);
        }
        if let Some(pool) = &self.http()?.pool {
            for url in pool.endpoints() {
                add(url);
            }
        } else {
            add(&self.http()?.base);
        }
        Ok(*hasher.finalize().as_bytes())
    }
    fn tuning_key(&self, dir: &Path) -> Result<([u8; 32], std::path::PathBuf)> {
        if dir.as_os_str().is_empty() {
            return Err(Error::Invalid);
        }
        let key = blake3::Hash::from(self.tuning_scope()?);
        Ok((*key.as_bytes(), dir.join(format!("tuning-{key}.v1"))))
    }

    /// Save a representative public session and its queue after the workers finish.
    /// Returned mask: sources=1, range=2, parallelism=4. No new data leaves the file alone.
    pub fn save_tuning(&self, queue: &InstallQueue, dir: &Path) -> Result<u32> {
        let (scope, path) = self.tuning_key(dir)?;
        let mut mask = 0;
        let sources = self
            .http()?
            .source_stats()
            .into_iter()
            .map(|s| {
                if s.successes > 0 && s.bytes_per_second > 0 {
                    mask |= SOURCES;
                    (s.header_us, s.bytes_per_second)
                } else {
                    (0, 0)
                }
            })
            .collect();
        let r = self.range_stats();
        let range = if r.samples > 0 && r.bytes_per_second > 0 {
            mask |= RANGE;
            (r.limit_bytes, r.latency_us, r.bytes_per_second)
        } else {
            (0, 0, 0)
        };
        let q = queue.adaptive_stats();
        let parallel = if q.samples > 0 {
            mask |= QUEUE;
            q.limit
        } else {
            0
        };
        if mask == 0 {
            return Ok(0);
        }
        let profile = Profile {
            version: 1,
            scope,
            saved: now()?,
            sources,
            range,
            parallel,
        };
        let data = serde_json::to_vec(&profile).map_err(|_| Error::Invalid)?;
        fs::create_dir_all(dir)?;
        let mut temp = NamedTempFile::new_in(dir)?;
        temp.write_all(blake3::hash(&data).as_bytes())?;
        temp.write_all(&data)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| Error::Io(e.error))?;
        Ok(mask)
    }

    /// Restore only estimates before the first jobs. Invalid or expired hints are a cache miss.
    pub fn restore_tuning(
        &self,
        queue: &InstallQueue,
        dir: &Path,
        ttl_seconds: u32,
    ) -> Result<u32> {
        if !(1..=MAX_TTL).contains(&ttl_seconds) {
            return Err(Error::Invalid);
        }
        let (scope, path) = self.tuning_key(dir)?;
        let f = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut buf = Vec::new();
        f.take(MAX_FILE + 1).read_to_end(&mut buf)?;
        if buf.len() <= 32 || buf.len() > MAX_FILE as usize {
            return Ok(0);
        }
        let (digest, data) = buf.split_at(32);
        if digest != blake3::hash(data).as_bytes() {
            return Ok(0);
        }
        let Ok(p) = serde_json::from_slice::<Profile>(data) else {
            return Ok(0);
        };
        if !p.valid(scope, now()?, ttl_seconds) {
            return Ok(0);
        }
        let mut mask = 0;
        if self
            .http()?
            .pool
            .as_ref()
            .is_some_and(|pool| pool.seed_sources(&p.sources))
        {
            mask |= SOURCES;
        }
        let (limit, latency, rate) = p.range;
        {
            let mut s = self.state.lock().unwrap();
            if !s.busy && s.stats.active_reads == 0 && s.sizing.seed(limit, latency, rate) {
                mask |= RANGE;
            }
        }
        if queue.seed_limit(p.parallel) {
            mask |= QUEUE;
        }
        Ok(mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tuning_age_and_version() {
        let mut p = Profile {
            version: 1,
            scope: [1; 32],
            saved: 100,
            sources: vec![],
            range: (G, 20, 1234),
            parallel: 4,
        };
        assert!(p.valid([1; 32], 109, 10));
        assert!(!p.valid([1; 32], 110, 10));
        assert!(!p.valid([1; 32], 99, 10));
        assert!(!p.valid([2; 32], 101, 10));
        p.version = 2;
        assert!(!p.valid([1; 32], 101, 10));
    }
}
