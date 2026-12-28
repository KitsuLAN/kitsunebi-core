// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::collections::BTreeMap;

const MAX_GROUPS: usize = 262_144;
type Key = ([u8; 32], u64, u64);
#[derive(Default)]
struct Counts {
    runs: u64,
    hits: u64,
    first: u64,
    last: u64,
}
struct Log {
    limit: usize,
    generation: u64,
    active: bool,
    next: u64,
    dropped: u64,
    groups: BTreeMap<Key, Counts>,
}

/// Shared between sessions explicitly attached by the application.
#[derive(Clone)]
pub struct StartupProfile(Arc<Mutex<Log>>);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupRange {
    pub root: [u8; 32],
    pub size: u64,
    pub offset: u64,
    pub len: u64,
    pub runs: u64,
    pub hits: u64,
    pub first: u64,
}

pub(super) struct Ticket(StartupProfile, u64, u64);
impl Ticket {
    pub(super) fn record(self, root: [u8; 32], size: u64, range: Range<u64>) {
        let Self(profile, generation, order) = self;
        let mut log = profile.0.lock().unwrap();
        if !log.active || generation != log.generation {
            return;
        }
        for pos in range.start / G..range.end.div_ceil(G) {
            let key = (root, size, pos * G);
            if log.groups.len() >= log.limit && !log.groups.contains_key(&key) {
                log.dropped = log.dropped.saturating_add(1);
                continue;
            }
            let c = log.groups.entry(key).or_default();
            if c.last != generation {
                c.runs += 1;
                c.last = generation;
            }
            c.hits = c.hits.saturating_add(1);
            c.first = if c.first == 0 {
                order
            } else {
                c.first.min(order)
            };
        }
    }
}

impl StartupProfile {
    pub fn new(limit: usize) -> Result<Self> {
        if !(1..=MAX_GROUPS).contains(&limit) {
            return Err(Error::Limit);
        }
        Ok(Self(Arc::new(Mutex::new(Log {
            limit,
            generation: 0,
            active: false,
            next: 0,
            dropped: 0,
            groups: BTreeMap::new(),
        }))))
    }
    pub fn begin_run(&self) -> Result<()> {
        let mut log = self.0.lock().unwrap();
        if log.active {
            return Err(Error::Invalid);
        }
        log.generation = log.generation.checked_add(1).ok_or(Error::Limit)?;
        log.next = 0;
        log.active = true;
        Ok(())
    }
    pub fn end_run(&self) -> u64 {
        let mut log = self.0.lock().unwrap();
        log.active = false;
        log.dropped
    }
    pub fn dropped(&self) -> u64 {
        self.0.lock().unwrap().dropped
    }
    pub(super) fn ticket(&self) -> Option<Ticket> {
        let mut log = self.0.lock().unwrap();
        if !log.active {
            return None;
        }
        log.next = log.next.saturating_add(1);
        Some(Ticket(self.clone(), log.generation, log.next))
    }
    /// Rank by distinct runs, earliest observation, then frequency.
    pub fn plan(&self, budget: u64) -> Vec<StartupRange> {
        self.ranked(None, budget)
    }
    pub(super) fn ranked(
        &self,
        object: Option<crate::update::Object>,
        mut budget: u64,
    ) -> Vec<StartupRange> {
        use std::cmp::Reverse;
        let log = self.0.lock().unwrap();
        let mut rows: Vec<_> = log
            .groups
            .iter()
            .filter_map(|(&(root, size, offset), c)| {
                if object.is_some_and(|id| id != (root, size)) {
                    return None;
                }
                Some(StartupRange {
                    root,
                    size,
                    offset,
                    len: G.min(size - offset),
                    runs: c.runs,
                    hits: c.hits,
                    first: c.first,
                })
            })
            .collect();
        drop(log);
        rows.sort_unstable_by_key(|r| {
            (
                Reverse(r.runs),
                r.first,
                Reverse(r.hits),
                r.root,
                r.size,
                r.offset,
            )
        });
        rows.retain(|r| {
            if r.len <= budget {
                budget -= r.len;
                true
            } else {
                false
            }
        });
        rows
    }

    /// Save a stopped profile. The checksum detects damage, not authorship.
    pub fn save(&self, path: &Path) -> Result<()> {
        let log = self.0.lock().unwrap();
        if log.active {
            return Err(Error::Invalid);
        }
        let mut bytes = b"KSP1".to_vec();
        for v in [log.generation, log.dropped, log.groups.len() as u64] {
            bytes.extend(v.to_le_bytes());
        }
        for (&(root, size, offset), c) in &log.groups {
            bytes.extend(root);
            for v in [size, offset, c.runs, c.hits, c.first] {
                bytes.extend(v.to_le_bytes());
            }
        }
        drop(log);
        let digest = blake3::hash(&bytes);
        let mut temp = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        temp.write_all(&bytes)?;
        temp.write_all(digest.as_bytes())?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }
    pub fn load(path: &Path, limit: usize) -> Result<Self> {
        let profile = Self::new(limit)?;
        let max = 60 + 72 * limit;
        let mut bytes = Vec::new();
        fs::File::open(path)?
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(Error::Limit);
        }
        if bytes.len() < 60 || !bytes.starts_with(b"KSP1") {
            return Err(Error::Integrity);
        }
        let (body, digest) = bytes.split_at(bytes.len() - 32);
        if blake3::hash(body).as_bytes() != digest {
            return Err(Error::Integrity);
        }
        let num = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let count = num(body, 20);
        if count > limit as u64 || body.len() != 28 + 72 * count as usize {
            return Err(Error::Integrity);
        }
        let mut log = profile.0.lock().unwrap();
        log.generation = num(body, 4);
        log.dropped = num(body, 12);
        for b in body[28..].chunks_exact(72) {
            let root = b[..32].try_into().unwrap();
            let (size, at, runs, hits, first) =
                (num(b, 32), num(b, 40), num(b, 48), num(b, 56), num(b, 64));
            if size.div_ceil(G) > 1 << 27
                || at >= size
                || at % G != 0
                || runs == 0
                || runs > log.generation
                || hits < runs
                || first == 0
                || log
                    .groups
                    .insert(
                        (root, size, at),
                        Counts {
                            runs,
                            hits,
                            first,
                            last: 0,
                        },
                    )
                    .is_some()
            {
                return Err(Error::Integrity);
            }
        }
        drop(log);
        Ok(profile)
    }
}

impl Session {
    pub fn track(&self, profile: Option<&StartupProfile>) {
        *self.profile.lock().unwrap() = profile.cloned();
    }
    /// Budget counts distinct selected bytes, including locally satisfied groups.
    pub fn prefetch_profile(
        &self,
        profile: &StartupProfile,
        budget: u64,
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<u64> {
        self.authorize(token)?;
        let plan = profile.ranked(Some((self.root, self.size)), budget);
        let total = plan.iter().map(|r| r.len).sum();
        let mut done = 0;
        for batch in plan.chunks(64) {
            if !progress(done, total) {
                return Err(Error::Cancelled);
            }
            let ranges: Vec<_> = batch
                .iter()
                .map(|r| scan::Extent {
                    offset: r.offset,
                    len: r.len,
                    status: 0,
                })
                .collect();
            self.prefetch_ranges(&ranges, token, |n, _| progress(done + n, total))?;
            done += batch.iter().map(|r| r.len).sum::<u64>();
        }
        if done > 0 && !progress(done, total) {
            return Err(Error::Cancelled);
        }
        Ok(done)
    }
}
