// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
mod index;
mod shift;
pub use index::{IndexOptions, IndexReport, LocalIndex};
use kitsunebi_core::size;
pub use shift::{ShiftOptions, ShiftReport};

/// Source and destination always share the client's cache and access context.
#[derive(Clone, Copy)]
pub struct LocalSource {
    pub root: [u8; 32],
    pub size: u64,
    pub disk_bytes: u64,
    pub tree_bytes: u64,
    /// Also test this many neighbouring full groups in either direction.
    pub radius: u32,
}

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct ReuseReport {
    pub accepted_bytes: u64,
    pub rejected_bytes: u64,
    pub moved_bytes: u64,
    pub probes: u64,
    pub outboard_bytes: u64,
    pub fetch_ns: u64,
    pub verify_ns: u64,
    pub auth_bytes: u64,
    pub required_tree_bytes: u64,
    pub tree_limit: u32,
    pub source_unavailable: u32,
}

/// Ordered candidates. File ranges are application-owned, never trusted.
#[derive(Clone, Copy)]
pub enum Seed<'a> {
    Cache {
        object: crate::update::Object,
        disk_bytes: u64,
        radius: u32,
    },
    File {
        path: &'a Path,
        source: u64,
        target: u64,
        len: u64,
    },
}

enum Origin {
    Shifted(Vec<u64>),
    Cache {
        spec: LocalSource,
        path: String,
        disk: Disk,
    },
    File {
        source: u64,
        target: u64,
        end: u64,
    },
}
pub(super) enum Source {
    Pinned(Pinned),
    Indexed(index::Matches),
}
pub(super) struct Pinned {
    origin: Origin,
    file: Mutex<fs::File>,
}

impl Blob<'_> {
    pub fn session_from(&self, disk_bytes: u64, local: LocalSource) -> Result<Session> {
        self.open_seeds(
            disk_bytes,
            local.tree_bytes,
            &[Seed::Cache {
                object: (local.root, local.size),
                disk_bytes: local.disk_bytes,
                radius: local.radius,
            }],
            false,
        )
    }
    /// Attach up to 64 read-only sources. Share authenticated target metadata.
    pub fn session_from_many(
        &self,
        disk_bytes: u64,
        tree_bytes: u64,
        seeds: &[Seed<'_>],
    ) -> Result<Session> {
        self.open_seeds(disk_bytes, tree_bytes, seeds, true)
    }
    /// Enumerate a trusted local installation. Never follow symlink entries.
    pub fn session_from_directory(
        &self,
        disk_bytes: u64,
        tree_bytes: u64,
        root: &Path,
        max_files: usize,
        read_bytes: u64,
    ) -> Result<Session> {
        if !(1..=64).contains(&max_files) || !root.symlink_metadata()?.is_dir() {
            return Err(Error::Invalid);
        }
        let mut dirs = vec![root.to_owned()];
        let mut files = Vec::new();
        let mut seen = 0;
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir)? {
                seen += 1;
                if seen > 4096 {
                    return Err(Error::Limit);
                }
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    dirs.push(entry.path())
                }
                if !kind.is_file() {
                    continue;
                }
                let size = entry.metadata()?.len();
                let len = if size >= self.size {
                    self.size
                } else {
                    size / G * G
                };
                if len > 0 {
                    files.push((size != self.size, std::cmp::Reverse(len), entry.path()));
                }
            }
        }
        files.sort_unstable();
        let seeds: Vec<_> = files
            .iter()
            .take(max_files)
            .map(|(_, len, path)| Seed::File {
                path,
                source: 0,
                target: 0,
                len: len.0,
            })
            .collect();
        let mut s = self.open_seeds(disk_bytes, tree_bytes, &seeds, true)?;
        s.seed_bytes = Some(Mutex::new(read_bytes));
        Ok(s)
    }
    fn open_seeds(
        &self,
        disk_bytes: u64,
        tree_bytes: u64,
        seeds: &[Seed<'_>],
        selective: bool,
    ) -> Result<Session> {
        if seeds.len() > 64 {
            return Err(Error::Limit);
        }
        let mut target = self.session(disk_bytes)?;
        let report = &mut target.state.get_mut().unwrap().reuse;
        let required = tree::outboard_len(self.size);
        target.seed_budget = selective.then_some(tree_bytes);
        let limited = required > tree_bytes && (!selective || tree_bytes < 64)
            || required > isize::MAX as u64;
        for seed in seeds {
            let origin = match *seed {
                Seed::Cache {
                    object: (root, size),
                    disk_bytes,
                    radius,
                } => {
                    if radius > 8 || size.div_ceil(G) > 1 << 27 {
                        return Err(Error::Invalid);
                    }
                    if (root, size) == (self.root, self.size) {
                        continue;
                    }
                    report.required_tree_bytes = required;
                    if limited {
                        report.tree_limit = 1;
                        continue;
                    }
                    let blob = self.client.blob(root, size, self.access)?;
                    let Some(disk) = blob.disk(disk_bytes) else {
                        report.source_unavailable = 1;
                        continue;
                    };
                    Origin::Cache {
                        spec: LocalSource {
                            root,
                            size,
                            disk_bytes,
                            tree_bytes,
                            radius,
                        },
                        path: blob.path,
                        disk,
                    }
                }
                Seed::File {
                    source,
                    target: at,
                    len,
                    path,
                } => {
                    let end = at.checked_add(len).ok_or(Error::Invalid)?;
                    if len == 0
                        || path.as_os_str().is_empty()
                        || source.checked_add(len).is_none()
                        || at % G != 0
                        || end > self.size
                        || (end != self.size && end % G != 0)
                    {
                        return Err(Error::Invalid);
                    }
                    report.required_tree_bytes = required;
                    if limited {
                        report.tree_limit = 1;
                        continue;
                    }
                    Origin::File {
                        source,
                        target: at,
                        end,
                    }
                }
            };
            let path = match (&origin, seed) {
                (Origin::Cache { disk, .. }, _) => disk.path.as_path(),
                (_, Seed::File { path, .. }) => path,
                _ => unreachable!(),
            };
            if !path.is_file() {
                report.source_unavailable = 1;
                continue;
            }
            let Ok(file) = fs::File::open(path) else {
                report.source_unavailable = 1;
                continue;
            };
            target.sources.push(Source::Pinned(Pinned {
                origin,
                file: Mutex::new(file),
            }));
        }
        Ok(target)
    }
}

enum Candidate {
    Absent,
    Invalid,
    Bytes(Vec<u8>),
}

impl Source {
    pub(super) fn check_access(&self, session: &Session, token: Option<&str>) -> Result<()> {
        let Self::Pinned(p) = self else { return Ok(()) };
        match &p.origin {
            Origin::Cache { path, spec, .. } => {
                session.check_proof(path, spec.root, spec.size, token)
            }
            Origin::File { .. } | Origin::Shifted(_) => Ok(()),
        }
    }

    fn probes(&self, at: u64, n: u64) -> impl Iterator<Item = Probe<'_>> {
        let (pinned, indexed) = match self {
            Self::Pinned(p) => (Some(p), None),
            Self::Indexed(m) => (None, Some(m)),
        };
        pinned
            .into_iter()
            .flat_map(move |p| p.offsets(at, n).map(move |pos| Probe::Pinned(p, pos)))
            .chain(indexed.into_iter().flat_map(move |m| m.probes(at, n)))
    }
}
enum Probe<'a> {
    Pinned(&'a Pinned, u64),
    File(&'a Path, u64),
}
impl Probe<'_> {
    fn read(self, n: u64) -> (u64, Candidate) {
        match self {
            Self::Pinned(p, at) => (at, p.candidate(at, n)),
            Self::File(path, at) => (at, index::candidate(path, at, n)),
        }
    }
}
impl Pinned {
    // At most 1 + 2 * radius probes. Wrap only the full groups, never the tail.
    fn offsets(&self, at: u64, n: u64) -> impl Iterator<Item = u64> {
        let (size, radius, first) = match &self.origin {
            Origin::Shifted(offsets) => (
                0,
                0,
                offsets
                    .get((at / G) as usize)
                    .copied()
                    .filter(|&p| p != kitsunebi_delta::rolling::NONE),
            ),
            Origin::Cache { spec, .. } => (spec.size, spec.radius, Some(at)),
            Origin::File {
                source,
                target,
                end,
            } => (
                0,
                0,
                if at >= *target && at + n <= *end {
                    Some(source + (at - target))
                } else {
                    None
                },
            ),
        };
        let count = size / G;
        let index = at / G;
        let wrap = index < count && n == G;
        let neighbours = if wrap {
            (count - 1).min(2 * radius as u64)
        } else {
            2 * radius as u64
        };
        first
            .into_iter()
            .chain((1..=neighbours).filter_map(move |i| {
                if !wrap {
                    let pos = if i % 2 == 1 {
                        index + i.div_ceil(2)
                    } else {
                        index.checked_sub(i / 2)?
                    };
                    return (pos * G < size).then_some(pos * G);
                }
                let delta = if i % 2 == 1 {
                    i.div_ceil(2)
                } else {
                    count - i / 2
                };
                Some(((index + delta) % count) * G)
            }))
    }

    fn candidate(&self, at: u64, n: u64) -> Candidate {
        let Origin::Cache { spec, disk, .. } = &self.origin else {
            let mut file = self.file.lock().unwrap();
            let mut data = vec![0; n as usize];
            if file
                .seek(SeekFrom::Start(at))
                .and_then(|_| file.read_exact(&mut data))
                .is_err()
            {
                return Candidate::Invalid;
            }
            return Candidate::Bytes(data);
        };
        let end = (at + G).min(spec.size);
        if at + n > end {
            return Candidate::Absent;
        }
        let mut file = self.file.lock().unwrap();

        let mut buf = vec![0; record_len(spec.size, at, end)];
        if disk.seek(&mut file, at).is_err() || file.read_exact(&mut buf).is_err() {
            return Candidate::Absent;
        }
        drop(file);
        // Unwritten sparse slots are zero-filled. Ignore holes, but report a
        // nonempty invalid slot as rejected if no other candidate succeeds.
        if buf.iter().all(|&b| b == 0) {
            return Candidate::Absent;
        }
        let Ok(mut data) = tree::decode(spec.root, spec.size, at, end, &buf) else {
            return Candidate::Invalid;
        };
        data.truncate(n as usize);
        Candidate::Bytes(data)
    }
}

impl Session {
    pub fn reuse_stats(&self) -> ReuseReport {
        self.state.lock().unwrap().reuse
    }

    pub(super) fn check_proof(
        &self,
        path: &str,
        root: [u8; 32],
        len: u64,
        token: Option<&str>,
    ) -> Result<()> {
        let base = path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        let proof = self.http()?.get(
            &format!("{base}/size-proof"),
            token,
            None,
            size::MAX_PROOF as u64,
        )?;
        let mut s = self.state.lock().unwrap();
        s.stats.response_bytes += proof.len() as u64;
        s.reuse.auth_bytes += proof.len() as u64;
        s.meta_requests += 1;
        drop(s);
        if !size::verify(root, len, &proof) {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    // Ordinary private sessions retain their first verified GET. A reuse
    // session authenticates both objects before any hot or disk hit.
    pub(super) fn force_first(&self, token: Option<&str>) -> Result<bool> {
        if self.private && !self.sources.is_empty() {
            self.check_proof(&self.path, self.root, self.size, token)?;
            for old in &self.sources {
                old.check_access(self, token)?;
            }
            return Ok(false);
        }
        Ok(self.private || self.size == 0)
    }

    fn seed_record(
        &self,
        at: u64,
        data: &[u8],
        token: Option<&str>,
        ranges: &[scan::Extent],
    ) -> Result<Option<Vec<u8>>> {
        if let Some(budget) = self.seed_budget {
            if self.outboard.lock().unwrap().is_none() {
                let cached = self.pairs.lock().unwrap().clone();
                if tree::plan(self.size, at, at + data.len() as u64)
                    .2
                    .iter()
                    .all(|step| match step {
                        tree::Step::Parent(pos) => cached.contains_key(pos),
                        _ => true,
                    })
                {
                    return self.pair_record(&cached, at, data);
                }
                let opts = scan::ScanOptions {
                    tree_bytes: budget,
                    read_bytes: u64::MAX,
                    buffer_bytes: BLOCK,
                    ..Default::default()
                };
                let mut cost = scan::MetadataCost {
                    full_bytes: self.outboard_len(),
                    ..Default::default()
                };
                let start = Instant::now();
                let pairs = self.select_pairs(ranges, opts, token, &mut cost);
                {
                    let mut state = self.state.lock().unwrap();
                    state.reuse.outboard_bytes += cost.response_bytes;
                    state.meta_requests += cost.requests;
                    state.meta_sent += cost.request_bytes;
                    state.reuse.fetch_ns += start.elapsed().as_nanos() as u64;
                }
                if let Some(pairs) = pairs? {
                    return self.pair_record(&pairs, at, data);
                }
            }
        }
        let tree = self.load_tree(
            self.seed_budget.unwrap_or(self.outboard_len()),
            token,
            &mut ImportReport::default(),
            false,
        )?;
        Ok(tree.verified_record(at, data))
    }
    // Called only by the active fill owner, before extending a network range.
    pub(super) fn reuse(
        &self,
        at: u64,
        token: Option<&str>,
        file: &mut Option<fs::File>,
        ranges: &[scan::Extent],
    ) -> Result<bool> {
        if self.sources.is_empty() {
            return Ok(false);
        };
        if self.state.lock().unwrap().reuse.tree_limit != 0 {
            return Ok(false);
        }
        let n = G.min(self.size - at);
        let mut rejected = false;
        for old in &self.sources {
            for probe in old.probes(at, n) {
                if let Some(left) = &self.seed_bytes {
                    let mut remaining = left.lock().unwrap();
                    if *remaining < n {
                        return Ok(false);
                    }
                    *remaining -= n;
                }
                self.state.lock().unwrap().reuse.probes += 1;
                let (pos, candidate) = probe.read(n);
                let data = match candidate {
                    Candidate::Absent => continue,
                    Candidate::Invalid => {
                        rejected = true;
                        continue;
                    }
                    Candidate::Bytes(data) => data,
                };
                let record = match self.seed_record(at, &data, token, ranges) {
                    Err(Error::Limit) => {
                        self.state.lock().unwrap().reuse.tree_limit = 1;
                        return Ok(false);
                    }
                    other => other?,
                };
                let Some(record) = record else {
                    rejected = true;
                    continue;
                };
                if let (Some(disk), Some(f)) = (&self.disk, file) {
                    disk.seek(f, at)?;
                    f.write_all(&record)?;
                }
                let mut s = self.state.lock().unwrap();
                s.reuse.accepted_bytes += n;
                if at != pos {
                    s.reuse.moved_bytes += n;
                }
                s.remember(at, data.into());
                self.changed.notify_all();
                return Ok(true);
            }
        }
        if rejected {
            self.state.lock().unwrap().reuse.rejected_bytes += n;
        }
        Ok(false)
    }
}
