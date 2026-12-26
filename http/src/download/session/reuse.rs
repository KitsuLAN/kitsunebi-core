// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_core::size;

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

pub(super) struct Source {
    spec: LocalSource,
    path: String,
    disk: Disk,
    file: Mutex<fs::File>,
}

impl Blob<'_> {
    /// Attach an existing, read-only SDK cache. No passport is retained.
    pub fn session_from(&self, disk_bytes: u64, local: LocalSource) -> Result<Session> {
        if local.radius > 8 || local.size.div_ceil(G) > 1 << 27 {
            return Err(Error::Invalid);
        }
        let mut target = self.session(disk_bytes)?;
        if local.root == self.root && local.size == self.size {
            return Ok(target);
        }
        let report = &mut target.state.get_mut().unwrap().reuse;
        report.required_tree_bytes = tree::outboard_len(self.size);
        if report.required_tree_bytes > local.tree_bytes
            || report.required_tree_bytes > isize::MAX as u64
        {
            report.tree_limit = 1;
            return Ok(target);
        }
        let old = self.client.blob(local.root, local.size, self.access)?;
        let Some(disk) = old.disk(local.disk_bytes) else {
            report.source_unavailable = 1;
            return Ok(target);
        };
        // Disk::open can create or truncate a target. Never call it on A.
        let Ok(file) = fs::File::open(&disk.path) else {
            report.source_unavailable = 1;
            return Ok(target);
        };
        target.source = Some(Source {
            spec: local,
            path: old.path,
            disk,
            file: Mutex::new(file),
        });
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
        session.check_proof(&self.path, self.spec.root, self.spec.size, token)
    }

    // At most 1 + 2 * radius probes. Wrap only the full groups, never the tail.
    fn offsets(&self, at: u64, n: u64) -> impl Iterator<Item = u64> {
        let count = self.spec.size / G;
        let index = at / G;
        let wrap = index < count && n == G;
        let neighbours = if wrap {
            (count - 1).min(2 * self.spec.radius as u64)
        } else {
            2 * self.spec.radius as u64
        };
        std::iter::once(at).chain((1..=neighbours).filter_map(move |i| {
            if !wrap {
                let pos = if i % 2 == 1 {
                    index + i.div_ceil(2)
                } else {
                    index.checked_sub(i / 2)?
                };
                return (pos * G < self.spec.size).then_some(pos * G);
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
        let end = (at + G).min(self.spec.size);
        if at + n > end {
            return Candidate::Absent;
        }
        let mut file = self.file.lock().unwrap();

        let mut buf = vec![0; record_len(self.spec.size, at, end)];
        if self.disk.seek(&mut file, at).is_err() || file.read_exact(&mut buf).is_err() {
            return Candidate::Absent;
        }
        drop(file);
        // Unwritten sparse slots are zero-filled. Ignore holes, but report a
        // nonempty invalid slot as rejected if no other candidate succeeds.
        if buf.iter().all(|&b| b == 0) {
            return Candidate::Absent;
        }
        let Ok(mut data) = tree::decode(self.spec.root, self.spec.size, at, end, &buf) else {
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
        let proof = self.client.get(
            &format!("{base}/size-proof"),
            token,
            None,
            size::MAX_PROOF as u64,
        )?;
        let mut s = self.state.lock().unwrap();
        s.stats.response_bytes += proof.len() as u64;
        s.reuse.auth_bytes += proof.len() as u64;
        drop(s);
        if !size::verify(root, len, &proof) {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    // Ordinary private sessions retain their first verified GET. A reuse
    // session authenticates both objects before any hot or disk hit.
    pub(super) fn force_first(&self, token: Option<&str>) -> Result<bool> {
        if self.private {
            if let Some(old) = &self.source {
                self.check_proof(&self.path, self.root, self.size, token)?;
                old.check_access(self, token)?;
                return Ok(false);
            }
        }
        Ok(self.private || self.size == 0)
    }

    // Called only by the active fill owner, before extending a network range.
    pub(super) fn reuse(
        &self,
        at: u64,
        token: Option<&str>,
        file: &mut Option<fs::File>,
    ) -> Result<bool> {
        let Some(old) = &self.source else {
            return Ok(false);
        };
        if self.state.lock().unwrap().reuse.tree_limit != 0 {
            return Ok(false);
        }
        let n = G.min(self.size - at);
        let mut rejected = false;
        for pos in old.offsets(at, n) {
            self.state.lock().unwrap().reuse.probes += 1;
            let data = match old.candidate(pos, n) {
                Candidate::Absent => continue,
                Candidate::Invalid => {
                    rejected = true;
                    continue;
                }
                Candidate::Bytes(data) => data,
            };
            let tree = match self.load_tree(
                old.spec.tree_bytes,
                token,
                &mut ImportReport::default(),
                false,
            ) {
                Err(Error::Limit) => {
                    self.state.lock().unwrap().reuse.tree_limit = 1;
                    return Ok(false);
                }
                other => other?,
            };
            let Some(record) = tree.verified_record(at, &data) else {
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
        if rejected {
            self.state.lock().unwrap().reuse.rejected_bytes += n;
        }
        Ok(false)
    }
}
