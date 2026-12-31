// SPDX-License-Identifier: AGPL-3.0-or-later
//! Restartable staging of verified public groups. The application supplies the
//! pinned requests on every start and keeps its journal key outside staging.
use super::{Cancellation, Coverage, G, Plan, Revision, Target, Verified, add, plan};
use crate::{Error, Result, queue::InstallQueue};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
use tempfile::NamedTempFile;

pub(crate) mod checkpoints;
mod packed;

const TAG: u64 = 32;
const SLOT: u64 = G + TAG;

pub struct Journal {
    directory: PathBuf,
    installation: u64,
    key: [u8; 32],
    busy: Mutex<()>,
    chains: checkpoints::Locks,
    compact: bool,
    pack: Option<packed::Pack>,
}

fn check(cancel: Option<&Cancellation>) -> Result<()> {
    if cancel.is_some_and(Cancellation::cancelled) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

fn position(offset: u64) -> Result<u64> {
    (offset / G)
        .checked_mul(SLOT)
        .filter(|n| *n <= i64::MAX as u64 - SLOT)
        .ok_or(Error::Limit)
}

struct Records {
    data: File,
    tags: Option<File>,
}

fn regular(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(Error::Invalid);
            }
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                return Err(Error::Invalid);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

// Keep the published compact layout readable. Packed, tags and classic
// files have disjoint names even when they share the KNJ1 suffix.
fn tags_path(path: &Path) -> Result<PathBuf> {
    let old = path.with_extension("knj2");
    regular(&old)?;
    Ok(if old.try_exists()? {
        old
    } else {
        path.with_extension("tags.knj1")
    })
}

impl Records {
    fn open(path: &Path, compact: bool, write: bool) -> Result<Option<Self>> {
        let open = |p: &Path| -> Result<Option<File>> {
            regular(p)?;
            let mut opts = OpenOptions::new();
            #[cfg(unix)]
            if compact {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.read(true).write(write).create(write).open(p) {
                Ok(f) => Ok(Some(f)),
                Err(e) if !write && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        };
        let Some(data) = open(path)? else {
            return Ok(None);
        };
        let tags = if compact {
            let Some(tags) = open(&tags_path(path)?)? else {
                return Ok(None);
            };
            Some(tags)
        } else {
            None
        };
        Ok(Some(Self { data, tags }))
    }
    fn existing(path: &Path, compact: bool) -> Result<Self> {
        Self::open(path, compact, false)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound).into())
    }

    fn seek(&mut self, at: u64) -> Result<()> {
        let pos = position(at)?;
        if let Some(tags) = &mut self.tags {
            tags.seek(SeekFrom::Start(at / G * TAG))?;
            self.data.seek(SeekFrom::Start(at))?;
        } else {
            self.data.seek(SeekFrom::Start(pos))?;
        }
        Ok(())
    }
    fn read(&mut self, key: &[u8; 32], at: u64, data: &mut [u8]) -> Result<bool> {
        self.seek(at)?;
        let mut tag = [0; 32];
        match self.data.read_exact(data).and_then(|_| {
            self.tags
                .as_mut()
                .unwrap_or(&mut self.data)
                .read_exact(&mut tag)
        }) {
            Ok(()) => Ok(authenticate(key, at, data) == tag),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn write(&mut self, key: &[u8; 32], at: u64, data: &[u8]) -> Result<()> {
        self.seek(at)?;
        self.data.write_all(data)?;
        self.tags
            .as_mut()
            .unwrap_or(&mut self.data)
            .write_all(authenticate(key, at, data).as_bytes())?;
        Ok(())
    }
}

fn authenticate(key: &[u8; 32], offset: u64, data: &[u8]) -> blake3::Hash {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&offset.to_le_bytes());
    h.update(data);
    h.finalize()
}

impl Journal {
    /// Use a private directory with one writer and a persistent random 32-byte
    /// installation secret. The SDK never stores that secret in the directory.
    pub fn open(directory: &Path, installation: u64, key: [u8; 32]) -> Result<Self> {
        if directory.as_os_str().is_empty() || key == [0; 32] {
            return Err(Error::Invalid);
        }
        fs::create_dir_all(directory)?;
        Ok(Self {
            directory: directory.canonicalize()?,
            installation,
            key,
            busy: Mutex::new(()),
            chains: Default::default(),
            compact: false,
            pack: None,
        })
    }
    /// Dense size classes per installation, independent of target offsets.
    /// Capacity is measured in groups across all targets.
    pub fn open_packed(
        directory: &Path,
        installation: u64,
        key: [u8; 32],
        capacity: u64,
    ) -> Result<Self> {
        let mut j = Self::open(directory, installation, key)?;
        j.pack = Some(packed::Pack::open(
            &j.directory,
            installation,
            &key,
            capacity,
        )?);
        Ok(j)
    }

    /// Stage directly in the future file. Publication consumes it by rename.
    pub fn open_compact(directory: &Path, installation: u64, key: [u8; 32]) -> Result<Self> {
        let mut journal = Self::open(directory, installation, key)?;
        journal.compact = true;
        Ok(journal)
    }

    /// Move an existing v1 object in reverse batches. Repeat after interruption.
    pub fn migrate(
        &self,
        queue: &InstallQueue,
        revision: Revision,
        t: Target,
        cancel: Option<&Cancellation>,
    ) -> Result<()> {
        let _guard = self.acquire()?;
        self.revision(revision)?;
        if !self.compact {
            return Err(Error::Invalid);
        }
        check(cancel)?;
        let _writer = queue.writer(revision.generation)?;
        let (path, key) = self.object(t)?;
        let legacy = path.with_extension("knj1");
        regular(&legacy)?;
        let data = match OpenOptions::new().read(true).write(true).open(&legacy) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut old = Records { data, tags: None };
        let mut end = old.data.metadata()?.len().div_ceil(SLOT);
        if end > t.size.div_ceil(G) {
            return Err(Error::Integrity);
        }
        let mut out = Records::open(&path, true, true)?.ok_or(Error::Integrity)?;
        let mut buf = vec![0; G as usize];
        while end > 0 {
            let start = end.saturating_sub(64);
            for i in start..end {
                check(cancel)?;
                let at = i * G;
                let data = &mut buf[..G.min(t.size - at) as usize];
                if old.read(&key, at, data)? {
                    out.write(&key, at, data)?;
                }
            }
            out.data.sync_all()?;
            out.tags.as_ref().ok_or(Error::Invalid)?.sync_all()?;
            #[cfg(unix)]
            File::open(&self.directory)?.sync_all()?;
            check(cancel)?;
            old.data.set_len(start * SLOT)?;
            old.data.sync_all()?;
            end = start;
        }
        drop(old);
        fs::remove_file(legacy)?;
        Ok(())
    }

    pub(super) fn acquire(&self) -> Result<MutexGuard<'_, ()>> {
        self.busy.try_lock().map_err(|_| Error::Stale)
    }
    fn object(&self, t: Target) -> Result<(PathBuf, [u8; 32])> {
        // Neither the mutable snapshot nor consumer IDs are stable content keys.
        let mut h = blake3::Hasher::new_derive_key("kitsunebi-http/journal/v1");
        h.update(&self.installation.to_le_bytes());
        h.update(&t.scope);
        h.update(&t.root);
        h.update(&t.size.to_le_bytes());
        h.update(&t.representation.to_le_bytes());
        let id = h.finalize();
        let key = blake3::keyed_hash(&self.key, id.as_bytes());
        // Key rotation must not overwrite records from a different profile.
        let name = blake3::hash(key.as_bytes());
        let ext = if self.compact { "part" } else { "knj1" };
        let path = self.directory.join(format!("{name}.{ext}"));
        Ok((path, *key.as_bytes()))
    }
    fn revision(&self, revision: Revision) -> Result<()> {
        if self.installation != revision.installation {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(super) fn prepare_stage(&self, plan: &Plan) -> Result<()> {
        if let Some(pack) = &self.pack {
            pack.prepare(self, plan)?;
        }
        Ok(())
    }

    /// Move only requested verified groups to compact staging. Sync each
    /// batch before reclaiming packed storage. Safe to repeat on restart.
    pub fn promote(
        &self,
        packed: &Journal,
        queue: &InstallQueue,
        request: &Plan,
        cancel: Option<&Cancellation>,
    ) -> Result<Plan> {
        self.promote_checked(packed, queue, request, || check(cancel))
    }
    fn promote_checked(
        &self,
        packed: &Journal,
        queue: &InstallQueue,
        request: &Plan,
        mut active: impl FnMut() -> Result<()>,
    ) -> Result<Plan> {
        let pack = packed.pack.as_ref().ok_or(Error::Invalid)?;
        if !self.compact || self.key != packed.key {
            return Err(Error::Invalid);
        }
        let rev = request.revision();
        self.revision(rev)?;
        packed.revision(rev)?;
        let _dest = self.acquire()?;
        let _source = packed.acquire()?;
        active()?;
        let _writer = queue.writer(rev.generation)?;
        let mut runs = request.runs().to_vec();
        // Allocate distant groups first so APFS can preserve sparse gaps.
        runs.sort_unstable_by_key(|r| (r.target, std::cmp::Reverse(r.offset)));
        let mut buf = vec![0; G as usize];
        for group in runs.chunk_by(|a, b| a.target == b.target) {
            let t = group[0].target;
            let (path, key) = self.object(t)?;
            let mut output = None;
            let mut batch = Vec::with_capacity(64);
            for r in group {
                for i in (0..r.len.div_ceil(G)).rev() {
                    active()?;
                    let at = r.offset + i * G;
                    let len = G.min(t.size - at);
                    let data = &mut buf[..len as usize];
                    if !pack.read(&key, at, data)? {
                        continue;
                    }
                    if output.is_none() {
                        output = Records::open(&path, true, true)?;
                    }
                    let out = output.as_mut().ok_or(Error::Integrity)?;
                    out.write(&key, at, data)?;
                    batch.push((at, len));
                    if batch.len() == 64 {
                        self.flush_promotion(out, pack, &key, &batch, &mut active)?;
                        batch.clear();
                    }
                }
            }
            if let Some(out) = output.filter(|_| !batch.is_empty()) {
                self.flush_promotion(&out, pack, &key, &batch, &mut active)?;
            }
        }
        self.scan(request, active)
    }

    fn flush_promotion(
        &self,
        out: &Records,
        pack: &packed::Pack,
        key: &[u8; 32],
        batch: &[(u64, u64)],
        active: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        out.data.sync_all()?;
        out.tags.as_ref().ok_or(Error::Invalid)?.sync_all()?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        active()?;
        pack.release(key, batch)
    }

    /// Rebuild coverage exclusively from authenticated records. No network or
    /// application paths. The returned plan retains the current consumer list.
    pub fn resume(&self, request: &Plan, cancel: Option<&Cancellation>) -> Result<Plan> {
        let _guard = self.acquire()?;
        self.scan(request, || check(cancel))
    }
    pub(super) fn scan(
        &self,
        request: &Plan,
        mut active: impl FnMut() -> Result<()>,
    ) -> Result<Plan> {
        let revision = request.revision();
        self.revision(revision)?;
        active()?;
        if let Some(pack) = &self.pack {
            let mut free = pack.capacity;
            for r in request.runs() {
                free = free.checked_sub(r.len.div_ceil(G)).ok_or(Error::Limit)?;
            }
        }
        let mut runs = request.runs().to_vec();
        runs.sort_unstable_by_key(|r| (r.target, r.offset));
        let mut verified: Vec<Verified> = Vec::new();
        let mut buf = vec![0; G as usize];
        for group in runs.chunk_by(|a, b| a.target == b.target) {
            active()?;
            let target = group[0].target;
            let (path, key) = self.object(target)?;
            let mut file = if self.pack.is_none() {
                Records::open(&path, self.compact, false)?
            } else {
                None
            };
            if file.is_none() && self.pack.is_none() {
                continue;
            }
            let size = file
                .as_ref()
                .map(|f| f.data.metadata().map(|m| m.len()))
                .transpose()?
                .unwrap_or(0);
            for run in group {
                for at in (run.offset..run.offset + run.len).step_by(G as usize) {
                    active()?;
                    let len = G.min(target.size - at);
                    let data = &mut buf[..len as usize];
                    let valid = if let Some(pack) = &self.pack {
                        pack.read(&key, at, data)?
                    } else {
                        let end = if self.compact {
                            at + len
                        } else {
                            position(at)? + len + TAG
                        };
                        if end > size {
                            break;
                        }
                        file.as_mut().ok_or(Error::Invalid)?.read(&key, at, data)?
                    };
                    if valid {
                        if let Some(last) = verified
                            .last_mut()
                            .filter(|v| v.target == target && v.offset + v.len == at)
                        {
                            last.len += len;
                        } else {
                            verified.push(Verified {
                                target,
                                offset: at,
                                len,
                            });
                        }
                    }
                }
            }
        }
        let mut restored = plan(
            revision,
            request.requests(),
            Coverage {
                revision,
                ranges: &verified,
            },
        )?;
        let mut bytes = if self.pack.is_some() {
            0
        } else {
            restored.estimate.pending
        };
        for run in restored.runs().iter().filter(|r| !r.verified) {
            if self.pack.is_some() {
                add(&mut bytes, (run.len / G) * packed::stride(G))?;
                if run.len % G != 0 {
                    add(&mut bytes, packed::stride(run.len % G))?;
                }
                continue;
            }
            position(run.offset + run.len - 1)?;
            add(&mut bytes, run.len.div_ceil(G) * TAG)?;
        }
        restored.estimate.staged_disk = Some(bytes);
        Ok(restored)
    }

    // Only the verified group sink may mint a record. A torn slot fails its
    // own MAC and never invalidates unrelated offsets.
    pub(crate) fn sync_packed(&self) -> Result<()> {
        let _guard = self.acquire()?;
        self.pack.as_ref().ok_or(Error::Invalid)?.sync()?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    #[cfg(feature = "swarm-tcp")]
    pub(crate) fn release_verified(&self, t: Target, groups: &[u32]) -> Result<()> {
        let _guard = self.acquire()?;
        let (_, key) = self.object(t)?;
        let pack = self.pack.as_ref().ok_or(Error::Invalid)?;
        let mut batch = Vec::new();
        for &g in groups {
            let at = u64::from(g) * G;
            if at >= t.size {
                return Err(Error::Invalid);
            }
            let len = G.min(t.size - at);
            if !pack.contains(&key, at, len) {
                return Err(Error::Stale);
            }
            batch.push((at, len));
        }
        pack.release(&key, &batch)?;
        pack.sync()
    }

    pub(crate) fn packed_usage(&self) -> Result<(u64, u64)> {
        Ok(self.pack.as_ref().ok_or(Error::Invalid)?.usage())
    }

    #[cfg(feature = "recovery")]
    pub(crate) fn packed_stride(len: u64) -> u64 {
        packed::stride(len)
    }

    pub(crate) fn group_cost(&self, t: Target, at: u64) -> Result<u64> {
        let len = G.min(t.size - at);
        let (_, key) = self.object(t)?;
        Ok(
            if self
                .pack
                .as_ref()
                .ok_or(Error::Invalid)?
                .contains(&key, at, len)
            {
                0
            } else {
                packed::stride(len)
            },
        )
    }

    pub(crate) fn fragment_file(&self, t: Target) -> Result<File> {
        let path = self.object(t)?.0.with_extension("bao-fragments");
        regular(&path)?;
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        Ok(options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?)
    }

    pub(crate) fn portable_target(&self, dest: &Path) -> Result<()> {
        if self.pack.is_none()
            || dest
                .parent()
                .ok_or(Error::Invalid)?
                .canonicalize()?
                .starts_with(&self.directory)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub(crate) fn packed_visit(
        &self,
        t: Target,
        mut visit: impl FnMut(u64, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let _guard = self.acquire()?;
        let pack = self.pack.as_ref().ok_or(Error::Invalid)?;
        let (_, key) = self.object(t)?;
        let mut buf = vec![0; G as usize];
        for at in (0..t.size).step_by(G as usize) {
            let data = &mut buf[..G.min(t.size - at) as usize];
            let valid = pack.read(&key, at, data)?;
            visit(at, valid.then_some(data))?;
        }
        Ok(())
    }

    pub(crate) fn store(&self, t: Target, at: u64, data: &[u8]) -> Result<()> {
        if at % G != 0 || at >= t.size || data.len() as u64 != G.min(t.size - at) {
            return Err(Error::Invalid);
        }
        let (path, key) = self.object(t)?;
        if let Some(pack) = &self.pack {
            return pack.write(&key, at, data);
        }
        Records::open(&path, self.compact, true)?
            .ok_or(Error::Integrity)?
            .write(&key, at, data)
    }

    /// Read one authenticated staged group, including a short final group.
    pub fn read_group(&self, t: Target, at: u64) -> Result<Vec<u8>> {
        let _guard = self.acquire()?;
        if at % G != 0 || at >= t.size {
            return Err(Error::Invalid);
        }
        let (path, key) = self.object(t)?;
        let mut data = vec![0; G.min(t.size - at) as usize];
        let valid = match &self.pack {
            Some(pack) => pack.read(&key, at, &mut data)?,
            None => Records::existing(&path, self.compact)?.read(&key, at, &mut data)?,
        };
        if !valid {
            return Err(Error::Integrity);
        }
        Ok(data)
    }

    /// Atomically replace one destination after a complete BLAKE3 check.
    /// Caller supplies a trusted path outside the staging directory.
    pub fn publish(
        &self,
        queue: &InstallQueue,
        revision: Revision,
        t: Target,
        dest: &Path,
        cancel: Option<&Cancellation>,
    ) -> Result<()> {
        let _guard = self.acquire()?;
        self.revision(revision)?;
        check(cancel)?;
        let _writer = queue.writer(revision.generation)?;
        let parent = dest.parent().ok_or(Error::Invalid)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        }
        .canonicalize()?;
        if parent.starts_with(&self.directory) {
            return Err(Error::Invalid);
        }
        let mut hash = blake3::Hasher::new();
        let (path, key) = self.object(t)?;
        let consume = self.compact && t.size > 0;
        let mut tmp = if consume {
            None
        } else {
            Some(NamedTempFile::new_in(&parent)?)
        };
        if t.size > 0 {
            let mut f = if self.pack.is_none() {
                Some(Records::existing(&path, self.compact)?)
            } else {
                None
            };
            if consume && f.as_ref().ok_or(Error::Invalid)?.data.metadata()?.len() != t.size {
                return Err(Error::Integrity);
            }
            let mut buf = vec![0; G as usize];
            for at in (0..t.size).step_by(G as usize) {
                check(cancel)?;
                let data = &mut buf[..G.min(t.size - at) as usize];
                let valid = match &self.pack {
                    Some(pack) => pack.read(&key, at, data)?,
                    None => f.as_mut().ok_or(Error::Invalid)?.read(&key, at, data)?,
                };
                if !valid {
                    return Err(Error::Integrity);
                }
                hash.update(data);
                if let Some(tmp) = &mut tmp {
                    tmp.write_all(data)?;
                }
            }
        }
        if hash.finalize() != t.root {
            return Err(Error::Integrity);
        }
        if let Some(tmp) = tmp {
            if tmp.as_file().metadata()?.len() != t.size {
                return Err(Error::Integrity);
            }
            tmp.as_file().sync_all()?;
            check(cancel)?;
            tmp.persist(dest).map_err(|e| Error::Io(e.error))?;
        } else {
            OpenOptions::new().write(true).open(&path)?.sync_all()?;
            check(cancel)?;
            fs::rename(&path, dest)?;
            // Commit point passed. Orphan tags alone cannot establish coverage.
            if let Ok(tags) = tags_path(&path) {
                let _ = fs::remove_file(tags);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Request;
    use super::*;

    #[test]
    fn compact_restart_and_consuming_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let stage = dir.path().join("stage");
        let dest = dir.path().join("live");
        fs::write(&dest, b"old")?;
        let queue = InstallQueue::new(1, G, 0)?;
        let rev = Revision {
            installation: 1,
            generation: 0,
            snapshot: [1; 32],
        };
        let bytes: Vec<_> = (0..128 * G + 731).map(|i| (i % 251) as u8).collect();
        let t = Target {
            size: bytes.len() as u64,
            root: *blake3::hash(&bytes).as_bytes(),
            scope: [2; 32],
            representation: 0,
        };
        let wanted = plan(
            rev,
            &[Request {
                target: t,
                offset: 0,
                len: t.size,
                consumer: 1,
                required: true,
                rank: 0,
            }],
            Coverage {
                revision: rev,
                ranges: &[],
            },
        )?;
        let open = || Journal::open_compact(&stage, 1, [3; 32]);
        let old = Journal::open(&stage, 1, [3; 32])?;
        for (i, data) in bytes.chunks(G as usize).enumerate() {
            old.store(t, i as u64 * G, data)?;
        }
        let legacy = old.object(t)?.0;
        drop(old);
        let stop = Cancellation::default();
        stop.cancel();
        let j = open()?;
        assert!(matches!(
            j.migrate(&queue, rev, t, Some(&stop)),
            Err(Error::Cancelled)
        ));
        assert_eq!(legacy.metadata()?.len(), t.size + 129 * TAG);
        // Model a restart after one batch has been transferred and truncated.
        for at in (65 * G..t.size).step_by(G as usize) {
            j.store(t, at, &bytes[at as usize..(at + G).min(t.size) as usize])?;
        }
        OpenOptions::new()
            .write(true)
            .open(&legacy)?
            .set_len(65 * SLOT)?;
        drop(j);
        let j = open()?;
        j.migrate(&queue, rev, t, None)?;
        j.migrate(&queue, rev, t, None)?;
        assert!(!legacy.exists());
        let part = j.object(t)?.0;
        let tags = tags_path(&part)?;
        assert_eq!(part.metadata()?.len(), t.size);
        assert_eq!(tags.metadata()?.len(), 129 * TAG);
        assert_eq!(j.resume(&wanted, None)?.estimate().pending, 0);
        OpenOptions::new()
            .write(true)
            .open(&tags)?
            .set_len(128 * TAG)?;
        let mut f = OpenOptions::new().write(true).open(&part)?;
        f.seek(SeekFrom::Start(G))?;
        f.write_all(&[255])?;
        drop(f);
        assert_eq!(j.resume(&wanted, None)?.estimate().pending, G + 731);
        assert!(matches!(
            j.publish(&queue, rev, t, &dest, None),
            Err(Error::Integrity)
        ));
        j.store(t, G, &bytes[G as usize..2 * G as usize])?;
        j.store(t, 128 * G, &bytes[128 * G as usize..])?;
        assert!(matches!(
            j.publish(&queue, rev, t, &dest, Some(&stop)),
            Err(Error::Cancelled)
        ));
        assert_eq!(fs::read(&dest)?, b"old");
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(&part.metadata()?);
        j.publish(&queue, rev, t, &dest, None)?;
        #[cfg(unix)]
        assert_eq!(
            inode,
            std::os::unix::fs::MetadataExt::ino(&dest.metadata()?)
        );
        assert_eq!(fs::read(&dest)?, bytes);
        assert!(!part.exists() && !tags.exists());
        assert_eq!(j.resume(&wanted, None)?.estimate().pending, t.size);
        Ok(())
    }
}
