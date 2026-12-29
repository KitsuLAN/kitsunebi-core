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

const TAG: u64 = 32;
const SLOT: u64 = G + TAG;

pub struct Journal {
    directory: PathBuf,
    installation: u64,
    key: [u8; 32],
    busy: Mutex<()>,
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

fn read_record(file: &mut File, key: &[u8; 32], offset: u64, data: &mut [u8]) -> Result<bool> {
    file.seek(SeekFrom::Start(position(offset)?))?;
    let mut tag = [0; 32];
    match file
        .read_exact(data)
        .and_then(|_| file.read_exact(&mut tag))
    {
        Ok(()) => Ok(authenticate(key, offset, data) == tag),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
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
        })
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
        let path = self.directory.join(format!("{name}.knj1"));
        // The parent directory must still be private and exclusively managed.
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
        Ok((path, *key.as_bytes()))
    }
    fn revision(&self, revision: Revision) -> Result<()> {
        if self.installation != revision.installation {
            return Err(Error::Stale);
        }
        Ok(())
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
        let mut runs = request.runs().to_vec();
        runs.sort_unstable_by_key(|r| (r.target, r.offset));
        let mut verified: Vec<Verified> = Vec::new();
        let mut buf = vec![0; G as usize];
        for group in runs.chunk_by(|a, b| a.target == b.target) {
            active()?;
            let target = group[0].target;
            let (path, key) = self.object(target)?;
            let mut file = match File::open(path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let size = file.metadata()?.len();
            for run in group {
                for at in (run.offset..run.offset + run.len).step_by(G as usize) {
                    active()?;
                    let len = G.min(target.size - at);
                    if position(at)? + len + TAG > size {
                        break;
                    }
                    if read_record(&mut file, &key, at, &mut buf[..len as usize])? {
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
        let mut bytes = restored.estimate.pending;
        for run in restored.runs().iter().filter(|r| !r.verified) {
            position(run.offset + run.len - 1)?;
            add(&mut bytes, run.len.div_ceil(G) * TAG)?;
        }
        restored.estimate.staged_disk = Some(bytes);
        Ok(restored)
    }

    // Only the verified group sink may mint a record. A torn slot fails its
    // own MAC and never invalidates unrelated offsets.
    pub(super) fn store(&self, t: Target, at: u64, data: &[u8]) -> Result<()> {
        if at % G != 0 || at >= t.size || data.len() as u64 != G.min(t.size - at) {
            return Err(Error::Invalid);
        }
        let (path, key) = self.object(t)?;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        f.seek(SeekFrom::Start(position(at)?))?;
        f.write_all(data)?;
        f.write_all(authenticate(&key, at, data).as_bytes())?;
        Ok(())
    }

    /// Read one authenticated staged group, including a short final group.
    pub fn read_group(&self, t: Target, at: u64) -> Result<Vec<u8>> {
        let _guard = self.acquire()?;
        if at % G != 0 || at >= t.size {
            return Err(Error::Invalid);
        }
        let (path, key) = self.object(t)?;
        let mut data = vec![0; G.min(t.size - at) as usize];
        if !read_record(&mut File::open(path)?, &key, at, &mut data)? {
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
        let mut tmp = NamedTempFile::new_in(&parent)?;
        let mut hash = blake3::Hasher::new();
        if t.size > 0 {
            let (path, key) = self.object(t)?;
            let mut f = File::open(path)?;
            let mut buf = vec![0; G as usize];
            for at in (0..t.size).step_by(G as usize) {
                check(cancel)?;
                let data = &mut buf[..G.min(t.size - at) as usize];
                if !read_record(&mut f, &key, at, data)? {
                    return Err(Error::Integrity);
                }
                hash.update(data);
                tmp.write_all(data)?;
            }
        }
        if hash.finalize() != t.root || tmp.as_file().metadata()?.len() != t.size {
            return Err(Error::Integrity);
        }
        tmp.as_file().sync_all()?;
        check(cancel)?;
        tmp.persist(dest).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }
}
