// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::update::Object;
use std::{collections::BTreeSet, sync::Arc};

pub(super) type Locks = Arc<Mutex<BTreeSet<Target>>>;

pub(crate) struct Checkpoints {
    locks: Locks,
    pub target: Target,
    pub installation: u64,
    directory: PathBuf,
    key: [u8; 32],
    versions: Vec<Object>,
}

pub(crate) struct Lease(Locks, Target);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}

impl Journal {
    pub(crate) fn checkpoints(&self, target: Target, versions: &[Object]) -> Result<Checkpoints> {
        if !self.compact || versions.len() > 6 {
            return Err(Error::Invalid);
        }
        let (_, key) = self.object(target)?;
        Ok(Checkpoints {
            locks: self.chains.clone(),
            target,
            installation: self.installation,
            directory: self.directory.clone(),
            key: *blake3::keyed_hash(&key, b"kitsunebi-http/chain/v1").as_bytes(),
            versions: versions.to_vec(),
        })
    }
}

impl Checkpoints {
    pub fn acquire(&self) -> Result<Lease> {
        if !self.locks.lock().unwrap().insert(self.target) {
            return Err(Error::Stale);
        }
        Ok(Lease(self.locks.clone(), self.target))
    }
    // A chain never consumes another installation's ordinary group journal.
    fn object(&self, id: Object) -> (PathBuf, [u8; 32]) {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&id.0);
        h.update(&id.1.to_le_bytes());
        let key = h.finalize();
        let name = blake3::hash(key.as_bytes());
        (
            self.directory.join(format!("chain-{name}.part")),
            *key.as_bytes(),
        )
    }
    pub fn verified(
        &self,
        id: Object,
        mut active: impl FnMut() -> bool,
    ) -> Result<Option<PathBuf>> {
        let (path, key) = self.object(id);
        let Some(mut f) = Records::open(&path, true, false)? else {
            return Ok(None);
        };
        if f.data.metadata()?.len() != id.1 {
            return Ok(None);
        }
        let mut buf = vec![0; G as usize];
        let mut hash = blake3::Hasher::new();
        for at in (0..id.1).step_by(G as usize) {
            if !active() {
                return Err(Error::Cancelled);
            }
            let data = &mut buf[..G.min(id.1 - at) as usize];
            if !f.read(&key, at, data)? {
                return Ok(None);
            }
            hash.update(data);
        }
        Ok((hash.finalize() == id.0).then_some(path))
    }
    pub fn temporary(&self) -> Result<NamedTempFile> {
        Ok(NamedTempFile::new_in(&self.directory)?)
    }
    // Replay already verified the full output. Generate the compact tag stream
    // without copying the data file. Both files precede retirement of the base.
    pub fn commit(
        &self,
        id: Object,
        mut file: NamedTempFile,
        mut active: impl FnMut() -> bool,
    ) -> Result<PathBuf> {
        let (path, key) = self.object(id);
        let tags = path.with_extension("knj2");
        regular(&path)?;
        regular(&tags)?;
        if file.as_file().metadata()?.len() != id.1 {
            return Err(Error::Integrity);
        }
        file.as_file().sync_all()?;
        file.rewind()?;
        let mut index = self.temporary()?;
        let mut buf = vec![0; G as usize];
        for at in (0..id.1).step_by(G as usize) {
            if !active() {
                return Err(Error::Cancelled);
            }
            let data = &mut buf[..G.min(id.1 - at) as usize];
            file.read_exact(data)?;
            index.write_all(authenticate(&key, at, data).as_bytes())?;
        }
        index.as_file().sync_all()?;
        file.persist(&path).map_err(|e| Error::Io(e.error))?;
        index.persist(&tags).map_err(|e| Error::Io(e.error))?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(path)
    }
    pub fn retire(&self, keep: Option<Object>) -> Result<()> {
        for &id in &self.versions {
            if Some(id) == keep {
                continue;
            }
            let (path, _) = self.object(id);
            for p in [path.with_extension("knj2"), path] {
                regular(&p)?;
                match fs::remove_file(p) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }
    pub fn allowed_destination(&self, path: &Path) -> Result<()> {
        let parent = path.parent().ok_or(Error::Invalid)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if parent.canonicalize()?.starts_with(&self.directory) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
