// SPDX-License-Identifier: AGPL-3.0-or-later
//! KNJ1 packed storage. One dense file per occupied size class. Addresses are
//! only hints: every read checks the MAC under the requested object's key.
use super::*;
use std::collections::{BTreeMap, HashMap, HashSet};

const CLASSES: [u64; 13] = [
    16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 12288, 15360, G,
];
type Id = [u8; 32];

pub(super) fn stride(len: u64) -> u64 {
    64 + CLASSES[CLASSES.partition_point(|&n| n < len)]
}

fn id(key: &Id, at: u64) -> Id {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(b"knj1/packed/slot");
    h.update(&at.to_le_bytes());
    let mut slot = *h.finalize().as_bytes();
    let check = blake3::hash(&slot[..24]);
    slot[24..].copy_from_slice(&check.as_bytes()[..8]);
    slot
}

struct Bucket {
    file: File,
    width: u64,
    slots: HashMap<Id, u64>,
    vacant: Vec<u64>,
    next: u64,
}
impl Bucket {
    fn open(path: &Path, width: u64, limit: u64) -> Result<Self> {
        regular(path)?;
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let next = file.metadata()?.len() / width;
        if next > limit {
            return Err(Error::Limit);
        }
        let mut slots = HashMap::new();
        let mut vacant = Vec::new();
        for n in 0..next {
            let mut slot = [0; 32];
            file.seek(SeekFrom::Start(n * width))?;
            file.read_exact(&mut slot)?;
            // Interrupted compaction can leave two copies. The original
            // higher slot survives until all relocated data have been synced.
            if blake3::hash(&slot[..24]).as_bytes()[..8] != slot[24..] {
                vacant.push(n);
            } else if let Some(old) = slots.insert(slot, n) {
                vacant.push(old);
            }
        }
        Ok(Self {
            file,
            width,
            slots,
            vacant,
            next,
        })
    }

    fn remove(&mut self, ids: &[Id]) -> Result<()> {
        let mut holes: HashSet<_> = ids
            .iter()
            .filter_map(|k| self.slots.get(k).copied())
            .collect();
        if holes.is_empty() {
            return Ok(());
        }
        holes.extend(self.vacant.iter().copied());
        let end = self.next - holes.len() as u64;
        let mut tail = (end..self.next).filter(|n| !holes.contains(n));
        let mut moves = Vec::new();
        let mut buf = vec![0; self.width as usize];
        for &dst in holes.iter().filter(|&&n| n < end) {
            let src = tail.next().ok_or(Error::Integrity)?;
            self.file.seek(SeekFrom::Start(src * self.width))?;
            self.file.read_exact(&mut buf)?;
            let slot: Id = buf[..32].try_into().unwrap();
            if self.slots.get(&slot) != Some(&src) {
                return Err(Error::Integrity);
            }
            self.file.seek(SeekFrom::Start(dst * self.width))?;
            self.file.write_all(&buf)?;
            moves.push((slot, dst));
        }
        if !moves.is_empty() {
            self.file.sync_data()?;
        }
        self.file.set_len(end * self.width)?;
        self.next = end;
        self.vacant.clear();
        for k in ids {
            self.slots.remove(k);
        }
        self.slots.extend(moves);
        Ok(())
    }

    fn write(&mut self, slot: Id, tag: blake3::Hash, data: &[u8]) -> Result<()> {
        let n = self
            .slots
            .get(&slot)
            .or_else(|| self.vacant.last())
            .copied()
            .unwrap_or(self.next);
        let mut record = vec![0; self.width as usize];
        record[..32].copy_from_slice(&slot);
        record[32..64].copy_from_slice(tag.as_bytes());
        record[64..64 + data.len()].copy_from_slice(data);
        self.file.seek(SeekFrom::Start(n * self.width))?;
        self.file.write_all(&record)?;
        if self.vacant.last() == Some(&n) {
            self.vacant.pop();
        }
        self.slots.insert(slot, n);
        self.next = self.next.max(n + 1);
        Ok(())
    }
}

pub(super) struct Pack {
    prefix: PathBuf,
    state: Mutex<State>,
    pub capacity: u64,
}

#[derive(Default)]
struct State {
    buckets: BTreeMap<u64, Bucket>,
    victims: Vec<(u64, Id)>,
}

impl Pack {
    pub fn open(dir: &Path, installation: u64, secret: &Id, capacity: u64) -> Result<Self> {
        if capacity == 0 || capacity > 1 << 24 {
            return Err(Error::Limit);
        }
        let mut h = blake3::Hasher::new_keyed(secret);
        h.update(b"kitsunebi-http/packed/v1");
        h.update(&installation.to_le_bytes());
        let prefix = dir.join(format!("packed-{}", h.finalize()));
        let mut state = State::default();
        let mut free = capacity;
        for len in CLASSES {
            let width = stride(len);
            let path = prefix.with_extension(format!("{width}.knj1"));
            regular(&path)?;
            if path.try_exists()? {
                let b = Bucket::open(&path, width, capacity)?;
                free = free.checked_sub(b.slots.len() as u64).ok_or(Error::Limit)?;
                state.buckets.insert(width, b);
            }
        }
        Ok(Self {
            prefix,
            state: Mutex::new(state),
            capacity,
        })
    }

    // Only stage_set authorizes eviction. A preview never changes storage.
    pub fn prepare(&self, j: &Journal, p: &Plan) -> Result<()> {
        let mut pinned = HashSet::new();
        for r in p.runs() {
            let (_, key) = j.object(r.target)?;
            for at in (r.offset..r.offset + r.len).step_by(G as usize) {
                pinned.insert(id(&key, at));
            }
        }
        if pinned.len() as u64 > self.capacity {
            return Err(Error::Limit);
        }
        let mut s = self.state.lock().unwrap();
        s.victims = s
            .buckets
            .iter()
            .flat_map(|(&w, b)| b.slots.keys().map(move |&k| (w, k)))
            .filter(|(_, key)| !pinned.contains(key))
            .collect();
        Ok(())
    }

    pub fn usage(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap();
        let used = state.buckets.values().map(|b| b.next * b.width).sum();
        let count: u64 = state.buckets.values().map(|b| b.slots.len() as u64).sum();
        (used, self.capacity.saturating_sub(count))
    }

    pub fn contains(&self, key: &Id, at: u64, len: u64) -> bool {
        self.state
            .lock()
            .unwrap()
            .buckets
            .get(&stride(len))
            .is_some_and(|b| b.slots.contains_key(&id(key, at)))
    }

    pub fn sync(&self) -> Result<()> {
        for bucket in self.state.lock().unwrap().buckets.values() {
            bucket.file.sync_all()?;
        }
        Ok(())
    }

    pub fn release(&self, key: &Id, items: &[(u64, u64)]) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        for (&w, b) in &mut s.buckets {
            let ids: Vec<_> = items
                .iter()
                .filter(|(_, len)| stride(*len) == w)
                .map(|(at, _)| id(key, *at))
                .collect();
            b.remove(&ids)?;
        }
        Ok(())
    }

    pub fn read(&self, key: &Id, at: u64, data: &mut [u8]) -> Result<bool> {
        let mut s = self.state.lock().unwrap();
        let wanted = id(key, at);
        let Some(b) = s.buckets.get_mut(&stride(data.len() as u64)) else {
            return Ok(false);
        };
        let Some(&n) = b.slots.get(&wanted) else {
            return Ok(false);
        };
        b.file.seek(SeekFrom::Start(n * b.width))?;
        let mut header = [0; 64];
        match b
            .file
            .read_exact(&mut header)
            .and_then(|_| b.file.read_exact(data))
        {
            Ok(()) => {
                Ok(header[..32] == wanted
                    && authenticate(key, at, data).as_bytes() == &header[32..])
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn write(&self, key: &Id, at: u64, data: &[u8]) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        let slot = id(key, at);
        let w = stride(data.len() as u64);
        if !s
            .buckets
            .get(&w)
            .is_some_and(|b| b.slots.contains_key(&slot))
            && s.buckets
                .values()
                .map(|b| b.slots.len() as u64)
                .sum::<u64>()
                >= self.capacity
        {
            let (width, victim) = s.victims.pop().ok_or(Error::Limit)?;
            let old = s.buckets.get_mut(&width).ok_or(Error::Stale)?;
            if width == w {
                // In-place replacement needs neither an extra slot nor a
                // synchronous move of the unrelated last group.
                let at = old.slots.remove(&victim).ok_or(Error::Stale)?;
                old.vacant.push(at);
            } else {
                old.remove(&[victim])?;
            }
        }
        let b = match s.buckets.entry(w) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(Bucket::open(
                &self.prefix.with_extension(format!("{w}.knj1")),
                w,
                self.capacity,
            )?),
        };
        b.write(slot, authenticate(key, at, data), data)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::selection::delivery::Request;
    fn target(size: u64) -> Target {
        Target {
            scope: [1; 32],
            root: [2; 32],
            size,
            representation: 0,
        }
    }
    #[test]
    fn sparse_restart_and_slot_repair() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let open = || Journal::open_packed(dir.path(), 1, [7; 32], 2);
        let rev = Revision {
            snapshot: [1; 32],
            installation: 1,
            generation: 0,
        };
        let far = 8u64 << 30;
        let t = target(far + 731);
        let req = |offset, len| Request {
            target: t,
            offset,
            len,
            rank: 0,
            consumer: 1,
            required: true,
        };
        let p = plan(
            rev,
            &[req(0, G), req(far, 731)],
            Coverage {
                revision: rev,
                ranges: &[],
            },
        )?;
        let j = open()?;
        assert_eq!(
            j.resume(&p, None)?.estimate().staged_disk,
            Some(stride(G) + stride(731))
        );
        j.store(t, far, &[9; 731])?;
        j.store(t, 0, &[8; G as usize])?;
        assert!(matches!(j.store(t, G, &[0; G as usize]), Err(Error::Limit)));
        drop(j);
        let find = |n: u64| {
            dir.path()
                .read_dir()
                .unwrap()
                .flatten()
                .find(|f| f.metadata().unwrap().len() == stride(n))
                .unwrap()
                .path()
        };
        let path = find(731);
        let full = find(G);
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, 0);
        assert_eq!(j.read_group(t, far)?, [9; 731]);
        assert!(matches!(
            j.read_group(
                Target {
                    scope: [9; 32],
                    ..t
                },
                far
            ),
            Err(Error::Integrity)
        ));
        drop(j);
        let mut f = OpenOptions::new().write(true).open(&path)?;
        f.seek(SeekFrom::Start(64))?;
        f.write_all(&[1])?;
        drop(f);
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, 731);
        j.store(t, far, &[9; 731])?;
        drop(j);
        OpenOptions::new()
            .write(true)
            .open(&full)?
            .set_len(stride(G) - 1)?;
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, G);
        j.store(t, 0, &[8; G as usize])?;
        assert_eq!(path.metadata()?.len(), stride(731));
        drop(j);
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .write_all(&[0; 32])?;
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, 731);
        j.store(t, far, &[9; 731])?;
        assert_eq!(path.metadata()?.len(), stride(731));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "filesystem allocation benchmark"]
    fn sparse_allocation() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // Synthetic distribution, 16 objects and 1107 disjoint runs.
        let reverse = std::env::var_os("KN_REVERSE_RUNS").is_some();
        let first = if std::env::var_os("KN_PACKED_ONLY").is_some() {
            3
        } else {
            1
        };
        for mode in first..=3 {
            let dir = tempfile::tempdir()?;
            let j = match mode {
                1 => Journal::open(dir.path(), 1, [7; 32])?,
                2 => Journal::open_compact(dir.path(), 1, [7; 32])?,
                _ => Journal::open_packed(dir.path(), 1, [7; 32], 8466)?,
            };
            let mut data = [0; G as usize];
            let mut random = blake3::Hasher::new()
                .update(b"packed-bench-v1")
                .finalize_xof();
            let start = std::time::Instant::now();
            let mut groups = 0;
            for step in 0..1107u64 {
                let run = if reverse { 1106 - step } else { step };
                random.set_position((run * 8) * G);
                let t = Target {
                    root: [(run % 16) as u8; 32],
                    ..target(1 << 30)
                };
                for i in 0..7 + u64::from(run < 717) {
                    random.fill(&mut data);
                    j.store(t, ((run / 16) * 907 + i + 1) * G, &data)?;
                    groups += 1;
                }
            }
            assert_eq!(groups, 8466);
            drop(j);
            let mut logical = 0;
            let mut allocated = 0;
            for entry in dir.path().read_dir()? {
                let p = entry?.path();
                File::open(&p)?.sync_all()?;
                let m = p.metadata()?;
                logical += m.len();
                allocated += m.blocks() * 512;
            }
            println!(
                "KNJ1 layout={mode} reverse={reverse} groups={groups} logical={logical} allocated={allocated} elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod promotion_tests {
    use super::*;
    use crate::selection::delivery::Request;
    const REV: Revision = Revision {
        snapshot: [1; 32],
        installation: 42,
        generation: 0,
    };
    fn target(data: &[u8]) -> Target {
        Target {
            scope: [2; 32],
            root: *blake3::hash(data).as_bytes(),
            size: data.len() as u64,
            representation: 0,
        }
    }
    fn selected(t: Target, ranges: &[(u64, u64)]) -> Result<Plan> {
        let req: Vec<_> = ranges
            .iter()
            .map(|&(offset, len)| Request {
                target: t,
                offset,
                len,
                rank: 0,
                consumer: 1,
                required: true,
            })
            .collect();
        plan(
            REV,
            &req,
            Coverage {
                revision: REV,
                ranges: &[],
            },
        )
    }
    #[test]
    fn promote_resume_and_reclaim() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("stage");
        let open = || Journal::open_packed(&root, 42, [8; 32], 68);
        let full = || Journal::open_compact(&root, 42, [8; 32]);
        let q = InstallQueue::new(1, G, 0)?;
        let bytes: Vec<_> = (0..66 * G + 731).map(|i| (i % 251) as u8).collect();
        let t = target(&bytes);
        let other = target(&[7; G as usize]);
        let p = selected(t, &[(0, t.size)])?;
        let dest = dir.path().join("live");
        fs::write(&dest, b"old")?;
        {
            let from = open()?;
            let to = full()?;
            for (i, data) in bytes.chunks(G as usize).enumerate() {
                from.store(t, i as u64 * G, data)?;
            }
            from.store(other, 0, &[7; G as usize])?;
            let mut probe = 0;
            let result = to.promote_checked(&from, &q, &p, || {
                probe += 1;
                if probe == 67 {
                    Err(Error::Cancelled)
                } else {
                    Ok(())
                }
            });
            assert!(matches!(result, Err(Error::Cancelled)));
            assert_eq!(to.resume(&p, None)?.estimate().pending, 3 * G);
            assert_eq!(from.resume(&p, None)?.estimate().pending, t.size - 3 * G);
            assert_eq!(fs::read(&dest)?, b"old");
        }
        let from = open()?;
        let to = full()?;
        assert_eq!(from.read_group(other, 0)?, vec![7; G as usize]);
        assert_eq!(to.promote(&from, &q, &p, None)?.estimate().pending, 0);
        assert_eq!(to.promote(&from, &q, &p, None)?.estimate().pending, 0);
        assert_eq!(from.resume(&p, None)?.estimate().pending, t.size);
        let remaining: u64 = root
            .read_dir()?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("packed-"))
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert_eq!(remaining, stride(G));
        to.publish(&q, REV, t, &dest, None)?;
        assert_eq!(fs::read(dest)?, bytes);
        Ok(())
    }
    #[test]
    fn eviction_protects_active_plan_and_respects_writer_barrier() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let from = Journal::open_packed(dir.path(), 42, [8; 32], 2)?;
        let to = Journal::open_compact(dir.path(), 42, [8; 32])?;
        let q = InstallQueue::new(1, G, 0)?;
        let t = target(&vec![4; (3 * G + 3) as usize]);
        from.store(t, 0, &[4; G as usize])?;
        from.store(t, G, &[4; G as usize])?;
        let p = selected(t, &[(0, G), (2 * G, G)])?;
        assert_eq!(from.resume(&p, None)?.estimate().pending, G);
        assert!(from.read_group(t, G).is_ok());
        from.prepare_stage(&p)?;
        from.store(t, 2 * G, &[4; G as usize])?;
        assert!(from.read_group(t, G).is_err());
        assert_eq!(from.resume(&p, None)?.estimate().pending, 0);
        let p = selected(t, &[(0, G), (3 * G, 3)])?;
        from.prepare_stage(&p)?;
        from.store(t, 3 * G, &[4; 3])?;
        assert!(from.read_group(t, 2 * G).is_err());
        assert!(matches!(
            from.resume(&selected(t, &[(0, t.size)])?, None),
            Err(Error::Limit)
        ));
        q.freeze();
        assert!(matches!(to.promote(&from, &q, &p, None), Err(Error::Stale)));
        assert_eq!(from.resume(&p, None)?.estimate().pending, 0);
        Ok(())
    }
}
