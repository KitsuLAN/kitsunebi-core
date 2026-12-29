// SPDX-License-Identifier: AGPL-3.0-or-later
//! Dense random-access slots for sparse startup data. Slot addresses are hints,
//! never proof. Only the object key can authenticate the requested group.
use super::*;
use std::collections::HashMap;

pub(super) const STRIDE: u64 = G + 64;
type Id = [u8; 32];

pub(super) struct Pack {
    state: Mutex<State>,
    capacity: u64,
}

struct State {
    file: File,
    slots: HashMap<Id, u64>,
    next: u64,
    vacant: Vec<u64>,
}

// Include a header checksum so a torn address cannot permanently consume
// the last free slot. Data still require the full keyed group MAC.
fn header_check(address: &[u8]) -> [u8; 8] {
    blake3::hash(address).as_bytes()[..8].try_into().unwrap()
}

fn id(key: &Id, at: u64) -> Id {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(b"knj3/slot");
    h.update(&at.to_le_bytes());
    let mut slot = *h.finalize().as_bytes();
    let check = header_check(&slot[..24]);
    slot[24..].copy_from_slice(&check);
    slot
}

impl Pack {
    pub fn open(dir: &Path, installation: u64, secret: &Id, capacity: u64) -> Result<Self> {
        if capacity == 0 || capacity > 1 << 24 {
            return Err(Error::Limit);
        }
        let mut h = blake3::Hasher::new_keyed(secret);
        h.update(b"kitsunebi-http/packed/v1");
        h.update(&installation.to_le_bytes());
        let path = dir.join(format!("{}.knj3", h.finalize()));
        regular(&path)?;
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
        let next = file.metadata()?.len() / STRIDE;
        if next > capacity {
            return Err(Error::Limit);
        }
        let mut slots = HashMap::new();
        let mut vacant = Vec::new();
        for n in 0..next {
            let mut slot = [0; 32];
            file.seek(SeekFrom::Start(n * STRIDE))?;
            file.read_exact(&mut slot)?;
            if header_check(&slot[..24]) != slot[24..] || slots.contains_key(&slot) {
                vacant.push(n);
            } else {
                slots.insert(slot, n);
            }
        }
        Ok(Self {
            state: Mutex::new(State {
                file,
                slots,
                next,
                vacant,
            }),
            capacity,
        })
    }
    pub fn available(&self) -> u64 {
        let state = self.state.lock().unwrap();
        self.capacity - state.next + state.vacant.len() as u64
    }
    pub fn contains(&self, key: &Id, at: u64) -> bool {
        self.state.lock().unwrap().slots.contains_key(&id(key, at))
    }
    pub fn read(&self, key: &Id, at: u64, data: &mut [u8]) -> Result<bool> {
        let mut s = self.state.lock().unwrap();
        let wanted = id(key, at);
        let Some(&n) = s.slots.get(&wanted) else {
            return Ok(false);
        };
        s.file.seek(SeekFrom::Start(n * STRIDE))?;
        let mut header = [0; 64];
        match s
            .file
            .read_exact(&mut header)
            .and_then(|_| s.file.read_exact(data))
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
        let n = s
            .slots
            .get(&slot)
            .or_else(|| s.vacant.last())
            .copied()
            .unwrap_or(s.next);
        if n >= self.capacity {
            return Err(Error::Limit);
        }
        s.file.seek(SeekFrom::Start(n * STRIDE))?;
        let mut record = [0; STRIDE as usize];
        record[..32].copy_from_slice(&slot);
        record[32..64].copy_from_slice(authenticate(key, at, data).as_bytes());
        record[64..64 + data.len()].copy_from_slice(data);
        s.file.write_all(&record)?;
        if s.vacant.last() == Some(&n) {
            s.vacant.pop();
        }
        s.slots.insert(slot, n);
        s.next = s.next.max(n + 1);
        Ok(())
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
        assert_eq!(j.resume(&p, None)?.estimate().staged_disk, Some(2 * STRIDE));
        j.store(t, far, &[9; 731])?;
        j.store(t, 0, &[8; G as usize])?;
        assert!(matches!(j.store(t, G, &[0; G as usize]), Err(Error::Limit)));
        drop(j);
        let path = dir.path().read_dir()?.next().unwrap()?.path();
        assert_eq!(path.metadata()?.len(), 2 * STRIDE);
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
            .open(&path)?
            .set_len(2 * STRIDE - 1)?;
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, G);
        j.store(t, 0, &[8; G as usize])?;
        assert_eq!(path.metadata()?.len(), 2 * STRIDE);
        drop(j);
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .write_all(&[0; 32])?;
        let j = open()?;
        assert_eq!(j.resume(&p, None)?.estimate().pending, 731);
        j.store(t, far, &[9; 731])?;
        assert_eq!(path.metadata()?.len(), 2 * STRIDE);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "filesystem allocation benchmark"]
    fn sparse_allocation() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // Synthetic distribution, 16 objects and 1107 disjoint runs.
        let reverse = std::env::var_os("KN_REVERSE_RUNS").is_some();
        for mode in 1..=3 {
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
                "KNJ{mode} reverse={reverse} groups={groups} logical={logical} allocated={allocated} elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
        Ok(())
    }
}
