// SPDX-License-Identifier: AGPL-3.0-or-later
//! KNE1: systematic Reed–Solomon (10+4) across aligned Bao groups.
//! Parity is untrusted. Only the original pinned root authorizes recovered bytes.
#![doc = include_str!("../../RECOVERY.md")]
use super::*;
use reed_solomon_erasure::galois_8::ReedSolomon;
use std::collections::BTreeMap;

pub mod placement;

const DATA: usize = 10;
const PARITY: usize = 4;
const STRIPE: u64 = DATA as u64 * G;
const FOOTER: usize = 48;

fn codec() -> Result<ReedSolomon> {
    ReedSolomon::new(DATA, PARITY).map_err(|_| Error::Invalid)
}

/// Exact total across all four files, including four copies of the outboard.
pub fn encoded_bytes(size: u64) -> Result<u64> {
    if size > MAX_SIZE {
        return Err(Error::Limit);
    }
    Ok((size.div_ceil(STRIPE) * G + tree::outboard_len(size) + FOOTER as u64) * PARITY as u64)
}

fn footer(root: [u8; 32], size: u64, index: usize) -> [u8; FOOTER] {
    let mut b = [0; FOOTER];
    b[..4].copy_from_slice(b"KNE1");
    b[4] = index as u8;
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b[16..].copy_from_slice(&root);
    b
}

#[derive(Clone, Copy, Debug)]
pub struct Lane {
    pub index: u8,
    pub root: [u8; 32],
    pub size: u64,
}

impl Exporter {
    /// Write 0.kne1 through 3.kne1 in an existing operator-selected directory.
    /// Each completed lane is independently publishable as a public object.
    pub fn write_recovery(
        &mut self,
        dir: &Path,
        budget: u64,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<Vec<Lane>> {
        let total = encoded_bytes(self.size)?;
        if total > budget {
            return Err(Error::Limit);
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(Error::Invalid);
        }
        let mut files = Vec::new();
        for index in 0..PARITY {
            let path = dir.join(format!("{index}.kne1"));
            if path.try_exists()? {
                return Err(Error::OperationReused);
            }
            files.push((path, NamedTempFile::new_in(dir)?, blake3::Hasher::new()));
        }
        let rs = codec()?;
        let mut data = vec![vec![0; GROUP]; DATA];
        let mut parity = vec![vec![0; GROUP]; PARITY];
        self.file.rewind()?;
        for start in (0..self.size).step_by(STRIPE as usize) {
            if !progress(start, self.size) {
                return Err(Error::Cancelled);
            }
            for (i, b) in data.iter_mut().enumerate() {
                let at = start + i as u64 * G;
                let n = self.size.saturating_sub(at).min(G) as usize;
                b[n..].fill(0);
                if n > 0 {
                    self.file.read_exact(&mut b[..n])?;
                    self.tree.verified_record(at, &b[..n]).ok_or(Error::Stale)?;
                }
            }
            rs.encode_sep(&data, &mut parity)
                .map_err(|_| Error::Integrity)?;
            for ((_, file, hash), block) in files.iter_mut().zip(&parity) {
                file.write_all(block)?;
                hash.update(block);
            }
        }
        if self.file.metadata()?.len() != self.size {
            return Err(Error::Stale);
        }
        for (index, (_, file, hash)) in files.iter_mut().enumerate() {
            for bytes in self.tree.as_bytes().chunks(256 * 1024) {
                if !progress(self.size, self.size) {
                    return Err(Error::Cancelled);
                }
                file.write_all(bytes)?;
                hash.update(bytes);
            }
            let tail = footer(self.root, self.size, index);
            file.write_all(&tail)?;
            hash.update(&tail);
            file.as_file().sync_all()?;
        }
        if !progress(self.size, self.size) {
            return Err(Error::Cancelled);
        }
        let mut lanes = Vec::new();
        for (index, (path, file, hash)) in files.into_iter().enumerate() {
            file.persist_noclobber(path)
                .map_err(|e| Error::Io(e.error))?;
            lanes.push(Lane {
                index: index as u8,
                root: *hash.finalize().as_bytes(),
                size: total / PARITY as u64,
            });
        }
        Ok(lanes)
    }
}

/// A lane may itself be only partially present in a KNJ1 journal.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    File(&'a Path),
    Packed(&'a Assembly),
}

enum Input<'a> {
    File(File),
    Packed(&'a Assembly, Option<(u64, Vec<u8>)>),
}

impl<'a> Input<'a> {
    fn open(src: Source<'a>, size: u64) -> Result<Option<Self>> {
        match src {
            Source::File(p) => {
                let f = match regular(p) {
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    other => other?,
                };
                Ok((f.metadata()?.len() == size).then_some(Self::File(f)))
            }
            Source::Packed(a) => {
                if a.packed.is_none() {
                    return Err(Error::Invalid);
                }
                Ok((a.size == size).then_some(Self::Packed(a, None)))
            }
        }
    }

    // Payload, 64-byte pairs and the footer never straddle a group boundary.
    fn read(&mut self, at: u64, b: &mut [u8]) -> Result<bool> {
        match self {
            Self::File(f) => {
                f.seek(SeekFrom::Start(at))?;
                match f.read_exact(b) {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
                    Err(e) => Err(e.into()),
                }
            }
            Self::Packed(a, cache) => {
                let start = at / G * G;
                if !a.present((start / G) as usize) {
                    return Ok(false);
                }
                if cache.as_ref().is_none_or(|(offset, _)| *offset != start) {
                    let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
                    let data = match j.read_group(*t, start) {
                        Err(Error::Integrity) => return Ok(false),
                        other => other?,
                    };
                    *cache = Some((start, data));
                }
                let (_, data) = cache.as_ref().ok_or(Error::Integrity)?;
                let pos = (at - start) as usize;
                b.copy_from_slice(data.get(pos..pos + b.len()).ok_or(Error::Invalid)?);
                Ok(true)
            }
        }
    }
}

#[derive(Default, Debug)]
pub struct Recovery {
    pub restored_bytes: u64,
    pub restored_groups: u64,
    pub missing_bytes: u64,
    pub insufficient_stripes: u64,
    pub unverified_stripes: u64,
    pub rejected_files: usize,
    pub rejected_candidates: u64,
}

fn proof_offsets(size: u64, at: u64) -> Vec<u64> {
    tree::plan(size, at, (at + G).min(size))
        .2
        .into_iter()
        .filter_map(|s| match s {
            tree::Step::Parent(pos) => Some(pos),
            tree::Step::Leaf(..) => None,
        })
        .collect()
}

type Pairs = BTreeMap<u64, [u8; 64]>;

fn verified(root: [u8; 32], size: u64, at: u64, data: &[u8], proofs: &[Pairs]) -> Option<Vec<u8>> {
    let offsets = proof_offsets(size, at);
    for pairs in proofs {
        let mut record = size.to_le_bytes().to_vec();
        for pos in &offsets {
            if let Some(pair) = pairs.get(pos) {
                record.extend_from_slice(pair);
            }
        }
        if record.len() != 8 + 64 * offsets.len() {
            continue;
        }
        record.extend_from_slice(data);
        if tree::decode(root, size, at, at + data.len() as u64, &record)
            .is_ok_and(|bytes| bytes == data)
        {
            return Some(record);
        }
    }
    None
}

/// Coordinates for fetching only the useful parts of a recovery object.
/// All offsets here are zero-based group numbers, not byte offsets.
#[derive(Debug)]
pub struct Need {
    pub stripe: u64,
    pub missing_groups: usize,
    /// Fetch these metadata groups from one available lane. Each other
    /// selected lane also needs its own final group for identification.
    pub metadata_groups: Vec<u64>,
    pub footer_group: u64,
}

impl Assembly {
    fn holes(&self, start: u64) -> Vec<usize> {
        (0..DATA)
            .filter(|&i| {
                start + i as u64 * G < self.size && !self.present((start / G) as usize + i)
            })
            .collect()
    }

    /// One item per incomplete stripe. More than four missing groups means
    /// that some originals must first be obtained from another source.
    pub fn recovery_needs(&self) -> impl Iterator<Item = Need> + '_ {
        let stripes = self.size.div_ceil(STRIPE);
        let footer_group = stripes + tree::outboard_len(self.size) / G;
        (0..stripes).filter_map(move |stripe| {
            let start = stripe * STRIPE;
            let holes = self.holes(start);
            if holes.is_empty() {
                return None;
            }
            let mut metadata_groups = vec![footer_group];
            for &i in &holes {
                metadata_groups.extend(
                    proof_offsets(self.size, start + i as u64 * G)
                        .into_iter()
                        .map(|pos| stripes + pos / G),
                );
            }
            metadata_groups.sort_unstable();
            metadata_groups.dedup();
            Some(Need {
                stripe,
                missing_groups: holes.len(),
                metadata_groups,
                footer_group,
            })
        })
    }

    fn staged(&mut self, at: u64) -> Result<Vec<u8>> {
        if let Some((j, t)) = &self.packed {
            return j.read_group(*t, at);
        }
        let mut b = vec![0; G.min(self.size - at) as usize];
        self.tmp.seek(SeekFrom::Start(at))?;
        self.tmp.read_exact(&mut b)?;
        Ok(b)
    }

    /// Repair independent stripes. Incomplete stripes stay missing. A partial
    /// result is safe to resume, but publish still requires full coverage.
    pub fn recover(
        &mut self,
        sources: &[Source<'_>],
        mut progress: impl FnMut(Report) -> bool,
    ) -> Result<Recovery> {
        if sources.len() > PARITY {
            return Err(Error::Limit);
        }
        if !progress(self.report) {
            return Err(Error::Cancelled);
        }
        let mut report = Recovery::default();
        if self.report.missing_bytes == 0 {
            return Ok(report);
        }
        let size = self.size;
        let length = encoded_bytes(size)? / PARITY as u64;
        let base = size.div_ceil(STRIPE) * G;
        let mut inputs = BTreeMap::new();
        for &src in sources {
            let Some(mut f) = Input::open(src, length)? else {
                report.rejected_files += 1;
                continue;
            };
            let mut tail = [0; FOOTER];
            if !f.read(length - FOOTER as u64, &mut tail)?
                || tail[4] as usize >= PARITY
                || tail != footer(self.root, size, tail[4] as usize)
                || inputs.contains_key(&tail[4])
            {
                report.rejected_files += 1;
                continue;
            }
            inputs.insert(tail[4], f);
        }
        let rs = codec()?;
        for start in (0..size).step_by(STRIPE as usize) {
            if self.report.missing_bytes == 0 {
                break;
            }
            if !progress(self.report) {
                return Err(Error::Cancelled);
            }
            let holes = self.holes(start);
            if holes.is_empty() {
                continue;
            }
            if holes.len() > inputs.len() {
                report.insufficient_stripes += 1;
                continue;
            }
            let mut shards = vec![None; DATA + PARITY];
            let mut available = 0u8;
            let mut proofs = Vec::new();
            for (&index, f) in &mut inputs {
                let mut bytes = vec![0; GROUP];
                if f.read(start / STRIPE * G, &mut bytes)? {
                    available |= 1 << index;
                    shards[DATA + index as usize] = Some(bytes);
                }
                let mut pairs = Pairs::new();
                for &i in &holes {
                    for pos in proof_offsets(size, start + i as u64 * G) {
                        if let std::collections::btree_map::Entry::Vacant(slot) = pairs.entry(pos) {
                            let mut pair = [0; 64];
                            if f.read(base + pos, &mut pair)? {
                                slot.insert(pair);
                            }
                        }
                    }
                }
                proofs.push(pairs);
            }
            if (available.count_ones() as usize) < holes.len() {
                report.insufficient_stripes += 1;
                continue;
            }
            for (i, slot) in shards.iter_mut().take(DATA).enumerate() {
                if holes.contains(&i) {
                    continue;
                }
                let at = start + i as u64 * G;
                let mut data = if at < size {
                    self.staged(at)?
                } else {
                    Vec::new()
                };
                data.resize(GROUP, 0);
                *slot = Some(data);
            }
            // At most C(4,2) = 6 candidate sets, even with hostile media.
            let mut done = false;
            for mask in 1u8..16 {
                if mask & available != mask || mask.count_ones() as usize != holes.len() {
                    continue;
                }
                if !progress(self.report) {
                    return Err(Error::Cancelled);
                }
                let mut attempt = shards.clone();
                for i in 0..PARITY {
                    if mask & (1 << i) == 0 {
                        attempt[DATA + i] = None;
                    }
                }
                rs.reconstruct_data(&mut attempt)
                    .map_err(|_| Error::Integrity)?;
                let mut records = Vec::new();
                for &i in &holes {
                    let at = start + i as u64 * G;
                    let len = G.min(size - at) as usize;
                    let bytes = &attempt[i].as_ref().ok_or(Error::Integrity)?[..len];
                    let Some(record) = verified(self.root, size, at, bytes, &proofs) else {
                        break;
                    };
                    records.push((at, bytes, record));
                }
                if records.len() != holes.len() {
                    report.rejected_candidates += 1;
                    continue;
                }
                for (at, bytes, record) in records {
                    self.remember_proof(at, &record)?;
                    self.store(at, bytes)?;
                    self.report.media_bytes += bytes.len() as u64;
                    report.restored_bytes += bytes.len() as u64;
                    report.restored_groups += 1;
                }
                done = true;
                break;
            }
            if !done {
                report.unverified_stripes += 1;
            }
        }
        if self.packed.is_some() {
            self.checkpoint()?;
        }
        report.missing_bytes = self.report.missing_bytes;
        Ok(report)
    }
}

#[test]
fn kne1_any_ten_of_fourteen() {
    let rs = codec().unwrap();
    let mut shards: Vec<Vec<u8>> = (0..14)
        .map(|i| {
            (0..67)
                .map(|j| ((i * 97 + j * 19) ^ (i * j)) as u8)
                .collect()
        })
        .collect();
    rs.encode(&mut shards).unwrap();
    let mut tested = 0;
    for lost in 0u16..(1 << 14) {
        if lost.count_ones() != 4 {
            continue;
        }
        let mut a: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(i, b)| (lost & (1 << i) == 0).then(|| b.clone()))
            .collect();
        rs.reconstruct_data(&mut a).unwrap();
        for i in 0..DATA {
            assert_eq!(a[i].as_ref(), Some(&shards[i]));
        }
        tested += 1;
    }
    assert_eq!(tested, 1001);
}
