// SPDX-License-Identifier: AGPL-3.0-or-later
//! Two-ended offline exchange. Local state and the exchange file require one writer.
//! Only use a dedicated CAS containing redistributable objects.
use super::{Assembly, Exporter, G, MAX_SIZE, parent, regular};
use crate::{
    Error, Manifest, Result,
    catalog::{Catalog, Policy},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

type Hash = [u8; 32];
const META: usize = 16 * 1024 * 1024;
const FILES: usize = 200_000;
const TREE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

pub struct Exchange<'a> {
    pub catalog: &'a Catalog,
    pub policy: Policy<'a>,
    pub objects: &'a Path,
    pub side: Side,
    pub quota: u64,
    pub priority: &'a [Hash],
}

#[derive(Default, Debug)]
pub struct Stats {
    pub sequence: u64,
    pub withdrawn: bool,
    pub objects: usize,
    pub missing: usize,
    pub received: u64,
    pub sent: u64,
    pub damaged: usize,
    /// Fits an empty trip, but not the remaining space this time.
    pub deferred: usize,
    /// Requires a larger quota or an explicit split with kn-carry pack.
    pub oversized: usize,
    pub carrier_bytes: u64,
}

fn path(dir: &Path, hash: Hash) -> PathBuf {
    dir.join(blake3::Hash::from(hash).to_hex().as_str())
}

fn block(input: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut buf = [0; 4];
    input.read_exact(&mut buf)?;
    let len = u32::from_le_bytes(buf) as usize;
    if len > limit {
        return Err(Error::Limit);
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn put(out: &mut impl Write, data: &[u8]) -> Result<()> {
    out.write_all(&(data.len() as u32).to_le_bytes())?;
    out.write_all(data)?;
    Ok(())
}
fn token(input: &mut impl Read) -> Result<String> {
    String::from_utf8(block(input, 4096)?).map_err(|_| Error::Integrity)
}
fn check(cancel: &mut impl FnMut() -> bool) -> Result<()> {
    if cancel() {
        return Err(Error::Cancelled);
    }
    Ok(())
}
fn available(
    file: &Path,
    hash: Hash,
    size: u64,
    cancel: &mut impl FnMut() -> bool,
) -> Result<bool> {
    let mut f = match regular(file) {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    if f.metadata()?.len() != size {
        return Ok(false);
    }
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0; 65536];
    let mut left = size;
    while left > 0 {
        check(cancel)?;
        let n = left.min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(h.finalize().as_bytes() == &hash)
}

// One parent pair per ancestor of each group. A full power-of-two subtree
// contributes n * log2(n) pairs, so this takes at most log2(n) steps.
fn pack_size(size: u64) -> u64 {
    let mut n = size.div_ceil(G);
    let mut total = 60 + size + 8 * n;
    while n > 1 {
        let d = (n - 1).ilog2();
        let left = 1u64 << d;
        total += 64 * (n + left * u64::from(d));
        n -= left;
    }
    total
}

fn graph(
    root: Hash,
    name: &str,
    dir: &Path,
    mut input: Option<&mut impl Read>,
    out: &mut Vec<u8>,
) -> Result<Vec<(Hash, u64)>> {
    let mut queue = VecDeque::from([root]);
    let mut seen = BTreeSet::from([root]);
    let mut objects = BTreeMap::new();
    let mut includes = 0;
    while let Some(hash) = queue.pop_front() {
        let limit = META.checked_sub(out.len() + 4).ok_or(Error::Limit)?;
        let file = path(dir, hash);
        let raw = if let Some(source) = input.as_mut() {
            block(source, limit)?
        } else {
            let mut raw = Vec::new();
            regular(&file)?
                .take(limit as u64 + 1)
                .read_to_end(&mut raw)?;
            if raw.len() > limit {
                return Err(Error::Limit);
            }
            raw
        };
        if blake3::hash(&raw).as_bytes() != &hash {
            return Err(Error::Integrity);
        }
        let doc = Manifest::parse(&raw).map_err(|_| Error::Integrity)?;
        if hash == root && doc.name != name {
            return Err(Error::Integrity);
        }
        for child in doc.includes {
            if seen.insert(child) {
                includes += 1;
                if includes > 256 {
                    return Err(Error::Limit);
                }
                queue.push_back(child);
            }
        }
        for f in doc.files {
            if f.size > MAX_SIZE || objects.len() >= FILES && !objects.contains_key(&f.blake3) {
                return Err(Error::Limit);
            }
            if objects
                .insert(f.blake3, f.size)
                .is_some_and(|s| s != f.size)
            {
                return Err(Error::Integrity);
            }
        }
        if input.is_some() {
            let mut tmp = NamedTempFile::new_in(dir)?;
            tmp.write_all(&raw)?;
            tmp.as_file().sync_all()?;
            tmp.persist(file).map_err(|e| Error::Io(e.error))?;
        }
        put(out, &raw)?;
    }
    Ok(objects.into_iter().collect())
}

impl Exchange<'_> {
    /// Receive verified CAS files, then atomically replace the dedicated shuttle.
    /// Returning true from cancel stops the exchange. Valid local imports survive.
    pub fn sync(&self, carrier: &Path, mut cancel: impl FnMut() -> bool) -> Result<Stats> {
        check(&mut cancel)?;
        if !fs::symlink_metadata(self.objects)?.is_dir() {
            return Err(Error::Invalid);
        }
        let mut reader = match regular(carrier) {
            Ok(f) => Some(BufReader::new(f)),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let mut remote = None;
        if let Some(r) = reader.as_mut() {
            let mut magic = [0; 4];
            r.read_exact(&mut magic)?;
            if &magic != b"KNX1" {
                return Err(Error::Invalid);
            }
            let p = token(r)?;
            // A signed withdrawal is self-contained.
            let s = if crate::Pointer::verify(&p).is_ok_and(|p| p.manifest.is_none()) {
                String::new()
            } else {
                token(r)?
            };
            remote = Some((p, s));
        }
        let doc = self.catalog.offline(
            remote.as_ref().map(|(p, s)| (p.as_str(), s.as_str())),
            &self.policy,
        )?;
        let mut stats = Stats {
            sequence: doc.pointer.seq,
            withdrawn: doc.pointer.manifest.is_none(),
            ..Default::default()
        };
        let mut meta = b"KNX1".to_vec();
        put(&mut meta, doc.token.as_bytes())?;
        let mut send = Vec::new();
        if let Some(root) = doc.pointer.manifest {
            put(&mut meta, doc.sources.as_bytes())?;
            let side = match self.side {
                Side::A => 0,
                Side::B => 1,
            };
            meta.push(side);
            let mut incoming = reader.as_mut().filter(|_| doc.incoming);
            if let Some(r) = incoming.as_mut() {
                if r.get_ref().metadata()?.len() > self.quota {
                    return Err(Error::Limit);
                }
                let mut prev = [0];
                r.read_exact(&mut prev)?;
                if prev[0] > 1 {
                    return Err(Error::Invalid);
                }
                if prev[0] == side {
                    return Err(Error::OperationReused);
                }
            }
            let objects = graph(
                root,
                &doc.pointer.name,
                self.objects,
                incoming.as_deref_mut(),
                &mut meta,
            )?;
            stats.objects = objects.len();
            let mut wants = vec![0; objects.len()];
            if let Some(r) = incoming {
                r.read_exact(&mut wants)?;
                if wants.iter().any(|w| *w > 2) {
                    return Err(Error::Invalid);
                }
                let mut seen = BTreeSet::new();
                let mut buf = [0; 4];
                r.read_exact(&mut buf)?;
                let count = u32::from_le_bytes(buf) as usize;
                if count > objects.len() {
                    return Err(Error::Limit);
                }
                for _ in 0..count {
                    check(&mut cancel)?;
                    r.read_exact(&mut buf)?;
                    let i = u32::from_le_bytes(buf) as usize;
                    let &(hash, size) = objects.get(i).ok_or(Error::Integrity)?;
                    if !seen.insert(i) {
                        return Err(Error::Integrity);
                    }
                    let len = pack_size(size);
                    if len > self.quota {
                        return Err(Error::Integrity);
                    }
                    let mut frame = Read::take(&mut *r, len);
                    let dest = path(self.objects, hash);
                    if !available(&dest, hash, size, &mut cancel)? {
                        let mut assembly = Assembly::new(&dest, hash, size)?;
                        assembly.ingest(&mut frame, |_| !cancel())?;
                        let report = assembly.report();
                        if report.missing_bytes == 0
                            && report.skipped_files == 0
                            && frame.limit() == 0
                        {
                            assembly.publish(|_, _| !cancel())?;
                            stats.received += size;
                        } else {
                            stats.damaged += 1;
                        }
                    }
                    if frame.limit() != 0 {
                        let mut discard = [0u8; 16384];
                        while frame.limit() != 0 {
                            check(&mut cancel)?;
                            if frame.read(&mut discard)? == 0 {
                                return Err(Error::Integrity);
                            }
                        }
                    }
                }
                if r.read(&mut [0])? != 0 {
                    return Err(Error::Integrity);
                }
            }
            let priority: BTreeSet<_> = self.priority.iter().copied().collect();
            for (i, &(hash, size)) in objects.iter().enumerate() {
                check(&mut cancel)?;
                let important = priority.contains(&hash);
                if available(&path(self.objects, hash), hash, size, &mut cancel)? {
                    meta.push(0);
                    if wants[i] != 0 {
                        send.push((std::cmp::Reverse((wants[i], important)), size, i, hash));
                    }
                } else {
                    stats.missing += 1;
                    meta.push(if important { 2 } else { 1 });
                }
            }
            self.catalog.accept_offline(&doc)?;
        }
        drop(reader);
        send.sort_unstable();
        let mut used = meta.len() as u64 + if stats.withdrawn { 0 } else { 4 };
        if used > self.quota {
            return Err(Error::Limit);
        }
        let room = self.quota - used;
        send.retain(|&(_, size, _, _)| {
            let cost = pack_size(size) + 4;
            if cost > room || kitsunebi_core::tree::outboard_len(size) > TREE {
                stats.oversized += 1;
                false
            } else if cost > self.quota - used {
                stats.deferred += 1;
                false
            } else {
                used += cost;
                true
            }
        });
        let mut tmp = NamedTempFile::new_in(parent(carrier))?;
        let mut out = BufWriter::new(tmp.as_file_mut());
        out.write_all(&meta)?;
        if !stats.withdrawn {
            out.write_all(&(send.len() as u32).to_le_bytes())?;
        }
        for (_, size, i, hash) in send {
            let mut exporter = Exporter::open(&path(self.objects, hash), TREE, |_, _| !cancel())?;
            if exporter.identity() != (hash, size) {
                return Err(Error::Stale);
            }
            out.write_all(&(i as u32).to_le_bytes())?;
            exporter.encode(&mut out, 0..size, |_, _| !cancel())?;
            stats.sent += size;
        }
        out.flush()?;
        drop(out);
        check(&mut cancel)?;
        stats.carrier_bytes = tmp.as_file().metadata()?.len();
        if stats.carrier_bytes != used {
            return Err(Error::Integrity);
        }
        tmp.as_file().sync_all()?;
        tmp.persist(carrier).map_err(|e| Error::Io(e.error))?;
        Ok(stats)
    }
}

pub mod relay;
