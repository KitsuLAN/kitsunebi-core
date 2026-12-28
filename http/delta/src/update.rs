// SPDX-License-Identifier: AGPL-3.0-or-later
//! Optional publisher hints. Only a target Bao proof can authorize local bytes.
use crate::{
    Error, Result,
    scan::{Extent, ScanReader, VERIFIED},
};
use fastcdc::v2020::StreamCDC;
use kitsunebi_core::tree::{self, GROUP, Step};
use serde::Serialize;
use std::io::{Seek, SeekFrom};
use std::{collections::HashMap, io::Read};

const G: u64 = GROUP as u64;
const MAX_RUNS: usize = 4096;
const HEADER: usize = 84;
pub const MAX_BYTES: usize = HEADER + MAX_RUNS * 24;
const MAX_CHUNKS: usize = 1 << 20;
pub type Object = ([u8; 32], u64);

#[derive(Clone, Copy, Debug)]
struct Run {
    old: u64,
    new: u64,
    len: u64,
}

/// A bounded map for a single ordered pair. Unlisted regions use the same offset.
#[derive(Debug)]
pub struct Update {
    previous: Object,
    target: Object,
    runs: Vec<Run>,
}

type Visitor<'a> = dyn FnMut(blake3::Hash, u64, u64) -> Result<()> + 'a;

// Index records are BLAKE3 + length (u64 LE), ordered and checked for
// continuity by the node. Bound the total independently of hash repetition.
fn indexed(mut input: impl Read, id: Object, visit: &mut Visitor<'_>) -> Result<Object> {
    let mut at = 0;
    let mut row = [0; 40];
    let mut count = 0;
    while at < id.1 {
        count += 1;
        if count > MAX_CHUNKS {
            return Err(Error::Limit);
        }
        input.read_exact(&mut row)?;
        let n = u64::from_le_bytes(row[32..].try_into().unwrap());
        if n == 0 || n > 262144 || n > id.1 - at {
            return Err(Error::Invalid);
        }
        visit(
            blake3::Hash::from_bytes(row[..32].try_into().unwrap()),
            at,
            n,
        )?;
        at += n;
    }
    if input.read(&mut [0])? != 0 {
        return Err(Error::Invalid);
    }
    Ok(id)
}

fn chunks(input: impl Read, visit: &mut Visitor<'_>) -> Result<Object> {
    let mut hash = blake3::Hasher::new();
    let mut size = 0;
    for chunk in StreamCDC::new(input, 16384, 65536, 262144) {
        let c = chunk.map_err(|e| Error::Io(std::io::Error::other(e)))?;
        let n = c.length as u64;
        visit(blake3::hash(&c.data), size, n)?;
        hash.update(&c.data);
        size += n;
    }
    Ok((*hash.finalize().as_bytes(), size))
}

impl Update {
    /// Publisher side. Read each input once, indexing at most 2^20 distinct chunks.
    pub fn build(old: impl Read, new: impl Read) -> Result<Self> {
        Self::match_chunks(|v| chunks(old, v), |v| chunks(new, v))
    }

    pub fn from_indexes(
        previous: Object,
        target: Object,
        old: impl Read,
        new: impl Read,
    ) -> Result<Self> {
        Self::match_chunks(|v| indexed(old, previous, v), |v| indexed(new, target, v))
    }

    fn match_chunks(
        old: impl FnOnce(&mut Visitor<'_>) -> Result<Object>,
        new: impl FnOnce(&mut Visitor<'_>) -> Result<Object>,
    ) -> Result<Self> {
        let mut index = HashMap::new();
        let previous = old(&mut |key, at, _| {
            if index.len() >= MAX_CHUNKS && !index.contains_key(&key) {
                return Err(Error::Limit);
            }
            index.entry(key).or_insert(at);
            Ok(())
        })?;
        let mut runs = Vec::new();
        let mut pending: Option<Run> = None;
        let mut flush = |r: Run, tail: bool| {
            // A CDC boundary can cut a Bao group. Merge before rounding inward.
            let skip = (G - r.new % G) % G;
            let end = if tail {
                r.new + r.len
            } else {
                (r.new + r.len) / G * G
            };
            if end > r.new + skip && runs.len() < MAX_RUNS {
                runs.push(Run {
                    old: r.old + skip,
                    new: r.new + skip,
                    len: end - r.new - skip,
                });
            }
        };
        let target = new(&mut |key, at, len| {
            let pos = index.get(&key).copied();
            if let Some(r) = pending.as_mut() {
                if pos == Some(r.old + r.len) {
                    r.len += len;
                    return Ok(());
                }
                flush(*r, false);
            }
            pending = pos
                .filter(|&old| old != at)
                .map(|old| Run { old, new: at, len });
            Ok(())
        })?;
        if let Some(r) = pending {
            flush(r, true)
        }
        if previous == target {
            runs.clear()
        }
        Ok(Self {
            previous,
            target,
            runs,
        })
    }
    /// Extend a CDC anchor across the partial groups lost to rounding and
    /// adjacent unmatched chunks. Bound additional comparison to 1 MiB per edge.
    pub fn refine(&mut self, mut old: impl Read + Seek, mut new: impl Read + Seek) -> Result<()> {
        let mut a = [0u8; GROUP];
        let mut b = [0u8; GROUP];
        let mut equal = |src, dst, n: usize| -> Result<bool> {
            read_exact_at(&mut old, src, &mut a[..n])?;
            read_exact_at(&mut new, dst, &mut b[..n])?;
            Ok(a[..n] == b[..n])
        };
        let mut last = 0;
        for i in 0..self.runs.len() {
            let limit = self.runs.get(i + 1).map_or(self.target.1, |r| r.new);
            let r = &mut self.runs[i];
            for _ in 0..(1 << 20) / GROUP {
                if r.old < G || r.new - last < G || !equal(r.old - G, r.new - G, GROUP)? {
                    break;
                }
                r.old -= G;
                r.new -= G;
                r.len += G;
            }
            for _ in 0..(1 << 20) / GROUP {
                let n = G.min(limit - (r.new + r.len));
                if n == 0
                    || self.previous.1 - (r.old + r.len) < n
                    || !equal(r.old + r.len, r.new + r.len, n as usize)?
                {
                    break;
                }
                r.len += n;
            }
            last = r.new + r.len;
        }
        Ok(())
    }
    pub fn previous(&self) -> Object {
        self.previous
    }
    pub fn target(&self) -> Object {
        self.target
    }
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = b"KNM1".to_vec();
        for (root, size) in [self.previous, self.target] {
            b.extend(root);
            b.extend(size.to_le_bytes());
        }
        for r in &self.runs {
            for n in [r.old, r.new, r.len] {
                b.extend(n.to_le_bytes())
            }
        }
        b
    }
    /// Both expected identities come from the caller, never from untrusted hints.
    pub fn decode(b: &[u8], previous: Object, target: Object) -> Result<Self> {
        if b.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        if !b.starts_with(b"KNM1") || b.len() < HEADER || (b.len() - HEADER) % 24 != 0 {
            return Err(Error::Invalid);
        }
        let mut map = Self {
            previous,
            target,
            runs: vec![],
        };
        if map.encode() != b[..HEADER] {
            return Err(Error::Stale);
        }
        let mut last = 0;
        for row in b[HEADER..].chunks_exact(24) {
            let get = |i: usize| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
            let r = Run {
                old: get(0),
                new: get(8),
                len: get(16),
            };
            let end = r.new.checked_add(r.len).ok_or(Error::Invalid)?;
            if r.len == 0
                || r.new < last
                || r.new % G != 0
                || end > target.1
                || (end != target.1 && end % G != 0)
                || r.old.checked_add(r.len).is_none_or(|v| v > previous.1)
            {
                return Err(Error::Invalid);
            }
            last = end;
            map.runs.push(r);
        }
        Ok(map)
    }
    pub fn ranges(&self) -> Vec<Extent> {
        let mut out = vec![];
        let mut at = 0;
        for end in self
            .runs
            .iter()
            .flat_map(|r| [r.new, r.new + r.len])
            .chain([self.target.1])
        {
            if end > at {
                out.push(Extent {
                    offset: at,
                    len: end - at,
                    status: VERIFIED,
                });
            }
            at = end;
        }
        out
    }
    pub(crate) fn source(&self, at: u64) -> u64 {
        let i = self.runs.partition_point(|r| r.new + r.len <= at);
        match self.runs.get(i) {
            Some(r) if at >= r.new => r.old + (at - r.new),
            _ => at,
        }
    }
    pub fn reader<'a, R: ScanReader>(&'a self, reader: &'a mut R) -> impl ScanReader + 'a {
        Mapped(self, reader)
    }
}

// The scanner never joins adjacent input extents. Only read offsets are
// translated; diagnostics, cancellation and approvals stay in target coordinates.
struct Mapped<'a, R>(&'a Update, &'a mut R);
impl<R: ScanReader> ScanReader for Mapped<'_, R> {
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize> {
        let old = self.0.source(at);
        let n = self.0.previous.1.saturating_sub(old).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let got = self.1.read_at(old, &mut buf[..n])?;
        if got > n {
            return Err(Error::Invalid);
        }
        Ok(got)
    }
    fn run(&mut self, e: Extent, need: bool) -> Result<()> {
        self.1.run(e, need)
    }
    fn progress(&mut self, a: u64, b: u64) -> Result<()> {
        self.1.progress(a, b)
    }
}

#[derive(Default, Debug, Serialize)]
pub struct Cost {
    pub data_bytes: u64,
    pub proof_bytes: u64,
    pub metadata_bytes: u64,
    pub requests: u64,
    pub local_bytes: u64,
}

impl Cost {
    pub fn full(size: u64) -> Self {
        let mut full = Cost::default();
        for at in (0..size).step_by(1 << 20) {
            full.request(size, at, size.min(at.saturating_add(1 << 20)))
        }
        full
    }

    fn request(&mut self, size: u64, at: u64, end: u64) {
        self.requests += 1;
        self.data_bytes += end - at;
        self.proof_bytes += 8 + 64
            * tree::plan(size, at, end)
                .2
                .iter()
                .filter(|s| matches!(s, Step::Parent(_)))
                .count() as u64;
    }
    /// Equivalent network bytes. Prices may be zero for a bandwidth-only comparison.
    pub fn score(&self, per_request: u64, per_mib_read: u64) -> u128 {
        self.data_bytes as u128
            + self.proof_bytes as u128
            + self.metadata_bytes as u128
            + self.requests as u128 * per_request as u128
            + ((self.local_bytes as u128 * per_mib_read as u128) >> 20)
    }
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub previous: String,
    pub target: String,
    pub size: u64,
    pub runs: usize,
    pub moved_bytes: u64,
    pub temp_bytes: u64,
    pub full: Cost,
    pub aligned: Cost,
    pub mapped: Cost,
}
impl Analysis {
    pub fn choose(&self, per_request: u64, per_mib_read: u64) -> (&'static str, &Cost) {
        [
            ("full", &self.full),
            ("aligned", &self.aligned),
            ("mapped", &self.mapped),
        ]
        .into_iter()
        .min_by_key(|(_, c)| c.score(per_request, per_mib_read))
        .unwrap()
    }
}

fn read_exact_at(file: &mut (impl Read + Seek), at: u64, b: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(b)?;
    Ok(())
}

impl Update {
    /// Offline publisher check with a cold cache. Compare every proposed copy
    /// with the authoritative target and replay missing groups from that target.
    pub fn analyze(&self, mut old: impl Read + Seek, mut new: impl Read) -> Result<Analysis> {
        old.rewind()?;
        let mut hash = blake3::Hasher::new();
        if std::io::copy(&mut old, &mut hash)? != self.previous.1
            || hash.finalize().as_bytes() != &self.previous.0
        {
            return Err(Error::Stale);
        }
        let size = self.target.1;
        let full = Cost::full(size);
        let meta = tree::outboard_len(size);
        let mut aligned = Cost {
            metadata_bytes: meta,
            requests: u64::from(meta > 0),
            ..Default::default()
        };
        let mut mapped = Cost {
            metadata_bytes: meta + self.encode().len() as u64,
            requests: aligned.requests + 1,
            ..Default::default()
        };
        let mut moved_bytes = 0;
        let mut replay = blake3::Hasher::new();
        let mut target = [0; GROUP];
        let mut candidate = [0; GROUP];
        for at in (0..size).step_by(GROUP) {
            let n = (size - at).min(G);
            let want = &mut target[..n as usize];
            let buf = &mut candidate[..n as usize];
            new.read_exact(want)?;
            let available = self.previous.1.saturating_sub(at).min(n);
            aligned.local_bytes += available;
            let matched = if available == n {
                read_exact_at(&mut old, at, buf)?;
                buf == want
            } else {
                false
            };
            if !matched {
                aligned.request(size, at, at + n)
            }
            let source = self.source(at);
            let copied = if source != at {
                read_exact_at(&mut old, source, buf)?;
                if buf != want {
                    return Err(Error::Integrity);
                }
                moved_bytes += n;
                mapped.local_bytes += n;
                true
            } else {
                mapped.local_bytes += available;
                matched
            };
            if !copied {
                mapped.request(size, at, at + n)
            }
            replay.update(if copied { buf } else { want });
        }
        if new.read(&mut [0])? != 0 || replay.finalize().as_bytes() != &self.target.0 {
            return Err(Error::Integrity);
        }
        Ok(Analysis {
            previous: blake3::Hash::from(self.previous.0).to_string(),
            target: blake3::Hash::from(self.target.0).to_string(),
            size,
            runs: self.run_count(),
            moved_bytes,
            temp_bytes: size,
            full,
            aligned,
            mapped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn index(data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![];
        chunks(data, &mut |hash, _, len| {
            bytes.extend(hash.as_bytes());
            bytes.extend(len.to_le_bytes());
            Ok(())
        })
        .unwrap();
        bytes
    }
    #[test]
    fn indexed_and_streamed_maps_match() {
        let mut a = vec![0; 2 * 1024 * 1024 + 731];
        blake3::Hasher::new()
            .update(b"indexed")
            .finalize_xof()
            .fill(&mut a);
        let mut b = a.clone();
        b.rotate_right(3);
        let ordinary = Update::build(&a[..], &b[..]).unwrap();
        let parse = |left: &[u8], right: &[u8]| {
            Update::from_indexes(ordinary.previous(), ordinary.target(), left, right)
        };
        let (x, y) = (index(&a), index(&b));
        let map = parse(&x, &y).unwrap();
        assert_ne!(map.run_count(), 0);
        assert_eq!(map.encode(), ordinary.encode());
        assert!(parse(&x[..x.len() - 1], &y).is_err());
        let mut extra = y.clone();
        extra.push(0);
        assert!(parse(&x, &extra).is_err());
        let mut bad = x.clone();
        bad[32..40].fill(0);
        assert!(parse(&bad, &y).is_err());
        bad[32..40].fill(255);
        assert!(parse(&bad, &y).is_err());
    }
}
