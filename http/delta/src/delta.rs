// SPDX-License-Identifier: AGPL-3.0-or-later
//! KND1 operates on exact stored bytes. No container or codec semantics.
use crate::{
    Error, Result,
    update::{Cost, Object, Update},
};
use serde::Serialize;
use std::io::{Read, Seek, SeekFrom, Write};

const BLOCK: usize = 1 << 20;
const HEADER: u64 = 84;
const RECORD: u64 = 17;
const COPY: u8 = 0;
const RAW: u8 = 1;
const ZSTD: u8 = 2;
const XOR: u8 = 3;

#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub source: u64,
    pub target: u64,
    pub len: u64,
}

#[derive(Default, Debug, Serialize)]
pub struct Patch {
    pub root: String,
    pub size: u64,
    pub copied: u64,
    pub raw: u64,
    pub compressed: u64,
    pub xor: u64,
}
impl Patch {
    /// Cold verified download. Applying checks A, reads the patch twice and
    /// rereads A only for COPY and XOR. The caller budgets staging separately.
    pub fn cost(&self, previous_size: u64) -> Cost {
        let mut c = Cost::full(self.size);
        c.local_bytes = previous_size
            .saturating_add(self.size.saturating_mul(2))
            .saturating_add(self.copied)
            .saturating_add(self.xor);
        c
    }
}

fn header(a: Object, b: Object) -> Vec<u8> {
    let mut out = b"KND1".to_vec();
    for (root, size) in [a, b] {
        out.extend(root);
        out.extend(size.to_le_bytes());
    }
    out
}

fn input(file: &mut (impl Read + Seek), at: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(buf)?;
    Ok(())
}

pub fn build(
    map: &Update,
    old: impl Read + Seek,
    new: impl Read,
    output: impl Write,
) -> Result<Patch> {
    let spans = map.ranges().into_iter().filter_map(|r| {
        let source = map.source(r.offset);
        (source != r.offset).then_some(Span {
            source,
            target: r.offset,
            len: r.len,
        })
    });
    build_with_spans(map.previous(), map.target(), spans, old, new, output)
}

/// A publisher may supply its own ordered non-overlapping physical ranges,
/// for example sector matches. Uncovered bytes use the same offset in A.
pub fn build_with_spans(
    previous: Object,
    target: Object,
    spans: impl IntoIterator<Item = Span>,
    mut old: impl Read + Seek,
    mut new: impl Read,
    mut output: impl Write,
) -> Result<Patch> {
    let mut h = blake3::Hasher::new();
    old.rewind()?;
    if std::io::copy(&mut old, &mut h)? != previous.1 || h.finalize().as_bytes() != &previous.0 {
        return Err(Error::Stale);
    }
    let mut result = Patch::default();
    let mut digest = blake3::Hasher::new();
    let mut emit = |bytes: &[u8]| -> Result<()> {
        output.write_all(bytes)?;
        digest.update(bytes);
        result.size += bytes.len() as u64;
        Ok(())
    };
    emit(&header(previous, target))?;
    let mut data = vec![0; BLOCK];
    let mut base = vec![0; BLOCK];
    let mut encoder = zstd::bulk::Compressor::new(3)?;
    let mut b_hash = blake3::Hasher::new();
    let mut at = 0;
    let mut spans = spans.into_iter().peekable();
    while at < target.1 {
        let (mut src, end) = match spans.peek() {
            Some(r)
                if r.target < at
                    || r.len == 0
                    || r.target.checked_add(r.len).is_none_or(|v| v > target.1)
                    || r.source.checked_add(r.len).is_none_or(|v| v > previous.1) =>
            {
                return Err(Error::Invalid);
            }
            Some(r) if r.target == at => {
                let r = spans.next().unwrap();
                (r.source, at + r.len)
            }
            Some(r) => (at, r.target),
            None => (at, target.1),
        };
        while at < end {
            // Do not lose the old prefix when a new tail extends beyond EOF.
            let mut n = (end - at).min(BLOCK as u64);
            if src < previous.1 {
                n = n.min(previous.1 - src);
            }
            let n = n as usize;
            let bytes = &mut data[..n];
            new.read_exact(bytes)?;
            b_hash.update(bytes);
            let has_base = previous.1.saturating_sub(src) >= n as u64;
            let basis = &mut base[..n];
            if has_base {
                input(&mut old, src, basis)?
            }
            let (op, payload) = if has_base && basis == bytes {
                (COPY, Vec::new())
            } else {
                let literal = encoder.compress(bytes)?;
                let mut best = if literal.len() < n {
                    (ZSTD, literal)
                } else {
                    (RAW, bytes.to_vec())
                };
                if has_base {
                    for (dst, x) in basis.iter_mut().zip(bytes.iter()) {
                        *dst ^= x
                    }
                    let diff = encoder.compress(basis)?;
                    if diff.len() < best.1.len() {
                        best = (XOR, diff)
                    }
                }
                best
            };
            let count = n as u64;
            let from = match op {
                COPY => {
                    result.copied += count;
                    src
                }
                RAW => {
                    result.raw += count;
                    0
                }
                ZSTD => {
                    result.compressed += count;
                    0
                }
                _ => {
                    result.xor += count;
                    src
                }
            };
            emit(&[op])?;
            emit(&from.to_le_bytes())?;
            emit(&(n as u32).to_le_bytes())?;
            emit(&(payload.len() as u32).to_le_bytes())?;
            emit(&payload)?;
            src += count;
            at += count;
        }
    }
    if spans.next().is_some() {
        return Err(Error::Invalid);
    }
    if new.read(&mut [0])? != 0 || b_hash.finalize().as_bytes() != &target.0 {
        return Err(Error::Integrity);
    }
    output.flush()?;
    result.root = digest.finalize().to_string();
    Ok(result)
}

fn check(
    file: &mut (impl Read + Seek),
    id: Object,
    buf: &mut [u8],
    mut step: impl FnMut(u64) -> Result<()>,
) -> Result<bool> {
    file.rewind()?;
    let mut hash = blake3::Hasher::new();
    let mut at = 0;
    while at < id.1 {
        let n = (id.1 - at).min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        at += n as u64;
        step(at)?;
    }
    Ok(file.read(&mut [0])? == 0 && hash.finalize().as_bytes() == &id.0)
}

/// Offline replay. Output must be a private staging sink until success.
/// Applications publishing a file should use Session::apply_delta.
pub fn replay(
    previous: Object,
    target: Object,
    patch: Object,
    mut old: impl Read + Seek,
    mut delta: impl Read + Seek,
    mut output: impl Write,
    mut progress: impl FnMut(u64, u64) -> bool,
) -> Result<()> {
    let total = previous
        .1
        .checked_add(patch.1)
        .and_then(|v| v.checked_add(target.1))
        .ok_or(Error::Limit)?;
    let mut step = |at| {
        if progress(at, total) {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    };
    step(0)?;
    let mut buf = vec![0; BLOCK];
    if patch.1 < HEADER || !check(&mut delta, patch, &mut buf, &mut step)? {
        return Err(Error::Integrity);
    }
    delta.rewind()?;
    let mut raw = [0; HEADER as usize];
    delta.read_exact(&mut raw)?;
    if raw[..] != header(previous, target) {
        return Err(Error::Stale);
    }
    if !check(&mut old, previous, &mut buf, |n| step(patch.1 + n))? {
        return Err(Error::Stale);
    }
    let mut wire = blake3::Hasher::new();
    wire.update(&raw);
    let mut result = blake3::Hasher::new();
    let mut data = vec![0; BLOCK];
    let mut decoder = zstd::bulk::Decompressor::new()?;
    decoder.window_log_max(20)?;
    let mut at = 0;
    let mut left = patch.1 - HEADER;
    while at < target.1 {
        let mut row = [0; RECORD as usize];
        left = left.checked_sub(RECORD).ok_or(Error::Integrity)?;
        delta.read_exact(&mut row)?;
        wire.update(&row);
        let op = row[0];
        let src = u64::from_le_bytes(row[1..9].try_into().unwrap());
        let n = u32::from_le_bytes(row[9..13].try_into().unwrap()) as usize;
        let m = u32::from_le_bytes(row[13..].try_into().unwrap()) as usize;
        if n == 0
            || n > BLOCK
            || n as u64 > target.1 - at
            || m > n
            || !match op {
                COPY => m == 0,
                RAW => m == n && src == 0,
                ZSTD => m > 0 && src == 0,
                XOR => m > 0,
                _ => false,
            }
            || (matches!(op, COPY | XOR) && previous.1.saturating_sub(src) < n as u64)
        {
            return Err(Error::Integrity);
        }
        left = left.checked_sub(m as u64).ok_or(Error::Integrity)?;
        delta.read_exact(&mut buf[..m])?;
        wire.update(&buf[..m]);
        let out = &mut data[..n];
        match op {
            COPY => input(&mut old, src, out)?,
            RAW => out.copy_from_slice(&buf[..n]),
            _ => {
                let frame = &buf[..m];
                if zstd::zstd_safe::find_frame_compressed_size(frame) != Ok(m)
                    || decoder
                        .decompress_to_buffer(frame, out)
                        .map_err(|_| Error::Integrity)?
                        != n
                {
                    return Err(Error::Integrity);
                }
                if op == XOR {
                    input(&mut old, src, &mut buf[..n])?;
                    for (dst, x) in out.iter_mut().zip(&buf[..n]) {
                        *dst ^= x
                    }
                }
            }
        }
        output.write_all(out)?;
        result.update(out);
        at += n as u64;
        step(patch.1 + previous.1 + at)?;
    }
    if left != 0
        || delta.read(&mut [0])? != 0
        || wire.finalize().as_bytes() != &patch.0
        || result.finalize().as_bytes() != &target.0
    {
        return Err(Error::Integrity);
    }
    output.flush()?;
    Ok(())
}

pub struct Paths<'a> {
    pub source: &'a std::path::Path,
    pub patch: &'a std::path::Path,
    pub destination: &'a std::path::Path,
}

/// Costs for one eligible route. Leave unavailable/unauthorized routes out.
#[repr(C)]
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Offer {
    pub data_bytes: u64,
    pub proof_bytes: u64,
    pub metadata_bytes: u64,
    pub requests: u64,
    pub local_bytes: u64,
    pub temp_bytes: u64,
}
impl Offer {
    pub fn new(cost: &Cost, temp_bytes: u64) -> Self {
        Self {
            data_bytes: cost.data_bytes,
            proof_bytes: cost.proof_bytes,
            metadata_bytes: cost.metadata_bytes,
            requests: cost.requests,
            local_bytes: cost.local_bytes,
            temp_bytes,
        }
    }
    pub fn score(&self, p: Policy) -> u128 {
        let body = self.data_bytes as u128 + self.proof_bytes as u128 + self.metadata_bytes as u128;
        body.saturating_add(self.requests as u128 * p.request_price as u128)
            .saturating_add((self.local_bytes as u128 * p.read_mib_price as u128) >> 20)
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub request_price: u64,
    pub read_mib_price: u64,
    pub max_data: u64,
    pub max_temp: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            request_price: 0,
            read_mib_price: 0,
            max_data: u64::MAX,
            max_temp: u64::MAX,
        }
    }
}
pub fn choose(offers: &[Offer], policy: Policy) -> Result<usize> {
    offers
        .iter()
        .enumerate()
        .filter(|(_, o)| o.temp_bytes <= policy.max_temp && o.data_bytes <= policy.max_data)
        .min_by_key(|(_, o)| o.score(policy))
        .map(|(i, _)| i)
        .ok_or(Error::Limit)
}

pub fn compare(
    analysis: &crate::update::Analysis,
    delta: &Cost,
    policy: Policy,
) -> Result<(&'static str, Offer)> {
    let size = analysis.size;
    let offers = [
        Offer::new(&analysis.full, size),
        Offer::new(&analysis.aligned, size),
        Offer::new(&analysis.mapped, size),
        Offer::new(
            delta,
            size.checked_add(delta.data_bytes).ok_or(Error::Limit)?,
        ),
    ];
    let i = choose(&offers, policy)?;
    Ok((["full", "aligned", "mapped", "delta"][i], offers[i]))
}

/// KBI1 is a disposable offset index over a fully replayed bootstrap.
pub fn bootstrap_index(
    target: Object,
    patch: Object,
    mut input: impl Read + Seek,
    mut out: impl Write,
) -> Result<()> {
    input.rewind()?;
    let mut h = [0; HEADER as usize];
    input.read_exact(&mut h)?;
    if h[..] != header((*blake3::hash(&[]).as_bytes(), 0), target) {
        return Err(Error::Integrity);
    }
    out.write_all(b"KBI1")?;
    for (root, size) in [target, patch] {
        out.write_all(&root)?;
        out.write_all(&size.to_le_bytes())?;
    }
    let mut pos = HEADER;
    out.write_all(&pos.to_le_bytes())?;
    for at in (0..target.1).step_by(BLOCK) {
        input.seek(SeekFrom::Start(pos))?;
        let mut row = [0; RECORD as usize];
        input.read_exact(&mut row)?;
        let n = (target.1 - at).min(BLOCK as u64) as usize;
        let m = bootstrap_header(&row, n)?;
        pos = pos.checked_add(RECORD + m as u64).ok_or(Error::Integrity)?;
        if pos > patch.1 {
            return Err(Error::Integrity);
        }
        out.write_all(&pos.to_le_bytes())?;
    }
    if pos != patch.1 || input.seek(SeekFrom::End(0))? != pos {
        return Err(Error::Integrity);
    }
    out.flush()?;
    Ok(())
}

fn bootstrap_header(row: &[u8], expected: usize) -> Result<usize> {
    if row.len() < RECORD as usize
        || !(1..=BLOCK).contains(&expected)
        || row[1..9] != [0; 8]
        || u32::from_le_bytes(row[9..13].try_into().unwrap()) as usize != expected
    {
        return Err(Error::Integrity);
    }
    let m = u32::from_le_bytes(row[13..17].try_into().unwrap()) as usize;
    match row[0] {
        RAW if m == expected => Ok(m),
        ZSTD if m > 0 && m < expected => Ok(m),
        _ => Err(Error::Integrity),
    }
}

/// Decode a single literal record. The caller must authenticate it against B.
pub fn bootstrap_record(record: &[u8], expected: usize) -> Result<Vec<u8>> {
    let m = bootstrap_header(record, expected)?;
    let bytes = &record[RECORD as usize..];
    if bytes.len() != m {
        return Err(Error::Integrity);
    }
    if record[0] == RAW {
        return Ok(bytes.to_vec());
    }
    if zstd::zstd_safe::find_frame_compressed_size(bytes) != Ok(m) {
        return Err(Error::Integrity);
    }
    let mut decoder = zstd::bulk::Decompressor::new()?;
    decoder.window_log_max(20)?;
    let mut output = vec![0; expected];
    if decoder
        .decompress_to_buffer(bytes, output.as_mut_slice())
        .map_err(|_| Error::Integrity)?
        != expected
    {
        return Err(Error::Integrity);
    }
    Ok(output)
}

#[test]
fn indexed_bootstrap_frames() {
    let data = vec![7; BLOCK + 731];
    let b = (*blake3::hash(&data).as_bytes(), data.len() as u64);
    let mut patch = Vec::new();
    build_with_spans(
        (*blake3::hash(&[]).as_bytes(), 0),
        b,
        [],
        std::io::Cursor::new([]),
        data.as_slice(),
        &mut patch,
    )
    .unwrap();
    let mut index = Vec::new();
    bootstrap_index(
        b,
        (*blake3::hash(&patch).as_bytes(), patch.len() as u64),
        std::io::Cursor::new(&patch),
        &mut index,
    )
    .unwrap();
    assert_eq!(&index[..4], b"KBI1");
    assert_eq!(index.len(), 108);
    let at = u64::from_le_bytes(index[92..100].try_into().unwrap()) as usize;
    assert_eq!(bootstrap_record(&patch[at..], 731).unwrap(), data[BLOCK..]);
    assert!(bootstrap_record(&patch[at..], 732).is_err());
    patch[at] = COPY;
    assert!(bootstrap_record(&patch[at..], 731).is_err());
    assert!(bootstrap_record(&[], 731).is_err());
}
