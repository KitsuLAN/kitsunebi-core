// SPDX-License-Identifier: AGPL-3.0-or-later
//! KRS1 locators are untrusted hints. Never publish bytes based on these alone.
use crate::{Error, Result, update::Object};
use kitsunebi_core::tree::GROUP;
use std::io::{Read, Write};

const BASE: u64 = 0x9e3779b185ebca87;
pub const MAX_GROUPS: u64 = 1 << 20;
pub const NONE: u64 = u64::MAX;

pub fn index_size(size: u64) -> Result<u64> {
    let groups = size.div_ceil(GROUP as u64);
    if groups > MAX_GROUPS {
        return Err(Error::Limit);
    }
    Ok(44 + 16 * groups)
}
fn roll(data: &[u8]) -> u64 {
    data.iter()
        .fold(0u64, |h, &b| h.wrapping_mul(BASE).wrapping_add(b as u64))
}
fn number(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[..8].try_into().unwrap())
}
fn tag(data: &[u8]) -> u64 {
    number(blake3::hash(data).as_bytes())
}
/// KRS1 lookup key. Always check actual contents against the target Bao root.
pub fn signature(data: &[u8]) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&roll(data).to_le_bytes());
    bytes[8..].copy_from_slice(&tag(data).to_le_bytes());
    bytes
}
pub fn build(target: Object, mut input: impl Read, mut out: impl Write) -> Result<()> {
    index_size(target.1)?;
    out.write_all(b"KRS1")?;
    out.write_all(&target.0)?;
    out.write_all(&target.1.to_le_bytes())?;
    let mut hash = blake3::Hasher::new();
    let mut buf = vec![0; GROUP];
    for at in (0..target.1).step_by(GROUP) {
        let data = &mut buf[..(target.1 - at).min(GROUP as u64) as usize];
        input.read_exact(data)?;
        hash.update(data);
        out.write_all(&signature(data))?;
    }
    if input.read(&mut [0])? != 0 || *hash.finalize().as_bytes() != target.0 {
        return Err(Error::Stale);
    }
    out.flush()?;
    Ok(())
}

struct Windows {
    len: usize,
    power: u64,
    entries: Vec<(u64, u64, usize)>,
    filter: Vec<u64>,
    remaining: usize,
}
impl Windows {
    fn new(len: usize, bytes: &[u8], first: usize) -> Self {
        let mut entries: Vec<_> = bytes
            .chunks_exact(16)
            .enumerate()
            .map(|(i, d)| (number(d), number(&d[8..]), first + i))
            .collect();
        entries.sort_unstable();
        let mut filter = vec![0u64; entries.len().next_power_of_two().max(256)];
        let mask = filter.len() - 1;
        for &(key, _, _) in &entries {
            filter[bucket(key, mask)] |= bits(key);
        }
        Self {
            len,
            power: BASE.wrapping_pow(len as u32),
            remaining: entries.len(),
            entries,
            filter,
        }
    }

    fn search(
        &mut self,
        buf: &[u8],
        base: u64,
        carry: usize,
        offsets: &mut [u64],
        checks: &mut usize,
    ) -> Result<()> {
        if self.remaining == 0 || buf.len() < self.len {
            return Ok(());
        }
        // Only windows ending in newly read bytes. Include matches spanning two reads.
        let first = (carry + 1).saturating_sub(self.len);
        let mut key = roll(&buf[first..first + self.len]);
        let mask = self.filter.len() - 1;
        for pos in first..=buf.len() - self.len {
            if pos != first {
                key = key
                    .wrapping_mul(BASE)
                    .wrapping_sub((buf[pos - 1] as u64).wrapping_mul(self.power))
                    .wrapping_add(buf[pos + self.len - 1] as u64);
            }
            // Two bits in the same word keep negative lookups to one random load.
            let bits = bits(key);
            if self.filter[bucket(key, mask)] & bits != bits {
                continue;
            }
            let i = self.entries.partition_point(|e| e.0 < key);
            if i == self.entries.len() || self.entries[i].0 != key {
                continue;
            }
            if offsets[self.entries[i].2] != NONE {
                let end = self.entries.partition_point(|e| e.0 <= key);
                if self.entries[end - 1].1 == self.entries[i].1 {
                    continue;
                }
            }
            // Cap the cost of malicious hints or pathological input.
            *checks = checks.checked_sub(1).ok_or(Error::Limit)?;
            let id = (key, tag(&buf[pos..pos + self.len]));
            let start = self.entries.partition_point(|e| (e.0, e.1) < id);
            for &(h, t, index) in &self.entries[start..] {
                if (h, t) != id || offsets[index] != NONE {
                    break;
                }
                offsets[index] = base + pos as u64;
                self.remaining -= 1;
                if self.remaining == 0 {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}
fn bits(key: u64) -> u64 {
    (1 << (key >> 58)) | (1 << ((key >> 52) & 63))
}
fn bucket(key: u64, mask: usize) -> usize {
    ((key ^ (key >> 32)) as usize) & mask
}

/// Scan a bounded prefix. One candidate per target group, including duplicate groups.
pub fn locate(
    target: Object,
    index: &[u8],
    mut source: impl Read,
    limit: u64,
    mut progress: impl FnMut(u64, u64) -> bool,
) -> Result<Vec<u64>> {
    if index.len() as u64 != index_size(target.1)? || &index[..4] != b"KRS1" {
        return Err(Error::Integrity);
    }
    if index[4..36] != target.0 || number(&index[36..]) != target.1 {
        return Err(Error::Stale);
    }
    let count = (target.1 / GROUP as u64) as usize;
    let tail = (target.1 % GROUP as u64) as usize;
    let mut offsets = vec![NONE; count + usize::from(tail != 0)];
    let mut windows = Vec::new();
    let (main, last) = index[44..].split_at(count * 16);
    if count != 0 {
        windows.push(Windows::new(GROUP, main, 0))
    }
    if tail != 0 {
        windows.push(Windows::new(tail, last, count))
    }
    let mut buf = vec![0; GROUP + (1 << 18)];
    let mut done = 0;
    let mut carry = 0;
    let mut checks = 4 * offsets.len() + 4096;
    while done < limit {
        if !progress(done, limit) {
            return Err(Error::Cancelled);
        }
        let n = (limit - done).min(1 << 18) as usize;
        source.read_exact(&mut buf[carry..carry + n])?;
        for w in &mut windows {
            w.search(
                &buf[..carry + n],
                done - carry as u64,
                carry,
                &mut offsets,
                &mut checks,
            )?;
        }
        done += n as u64;
        let keep = (carry + n).min(GROUP - 1);
        buf.copy_within(carry + n - keep..carry + n, 0);
        carry = keep;
    }
    if !progress(done, limit) {
        return Err(Error::Cancelled);
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(data: &[u8]) -> (Object, Vec<u8>) {
        let target = (*blake3::hash(data).as_bytes(), data.len() as u64);
        let mut bytes = Vec::new();
        build(target, data, &mut bytes).unwrap();
        (target, bytes)
    }
    #[test]
    fn duplicate_reordered_boundary_and_tail() {
        let a = vec![42; GROUP];
        let b = vec![37; GROUP];
        let tail = vec![123; 731];
        let target = [&a[..], &b, &a, &tail].concat();
        let (id, index) = fixture(&target);
        let prefix = (1 << 18) - 117;
        let local = [&vec![0; prefix][..], &b, &tail, &[1; 7], &a].concat();
        let end = (prefix + GROUP + 731 + 7) as u64;
        let found = locate(id, &index, &local[..], local.len() as u64, |_, _| true).unwrap();
        assert_eq!(found, [end, prefix as u64, end, (prefix + GROUP) as u64]);
        let short = locate(id, &index, &local[..], end - 8, |_, _| true).unwrap();
        assert_eq!(short, [NONE, prefix as u64, NONE, NONE]);
    }
    #[test]
    fn malformed_stale_cancel_and_truncation() {
        let data = vec![1; GROUP * 18 + 1];
        let (id, index) = fixture(&data);
        assert!(matches!(
            locate(id, &index[1..], &data[..], id.1, |_, _| true),
            Err(Error::Integrity)
        ));
        assert!(matches!(
            locate(([1; 32], id.1), &index, &data[..], id.1, |_, _| true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            locate(id, &index, &data[..], id.1, |done, _| done == 0),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            locate(id, &index, &data[..], id.1 + 1, |_, _| true),
            Err(Error::Io(_))
        ));
        assert!(matches!(index_size(u64::MAX), Err(Error::Limit)));
        assert!(matches!(
            build(([0; 32], id.1), &data[..], Vec::new()),
            Err(Error::Stale)
        ));
        let found = locate(id, &index, &data[..], id.1, |_, _| true).unwrap();
        assert_eq!(found, vec![0; 19]);
    }
}
