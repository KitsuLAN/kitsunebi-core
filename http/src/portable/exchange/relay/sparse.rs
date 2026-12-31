// SPDX-License-Identifier: AGPL-3.0-or-later
//! Direct, bounded KNX2 replies. Each group is an independent Bao record.
use super::*;
use kitsunebi_core::tree;
use std::io::{Seek, SeekFrom};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sparse {
    pub index: u32,
    pub groups: Vec<u32>,
}

pub(super) fn validate(groups: &[u32], size: u64) -> Result<()> {
    if groups.is_empty()
        || groups.len() > MAX_REQUESTS
        || groups.windows(2).any(|p| p[0] >= p[1])
        || u64::from(*groups.last().unwrap()) * G >= size
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn record(size: u64, i: u32) -> (u64, u64, usize) {
    let at = u64::from(i) * G;
    let end = (at + G).min(size);
    let len = 8 + tree::plan(size, at, end)
        .2
        .iter()
        .map(|s| match s {
            tree::Step::Parent(_) => 64,
            tree::Step::Leaf(_, n) => *n,
        })
        .sum::<usize>();
    (at, end, len)
}

impl Sparse {
    pub fn bytes(&self, size: u64) -> Result<u64> {
        validate(&self.groups, size)?;
        Ok(self.groups.iter().map(|&i| record(size, i).2 as u64).sum())
    }

    pub fn fit(&mut self, size: u64, limit: u64) -> Result<u64> {
        validate(&self.groups, size)?;
        let mut used = b",\"sparse\":".len() as u64
            + serde_json::to_vec(&Self {
                index: self.index,
                groups: vec![],
            })
            .map_err(|_| Error::Invalid)?
            .len() as u64;
        let mut count = 0;
        self.groups.retain(|&i| {
            let cost = record(size, i).2 as u64 + i.to_string().len() as u64 + u64::from(count > 0);
            if cost > limit.saturating_sub(used) {
                return false;
            }
            count += 1;
            used += cost;
            true
        });
        Ok(used)
    }

    pub fn write(
        &self,
        file: &Path,
        h: Hash,
        n: u64,
        out: &mut impl Write,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<u64> {
        let mut e = Exporter::open(file, TREE, |_, _| !cancel())?;
        if e.identity() != (h, n) {
            return Err(Error::Stale);
        }
        let mut total = 0;
        let mut buf = vec![0; G as usize];
        for &i in &self.groups {
            check(cancel)?;
            let (at, end, _) = record(n, i);
            let part = &mut buf[..(end - at) as usize];
            e.file.seek(SeekFrom::Start(at))?;
            e.file.read_exact(part)?;
            out.write_all(&e.tree.verified_record(at, part).ok_or(Error::Stale)?)?;
            total += end - at;
        }
        Ok(total)
    }

    pub fn read(
        &self,
        a: &mut Assembly,
        input: &mut impl Read,
        report: &mut Report,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<()> {
        let mut buf = Vec::new();
        for &i in &self.groups {
            check(cancel)?;
            let (at, end, len) = record(a.size, i);
            buf.resize(len, 0);
            input.read_exact(&mut buf)?;
            if a.proofs.is_none() && a.present(i as usize) {
                a.report.duplicate_bytes += end - at;
                continue;
            }
            match tree::decode(a.root, a.size, at, end, &buf) {
                Ok(data) if data.len() as u64 == end - at => {
                    a.remember_proof(at, &buf)?;
                    if a.present(i as usize) {
                        a.report.duplicate_bytes += end - at;
                        continue;
                    }
                    a.store(at, &data)?;
                    a.report.media_bytes += end - at;
                    report.payload += end - at;
                }
                _ => {
                    a.report.corrupt_groups += 1;
                    report.damaged += 1;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_group_lists_and_accounts_exact_wire_limit() {
        let size = G * 2 + 731;
        for groups in [vec![], vec![3], vec![2, 1], vec![1, 1], vec![u32::MAX]] {
            assert!(validate(&groups, size).is_err());
        }
        assert!(validate(&(0..4097).collect::<Vec<_>>(), 5000 * G).is_err());
        let mut reply = Sparse {
            index: 17,
            groups: vec![0, 2],
        };
        let exact =
            reply.bytes(size).unwrap() + serde_json::to_vec(&reply).unwrap().len() as u64 + 10;
        assert_eq!(reply.fit(size, exact).unwrap(), exact);
        assert_eq!(reply.groups, [0, 2]);
        assert!(reply.fit(size, exact - 1).unwrap() < exact);
        assert_eq!(reply.groups, [0]);
    }
}
