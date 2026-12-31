// SPDX-License-Identifier: AGPL-3.0-or-later
//! Retain only the parent pairs of authenticated single-group records.
//! The proof file is untrusted. Never export without verifying the rebuilt record.
use super::*;

pub(super) struct Proofs {
    pub file: File,
    pairs: Vec<u8>,
}

impl Assembly {
    /// Opt in before scan/meet_groups. The budget bounds the per-object table
    /// both in memory and on disk. A missing pair is never evidence of damage.
    pub fn retain_proofs(&mut self, budget: u64) -> Result<()> {
        let (j, t) = self.packed.as_ref().ok_or(Error::Invalid)?;
        let n = tree::outboard_len(t.size);
        if n > budget.min(64 * 1024 * 1024) {
            return Err(Error::Limit);
        }
        let mut file = j.fragment_file(*t)?;
        if file.metadata()?.len() > n {
            return Err(Error::Integrity);
        }
        let mut pairs = Vec::with_capacity(n as usize);
        Read::by_ref(&mut file).take(n).read_to_end(&mut pairs)?;
        pairs.resize(n as usize, 0);
        self.proofs = Some(Proofs { file, pairs });
        Ok(())
    }

    /// Rebuild paths for existing KNJ1 groups from an explicitly approved
    /// public session. Fetches at most one outboard, never object content.
    pub fn restore_proofs(
        &mut self,
        session: &Session,
        metadata_budget: u64,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<crate::ImportReport> {
        if self.proofs.is_none() || !session.matches_public(self.root, self.size) {
            return Err(Error::Invalid);
        }
        if !progress(0, self.size) {
            return Err(Error::Cancelled);
        }
        let mut report = crate::ImportReport::default();
        let tree = session.metadata(metadata_budget, None, &mut report)?;
        for at in (0..self.size).step_by(GROUP) {
            if !progress(at, self.size) {
                return Err(Error::Cancelled);
            }
            if self.present((at / G) as usize) {
                let (j, t) = self.packed.as_ref().ok_or(Error::Invalid)?;
                let data = j.read_group(*t, at)?;
                let record = tree.verified_record(at, &data).ok_or(Error::Integrity)?;
                self.remember_proof(at, &record)?;
                report.accepted_bytes += data.len() as u64;
            }
        }
        self.checkpoint()?;
        Ok(report)
    }

    pub(super) fn remember_proof(&mut self, at: u64, record: &[u8]) -> Result<()> {
        let Some(p) = &mut self.proofs else {
            return Ok(());
        };
        let mut pos = 8;
        for step in tree::plan(self.size, at, (at + G).min(self.size)).2 {
            match step {
                tree::Step::Parent(offset) => {
                    let pair = &record[pos..pos + 64];
                    let dst = &mut p.pairs[offset as usize..offset as usize + 64];
                    if dst != pair {
                        p.file.seek(SeekFrom::Start(offset))?;
                        p.file.write_all(pair)?;
                        dst.copy_from_slice(pair);
                    }
                    pos += 64;
                }
                tree::Step::Leaf(_, len) => pos += len,
            }
        }
        Ok(())
    }

    pub(super) fn fragment(&self, i: u32) -> Result<Option<Vec<u8>>> {
        let at = u64::from(i) * G;
        if at >= self.size || !self.present(i as usize) {
            return Ok(None);
        }
        let (j, t) = self.packed.as_ref().ok_or(Error::Invalid)?;
        let p = self.proofs.as_ref().ok_or(Error::Invalid)?;
        let bytes = match j.read_group(*t, at) {
            Ok(b) => b,
            Err(Error::Integrity) => return Ok(None),
            Err(e) => return Err(e),
        };
        let end = (at + G).min(self.size);
        let mut record = self.size.to_le_bytes().to_vec();
        for step in tree::plan(self.size, at, end).2 {
            match step {
                tree::Step::Parent(offset) => {
                    record.extend_from_slice(&p.pairs[offset as usize..offset as usize + 64])
                }
                tree::Step::Leaf(..) => record.extend_from_slice(&bytes),
            }
        }
        Ok(tree::decode(self.root, self.size, at, end, &record)
            .is_ok_and(|data| data == bytes)
            .then_some(record))
    }
}
