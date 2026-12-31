// SPDX-License-Identifier: AGPL-3.0-or-later
//! Archive changes reuse ordinary signed votes, scoped to a distinct genesis.
//! A single canonical certificate is distributed for each decision.
use super::*;

const MAGIC: &[u8] = b"KNA1";
const COUNCIL: usize = 16;

impl Permissions {
    pub(in crate::portable::recovery::placement::distributed::gossip) fn council(
        &self,
    ) -> Result<usize> {
        if self.0.values().any(|r| r.contains(&Right::Read)) {
            return Err(Error::Invalid);
        }
        let count = self
            .0
            .values()
            .filter(|r| r.contains(&Right::Manage))
            .count();
        if !(3..=COUNCIL).contains(&count) {
            return Err(Error::Invalid);
        }
        Ok(count)
    }

    /// Assemble independent signed changes into one sorted KNA1 certificate.
    /// Authority and the majority of the previous council are checked on import.
    pub fn archive_decision(votes: &[&[u8]]) -> Result<Vec<u8>> {
        let (bytes, _, _) = assemble(votes)?;
        Ok(bytes)
    }
}

fn assemble(votes: &[&[u8]]) -> Result<(Vec<u8>, Update, BTreeSet<[u8; 32]>)> {
    if !(2..=COUNCIL).contains(&votes.len()) {
        return Err(Error::Invalid);
    }
    let mut sorted = BTreeMap::new();
    let mut first: Option<Update> = None;
    let mut total = MAGIC.len();
    for &bytes in votes {
        total = total
            .checked_add(bytes.len())
            .and_then(|v| v.checked_add(4))
            .ok_or(Error::Limit)?;
        if total > MAX as usize {
            return Err(Error::Limit);
        }
        let mut vote = Update::verified(bytes)?;
        let signer = vote.signer;
        vote.signer = [0; 32];
        if sorted.insert(signer, bytes).is_some() {
            return Err(Error::Invalid);
        }
        if let Some(message) = &first {
            if vote.message()? != message.message()? {
                return Err(Error::Invalid);
            }
        } else {
            first = Some(vote);
        }
    }
    let mut record = MAGIC.to_vec();
    for bytes in sorted.values() {
        record.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        record.extend_from_slice(bytes);
    }
    let update = first.ok_or(Error::Invalid)?;
    update.rights.council()?;
    Ok((record, update, sorted.into_keys().collect()))
}

pub(super) fn checked(bytes: &[u8], acl: &Permissions) -> Result<Update> {
    let mut rest = bytes.strip_prefix(MAGIC).ok_or(Error::Invalid)?;
    let mut votes = Vec::new();
    while !rest.is_empty() {
        if votes.len() >= COUNCIL || rest.len() < 4 {
            return Err(Error::Invalid);
        }
        let size = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        rest = &rest[4..];
        if size > rest.len() {
            return Err(Error::Invalid);
        }
        votes.push(&rest[..size]);
        rest = &rest[size..];
    }
    let (canonical, update, signers) = assemble(&votes)?;
    if canonical != bytes
        || signers.len() <= acl.council()? / 2
        || !signers.iter().all(|key| acl.allows(key, Right::Manage))
    {
        return Err(Error::Invalid);
    }
    Ok(update)
}
