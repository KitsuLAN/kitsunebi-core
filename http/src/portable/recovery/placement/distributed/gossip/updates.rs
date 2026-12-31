// SPDX-License-Identifier: AGPL-3.0-or-later
//! Manager-signed changes to a pinned campaign.
use super::*;
use serde::{Deserialize, Serialize};

mod archive;
const DOMAIN: &[u8] = b"Kitsunebi/permissions/update/1\0";
const MAX: u64 = 65536;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    parent: [u8; 32],
    signer: [u8; 32],
    rights: Permissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    membership: Option<Membership>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    term: Option<[i64; 2]>,
}

impl Update {
    fn verified(bytes: &[u8]) -> Result<Self> {
        let (msg, sig) = bytes.split_at(bytes.len().checked_sub(64).ok_or(Error::Invalid)?);
        let update: Self = serde_json::from_slice(msg.strip_prefix(DOMAIN).ok_or(Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        let key = VerifyingKey::from_bytes(&update.signer).map_err(|_| Error::Invalid)?;
        key.verify_strict(
            msg,
            &Signature::from_slice(sig).map_err(|_| Error::Invalid)?,
        )
        .map_err(|_| Error::Integrity)?;
        if update.message()? != msg {
            return Err(Error::Invalid);
        }
        Ok(update)
    }

    fn message(&self) -> Result<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(serde_json::to_vec(self).map_err(|_| Error::Invalid)?);
        if bytes.len() + 64 > MAX as usize {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
}

fn validate_term([start, end]: [i64; 2], community: bool) -> Result<()> {
    if start < 0 || end <= start || end - start > if community { 3660 * 86400 } else { 30 * 86400 }
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

impl Permissions {
    /// Sign a new, non-overlapping term. The ACL must match the parent exactly.
    pub fn sign_renewal(
        self,
        parent: [u8; 32],
        manager: &SigningKey,
        opens: i64,
        expires: i64,
    ) -> Result<Vec<u8>> {
        self.sign_term(parent, manager, opens, expires, false)
    }

    /// Sign one vote for a public archive term of at most 3660 days.
    pub fn sign_archive_renewal(
        self,
        parent: [u8; 32],
        manager: &SigningKey,
        opens: i64,
        expires: i64,
    ) -> Result<Vec<u8>> {
        self.council()?;
        self.sign_term(parent, manager, opens, expires, true)
    }

    fn sign_term(
        self,
        parent: [u8; 32],
        manager: &SigningKey,
        opens: i64,
        expires: i64,
        community: bool,
    ) -> Result<Vec<u8>> {
        let term = [opens, expires];
        validate_term(term, community)?;
        self.validate()?;
        self.check_manager(&manager.verifying_key())?;
        let mut bytes = Update {
            parent,
            signer: manager.verifying_key().to_bytes(),
            rights: self,
            membership: None,
            term: Some(term),
        }
        .message()?;
        bytes.extend(manager.sign(&bytes).to_bytes());
        Ok(bytes)
    }

    /// Sign a full replacement for a trusted head. Authority is checked at installation.
    pub fn sign_update(self, parent: [u8; 32], manager: &SigningKey) -> Result<Vec<u8>> {
        self.sign_change(parent, manager, None)
    }
    pub fn sign_change(
        self,
        parent: [u8; 32],
        manager: &SigningKey,
        membership: Option<Membership>,
    ) -> Result<Vec<u8>> {
        self.validate()?;
        if membership
            .as_ref()
            .and_then(|m| m.handoff.as_ref())
            .is_some_and(|h| h.shared() && h.to != "*")
        {
            return Err(Error::Invalid);
        }
        let mut bytes = Update {
            parent,
            signer: manager.verifying_key().to_bytes(),
            rights: self,
            membership,
            term: None,
        }
        .message()?;
        bytes.extend(manager.sign(&bytes).to_bytes());
        Ok(bytes)
    }
}

struct Validated(
    Permissions,
    Vec<Peer>,
    membership::Changes,
    Option<[i64; 2]>,
);
impl Gossip<'_> {
    pub fn permissions(&self) -> Option<&Permissions> {
        self.permissions.as_ref()
    }
    pub fn policy_head(&self) -> [u8; 32] {
        self.head
    }
    pub fn revision(&self) -> u32 {
        self.revision
    }
    /// Require a previously trusted checkpoint (e.g. stored outside the profile).
    pub fn require_checkpoint(&self, revision: u32, head: [u8; 32]) -> Result<()> {
        if self.permissions.is_none() || self.history.get(revision as usize) != Some(&head) {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub(super) fn next_policy(&self) -> PathBuf {
        self.state.join(format!("policy-{}", self.revision + 1))
    }
    pub(super) fn check_tip(&self) -> Result<()> {
        if self.next_policy().try_exists()?
            || self
                .state
                .join(format!("accepted-{}", self.revision + 1))
                .try_exists()?
        {
            return Err(Error::Stale);
        }
        if self.revision > 0 {
            let bytes = read(&self.state.join(format!("policy-{}", self.revision)), MAX)?;
            if blake3::hash(&bytes).as_bytes() != &self.head {
                return Err(Error::Integrity);
            }
        }
        Ok(())
    }
    fn checked(&self, bytes: &[u8]) -> Result<Validated> {
        if bytes.len() > MAX as usize || self.revision >= 256 {
            return Err(Error::Limit);
        }
        let acl = self.permissions.as_ref().ok_or(Error::Invalid)?;
        let update = if self.community {
            archive::checked(bytes, acl)?
        } else {
            let record = Update::verified(bytes)?;
            if !acl.allows(&record.signer, Right::Manage) {
                return Err(Error::Invalid);
            }
            record
        };
        if update.parent != self.head {
            return Err(Error::Stale);
        }
        let rights = update.rights;
        rights.validate()?;
        if !rights.allows(&self.publisher.ok_or(Error::Invalid)?, Right::Publish)
            || !rights.0.values().any(|r| r.contains(&Right::Manage))
        {
            return Err(Error::Invalid);
        }
        if let Some(term) = update.term {
            validate_term(term, self.community)?;
            if term[0] < self.term[1]
                || update.membership.is_some()
                || self.permissions.as_ref().map(|acl| &acl.0) != Some(&rights.0)
            {
                return Err(Error::Invalid);
            }
        }
        let (peers, changes) = self.revise(update.membership, &rights)?;
        Ok(Validated(rights, peers, changes, update.term))
    }
    fn accept(&mut self, bytes: &[u8], Validated(rights, peers, changes, term): Validated) {
        if let Some(term) = term {
            self.term = term;
        }
        self.peers = peers;
        self.changes = changes;
        self.head = *blake3::hash(bytes).as_bytes();
        self.history.push(self.head);
        self.revision += 1;
        self.permissions = Some(rights);
    }
    // Separate immutable receipts detect accidental truncation of the log.
    fn receipt(&self, bytes: &[u8]) -> Result<()> {
        let name = format!("accepted-{}", self.revision + 1);
        let digest = blake3::hash(bytes);
        if self.state.join(&name).try_exists()? {
            if read(&self.state.join(name), 32)? != digest.as_bytes() {
                return Err(Error::Integrity);
            }
        } else {
            freeze(&self.state, &name, digest.as_bytes())?;
            #[cfg(unix)]
            File::open(&self.state)?.sync_all()?;
        }
        Ok(())
    }
    /// Serialize updates with device grants. Treat the state directory as trusted.
    pub fn apply_update(&mut self, relay: &Relay<'_>, bytes: &[u8]) -> Result<()> {
        self.now(relay)?;
        self.check_tip()?;
        let rights = self.checked(bytes)?;
        if rights.3.is_some() {
            return Err(Error::Invalid);
        }
        self.persist_update(bytes, rights)
    }
    fn persist_update(&mut self, bytes: &[u8], rights: Validated) -> Result<()> {
        freeze(&self.state, &format!("policy-{}", self.revision + 1), bytes)?;
        #[cfg(unix)]
        File::open(&self.state)?.sync_all()?;
        self.receipt(bytes)?;
        self.accept(bytes, rights);
        Ok(())
    }
    /// Current half-open participation interval in trusted Unix seconds.
    pub fn term(&self) -> [i64; 2] {
        self.term
    }

    /// Explicit local recovery only. Pin the final renewal digest independently.
    /// Pass all missing records in order, while the worker is stopped.
    pub fn renew(
        &mut self,
        relay: &Relay<'_>,
        records: &[&[u8]],
        expected: [u8; 32],
    ) -> Result<()> {
        self.check_tip()?;
        let now = relay.policy.now;
        if records.is_empty() || records.len() > 256 - self.revision as usize {
            return Err(Error::Invalid);
        }
        if now < self.term[1]
            || relay.routing.id != self.owner
            || relay.repair_release(&self.campaign.keepers[0].archive)? != self.release
        {
            return Err(Error::Stale);
        }
        // Validate the entire chain without writes. Every durable intermediate
        // prefix must remain expired, including after an interrupted import.
        let mut staged = self.clone();
        for bytes in records {
            if staged.term[1] > now {
                return Err(Error::Invalid);
            }
            let next = staged.checked(bytes)?;
            staged.accept(bytes, next);
        }
        if staged.head != expected || !(staged.term[0]..staged.term[1]).contains(&now) {
            return Err(Error::Stale);
        }
        for bytes in records {
            self.check_tip()?;
            let next = self.checked(bytes)?;
            self.persist_update(bytes, next)?;
        }
        Ok(())
    }

    pub fn refresh_permissions(&mut self) -> Result<()> {
        if self.permissions.is_some() {
            while self.next_policy().try_exists()? {
                let bytes = read(&self.next_policy(), MAX)?;
                let rights = self.checked(&bytes)?;
                self.receipt(&bytes)?;
                self.accept(&bytes, rights);
            }
        }
        Ok(())
    }

    #[cfg(feature = "vault")]
    pub(super) fn reader(
        &self,
        recipient: &VerifyingKey,
        target: &crate::confidential::vault::Vault,
    ) -> crate::confidential::Result<()> {
        if !target.account_matches(recipient.as_bytes())
            || !self
                .permissions
                .as_ref()
                .is_some_and(|acl| acl.allows(recipient.as_bytes(), Right::Read))
        {
            return Err(crate::confidential::Failure::Denied);
        }
        Ok(())
    }

    /// Trusted publisher and manager only. Use a fresh ID. Discard output on error.
    #[cfg(feature = "vault")]
    #[allow(clippy::too_many_arguments)]
    pub fn seal_for_readers(
        &self,
        relay: &Relay<'_>,
        manager: &SigningKey,
        source: &crate::confidential::vault::Vault,
        id: &crate::confidential::Context,
        input: impl std::io::Read,
        size: u64,
        output: impl std::io::Write,
        readers: &[(VerifyingKey, &crate::confidential::vault::Vault)],
    ) -> crate::confidential::Result<crate::confidential::VerifiedBackup> {
        self.authorize(relay, manager, Right::Publish)?;
        self.authorize(relay, manager, Right::Manage)?;
        if readers.is_empty() || readers.len() > 256 {
            return Err(Error::Invalid.into());
        }
        for (key, target) in readers {
            self.reader(key, target)?;
        }
        let backup = source.seal(id, input, size, output)?;
        for (_, target) in readers {
            self.authorize(relay, manager, Right::Manage)?;
            source.transfer(id, backup.root(), target)?;
        }
        Ok(backup)
    }
}
