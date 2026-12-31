// SPDX-License-Identifier: AGPL-3.0-or-later
//! Optional, initial authority for one enrolled campaign. The caller must
//! authenticate the ACL (kn-home uses pinned KNI1 or a trusted local bundle).
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Right {
    Store,
    Relay,
    Repair,
    Read,
    Publish,
    Manage,
}

/// Canonical lowercase Ed25519 public keys. Authorities need not be TCP peers.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Permissions(pub BTreeMap<String, BTreeSet<Right>>);

impl Permissions {
    pub fn allows(&self, key: &[u8; 32], right: Right) -> bool {
        self.0
            .get(&blake3::Hash::from(*key).to_string())
            .is_some_and(|rights| rights.contains(&right))
    }
    pub fn validate(&self) -> Result<()> {
        if self.0.is_empty() || self.0.len() > 256 {
            return Err(Error::Limit);
        }
        for hex in self.0.keys() {
            let bytes = blake3::Hash::from_hex(hex).map_err(|_| Error::Invalid)?;
            if hex != &bytes.to_string()
                || VerifyingKey::from_bytes(bytes.as_bytes())
                    .map_err(|_| Error::Invalid)?
                    .is_weak()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    pub fn check_manager(&self, key: &VerifyingKey) -> Result<()> {
        self.validate()?;
        if !self.allows(key.as_bytes(), Right::Manage) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

impl Gossip<'_> {
    pub(super) fn allowed(&self, peer: &Peer, right: Right) -> bool {
        self.permissions
            .as_ref()
            .is_none_or(|acl| acl.allows(peer.key.as_bytes(), right))
    }
    pub(super) fn stores(&self, p: &Peer) -> bool {
        !p.helper && self.allowed(p, Right::Store)
    }
    pub(super) fn repairs(&self, p: &Peer) -> bool {
        p.helper && self.allowed(p, Right::Repair) && self.allowed(p, Right::Relay)
    }
    pub fn authorize(&self, relay: &Relay<'_>, actor: &SigningKey, right: Right) -> Result<()> {
        self.now(relay)?;
        self.check_tip()?;
        let acl = self.permissions.as_ref().ok_or(Error::Invalid)?;
        if (self.community && right == Right::Manage)
            || !acl.allows(actor.verifying_key().as_bytes(), right)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Issue a KNC1 envelope for the pinned primary object only. The caller
    /// authenticates the recipient and provisions the target vault under the
    /// registered public key as account ID. The ID is not a vault secret.
    /// No vault, passport or envelope travels over the public swarm.
    #[cfg(feature = "vault")]
    pub fn grant_read(
        &self,
        relay: &Relay<'_>,
        manager: &SigningKey,
        recipient: &VerifyingKey,
        source: &crate::confidential::vault::Vault,
        target: &crate::confidential::vault::Vault,
        id: &crate::confidential::Context,
    ) -> crate::confidential::Result<()> {
        self.authorize(relay, manager, Right::Manage)?;
        self.reader(recipient, target)?;
        let (root, size) = self.campaign.keepers[0].archive.objects()[0];
        let attachment = source.restore(id, root)?;
        if attachment.ciphertext_size() != size {
            return Err(Error::Integrity.into());
        }
        source.transfer(id, root, target)
    }
}
