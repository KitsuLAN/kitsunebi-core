// SPDX-License-Identifier: AGPL-3.0-or-later
//! KAH1 authorizes offline preservation of one public release. It never
//! authorizes use of an expired endpoint or a replacement release.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

fn binding(name: &str, seq: u64, root: [u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"Kitsunebi/public-archive/1\0");
    h.update(&seq.to_le_bytes());
    h.update(&root);
    h.update(name.as_bytes());
    *h.finalize().as_bytes()
}

pub(super) struct Grant {
    pin: [u8; 32],
    until: i64,
}

impl Catalog {
    /// Sign a KAH1 permit with the release issuer's key. Unix end is exclusive.
    pub fn sign_archive_permit(
        issuer: &SigningKey,
        name: &str,
        seq: u64,
        root: [u8; 32],
        until: i64,
    ) -> Result<Vec<u8>> {
        if until <= 0 || name.is_empty() || seq == 0 {
            return Err(Error::Invalid);
        }
        let mut bytes = b"KAH1".to_vec();
        bytes.extend(binding(name, seq, root));
        bytes.extend(until.to_le_bytes());
        bytes.extend(issuer.sign(&bytes).to_bytes());
        Ok(bytes)
    }

    /// Check the current pinned release, without returning any transport addresses.
    /// Returns manifest, release sequence and exclusive permit deadline.
    pub fn preserved_release(&self, policy: &Policy<'_>) -> Result<([u8; 32], u64, i64)> {
        let grant = self.grant.as_ref().ok_or(Error::Invalid)?;
        let p = self.relay_pointer(policy)?;
        Ok((
            p.manifest.ok_or(Error::Withdrawn(p.seq))?,
            p.seq,
            grant.until,
        ))
    }

    /// Create a separate offline view of the same high-water marks. Keep one
    /// writer per directory. Online inspection and resolution remain strict.
    pub fn archive_view(&self, permit: &[u8]) -> Result<Self> {
        if self.namespace != "public" || permit.len() != 108 || !permit.starts_with(b"KAH1") {
            return Err(Error::Invalid);
        }
        let key = blake3::Hash::from_hex(
            self.issuer
                .strip_prefix("kitsulan:")
                .ok_or(Error::Invalid)?,
        )
        .map_err(|_| Error::Invalid)?;
        VerifyingKey::from_bytes(key.as_bytes())
            .map_err(|_| Error::Invalid)?
            .verify_strict(
                &permit[..44],
                &Signature::from_slice(&permit[44..]).map_err(|_| Error::Invalid)?,
            )
            .map_err(|_| Error::Integrity)?;
        let grant = Grant {
            pin: permit[4..36].try_into().unwrap(),
            until: i64::from_le_bytes(permit[36..44].try_into().unwrap()),
        };
        let _lock = STATE.lock().map_err(|_| Error::Integrity)?;
        let (p, _) = self.stored::<Pointer>(&self.pointer)?;
        grant.check(&p)?;
        Ok(Self {
            issuer: self.issuer.clone(),
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            pointer: self.pointer.clone(),
            sources: self.sources.clone(),
            grant: Some(grant),
        })
    }
}
impl Grant {
    pub(super) fn check(&self, p: &Pointer) -> Result<i64> {
        let root = p.manifest.ok_or(Error::Withdrawn(p.seq))?;
        if self.pin != binding(&p.name, p.seq, root) || self.until <= p.issued_at {
            return Err(Error::Stale);
        }
        Ok(self.until)
    }
}
