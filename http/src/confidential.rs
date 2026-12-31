// SPDX-License-Identifier: AGPL-3.0-or-later
#![doc = include_str!("../CONFIDENTIAL.md")]
#[cfg(feature = "vault")]
pub mod vault;
use crate::{Access, Client, Error, Session};
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io::{Read, Write},
    ops::Range,
};
use zeroize::Zeroizing;

/// Bytes of plaintext per complete Bao group.
pub const RECORD: usize = 16384 - 16;
const GROUP: u64 = 16384;
const MAGIC: &[u8; 4] = b"KNC1";
const DESC: usize = 72;
const WRAPPED: usize = 4 + 32 + DESC + 16;
pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("recovery provider unavailable")]
    Unavailable,
    #[error("recovery authorization denied")]
    Denied,
    #[error("random generator unavailable")]
    Random,
    #[error(transparent)]
    Sdk(#[from] Error),
    #[error("local I/O failed")]
    Io(#[from] std::io::Error),
}

/// Stable application-assigned record ID, independent of the CDN and envelope.
pub type Context = [u8; 32];

/// Each method is independently sufficient. The application authenticates
/// users and routes each method to its own separately provisioned secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    DeviceOrPersonalVault,
    AccountServer,
    ExternalService,
}

pub trait Provider {
    /// Return an existing, dedicated high-entropy secret. Never create a
    /// replacement on lookup failure. The CDN must never receive this key.
    fn unlock(&self, method: Method) -> Result<VaultKey>;
}

/// Provision through a trusted provider, never from a password or passport.
pub struct VaultKey(Zeroizing<[u8; 32]>);
impl VaultKey {
    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self(Zeroizing::new(secret))
    }
    pub fn generate() -> Result<Self> {
        Ok(Self(random()?))
    }
    /// Only for provisioning a protected store. Do not log or display.
    pub fn for_storage(&self) -> &[u8; 32] {
        &self.0
    }

    fn wrapping(&self, salt: &[u8], method: Method) -> Result<aead::LessSafeKey> {
        let id = [match method {
            Method::DeviceOrPersonalVault => 1,
            Method::AccountServer => 2,
            Method::ExternalService => 3,
        }];
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(self.0.as_ref());
        let info: &[&[u8]] = &[b"KNC1/wrap/", &id];
        let mut raw = Zeroizing::new([0u8; 32]);
        prk.expand(info, hkdf::HKDF_SHA256)
            .map_err(|_| Error::Invalid)?
            .fill(raw.as_mut())
            .map_err(|_| Error::Invalid)?;
        cipher(raw.as_ref())
    }
}
fn random() -> Result<Zeroizing<[u8; 32]>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(raw.as_mut())
        .map_err(|_| Failure::Random)?;
    Ok(raw)
}
fn cipher(raw: &[u8]) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, raw).map_err(|_| Error::Invalid)?,
    ))
}
fn nonce(index: u64) -> aead::Nonce {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&index.to_be_bytes());
    aead::Nonce::assume_unique_for_key(n)
}
fn aad(size: u64) -> aead::Aad<[u8; 12]> {
    let mut b = [0; 12];
    b[..4].copy_from_slice(MAGIC);
    b[4..].copy_from_slice(&size.to_be_bytes());
    aead::Aad::from(b)
}
fn records(size: u64) -> u64 {
    size.div_ceil(RECORD as u64).max(1)
}
pub fn stored_size(size: u64) -> Result<u64> {
    // Bound the number of records encrypted under one file key.
    let count = records(size);
    if count > u32::MAX as u64 {
        return Err(Error::Limit.into());
    }
    Ok(size + 16 * count)
}

/// In-memory, unlocked attachment. Does not implement Debug or Serialize.
pub struct Attachment {
    key: Zeroizing<[u8; 32]>,
    size: u64,
    root: [u8; 32],
}
impl Attachment {
    /// Stream to a fresh temporary ciphertext sink. Discard it on any error.
    /// Always generates a new file key, even when retrying the same input.
    pub fn seal(mut input: impl Read, size: u64, mut output: impl Write) -> Result<Self> {
        stored_size(size)?;
        let key = random()?;
        let a = cipher(key.as_ref())?;
        let mut hash = blake3::Hasher::new();
        let mut buf = Zeroizing::new([0u8; RECORD]);
        let mut left = size;
        for i in 0..records(size) {
            let n = left.min(RECORD as u64) as usize;
            let block = &mut buf[..n];
            input.read_exact(block)?;
            let tag = a
                .seal_in_place_separate_tag(nonce(i), aad(size), block)
                .map_err(|_| Error::Integrity)?;
            hash.update(block).update(tag.as_ref());
            output.write_all(block)?;
            output.write_all(tag.as_ref())?;
            left -= n as u64;
        }
        if input.read(&mut buf[..1])? != 0 {
            return Err(Error::Invalid.into());
        }
        output.flush()?;
        Ok(Self {
            key,
            size,
            root: hash.finalize().into(),
        })
    }
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn ciphertext_size(&self) -> u64 {
        self.size + 16 * records(self.size)
    }

    /// Issue one encrypted recovery envelope. Store separately from the vault key.
    /// To add a device, recover once and wrap again using its own provider.
    pub fn wrap(&self, provider: &dyn Provider, method: Method, id: &Context) -> Result<Vec<u8>> {
        let salt = random()?;
        let a = provider.unlock(method)?.wrapping(salt.as_ref(), method)?;
        let mut desc = Zeroizing::new([0u8; DESC]);
        desc[..32].copy_from_slice(self.key.as_ref());
        desc[32..64].copy_from_slice(&self.root);
        desc[64..].copy_from_slice(&self.size.to_be_bytes());
        let tag = a
            .seal_in_place_separate_tag(nonce(0), aead::Aad::from(id), desc.as_mut())
            .map_err(|_| Error::Integrity)?;
        let mut out = Vec::with_capacity(WRAPPED);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(salt.as_ref());
        out.extend_from_slice(desc.as_ref());
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }
    /// Only the specified provider is consulted. No fallback to account recovery.
    pub fn recover(
        provider: &dyn Provider,
        method: Method,
        id: &Context,
        envelope: &[u8],
    ) -> Result<Self> {
        if envelope.len() != WRAPPED || !envelope.starts_with(MAGIC) {
            return Err(Error::Invalid.into());
        }
        let a = provider
            .unlock(method)?
            .wrapping(&envelope[4..36], method)?;
        let mut desc = Zeroizing::new([0u8; DESC + 16]);
        desc.copy_from_slice(&envelope[36..]);
        let raw = a
            .open_in_place(nonce(0), aead::Aad::from(id), desc.as_mut())
            .map_err(|_| Error::Integrity)?;
        let size = u64::from_be_bytes(raw[64..].try_into().unwrap());
        stored_size(size)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&raw[..32]);
        Ok(Self {
            key,
            size,
            root: raw[32..64].try_into().unwrap(),
        })
    }
    /// No public fallback. Session stores only ciphertext and proofs.
    pub fn session<'a>(
        &'a self,
        client: &Client,
        access: Access<'_>,
        disk_bytes: u64,
    ) -> Result<Reader<'a>> {
        if matches!(access, Access::Public) {
            return Err(Error::Invalid.into());
        }
        let session = client
            .blob(self.root, self.ciphertext_size(), access)?
            .session(disk_bytes)?;
        Ok(Reader {
            file: self,
            session,
        })
    }
    fn decrypt(&self, range: Range<u64>, start: u64, data: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        let a = cipher(self.key.as_ref())?;
        let mut data = Zeroizing::new(data);
        let mut result = Zeroizing::new(Vec::with_capacity((range.end - range.start) as usize));
        for (i, chunk) in data.chunks_mut(GROUP as usize).enumerate() {
            let index = start / GROUP + i as u64;
            let offset = index * RECORD as u64;
            let expected = (self.size - offset).min(RECORD as u64) as usize;
            if chunk.len() != expected + 16 {
                return Err(Error::Integrity.into());
            }
            let clear = a
                .open_in_place(nonce(index), aad(self.size), chunk)
                .map_err(|_| Error::Integrity)?;
            let lo = range.start.saturating_sub(offset) as usize;
            let hi = (range.end - offset).min(expected as u64) as usize;
            result.extend_from_slice(&clear[lo..hi]);
        }
        if result.len() as u64 != range.end - range.start {
            return Err(Error::Integrity.into());
        }
        Ok(result)
    }
}

pub struct Reader<'a> {
    file: &'a Attachment,
    session: Session,
}
impl Reader<'_> {
    /// At most 64 adjacent encrypted groups in one call. Even an empty read
    /// checks private access and authenticates a record.
    pub fn read(&self, range: Range<u64>, passport: &str) -> Result<Zeroizing<Vec<u8>>> {
        let file = self.file;
        if range.start > range.end || range.end > file.size {
            return Err(Error::Invalid.into());
        }
        let first = (range.start / RECORD as u64).min(records(file.size) - 1);
        let last = range.end.div_ceil(RECORD as u64).max(first + 1);
        if last - first > 64 {
            return Err(Error::Limit.into());
        }
        let start = first * GROUP;
        let end = (last * GROUP).min(file.ciphertext_size());
        let bytes = self.session.read(start..end, Some(passport))?;
        file.decrypt(range, start, bytes)
    }
}

/// Durable storage for encrypted envelopes. Implementations must scope lookups
/// to the signed-in user and key version. Never overwrite an existing backup.
pub trait Backup: Provider {
    fn save_new(&self, method: Method, id: &Context, envelope: &[u8]) -> Result<()>;
    fn load(&self, method: Method, id: &Context) -> Result<Vec<u8>>;
}

/// Proof of a successful backup readback. Contains only the ciphertext root.
pub struct VerifiedBackup([u8; 32]);
impl VerifiedBackup {
    pub fn root(&self) -> [u8; 32] {
        self.0
    }
}
impl VerifiedBackup {
    /// Reject plaintext, a different file or a damaged staging buffer before I/O.
    pub fn upload(
        &self,
        client: &Client,
        namespace: &str,
        passport: &str,
        ciphertext: &[u8],
    ) -> Result<[u8; 32]> {
        if *blake3::hash(ciphertext).as_bytes() != self.0 {
            return Err(Error::Integrity.into());
        }
        Ok(client.upload(namespace, passport, ciphertext)?)
    }
}

impl Attachment {
    /// Confirm the saved envelope can be opened before reporting success.
    /// This does not guarantee future availability of an external provider.
    pub fn backup(
        &self,
        store: &impl Backup,
        method: Method,
        id: &Context,
    ) -> Result<VerifiedBackup> {
        let envelope = self.wrap(store, method, id)?;
        store.save_new(method, id, &envelope)?;
        let saved = store.load(method, id)?;
        if saved != envelope {
            return Err(Error::Integrity.into());
        }
        Self::recover(store, method, id, &saved)?;
        Ok(VerifiedBackup(self.root))
    }
    /// Restore on a replacement device after application-level authentication.
    pub fn restore(store: &impl Backup, method: Method, id: &Context) -> Result<Self> {
        Self::recover(store, method, id, &store.load(method, id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Method::*;

    struct Fixed([u8; 32]);
    impl Provider for Fixed {
        fn unlock(&self, _: Method) -> Result<VaultKey> {
            Ok(VaultKey::from_secret(self.0))
        }
    }
    #[test]
    fn context_method_key_and_tampering() {
        let mut ciphertext = vec![];
        let file = Attachment::seal(&b"abc"[..], 3, &mut ciphertext).unwrap();
        let k = Fixed([1; 32]);
        let id = [2; 32];
        let mut env = file.wrap(&k, AccountServer, &id).unwrap();
        assert_eq!(env.len(), 124);
        assert!(Attachment::recover(&k, ExternalService, &id, &env).is_err());
        assert!(Attachment::recover(&k, AccountServer, &[3; 32], &env).is_err());
        assert!(Attachment::recover(&Fixed([4; 32]), AccountServer, &id, &env).is_err());
        for i in [0, 4, 36, 68, 100, 123] {
            env[i] ^= 1;
            assert!(Attachment::recover(&k, AccountServer, &id, &env).is_err());
            env[i] ^= 1;
        }
        assert!(Attachment::recover(&k, AccountServer, &id, &env[..123]).is_err());
        assert_ne!(env, file.wrap(&k, AccountServer, &id).unwrap());
    }
    #[test]
    fn records_are_bound_to_file_position_and_size() {
        let bytes = vec![5; RECORD * 2];
        let mut a = vec![];
        let mut b = vec![];
        let f = Attachment::seal(bytes.as_slice(), bytes.len() as u64, &mut a).unwrap();
        let g = Attachment::seal(bytes.as_slice(), bytes.len() as u64, &mut b).unwrap();
        assert_ne!(f.root(), g.root());
        assert!(f.decrypt(0..f.size, 0, b).is_err());
        assert!(f.decrypt(0..f.size, 0, a[..a.len() - 1].to_vec()).is_err());
        a.rotate_left(GROUP as usize);
        assert!(f.decrypt(0..f.size, 0, a.clone()).is_err());
        a.rotate_left(GROUP as usize);
        *a.last_mut().unwrap() ^= 1;
        assert!(f.decrypt(0..f.size, 0, a).is_err());
        assert!(Attachment::seal(&b"x"[..], 2, Vec::new()).is_err());
        assert!(Attachment::seal(&b"xx"[..], 1, Vec::new()).is_err());
        assert!(stored_size(u64::MAX).is_err());
    }
}
