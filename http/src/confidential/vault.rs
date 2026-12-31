// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encrypted envelope directory. Secret custody stays outside the directory.
use super::*;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MAGIC_VAULT: &[u8; 4] = b"KNV1";
pub const PACKAGE_SIZE: usize = 84;

pub struct Vault {
    dir: PathBuf,
    account: Context,
    method: Method,
    key: VaultKey,
}
fn domain(account: &Context, method: Method, id: &Context) -> Context {
    let mut h = blake3::Hasher::new_derive_key("Kitsunebi vault 1 scoped context");
    h.update(account).update(&[method.code()]).update(id);
    h.finalize().into()
}
impl Method {
    pub fn code(self) -> u8 {
        match self {
            Self::DeviceOrPersonalVault => 1,
            Self::AccountServer => 2,
            Self::ExternalService => 3,
        }
    }
}
impl Vault {
    /// base is a private application directory. Use an immutable account + key-version ID.
    pub fn connect(
        base: &Path,
        account: Context,
        method: Method,
        provider: &dyn Provider,
    ) -> Result<Self> {
        Self::open(base, account, method, provider.unlock(method)?)
    }
    pub fn open(base: &Path, account: Context, method: Method, key: VaultKey) -> Result<Self> {
        if base.as_os_str().is_empty() || account == [0; 32] {
            return Err(Error::Invalid.into());
        }
        let dir = base.join(blake3::Hash::from(domain(&account, method, &[0; 32])).to_string());
        fs::create_dir_all(&dir)?;
        if !dir.symlink_metadata()?.is_dir() {
            return Err(Error::Invalid.into());
        }
        // Bind a directory to one secret even before the first attachment.
        let vault = Self {
            dir,
            account,
            method,
            key,
        };
        let check = vault.path(&[0; 32]);
        if !check.try_exists()? {
            // A partial restore must never bind old records to a new key.
            if fs::read_dir(&vault.dir)?.next().transpose()?.is_some() && !check.try_exists()? {
                return Err(Failure::Unavailable);
            }
            let empty = Attachment::seal(&[][..], 0, std::io::sink())?;
            let proof = empty.wrap(&Secret(&vault), method, &vault.scoped(&[0; 32]))?;
            match vault.save_new(method, &[0; 32], &proof) {
                Err(Failure::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                other => other?,
            }
        }
        let proof = vault.load(method, &[0; 32])?;
        Attachment::recover(&Secret(&vault), method, &vault.scoped(&[0; 32]), &proof)?;
        Ok(vault)
    }
    fn scoped(&self, id: &Context) -> Context {
        domain(&self.account, self.method, id)
    }
    fn path(&self, id: &Context) -> PathBuf {
        self.dir.join(blake3::Hash::from(*id).to_string())
    }
    fn check(&self, id: &Context) -> Result<()> {
        if *id == [0; 32] {
            return Err(Error::Invalid.into());
        }
        Ok(())
    }
    /// On any failure discard the temporary ciphertext. Never replace an old record.
    pub fn seal(
        &self,
        id: &Context,
        source: impl Read,
        size: u64,
        sink: impl Write,
    ) -> Result<VerifiedBackup> {
        self.check(id)?;
        let file = Attachment::seal(source, size, sink)?;
        self.backup_file(id, &file)
    }
    fn backup_file(&self, id: &Context, file: &Attachment) -> Result<VerifiedBackup> {
        self.check(id)?;
        let bytes = file.wrap(&Secret(self), self.method, &self.scoped(id))?;
        self.save_new(self.method, id, &bytes)?;
        self.restore(id, file.root())?;
        Ok(VerifiedBackup(file.root()))
    }
    pub fn restore(&self, id: &Context, expected: [u8; 32]) -> Result<Attachment> {
        self.check(id)?;
        let file = Attachment::recover(
            &Secret(self),
            self.method,
            &self.scoped(id),
            &self.load(self.method, id)?,
        )?;
        if file.root() != expected {
            return Err(Error::Integrity.into());
        }
        Ok(file)
    }
    /// Independently reopen and verify every nonempty manifest entry.
    pub fn verify(&self, manifest: &[(Context, [u8; 32])]) -> Result<()> {
        if manifest.is_empty() {
            return Err(Error::Invalid.into());
        }
        for (id, root) in manifest {
            self.restore(id, *root)?;
        }
        Ok(())
    }
    pub fn transfer(&self, id: &Context, root: [u8; 32], target: &Vault) -> Result<()> {
        let file = self.restore(id, root)?;
        match target.backup_file(id, &file) {
            Err(Failure::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                target.restore(id, root)?;
            }
            other => {
                other?;
            }
        }
        Ok(())
    }
    #[cfg(feature = "recovery")]
    pub(crate) fn account_matches(&self, expected: &Context) -> bool {
        &self.account == expected
    }

    /// Only authorize upload after verifying the stored envelope.
    pub fn confirm(&self, id: &Context, root: [u8; 32]) -> Result<VerifiedBackup> {
        self.restore(id, root)?;
        Ok(VerifiedBackup(root))
    }
    /// Optional password-protected copy of the personal vault secret only.
    pub fn export(&self, password: &[u8]) -> Result<[u8; PACKAGE_SIZE]> {
        if self.method != Method::DeviceOrPersonalVault {
            return Err(Failure::Denied);
        }
        let salt = random()?;
        let key = password_key(password, salt.as_ref())?;
        let mut secret = Zeroizing::new(*self.key.for_storage());
        let tag = key
            .seal_in_place_separate_tag(nonce(0), aead::Aad::from(self.account), secret.as_mut())
            .map_err(|_| Error::Integrity)?;
        let mut package = [0; PACKAGE_SIZE];
        package[..4].copy_from_slice(MAGIC_VAULT);
        package[4..36].copy_from_slice(salt.as_ref());
        package[36..68].copy_from_slice(secret.as_ref());
        package[68..].copy_from_slice(tag.as_ref());
        Ok(package)
    }
    pub fn import(base: &Path, account: Context, password: &[u8], package: &[u8]) -> Result<Self> {
        if package.len() != PACKAGE_SIZE || !package.starts_with(MAGIC_VAULT) {
            return Err(Error::Invalid.into());
        }
        let dir = base.join(
            blake3::Hash::from(domain(&account, Method::DeviceOrPersonalVault, &[0; 32]))
                .to_string(),
        );
        if !dir
            .join(blake3::Hash::from([0; 32]).to_string())
            .try_exists()?
        {
            return Err(Failure::Unavailable);
        }
        let key = password_key(password, &package[4..36])?;
        let mut data = Zeroizing::new([0u8; 48]);
        data.copy_from_slice(&package[36..]);
        let raw = key
            .open_in_place(nonce(0), aead::Aad::from(account), data.as_mut())
            .map_err(|_| Error::Integrity)?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(raw);
        Self::open(
            base,
            account,
            Method::DeviceOrPersonalVault,
            VaultKey(secret),
        )
    }
}
fn password_key(password: &[u8], salt: &[u8]) -> Result<aead::LessSafeKey> {
    if !(12..=1024).contains(&password.len()) {
        return Err(Error::Invalid.into());
    }
    let mut raw = Zeroizing::new([0; 32]);
    let params = scrypt::Params::new(17, 8, 1, 32).map_err(|_| Error::Invalid)?;
    scrypt::scrypt(password, salt, &params, raw.as_mut()).map_err(|_| Error::Invalid)?;
    cipher(raw.as_ref())
}
struct Secret<'a>(&'a Vault);
impl Provider for Secret<'_> {
    fn unlock(&self, method: Method) -> Result<VaultKey> {
        if method != self.0.method {
            return Err(Failure::Denied);
        }
        Ok(VaultKey::from_secret(*self.0.key.for_storage()))
    }
}
impl Vault {
    fn save_new(&self, method: Method, id: &Context, bytes: &[u8]) -> Result<()> {
        if method != self.method || bytes.len() != WRAPPED {
            return Err(Error::Invalid.into());
        }
        let mut f = NamedTempFile::new_in(&self.dir)?;
        f.write_all(bytes)?;
        f.as_file().sync_all()?;
        f.persist_noclobber(self.path(id)).map_err(|e| e.error)?;
        #[cfg(unix)]
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    fn load(&self, method: Method, id: &Context) -> Result<Vec<u8>> {
        if method != self.method {
            return Err(Failure::Denied);
        }
        let path = self.path(id);
        if !path.try_exists()? {
            return Err(Failure::Unavailable);
        }
        if !path.symlink_metadata()?.is_file() {
            return Err(Error::Invalid.into());
        }
        let mut data = Vec::new();
        fs::File::open(path)?
            .take(WRAPPED as u64 + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    }
}

#[cfg(target_os = "macos")]
impl Vault {
    /// Provision explicitly once. SecItemAdd refuses duplicate items.
    pub fn keychain(base: &Path, account: Context, create: bool) -> Result<Self> {
        use core_foundation::data::CFData;
        use security_framework::{
            item::{ItemAddOptions, ItemAddValue, ItemClass},
            passwords::get_generic_password,
        };
        if account == [0; 32] || base.as_os_str().is_empty() {
            return Err(Error::Invalid.into());
        }
        let service = "org.kitsulan.kitsunebi.vault.v1";
        let name = blake3::Hash::from(account).to_string();
        if create {
            let dir = base.join(
                blake3::Hash::from(domain(&account, Method::DeviceOrPersonalVault, &[0; 32]))
                    .to_string(),
            );
            if dir.try_exists()? && fs::read_dir(&dir)?.next().transpose()?.is_some() {
                return Err(Failure::Denied);
            }
            let secret = VaultKey::generate()?;
            ItemAddOptions::new(ItemAddValue::Data {
                class: ItemClass::generic_password(),
                data: CFData::from_buffer(secret.for_storage()),
            })
            .set_service(service)
            .set_account_name(&name)
            .add()
            .map_err(|_| Failure::Denied)?;
        }
        let bytes =
            Zeroizing::new(get_generic_password(service, &name).map_err(|_| Failure::Unavailable)?);
        if bytes.len() != 32 {
            return Err(Error::Integrity.into());
        }
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&bytes);
        Self::open(
            base,
            account,
            Method::DeviceOrPersonalVault,
            VaultKey(secret),
        )
    }
}
