// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::confidential::{create, method, req};
pub(crate) use crate::confidential::{input, invoke};
use kitsunebi_http::confidential::{
    VaultKey, stored_size,
    vault::{PACKAGE_SIZE, Vault},
};
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_open(
    dir: *const c_char,
    account: Option<&Hash>,
    method_code: u32,
    secret: *const u8,
    out: Out<'_, *mut Vault>,
) -> Status {
    create(out, || {
        let method = method(method_code)?;
        let raw = unsafe { input(secret, 32)? };
        if raw == [0; 32] {
            return Err(Error::Invalid.into());
        }
        Vault::open(
            Path::new(unsafe { string(dir)? }),
            req(account)?.bytes,
            method,
            VaultKey::from_secret(raw.try_into().unwrap()),
        )
    })
}
#[cfg(target_os = "macos")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_keychain(
    dir: *const c_char,
    account: Option<&Hash>,
    provision: u32,
    out: Out<'_, *mut Vault>,
) -> Status {
    create(out, || {
        if provision > 1 {
            return Err(Error::Invalid.into());
        }
        Vault::keychain(
            Path::new(unsafe { string(dir)? }),
            req(account)?.bytes,
            provision == 1,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_free(p: *mut Vault) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) })
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_import(
    dir: *const c_char,
    account: Option<&Hash>,
    password: *const u8,
    n: usize,
    package: Option<&[u8; PACKAGE_SIZE]>,
    out: Out<'_, *mut Vault>,
) -> Status {
    create(out, || {
        Vault::import(
            Path::new(unsafe { string(dir)? }),
            req(account)?.bytes,
            unsafe { input(password, n)? },
            req(package)?,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_export(
    v: Option<&Vault>,
    password: *const u8,
    n: usize,
    out: Out<'_, [u8; PACKAGE_SIZE]>,
) -> Status {
    invoke(|| {
        out.ok_or(Error::Invalid)?
            .write(req(v)?.export(unsafe { input(password, n)? })?);
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_seal(
    v: Option<&Vault>,
    backup: Option<&Vault>,
    id: Option<&Hash>,
    plain: *const u8,
    n: usize,
    dst: *mut u8,
    cap: usize,
    out: Out<'_, Blob>,
) -> Status {
    invoke(|| {
        let slot = out.ok_or(Error::Invalid)?;
        let size = stored_size(n as u64)?;
        if dst.is_null() || size > cap as u64 || size > isize::MAX as u64 {
            return Err(Error::Invalid.into());
        }
        let vault = req(v)?;
        let id = &req(id)?.bytes;
        let receipt = vault.seal(id, unsafe { input(plain, n)? }, n as u64, unsafe {
            std::slice::from_raw_parts_mut(dst, size as usize)
        })?;
        if let Some(other) = backup {
            vault.transfer(id, receipt.root(), other)?;
        }
        slot.write(Blob {
            root: Hash {
                bytes: receipt.root(),
            },
            size,
        });
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_vault_verify(v: Option<&Vault>, id: Option<&Hash>, root: Option<&Hash>) -> Status {
    invoke(|| req(v)?.verify(&[(req(id)?.bytes, req(root)?.bytes)]))
}
#[unsafe(no_mangle)]
extern "C" fn kn_vault_transfer(
    v: Option<&Vault>,
    to: Option<&Vault>,
    id: Option<&Hash>,
    root: Option<&Hash>,
) -> Status {
    invoke(|| req(v)?.transfer(&req(id)?.bytes, req(root)?.bytes, req(to)?))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_upload(
    v: Option<&Vault>,
    c: Option<&Client>,
    id: Option<&Hash>,
    root: Option<&Hash>,
    ns: *const c_char,
    pass: *const c_char,
    body: *const u8,
    n: usize,
) -> Status {
    invoke(|| {
        req(v)?.confirm(&req(id)?.bytes, req(root)?.bytes)?.upload(
            req(c)?,
            unsafe { string(ns)? },
            unsafe { string(pass)? },
            unsafe { input(body, n)? },
        )?;
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_vault_read(
    v: Option<&Vault>,
    c: Option<&Client>,
    id: Option<&Hash>,
    root: Option<&Hash>,
    auth: Option<&Credentials>,
    disk: u64,
    offset: u64,
    dst: *mut u8,
    n: usize,
) -> Status {
    invoke(|| {
        if n > 0 && dst.is_null() {
            return Err(Error::Invalid.into());
        }
        let end = offset.checked_add(n as u64).ok_or(Error::Invalid)?;
        let file = req(v)?.restore(&req(id)?.bytes, req(root)?.bytes)?;
        let creds = req(auth)?;
        let session = file.session(req(c)?, unsafe { access(Some(creds))? }, disk)?;
        let data = session.read(offset..end, unsafe { string(creds.passport)? })?;
        if n != 0 {
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, n) }
        }
        Ok(())
    })
}
