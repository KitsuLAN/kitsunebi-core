// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::confidential::{
    Attachment, Backup, Failure, Method, Provider, Reader, VaultKey, VerifiedBackup, stored_size,
};
use std::io::{self, Read, Write};
type VResult<T> = Result<T, Failure>;

pub(crate) fn invoke(f: impl FnOnce() -> VResult<()>) -> Status {
    let code = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(Failure::Sdk(e))) => return status_of(Some(&e)),
        Ok(Err(Failure::Io(_))) => 10,
        Ok(Err(Failure::Unavailable)) => 15,
        Ok(Err(Failure::Denied)) => 16,
        Ok(Err(Failure::Random)) => 17,
        Err(_) => 11,
    };
    Status {
        code,
        http_status: 0,
        sequence: 0,
    }
}
pub(super) fn create<T>(out: Out<'_, *mut T>, f: impl FnOnce() -> VResult<T>) -> Status {
    invoke(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        slot.write(Box::into_raw(Box::new(f()?)));
        Ok(())
    })
}
pub(super) fn req<T>(p: Option<&T>) -> VResult<&T> {
    Ok(p.ok_or(Error::Invalid)?)
}
pub(crate) unsafe fn input<'a>(p: *const u8, n: usize) -> VResult<&'a [u8]> {
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() || n > isize::MAX as usize {
        return Err(Error::Invalid.into());
    }
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}
const ENVELOPE: usize = 124;
pub(super) fn method(m: u32) -> VResult<Method> {
    match m {
        1 => Ok(Method::DeviceOrPersonalVault),
        2 => Ok(Method::AccountServer),
        3 => Ok(Method::ExternalService),
        _ => Err(Error::Invalid.into()),
    }
}
fn code(m: Method) -> u32 {
    match m {
        Method::DeviceOrPersonalVault => 1,
        Method::AccountServer => 2,
        Method::ExternalService => 3,
    }
}
fn check(rc: u32) -> VResult<()> {
    match rc {
        0 => Ok(()),
        8 => Err(Error::Stale.into()),
        9 => Err(Error::Cancelled.into()),
        10 => Err(Failure::Io(io::Error::other("callback"))),
        12 => Err(Error::Conflict(0).into()),
        15 => Err(Failure::Unavailable),
        16 => Err(Failure::Denied),
        _ => Err(Error::Invalid.into()),
    }
}
fn context(id: Option<&Hash>) -> VResult<&[u8; 32]> {
    let id = &req(id)?.bytes;
    if *id == [0; 32] {
        return Err(Error::Invalid.into());
    }
    Ok(id)
}
#[unsafe(no_mangle)]
extern "C" fn kn_vault_key_generate(out: Out<'_, *mut VaultKey>) -> Status {
    create(out, VaultKey::generate)
}
#[unsafe(no_mangle)]
extern "C" fn kn_vault_key_from_secret(
    secret: Option<&[u8; 32]>,
    out: Out<'_, *mut VaultKey>,
) -> Status {
    create(out, || {
        let s = req(secret)?;
        if *s == [0; 32] {
            return Err(Error::Invalid.into());
        }
        Ok(VaultKey::from_secret(*s))
    })
}
type Consume = extern "C" fn(*mut c_void, *const u8, usize) -> u32;
#[unsafe(no_mangle)]
extern "C" fn kn_vault_key_store(
    k: Option<&VaultKey>,
    cb: Option<Consume>,
    ctx: *mut c_void,
) -> Status {
    invoke(|| {
        check(cb.ok_or(Error::Invalid)?(
            ctx,
            req(k)?.for_storage().as_ptr(),
            32,
        ))
    })
}
release!(kn_vault_key_free, VaultKey);
type Unlock = extern "C" fn(*mut c_void, u32, *mut *mut VaultKey) -> u32;
type Save = extern "C" fn(*mut c_void, u32, *const Hash, *const u8, usize) -> u32;
type Load = extern "C" fn(*mut c_void, u32, *const Hash, *mut u8, usize, *mut usize) -> u32;
#[repr(C)]
struct Source {
    ctx: *mut c_void,
    unlock: Option<Unlock>,
}
#[repr(C)]
struct Store {
    source: Source,
    save: Option<Save>,
    load: Option<Load>,
}
impl Provider for Source {
    fn unlock(&self, m: Method) -> VResult<VaultKey> {
        let mut raw = ptr::null_mut();
        let rc = self.unlock.ok_or(Error::Invalid)?(self.ctx, code(m), &mut raw);
        // The provider transfers one newly owned handle, even on an error path.
        let key = if raw.is_null() {
            None
        } else {
            Some(unsafe { Box::from_raw(raw) })
        };
        check(rc)?;
        Ok(*key.ok_or(Error::Invalid)?)
    }
}
impl Provider for Store {
    fn unlock(&self, m: Method) -> VResult<VaultKey> {
        self.source.unlock(m)
    }
}
impl Backup for Store {
    fn save_new(&self, m: Method, id: &[u8; 32], data: &[u8]) -> VResult<()> {
        check(self.save.ok_or(Error::Invalid)?(
            self.source.ctx,
            code(m),
            &Hash { bytes: *id },
            data.as_ptr(),
            data.len(),
        ))
    }
    fn load(&self, m: Method, id: &[u8; 32]) -> VResult<Vec<u8>> {
        let mut data = vec![0; ENVELOPE];
        let mut n = 0;
        check(self.load.ok_or(Error::Invalid)?(
            self.source.ctx,
            code(m),
            &Hash { bytes: *id },
            data.as_mut_ptr(),
            data.len(),
            &mut n,
        ))?;
        if n != ENVELOPE {
            return Err(Error::Integrity.into());
        }
        Ok(data)
    }
}
#[unsafe(no_mangle)]
extern "C" fn kn_attachment_stored_size(size: u64, out: Out<'_, u64>) -> Status {
    invoke(|| {
        out.ok_or(Error::Invalid)?.write(stored_size(size)?);
        Ok(())
    })
}
type Pull = extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> u32;
type Flush = extern "C" fn(*mut c_void) -> u32;
#[repr(C)]
pub(crate) struct Callbacks {
    ctx: *mut c_void,
    read: Option<Pull>,
    write: Option<Consume>,
    flush: Option<Flush>,
}
pub(crate) struct Stream<'a> {
    io: &'a Callbacks,
    status: std::cell::Cell<u32>,
}
impl Stream<'_> {
    fn result(&self, rc: u32) -> io::Result<()> {
        if rc == 0 {
            return Ok(());
        }
        self.status.set(rc);
        Err(io::Error::other("stream callback"))
    }
}
impl Read for &Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        // Do not expose a previous record through a short input buffer.
        buf.fill(0);
        self.result(self.io.read.unwrap()(
            self.io.ctx,
            buf.as_mut_ptr(),
            buf.len(),
            &mut n,
        ))?;
        if n > buf.len() {
            self.result(1)?;
        }
        Ok(n)
    }
}
impl Write for &Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.result(self.io.write.unwrap()(self.io.ctx, buf.as_ptr(), buf.len()))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.result(self.io.flush.map_or(0, |f| f(self.io.ctx)))
    }
}
pub(crate) fn with_stream<T>(
    io: Option<&Callbacks>,
    f: impl FnOnce(&Stream<'_>) -> VResult<T>,
) -> VResult<T> {
    let io = req(io)?;
    if io.read.is_none() || io.write.is_none() {
        return Err(Error::Invalid.into());
    }
    let s = Stream {
        io,
        status: Default::default(),
    };
    let result = f(&s);
    check(s.status.get())?;
    result
}
#[unsafe(no_mangle)]
extern "C" fn kn_attachment_seal_stream(
    size: u64,
    io: Option<&Callbacks>,
    out: Out<'_, *mut Attachment>,
) -> Status {
    create(out, || with_stream(io, |s| Attachment::seal(s, size, s)))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_attachment_seal(
    src: *const u8,
    n: usize,
    dst: *mut u8,
    cap: usize,
    out: Out<'_, *mut Attachment>,
) -> Status {
    create(out, || {
        let size = stored_size(n as u64)?;
        if size > cap as u64 || size > isize::MAX as u64 {
            return Err(Error::Limit.into());
        }
        if dst.is_null() {
            return Err(Error::Invalid.into());
        }
        Attachment::seal(unsafe { input(src, n)? }, n as u64, unsafe {
            std::slice::from_raw_parts_mut(dst, size as usize)
        })
    })
}
#[repr(C)]
struct Info {
    blob: Blob,
    size: u64,
}
#[unsafe(no_mangle)]
extern "C" fn kn_attachment_info(a: Option<&Attachment>, out: Out<'_, Info>) -> Status {
    invoke(|| {
        let a = req(a)?;
        out.ok_or(Error::Invalid)?.write(Info {
            blob: Blob {
                root: Hash { bytes: a.root() },
                size: a.ciphertext_size(),
            },
            size: a.size(),
        });
        Ok(())
    })
}
release!(kn_attachment_free, Attachment);
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_attachment_wrap(
    a: Option<&Attachment>,
    p: Option<&Source>,
    m: u32,
    id: Option<&Hash>,
    dst: *mut u8,
    cap: usize,
) -> Status {
    invoke(|| {
        if cap < ENVELOPE {
            return Err(Error::Limit.into());
        }
        if dst.is_null() {
            return Err(Error::Invalid.into());
        }
        let bytes = req(a)?.wrap(req(p)?, method(m)?, context(id)?)?;
        if bytes.len() != ENVELOPE {
            return Err(Error::Integrity.into());
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
        Ok(())
    })
}
fn pinned(a: Attachment, expected: Option<&Hash>) -> VResult<Attachment> {
    if expected.is_some_and(|h| h.bytes != a.root()) {
        return Err(Error::Integrity.into());
    }
    Ok(a)
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_attachment_recover(
    p: Option<&Source>,
    m: u32,
    id: Option<&Hash>,
    data: *const u8,
    n: usize,
    expected: Option<&Hash>,
    out: Out<'_, *mut Attachment>,
) -> Status {
    create(out, || {
        if n != ENVELOPE {
            return Err(Error::Invalid.into());
        }
        pinned(
            Attachment::recover(req(p)?, method(m)?, context(id)?, unsafe {
                input(data, n)?
            })?,
            expected,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_attachment_backup(
    a: Option<&Attachment>,
    s: Option<&Store>,
    m: u32,
    id: Option<&Hash>,
    out: Out<'_, *mut VerifiedBackup>,
) -> Status {
    create(out, || {
        let s = req(s)?;
        if s.load.is_none() || s.save.is_none() || s.source.unlock.is_none() {
            return Err(Error::Invalid.into());
        }
        req(a)?.backup(s, method(m)?, context(id)?)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_attachment_restore(
    s: Option<&Store>,
    m: u32,
    id: Option<&Hash>,
    expected: Option<&Hash>,
    out: Out<'_, *mut Attachment>,
) -> Status {
    create(out, || {
        let s = req(s)?;
        if s.source.unlock.is_none() {
            return Err(Error::Invalid.into());
        }
        pinned(Attachment::restore(s, method(m)?, context(id)?)?, expected)
    })
}
release!(kn_verified_backup_free, VerifiedBackup);
#[unsafe(no_mangle)]
extern "C" fn kn_verified_backup_root(b: Option<&VerifiedBackup>, out: Out<'_, Hash>) -> Status {
    invoke(|| {
        out.ok_or(Error::Invalid)?.write(Hash {
            bytes: req(b)?.root(),
        });
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_verified_backup_upload(
    b: Option<&VerifiedBackup>,
    c: Option<&Client>,
    ns: *const c_char,
    pass: *const c_char,
    data: *const u8,
    n: usize,
    out: Out<'_, Hash>,
) -> Status {
    invoke(|| unsafe {
        out.ok_or(Error::Invalid)?.write(Hash {
            bytes: req(b)?.upload(req(c)?, string(ns)?, string(pass)?, input(data, n)?)?,
        });
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_attachment_session<'a>(
    a: Option<&'a Attachment>,
    c: Option<&Client>,
    auth: Option<&Credentials>,
    disk: u64,
    out: Out<'_, *mut Reader<'a>>,
) -> Status {
    create(out, || {
        req(a)?.session(req(c)?, unsafe { access(Some(req(auth)?))? }, disk)
    })
}
release!(kn_reader_free, Reader<'_>);
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_reader_read(
    r: Option<&Reader<'_>>,
    pass: *const c_char,
    start: u64,
    n: usize,
    cb: Option<Consume>,
    ctx: *mut c_void,
) -> Status {
    invoke(|| {
        let f = cb.ok_or(Error::Invalid)?;
        let end = start.checked_add(n as u64).ok_or(Error::Invalid)?;
        let data = req(r)?.read(start..end, unsafe { string(pass)? })?;
        check(f(ctx, data.as_ptr(), data.len()))
    })
}
#[cfg(feature = "vault")]
mod bridge {
    use super::*;
    use kitsunebi_http::confidential::vault::Vault;
    #[unsafe(no_mangle)]
    extern "C" fn kn_vault_seal_stream(
        v: Option<&Vault>,
        id: Option<&Hash>,
        size: u64,
        io: Option<&Callbacks>,
        out: Out<'_, *mut VerifiedBackup>,
    ) -> Status {
        create(out, || {
            with_stream(io, |s| req(v)?.seal(context(id)?, s, size, s))
        })
    }
    #[repr(C)]
    struct Entry {
        id: Hash,
        root: Hash,
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_vault_verify_many(
        v: Option<&Vault>,
        entries: *const Entry,
        n: usize,
    ) -> Status {
        invoke(|| {
            let v = req(v)?;
            if n == 0 {
                return Err(Error::Invalid.into());
            }
            for entry in unsafe { install::array(entries, n)? } {
                v.verify(&[(entry.id.bytes, entry.root.bytes)])?;
            }
            Ok(())
        })
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_vault_connect(
        dir: *const c_char,
        account: Option<&Hash>,
        m: u32,
        p: Option<&Source>,
        out: Out<'_, *mut Vault>,
    ) -> Status {
        create(out, || {
            Vault::connect(
                Path::new(unsafe { string(dir)? }),
                req(account)?.bytes,
                method(m)?,
                req(p)?,
            )
        })
    }
    #[unsafe(no_mangle)]
    extern "C" fn kn_vault_restore_attachment(
        v: Option<&Vault>,
        id: Option<&Hash>,
        root: Option<&Hash>,
        out: Out<'_, *mut Attachment>,
    ) -> Status {
        create(out, || req(v)?.restore(context(id)?, req(root)?.bytes))
    }
    #[unsafe(no_mangle)]
    extern "C" fn kn_vault_confirm(
        v: Option<&Vault>,
        id: Option<&Hash>,
        root: Option<&Hash>,
        out: Out<'_, *mut VerifiedBackup>,
    ) -> Status {
        create(out, || req(v)?.confirm(context(id)?, req(root)?.bytes))
    }
}
