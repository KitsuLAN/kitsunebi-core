// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    Session,
    source::{Part, ReadAt},
};
use std::sync::Arc;

type ReadFn = unsafe extern "C" fn(*mut c_void, u32, u64, *mut u8, usize) -> i64;
struct Callback {
    ctx: *mut c_void,
    read: ReadFn,
}
// SAFETY: kn_source_read requires a thread-safe callback and context, valid
// until kn_session_free after all concurrent calls have finished.
unsafe impl Send for Callback {}
unsafe impl Sync for Callback {}
impl ReadAt for Callback {
    fn read_at(&self, part: Part, offset: u64, dst: &mut [u8]) -> Result<usize, Error> {
        // SAFETY: the exclusive slice is borrowed for this call only.
        match unsafe { (self.read)(self.ctx, part as u32, offset, dst.as_mut_ptr(), dst.len()) } {
            -2 => Err(Error::Cancelled),
            -1 => Err(Error::Io(std::io::Error::other("source read failed"))),
            n => usize::try_from(n).map_err(|_| Error::Invalid),
        }
    }
}

fn cache(path: Option<&str>, bytes: u64) -> Result<Option<(&Path, u64)>, Error> {
    match (path, bytes) {
        (_, 0) => Ok(None),
        (Some(p), _) if !p.is_empty() => Ok(Some((Path::new(p), bytes))),
        _ => Err(Error::Invalid),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_files(
    blob: Option<&Blob>,
    data: *const c_char,
    tree: *const c_char,
    dir: *const c_char,
    bytes: u64,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = blob.ok_or(Error::Invalid)?;
        // SAFETY: C paths are borrowed only during construction.
        let (data, tree, dir) =
            unsafe { (string(data)?, session::token(tree)?, session::token(dir)?) };
        Session::from_files(
            b.root.bytes,
            b.size,
            Path::new(data),
            tree.map(Path::new),
            cache(dir, bytes)?,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_reader(
    blob: Option<&Blob>,
    read: Option<ReadFn>,
    ctx: *mut c_void,
    dir: *const c_char,
    bytes: u64,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = blob.ok_or(Error::Invalid)?;
        let cb = Callback {
            ctx,
            read: read.ok_or(Error::Invalid)?,
        };
        let dir = unsafe { session::token(dir)? };
        Session::from_source(b.root.bytes, b.size, Arc::new(cb), cache(dir, bytes)?)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_session_cancel_source(s: Option<&Session>) -> Status {
    run(|| s.ok_or(Error::Invalid)?.cancel_source())
}
#[unsafe(no_mangle)]
extern "C" fn kn_session_set_source_timeout(s: Option<&Session>, ms: u32) -> Status {
    run(|| s.ok_or(Error::Invalid)?.set_source_timeout(ms))
}

#[cfg(feature = "wss")]
mod wss {
    use super::*;
    use kitsunebi_http::wss::Wss;
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_client_wss(
        c: Option<&Client>,
        ca: *const c_char,
        out: Out<'_, *mut Arc<Wss>>,
    ) -> Status {
        handle(out, || {
            let pem = unsafe { session::token(ca)? };
            c.ok_or(Error::Invalid)?.wss(pem.map(str::as_bytes))
        })
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_wss_session(
        source: Option<&Arc<Wss>>,
        blob: Option<&Blob>,
        dir: *const c_char,
        bytes: u64,
        out: Out<'_, *mut Session>,
    ) -> Status {
        handle(out, || {
            let b = blob.ok_or(Error::Invalid)?;
            let dir = unsafe { session::token(dir)? };
            Session::from_source(
                b.root.bytes,
                b.size,
                source.ok_or(Error::Invalid)?.clone(),
                cache(dir, bytes)?,
            )
        })
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_wss_free(source: *mut Arc<Wss>) {
        if !source.is_null() {
            drop(unsafe { Box::from_raw(source) });
        }
    }
}
