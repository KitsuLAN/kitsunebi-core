// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{Session, SessionStats};

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_new(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    disk_bytes: u64,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = blob.ok_or(Error::Invalid)?;
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session(disk_bytes)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_free(p: *mut Session) {
    if !p.is_null() {
        let _ = run(|| {
            drop(unsafe { Box::from_raw(p) });
            Ok(())
        });
    }
}

unsafe fn token<'a>(p: *const c_char) -> Result<Option<&'a str>, Error> {
    if p.is_null() {
        Ok(None)
    } else {
        unsafe { string(p) }.map(Some)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_read(
    session: Option<&Session>,
    passport: *const c_char,
    offset: u64,
    dst: *mut u8,
    len: usize,
) -> Status {
    run(|| {
        if len > 0 && dst.is_null() {
            return Err(Error::Invalid);
        }
        let end = offset.checked_add(len as u64).ok_or(Error::Invalid)?;
        let bytes = session
            .ok_or(Error::Invalid)?
            .read(offset..end, unsafe { token(passport)? })?;
        if bytes.len() != len {
            return Err(Error::Integrity);
        }
        if len > 0 {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len) };
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_download(
    session: Option<&Session>,
    passport: *const c_char,
    destination: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        let dest = unsafe { string(destination)? };
        if dest.is_empty() {
            return Err(Error::Invalid);
        }
        session.ok_or(Error::Invalid)?.download(
            Path::new(dest),
            unsafe { token(passport)? },
            |done, total| cb.is_none_or(|f| f(context, done, total) != 0),
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_session_pause(session: Option<&Session>, paused: i32) -> Status {
    run(|| {
        session.ok_or(Error::Invalid)?.pause(paused != 0);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_session_stats(session: Option<&Session>, out: Out<'_, SessionStats>) -> Status {
    output(out, || Ok(session.ok_or(Error::Invalid)?.stats()))
}
