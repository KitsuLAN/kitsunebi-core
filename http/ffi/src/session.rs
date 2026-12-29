// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{ImportReport, Session, SessionStats};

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

pub(super) unsafe fn token<'a>(p: *const c_char) -> Result<Option<&'a str>, Error> {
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

#[unsafe(no_mangle)]
extern "C" fn kn_session_outboard_len(session: Option<&Session>, out: Out<'_, u64>) -> Status {
    output(out, || Ok(session.ok_or(Error::Invalid)?.outboard_len()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_prepare_import(
    session: Option<&Session>,
    passport: *const c_char,
    budget: u64,
    out: Out<'_, ImportReport>,
) -> Status {
    output(out, || {
        session
            .ok_or(Error::Invalid)?
            .prepare_import(budget, unsafe { token(passport)? })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_import_range(
    session: Option<&Session>,
    passport: *const c_char,
    offset: u64,
    data: *const u8,
    len: usize,
    budget: u64,
    out: Out<'_, ImportReport>,
) -> Status {
    output(out, || {
        if data.is_null() || len == 0 || len > isize::MAX as usize {
            return Err(Error::Invalid);
        }
        // SAFETY: caller supplies a readable buffer for the duration of this call.
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        session
            .ok_or(Error::Invalid)?
            .import_range(offset, bytes, budget, unsafe { token(passport)? })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_repair(
    session: Option<&Session>,
    passport: *const c_char,
    source: *const c_char,
    destination: *const c_char,
    budget: u64,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, ImportReport>,
) -> Status {
    output(out, || {
        let src = unsafe { string(source)? };
        let dest = unsafe { string(destination)? };
        if src.is_empty() || dest.is_empty() {
            return Err(Error::Invalid);
        }
        session.ok_or(Error::Invalid)?.repair(
            Path::new(src),
            Path::new(dest),
            budget,
            unsafe { token(passport)? },
            |done, total| cb.is_none_or(|f| f(context, done, total) != 0),
        )
    })
}

#[repr(C)]
struct LocalSource {
    blob: Blob,
    disk_bytes: u64,
    tree_bytes: u64,
    radius: u32,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    disk_bytes: u64,
    local: Option<&LocalSource>,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = blob.ok_or(Error::Invalid)?;
        let a = local.ok_or(Error::Invalid)?;
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session_from(
                disk_bytes,
                kitsunebi_http::LocalSource {
                    root: a.blob.root.bytes,
                    size: a.blob.size,
                    disk_bytes: a.disk_bytes,
                    tree_bytes: a.tree_bytes,
                    radius: a.radius,
                },
            )
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_session_reuse_stats(
    session: Option<&Session>,
    out: Out<'_, kitsunebi_http::ReuseReport>,
) -> Status {
    output(out, || Ok(session.ok_or(Error::Invalid)?.reuse_stats()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_apply_delta(
    session: Option<&Session>,
    passport: *const c_char,
    previous: Option<&Blob>,
    patch: Option<&Blob>,
    source: *const c_char,
    delta: *const c_char,
    destination: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        let a = previous.ok_or(Error::Invalid)?;
        let p = patch.ok_or(Error::Invalid)?;
        let paths = kitsunebi_http::delta::Paths {
            source: Path::new(unsafe { string(source)? }),
            patch: Path::new(unsafe { string(delta)? }),
            destination: Path::new(unsafe { string(destination)? }),
        };
        session.ok_or(Error::Invalid)?.apply_delta(
            (a.root.bytes, a.size),
            (p.root.bytes, p.size),
            paths,
            unsafe { token(passport)? },
            |done, total| cb.is_none_or(|f| f(context, done, total) != 0),
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_apply_bootstrap(
    session: Option<&Session>,
    passport: *const c_char,
    patch: Option<&Blob>,
    path: *const c_char,
    dest: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        let p = patch.ok_or(Error::Invalid)?;
        session.ok_or(Error::Invalid)?.apply_bootstrap(
            (p.root.bytes, p.size),
            Path::new(unsafe { string(path)? }),
            Path::new(unsafe { string(dest)? }),
            unsafe { token(passport)? },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_apply_range_patch(
    session: Option<&Session>,
    passport: *const c_char,
    at: u64,
    data: *const u8,
    len: usize,
    patch: Option<&Blob>,
    path: *const c_char,
    budget: u64,
    out: Out<'_, ImportReport>,
) -> Status {
    output(out, || {
        if data.is_null() || !(1..=2_097_152).contains(&len) {
            return Err(Error::Invalid);
        }
        let p = patch.ok_or(Error::Invalid)?;
        session.ok_or(Error::Invalid)?.apply_range_patch(
            at,
            unsafe { std::slice::from_raw_parts(data, len) },
            (p.root.bytes, p.size),
            Path::new(unsafe { string(path)? }),
            budget,
            unsafe { token(passport)? },
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_stage_variant(
    client: Option<&Client>,
    previous: Option<&Blob>,
    target: Option<&Blob>,
    credentials: Option<&Credentials>,
    at: u64,
    len: u64,
    dest: *const c_char,
    budget: u64,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, Blob>,
) -> Status {
    output(out, || {
        let b = target.ok_or(Error::Invalid)?;
        let to = if dest.is_null() {
            None
        } else {
            let path = unsafe { string(dest)? };
            if path.is_empty() {
                return Err(Error::Invalid);
            }
            Some((Path::new(path), budget))
        };
        let (bytes, size) = client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .stage_variant(
                previous.map(|a| (a.root.bytes, a.size)),
                at..at.checked_add(len).ok_or(Error::Invalid)?,
                to,
                |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
            )?
            .unwrap_or_default();
        Ok(Blob {
            root: Hash { bytes },
            size,
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_session_set_adaptive_ranges(
    s: Option<&Session>,
    maximum: u64,
    target_ms: u32,
) -> Status {
    run(|| {
        s.ok_or(Error::Invalid)?
            .set_adaptive_ranges(maximum, target_ms)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_session_range_stats(
    s: Option<&Session>,
    out: Out<'_, kitsunebi_http::RangeStats>,
) -> Status {
    output(out, || Ok(s.ok_or(Error::Invalid)?.range_stats()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_session_set_readahead(s: Option<&Session>, window: u64, budget: u64) -> Status {
    run(|| s.ok_or(Error::Invalid)?.set_readahead(window, budget))
}
#[unsafe(no_mangle)]
extern "C" fn kn_readahead_stats(
    s: Option<&Session>,
    out: Out<'_, kitsunebi_http::ReadaheadStats>,
) -> Status {
    output(out, || Ok(s.ok_or(Error::Invalid)?.readahead_stats()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_readahead(
    s: Option<&Session>,
    passport: *const c_char,
    wait_ms: u32,
    out: Out<'_, u64>,
) -> Status {
    output(out, || {
        s.ok_or(Error::Invalid)?
            .readahead(wait_ms, unsafe { token(passport)? })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_queue_readahead(
    q: Option<&kitsunebi_http::queue::InstallQueue>,
    s: Option<&Session>,
    passport: *const c_char,
    out: Out<'_, u64>,
) -> Status {
    output(out, || {
        q.ok_or(Error::Invalid)?
            .readahead(s.ok_or(Error::Invalid)?, unsafe { token(passport)? })
    })
}
