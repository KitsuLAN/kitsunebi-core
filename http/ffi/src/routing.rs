// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    DownloadBlock, GetPermit, GetWindow, Session,
    catalog::{Catalog, Policy},
    discovery::{Discovery, Provider},
};
use std::time::Duration;

#[unsafe(no_mangle)]
extern "C" fn kn_get_window_new(limit: usize, out: Out<'_, *mut GetWindow>) -> Status {
    handle(out, || GetWindow::new(limit))
}

#[unsafe(no_mangle)]
extern "C" fn kn_get_window_acquire(
    w: Option<&GetWindow>,
    ms: u32,
    left: Out<'_, u64>,
    out: Out<'_, *mut GetPermit>,
) -> Status {
    handle(out, || {
        let left = left.ok_or(Error::Invalid)?;
        let (permit, budget) = w.ok_or(Error::Invalid)?.acquire(millis(ms))?;
        left.write(budget.as_nanos() as u64);
        Ok(permit)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_client_with_get_window(
    c: Option<&Client>,
    w: Option<&GetWindow>,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        c.ok_or(Error::Invalid)?
            .clone()
            .with_get_window(w.ok_or(Error::Invalid)?.clone())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_download_streaming(
    c: Option<&Client>,
    b: Option<&Blob>,
    a: Option<&Credentials>,
    dest: *const c_char,
    block: u32,
    progress: Option<Progress>,
    ctx: *mut c_void,
) -> Status {
    run(|| {
        let block = match block {
            1 => DownloadBlock::MiB1,
            4 => DownloadBlock::MiB4,
            _ => return Err(Error::Invalid),
        };
        let b = b.ok_or(Error::Invalid)?;
        let path = unsafe { string(dest)? };
        if path.is_empty() {
            return Err(Error::Invalid);
        }
        c.ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(a)? })?
            .download_streaming(Path::new(path), block, |done, total| {
                progress.is_none_or(|f| f(ctx, done, total) != 0)
            })
    })
}

fn millis(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}
const CONTACTS: usize = kitsunebi_core::release::MAX_SOURCES;
const URL: usize = kitsunebi_core::release::MAX_SOURCE_URL + 1;
type Url = [u8; URL];

fn url(s: &str) -> Result<Url, Error> {
    if s.len() >= URL || s.contains('\0') {
        return Err(Error::Invalid);
    }
    let mut buffer = [0; URL];
    buffer[..s.len()].copy_from_slice(s.as_bytes());
    Ok(buffer)
}

#[repr(C)]
struct Contacts {
    count: usize,
    urls: [Url; CONTACTS],
}
fn contacts(values: &[String]) -> Result<Contacts, Error> {
    if values.len() > CONTACTS {
        return Err(Error::Limit);
    }
    let mut out = Contacts {
        count: values.len(),
        urls: [[0; URL]; CONTACTS],
    };
    for (dst, s) in out.urls.iter_mut().zip(values) {
        *dst = url(s)?;
    }
    Ok(out)
}

unsafe fn urls<'a>(p: *const *const c_char, n: usize) -> Result<Vec<&'a str>, Error> {
    if n > CONTACTS || (n > 0 && p.is_null()) {
        return Err(Error::Invalid);
    }
    (0..n).map(|i| unsafe { string(*p.add(i)) }).collect()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_discovery_new(
    p: *const *const c_char,
    n: usize,
    ms: u32,
    out: Out<'_, *mut Discovery>,
) -> Status {
    handle(out, || Discovery::new(&unsafe { urls(p, n)? }, millis(ms)))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_discovery_offer(
    d: Option<&Discovery>,
    provider: u32,
    base: *const c_char,
    ttl_ms: u32,
) -> Status {
    run(|| {
        let provider = match provider {
            0 => Provider::Catalog,
            1 => Provider::Local,
            2 => Provider::Application,
            _ => return Err(Error::Invalid),
        };
        d.ok_or(Error::Invalid)?
            .offer(provider, unsafe { string(base)? }, millis(ttl_ms))
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_discovery_snapshot(d: Option<&Discovery>, out: Out<'_, Contacts>) -> Status {
    output(out, || contacts(&d.ok_or(Error::Invalid)?.snapshot()?))
}
#[unsafe(no_mangle)]
extern "C" fn kn_discovery_wait_first(d: Option<&Discovery>, out: Out<'_, Url>) -> Status {
    output(out, || url(&d.ok_or(Error::Invalid)?.wait_first()?))
}
#[unsafe(no_mangle)]
extern "C" fn kn_discovery_cancel(d: Option<&Discovery>) -> Status {
    run(|| {
        d.ok_or(Error::Invalid)?.cancel();
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_client_with_discovery(
    c: Option<&Client>,
    d: Option<&Discovery>,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        c.ok_or(Error::Invalid)?
            .with_discovery(d.ok_or(Error::Invalid)?)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_discovered_session(
    c: Option<&Client>,
    d: Option<&Discovery>,
    b: Option<&Blob>,
    disk: u64,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = b.ok_or(Error::Invalid)?;
        c.ok_or(Error::Invalid)?.discovered_session(
            d.ok_or(Error::Invalid)?,
            b.root.bytes,
            b.size,
            disk,
        )
    })
}

#[repr(C)]
pub(super) struct Rules {
    now: i64,
    max_age: u64,
    minimum_release: u64,
    minimum_sources: u64,
    allowed: *const *const c_char,
    count: usize,
}
pub(super) unsafe fn with_policy<T>(
    policy: Option<&Rules>,
    f: impl FnOnce(&Policy<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let p = policy.ok_or(Error::Invalid)?;
    let allowed = unsafe { urls(p.allowed, p.count)? };
    f(&Policy {
        now: p.now,
        max_age: p.max_age,
        minimum_release: p.minimum_release,
        minimum_sources: p.minimum_sources,
        allowed: &allowed,
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_catalog_new(
    path: *const c_char,
    issuer: *const c_char,
    ns: *const c_char,
    name: *const c_char,
    out: Out<'_, *mut Catalog>,
) -> Status {
    handle(out, || unsafe {
        let dir = string(path)?;
        if dir.is_empty() {
            return Err(Error::Invalid);
        }
        Catalog::new(dir, string(issuer)?, string(ns)?, string(name)?)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_catalog_refresh(cat: Option<&Catalog>, c: Option<&Client>) -> Status {
    run(|| cat.ok_or(Error::Invalid)?.refresh(c.ok_or(Error::Invalid)?))
}
#[unsafe(no_mangle)]
extern "C" fn kn_catalog_refresh_sources(cat: Option<&Catalog>, c: Option<&Client>) -> Status {
    run(|| {
        cat.ok_or(Error::Invalid)?
            .refresh_sources(c.ok_or(Error::Invalid)?)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_catalog_import(
    cat: Option<&Catalog>,
    data: *const u8,
    len: usize,
) -> Status {
    run(|| {
        if len > 16384 {
            return Err(Error::Limit);
        }
        if data.is_null() || len == 0 {
            return Err(Error::Invalid);
        }
        cat.ok_or(Error::Invalid)?
            .import(unsafe { std::slice::from_raw_parts(data, len) })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_catalog_export(
    cat: Option<&Catalog>,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| {
        let len = len.ok_or(Error::Invalid)?;
        if dst.is_null() && cap != 0 {
            return Err(Error::Invalid);
        }
        let raw = cat.ok_or(Error::Invalid)?.export()?;
        len.write(raw.len());
        if !dst.is_null() {
            if cap < raw.len() {
                return Err(Error::Limit);
            }
            unsafe { ptr::copy_nonoverlapping(raw.as_ptr(), dst, raw.len()) };
        }
        Ok(())
    })
}
#[repr(C)]
struct Inspection {
    root: Hash,
    release: u64,
    sources: u64,
    issued: i64,
    sources_issued: i64,
    contacts: Contacts,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_catalog_inspect(
    cat: Option<&Catalog>,
    policy: Option<&Rules>,
    out: Out<'_, Inspection>,
) -> Status {
    output(out, || {
        let cat = cat.ok_or(Error::Invalid)?;
        let (p, s) = unsafe { with_policy(policy, |r| cat.inspect(r))? };
        Ok(Inspection {
            root: Hash {
                bytes: p.manifest.ok_or(Error::Integrity)?,
            },
            release: p.seq,
            sources: s.seq,
            issued: p.issued_at,
            sources_issued: s.issued_at,
            contacts: contacts(&s.sources)?,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_discovery_from_catalog(
    cat: Option<&Catalog>,
    policy: Option<&Rules>,
    ms: u32,
    out: Out<'_, *mut Discovery>,
) -> Status {
    handle(out, || unsafe {
        with_policy(policy, |r| {
            Discovery::from_catalog(cat.ok_or(Error::Invalid)?, r, millis(ms))
        })
    })
}
#[repr(C)]
struct Resolution {
    client: *mut Client,
    manifest: *mut Document,
    sources: u64,
    endpoint: Url,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_catalog_resolve(
    cat: Option<&Catalog>,
    client: Option<&Client>,
    policy: Option<&Rules>,
    out: Out<'_, Resolution>,
) -> Status {
    run(|| {
        let out = out.ok_or(Error::Invalid)?;
        out.write(Resolution {
            client: ptr::null_mut(),
            manifest: ptr::null_mut(),
            sources: 0,
            endpoint: [0; URL],
        });
        let cat = cat.ok_or(Error::Invalid)?;
        let r = unsafe {
            with_policy(policy, |rules| {
                cat.resolve(client.ok_or(Error::Invalid)?, rules)
            })?
        };
        let endpoint = url(&r.endpoint)?;
        let doc = Box::new(Document {
            seq: r.pointer.seq,
            root: Hash {
                bytes: r.pointer.manifest.ok_or(Error::Integrity)?,
            },
            manifest: r.manifest,
        });
        let client = Box::new(r.client);
        out.write(Resolution {
            client: Box::into_raw(client),
            manifest: Box::into_raw(doc),
            sources: r.sources_seq,
            endpoint,
        });
        Ok(())
    })
}
release!(kn_get_window_free, GetWindow);
release!(kn_get_permit_free, GetPermit);
release!(kn_catalog_free, Catalog);
release!(kn_discovery_free, Discovery);

#[cfg(feature = "lan-pair")]
mod lan;
