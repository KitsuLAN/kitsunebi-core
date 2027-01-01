// SPDX-License-Identifier: AGPL-3.0-or-later
//! C ABI v1. The caller follows the lifetime and aliasing contract in kitsunebi.h.
// Only for handles created by handle() with the matching concrete type.
macro_rules! release {
    ($name:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name(p: *mut $ty) {
            if !p.is_null() {
                let _ = run(|| {
                    drop(unsafe { Box::from_raw(p) });
                    Ok(())
                });
            }
        }
    };
}
mod batch;
#[cfg(feature = "confidential")]
mod confidential;
mod delivery;
mod install;
mod pack;
mod portable;
mod publisher;
mod routing;
mod session;
mod snapshots;
mod source;
mod startup;
use kitsunebi_core::release::Manifest;
use kitsunebi_http::{Access, Client, Error};
use std::{
    ffi::{CStr, c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Status {
    code: u32,
    http_status: u32,
    sequence: u64,
}

fn run(f: impl FnOnce() -> Result<(), Error>) -> Status {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => status_of(result.as_ref().err()),
        Err(_) => Status {
            code: 11,
            http_status: 0,
            sequence: 0,
        },
    }
}
fn status_of(error: Option<&Error>) -> Status {
    let mut status = Status {
        code: 0,
        http_status: 0,
        sequence: 0,
    };
    status.code = match error {
        None => 0,
        Some(err) => match err {
            Error::Invalid => 1,
            Error::Transport => 2,
            Error::Status(s) => {
                status.http_status = (*s).into();
                3
            }
            Error::Limit => 4,
            Error::Integrity => 5,
            Error::NoRelease => 6,
            Error::Withdrawn(n) => {
                status.sequence = *n;
                7
            }
            Error::Stale => 8,
            Error::Cancelled => 9,
            Error::Io(_) => 10,
            Error::Conflict(n) => {
                status.http_status = 409;
                status.sequence = *n;
                12
            }
            Error::OperationReused => {
                status.http_status = 409;
                13
            }
            Error::PublicNamespace => {
                status.http_status = 409;
                14
            }
        },
    };
    status
}

struct Document {
    manifest: Manifest,
    seq: u64,
    root: Hash,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Hash {
    bytes: [u8; 32],
}
#[repr(C)]
struct Blob {
    root: Hash,
    size: u64,
}
#[repr(C)]
struct Text {
    data: *const c_char,
    len: usize,
}
impl From<&String> for Text {
    fn from(s: &String) -> Self {
        Self {
            data: s.as_ptr().cast(),
            len: s.len(),
        }
    }
}
#[repr(C)]
struct Info {
    name: Text,
    version: Text,
    notes: Text,
    sequence: u64,
    files: usize,
    includes: usize,
    root: Hash,
}
#[repr(C)]
struct File {
    path: Text,
    blob: Blob,
}
#[repr(C)]
struct Credentials {
    issuer: *const c_char,
    owner: *const c_char,
    ns: *const c_char,
    scope: *const c_char,
    passport: *const c_char,
}
type Progress = extern "C" fn(*mut c_void, u64, u64) -> i32;

// Only used for input pointers borrowed for the duration of a native call.
unsafe fn string<'a>(p: *const c_char) -> Result<&'a str, Error> {
    if p.is_null() {
        return Err(Error::Invalid);
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| Error::Invalid)
}

unsafe fn access(c: Option<&Credentials>) -> Result<Access<'_>, Error> {
    let Some(c) = c else {
        return Ok(Access::Public);
    };
    // SAFETY: all five fields are borrowed C strings under the kn_access contract.
    unsafe {
        Ok(Access::Private {
            issuer: string(c.issuer)?,
            owner: string(c.owner)?,
            namespace: string(c.ns)?,
            scope: string(c.scope)?,
            passport: string(c.passport)?,
        })
    }
}

// A nullable C output may point to uninitialized storage.
type Out<'a, T> = Option<&'a mut std::mem::MaybeUninit<T>>;
fn output<T>(out: Out<'_, T>, f: impl FnOnce() -> Result<T, Error>) -> Status {
    run(|| {
        out.ok_or(Error::Invalid)?.write(f()?);
        Ok(())
    })
}
fn handle<T>(out: Out<'_, *mut T>, f: impl FnOnce() -> Result<T, Error>) -> Status {
    run(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        slot.write(Box::into_raw(Box::new(f()?)));
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_abi_version() -> u32 {
    1
}

// Stable ABI v1 descriptor. New optional features get new bits, never new
// fields. Increment api_revision for additions to the mandatory symbol set.
#[repr(C)]
struct SdkInfo {
    abi_version: u32,
    api_revision: u32,
    features: u64,
    version: Text,
}
#[unsafe(no_mangle)]
extern "C" fn kn_sdk_query(out: Out<'_, SdkInfo>) -> Status {
    output(out, || {
        let version = env!("CARGO_PKG_VERSION");
        let flags = [
            cfg!(feature = "http2"),
            cfg!(feature = "wss"),
            cfg!(feature = "bittorrent"),
            cfg!(feature = "recovery"),
            cfg!(feature = "lan-pair"),
            cfg!(feature = "swarm-tcp"),
            cfg!(feature = "confidential"),
            cfg!(feature = "vault"),
            cfg!(all(feature = "vault", target_os = "macos")),
            cfg!(feature = "recovery"),  // resilient delivery
            cfg!(feature = "swarm-tcp"), // signed LAN discovery
            cfg!(feature = "swarm-tcp"), // explicit renewal
            cfg!(feature = "swarm-tcp"), // community archives
            cfg!(feature = "swarm-tcp"), // KAH1 preservation
            cfg!(feature = "recovery"),  // 100-member campaigns
        ];
        Ok(SdkInfo {
            abi_version: kn_abi_version(),
            api_revision: 1,
            features: flags
                .iter()
                .enumerate()
                .fold(0, |mask, (i, &on)| mask | (u64::from(on) << i)),
            version: Text {
                data: version.as_ptr().cast(),
                len: version.len(),
            },
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_new(
    base: *const c_char,
    cache: *const c_char,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        let client = Client::new(unsafe { string(base)? })?;
        if cache.is_null() {
            return Ok(client);
        }
        let dir = unsafe { string(cache)? };
        if dir.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(client.with_cache(dir))
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_new_with_ca_file(
    base: *const c_char,
    ca_file: *const c_char,
    cache: *const c_char,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        let client = Client::new_with_ca_file(
            unsafe { string(base)? },
            std::path::Path::new(unsafe { string(ca_file)? }),
        )?;
        if cache.is_null() {
            return Ok(client);
        }
        let dir = unsafe { string(cache)? };
        if dir.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(client.with_cache(dir))
    })
}

#[cfg(feature = "http2")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_with_http2(
    client: Option<&Client>,
    ca: *const c_char,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        let pem = if ca.is_null() {
            None
        } else {
            Some(unsafe { string(ca)? }.as_bytes())
        };
        client.ok_or(Error::Invalid)?.with_http2(pem)
    })
}
#[cfg(feature = "http2")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_protocol_counts(
    client: Option<&Client>,
    out: Out<'_, [u64; 2]>,
) -> Status {
    output(out, || Ok(client.ok_or(Error::Invalid)?.protocol_counts()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_with_proxy(
    client: Option<&Client>,
    endpoint: *const c_char,
    user: *const c_char,
    password: *const c_char,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        let credentials = if user.is_null() && password.is_null() {
            None
        } else {
            Some(unsafe { (string(user)?, string(password)?) })
        };
        client
            .ok_or(Error::Invalid)?
            .with_proxy(unsafe { string(endpoint)? }, credentials)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_free(p: *mut Client) {
    if !p.is_null() {
        let _ = run(|| {
            drop(unsafe { Box::from_raw(p) });
            Ok(())
        });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_manifest_free(p: *mut Document) {
    if !p.is_null() {
        let _ = run(|| {
            drop(unsafe { Box::from_raw(p) });
            Ok(())
        });
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_release(
    client: Option<&Client>,
    issuer: *const c_char,
    ns: *const c_char,
    name: *const c_char,
    minimum: u64,
    out: Out<'_, *mut Document>,
) -> Status {
    handle(out, || {
        let client = client.ok_or(Error::Invalid)?;
        let (p, manifest) =
            unsafe { client.release(string(issuer)?, string(ns)?, string(name)?, minimum)? };
        Ok(Document {
            manifest,
            seq: p.seq,
            root: Hash {
                bytes: p.manifest.ok_or(Error::Integrity)?,
            },
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_manifest_get(
    client: Option<&Client>,
    root: Option<&Hash>,
    out: Out<'_, *mut Document>,
) -> Status {
    handle(out, || {
        let root = *root.ok_or(Error::Invalid)?;
        Ok(Document {
            manifest: client.ok_or(Error::Invalid)?.manifest(root.bytes)?,
            seq: 0,
            root,
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_manifest_info(doc: Option<&Document>, out: Out<'_, Info>) -> Status {
    output(out, || {
        let doc = doc.ok_or(Error::Invalid)?;
        let m = &doc.manifest;
        Ok(Info {
            name: (&m.name).into(),
            version: (&m.version).into(),
            notes: (&m.notes).into(),
            sequence: doc.seq,
            files: m.files.len(),
            includes: m.includes.len(),
            root: doc.root,
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_manifest_file(doc: Option<&Document>, index: usize, out: Out<'_, File>) -> Status {
    output(out, || {
        let f = doc
            .ok_or(Error::Invalid)?
            .manifest
            .files
            .get(index)
            .ok_or(Error::Invalid)?;
        Ok(File {
            path: (&f.path).into(),
            blob: Blob {
                root: Hash { bytes: f.blake3 },
                size: f.size,
            },
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_manifest_include(
    doc: Option<&Document>,
    index: usize,
    out: Out<'_, Hash>,
) -> Status {
    output(out, || {
        let bytes = *doc
            .ok_or(Error::Invalid)?
            .manifest
            .includes
            .get(index)
            .ok_or(Error::Invalid)?;
        Ok(Hash { bytes })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_read(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    offset: u64,
    dst: *mut u8,
    len: usize,
) -> Status {
    run(|| {
        if len > 0 && dst.is_null() {
            return Err(Error::Invalid);
        }
        let b = blob.ok_or(Error::Invalid)?;
        let end = offset.checked_add(len as u64).ok_or(Error::Invalid)?;
        let bytes = client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .read(offset..end)?;
        if len != bytes.len() {
            return Err(Error::Integrity);
        }
        // SAFETY: destination has len writable bytes and cannot overlap the new Vec.
        if len > 0 {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len) };
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_download(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    destination: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        let dest = unsafe { string(destination)? };
        if dest.is_empty() {
            return Err(Error::Invalid);
        }
        let b = blob.ok_or(Error::Invalid)?;
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .download(Path::new(dest), |done, total| {
                cb.is_none_or(|f| f(context, done, total) != 0)
            })
    })
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SourceReport {
    requests: u64,
    body_bytes: u64,
    payload_bytes: u64,
    unique_bytes: u64,
    shortened: u64,
    failed: u32,
}

#[repr(C)]
#[derive(Default)]
struct ParallelReport {
    sources: [SourceReport; 8],
    duplicate_bytes: u64,
    source_count: u32,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_download_parallel(
    client: Option<&Client>,
    blob: Option<&Blob>,
    mirrors: *const *const c_char,
    count: usize,
    destination: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, ParallelReport>,
) -> Status {
    output(out, || {
        let client = client.ok_or(Error::Invalid)?;
        let b = blob.ok_or(Error::Invalid)?;
        let dest = unsafe { string(destination)? };
        if dest.is_empty() || count > 7 || (count != 0 && mirrors.is_null()) {
            return Err(Error::Invalid);
        }
        let mut clients = Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: the caller borrows count UTF-8 string pointers for this call.
            clients.push(Client::new(unsafe { string(*mirrors.add(i))? })?);
        }
        let report = client.download_parallel(
            &clients,
            b.root.bytes,
            b.size,
            Path::new(dest),
            |done, total| cb.is_none_or(|f| f(context, done, total) != 0),
        )?;
        let mut result = ParallelReport {
            source_count: report.sources.len() as u32,
            duplicate_bytes: report.duplicate_bytes,
            ..Default::default()
        };
        for (slot, s) in result.sources.iter_mut().zip(report.sources) {
            *slot = SourceReport {
                requests: s.requests,
                body_bytes: s.body_bytes,
                payload_bytes: s.payload_bytes,
                unique_bytes: s.unique_bytes,
                shortened: s.shortened,
                failed: s.failed.into(),
            };
        }
        Ok(result)
    })
}

#[repr(C)]
struct UpdateCatalog {
    knm1: Blob,
    knd1: Blob,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_updates(
    client: Option<&Client>,
    previous: Option<&Blob>,
    target: Option<&Blob>,
    credentials: Option<&Credentials>,
    out: Out<'_, UpdateCatalog>,
) -> Status {
    output(out, || {
        let a = previous.ok_or(Error::Invalid)?;
        let b = target.ok_or(Error::Invalid)?;
        let catalog = client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .updates((a.root.bytes, a.size))?;
        let descriptor = |entry: Option<([u8; 32], u64)>| {
            let (bytes, size) = entry.unwrap_or_default();
            Blob {
                root: Hash { bytes },
                size,
            }
        };
        Ok(UpdateCatalog {
            knm1: descriptor(catalog.knm1),
            knd1: descriptor(catalog.knd1),
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_download_update(
    client: Option<&Client>,
    previous: Option<&Blob>,
    target: Option<&Blob>,
    credentials: Option<&Credentials>,
    kind: u32,
    artifact: Option<&Blob>,
    destination: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        let a = previous.ok_or(Error::Invalid)?;
        let b = target.ok_or(Error::Invalid)?;
        let p = artifact.ok_or(Error::Invalid)?;
        let which = match kind {
            1 => kitsunebi_http::Artifact::Map,
            2 => kitsunebi_http::Artifact::Delta,
            _ => return Err(Error::Invalid),
        };
        let dest = unsafe { string(destination)? };
        if dest.is_empty() {
            return Err(Error::Invalid);
        }
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .download_update(
                a.root.bytes,
                which,
                (p.root.bytes, p.size),
                Path::new(dest),
                |a, b| cb.is_none_or(|f| f(context, a, b) != 0),
            )
    })
}

#[repr(C)]
#[derive(Default)]
struct MirrorReport {
    sources: [kitsunebi_http::MirrorStats; 8],
    count: u32,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_with_mirrors(
    client: Option<&Client>,
    mirrors: *const *const c_char,
    count: usize,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        if count > 7 || (count != 0 && mirrors.is_null()) {
            return Err(Error::Invalid);
        }
        let mut urls = Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: count borrowed C strings are valid through this call.
            urls.push(unsafe { string(*mirrors.add(i))? });
        }
        client.ok_or(Error::Invalid)?.with_mirrors(&urls)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_with_recovery(
    client: Option<&Client>,
    attempts: u32,
    budget_ms: u32,
    out: Out<'_, *mut Client>,
) -> Status {
    handle(out, || {
        client
            .ok_or(Error::Invalid)?
            .with_recovery(attempts, budget_ms)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_source_stats(
    client: Option<&Client>,
    out: Out<'_, MirrorReport>,
) -> Status {
    output(out, || {
        mirror_report(client.ok_or(Error::Invalid)?.source_stats())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_client_source_stats_for(
    client: Option<&Client>,
    class: u32,
    out: Out<'_, MirrorReport>,
) -> Status {
    output(out, || {
        let class = match class {
            0 => kitsunebi_http::MirrorClass::Foreground,
            1 => kitsunebi_http::MirrorClass::Background,
            _ => return Err(Error::Invalid),
        };
        mirror_report(client.ok_or(Error::Invalid)?.source_stats_for(class))
    })
}

fn mirror_report(stats: Vec<kitsunebi_http::MirrorStats>) -> Result<MirrorReport, Error> {
    let mut report = MirrorReport {
        count: stats.len() as u32,
        ..Default::default()
    };
    report
        .sources
        .get_mut(..stats.len())
        .ok_or(Error::Limit)?
        .copy_from_slice(&stats);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn included_manifest_and_embedded_nul() {
        let json = format!(
            r#"{{"format":"kitsunebi-release/1","name":"test","version":"1","notes":"a\u0000b","files":[],"includes":["{}"]}}"#,
            "ab".repeat(32)
        );
        let doc = Document {
            manifest: Manifest::parse(json.as_bytes()).unwrap(),
            seq: 0,
            root: Hash { bytes: [0; 32] },
        };
        let mut info = MaybeUninit::uninit();
        assert_eq!(kn_manifest_info(Some(&doc), Some(&mut info)).code, 0);
        // SAFETY: KN_OK initialized both output structures.
        let info = unsafe { info.assume_init() };
        assert_eq!((info.notes.len, info.includes), (3, 1));
        let mut hash = MaybeUninit::uninit();
        assert_eq!(kn_manifest_include(Some(&doc), 0, Some(&mut hash)).code, 0);
        assert_eq!(unsafe { hash.assume_init() }.bytes, [0xab; 32]);
    }

    #[test]
    fn panic_and_invalid_input_leave_no_handle() {
        let mut slot = MaybeUninit::uninit();
        let status = handle::<Client>(Some(&mut slot), || panic!("test"));
        assert_eq!(status.code, 11);
        // SAFETY: handle clears the slot before calling the closure.
        assert!(unsafe { slot.assume_init() }.is_null());
        let invalid = [0xffu8, 0];
        let status =
            unsafe { kn_client_new(invalid.as_ptr().cast(), ptr::null(), Some(&mut slot)) };
        assert_eq!(status.code, 1);
        assert!(unsafe { slot.assume_init() }.is_null());
    }
}

#[cfg(feature = "vault")]
mod vault;
