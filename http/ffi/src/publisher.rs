// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline KNM1 / KND1 publisher. Never expose a partial file under its final name.
use super::*;
use install::array;
use kitsunebi_http::{
    delta::{self, Offer, Policy},
    scan::{Extent, ScanReader},
    update::{Object, Update},
};
use std::fs::File as Input;
use tempfile::NamedTempFile;

fn required<T>(v: Option<&T>) -> Result<&T, Error> {
    v.ok_or(Error::Invalid)
}
fn object(v: Option<&Blob>) -> Result<Object, Error> {
    let v = required(v)?;
    Ok((v.root.bytes, v.size))
}
fn blob((bytes, size): Object) -> Blob {
    Blob {
        root: Hash { bytes },
        size,
    }
}

fn stage<T>(path: &str, f: impl FnOnce(&mut Input) -> Result<T, Error>) -> Result<T, Error> {
    let path = Path::new(path);
    let parent = path.parent().ok_or(Error::Invalid)?;
    let mut tmp = NamedTempFile::new_in(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })?;
    let result = f(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(result)
}

struct Map {
    map: Update,
    bytes: Vec<u8>,
    ranges: Vec<Extent>,
}
impl Map {
    fn new(map: Update) -> Self {
        Self {
            bytes: map.encode(),
            ranges: map.ranges(),
            map,
        }
    }
}
release!(kn_update_free, Map);

#[repr(C)]
struct Info {
    previous: Blob,
    target: Blob,
    runs: usize,
    data: *const u8,
    len: usize,
    ranges: *const Extent,
    count: usize,
}
#[unsafe(no_mangle)]
extern "C" fn kn_update_info(map: Option<&Map>, out: Out<'_, Info>) -> Status {
    output(out, || {
        let m = required(map)?;
        Ok(Info {
            previous: blob(m.map.previous()),
            target: blob(m.map.target()),
            runs: m.map.run_count(),
            data: m.bytes.as_ptr(),
            len: m.bytes.len(),
            ranges: m.ranges.as_ptr(),
            count: m.ranges.len(),
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_build(
    old: *const c_char,
    new: *const c_char,
    out: Out<'_, *mut Map>,
) -> Status {
    handle(out, || unsafe {
        Update::build(Input::open(string(old)?)?, Input::open(string(new)?)?).map(Map::new)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_from_indexes(
    previous: Option<&Blob>,
    target: Option<&Blob>,
    old: *const c_char,
    new: *const c_char,
    out: Out<'_, *mut Map>,
) -> Status {
    handle(out, || unsafe {
        Update::from_indexes(
            object(previous)?,
            object(target)?,
            Input::open(string(old)?)?,
            Input::open(string(new)?)?,
        )
        .map(Map::new)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_decode(
    previous: Option<&Blob>,
    target: Option<&Blob>,
    data: *const u8,
    n: usize,
    out: Out<'_, *mut Map>,
) -> Status {
    handle(out, || {
        Update::decode(
            unsafe { array(data, n)? },
            object(previous)?,
            object(target)?,
        )
        .map(Map::new)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_refine(
    map: Option<&Map>,
    old: *const c_char,
    new: *const c_char,
    out: Out<'_, *mut Map>,
) -> Status {
    handle(out, || unsafe {
        let m = required(map)?;
        let mut refined = Update::decode(&m.bytes, m.map.previous(), m.map.target())?;
        refined.refine(Input::open(string(old)?)?, Input::open(string(new)?)?)?;
        Ok(Map::new(refined))
    })
}

// A mapped reader translates only the start offset. Never cross an extent.
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_read(
    map: Option<&Map>,
    reader: Option<&mut install::Reader>,
    offset: u64,
    dst: *mut u8,
    n: usize,
    out: Out<'_, usize>,
) -> Status {
    output(out, || {
        let m = required(map)?;
        let end = offset.checked_add(n as u64).ok_or(Error::Invalid)?;
        if end > m.map.target().1 {
            return Err(Error::Invalid);
        }
        let reader = reader.ok_or(Error::Invalid)?;
        if n == 0 {
            return Ok(0);
        }
        if dst.is_null() || n > 1 << 20 {
            return Err(if dst.is_null() {
                Error::Invalid
            } else {
                Error::Limit
            });
        }
        let mut buf = vec![0; n];
        let mut mapped = m.map.reader(reader);
        let mut done = 0;
        for r in &m.ranges {
            let lo = r.offset.max(offset);
            let hi = (r.offset + r.len).min(end);
            if lo >= hi {
                continue;
            }
            let count = (hi - lo) as usize;
            let got = mapped.read_at(lo, &mut buf[done..done + count])?;
            done += got;
            if got < count {
                break;
            }
        }
        unsafe { ptr::copy_nonoverlapping(buf.as_ptr(), dst, done) };
        Ok(done)
    })
}

#[repr(C)]
struct Analysis {
    moved_bytes: u64,
    full: Offer,
    aligned: Offer,
    mapped: Offer,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_update_analyze(
    map: Option<&Map>,
    old: *const c_char,
    new: *const c_char,
    out: Out<'_, Analysis>,
) -> Status {
    output(out, || unsafe {
        let map = &required(map)?.map;
        let old = Input::open(string(old)?)?;
        let new = Input::open(string(new)?)?;
        if new.metadata()?.len() != map.target().1 {
            return Err(Error::Integrity);
        }
        let a = map.analyze(old, new)?;
        Ok(Analysis {
            moved_bytes: a.moved_bytes,
            full: Offer::new(&a.full, a.temp_bytes),
            aligned: Offer::new(&a.aligned, a.temp_bytes),
            mapped: Offer::new(&a.mapped, a.temp_bytes),
        })
    })
}
#[repr(C)]
struct Score {
    hi: u64,
    lo: u64,
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_score(
    offer: Option<&Offer>,
    policy: Option<&Policy>,
    out: Out<'_, Score>,
) -> Status {
    output(out, || {
        let score = required(offer)?.score(*required(policy)?);
        Ok(Score {
            hi: (score >> 64) as u64,
            lo: score as u64,
        })
    })
}

#[repr(C)]
struct Span {
    source: u64,
    target: u64,
    len: u64,
}
#[repr(C)]
struct Patch {
    blob: Blob,
    copied: u64,
    raw: u64,
    compressed: u64,
    xor_bytes: u64,
    offer: Offer,
}
enum Hints<'a> {
    Map(&'a Update),
    Spans(Object, Object, &'a [Span]),
}

fn build(hints: Hints<'_>, old: &str, new: &str, path: &str) -> Result<Patch, Error> {
    let (previous, target) = match &hints {
        Hints::Map(m) => (m.previous(), m.target()),
        Hints::Spans(a, b, _) => (*a, *b),
    };
    let mut old = Input::open(old)?;
    let new = Input::open(new)?;
    if new.metadata()?.len() != target.1 {
        return Err(Error::Integrity);
    }
    stage(path, |file| {
        let p = match hints {
            Hints::Map(map) => delta::build(map, &mut old, new, &mut *file)?,
            Hints::Spans(_, _, rows) => delta::build_with_spans(
                previous,
                target,
                rows.iter().map(|r| delta::Span {
                    source: r.source,
                    target: r.target,
                    len: r.len,
                }),
                &mut old,
                new,
                &mut *file,
            )?,
        };
        let root = blake3::Hash::from_hex(&p.root).map_err(|_| Error::Integrity)?;
        // Match kn-update certification before publishing either kind of patch.
        delta::replay(
            previous,
            target,
            (root.into(), p.size),
            old,
            file,
            std::io::sink(),
            |_, _| true,
        )?;
        let temp = target.1.checked_add(p.size).ok_or(Error::Limit)?;
        Ok(Patch {
            blob: blob((root.into(), p.size)),
            copied: p.copied,
            raw: p.raw,
            compressed: p.compressed,
            xor_bytes: p.xor,
            offer: Offer::new(&p.cost(previous.1), temp),
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delta_build(
    map: Option<&Map>,
    old: *const c_char,
    new: *const c_char,
    path: *const c_char,
    out: Out<'_, Patch>,
) -> Status {
    output(out, || unsafe {
        build(
            Hints::Map(&required(map)?.map),
            string(old)?,
            string(new)?,
            string(path)?,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delta_build_with_spans(
    previous: Option<&Blob>,
    target: Option<&Blob>,
    old: *const c_char,
    new: *const c_char,
    path: *const c_char,
    rows: *const Span,
    n: usize,
    out: Out<'_, Patch>,
) -> Status {
    output(out, || unsafe {
        build(
            Hints::Spans(object(previous)?, object(target)?, array(rows, n)?),
            string(old)?,
            string(new)?,
            string(path)?,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delta_replay(
    previous: Option<&Blob>,
    target: Option<&Blob>,
    patch: Option<&Blob>,
    old: *const c_char,
    path: *const c_char,
    destination: *const c_char,
    progress: Option<Progress>,
    ctx: *mut c_void,
) -> Status {
    run(|| unsafe {
        let previous = object(previous)?;
        let target = object(target)?;
        let patch_id = object(patch)?;
        let old = Input::open(string(old)?)?;
        let patch = Input::open(string(path)?)?;
        if old.metadata()?.len() != previous.1 {
            return Err(Error::Stale);
        }
        if patch.metadata()?.len() != patch_id.1 {
            return Err(Error::Integrity);
        }
        stage(string(destination)?, |file| {
            delta::replay(previous, target, patch_id, old, patch, file, |a, b| {
                progress.is_none_or(|f| f(ctx, a, b) != 0)
            })
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_bootstrap_index(
    target: Option<&Blob>,
    patch: Option<&Blob>,
    path: *const c_char,
    destination: *const c_char,
) -> Status {
    run(|| unsafe {
        let target = object(target)?;
        let patch = object(patch)?;
        let mut file = Input::open(string(path)?)?;
        let empty = (*blake3::hash(&[]).as_bytes(), 0);
        delta::replay(
            empty,
            target,
            patch,
            std::io::Cursor::new([]),
            &mut file,
            std::io::sink(),
            |_, _| true,
        )?;
        stage(string(destination)?, |out| {
            delta::bootstrap_index(target, patch, file, out)
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_bootstrap_record(
    record: *const u8,
    n: usize,
    expected: Option<&Blob>,
    dst: *mut u8,
    cap: usize,
) -> Status {
    run(|| {
        let (hash, size) = object(expected)?;
        if size > 1 << 20 || size > cap as u64 {
            return Err(Error::Limit);
        }
        if dst.is_null() {
            return Err(Error::Invalid);
        }
        let data = delta::bootstrap_record(unsafe { array(record, n)? }, size as usize)?;
        if blake3::hash(&data).as_bytes() != &hash {
            return Err(Error::Integrity);
        }
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_delivery_full_cost(size: u64, max_requests: u64, out: Out<'_, Offer>) -> Status {
    output(out, || {
        if size > i64::MAX as u64 || size.div_ceil(1 << 20) > max_requests {
            return Err(Error::Limit);
        }
        Ok(Offer::new(&kitsunebi_http::update::Cost::full(size), size))
    })
}
