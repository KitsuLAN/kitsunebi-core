// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::FilePack;

#[repr(C)]
struct Entry {
    name: *const c_char,
    name_len: usize,
    offset: u64,
    size: u32,
    hash: Hash,
}
#[repr(C)]
struct Report {
    unique: u64,
    present: u64,
    uploaded: u64,
    uploaded_bytes: u64,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_present_batch(
    c: Option<&Client>,
    ns: *const c_char,
    read: *const c_char,
    write: *const c_char,
    hashes: *const Hash,
    count: usize,
    out: *mut u8,
) -> Status {
    run(|| unsafe {
        if hashes.is_null() || out.is_null() || !(1..=4096).contains(&count) {
            return Err(Error::Invalid);
        }
        let inputs = std::slice::from_raw_parts(hashes, count)
            .iter()
            .map(|h| h.bytes)
            .collect::<Vec<_>>();
        let bits = c.ok_or(Error::Invalid)?.present_batch(
            string(ns)?,
            string(read)?,
            string(write)?,
            &inputs,
        )?;
        for (i, present) in bits.into_iter().enumerate() {
            out.add(i).write(present.into());
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_create(
    dir: *const c_char,
    dst: *const c_char,
    out: Out<Hash>,
) -> Status {
    output(out, || unsafe {
        Ok(Hash {
            bytes: FilePack::create(Path::new(string(dir)?), Path::new(string(dst)?))?,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_open(
    path: *const c_char,
    root: Option<&Hash>,
    out: Out<*mut FilePack>,
) -> Status {
    handle(out, || unsafe {
        FilePack::open(Path::new(string(path)?), root.ok_or(Error::Invalid)?.bytes)
    })
}
release!(kn_pack_free, FilePack);

#[unsafe(no_mangle)]
extern "C" fn kn_pack_count(pack: Option<&FilePack>) -> usize {
    pack.map_or(0, |p| p.entries().len())
}

#[unsafe(no_mangle)]
extern "C" fn kn_pack_entry_at(pack: Option<&FilePack>, index: usize, out: Out<Entry>) -> Status {
    output(out, || {
        let e = pack
            .and_then(|p| p.entries().get(index))
            .ok_or(Error::Invalid)?;
        Ok(Entry {
            name: e.name.as_ptr().cast(),
            name_len: e.name.len(),
            offset: e.offset,
            size: e.size,
            hash: Hash { bytes: e.hash },
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_read(
    pack: Option<&mut FilePack>,
    index: usize,
    dst: *mut u8,
    len: usize,
) -> Status {
    run(|| {
        let p = pack.ok_or(Error::Invalid)?;
        if p.entries().get(index).ok_or(Error::Invalid)?.size as usize != len
            || (len != 0 && dst.is_null())
        {
            return Err(Error::Invalid);
        }
        let data = p.read(index)?;
        if len > 0 {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), dst, len);
            }
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_unpack(
    pack: Option<&mut FilePack>,
    c: Option<&Client>,
    ns: *const c_char,
    write: *const c_char,
    out: Out<Hash>,
) -> Status {
    output(out, || unsafe {
        Ok(Hash {
            bytes: pack.ok_or(Error::Invalid)?.unpack(
                c.ok_or(Error::Invalid)?,
                string(ns)?,
                string(write)?,
            )?,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_upload(
    pack: Option<&mut FilePack>,
    c: Option<&Client>,
    ns: *const c_char,
    write: *const c_char,
    out: Out<Hash>,
) -> Status {
    output(out, || unsafe {
        Ok(Hash {
            bytes: pack.ok_or(Error::Invalid)?.upload(
                c.ok_or(Error::Invalid)?,
                string(ns)?,
                string(write)?,
            )?,
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_pack_import(
    pack: Option<&mut FilePack>,
    c: Option<&Client>,
    ns: *const c_char,
    read: *const c_char,
    write: *const c_char,
    budget: usize,
    out: Out<Report>,
) -> Status {
    output(out, || unsafe {
        let token = if read.is_null() {
            None
        } else {
            Some(string(read)?)
        };
        let r = pack.ok_or(Error::Invalid)?.import(
            c.ok_or(Error::Invalid)?,
            string(ns)?,
            token,
            string(write)?,
            budget,
        )?;
        Ok(Report {
            unique: r.unique,
            present: r.present,
            uploaded: r.uploaded,
            uploaded_bytes: r.uploaded_bytes,
        })
    })
}
