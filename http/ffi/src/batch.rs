// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{BatchItem, BatchResult};

#[repr(C)]
struct Bytes {
    data: *const u8,
    len: usize,
}

#[repr(C)]
struct Item {
    hash: Hash,
    status: u16,
    bytes: Bytes,
}

struct Batch(Vec<BatchItem>);

// SAFETY: the C caller provides one readable array for the duration of the call.
unsafe fn array<'a, T>(p: *const T, len: usize) -> Result<&'a [T], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() || len > isize::MAX as usize / size_of::<T>() {
        return Err(Error::Invalid);
    }
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

fn batch(out: Out<*mut Batch>, f: impl FnOnce() -> Result<BatchResult, Error>) -> Status {
    run(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        let (items, error) = match f()? {
            Ok(items) => (items, None),
            Err(err) => (err.completed, Some(err.source)),
        };
        if !items.is_empty() {
            slot.write(Box::into_raw(Box::new(Batch(items))));
        }
        error.map_or(Ok(()), Err)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_upload_batch(
    c: Option<&Client>,
    ns: *const c_char,
    token: *const c_char,
    data: *const Bytes,
    count: usize,
    max_bytes: usize,
    out: Out<*mut Batch>,
) -> Status {
    batch(out, || unsafe {
        let client = c.ok_or(Error::Invalid)?;
        let items = array(data, count)?
            .iter()
            .map(|b| array(b.data, b.len))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(client.upload_batch(string(ns)?, string(token)?, &items, max_bytes))
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_download_batch(
    c: Option<&Client>,
    ns: *const c_char,
    token: *const c_char,
    hashes: *const Hash,
    count: usize,
    out: Out<*mut Batch>,
) -> Status {
    batch(out, || unsafe {
        let client = c.ok_or(Error::Invalid)?;
        let hashes: Vec<_> = array(hashes, count)?.iter().map(|h| h.bytes).collect();
        Ok(client.download_batch(string(ns)?, string(token)?, &hashes))
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_batch_count(batch: Option<&Batch>) -> usize {
    batch.map_or(0, |b| b.0.len())
}

#[unsafe(no_mangle)]
extern "C" fn kn_batch_get(batch: Option<&Batch>, index: usize, out: Out<Item>) -> Status {
    output(out, || {
        let i = batch.and_then(|b| b.0.get(index)).ok_or(Error::Invalid)?;
        Ok(Item {
            hash: Hash { bytes: i.hash },
            status: i.status,
            bytes: Bytes {
                data: if i.data.is_empty() {
                    ptr::null()
                } else {
                    i.data.as_ptr()
                },
                len: i.data.len(),
            },
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_batch_free(batch: *mut Batch) {
    if !batch.is_null() {
        let _ = run(|| {
            drop(unsafe { Box::from_raw(batch) });
            Ok(())
        });
    }
}

#[repr(C)]
struct UploadRow {
    result: Status,
    hash: Hash,
    status: u16,
}

struct UploadQueue {
    queue: kitsunebi_http::UploadQueue,
    rows: Vec<UploadRow>,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_upload_queue_new(
    client: Option<&Client>,
    ns: *const c_char,
    token: *const c_char,
    max_bytes: usize,
    wait_ms: u32,
    workers: usize,
    out: Out<*mut UploadQueue>,
) -> Status {
    handle(out, || unsafe {
        Ok(UploadQueue {
            queue: client.ok_or(Error::Invalid)?.upload_queue(
                string(ns)?,
                string(token)?,
                max_bytes,
                wait_ms,
                workers,
            )?,
            rows: Vec::new(),
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_upload_queue_push(
    q: Option<&mut UploadQueue>,
    data: *const u8,
    len: usize,
    index: Out<usize>,
) -> Status {
    output(index, || {
        q.ok_or(Error::Invalid)?
            .queue
            .push(unsafe { array(data, len)? })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_upload_queue_flush(
    q: Option<&mut UploadQueue>,
    rows: Out<*const UploadRow>,
    count: Out<usize>,
) -> Status {
    run(|| {
        let q = q.ok_or(Error::Invalid)?;
        let rows = rows.ok_or(Error::Invalid)?;
        let count = count.ok_or(Error::Invalid)?;
        q.rows.clear();
        q.rows
            .extend(q.queue.flush().into_iter().map(|item| match item {
                Ok(item) => UploadRow {
                    result: status_of(None),
                    hash: Hash { bytes: item.hash },
                    status: item.status,
                },
                Err(e) => UploadRow {
                    result: status_of(Some(&e)),
                    hash: Hash { bytes: [0; 32] },
                    status: 0,
                },
            }));
        rows.write(if q.rows.is_empty() {
            ptr::null()
        } else {
            q.rows.as_ptr()
        });
        count.write(q.rows.len());
        Ok(())
    })
}
release!(kn_upload_queue_free, UploadQueue);
