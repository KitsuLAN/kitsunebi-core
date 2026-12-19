// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{Snapshot, Target};

type Str = *const c_char;
#[repr(C)]
struct Entry {
    manifest: Hash,
    revision: u64,
    created_at: u64,
    restored_from: u64,
    branch: [u8; 129],
    author: [u8; 128],
    author_len: usize,
}
fn name(value: &str) -> [u8; 129] {
    let mut buf = [0; 129];
    buf[..value.len()].copy_from_slice(value.as_bytes());
    buf
}
impl From<Snapshot> for Entry {
    fn from(s: Snapshot) -> Self {
        let mut author = [0; 128];
        author[..s.author.len()].copy_from_slice(s.author.as_bytes());
        Self {
            manifest: Hash { bytes: s.manifest },
            revision: s.revision,
            created_at: s.created_at,
            restored_from: s.restored_from.unwrap_or_default(),
            branch: name(&s.branch),
            author,
            author_len: s.author.len(),
        }
    }
}
#[repr(C)]
struct Branch {
    branch: [u8; 129],
    revision: u64,
}
#[repr(C)]
struct Page<T, C> {
    items: [T; 100],
    count: usize,
    next: C,
}
#[repr(C)]
struct Publication {
    snapshot: Entry,
    replayed: u32,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_upload(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    data: *const u8,
    len: usize,
    out: Out<Hash>,
) -> Status {
    output(out, || unsafe {
        let data = if len == 0 {
            &[]
        } else if data.is_null() || len > isize::MAX as usize {
            return Err(Error::Invalid);
        } else {
            std::slice::from_raw_parts(data, len)
        };
        Ok(Hash {
            bytes: c
                .ok_or(Error::Invalid)?
                .upload(string(ns)?, string(token)?, data)?,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_private_manifest(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    root: Option<&Hash>,
    out: Out<*mut Document>,
) -> Status {
    handle(out, || unsafe {
        let root = *root.ok_or(Error::Invalid)?;
        Ok(Document {
            manifest: c.ok_or(Error::Invalid)?.private_manifest(
                string(ns)?,
                string(token)?,
                root.bytes,
            )?,
            seq: 0,
            root,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_snapshot_get(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    branch: Str,
    revision: u64,
    out: Out<Entry>,
) -> Status {
    output(out, || unsafe {
        Ok(c.ok_or(Error::Invalid)?
            .snapshot(
                string(ns)?,
                string(token)?,
                string(branch)?,
                (revision != 0).then_some(revision),
            )?
            .into())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_branches(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    after: Str,
    out: Out<Page<Branch, [u8; 129]>>,
) -> Status {
    output(out, || unsafe {
        let cursor = if after.is_null() {
            None
        } else {
            Some(string(after)?)
        };
        let page = c
            .ok_or(Error::Invalid)?
            .branches(string(ns)?, string(token)?, cursor)?;
        // Both page layouts contain only integers and byte arrays. Zero unused slots.
        let mut result: Page<Branch, [u8; 129]> = std::mem::zeroed();
        result.count = page.items.len();
        result.next = name(page.next.as_deref().unwrap_or_default());
        for (slot, item) in result.items.iter_mut().zip(page.items) {
            *slot = Branch {
                branch: name(&item.branch),
                revision: item.revision,
            };
        }
        Ok(result)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_history(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    branch: Str,
    before: u64,
    out: Out<Page<Entry, u64>>,
) -> Status {
    output(out, || unsafe {
        let page = c.ok_or(Error::Invalid)?.history(
            string(ns)?,
            string(token)?,
            string(branch)?,
            (before != 0).then_some(before),
        )?;
        let mut result: Page<Entry, u64> = std::mem::zeroed();
        result.count = page.items.len();
        result.next = page.next.unwrap_or_default();
        for (slot, item) in result.items.iter_mut().zip(page.items) {
            *slot = item.into();
        }
        Ok(result)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_publish(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    branch: Str,
    expected: u64,
    operation: Str,
    root: Option<&Hash>,
    restore: u64,
    out: Out<Publication>,
) -> Status {
    output(out, || unsafe {
        let target = match (root, restore) {
            (Some(h), 0) => Target::Manifest(h.bytes),
            (None, n) => Target::Restore(n),
            _ => return Err(Error::Invalid),
        };
        let p = c.ok_or(Error::Invalid)?.publish(
            string(ns)?,
            string(token)?,
            string(branch)?,
            expected,
            string(operation)?,
            target,
        )?;
        Ok(Publication {
            snapshot: p.snapshot.into(),
            replayed: p.replayed.into(),
        })
    })
}

use kitsunebi_http::Subscription;
#[repr(C)]
struct Event {
    snapshot: Entry,
    kind: u32,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_subscribe(
    c: Option<&Client>,
    ns: Str,
    token: Str,
    branch: Str,
    after: u64,
    out: Out<*mut Subscription>,
) -> Status {
    handle(out, || unsafe {
        c.ok_or(Error::Invalid)?.subscribe(
            string(ns)?,
            string(token)?,
            string(branch)?,
            (after != u64::MAX).then_some(after),
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_subscription_poll(
    s: Option<&mut Subscription>,
    ms: u32,
    out: Out<Event>,
) -> Status {
    output(out, || {
        let item = s
            .ok_or(Error::Invalid)?
            .poll(std::time::Duration::from_millis(ms.into()))?;
        let kind = match &item {
            None => 0,
            Some(e) if e.reset => 2,
            _ => 1,
        };
        // Zero revision denotes an empty reset or a timeout. Entry contains only integers and bytes.
        let snapshot = item
            .and_then(|e| e.snapshot)
            .map(Entry::from)
            .unwrap_or_else(|| unsafe { std::mem::zeroed() });
        Ok(Event { snapshot, kind })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_subscription_ack(s: Option<&mut Subscription>, revision: u64) -> Status {
    run(|| s.ok_or(Error::Invalid)?.ack(revision))
}
#[unsafe(no_mangle)]
extern "C" fn kn_subscription_cursor(s: Option<&Subscription>, out: Out<u64>) -> Status {
    output(out, || {
        Ok(s.ok_or(Error::Invalid)?.cursor().unwrap_or(u64::MAX))
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_subscription_renew(s: Option<&mut Subscription>, token: Str) -> Status {
    run(|| unsafe { s.ok_or(Error::Invalid)?.renew(string(token)?) })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_subscription_free(s: *mut Subscription) {
    if !s.is_null() {
        unsafe { drop(Box::from_raw(s)) }
    }
}
