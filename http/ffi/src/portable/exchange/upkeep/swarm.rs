// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use kitsunebi_http::portable::recovery::placement::distributed::gossip::{
    Gossip, Membership, Permissions, Right,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[unsafe(no_mangle)]
extern "C" fn kn_swarm_key_new(seed: Option<&[u8; 32]>, out: Out<'_, *mut SigningKey>) -> Status {
    handle(out, || {
        Ok(SigningKey::from_bytes(seed.ok_or(Error::Invalid)?))
    })
}
release!(kn_swarm_key_free, SigningKey);
#[unsafe(no_mangle)]
extern "C" fn kn_swarm_public(key: Option<&SigningKey>, out: Out<'_, Hash>) -> Status {
    output(out, || {
        Ok(Hash {
            bytes: key.ok_or(Error::Invalid)?.verifying_key().to_bytes(),
        })
    })
}

#[repr(C)]
struct Peer {
    id: *const c_char,
    key: Hash,
}
#[repr(C)]
struct Entry {
    key: Hash,
    mask: u32,
}
const RIGHTS: [Right; 6] = [
    Right::Store,
    Right::Relay,
    Right::Repair,
    Right::Read,
    Right::Publish,
    Right::Manage,
];
fn right(bit: u32) -> Result<Right, Error> {
    if !bit.is_power_of_two() {
        return Err(Error::Invalid);
    }
    RIGHTS
        .get(bit.trailing_zeros() as usize)
        .copied()
        .ok_or(Error::Invalid)
}
unsafe fn acl(ptr: *const Entry, n: usize) -> Result<Permissions, Error> {
    if n > 256 {
        return Err(Error::Limit);
    }
    let mut map = BTreeMap::new();
    for e in unsafe { array(ptr, n)? } {
        let mut rights = BTreeSet::new();
        if e.mask >= 64 {
            return Err(Error::Invalid);
        }
        for (i, r) in RIGHTS.iter().enumerate() {
            if e.mask & (1 << i) != 0 {
                rights.insert(*r);
            }
        }
        let id = e
            .key
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if map.insert(id, rights).is_some() {
            return Err(Error::Invalid);
        }
    }
    let p = Permissions(map);
    p.validate()?;
    Ok(p)
}
fn verify(k: &Hash) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&k.bytes).map_err(|_| Error::Invalid)
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_swarm_check_acl(
    entries: *const Entry,
    n: usize,
    manager: Option<&Hash>,
) -> Status {
    run(|| {
        let p = unsafe { acl(entries, n)? };
        if let Some(m) = manager {
            p.check_manager(&verify(m)?)?;
        }
        Ok(())
    })
}
#[repr(C)]
struct Setup {
    state: *const c_char,
    ttl: u32,
    peers: *const Peer,
    count: usize,
    restricted: u32,
    entries: *const Entry,
    n: usize,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_open<'a>(
    campaign: Option<&'a Campaign>,
    config: Option<&Config>,
    setup: Option<&Setup>,
    out: Out<'_, *mut Gossip<'a>>,
) -> Status {
    handle(out, || unsafe {
        let s = setup.ok_or(Error::Invalid)?;
        let campaign = campaign.ok_or(Error::Invalid)?;
        if !(1..=100).contains(&s.count) {
            return Err(Error::Invalid);
        }
        let mut keys = BTreeMap::new();
        for p in array(s.peers, s.count)? {
            if keys.insert(string(p.id)?.to_owned(), p.key.bytes).is_some() {
                return Err(Error::Invalid);
            }
        }
        let state = path(s.state)?;
        relay(config, |r| match s.restricted {
            0 if s.n == 0 => Gossip::open(campaign, r, state, &keys, s.ttl),
            2 => Gossip::open_archive(campaign, r, state, &keys, s.ttl, acl(s.entries, s.n)?),
            1 => Gossip::open_restricted(campaign, r, state, &keys, s.ttl, acl(s.entries, s.n)?),
            _ => Err(Error::Invalid),
        })
    })
}
release!(kn_gossip_free, Gossip<'_>);
#[repr(C)]
struct Tip {
    head: Hash,
    revision: u32,
    restricted: u32,
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_tip(g: Option<&Gossip<'_>>, out: Out<'_, Tip>) -> Status {
    output(out, || {
        let g = g.ok_or(Error::Invalid)?;
        Ok(Tip {
            head: Hash {
                bytes: g.policy_head(),
            },
            revision: g.revision(),
            restricted: g.permissions().is_some().into(),
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_require_checkpoint(
    g: Option<&Gossip<'_>>,
    rev: u32,
    head: Option<&Hash>,
) -> Status {
    run(|| {
        g.ok_or(Error::Invalid)?
            .require_checkpoint(rev, head.ok_or(Error::Invalid)?.bytes)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_refresh(g: Option<&mut Gossip<'_>>) -> Status {
    run(|| g.ok_or(Error::Invalid)?.refresh_permissions())
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_authorize(
    g: Option<&Gossip<'_>>,
    c: Option<&Config>,
    key: Option<&SigningKey>,
    bit: u32,
) -> Status {
    run(|| unsafe {
        relay(c, |r| {
            g.ok_or(Error::Invalid)?
                .authorize(r, key.ok_or(Error::Invalid)?, right(bit)?)
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_rights(
    g: Option<&Gossip<'_>>,
    pubkey: Option<&Hash>,
    out: Out<'_, u32>,
) -> Status {
    output(out, || {
        let acl = g
            .ok_or(Error::Invalid)?
            .permissions()
            .ok_or(Error::Invalid)?;
        let key = &pubkey.ok_or(Error::Invalid)?.bytes;
        Ok(RIGHTS
            .iter()
            .enumerate()
            .fold(0, |mask, (i, r)| mask | ((acl.allows(key, *r) as u32) << i)))
    })
}
unsafe fn copy(bytes: &[u8], dst: *mut u8, cap: usize, len: Out<'_, usize>) -> Result<(), Error> {
    len.ok_or(Error::Invalid)?.write(bytes.len());
    if dst.is_null() {
        return if cap == 0 {
            Ok(())
        } else {
            Err(Error::Invalid)
        };
    }
    if cap < bytes.len() {
        return Err(Error::Limit);
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
    Ok(())
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_inspect(
    g: Option<&Gossip<'_>>,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| {
        let g = g.ok_or(Error::Invalid)?;
        let members = g
            .members()
            .map(|id| (id, g.member(id)))
            .collect::<BTreeMap<_, _>>();
        let data=json!({"members":members,"permissions":g.permissions(),"handoff":g.handoff(),"revision":g.revision(),"term":g.term()}).to_string();
        unsafe { copy(data.as_bytes(), dst, cap, len) }
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_swarm_sign_change(
    parent: Option<&Hash>,
    manager: Option<&SigningKey>,
    entries: *const Entry,
    n: usize,
    delta: *const u8,
    size: usize,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| unsafe {
        if size > 65536 {
            return Err(Error::Limit);
        }
        let changes: Option<Membership> = if size == 0 {
            None
        } else {
            Some(serde_json::from_slice(array(delta, size)?).map_err(|_| Error::Invalid)?)
        };
        let bytes = acl(entries, n)?.sign_change(
            parent.ok_or(Error::Invalid)?.bytes,
            manager.ok_or(Error::Invalid)?,
            changes,
        )?;
        copy(&bytes, dst, cap, len)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_swarm_sign_renewal(
    parent: Option<&Hash>,
    manager: Option<&SigningKey>,
    entries: *const Entry,
    n: usize,
    opens: i64,
    expires: i64,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
    head: Out<'_, Hash>,
) -> Status {
    run(|| unsafe {
        let head = head.ok_or(Error::Invalid)?;
        let bytes = acl(entries, n)?.sign_renewal(
            parent.ok_or(Error::Invalid)?.bytes,
            manager.ok_or(Error::Invalid)?,
            opens,
            expires,
        )?;
        copy(&bytes, dst, cap, len)?;
        head.write(Hash {
            bytes: *blake3::hash(&bytes).as_bytes(),
        });
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_swarm_sign_archive_renewal(
    parent: Option<&Hash>,
    manager: Option<&SigningKey>,
    entries: *const Entry,
    n: usize,
    opens: i64,
    expires: i64,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
    head: Out<'_, Hash>,
) -> Status {
    run(|| unsafe {
        let head = head.ok_or(Error::Invalid)?;
        let bytes = acl(entries, n)?.sign_archive_renewal(
            parent.ok_or(Error::Invalid)?.bytes,
            manager.ok_or(Error::Invalid)?,
            opens,
            expires,
        )?;
        copy(&bytes, dst, cap, len)?;
        head.write(Hash {
            bytes: *blake3::hash(&bytes).as_bytes(),
        });
        Ok(())
    })
}
#[repr(C)]
struct RecordBytes {
    data: *const u8,
    len: usize,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_swarm_archive_decision(
    records: *const RecordBytes,
    n: usize,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
    head: Out<'_, Hash>,
) -> Status {
    run(|| unsafe {
        if n > 16 {
            return Err(Error::Limit);
        }
        let head = head.ok_or(Error::Invalid)?;
        let mut list = Vec::with_capacity(n);
        for r in array(records, n)? {
            if r.len > 65536 {
                return Err(Error::Limit);
            }
            list.push(array(r.data, r.len)?);
        }
        let bytes = Permissions::archive_decision(&list)?;
        copy(&bytes, dst, cap, len)?;
        head.write(Hash {
            bytes: *blake3::hash(&bytes).as_bytes(),
        });
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_renew(
    g: Option<&mut Gossip<'_>>,
    c: Option<&Config>,
    records: *const RecordBytes,
    n: usize,
    expected: Option<&Hash>,
) -> Status {
    run(|| unsafe {
        if n > 256 {
            return Err(Error::Limit);
        }
        let mut list = Vec::with_capacity(n);
        for r in array(records, n)? {
            if r.len > 65536 {
                return Err(Error::Limit);
            }
            list.push(array(r.data, r.len)?);
        }
        relay(c, |r| {
            g.ok_or(Error::Invalid)?
                .renew(r, &list, expected.ok_or(Error::Invalid)?.bytes)
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_apply(
    g: Option<&mut Gossip<'_>>,
    c: Option<&Config>,
    bytes: *const u8,
    n: usize,
) -> Status {
    run(|| unsafe {
        if n > 65536 {
            return Err(Error::Limit);
        }
        relay(c, |r| {
            g.ok_or(Error::Invalid)?.apply_update(r, array(bytes, n)?)
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_announce(
    g: Option<&Gossip<'_>>,
    c: Option<&Config>,
    sites: Option<&Sites>,
    i: usize,
    key: Option<&SigningKey>,
    stop: Option<&Cancellation>,
    out: Out<'_, u64>,
) -> Status {
    output(out, || unsafe {
        relay(c, |r| {
            g.ok_or(Error::Invalid)?.announce(
                r,
                sites.ok_or(Error::Invalid)?.site(i)?,
                key.ok_or(Error::Invalid)?,
                cancelled(stop),
            )
        })
    })
}
#[repr(C)]
struct Traffic {
    imported: usize,
    exported: usize,
    rejected: usize,
    written: u64,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_exchange(
    g: Option<&Gossip<'_>>,
    c: Option<&Config>,
    medium: *const c_char,
    stop: Option<&Cancellation>,
    out: Out<'_, Traffic>,
) -> Status {
    output(out, || unsafe {
        relay(c, |r| {
            let v = g
                .ok_or(Error::Invalid)?
                .exchange(r, path(medium)?, cancelled(stop))?;
            Ok(Traffic {
                imported: v.imported,
                exported: v.exported,
                rejected: v.rejected,
                written: v.written_bytes,
            })
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_lease(
    g: Option<&Gossip<'_>>,
    c: Option<&Config>,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Work>,
) -> Status {
    handle(out, || unsafe {
        relay(c, |r| g.ok_or(Error::Invalid)?.lease(r, cancelled(stop)))
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_consent(
    g: Option<&Gossip<'_>>,
    op: u32,
    head: Option<&Hash>,
    retain: u64,
) -> Status {
    run(|| {
        let g = g.ok_or(Error::Invalid)?;
        if op == 0 {
            return g.cancel_handoff();
        }
        let head = head.ok_or(Error::Invalid)?.bytes;
        match op {
            1 => g.allow_handoff(head),
            2 => g.allow_handoff_to(head, retain),
            3 => g.allow_balance(head),
            _ => Err(Error::Invalid),
        }
    })
}
#[repr(C)]
#[derive(Default)]
struct State {
    target: u64,
    allowed: u32,
    balancing: u32,
    quorum: u32,
    end: i64,
    required: usize,
    reports: usize,
    owned: usize,
}
#[unsafe(no_mangle)]
extern "C" fn kn_gossip_state(g: Option<&Gossip<'_>>, now: i64, out: Out<'_, State>) -> Status {
    output(out, || {
        let g = g.ok_or(Error::Invalid)?;
        let target = g.handoff_target()?;
        let mut s = State {
            target: target.unwrap_or(0),
            allowed: target.is_some().into(),
            balancing: g.balancing()?.into(),
            ..Default::default()
        };
        if let Some(q) = g.quorum_status(now)? {
            s.quorum = 1;
            s.end = q.end;
            s.required = q.required;
            s.reports = q.reports;
            s.owned = q.owned;
        }
        Ok(s)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_can_leave(
    g: Option<&Gossip<'_>>,
    c: Option<&Config>,
    sites: Option<&Sites>,
    i: usize,
    out: Out<'_, u32>,
) -> Status {
    output(out, || unsafe {
        relay(c, |r| {
            Ok(g.ok_or(Error::Invalid)?
                .can_leave(r, sites.ok_or(Error::Invalid)?.site(i)?)?
                .into())
        })
    })
}

mod transport;

#[cfg(feature = "vault")]
mod grants {
    use super::*;
    use crate::vault::{input, invoke};
    use kitsunebi_http::confidential::{stored_size, vault::Vault};
    #[repr(C)]
    struct Reader {
        key: Hash,
        vault: *const Vault,
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_gossip_grant_read(
        g: Option<&Gossip<'_>>,
        c: Option<&Config>,
        manager: Option<&SigningKey>,
        source: Option<&Vault>,
        id: Option<&Hash>,
        reader: Option<&Reader>,
    ) -> Status {
        invoke(|| unsafe {
            let g = g.ok_or(Error::Invalid)?;
            let source = source.ok_or(Error::Invalid)?;
            let id = id.ok_or(Error::Invalid)?;
            let manager = manager.ok_or(Error::Invalid)?;
            let reader = reader.ok_or(Error::Invalid)?;
            let recipient = verify(&reader.key)?;
            let target = reader.vault.as_ref().ok_or(Error::Invalid)?;
            relay(c, |r| {
                Ok(g.grant_read(r, manager, &recipient, source, target, &id.bytes))
            })?
        })
    }
    use crate::confidential::{Callbacks, create, with_stream};
    use kitsunebi_http::confidential::VerifiedBackup;
    unsafe fn recipients<'a>(
        readers: *const Reader,
        count: usize,
    ) -> Result<Vec<(VerifyingKey, &'a Vault)>, Error> {
        if !(1..=256).contains(&count) {
            return Err(Error::Invalid);
        }
        unsafe { array(readers, count)? }
            .iter()
            .map(|reader| {
                Ok((
                    verify(&reader.key)?,
                    unsafe { reader.vault.as_ref() }.ok_or(Error::Invalid)?,
                ))
            })
            .collect()
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_gossip_seal_stream(
        g: Option<&Gossip<'_>>,
        c: Option<&Config>,
        manager: Option<&SigningKey>,
        source: Option<&Vault>,
        id: Option<&Hash>,
        size: u64,
        io: Option<&Callbacks>,
        readers: *const Reader,
        count: usize,
        out: Out<'_, *mut VerifiedBackup>,
    ) -> Status {
        create(out, || unsafe {
            let g = g.ok_or(Error::Invalid)?;
            let manager = manager.ok_or(Error::Invalid)?;
            let source = source.ok_or(Error::Invalid)?;
            let id = id.ok_or(Error::Invalid)?;
            let list = recipients(readers, count)?;
            with_stream(io, |s| {
                relay(c, |r| {
                    Ok(g.seal_for_readers(r, manager, source, &id.bytes, s, size, s, &list))
                })?
            })
        })
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_gossip_seal_readers(
        g: Option<&Gossip<'_>>,
        c: Option<&Config>,
        manager: Option<&SigningKey>,
        source: Option<&Vault>,
        id: Option<&Hash>,
        plain: *const u8,
        n: usize,
        readers: *const Reader,
        count: usize,
        dst: *mut u8,
        cap: usize,
        out: Out<'_, Blob>,
    ) -> Status {
        invoke(|| unsafe {
            let g = g.ok_or(Error::Invalid)?;
            let source = source.ok_or(Error::Invalid)?;
            let id = id.ok_or(Error::Invalid)?;
            let manager = manager.ok_or(Error::Invalid)?;
            let slot = out.ok_or(Error::Invalid)?;
            let size = stored_size(n as u64)?;
            if !(1..=256).contains(&count)
                || dst.is_null()
                || size > cap as u64
                || size > isize::MAX as u64
            {
                return Err(Error::Invalid.into());
            }
            let list = recipients(readers, count)?;
            let plain = input(plain, n)?;
            let buf = std::slice::from_raw_parts_mut(dst, size as usize);
            let receipt = relay(c, |r| {
                Ok(g.seal_for_readers(r, manager, source, &id.bytes, plain, n as u64, buf, &list))
            })??;
            slot.write(Blob {
                root: Hash {
                    bytes: receipt.root(),
                },
                size,
            });
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_archive_sign_permit(
    issuer: Option<&SigningKey>,
    name: *const c_char,
    seq: u64,
    manifest: Option<&Hash>,
    until: i64,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| unsafe {
        let data = Catalog::sign_archive_permit(
            issuer.ok_or(Error::Invalid)?,
            string(name)?,
            seq,
            manifest.ok_or(Error::Invalid)?.bytes,
            until,
        )?;
        copy(&data, dst, cap, len)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_archive_view(
    cat: Option<&Catalog>,
    permit: *const u8,
    n: usize,
    out: Out<'_, *mut Catalog>,
) -> Status {
    handle(out, || unsafe {
        if n != 108 {
            return Err(Error::Invalid);
        }
        cat.ok_or(Error::Invalid)?.archive_view(array(permit, n)?)
    })
}
#[repr(C)]
struct Preserved {
    manifest: Hash,
    seq: u64,
    until: i64,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_archive_preserved_release(
    cat: Option<&Catalog>,
    policy: Option<&Rules>,
    out: Out<'_, Preserved>,
) -> Status {
    output(out, || unsafe {
        let cat = cat.ok_or(Error::Invalid)?;
        let (bytes, seq, until) = with_policy(policy, |r| cat.preserved_release(r))?;
        Ok(Preserved {
            manifest: Hash { bytes },
            seq,
            until,
        })
    })
}
