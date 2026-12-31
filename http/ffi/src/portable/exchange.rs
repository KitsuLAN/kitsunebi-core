// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::install::array;
use crate::routing::{Rules, with_policy};
use kitsunebi_http::{
    catalog::Catalog,
    portable::{
        delivery::{Plan, Priority, Route},
        exchange::{
            Exchange, Side,
            relay::{Meeting, Preservation, Relay, Report as Transfer, Routing},
        },
    },
    selection::delivery::Cancellation,
};

#[repr(C)]
struct Store {
    catalog: *const Catalog,
    policy: *const Rules,
    objects: *const c_char,
    quota: u64,
    priority: *const Hash,
    count: usize,
}
#[repr(C)]
struct Config {
    store: Store,
    id: *const c_char,
    peers: *const *const c_char,
    peer_count: usize,
    spool: *const c_char,
    cache: u64,
    lifetime: u32,
    hops: u32,
    wanted: *const Hash,
    count: usize,
}
unsafe fn hashes(p: *const Hash, n: usize, max: usize) -> Result<Vec<[u8; 32]>, Error> {
    if n > max {
        return Err(Error::Limit);
    }
    Ok(unsafe { array(p, n)? }.iter().map(|h| h.bytes).collect())
}
unsafe fn relay<T>(
    conf: Option<&Config>,
    f: impl FnOnce(&Relay<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let c = conf.ok_or(Error::Invalid)?;
    if c.peer_count > 32 {
        return Err(Error::Limit);
    }
    let store = &c.store;
    let routes = Routing {
        id: unsafe { string(c.id)? }.to_owned(),
        peers: unsafe { array(c.peers, c.peer_count)? }
            .iter()
            .map(|p| unsafe { string(*p) }.map(str::to_owned))
            .collect::<Result<_, _>>()?,
        spool: unsafe { path(c.spool)? }.to_owned(),
        cache_bytes: c.cache,
        lifetime: c.lifetime,
        hops: c.hops.try_into().map_err(|_| Error::Invalid)?,
    };
    let wanted = unsafe { hashes(c.wanted, c.count, 4096)? };
    let priority = unsafe { hashes(store.priority, store.count, 4096)? };
    let catalog = unsafe { store.catalog.as_ref() }.ok_or(Error::Invalid)?;
    let objects = unsafe { path(store.objects)? };
    unsafe {
        with_policy(store.policy.as_ref(), |p| {
            f(&Relay {
                catalog,
                policy: p.clone(),
                objects,
                routing: &routes,
                quota: store.quota,
                wanted: &wanted,
                priority: &priority,
            })
        })
    }
}
fn cancelled(stop: Option<&Cancellation>) -> impl FnMut() -> bool + '_ {
    move || stop.is_some_and(Cancellation::cancelled)
}

#[repr(C)]
struct Trip {
    sequence: u64,
    withdrawn: u32,
    objects: usize,
    missing: usize,
    received: u64,
    sent: u64,
    damaged: usize,
    deferred: usize,
    oversized: usize,
    carrier: u64,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_exchange_sync(
    store: Option<&Store>,
    side: u32,
    carrier: *const c_char,
    stop: Option<&Cancellation>,
    out: Out<'_, Trip>,
) -> Status {
    output(out, || {
        let s = store.ok_or(Error::Invalid)?;
        let side = match side {
            0 => Side::A,
            1 => Side::B,
            _ => return Err(Error::Invalid),
        };
        let priority = unsafe { hashes(s.priority, s.count, 200000)? };
        let r = unsafe {
            with_policy(s.policy.as_ref(), |p| {
                Exchange {
                    catalog: s.catalog.as_ref().ok_or(Error::Invalid)?,
                    policy: p.clone(),
                    objects: path(s.objects)?,
                    side,
                    quota: s.quota,
                    priority: &priority,
                }
                .sync(path(carrier)?, cancelled(stop))
            })?
        };
        Ok(Trip {
            sequence: r.sequence,
            withdrawn: r.withdrawn.into(),
            objects: r.objects,
            missing: r.missing,
            received: r.received,
            sent: r.sent,
            damaged: r.damaged,
            deferred: r.deferred,
            oversized: r.oversized,
            carrier: r.carrier_bytes,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_relay_request(c: Option<&Config>, b: Option<&Blob>, op: u32) -> Status {
    run(|| {
        let b = b.ok_or(Error::Invalid)?;
        let priority = match op {
            0 => None,
            1 => Some(false),
            2 => Some(true),
            _ => return Err(Error::Invalid),
        };
        unsafe { relay(c, |r| r.request(b.root.bytes, b.size, priority)) }
    })
}
#[repr(C)]
struct Traffic {
    release: u64,
    withdrawn: u32,
    requests: usize,
    forwarded: usize,
    payload: u64,
    damaged: usize,
    skipped: usize,
    cache: u64,
    file: u64,
}
impl From<&Transfer> for Traffic {
    fn from(r: &Transfer) -> Self {
        Self {
            release: r.release,
            withdrawn: r.withdrawn.into(),
            requests: r.requests,
            forwarded: r.forwarded,
            payload: r.payload,
            damaged: r.damaged,
            skipped: r.skipped,
            cache: r.cache_bytes,
            file: r.file_bytes,
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_relay_transfer(
    c: Option<&Config>,
    op: u32,
    peer: *const c_char,
    file: *const c_char,
    stop: Option<&Cancellation>,
    out: Out<'_, Traffic>,
) -> Status {
    output(out, || unsafe {
        relay(c, |r| {
            let peer = string(peer)?;
            let file = path(file)?;
            let report = match op {
                0 => r.send(peer, file, cancelled(stop)),
                1 => r.receive(peer, file, cancelled(stop)),
                _ => Err(Error::Invalid),
            }?;
            Ok((&report).into())
        })
    })
}
#[repr(C)]
struct Preserve {
    replicas: u32,
    storage: u64,
    download: u64,
    upload: u64,
}
impl Preserve {
    fn policy(&self) -> Result<Preservation, Error> {
        Ok(Preservation {
            replicas: self.replicas.try_into().map_err(|_| Error::Invalid)?,
            storage_bytes: self.storage,
            download_bytes: self.download,
            upload_bytes: self.upload,
        })
    }
}
#[cfg(feature = "recovery")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_relay_place(
    c: Option<&Config>,
    dir: *const c_char,
    a: Option<&mut Job>,
    plan: Option<&kitsunebi_http::portable::recovery::placement::Placement>,
    index: usize,
    p: Option<&Preserve>,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Meeting>,
) -> Status {
    handle(out, || unsafe {
        relay(c, |r| {
            let assignment = plan
                .ok_or(Error::Invalid)?
                .assignments
                .get(index)
                .ok_or(Error::Invalid)?;
            let policy = p.ok_or(Error::Invalid)?.policy()?;
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            r.place_groups(
                path(dir)?,
                a.ok_or(Error::Invalid)?.active()?,
                assignment,
                policy,
                cancelled(stop),
            )
        })
    })
}
#[cfg(feature = "recovery")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_relay_heal(
    c: Option<&Config>,
    dir: *const c_char,
    a: *mut Job,
    inputs: *const super::recovery::Input,
    n: usize,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Meeting>,
) -> Status {
    handle(out, || unsafe {
        relay(c, |r| {
            let sources = super::recovery::sources(a, inputs, n)?;
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            r.heal_groups(
                path(dir)?,
                a.as_mut().ok_or(Error::Invalid)?.active()?,
                &sources,
                cancelled(stop),
            )
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_relay_meet(
    c: Option<&Config>,
    dir: *const c_char,
    mode: u32,
    a: Option<&mut Job>,
    p: Option<&Preserve>,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Meeting>,
) -> Status {
    handle(out, || unsafe {
        relay(c, |r| {
            let dir = path(dir)?;
            if (mode == 0) != a.is_none() || (mode == 4) != p.is_some() {
                return Err(Error::Invalid);
            }
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            if mode == 0 {
                return r.meet(dir, cancelled(stop));
            }
            let job = a.ok_or(Error::Invalid)?.active()?;
            match mode {
                1 => r.meet_groups(dir, job, cancelled(stop)),
                2 => r.share_groups(dir, job, cancelled(stop)),
                3 => r.swarm_groups(dir, job, cancelled(stop)),
                4 => {
                    let p = p.ok_or(Error::Invalid)?;
                    r.preserve_groups(dir, job, p.policy()?, cancelled(stop))
                }
                _ => Err(Error::Invalid),
            }
        })
    })
}
release!(kn_meeting_free, Meeting);
#[cfg(feature = "recovery")]
#[unsafe(no_mangle)]
extern "C" fn kn_meeting_recovery(
    m: Option<&Meeting>,
    out: Out<'_, super::recovery::Repair>,
) -> Status {
    output(out, || {
        Ok(m.ok_or(Error::Invalid)?
            .recovery
            .as_ref()
            .ok_or(Error::Invalid)?
            .into())
    })
}
#[repr(C)]
#[derive(Default)]
struct Health {
    copies: *const u8,
    count: usize,
    unavailable: u64,
    under: u64,
    missing: u64,
    storage: u64,
    pending: u64,
    requested: u64,
    downloaded: u64,
    uploaded: u64,
}
#[repr(C)]
struct Summary {
    neighbors: usize,
    imported: usize,
    ignored: usize,
    received: u64,
    outgoing: usize,
    has_health: u32,
    health: Health,
}
#[unsafe(no_mangle)]
extern "C" fn kn_meeting_summary(m: Option<&Meeting>, out: Out<'_, Summary>) -> Status {
    output(out, || {
        let m = m.ok_or(Error::Invalid)?;
        let health = m
            .health
            .as_ref()
            .map(|h| Health {
                copies: h.copies.as_ptr(),
                count: h.copies.len(),
                unavailable: h.unavailable,
                under: h.under_replicated,
                missing: h.missing_copies,
                storage: h.storage_bytes,
                pending: h.pending_bytes,
                requested: h.requested_bytes,
                downloaded: h.downloaded_bytes,
                uploaded: h.uploaded_bytes,
            })
            .unwrap_or_default();
        Ok(Summary {
            neighbors: m.neighbors,
            imported: m.imported,
            ignored: m.ignored,
            received: m.received,
            outgoing: m.outgoing.len(),
            has_health: m.health.is_some().into(),
            health,
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_meeting_outgoing(
    m: Option<&Meeting>,
    index: usize,
    name: Out<'_, Text>,
    out: Out<'_, Traffic>,
) -> Status {
    output(out, || {
        let (key, value) = m
            .ok_or(Error::Invalid)?
            .outgoing
            .iter()
            .nth(index)
            .ok_or(Error::Invalid)?;
        name.ok_or(Error::Invalid)?.write(key.into());
        Ok(value.into())
    })
}

#[repr(C)]
struct Binding {
    session: *const Session,
    kind: u32,
    peer: *const c_void,
}
#[repr(C)]
struct Pass {
    media: *const *const c_char,
    media_count: usize,
    routes: *const Binding,
    route_count: usize,
    urgent: u32,
    bytes: u64,
    reads: u64,
    relay: *const Config,
}
#[repr(C)]
struct Outcome {
    cache: u64,
    media: u64,
    local: u64,
    relay: u64,
    lan: u64,
    http: u64,
    peer: u64,
    charged: u64,
    reads: u64,
    failed: u64,
    last: Status,
    missing: u64,
    queued: u32,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_assembly_deliver(
    a: Option<&mut Job>,
    plan: Option<&Pass>,
    cb: Option<Notify>,
    ctx: *mut c_void,
    out: Out<'_, Outcome>,
) -> Status {
    output(out, || {
        let a = a.ok_or(Error::Invalid)?.active()?;
        unsafe { with_plan(plan, |plan| a.deliver(plan, notify(cb, ctx))) }.map(Into::into)
    })
}

#[cfg(feature = "recovery")]
#[repr(C)]
struct Resilient {
    delivery: Outcome,
    recovery: super::recovery::Repair,
}

#[cfg(feature = "recovery")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_assembly_deliver_resilient(
    a: *mut Job,
    plan: Option<&Pass>,
    inputs: *const super::recovery::Input,
    count: usize,
    cb: Option<Notify>,
    ctx: *mut c_void,
    out: Out<'_, Resilient>,
) -> Status {
    output(out, || {
        let lanes = unsafe { super::recovery::sources(a, inputs, count)? };
        let assembly = unsafe { a.as_mut() }.ok_or(Error::Invalid)?.active()?;
        let (delivery, recovery) = unsafe {
            with_plan(plan, |p| {
                assembly.deliver_resilient(p, &lanes, notify(cb, ctx))
            })
        }?;
        Ok(Resilient {
            delivery: delivery.into(),
            recovery: (&recovery).into(),
        })
    })
}

unsafe fn with_plan<T>(
    plan: Option<&Pass>,
    apply: impl FnOnce(Plan<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let p = plan.ok_or(Error::Invalid)?;
    if p.route_count > 64 || p.media_count > 64 {
        return Err(Error::Limit);
    }
    let priority = match p.urgent {
        0 => Priority::Background,
        1 => Priority::Urgent,
        _ => return Err(Error::Invalid),
    };
    let media: Vec<_> = unsafe { array(p.media, p.media_count)? }
        .iter()
        .map(|v| unsafe { path(*v) })
        .collect::<Result<_, _>>()?;
    let mut routes = Vec::new();
    for r in unsafe { array(p.routes, p.route_count)? } {
        let s = unsafe { r.session.as_ref() }.ok_or(Error::Invalid)?;
        if r.kind != 3 && !r.peer.is_null() {
            return Err(Error::Invalid);
        }
        routes.push(match r.kind {
            0 => Route::Local(s),
            1 => Route::Lan(s),
            2 => Route::Http(s),
            #[cfg(feature = "bittorrent")]
            3 => Route::Peer(
                s,
                unsafe { r.peer.cast::<kitsunebi_http::PeerRoute>().as_ref() }
                    .ok_or(Error::Invalid)?,
            ),
            _ => return Err(Error::Invalid),
        });
    }
    let deliver = |relay: Option<&Relay<'_>>| {
        apply(Plan {
            media: &media,
            routes: &routes,
            priority,
            remote_bytes: p.bytes,
            remote_reads: p.reads,
            relay,
        })
    };
    if p.relay.is_null() {
        deliver(None)
    } else {
        unsafe { relay(p.relay.as_ref(), |r| deliver(Some(r))) }
    }
}

impl From<kitsunebi_http::portable::delivery::Outcome> for Outcome {
    fn from(r: kitsunebi_http::portable::delivery::Outcome) -> Self {
        Self {
            cache: r.cache_bytes,
            media: r.media_bytes,
            local: r.local_bytes,
            relay: r.relay_bytes,
            lan: r.lan_bytes,
            http: r.http_bytes,
            peer: r.peer_bytes,
            charged: r.charged_bytes,
            reads: r.reads,
            failed: r.failed_routes,
            last: status_of(r.last_error.as_ref()),
            missing: r.missing_bytes,
            queued: r.queued.into(),
        }
    }
}

#[cfg(feature = "recovery")]
mod upkeep;
