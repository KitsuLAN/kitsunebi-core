// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{Session, scan::*};

#[repr(C)]
pub(super) struct Reader {
    ctx: *mut c_void,
    read: Option<extern "C" fn(*mut c_void, u64, *mut u8, usize) -> i64>,
    emit: Option<extern "C" fn(*mut c_void, Extent, u32) -> i32>,
    step: Option<Progress>,
}
impl ScanReader for Reader {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        match self.read.ok_or(Error::Invalid)?(self.ctx, offset, buf.as_mut_ptr(), buf.len()) {
            -2 => Err(Error::Cancelled),
            -1 => Ok(0),
            n => usize::try_from(n).map_err(|_| Error::Invalid),
        }
    }
    fn run(&mut self, r: Extent, needs: bool) -> Result<(), Error> {
        if self.emit.is_some_and(|f| f(self.ctx, r, needs as u32) == 0) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
    fn progress(&mut self, a: u64, b: u64) -> Result<(), Error> {
        if self.step.is_some_and(|f| f(self.ctx, a, b) == 0) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
}
pub(super) unsafe fn array<'a, T>(p: *const T, n: usize) -> Result<&'a [T], Error> {
    if n == 0 {
        return Ok(&[]);
    }
    if p.is_null() || n > isize::MAX as usize / std::mem::size_of::<T>() {
        return Err(Error::Invalid);
    }
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}
unsafe fn passport<'a>(p: *const c_char) -> Result<Option<&'a str>, Error> {
    if p.is_null() {
        Ok(None)
    } else {
        unsafe { string(p) }.map(Some)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_scan(
    session: Option<&Session>,
    auth: *const c_char,
    ranges: *const Extent,
    count: usize,
    opts: Option<&ScanOptions>,
    reader: Option<&mut Reader>,
    approved: Option<&ScanReport>,
    destination: *const c_char,
    out: Out<'_, ScanReport>,
) -> Status {
    output(out, || {
        let s = session.ok_or(Error::Invalid)?;
        let ranges = unsafe { array(ranges, count)? };
        let opts = *opts.ok_or(Error::Invalid)?;
        let input = reader.ok_or(Error::Invalid)?;
        let token = unsafe { passport(auth)? };
        match approved {
            Some(plan) => s.execute_plan(
                ranges,
                opts,
                token,
                input,
                plan,
                Path::new(unsafe { string(destination)? }),
            ),
            None if destination.is_null() => s.verify_ranges(ranges, opts, token, input),
            None => Err(Error::Invalid),
        }
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_ranges(
    session: Option<&Session>,
    auth: *const c_char,
    ranges: *const Extent,
    count: usize,
    cb: Option<Progress>,
    ctx: *mut c_void,
) -> Status {
    run(|| {
        session.ok_or(Error::Invalid)?.prefetch_ranges(
            unsafe { array(ranges, count)? },
            unsafe { passport(auth)? },
            |a, b| cb.is_none_or(|f| f(ctx, a, b) != 0),
        )
    })
}
use kitsunebi_http::queue::{AdaptiveStats, BalanceStats, InstallQueue, Job, QueueStats};
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_queue_save_tuning(
    q: Option<&InstallQueue>,
    s: Option<&Session>,
    dir: *const c_char,
    out: Out<'_, u32>,
) -> Status {
    output(out, || {
        s.ok_or(Error::Invalid)?
            .save_tuning(q.ok_or(Error::Invalid)?, Path::new(unsafe { string(dir)? }))
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_queue_restore_tuning(
    q: Option<&InstallQueue>,
    s: Option<&Session>,
    dir: *const c_char,
    ttl: u32,
    out: Out<'_, u32>,
) -> Status {
    output(out, || {
        s.ok_or(Error::Invalid)?.restore_tuning(
            q.ok_or(Error::Invalid)?,
            Path::new(unsafe { string(dir)? }),
            ttl,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_set_balance(
    q: Option<&InstallQueue>,
    rate: u64,
    hold_ms: u32,
    ramp_ms: u32,
) -> Status {
    run(|| q.ok_or(Error::Invalid)?.set_balance(rate, hold_ms, ramp_ms))
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_balance_stats(
    q: Option<&InstallQueue>,
    out: Out<'_, BalanceStats>,
) -> Status {
    output(out, || Ok(q.ok_or(Error::Invalid)?.balance_stats()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_new_adaptive(
    parallel: u64,
    budget: u64,
    rate: u64,
    minimum: u64,
    out: Out<'_, *mut InstallQueue>,
) -> Status {
    handle(out, || {
        InstallQueue::new_adaptive(parallel, budget, rate, minimum)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_adaptive_stats(
    q: Option<&InstallQueue>,
    out: Out<'_, AdaptiveStats>,
) -> Status {
    output(out, || Ok(q.ok_or(Error::Invalid)?.adaptive_stats()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_new(
    parallel: u64,
    budget: u64,
    rate: u64,
    out: Out<'_, *mut InstallQueue>,
) -> Status {
    handle(out, || InstallQueue::new(parallel, budget, rate))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_queue_free(p: *mut InstallQueue) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) });
    }
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_control(q: Option<&InstallQueue>, op: u32, generation: u64) -> Status {
    run(|| {
        let q = q.ok_or(Error::Invalid)?;
        match op {
            0 => q.pause(false),
            1 => q.pause(true),
            2 => {
                q.freeze();
            }
            3 => q.resume(generation)?,
            4 => q.cancel(),
            _ => return Err(Error::Invalid),
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_queue_stats(q: Option<&InstallQueue>, out: Out<'_, QueueStats>) -> Status {
    output(out, || Ok(q.ok_or(Error::Invalid)?.stats()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_queue_run(
    q: Option<&InstallQueue>,
    s: Option<&Session>,
    auth: *const c_char,
    j: Job,
    dst: *mut u8,
    path: *const c_char,
) -> Status {
    run(|| {
        let q = q.ok_or(Error::Invalid)?;
        let s = s.ok_or(Error::Invalid)?;
        let token = unsafe { passport(auth)? };
        if !path.is_null() {
            return q.stage(s, j, token, Path::new(unsafe { string(path)? }));
        }
        if dst.is_null() {
            return Err(Error::Invalid);
        }
        let bytes = q.read(s, j, token)?;
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
        Ok(())
    })
}
use kitsunebi_http::selection::{Component, SetPlan};
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_plan_set(
    client: Option<&Client>,
    root: Option<&Hash>,
    build: *const c_char,
    selected: *const Component,
    count: usize,
    have: *const [u8; 32],
    n: usize,
    out: Out<'_, SetPlan>,
) -> Status {
    output(out, || {
        client.ok_or(Error::Invalid)?.plan_set(
            root.ok_or(Error::Invalid)?.bytes,
            unsafe { string(build)? },
            unsafe { array(selected, count)? },
            unsafe { array(have, n)? },
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_read_item(
    s: Option<&Session>,
    auth: *const c_char,
    offset: u64,
    len: usize,
    expected: Option<&Hash>,
    dst: *mut u8,
) -> Status {
    run(|| {
        if len > 0 && dst.is_null() {
            return Err(Error::Invalid);
        }
        let data = s.ok_or(Error::Invalid)?.read_item(
            offset,
            len as u64,
            expected.ok_or(Error::Invalid)?.bytes,
            unsafe { passport(auth)? },
        )?;
        if len > 0 {
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, len) };
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_verify_local(
    session: Option<&Session>,
    auth: *const c_char,
    ranges: *const Extent,
    count: usize,
    opts: Option<&ScanOptions>,
    reader: Option<&mut Reader>,
    cost: Out<'_, MetadataCost>,
    out: Out<'_, ScanReport>,
) -> Status {
    output(out, || {
        let cost = cost.ok_or(Error::Invalid)?.write(MetadataCost::default());
        session.ok_or(Error::Invalid)?.verify_local(
            unsafe { array(ranges, count)? },
            *opts.ok_or(Error::Invalid)?,
            unsafe { passport(auth)? },
            reader.ok_or(Error::Invalid)?,
            cost,
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_scan_update(
    session: Option<&Session>,
    auth: *const c_char,
    previous: Option<&Blob>,
    hints: *const u8,
    len: usize,
    opts: Option<&ScanOptions>,
    reader: Option<&mut Reader>,
    approved: Option<&ScanReport>,
    destination: *const c_char,
    out: Out<'_, ScanReport>,
) -> Status {
    output(out, || {
        let s = session.ok_or(Error::Invalid)?;
        let old = previous.ok_or(Error::Invalid)?;
        let map = s.decode_update(unsafe { array(hints, len)? }, (old.root.bytes, old.size))?;
        let execution = match approved {
            Some(plan) => Some((plan, Path::new(unsafe { string(destination)? }))),
            None if destination.is_null() => None,
            None => return Err(Error::Invalid),
        };
        s.scan_update(
            &map,
            *opts.ok_or(Error::Invalid)?,
            unsafe { passport(auth)? },
            reader.ok_or(Error::Invalid)?,
            execution,
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_choose_delivery(
    offers: *const kitsunebi_http::delta::Offer,
    count: usize,
    policy: Option<&kitsunebi_http::delta::Policy>,
    out: Out<'_, usize>,
) -> Status {
    output(out, || {
        kitsunebi_http::delta::choose(
            unsafe { array(offers, count)? },
            *policy.ok_or(Error::Invalid)?,
        )
    })
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_peers(
    session: Option<&Session>,
    options: Option<&kitsunebi_http::PeerOptions>,
    ranges: *const Extent,
    count: usize,
    addresses: *const *const c_char,
    n: usize,
    ns: *const c_char,
    grant: *const c_char,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, kitsunebi_http::PeerReport>,
) -> Status {
    unsafe {
        kn_prefetch_peers_parallel(
            session, options, ranges, count, addresses, n, ns, grant, 1, cb, ctx, out,
        )
    }
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_peers_parallel(
    session: Option<&Session>,
    options: Option<&kitsunebi_http::PeerOptions>,
    ranges: *const Extent,
    count: usize,
    addresses: *const *const c_char,
    n: usize,
    ns: *const c_char,
    grant: *const c_char,
    parallelism: usize,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, kitsunebi_http::PeerReport>,
) -> Status {
    use kitsunebi_http::PeerReport;
    run(|| {
        let report = out.ok_or(Error::Invalid)?.write(PeerReport::default());
        if !(1..=64).contains(&count) || !(1..=8).contains(&n) {
            return Err(Error::Invalid);
        }
        unsafe {
            with_peers(addresses, n, ns, grant, |peers| {
                session.ok_or(Error::Invalid)?.prefetch_peers_parallel(
                    *options.ok_or(Error::Invalid)?,
                    peers,
                    array(ranges, count)?,
                    parallelism,
                    report,
                    |a, b| cb.is_none_or(|f| f(ctx, a, b) != 0),
                )
            })
        }
    })
}

#[cfg(feature = "bittorrent")]
unsafe fn with_peers(
    addresses: *const *const c_char,
    n: usize,
    ns: *const c_char,
    grant: *const c_char,
    call: impl FnOnce(kitsunebi_http::Peers<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    use kitsunebi_http::Peers;
    let list = unsafe { array(addresses, n)? }
        .iter()
        .map(|&p| {
            unsafe { string(p)? }
                .parse::<std::net::SocketAddr>()
                .map_err(|_| Error::Invalid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut approve = |addr| list.contains(&addr);
    let peers = match (ns.is_null(), grant.is_null()) {
        (true, true) => Peers::Known(&list),
        (false, false) => Peers::Tracker {
            namespace: unsafe { string(ns)? },
            pass: unsafe { string(grant)? },
            approve: &mut approve,
        },
        _ => return Err(Error::Invalid),
    };
    call(peers)
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_adaptive(
    session: Option<&Session>,
    options: Option<&kitsunebi_http::PeerOptions>,
    local: *const c_char,
    http_budget: u64,
    ranges: *const Extent,
    count: usize,
    addresses: *const *const c_char,
    n: usize,
    ns: *const c_char,
    grant: *const c_char,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, kitsunebi_http::AdaptiveReport>,
) -> Status {
    unsafe {
        kn_prefetch_adaptive_parallel(
            session,
            options,
            local,
            http_budget,
            ranges,
            count,
            addresses,
            n,
            ns,
            grant,
            1,
            cb,
            ctx,
            out,
        )
    }
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_adaptive_stats(
    session: Option<&Session>,
    out: Out<'_, kitsunebi_http::AdaptiveStats>,
) -> Status {
    output(out, || Ok(session.ok_or(Error::Invalid)?.adaptive_stats()))
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_adaptive_parallel(
    session: Option<&Session>,
    options: Option<&kitsunebi_http::PeerOptions>,
    local: *const c_char,
    http_budget: u64,
    ranges: *const Extent,
    count: usize,
    addresses: *const *const c_char,
    n: usize,
    ns: *const c_char,
    grant: *const c_char,
    parallelism: usize,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, kitsunebi_http::AdaptiveReport>,
) -> Status {
    use kitsunebi_http::{AdaptiveReport, AdaptiveSources};
    run(|| {
        let report = out.ok_or(Error::Invalid)?.write(AdaptiveReport::default());
        if !(1..=64).contains(&count) || n > 8 {
            return Err(Error::Invalid);
        }
        let s = session.ok_or(Error::Invalid)?;
        let options = *options.ok_or(Error::Invalid)?;
        let local = unsafe { passport(local)? }.map(Path::new);
        let ranges = unsafe { array(ranges, count)? };
        let mut call = |peers: Option<kitsunebi_http::Peers<'_>>| {
            s.prefetch_adaptive_parallel(
                AdaptiveSources {
                    options,
                    local,
                    http_budget,
                    peers,
                },
                ranges,
                parallelism,
                report,
                |a, b| cb.is_none_or(|f| f(ctx, a, b) != 0),
            )
        };
        if n == 0 {
            if !ns.is_null() || !grant.is_null() {
                return Err(Error::Invalid);
            }
            call(None)
        } else {
            unsafe { with_peers(addresses, n, ns, grant, |peers| call(Some(peers))) }
        }
    })
}

#[cfg(feature = "bittorrent")]
#[repr(C)]
struct TrackerReply {
    interval: u32,
    leechers: u32,
    seeders: u32,
    count: u32,
    peers: [[u8; 64]; 32],
}

#[cfg(feature = "bittorrent")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_announce_udp(
    session: Option<&Session>,
    tracker: *const c_char,
    opts: Option<&kitsunebi_http::PeerOptions>,
    announce: Option<&kitsunebi_http::UdpAnnounce>,
    out: Out<'_, TrackerReply>,
) -> Status {
    output(out, || {
        let r = session.ok_or(Error::Invalid)?.announce_udp(
            unsafe { string(tracker)? }
                .parse()
                .map_err(|_| Error::Invalid)?,
            *opts.ok_or(Error::Invalid)?,
            *announce.ok_or(Error::Invalid)?,
        )?;
        let mut reply = TrackerReply {
            interval: r.interval,
            leechers: r.leechers,
            seeders: r.seeders,
            count: r.peers.len() as u32,
            peers: [[0; 64]; 32],
        };
        for (buf, addr) in reply.peers.iter_mut().zip(r.peers) {
            let text = addr.to_string();
            buf[..text.len()].copy_from_slice(text.as_bytes());
        }
        Ok(reply)
    })
}
