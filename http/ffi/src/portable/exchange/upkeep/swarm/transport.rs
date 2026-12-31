// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::portable::recovery::placement::distributed::gossip::tcp::{self, Node};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[repr(C)]
struct Options {
    staging: u64,
    rate: u64,
    timeout: u32,
    interval: u32,
    duty: u32,
    mode: u32,
    temporary: u32,
    preserve: Preserve,
    repair: Limits,
}
#[repr(C)]
struct Counters {
    sent: u64,
    received: u64,
    contacts: u64,
    reports: u64,
    imported: u64,
    rebuilt: u64,
    failures: u64,
    policy_sent: u64,
    policy_received: u64,
    policy_conflicts: u64,
    policy_pending: u64,
    released: u64,
    handoff: u64,
    handoff_sent: u64,
    batches: u64,
    packed: u64,
    blocked: u32,
    copies: u32,
}
impl From<&tcp::Stats> for Counters {
    fn from(s: &tcp::Stats) -> Self {
        Self {
            sent: s.sent,
            received: s.received,
            contacts: s.contacts,
            reports: s.reports,
            imported: s.imported,
            rebuilt: s.rebuilt,
            failures: s.failures,
            policy_sent: s.policy_sent,
            policy_received: s.policy_received,
            policy_conflicts: s.policy_conflicts,
            policy_pending: s.policy_pending,
            released: s.released_bytes,
            handoff: s.handoff_bytes,
            handoff_sent: s.handoff_sent,
            batches: s.handoff_batches,
            packed: s.packed_bytes,
            blocked: s.handoff_blocked.into(),
            copies: s.copies_only.into(),
        }
    }
}
struct Worker<'a> {
    node: Node<'a>,
    timeout: Duration,
    id: &'a str,
    peers: &'a [String],
}
type Drive = extern "C" fn(*mut c_void, *mut Worker<'_>) -> i32;

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_gossip_tcp(
    g: Option<&mut Gossip<'_>>,
    c: Option<&Config>,
    key: Option<&SigningKey>,
    dir: *const c_char,
    opts: Option<&Options>,
    drive: Option<Drive>,
    ctx: *mut c_void,
) -> Status {
    run(|| unsafe {
        let g = g.ok_or(Error::Invalid)?;
        let key = key.ok_or(Error::Invalid)?;
        let opts = opts.ok_or(Error::Invalid)?;
        let drive = drive.ok_or(Error::Invalid)?;
        if opts.mode > 1 || (opts.mode == 1 && g.permissions().is_some()) || opts.temporary > 1 {
            return Err(Error::Invalid);
        }
        let limits = tcp::Limits {
            staging_bytes: opts.staging,
            bytes_per_second: opts.rate,
            timeout: Duration::from_millis(opts.timeout.into()),
            interval: Duration::from_millis(opts.interval.into()),
            active_percent: opts.duty.try_into().map_err(|_| Error::Invalid)?,
            preservation: opts.preserve.policy()?,
            repair: Budget {
                write_bytes: opts.repair.bytes,
                stripes: opts.repair.stripes,
            },
        };
        g.refresh_permissions()?;
        let result = relay(c, |route| {
            let routes: [Routing; 5] = std::array::from_fn(|i| Routing {
                spool: route.routing.spool.join(format!("slot-{i}")),
                ..route.routing.clone()
            });
            let slots = routes.each_ref().map(|routing| Relay {
                routing,
                ..route.clone()
            });
            let mut node = Node::new(g, key, slots, path(dir)?, limits)?;
            if opts.mode == 0 && g.permissions().is_none() {
                node = node.require_tls()?;
            }
            if opts.temporary == 1 {
                node = node.temporary_helper()?;
            }
            let mut worker = Worker {
                node,
                timeout: limits.timeout,
                id: &route.routing.id,
                peers: &route.routing.peers,
            };
            if drive(ctx, &mut worker) == 0 {
                return Err(Error::Cancelled);
            }
            Ok(())
        });
        // A peer may have sent a valid update before a later step failed.
        g.refresh_permissions()?;
        result
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_tcp_listen(
    address: *const c_char,
    out: Out<'_, *mut TcpListener>,
) -> Status {
    handle(out, || {
        let addr: SocketAddr = unsafe { string(address)? }
            .parse()
            .map_err(|_| Error::Invalid)?;
        let socket = TcpListener::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })
}
release!(kn_tcp_listener_free, TcpListener);
#[unsafe(no_mangle)]
extern "C" fn kn_tcp_address(l: Option<&TcpListener>, out: Out<'_, [u8; 80]>) -> Status {
    output(out, || {
        let addr = l.ok_or(Error::Invalid)?.local_addr()?.to_string();
        let mut out = [0; 80];
        out[..addr.len()].copy_from_slice(addr.as_bytes());
        Ok(out)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_node_enable_lan_discovery(
    w: Option<&mut Worker<'_>>,
    group: *const c_char,
) -> Status {
    run(|| {
        let w = w.ok_or(Error::Invalid)?;
        w.node.enable_lan_discovery(
            unsafe { string(group)? }
                .parse()
                .map_err(|_| Error::Invalid)?,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_node_set_time(w: Option<&mut Worker<'_>>, now: i64) -> Status {
    run(|| {
        w.ok_or(Error::Invalid)?.node.set_time(now);
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_node_stats(w: Option<&Worker<'_>>, out: Out<'_, Counters>) -> Status {
    output(out, || Ok((&w.ok_or(Error::Invalid)?.node.stats).into()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_node_peers(
    w: Option<&Worker<'_>>,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| {
        let s = &w.ok_or(Error::Invalid)?.node.stats;
        let data=json!({"online":s.online,"inventory_offers":s.inventory_offers,"inventory_known":s.inventory_known,"inventory_bytes":s.inventory_bytes,"inventory_age_secs":s.inventory_age_secs,"archive_scans":s.archive_scans,"archive_bad_bytes":s.archive_bad_bytes,"archive_unproven_bytes":s.archive_unproven_bytes,"handoff_rates":s.handoff_rates,"released_by_peer":s.released_by_peer}).to_string();
        unsafe { copy(data.as_bytes(), dst, cap, len) }
    })
}
#[repr(C)]
struct Endpoint {
    id: *const c_char,
    address: *const c_char,
}
unsafe fn endpoint<'a>(e: &Endpoint, peers: &[String]) -> Result<(&'a str, SocketAddr), Error> {
    let id = unsafe { string(e.id)? };
    let addr: SocketAddr = unsafe { string(e.address)? }
        .parse()
        .map_err(|_| Error::Invalid)?;
    if !peers.iter().any(|p| p == id)
        || addr.port() == 0
        || addr.ip().is_unspecified()
        || addr.ip().is_multicast()
    {
        return Err(Error::Invalid);
    }
    Ok((id, addr))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_node_exchange(
    w: Option<&mut Worker<'_>>,
    l: Option<&TcpListener>,
    e: Option<&Endpoint>,
    stop: Option<&Cancellation>,
    out: Out<'_, [u8; 33]>,
) -> Status {
    output(out, || {
        let w = w.ok_or(Error::Invalid)?;
        if stop.is_some_and(Cancellation::cancelled) {
            return Err(Error::Cancelled);
        }
        let (stream, expected) = match (l, e) {
            (Some(l), None) => {
                let start = Instant::now();
                loop {
                    if stop.is_some_and(Cancellation::cancelled) {
                        return Err(Error::Cancelled);
                    }
                    match l.accept() {
                        Ok((s, _)) => break (s, None),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if start.elapsed() >= w.timeout {
                                return Err(Error::Transport);
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            (None, Some(e)) => {
                let (id, addr) = unsafe { endpoint(e, w.peers)? };
                (TcpStream::connect_timeout(&addr, w.timeout)?, Some(id))
            }
            _ => return Err(Error::Invalid),
        };
        Ok(name(&w.node.exchange(stream, expected, cancelled(stop))?))
    })
}
fn keeper<'a>(
    w: &Worker<'_>,
    sites: Option<&'a mut Sites>,
    i: usize,
) -> Result<&'a mut Keeper, Error> {
    let site = sites.ok_or(Error::Invalid)?.site_mut(i)?;
    if site.id() != w.id {
        return Err(Error::Invalid);
    }
    Ok(site)
}
#[unsafe(no_mangle)]
extern "C" fn kn_node_advance(
    w: Option<&mut Worker<'_>>,
    sites: Option<&mut Sites>,
    i: usize,
    open: Option<Open>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
    out: Out<'_, u32>,
) -> Status {
    output(out, || {
        let w = w.ok_or(Error::Invalid)?;
        let k = keeper(w, sites, i)?;
        if stop.is_some_and(Cancellation::cancelled) {
            return Err(Error::Cancelled);
        }
        Ok(w.node
            .advance(k, opener(open, ctx), cancelled(stop))?
            .into())
    })
}
type Observer = extern "C" fn(*mut c_void, *const Counters, u32) -> i32;
type Clock = extern "C" fn(*mut c_void) -> i64;
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_node_run(
    w: Option<&mut Worker<'_>>,
    l: Option<&TcpListener>,
    endpoints: *const Endpoint,
    n: usize,
    sites: Option<&mut Sites>,
    i: usize,
    open: Option<Open>,
    open_ctx: *mut c_void,
    clock: Option<Clock>,
    observe: Option<Observer>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
) -> Status {
    run(|| {
        let w = w.ok_or(Error::Invalid)?;
        let k = keeper(w, sites, i)?;
        let l = l.ok_or(Error::Invalid)?;
        let stop = stop.ok_or(Error::Invalid)?;
        if n > 32 {
            return Err(Error::Limit);
        }
        let mut peers = BTreeMap::new();
        for e in unsafe { array(endpoints, n)? } {
            let (id, addr) = unsafe { endpoint(e, w.peers)? };
            if peers.insert(id.to_owned(), addr).is_some() {
                return Err(Error::Invalid);
            }
        }
        let now = || {
            clock.map_or_else(
                || {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(-1, |d| d.as_secs() as i64)
                },
                |f| f(ctx),
            )
        };
        w.node.run_observed(
            l,
            &peers,
            k,
            opener(open, open_ctx),
            now,
            || stop.cancelled(),
            |stats, healthy| {
                if observe.is_some_and(|f| f(ctx, &Counters::from(stats), healthy.into()) == 0) {
                    return Err(Error::Cancelled);
                }
                Ok(())
            },
        )
    })
}
