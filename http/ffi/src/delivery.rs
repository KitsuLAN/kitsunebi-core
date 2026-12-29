// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{install::array, *};
use kitsunebi_http::{
    InstallPlan, Session,
    queue::InstallQueue,
    selection::delivery::{
        cost::{Policy, Quote, Reason, Rejection, Source, Transport},
        *,
    },
};
use std::collections::BTreeMap;

#[repr(C)]
#[derive(Clone, Copy)]
struct Version {
    snapshot: Hash,
    installation: u64,
    generation: u64,
}
impl From<Version> for Revision {
    fn from(v: Version) -> Self {
        Self {
            snapshot: v.snapshot.bytes,
            installation: v.installation,
            generation: v.generation,
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Object {
    scope: Hash,
    root: Hash,
    size: u64,
    representation: u32,
}
impl From<Object> for Target {
    fn from(t: Object) -> Self {
        Self {
            scope: t.scope.bytes,
            root: t.root.bytes,
            size: t.size,
            representation: t.representation,
        }
    }
}
impl From<Target> for Object {
    fn from(t: Target) -> Self {
        Self {
            scope: Hash { bytes: t.scope },
            root: Hash { bytes: t.root },
            size: t.size,
            representation: t.representation,
        }
    }
}
#[repr(C)]
struct Demand {
    target: Object,
    offset: u64,
    len: u64,
    consumer: u64,
    required: u32,
    rank: u32,
}
#[repr(C)]
struct Covered {
    target: Object,
    offset: u64,
    len: u64,
}
#[repr(C)]
struct Series {
    target: Object,
    offset: u64,
    len: u64,
    required: u32,
    rank: u32,
    verified: u32,
}
#[repr(C)]
struct EstimateC {
    unique_payload: u64,
    local_verified: u64,
    pending: u64,
    required_payload: u64,
    required_pending: u64,
    requests: u64,
    proof: u64,
    transport_body: u64,
    runs: usize,
}
#[repr(C)]
struct Span {
    offset: u64,
    len: u64,
}
#[repr(C)]
struct Input {
    kind: u32,
    ranges: *const Span,
    count: usize,
    data: *const c_char,
    outboard: *const c_char,
    install: *const InstallPlan,
    scratch: *const c_char,
    disk_read: u64,
    seeks: u64,
}
#[repr(C)]
struct Config {
    revision: Version,
    target: Object,
    network_bps: u64,
    disk_bps: u64,
    decode_bps: u64,
    verify_bps: u64,
    latency_us: u64,
    seek_us: u64,
    network_budget: u64,
    buffer_budget: u64,
    temporary_budget: u64,
    paid_metadata: u64,
    bridge_budget: u64,
    knr1: u32,
    max_replans: u32,
    inputs: *const Input,
    input_count: usize,
}
#[repr(C)]
struct Token {
    consumer: u64,
    cancel: *const Cancellation,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Summary {
    charged: u64,
    needed: u64,
    reads: u64,
    replans: u32,
    has_needed: u32,
    reason: u32,
    selected: usize,
    quotes: usize,
    consumers: usize,
    completed: usize,
}
#[repr(C)]
struct Price {
    offer: usize,
    source: u32,
    transport: u32,
    rejected: u32,
    supplied: u64,
    extra: u64,
    batches: u64,
    total_us: u64,
    required_us: u64,
    transfer: u64,
    metadata: u64,
    requests: u64,
    disk_read: u64,
    seeks: u64,
    decode: u64,
    verify: u64,
    buffer: u64,
    temporary: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Consumer {
    consumer: u64,
    delivered: u64,
    status: Status,
}
#[repr(C)]
struct Piece {
    consumer: u64,
    offset: u64,
    required: u32,
    rank: u32,
}
type Writer = extern "C" fn(*mut c_void, Piece, *const u8, usize) -> u32;

#[derive(Clone)]
struct Receipt {
    summary: Summary,
    prices: Vec<Quote>,
    consumers: Vec<Consumer>,
    completed: Vec<Verified>,
}

fn flag(v: u32) -> Result<bool, Error> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Invalid),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_plan_new(
    rev: Version,
    requests: *const Demand,
    n: usize,
    coverage_rev: Version,
    ranges: *const Covered,
    m: usize,
    out: Out<'_, *mut Plan>,
) -> Status {
    handle(out, || {
        let requests = unsafe { array(requests, n)? }
            .iter()
            .map(|q| {
                Ok(Request {
                    target: q.target.into(),
                    offset: q.offset,
                    len: q.len,
                    consumer: q.consumer,
                    required: flag(q.required)?,
                    rank: q.rank,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let ranges = unsafe { array(ranges, m)? }
            .iter()
            .map(|r| Verified {
                target: r.target.into(),
                offset: r.offset,
                len: r.len,
            })
            .collect::<Vec<_>>();
        plan(
            rev.into(),
            &requests,
            Coverage {
                revision: coverage_rev.into(),
                ranges: &ranges,
            },
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_delivery_estimate_get(p: Option<&Plan>, out: Out<'_, EstimateC>) -> Status {
    output(out, || {
        let p = p.ok_or(Error::Invalid)?;
        let e = p.estimate();
        Ok(EstimateC {
            unique_payload: e.unique_payload,
            local_verified: e.local_verified,
            pending: e.pending,
            required_payload: e.required_payload,
            required_pending: e.required_pending,
            requests: e.requests,
            proof: e.proof,
            transport_body: e.transport_body,
            runs: p.runs().len(),
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_run_get(p: Option<&Plan>, i: usize, out: Out<'_, Series>) -> Status {
    output(out, || {
        let r = p.and_then(|p| p.runs().get(i)).ok_or(Error::Invalid)?;
        Ok(Series {
            target: r.target.into(),
            offset: r.offset,
            len: r.len,
            required: r.required.into(),
            rank: r.rank,
            verified: r.verified.into(),
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_delivery_cancel_new(out: Out<'_, *mut Cancellation>) -> Status {
    handle(out, || Ok(Cancellation::default()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_cancel_request(c: Option<&Cancellation>) -> Status {
    run(|| {
        c.ok_or(Error::Invalid)?.cancel();
        Ok(())
    })
}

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
release!(kn_delivery_plan_free, Plan);
release!(kn_delivery_cancel_free, Cancellation);
release!(kn_delivery_report_free, Receipt);

#[cfg(feature = "bittorrent")]
mod peer;
mod set;
impl Config {
    // All pointer fields are borrowed only during this synchronous call.
    unsafe fn with_route<T>(
        &self,
        f: impl FnOnce(Routing<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let spans = unsafe { self.spans()? };
        let inputs = unsafe { self.inputs(&spans)? };
        f(self.route(&inputs)?)
    }
    unsafe fn spans(&self) -> Result<Vec<Vec<std::ops::Range<u64>>>, Error> {
        let raw = unsafe { array(self.inputs, self.input_count)? };
        raw.iter()
            .map(|v| {
                unsafe { array(v.ranges, v.count)? }
                    .iter()
                    .map(|r| Ok(r.offset..r.offset.checked_add(r.len).ok_or(Error::Invalid)?))
                    .collect::<Result<Vec<_>, Error>>()
            })
            .collect::<Result<Vec<_>, Error>>()
    }
    unsafe fn inputs<'a>(
        &'a self,
        spans: &'a [Vec<std::ops::Range<u64>>],
    ) -> Result<Vec<RouteInput<'a>>, Error> {
        let raw = unsafe { array(self.inputs, self.input_count)? };
        let mut inputs = Vec::new();
        for (v, ranges) in raw.iter().zip(spans) {
            inputs.push(match v.kind {
                #[cfg(feature = "bittorrent")]
                4 if ranges.is_empty() => RouteInput::Peer(
                    // Only kn_delivery_peer_input constructs this tagged opaque borrow.
                    unsafe { v.data.cast::<kitsunebi_http::PeerRoute>().as_ref() }
                        .ok_or(Error::Invalid)?,
                ),
                1 => RouteInput::Cache(ranges),
                2 => RouteInput::LocalPath(
                    Path::new(unsafe { string(v.data)? }),
                    if v.outboard.is_null() {
                        None
                    } else {
                        Some(Path::new(unsafe { string(v.outboard)? }))
                    },
                    ranges,
                ),
                3 if ranges.is_empty() => RouteInput::Install {
                    plan: unsafe { v.install.as_ref() }.ok_or(Error::Invalid)?,
                    scratch: Path::new(unsafe { string(v.scratch)? }),
                    disk_read: v.disk_read,
                    seeks: v.seeks,
                },
                _ => return Err(Error::Invalid),
            });
        }
        Ok(inputs)
    }
    fn route<'a>(&self, inputs: &'a [RouteInput<'a>]) -> Result<Routing<'a>, Error> {
        let policy = Policy {
            network_bps: self.network_bps,
            disk_bps: self.disk_bps,
            decode_bps: self.decode_bps,
            verify_bps: self.verify_bps,
            latency_us: self.latency_us,
            seek_us: self.seek_us,
            network_budget: self.network_budget,
            buffer_budget: self.buffer_budget,
            temporary_budget: self.temporary_budget,
            paid_metadata: self.paid_metadata,
            knr1: flag(self.knr1)?,
            bridge_budget: self.bridge_budget,
        };
        Ok(Routing {
            target: self.target.into(),
            policy,
            inputs,
            max_replans: self.max_replans,
        })
    }
}
fn executor<'a>(
    queue: Option<&'a InstallQueue>,
    session: Option<&'a Session>,
    config: &Config,
) -> Result<Executor<'a>, Error> {
    Executor::new(
        queue.ok_or(Error::Invalid)?,
        config.revision.into(),
        [(config.target.into(), session.ok_or(Error::Invalid)?)],
    )
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_compare(
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    session: Option<&Session>,
    config: Option<&Config>,
    out: Out<'_, *mut Receipt>,
) -> Status {
    handle(out, || {
        let c = config.ok_or(Error::Invalid)?;
        let ex = executor(queue, session, c)?;
        let p = plan.ok_or(Error::Invalid)?;
        let cmp = unsafe { c.with_route(|r| ex.preview_routed(p, &r))? };
        let reason = match cmp.reason() {
            Reason::NoFeasibleRoute => 1,
            Reason::OnlyFeasibleRoute => 2,
            Reason::FasterCompletion => 3,
            Reason::EarlierLaunch => 4,
            Reason::LessTraffic => 5,
            Reason::TieBreak => 6,
        };
        Ok(Receipt {
            summary: Summary {
                charged: cmp.paid_metadata,
                needed: 0,
                reads: 0,
                replans: 0,
                has_needed: 0,
                reason,
                selected: cmp.selected.unwrap_or(usize::MAX),
                quotes: cmp.alternatives.len(),
                consumers: 0,
                completed: 0,
            },
            prices: cmp.alternatives,
            consumers: vec![],
            completed: vec![],
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_execute(
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    session: Option<&Session>,
    config: Option<&Config>,
    tokens: *const Token,
    n: usize,
    writer: Option<Writer>,
    ctx: *mut c_void,
    out: Out<'_, *mut Receipt>,
) -> Status {
    run(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        let c = config.ok_or(Error::Invalid)?;
        let ex = executor(queue, session, c)?;
        let p = plan.ok_or(Error::Invalid)?;
        let callback = writer.ok_or(Error::Invalid)?;
        let cancel = unsafe { cancellations(tokens, n)? };
        let mut report = RoutedReport::default();
        let write = |_: Target, s: Slice, b: &[u8]| match callback(
            ctx,
            Piece {
                consumer: s.consumer,
                offset: s.offset,
                required: s.required.into(),
                rank: s.rank,
            },
            b.as_ptr(),
            b.len(),
        ) {
            0 => Ok(()),
            9 => Err(Error::Cancelled),
            10 => Err(Error::Io(std::io::Error::other("writer failed"))),
            _ => Err(Error::Invalid),
        };
        let result =
            unsafe { c.with_route(|r| ex.execute_routed(p, r, &cancel, &mut report, write)) };
        slot.write(Box::into_raw(Box::new(receipt(report))));
        result
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_summary_get(r: Option<&Receipt>, out: Out<'_, Summary>) -> Status {
    output(out, || {
        let s = &r.ok_or(Error::Invalid)?.summary;
        Ok(*s)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_consumer_get(
    r: Option<&Receipt>,
    i: usize,
    out: Out<'_, Consumer>,
) -> Status {
    output(out, || {
        r.and_then(|r| r.consumers.get(i))
            .copied()
            .ok_or(Error::Invalid)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_completed_get(
    r: Option<&Receipt>,
    i: usize,
    out: Out<'_, Span>,
) -> Status {
    output(out, || {
        let v = r.and_then(|r| r.completed.get(i)).ok_or(Error::Invalid)?;
        Ok(Span {
            offset: v.offset,
            len: v.len,
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_quote_get(r: Option<&Receipt>, i: usize, out: Out<'_, Price>) -> Status {
    output(out, || {
        let q = r.and_then(|r| r.prices.get(i)).ok_or(Error::Invalid)?;
        Ok(price(q))
    })
}
fn price(q: &Quote) -> Price {
    let w = q.work;
    Price {
        offer: q.offer.unwrap_or(usize::MAX),
        source: match q.source {
            None => 0,
            Some(Source::Cache) => 1,
            Some(Source::Local) => 2,
            Some(Source::Kbi1) => 3,
            Some(Source::Knd1) => 4,
            Some(Source::Knm1) => 5,
            Some(Source::Bootstrap) => 6,
            #[cfg(feature = "bittorrent")]
            Some(Source::Peer { .. }) => 7,
        },
        transport: match q.transport {
            Transport::None => 0,
            Transport::Verified => 1,
            Transport::Knr1 => 2,
            Transport::Bridge => 3,
        },
        rejected: match q.rejected {
            None => 0,
            Some(Rejection::Network) => 1,
            Some(Rejection::Buffer) => 2,
            Some(Rejection::Temporary) => 3,
            Some(Rejection::WholeFileOnly) => 4,
        },
        supplied: q.supplied,
        extra: q.extra,
        batches: q.batches,
        total_us: q.total_us,
        required_us: q.required_us,
        transfer: w.transfer,
        metadata: w.metadata,
        requests: w.requests,
        disk_read: w.disk_read,
        seeks: w.seeks,
        decode: w.decode,
        verify: w.verify,
        buffer: w.buffer,
        temporary: w.temporary,
    }
}

unsafe fn cancellations(
    tokens: *const Token,
    n: usize,
) -> Result<BTreeMap<u64, Cancellation>, Error> {
    let mut cancel = BTreeMap::new();
    for t in unsafe { array(tokens, n)? } {
        let token = unsafe { t.cancel.as_ref() }.ok_or(Error::Invalid)?;
        if cancel.insert(t.consumer, token.clone()).is_some() {
            return Err(Error::Invalid);
        }
    }
    Ok(cancel)
}

fn receipt(report: RoutedReport) -> Receipt {
    let summary = Summary {
        charged: report.charged,
        needed: report.needed.unwrap_or(0),
        has_needed: report.needed.is_some().into(),
        reads: report.delivery.reads,
        replans: report.replans,
        reason: 0,
        selected: usize::MAX,
        quotes: report.choices.len(),
        consumers: report.delivery.consumers.len(),
        completed: report.completed.len(),
    };
    let consumers = report
        .delivery
        .consumers
        .into_iter()
        .map(|(consumer, o)| Consumer {
            consumer,
            delivered: o.delivered,
            status: status_of(o.error.as_deref()),
        })
        .collect();
    Receipt {
        summary,
        prices: report.choices,
        consumers,
        completed: report.completed,
    }
}
