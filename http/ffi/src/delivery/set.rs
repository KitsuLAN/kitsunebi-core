// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use global::{Adaptive, AdaptiveReport, Goal, Limits, Parallel};

#[repr(C)]
struct Binding {
    session: *const Session,
    config: Config,
}
#[repr(C)]
struct Options {
    network: u64,
    buffer: u64,
    temporary: u64,
    max_states: usize,
    workers: usize,
    every_steps: usize,
    max_updates: usize,
    goal: u32,
    mode: u32,
}
impl Options {
    fn limits(&self) -> Result<Limits, Error> {
        let goal = match self.goal {
            0 => Goal::Launch,
            1 => Goal::Complete,
            _ => return Err(Error::Invalid),
        };
        Ok(Limits {
            network: self.network,
            buffer: self.buffer,
            temporary: self.temporary,
            max_states: self.max_states,
            goal,
        })
    }
}
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Overview {
    paid_metadata: u64,
    minimum_network: u64,
    network: u64,
    required_us: u64,
    total_us: u64,
    requests: u64,
    planned_buffer: u64,
    planned_temporary: u64,
    charged: u64,
    peak_buffer: u64,
    peak_temporary: u64,
    states: usize,
    blocked: usize,
    routes: usize,
    steps: usize,
    peak_active: usize,
    samples: usize,
    updates: usize,
    has_preview: u32,
    has_minimum: u32,
    feasible: u32,
}
#[repr(C)]
struct Choice {
    target: Object,
    quote: Price,
    required_network: u64,
    required_extra: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Phase {
    target: Object,
    reserved: u64,
    charged: u64,
    required: u32,
}
#[repr(C)]
struct Sample {
    network_bytes: u64,
    network_ns: u64,
    opens: u64,
    open_ns: u64,
    local_bytes: u64,
    local_ns: u64,
    decoded_bytes: u64,
    apply_ns: u64,
    unsupported_batch: u32,
}
#[repr(C)]
struct Update {
    after_steps: usize,
    targets: usize,
    changed: usize,
    before: u64,
    after: u64,
    skipped: u32,
}

struct SetReceipt {
    summary: Overview,
    blocked: Vec<Target>,
    routes: Vec<(Target, Quote)>,
    steps: Vec<(Phase, Receipt)>,
    samples: Vec<global::Measurement>,
    updates: Vec<global::Reprice>,
}
release!(kn_delivery_set_report_free, SetReceipt);

impl From<AdaptiveReport> for SetReceipt {
    fn from(r: AdaptiveReport) -> Self {
        let p = r.parallel;
        let mut summary = Overview {
            charged: p.set.charged,
            peak_buffer: p.peak_buffer,
            peak_temporary: p.peak_temporary,
            peak_active: p.peak_active,
            steps: p.set.steps.len(),
            samples: r.samples.len(),
            updates: r.updates.len(),
            ..Default::default()
        };
        let mut blocked = vec![];
        let mut routes = vec![];
        if let Some(preview) = p.set.preview {
            summary.has_preview = 1;
            summary.paid_metadata = preview.paid_metadata;
            summary.states = preview.states;
            summary.has_minimum = preview.minimum_network.is_some().into();
            summary.minimum_network = preview.minimum_network.unwrap_or(0);
            blocked = preview.blocked;
            summary.blocked = blocked.len();
            if let Some(s) = preview.selected {
                summary.feasible = 1;
                summary.network = s.network;
                summary.required_us = s.required_us;
                summary.total_us = s.total_us;
                summary.requests = s.requests;
                summary.planned_buffer = s.peak_buffer;
                summary.planned_temporary = s.peak_temporary;
                routes = s.routes.into_iter().collect();
                summary.routes = routes.len();
            }
        }
        let steps = p
            .set
            .steps
            .into_iter()
            .map(|s| {
                (
                    Phase {
                        target: s.target.into(),
                        reserved: s.reserved,
                        charged: s.charged,
                        required: s.required.into(),
                    },
                    receipt(s.result),
                )
            })
            .collect();
        Self {
            summary,
            blocked,
            routes,
            steps,
            samples: r.samples,
            updates: r.updates,
        }
    }
}

release!(kn_delivery_history_free, History);
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_history_open(
    dir: *const c_char,
    ttl: u32,
    out: Out<'_, *mut History>,
) -> Status {
    handle(out, || {
        History::open(Path::new(unsafe { string(dir)? }), ttl)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_history_save(history: Option<&History>, out: Out<'_, usize>) -> Status {
    output(out, || history.ok_or(Error::Invalid)?.save())
}

// Build the borrowed input slices in two passes. No recursion per target and
// no foreign pointer arrays retained by a report or captured by worker threads.
unsafe fn with_set<T>(
    history: Option<&History>,
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    f: impl FnOnce(&Executor<'_>, &Plan, &[Routing<'_>]) -> Result<T, Error>,
) -> Result<T, Error> {
    let p = plan.ok_or(Error::Invalid)?;
    let raw = unsafe { array(bindings, n)? };
    let mut sessions = Vec::with_capacity(n);
    let mut spans = Vec::with_capacity(n);
    for b in raw {
        if Revision::from(b.config.revision) != p.revision() {
            return Err(Error::Stale);
        }
        sessions.push((
            b.config.target.into(),
            unsafe { b.session.as_ref() }.ok_or(Error::Invalid)?,
        ));
        spans.push(unsafe { b.config.spans()? });
    }
    let ex = Executor::new(queue.ok_or(Error::Invalid)?, p.revision(), sessions)?;
    let ex = if let Some(h) = history {
        ex.with_history(h)
    } else {
        ex
    };
    let inputs = raw
        .iter()
        .zip(&spans)
        .map(|(b, s)| unsafe { b.config.inputs(s) })
        .collect::<Result<Vec<_>, _>>()?;
    let routes = raw
        .iter()
        .zip(&inputs)
        .map(|(b, i)| b.config.route(i))
        .collect::<Result<Vec<_>, _>>()?;
    f(&ex, p, &routes)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_set_preview(
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    options: Option<&Options>,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    unsafe { kn_delivery_set_preview_with_history(None, plan, queue, bindings, n, options, out) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_set_preview_with_history(
    history: Option<&History>,
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    options: Option<&Options>,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    handle(out, || {
        let limits = options.ok_or(Error::Invalid)?.limits()?;
        let mut r = AdaptiveReport::default();
        let preview = unsafe {
            with_set(history, plan, queue, bindings, n, |ex, p, routes| {
                ex.preview_set(p, routes, limits)
            })?
        };
        r.parallel.set.charged = preview.paid_metadata;
        r.parallel.set.preview = Some(preview);
        Ok(r.into())
    })
}

type WriteSet = extern "C" fn(*mut c_void, Object, Piece, *const u8, usize) -> u32;
struct Callback(WriteSet, *mut c_void);
// SAFETY: the C contract requires a transferable context. The executor serializes
// calls through its writer mutex and joins all workers before this function returns.
unsafe impl Send for Callback {}
impl Callback {
    fn invoke(&self, t: Target, s: Slice, b: &[u8]) -> Result<(), Error> {
        match (self.0)(
            self.1,
            t.into(),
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
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_set_execute(
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    options: Option<&Options>,
    tokens: *const Token,
    m: usize,
    writer: Option<WriteSet>,
    ctx: *mut c_void,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    unsafe {
        kn_delivery_set_execute_with_history(
            None, plan, queue, bindings, n, options, tokens, m, writer, ctx, out,
        )
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_set_execute_with_history(
    history: Option<&History>,
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    options: Option<&Options>,
    tokens: *const Token,
    m: usize,
    writer: Option<WriteSet>,
    ctx: *mut c_void,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    run(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        let o = options.ok_or(Error::Invalid)?;
        let limits = o.limits()?;
        let parallel = Parallel {
            limits,
            workers: o.workers,
        };
        if o.mode > 2
            || (o.mode != 0 && o.workers == 0)
            || (o.mode == 2 && (o.every_steps == 0 || o.max_updates == 0))
        {
            return Err(Error::Invalid);
        }
        let cancel = unsafe { cancellations(tokens, m)? };
        let cb = Callback(writer.ok_or(Error::Invalid)?, ctx);
        let write = move |t, s, b: &[u8]| cb.invoke(t, s, b);
        let mut report = AdaptiveReport::default();
        let result = unsafe {
            with_set(history, plan, queue, bindings, n, |ex, p, routes| {
                match o.mode {
                    0 => {
                        ex.execute_set(p, routes, limits, &cancel, &mut report.parallel.set, write)
                    }
                    1 => ex.execute_set_parallel(
                        p,
                        routes,
                        parallel,
                        &cancel,
                        &mut report.parallel,
                        write,
                    ),
                    _ => ex.execute_set_adaptive(
                        p,
                        routes,
                        Adaptive {
                            parallel,
                            every_steps: o.every_steps,
                            max_updates: o.max_updates,
                        },
                        &cancel,
                        &mut report,
                        write,
                    ),
                }
            })
        };
        if report.parallel.set.preview.is_some() {
            slot.write(Box::into_raw(Box::new(report.into())));
        }
        result
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_summary_get(
    r: Option<&SetReceipt>,
    out: Out<'_, Overview>,
) -> Status {
    output(out, || Ok(r.ok_or(Error::Invalid)?.summary))
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_blocked_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, Object>,
) -> Status {
    output(out, || {
        Ok((*r.and_then(|r| r.blocked.get(i)).ok_or(Error::Invalid)?).into())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_route_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, Choice>,
) -> Status {
    output(out, || {
        let (t, q) = r.and_then(|r| r.routes.get(i)).ok_or(Error::Invalid)?;
        Ok(Choice {
            target: (*t).into(),
            quote: price(q),
            required_network: q.required_network,
            required_extra: q.required_extra,
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_step_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, Phase>,
) -> Status {
    output(out, || {
        Ok(r.and_then(|r| r.steps.get(i)).ok_or(Error::Invalid)?.0)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_detail_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, *mut Receipt>,
) -> Status {
    handle(out, || {
        Ok(r.and_then(|r| r.steps.get(i))
            .ok_or(Error::Invalid)?
            .1
            .clone())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_sample_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, Sample>,
) -> Status {
    output(out, || {
        let s = r.and_then(|r| r.samples.get(i)).ok_or(Error::Invalid)?;
        let ns = |d: std::time::Duration| d.as_nanos().min(u64::MAX as u128) as u64;
        Ok(Sample {
            network_bytes: s.network_bytes,
            network_ns: ns(s.network_time),
            opens: s.opens,
            open_ns: ns(s.open_time),
            local_bytes: s.local_bytes,
            local_ns: ns(s.local_time),
            decoded_bytes: s.decoded_bytes,
            apply_ns: ns(s.apply_time),
            unsupported_batch: s.unsupported_batch.into(),
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_set_update_get(
    r: Option<&SetReceipt>,
    i: usize,
    out: Out<'_, Update>,
) -> Status {
    output(out, || {
        let s = r.and_then(|r| r.updates.get(i)).ok_or(Error::Invalid)?;
        Ok(Update {
            after_steps: s.after_steps,
            targets: s.targets,
            changed: s.changed,
            before: s.before,
            after: s.after,
            skipped: s.skipped.into(),
        })
    })
}

mod journal;
mod parity;
