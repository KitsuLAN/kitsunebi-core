// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::selection::{Component, ResolvedSet, SetPlan};

fn req<T>(v: Option<&T>) -> Result<&T, Error> {
    v.ok_or(Error::Invalid)
}

impl From<Request> for Demand {
    fn from(r: Request) -> Self {
        Self {
            target: r.target.into(),
            offset: r.offset,
            len: r.len,
            consumer: r.consumer,
            required: r.required.into(),
            rank: r.rank,
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_resolve_set(
    client: Option<&Client>,
    snapshot: Option<&Hash>,
    build: *const c_char,
    components: *const Component,
    n: usize,
    out: Out<'_, *mut ResolvedSet>,
) -> Status {
    handle(out, || unsafe {
        req(client)?.resolve_set(req(snapshot)?.bytes, string(build)?, array(components, n)?)
    })
}
release!(kn_resolved_free, ResolvedSet);
#[unsafe(no_mangle)]
extern "C" fn kn_resolved_count(set: Option<&ResolvedSet>, out: Out<'_, usize>) -> Status {
    output(out, || Ok(req(set)?.files().len()))
}
#[repr(C)]
struct Resolved {
    file: File,
    required: u32,
}
#[unsafe(no_mangle)]
extern "C" fn kn_resolved_file_get(
    set: Option<&ResolvedSet>,
    index: usize,
    out: Out<'_, Resolved>,
) -> Status {
    output(out, || {
        let f = req(req(set)?.files().get(index))?;
        Ok(Resolved {
            file: File {
                path: (&f.path).into(),
                blob: Blob {
                    root: Hash { bytes: f.root },
                    size: f.size,
                },
            },
            required: f.required.into(),
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_resolved_summary(
    set: Option<&ResolvedSet>,
    have: *const [u8; 32],
    n: usize,
    out: Out<'_, SetPlan>,
) -> Status {
    output(out, || req(set)?.summary(unsafe { array(have, n)? }))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_resolved_requests(
    set: Option<&ResolvedSet>,
    rev: Version,
    scope: Option<&Hash>,
    representation: u32,
    dst: *mut Demand,
    cap: usize,
) -> Status {
    run(|| {
        let s = req(set)?;
        if cap < s.files().len() {
            return Err(Error::Limit);
        }
        if dst.is_null() && !s.files().is_empty() {
            return Err(Error::Invalid);
        }
        for (i, r) in s
            .delivery_requests(rev.into(), req(scope)?.bytes, representation)?
            .into_iter()
            .enumerate()
        {
            unsafe { dst.add(i).write(r.into()) };
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_revision_get(plan: Option<&Plan>, out: Out<'_, Version>) -> Status {
    output(out, || {
        let r = req(plan)?.revision();
        Ok(Version {
            snapshot: Hash { bytes: r.snapshot },
            installation: r.installation,
            generation: r.generation,
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_request_count(plan: Option<&Plan>, out: Out<'_, usize>) -> Status {
    output(out, || Ok(req(plan)?.requests().len()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_request_get(
    plan: Option<&Plan>,
    i: usize,
    out: Out<'_, Demand>,
) -> Status {
    output(out, || Ok((*req(req(plan)?.requests().get(i))?).into()))
}
type Visit = extern "C" fn(*mut c_void, Span, Piece, u64) -> i32;
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_window(
    plan: Option<&Plan>,
    run_index: usize,
    first: u64,
    limit: usize,
    visit: Option<Visit>,
    ctx: *mut c_void,
) -> Status {
    run(|| {
        let visit = visit.ok_or(Error::Invalid)?;
        for work in req(plan)?.window(run_index, first, limit)? {
            for s in work.slices() {
                if visit(
                    ctx,
                    Span {
                        offset: work.offset,
                        len: work.len,
                    },
                    Piece {
                        consumer: s.consumer,
                        offset: s.offset,
                        required: s.required.into(),
                        rank: s.rank,
                    },
                    s.len,
                ) == 0
                {
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_cancelled(token: Option<&Cancellation>, out: Out<'_, u32>) -> Status {
    output(out, || Ok(req(token)?.cancelled().into()))
}
#[repr(C)]
struct Detail {
    network: u64,
    required_network: u64,
    required_extra: u64,
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_quote_detail(
    r: Option<&Receipt>,
    i: usize,
    out: Out<'_, Detail>,
) -> Status {
    output(out, || {
        let q = req(req(r)?.prices.get(i))?;
        Ok(Detail {
            network: q.work.network()?,
            required_network: q.required_network,
            required_extra: q.required_extra,
        })
    })
}

// A long-lived executor borrows exactly the queue and sessions. No config
// pointers, callbacks or consumer tokens are kept beyond the call.
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_executor_new<'a>(
    queue: Option<&'a InstallQueue>,
    rev: Version,
    bindings: *const Binding,
    n: usize,
    out: Out<'_, *mut Executor<'a>>,
) -> Status {
    handle(out, || {
        let bindings = unsafe { array(bindings, n)? }
            .iter()
            .map(|b| {
                if Revision::from(b.config.revision) != rev.into() {
                    return Err(Error::Stale);
                }
                Ok((b.config.target.into(), req(unsafe { b.session.as_ref() })?))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Executor::new(req(queue)?, rev.into(), bindings)
    })
}
release!(kn_executor_free, Executor<'_>);
#[unsafe(no_mangle)]
extern "C" fn kn_executor_joins(ex: Option<&Executor<'_>>, out: Out<'_, u64>) -> Status {
    output(out, || Ok(req(ex)?.joins()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_executor_execute(
    ex: Option<&Executor<'_>>,
    plan: Option<&Plan>,
    tokens: *const Token,
    n: usize,
    writer: Option<WriteSet>,
    ctx: *mut c_void,
    out: Out<'_, *mut Receipt>,
) -> Status {
    handle(out, || {
        let cb = Callback(writer.ok_or(Error::Invalid)?, ctx);
        let cancel = unsafe { cancellations(tokens, n)? };
        let delivery = req(ex)?.execute(req(plan)?, &cancel, |t, s, b| cb.invoke(t, s, b))?;
        Ok(receipt(RoutedReport {
            delivery,
            ..Default::default()
        }))
    })
}

#[repr(C)]
struct Frame {
    output: Span,
    encoded: Span,
}
#[repr(C)]
struct Candidate {
    origin: u32,
    ranges: *const Span,
    count: usize,
    frames: *const Frame,
    frame_count: usize,
    patch_size: u64,
    install: *const InstallPlan,
    disk_read: u64,
    seeks: u64,
    metadata: u64,
    metadata_requests: u64,
}
impl Span {
    fn range(&self) -> Result<std::ops::Range<u64>, Error> {
        Ok(self.offset..self.offset.checked_add(self.len).ok_or(Error::Invalid)?)
    }
}
impl Candidate {
    unsafe fn offer(&self, rev: Revision, t: Target) -> Result<cost::Offer, Error> {
        let mut offer = match self.origin {
            1 | 2 if self.frame_count == 0 && self.install.is_null() => {
                let source = if self.origin == 1 {
                    Source::Cache
                } else {
                    Source::Local
                };
                let ranges = unsafe { array(self.ranges, self.count)? }
                    .iter()
                    .map(Span::range)
                    .collect::<Result<_, _>>()?;
                cost::Offer::local(rev, t, source, ranges)?
            }
            3 if self.count == 0 && self.install.is_null() => {
                let frames = unsafe { array(self.frames, self.frame_count)? }
                    .iter()
                    .map(|f| {
                        Ok(cost::Frame {
                            output: f.output.range()?,
                            encoded: f.encoded.range()?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                cost::Offer::frames(rev, t, self.patch_size, &frames)?
            }
            0 if self.count == 0 && self.frame_count == 0 => {
                let install = req(unsafe { self.install.as_ref() })?;
                cost::Offer::installation(rev, t, install.estimate(), self.disk_read, self.seeks)?
            }
            _ => return Err(Error::Invalid),
        };
        offer.work.metadata = offer
            .work
            .metadata
            .checked_add(self.metadata)
            .ok_or(Error::Limit)?;
        offer.work.requests = offer
            .work
            .requests
            .checked_add(self.metadata_requests)
            .ok_or(Error::Limit)?;
        Ok(offer)
    }
}
#[repr(C)]
struct Offline {
    config: Config,
    offers: *const Candidate,
    n: usize,
}
impl Offline {
    unsafe fn compare(&self, p: &Plan) -> Result<cost::Comparison, Error> {
        let c = &self.config;
        if c.input_count != 0 {
            return Err(Error::Invalid);
        }
        if Revision::from(c.revision) != p.revision() {
            return Err(Error::Stale);
        }
        let t = c.target.into();
        let offers = unsafe { array(self.offers, self.n)? }
            .iter()
            .map(|o| unsafe { o.offer(p.revision(), t) })
            .collect::<Result<Vec<_>, _>>()?;
        p.compare_routes(t, c.route(&[])?.policy, &offers)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_compare_offline(
    plan: Option<&Plan>,
    input: Option<&Offline>,
    out: Out<'_, *mut Receipt>,
) -> Status {
    handle(out, || unsafe {
        req(input)?.compare(req(plan)?).map(comparison_receipt)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_optimize_set(
    plan: Option<&Plan>,
    inputs: *const Offline,
    n: usize,
    options: Option<&Options>,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    handle(out, || {
        let p = req(plan)?;
        let limits = req(options)?.limits()?;
        let comparisons = unsafe { array(inputs, n)? }
            .iter()
            .map(|cfg| unsafe { cfg.compare(p) })
            .collect::<Result<Vec<_>, _>>()?;
        let preview = p.optimize_set(&comparisons, limits)?;
        let mut r = AdaptiveReport::default();
        r.parallel.set.charged = preview.paid_metadata;
        r.parallel.set.preview = Some(preview);
        Ok(r.into())
    })
}
