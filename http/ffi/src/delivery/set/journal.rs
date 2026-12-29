// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;

release!(kn_delivery_journal_free, Journal);
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_journal_open(
    dir: *const c_char,
    installation: u64,
    key: Option<&Hash>,
    out: Out<'_, *mut Journal>,
) -> Status {
    handle(out, || {
        Journal::open(
            Path::new(unsafe { string(dir)? }),
            installation,
            key.ok_or(Error::Invalid)?.bytes,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_journal_open_compact(
    dir: *const c_char,
    installation: u64,
    key: Option<&Hash>,
    out: Out<'_, *mut Journal>,
) -> Status {
    handle(out, || {
        Journal::open_compact(
            Path::new(unsafe { string(dir)? }),
            installation,
            key.ok_or(Error::Invalid)?.bytes,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_journal_migrate(
    j: Option<&Journal>,
    queue: Option<&InstallQueue>,
    rev: Version,
    target: Object,
    stop: Option<&Cancellation>,
) -> Status {
    run(|| {
        j.ok_or(Error::Invalid)?.migrate(
            queue.ok_or(Error::Invalid)?,
            rev.into(),
            target.into(),
            stop,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_journal_resume(
    j: Option<&Journal>,
    p: Option<&Plan>,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Plan>,
) -> Status {
    handle(out, || {
        j.ok_or(Error::Invalid)?
            .resume(p.ok_or(Error::Invalid)?, stop)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_journal_bytes(p: Option<&Plan>, out: Out<'_, u64>) -> Status {
    output(out, || {
        p.ok_or(Error::Invalid)?
            .estimate()
            .staged_disk
            .ok_or(Error::Invalid)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_journal_read(
    j: Option<&Journal>,
    target: Object,
    at: u64,
    dst: *mut u8,
    len: usize,
) -> Status {
    run(|| {
        if dst.is_null() || at >= target.size || len as u64 != (target.size - at).min(16384) {
            return Err(Error::Invalid);
        }
        let data = j.ok_or(Error::Invalid)?.read_group(target.into(), at)?;
        if data.len() != len {
            return Err(Error::Invalid);
        }
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, len) };
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_journal_publish(
    j: Option<&Journal>,
    queue: Option<&InstallQueue>,
    rev: Version,
    target: Object,
    dest: *const c_char,
    stop: Option<&Cancellation>,
) -> Status {
    run(|| {
        j.ok_or(Error::Invalid)?.publish(
            queue.ok_or(Error::Invalid)?,
            rev.into(),
            target.into(),
            Path::new(unsafe { string(dest)? }),
            stop,
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_journal_stage(
    j: Option<&Journal>,
    budget: u64,
    history: Option<&History>,
    plan: Option<&Plan>,
    queue: Option<&InstallQueue>,
    bindings: *const Binding,
    n: usize,
    options: Option<&Options>,
    tokens: *const Token,
    m: usize,
    out: Out<'_, *mut SetReceipt>,
) -> Status {
    run(|| {
        let slot = out.ok_or(Error::Invalid)?;
        slot.write(ptr::null_mut());
        let journal = j.ok_or(Error::Invalid)?;
        let o = options.ok_or(Error::Invalid)?;
        if o.mode != 2 {
            return Err(Error::Invalid);
        }
        let opts = Adaptive {
            parallel: Parallel {
                limits: o.limits()?,
                workers: o.workers,
            },
            every_steps: o.every_steps,
            max_updates: o.max_updates,
        };
        let cancel = unsafe { cancellations(tokens, m)? };
        let mut report = AdaptiveReport::default();
        let result = unsafe {
            with_set(history, plan, queue, bindings, n, |ex, p, routes| {
                ex.stage_set(journal, p, routes, opts, budget, &cancel, &mut report)
            })
        };
        if report.parallel.set.preview.is_some() {
            slot.write(Box::into_raw(Box::new(report.into())));
        }
        result
    })
}
