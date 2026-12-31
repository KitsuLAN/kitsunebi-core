// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    ImportReport, Session,
    portable::{Assembly, Exporter, Report},
    selection::delivery::Journal,
};

struct Job(Option<Assembly>);
impl Job {
    fn get(&self) -> Result<&Assembly, Error> {
        self.0.as_ref().ok_or(Error::Invalid)
    }
    fn active(&mut self) -> Result<&mut Assembly, Error> {
        self.0.as_mut().ok_or(Error::Invalid)
    }
}

#[repr(C)]
struct Stats {
    media: u64,
    session: u64,
    missing: u64,
    duplicate: u64,
    corrupt: u64,
    skipped: u64,
}
impl From<Report> for Stats {
    fn from(r: Report) -> Self {
        Self {
            media: r.media_bytes,
            session: r.session_bytes,
            missing: r.missing_bytes,
            duplicate: r.duplicate_bytes,
            corrupt: r.corrupt_groups,
            skipped: r.skipped_files,
        }
    }
}
type Notify = extern "C" fn(*mut c_void, Stats) -> i32;
fn notify(cb: Option<Notify>, ctx: *mut c_void) -> impl FnMut(Report) -> bool {
    move |r| cb.is_none_or(|f| f(ctx, r.into()) != 0)
}
fn step(cb: Option<Progress>, ctx: *mut c_void) -> impl FnMut(u64, u64) -> bool {
    move |at, total| cb.is_none_or(|f| f(ctx, at, total) != 0)
}
unsafe fn path<'a>(p: *const c_char) -> Result<&'a Path, Error> {
    let s = unsafe { string(p)? };
    if s.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(Path::new(s))
}
release!(kn_exporter_free, Exporter);
release!(kn_assembly_free, Job);

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_exporter_open(
    file: *const c_char,
    budget: u64,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, *mut Exporter>,
) -> Status {
    handle(out, || {
        Exporter::open(unsafe { path(file)? }, budget, step(cb, ctx))
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_exporter_identity(e: Option<&Exporter>, out: Out<'_, Blob>) -> Status {
    output(out, || {
        let (bytes, size) = e.ok_or(Error::Invalid)?.identity();
        Ok(Blob {
            root: Hash { bytes },
            size,
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_exporter_write(
    e: Option<&mut Exporter>,
    file: *const c_char,
    start: u64,
    end: u64,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, u64>,
) -> Status {
    output(out, || {
        e.ok_or(Error::Invalid)?
            .write(unsafe { path(file)? }, start..end, step(cb, ctx))
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_assembly_new(
    dest: *const c_char,
    b: Option<&Blob>,
    out: Out<'_, *mut Job>,
) -> Status {
    handle(out, || {
        let b = b.ok_or(Error::Invalid)?;
        Ok(Job(Some(Assembly::new(
            unsafe { path(dest)? },
            b.root.bytes,
            b.size,
        )?)))
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_assembly_resume(
    dest: *const c_char,
    target: delivery::Object,
    dir: *const c_char,
    installation: u64,
    key: Option<&Hash>,
    capacity: u64,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, *mut Job>,
) -> Status {
    handle(out, || {
        let dest = unsafe { path(dest)? };
        let j = Journal::open_packed(
            unsafe { path(dir)? },
            installation,
            key.ok_or(Error::Invalid)?.bytes,
            capacity,
        )?;
        Ok(Job(Some(Assembly::resume(
            dest,
            target.into(),
            j,
            step(cb, ctx),
        )?)))
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_checkpoint(a: Option<&Job>) -> Status {
    run(|| a.ok_or(Error::Invalid)?.get()?.checkpoint())
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_report(a: Option<&Job>, out: Out<'_, Stats>) -> Status {
    output(out, || Ok(a.ok_or(Error::Invalid)?.get()?.report().into()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_assembly_scan(
    a: Option<&mut Job>,
    dir: *const c_char,
    cb: Option<Notify>,
    ctx: *mut c_void,
    out: Out<'_, Stats>,
) -> Status {
    output(out, || {
        a.ok_or(Error::Invalid)?
            .active()?
            .scan(unsafe { path(dir)? }, notify(cb, ctx))
            .map(Into::into)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_fill(
    a: Option<&mut Job>,
    session: Option<&Session>,
    cb: Option<Notify>,
    ctx: *mut c_void,
    out: Out<'_, Stats>,
) -> Status {
    output(out, || {
        a.ok_or(Error::Invalid)?
            .active()?
            .fill(session.ok_or(Error::Invalid)?, notify(cb, ctx))
            .map(Into::into)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_publish(
    a: Option<&mut Job>,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, Stats>,
) -> Status {
    output(out, || {
        let a = a.ok_or(Error::Invalid)?;
        if a.get()?.report().missing_bytes != 0 {
            return Err(Error::Stale);
        }
        a.0.take()
            .ok_or(Error::Invalid)?
            .publish(step(cb, ctx))
            .map(Into::into)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_retain_proofs(a: Option<&mut Job>, budget: u64) -> Status {
    run(|| a.ok_or(Error::Invalid)?.active()?.retain_proofs(budget))
}
#[unsafe(no_mangle)]
extern "C" fn kn_assembly_restore_proofs(
    a: Option<&mut Job>,
    s: Option<&Session>,
    budget: u64,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, ImportReport>,
) -> Status {
    output(out, || {
        a.ok_or(Error::Invalid)?.active()?.restore_proofs(
            s.ok_or(Error::Invalid)?,
            budget,
            step(cb, ctx),
        )
    })
}
#[cfg(feature = "recovery")]
mod recovery {
    #[repr(C)]
    pub(super) struct Lanes {
        pub(super) lanes: [Blob; 4],
    }
    use super::*;
    use kitsunebi_http::portable::recovery::{Source, encoded_bytes};
    #[unsafe(no_mangle)]
    extern "C" fn kn_recovery_encoded_bytes(size: u64, out: Out<'_, u64>) -> Status {
        output(out, || encoded_bytes(size))
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_exporter_write_recovery(
        e: Option<&mut Exporter>,
        dir: *const c_char,
        budget: u64,
        cb: Option<Progress>,
        ctx: *mut c_void,
        out: Out<'_, Lanes>,
    ) -> Status {
        output(out, || {
            let lanes = e.ok_or(Error::Invalid)?.write_recovery(
                unsafe { path(dir)? },
                budget,
                step(cb, ctx),
            )?;
            let mut result = std::array::from_fn(|_| Blob {
                root: Hash { bytes: [0; 32] },
                size: 0,
            });
            for lane in lanes {
                result[usize::from(lane.index)] = Blob {
                    root: Hash { bytes: lane.root },
                    size: lane.size,
                };
            }
            Ok(Lanes { lanes: result })
        })
    }
    type Visit = extern "C" fn(*mut c_void, u64, usize, *const u64, usize, u64) -> i32;
    #[unsafe(no_mangle)]
    extern "C" fn kn_assembly_recovery_needs(
        a: Option<&Job>,
        cb: Option<Visit>,
        ctx: *mut c_void,
    ) -> Status {
        run(|| {
            let visit = cb.ok_or(Error::Invalid)?;
            for n in a.ok_or(Error::Invalid)?.get()?.recovery_needs() {
                if visit(
                    ctx,
                    n.stripe,
                    n.missing_groups,
                    n.metadata_groups.as_ptr(),
                    n.metadata_groups.len(),
                    n.footer_group,
                ) == 0
                {
                    return Err(Error::Cancelled);
                }
            }
            Ok(())
        })
    }
    #[repr(C)]
    pub(super) struct Input {
        file: *const c_char,
        packed: *const Job,
    }
    #[repr(C)]
    pub(super) struct Repair {
        bytes: u64,
        groups: u64,
        missing: u64,
        insufficient: u64,
        unverified: u64,
        files: usize,
        rejected: u64,
    }
    impl From<&kitsunebi_http::portable::recovery::Recovery> for Repair {
        fn from(r: &kitsunebi_http::portable::recovery::Recovery) -> Self {
            Self {
                bytes: r.restored_bytes,
                groups: r.restored_groups,
                missing: r.missing_bytes,
                insufficient: r.insufficient_stripes,
                unverified: r.unverified_stripes,
                files: r.rejected_files,
                rejected: r.rejected_candidates,
            }
        }
    }
    pub(super) unsafe fn sources<'a>(
        a: *mut Job,
        inputs: *const Input,
        n: usize,
    ) -> Result<Vec<Source<'a>>, Error> {
        if n > 4 {
            return Err(Error::Limit);
        }
        let mut sources = Vec::with_capacity(n);
        for input in unsafe { install::array(inputs, n)? } {
            match (input.file.is_null(), input.packed.is_null()) {
                (false, true) => sources.push(Source::File(unsafe { path(input.file)? })),
                (true, false) if !ptr::eq(a, input.packed) => {
                    sources.push(Source::Packed(unsafe { &*input.packed }.get()?))
                }
                _ => return Err(Error::Invalid),
            }
        }
        Ok(sources)
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn kn_assembly_recover(
        a: *mut Job,
        inputs: *const Input,
        n: usize,
        cb: Option<Notify>,
        ctx: *mut c_void,
        out: Out<'_, Repair>,
    ) -> Status {
        output(out, || {
            let sources = unsafe { sources(a, inputs, n)? };
            let r = unsafe { a.as_mut() }
                .ok_or(Error::Invalid)?
                .active()?
                .recover(&sources, notify(cb, ctx))?;
            Ok((&r).into())
        })
    }
}
mod exchange;

#[cfg(feature = "recovery")]
mod placement;
