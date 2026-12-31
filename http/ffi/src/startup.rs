// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{Seed, Session, StartupProfile, StartupRange};
#[repr(C)]
struct LocalSeed {
    blob: Blob,
    disk_bytes: u64,
    radius: u32,
    path: *const c_char,
    source: u64,
    target: u64,
    len: u64,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_many(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    disk_bytes: u64,
    tree_bytes: u64,
    inputs: *const LocalSeed,
    count: usize,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        if count > 64 {
            return Err(Error::Limit);
        }
        if count != 0 && inputs.is_null() {
            return Err(Error::Invalid);
        }
        let b = blob.ok_or(Error::Invalid)?;
        let mut seeds = Vec::with_capacity(count);
        for i in 0..count {
            let item = unsafe { &*inputs.add(i) };
            seeds.push(if item.path.is_null() {
                Seed::Cache {
                    object: (item.blob.root.bytes, item.blob.size),
                    disk_bytes: item.disk_bytes,
                    radius: item.radius,
                }
            } else {
                Seed::File {
                    path: Path::new(unsafe { string(item.path)? }),
                    source: item.source,
                    target: item.target,
                    len: item.len,
                }
            });
        }
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session_from_many(disk_bytes, tree_bytes, &seeds)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_profile_new(
    limit: usize,
    path: *const c_char,
    out: Out<'_, *mut StartupProfile>,
) -> Status {
    handle(out, || {
        if path.is_null() {
            StartupProfile::new(limit)
        } else {
            StartupProfile::load(Path::new(unsafe { string(path)? }), limit)
        }
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_profile_free(p: *mut StartupProfile) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) })
    }
}
#[unsafe(no_mangle)]
extern "C" fn kn_profile_begin(p: Option<&StartupProfile>) -> Status {
    run(|| p.ok_or(Error::Invalid)?.begin_run())
}
#[unsafe(no_mangle)]
extern "C" fn kn_profile_end(p: Option<&StartupProfile>, dropped: Out<'_, u64>) -> Status {
    output(dropped, || {
        let p = p.ok_or(Error::Invalid)?;
        Ok(p.end_run())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_profile_save(p: Option<&StartupProfile>, path: *const c_char) -> Status {
    run(|| {
        p.ok_or(Error::Invalid)?
            .save(Path::new(unsafe { string(path)? }))
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_profile_plan(
    p: Option<&StartupProfile>,
    budget: u64,
    rows: *mut StartupRange,
    capacity: usize,
    count: Out<'_, usize>,
) -> Status {
    output(count, || {
        let plan = p.ok_or(Error::Invalid)?.plan(budget);
        if !rows.is_null() {
            if capacity < plan.len() {
                return Err(Error::Limit);
            }
            unsafe { ptr::copy_nonoverlapping(plan.as_ptr(), rows, plan.len()) };
        }
        Ok(plan.len())
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_session_track(s: Option<&Session>, p: Option<&StartupProfile>) -> Status {
    run(|| {
        s.ok_or(Error::Invalid)?.track(p);
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_profile(
    s: Option<&Session>,
    token: *const c_char,
    p: Option<&StartupProfile>,
    budget: u64,
    cb: Option<Progress>,
    context: *mut c_void,
    selected: Out<'_, u64>,
) -> Status {
    output(selected, || {
        s.ok_or(Error::Invalid)?.prefetch_profile(
            p.ok_or(Error::Invalid)?,
            budget,
            if token.is_null() {
                None
            } else {
                Some(unsafe { string(token)? })
            },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_directory(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    disk_bytes: u64,
    tree_bytes: u64,
    path: *const c_char,
    max_files: usize,
    read_bytes: u64,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let b = blob.ok_or(Error::Invalid)?;
        client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session_from_directory(
                disk_bytes,
                tree_bytes,
                Path::new(unsafe { string(path)? }),
                max_files,
                read_bytes,
            )
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_prefetch_bootstrap(
    session: Option<&Session>,
    passport: *const c_char,
    at: u64,
    len: u64,
    tree_bytes: u64,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, kitsunebi_http::BootstrapReport>,
) -> Status {
    output(out, || {
        session.ok_or(Error::Invalid)?.prefetch_bootstrap(
            at..at.checked_add(len).ok_or(Error::Invalid)?,
            tree_bytes,
            if passport.is_null() {
                None
            } else {
                Some(unsafe { string(passport)? })
            },
            |a, b| cb.is_none_or(|f| f(context, a, b) != 0),
        )
    })
}

use kitsunebi_http::{InstallCoverage, InstallEstimate, InstallOptions, InstallPlan};
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_plan_install(
    s: Option<&Session>,
    token: *const c_char,
    opts: Option<&InstallOptions>,
    profile: Option<&StartupProfile>,
    selected: u64,
    old: Option<&Blob>,
    source: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, *mut InstallPlan>,
) -> Status {
    handle(out, || {
        let previous = match (old, source.is_null()) {
            (Some(b), false) => Some((
                (b.root.bytes, b.size),
                Path::new(unsafe { string(source)? }),
            )),
            (None, true) => None,
            _ => return Err(Error::Invalid),
        };
        s.ok_or(Error::Invalid)?.plan_install(
            *opts.ok_or(Error::Invalid)?,
            profile.map(|p| (p, selected)),
            previous,
            if token.is_null() {
                None
            } else {
                Some(unsafe { string(token)? })
            },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_install_coverage_get(
    plan: Option<&InstallPlan>,
    out: Out<'_, InstallCoverage>,
) -> Status {
    output(out, || Ok(plan.ok_or(Error::Invalid)?.coverage()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_install_estimate_get(
    plan: Option<&InstallPlan>,
    out: Out<'_, InstallEstimate>,
) -> Status {
    output(out, || Ok(plan.ok_or(Error::Invalid)?.estimate()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_install_execute(
    plan: Option<&InstallPlan>,
    s: Option<&Session>,
    token: *const c_char,
    dest: *const c_char,
    cb: Option<Progress>,
    context: *mut c_void,
) -> Status {
    run(|| {
        plan.ok_or(Error::Invalid)?.execute(
            s.ok_or(Error::Invalid)?,
            if dest.is_null() {
                None
            } else {
                Some(Path::new(unsafe { string(dest)? }))
            },
            if token.is_null() {
                None
            } else {
                Some(unsafe { string(token)? })
            },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_install_plan_free(p: *mut InstallPlan) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_shifted(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    path: *const c_char,
    opts: Option<&kitsunebi_http::ShiftOptions>,
    cb: Option<Progress>,
    context: *mut c_void,
    report: Out<'_, kitsunebi_http::ShiftReport>,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let slot = report.ok_or(Error::Invalid)?;
        let b = blob.ok_or(Error::Invalid)?;
        let (s, r) = client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session_from_shifted(
                Path::new(unsafe { string(path)? }),
                *opts.ok_or(Error::Invalid)?,
                |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
            )?;
        slot.write(r);
        Ok(s)
    })
}

use kitsunebi_http::{IndexOptions, IndexReport, LocalIndex, ShiftReport};

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_local_index(
    client: Option<&Client>,
    credentials: Option<&Credentials>,
    paths: *const *const c_char,
    count: usize,
    opts: Option<&IndexOptions>,
    cb: Option<Progress>,
    context: *mut c_void,
    report: Out<'_, IndexReport>,
    out: Out<'_, *mut LocalIndex>,
) -> Status {
    handle(out, || {
        if count > 65_536 {
            return Err(Error::Limit);
        }
        if count != 0 && paths.is_null() {
            return Err(Error::Invalid);
        }
        let slot = report.ok_or(Error::Invalid)?;
        let mut files = Vec::with_capacity(count);
        for i in 0..count {
            files.push(Path::new(unsafe { string(*paths.add(i))? }));
        }
        let (index, stats) = client.ok_or(Error::Invalid)?.local_index(
            &files,
            *opts.ok_or(Error::Invalid)?,
            unsafe { access(credentials)? },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )?;
        slot.write(stats);
        Ok(index)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_local_index_free(index: *mut LocalIndex) {
    if !index.is_null() {
        drop(unsafe { Box::from_raw(index) })
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_session_from_index(
    client: Option<&Client>,
    blob: Option<&Blob>,
    credentials: Option<&Credentials>,
    index: Option<&LocalIndex>,
    disk_bytes: u64,
    tree_bytes: u64,
    index_bytes: u64,
    read_bytes: u64,
    report: Out<'_, ShiftReport>,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let slot = report.ok_or(Error::Invalid)?;
        let b = blob.ok_or(Error::Invalid)?;
        let (s, r) = client
            .ok_or(Error::Invalid)?
            .blob(b.root.bytes, b.size, unsafe { access(credentials)? })?
            .session_from_index(
                index.ok_or(Error::Invalid)?,
                disk_bytes,
                tree_bytes,
                index_bytes,
                read_bytes,
            )?;
        slot.write(r);
        Ok(s)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_plan_chain(
    s: Option<&Session>,
    token: *const c_char,
    opts: Option<&InstallOptions>,
    old: Option<&Blob>,
    source: *const c_char,
    versions: *const Blob,
    n: usize,
    cb: Option<Progress>,
    context: *mut c_void,
    out: Out<'_, *mut InstallPlan>,
) -> Status {
    handle(out, || {
        if n > 6 {
            return Err(Error::Limit);
        }
        let old = old.ok_or(Error::Invalid)?;
        let nodes: Vec<_> = unsafe { install::array(versions, n)? }
            .iter()
            .map(|b| (b.root.bytes, b.size))
            .collect();
        s.ok_or(Error::Invalid)?.plan_chain(
            *opts.ok_or(Error::Invalid)?,
            (old.root.bytes, old.size),
            Path::new(unsafe { string(source)? }),
            &nodes,
            if token.is_null() {
                None
            } else {
                Some(unsafe { string(token)? })
            },
            |d, t| cb.is_none_or(|f| f(context, d, t) != 0),
        )
    })
}

#[repr(C)]
struct ChainStep {
    from: Blob,
    to: Blob,
    patch: Blob,
}
#[unsafe(no_mangle)]
extern "C" fn kn_install_chain_count(plan: Option<&InstallPlan>, out: Out<'_, usize>) -> Status {
    output(out, || Ok(plan.ok_or(Error::Invalid)?.chain_steps().len()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_install_chain_step(
    plan: Option<&InstallPlan>,
    i: usize,
    out: Out<'_, ChainStep>,
) -> Status {
    output(out, || {
        let steps = plan.ok_or(Error::Invalid)?.chain_steps();
        let &(a, b, p) = steps.get(i).ok_or(Error::Invalid)?;
        let blob = |(bytes, size)| Blob {
            root: Hash { bytes },
            size,
        };
        Ok(ChainStep {
            from: blob(a),
            to: blob(b),
            patch: blob(p),
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn kn_profile_dropped(p: Option<&StartupProfile>, out: Out<'_, u64>) -> Status {
    output(out, || Ok(p.ok_or(Error::Invalid)?.dropped()))
}
