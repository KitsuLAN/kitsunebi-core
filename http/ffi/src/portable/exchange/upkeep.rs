// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::portable::placement::{Loss, loss};
use kitsunebi_http::portable::recovery::placement::{
    Goal, Placement, Volunteer,
    distributed::{Campaign, Work},
    maintenance::{self, Budget, Keeper},
};

struct Sites(Vec<Keeper>);
impl Sites {
    fn site(&self, i: usize) -> Result<&Keeper, Error> {
        self.0.get(i).ok_or(Error::Invalid)
    }
    fn site_mut(&mut self, i: usize) -> Result<&mut Keeper, Error> {
        self.0.get_mut(i).ok_or(Error::Invalid)
    }
}
unsafe fn roster(p: *const *const Volunteer, n: usize) -> Result<Vec<Volunteer>, Error> {
    if n > 100 {
        return Err(Error::Limit);
    }
    unsafe { array(p, n)? }
        .iter()
        .map(|p| unsafe { p.as_ref() }.cloned().ok_or(Error::Invalid))
        .collect()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_keepers_new(
    p: *const *const Volunteer,
    n: usize,
    out: Out<'_, *mut Sites>,
) -> Status {
    handle(out, || {
        if n == 0 {
            return Err(Error::Invalid);
        }
        let list = unsafe { roster(p, n)? }
            .into_iter()
            .map(Keeper::new)
            .collect::<Vec<_>>();
        for (i, k) in list.iter().enumerate() {
            if list[..i].iter().any(|other| other.id() == k.id()) {
                return Err(Error::Invalid);
            }
        }
        Ok(Sites(list))
    })
}
release!(kn_keepers_free, Sites);
#[repr(C)]
struct Info {
    id: [u8; 33],
    packed: u64,
    mask: u32,
}
fn name(id: &str) -> [u8; 33] {
    let mut s = [0; 33];
    s[..id.len()].copy_from_slice(id.as_bytes());
    s
}
#[unsafe(no_mangle)]
extern "C" fn kn_keeper_info(s: Option<&Sites>, i: usize, out: Out<'_, Info>) -> Status {
    output(out, || {
        let k = s.ok_or(Error::Invalid)?.site(i)?;
        Ok(Info {
            id: name(k.id()),
            packed: k.packed_bytes()?,
            mask: (0..5).fold(0, |mask, j| mask | ((k.assembly(j).is_some() as u32) << j)),
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_keeper_attach(
    s: Option<&mut Sites>,
    i: usize,
    a: Option<&mut Job>,
    out: Out<'_, usize>,
) -> Status {
    output(out, || {
        s.ok_or(Error::Invalid)?
            .site_mut(i)?
            .attach_from(&mut a.ok_or(Error::Invalid)?.0)
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_keeper_detach(
    s: Option<&mut Sites>,
    i: usize,
    k: usize,
    out: Out<'_, *mut Job>,
) -> Status {
    handle(out, || {
        Ok(Job(Some(
            s.ok_or(Error::Invalid)?
                .site_mut(i)?
                .detach(k)
                .ok_or(Error::Invalid)?,
        )))
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_keeper_report(
    s: Option<&Sites>,
    i: usize,
    k: usize,
    out: Out<'_, Stats>,
) -> Status {
    output(out, || {
        Ok(s.ok_or(Error::Invalid)?
            .site(i)?
            .assembly(k)
            .ok_or(Error::Invalid)?
            .report()
            .into())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_keeper_seed(
    s: Option<&mut Sites>,
    i: usize,
    k: usize,
    file: *const c_char,
    stop: Option<&Cancellation>,
    out: Out<'_, u64>,
) -> Status {
    output(out, || {
        if stop.is_some_and(Cancellation::cancelled) {
            return Err(Error::Cancelled);
        }
        s.ok_or(Error::Invalid)?
            .site_mut(i)?
            .seed_file(k, unsafe { path(file)? }, cancelled(stop))
    })
}
#[repr(C)]
struct Limits {
    bytes: u64,
    stripes: u64,
}
impl From<Limits> for Budget {
    fn from(l: Limits) -> Self {
        Self {
            write_bytes: l.bytes,
            stripes: l.stripes,
        }
    }
}
type Open = extern "C" fn(*mut c_void, Text, usize) -> *mut Job;
// The callback transfers the entire fresh handle. Never borrow another keeper's slot.
fn opener(
    cb: Option<Open>,
    ctx: *mut c_void,
) -> impl FnMut(&str, usize) -> Result<Assembly, Error> {
    move |id, k| {
        let raw = cb.ok_or(Error::Invalid)?(
            ctx,
            Text {
                data: id.as_ptr().cast(),
                len: id.len(),
            },
            k,
        );
        if raw.is_null() {
            return Err(Error::Cancelled);
        }
        unsafe { Box::from_raw(raw) }.0.ok_or(Error::Invalid)
    }
}
#[repr(C)]
struct Round<const N: usize = 33> {
    copied: u64,
    rebuilt: u64,
    stripes: u64,
    limited: u32,
    before: [Loss<N>; 2],
    after: [Loss<N>; 2],
}
#[unsafe(no_mangle)]
extern "C" fn kn_keepers_maintain(
    s: Option<&mut Sites>,
    participants: u8,
    domains: u8,
    budget: Limits,
    cb: Option<Open>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
    out: Out<'_, Round>,
) -> Status {
    maintain_round(
        s,
        Goal {
            participants,
            domains,
        },
        budget,
        cb,
        ctx,
        stop,
        out,
    )
}
#[unsafe(no_mangle)]
extern "C" fn kn_keepers_maintain_wide(
    s: Option<&mut Sites>,
    participants: u8,
    domains: u8,
    budget: Limits,
    cb: Option<Open>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
    out: Out<'_, Round<100>>,
) -> Status {
    maintain_round(
        s,
        Goal {
            participants,
            domains,
        },
        budget,
        cb,
        ctx,
        stop,
        out,
    )
}
fn maintain_round<const N: usize>(
    s: Option<&mut Sites>,
    goal: Goal,
    budget: Limits,
    cb: Option<Open>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
    out: Out<'_, Round<N>>,
) -> Status {
    output(out, || {
        let sites = &mut s.ok_or(Error::Invalid)?.0;
        if sites.len() > N {
            return Err(Error::Limit);
        }
        let r =
            maintenance::maintain(sites, goal, budget.into(), opener(cb, ctx), cancelled(stop))?;
        Ok(Round {
            copied: r.copied_bytes,
            rebuilt: r.rebuilt_bytes,
            stripes: r.stripes,
            limited: r.budget_limited.into(),
            before: [loss(&r.before.participants), loss(&r.before.domains)],
            after: [loss(&r.after.participants), loss(&r.after.domains)],
        })
    })
}
#[repr(C)]
struct Schedule {
    round: u64,
    opens: i64,
    closes: i64,
    expires: i64,
    participants: u8,
    domains: u8,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_campaign_new(
    t: Option<&Schedule>,
    keepers: *const *const Volunteer,
    n: usize,
    helpers: *const *const Volunteer,
    m: usize,
    out: Out<'_, *mut Campaign>,
) -> Status {
    unsafe { make_campaign(t, keepers, n, helpers, m, out, 30) }
}
#[cfg(feature = "swarm-tcp")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_archive_campaign_new(
    t: Option<&Schedule>,
    keepers: *const *const Volunteer,
    n: usize,
    helpers: *const *const Volunteer,
    m: usize,
    out: Out<'_, *mut Campaign>,
) -> Status {
    unsafe { make_campaign(t, keepers, n, helpers, m, out, 3660) }
}
unsafe fn make_campaign(
    t: Option<&Schedule>,
    keepers: *const *const Volunteer,
    n: usize,
    helpers: *const *const Volunteer,
    m: usize,
    out: Out<'_, *mut Campaign>,
    days: i64,
) -> Status {
    handle(out, || {
        let t = t.ok_or(Error::Invalid)?;
        if n == 0
            || n > 100
            || m > 100 - n
            || t.opens < 0
            || t.closes <= t.opens
            || t.expires <= t.closes
            || t.expires - t.opens > days * 86400
            || t.participants > 99
            || t.domains > 99
        {
            return Err(Error::Invalid);
        }
        Ok(Campaign {
            round: t.round,
            opens: t.opens,
            closes: t.closes,
            expires: t.expires,
            goal: Goal {
                participants: t.participants,
                domains: t.domains,
            },
            keepers: unsafe { roster(keepers, n)? },
            helpers: unsafe { roster(helpers, m)? },
        })
    })
}
release!(kn_campaign_free, Campaign);
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_campaign_announce(
    c: Option<&Campaign>,
    r: Option<&Config>,
    dir: *const c_char,
    s: Option<&Sites>,
    i: usize,
    stop: Option<&Cancellation>,
) -> Status {
    run(|| unsafe {
        relay(r, |r| {
            c.ok_or(Error::Invalid)?.announce(
                r,
                path(dir)?,
                s.ok_or(Error::Invalid)?.site(i)?,
                cancelled(stop),
            )
        })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_campaign_seal(
    c: Option<&Campaign>,
    r: Option<&Config>,
    dir: *const c_char,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Work>,
) -> Status {
    handle(out, || unsafe {
        relay(r, |r| {
            c.ok_or(Error::Invalid)?
                .seal(r, path(dir)?, cancelled(stop))
        })
    })
}
release!(kn_work_free, Work);
#[repr(C)]
struct Details<const N: usize = 33> {
    fingerprint: Hash,
    expires: i64,
    copies_only: u32,
    helper: [u8; 33],
    count: usize,
    absent: [[u8; 33]; N],
}
#[unsafe(no_mangle)]
extern "C" fn kn_work_info(w: Option<&Work>, out: Out<'_, Details>) -> Status {
    output(out, || details(w))
}
#[unsafe(no_mangle)]
extern "C" fn kn_work_info_wide(w: Option<&Work>, out: Out<'_, Details<100>>) -> Status {
    output(out, || details(w))
}
fn details<const N: usize>(w: Option<&Work>) -> Result<Details<N>, Error> {
    let w = w.ok_or(Error::Invalid)?;
    if w.absent().len() > N {
        return Err(Error::Limit);
    }
    let mut absent = [[0; 33]; N];
    for (dst, id) in absent.iter_mut().zip(w.absent()) {
        *dst = name(id);
    }
    Ok(Details {
        fingerprint: Hash {
            bytes: w.fingerprint(),
        },
        expires: w.expires(),
        copies_only: w.copies_only().into(),
        helper: w.helper().map_or([0; 33], |a| name(a.participant())),
        count: w.absent().len(),
        absent,
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_work_placement(
    w: Option<&Work>,
    include_helper: u32,
    out: Out<'_, *mut Placement>,
) -> Status {
    handle(out, || {
        let w = w.ok_or(Error::Invalid)?;
        if include_helper > 1 {
            return Err(Error::Invalid);
        }
        let mut p = w.placement().clone();
        if include_helper == 1 {
            p.assignments.extend(w.helper().cloned());
        }
        Ok(p)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_work_meet(
    w: Option<&Work>,
    r: Option<&Config>,
    dir: *const c_char,
    s: Option<&mut Sites>,
    i: usize,
    k: usize,
    p: Option<&Preserve>,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Meeting>,
) -> Status {
    handle(out, || unsafe {
        relay(r, |r| {
            let site = s.ok_or(Error::Invalid)?.site_mut(i)?;
            if site.id() != r.routing.id {
                return Err(Error::Invalid);
            }
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            w.ok_or(Error::Invalid)?.meet(
                r,
                path(dir)?,
                site.assembly_mut(k).ok_or(Error::Invalid)?,
                p.ok_or(Error::Invalid)?.policy()?,
                cancelled(stop),
            )
        })
    })
}
#[repr(C)]
struct Rebuilt {
    pending: u64,
    rebuilt: u64,
    stripes: u64,
    limited: u32,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_work_rebuild(
    w: Option<&Work>,
    r: Option<&Config>,
    dir: *const c_char,
    s: Option<&mut Sites>,
    i: usize,
    budget: Limits,
    cb: Option<Open>,
    ctx: *mut c_void,
    stop: Option<&Cancellation>,
    out: Out<'_, Rebuilt>,
) -> Status {
    output(out, || unsafe {
        relay(r, |r| {
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            let v = w.ok_or(Error::Invalid)?.rebuild(
                r,
                path(dir)?,
                s.ok_or(Error::Invalid)?.site_mut(i)?,
                budget.into(),
                opener(cb, ctx),
                cancelled(stop),
            )?;
            Ok(Rebuilt {
                pending: v.pending_inputs,
                rebuilt: v.rebuilt_bytes,
                stripes: v.stripes,
                limited: v.budget_limited.into(),
            })
        })
    })
}

#[cfg(feature = "swarm-tcp")]
mod swarm;
