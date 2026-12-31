// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    portable::recovery::{
        Lane,
        placement::{self, Archive, Failure, Goal, Placement, Volunteer},
    },
    selection::delivery::Cancellation,
};

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_volunteer_new(
    b: Option<&Blob>,
    parity: Option<&recovery::Lanes>,
    id: *const c_char,
    domain: *const c_char,
    capacity: u64,
    out: Out<'_, *mut Volunteer>,
) -> Status {
    handle(out, || {
        let b = b.ok_or(Error::Invalid)?;
        let parity = parity.ok_or(Error::Invalid)?;
        let lanes: [Lane; 4] = std::array::from_fn(|i| {
            let v = &parity.lanes[i];
            Lane {
                index: i as u8,
                root: v.root.bytes,
                size: v.size,
            }
        });
        Archive::new(b.root.bytes, b.size, &lanes)?.volunteer(
            unsafe { string(id)? },
            unsafe { string(domain)? },
            capacity,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_volunteer_observe(
    v: Option<&mut Volunteer>,
    a: Option<&Job>,
    stop: Option<&Cancellation>,
) -> Status {
    run(|| {
        v.ok_or(Error::Invalid)?
            .observe(a.ok_or(Error::Invalid)?.get()?, || {
                stop.is_some_and(Cancellation::cancelled)
            })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_volunteer_snapshot(
    v: Option<&Volunteer>,
    round: u64,
    dst: *mut u8,
    cap: usize,
    len: Out<'_, usize>,
) -> Status {
    run(|| {
        let len = len.ok_or(Error::Invalid)?;
        if dst.is_null() && cap != 0 {
            return Err(Error::Invalid);
        }
        let data = v.ok_or(Error::Invalid)?.snapshot(round)?;
        len.write(data.len());
        if !dst.is_null() {
            if cap < data.len() {
                return Err(Error::Limit);
            }
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_volunteer_import(
    v: Option<&mut Volunteer>,
    round: u64,
    data: *const u8,
    len: usize,
) -> Status {
    run(|| {
        if data.is_null() {
            return Err(Error::Invalid);
        }
        if len > 2 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        v.ok_or(Error::Invalid)?
            .import_snapshot(round, unsafe { std::slice::from_raw_parts(data, len) })
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_placement_plan(
    members: *const *const Volunteer,
    n: usize,
    participants: u8,
    domains: u8,
    stop: Option<&Cancellation>,
    out: Out<'_, *mut Placement>,
) -> Status {
    handle(out, || {
        if members.is_null() || !(1..=100).contains(&n) {
            return Err(Error::Invalid);
        }
        let mut list = Vec::with_capacity(n);
        for p in unsafe { std::slice::from_raw_parts(members, n) } {
            if stop.is_some_and(Cancellation::cancelled) {
                return Err(Error::Cancelled);
            }
            list.push(unsafe { p.as_ref() }.ok_or(Error::Invalid)?.clone());
        }
        placement::plan(
            list,
            Goal {
                participants,
                domains,
            },
            || stop.is_some_and(Cancellation::cancelled),
        )
    })
}
#[repr(C)]
struct Summary {
    bytes: u64,
    count: usize,
}
#[unsafe(no_mangle)]
extern "C" fn kn_placement_summary(p: Option<&Placement>, out: Out<'_, Summary>) -> Status {
    output(out, || {
        let p = p.ok_or(Error::Invalid)?;
        Ok(Summary {
            bytes: p.additional_bytes,
            count: p.assignments.len(),
        })
    })
}
#[repr(C)]
pub(super) struct Loss<const N: usize = 33> {
    stripe: u64,
    n: usize,
    names: [[u8; 129]; N],
}
#[unsafe(no_mangle)]
extern "C" fn kn_placement_loss(
    p: Option<&Placement>,
    projected: u32,
    domains: u32,
    out: Out<'_, Loss>,
) -> Status {
    output(out, || risk(p, projected, domains))
}
#[unsafe(no_mangle)]
extern "C" fn kn_placement_loss_wide(
    p: Option<&Placement>,
    projected: u32,
    domains: u32,
    out: Out<'_, Loss<100>>,
) -> Status {
    output(out, || risk(p, projected, domains))
}
fn risk<const N: usize>(
    p: Option<&Placement>,
    projected: u32,
    domains: u32,
) -> Result<Loss<N>, Error> {
    let p = p.ok_or(Error::Invalid)?;
    let r = match projected {
        0 => &p.observed,
        1 => &p.projected,
        _ => return Err(Error::Invalid),
    };
    let f: &Failure = match domains {
        0 => &r.participants,
        1 => &r.domains,
        _ => return Err(Error::Invalid),
    };
    if f.lost.len() > N {
        return Err(Error::Limit);
    }
    Ok(loss(f))
}
pub(super) fn loss<const N: usize>(f: &Failure) -> Loss<N> {
    let mut loss = Loss {
        stripe: f.stripe,
        n: f.lost.len(),
        names: [[0; 129]; N],
    };
    for (dst, s) in loss.names.iter_mut().zip(&f.lost) {
        dst[..s.len()].copy_from_slice(s.as_bytes());
    }
    loss
}
#[repr(C)]
struct Assignment {
    id: [u8; 33],
    bytes: u64,
    objects: [u64; 5],
}
#[unsafe(no_mangle)]
extern "C" fn kn_placement_assignment(
    p: Option<&Placement>,
    i: usize,
    out: Out<'_, Assignment>,
) -> Status {
    output(out, || {
        let a = p
            .ok_or(Error::Invalid)?
            .assignments
            .get(i)
            .ok_or(Error::Invalid)?;
        let mut id = [0; 33];
        id[..a.participant().len()].copy_from_slice(a.participant().as_bytes());
        Ok(Assignment {
            id,
            bytes: a.storage_bytes(),
            objects: std::array::from_fn(|k| a.object_bytes(k).unwrap_or_default()),
        })
    })
}
type Visit = extern "C" fn(*mut c_void, u64) -> i32;
#[unsafe(no_mangle)]
extern "C" fn kn_placement_groups(
    p: Option<&Placement>,
    i: usize,
    k: usize,
    cb: Option<Visit>,
    ctx: *mut c_void,
) -> Status {
    run(|| {
        let a = p
            .ok_or(Error::Invalid)?
            .assignments
            .get(i)
            .ok_or(Error::Invalid)?;
        let f = cb.ok_or(Error::Invalid)?;
        if k >= 5 {
            return Err(Error::Invalid);
        }
        for g in a.groups(k) {
            if f(ctx, g) == 0 {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    })
}
release!(kn_volunteer_free, Volunteer);
release!(kn_placement_free, Placement);

#[unsafe(no_mangle)]
extern "C" fn kn_placement_object(
    p: Option<&Placement>,
    index: usize,
    slot: usize,
    out: Out<'_, Blob>,
) -> Status {
    output(out, || {
        let &(bytes, size) = p
            .and_then(|p| p.assignments.get(index))
            .and_then(|a| a.archive().objects().get(slot))
            .ok_or(Error::Invalid)?;
        Ok(Blob {
            root: Hash { bytes },
            size,
        })
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_placement_meets(
    p: Option<&Placement>,
    projected: u32,
    participants: u8,
    domains: u8,
    out: Out<'_, u32>,
) -> Status {
    output(out, || {
        let p = p.ok_or(Error::Invalid)?;
        let risk = match projected {
            0 => &p.observed,
            1 => &p.projected,
            _ => return Err(Error::Invalid),
        };
        Ok(risk
            .meets(Goal {
                participants,
                domains,
            })
            .into())
    })
}
