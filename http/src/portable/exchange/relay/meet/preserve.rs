// SPDX-License-Identifier: AGPL-3.0-or-later
//! Voluntary replication. Remote inventories and reservations are only hints.
use super::*;

#[derive(Clone, Copy, Debug)]
pub struct Preservation {
    /// Desired distinct holders, including the local participant.
    pub replicas: u8,
    /// Packed slot bytes plus the object's proof table. Never evict on shrink.
    pub storage_bytes: u64,
    /// Content bytes per encounter. Control and proofs use the KNX2 file quota.
    pub download_bytes: u64,
    pub upload_bytes: u64,
}

#[derive(Default, Debug)]
pub struct Health {
    /// Local verified availability plus current remote claims, once per id.
    pub copies: Vec<u8>,
    /// Number of groups with no known source.
    pub unavailable: u64,
    /// Groups with a known source and fewer copies than requested.
    pub under_replicated: u64,
    /// Sum of deficits, including unavailable groups.
    pub missing_copies: u64,
    pub storage_bytes: u64,
    /// Prior requests still awaiting a reply at planning time.
    pub pending_bytes: u64,
    pub requested_bytes: u64,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Reservations {
    index: u32,
    until: i64,
    groups: Vec<u32>,
}

struct Space {
    bytes: u64,
    slots: u64,
    traffic: u64,
}
impl Space {
    fn new(a: &Assembly, p: Preservation) -> Result<(Self, u64)> {
        let (j, _) = a.packed.as_ref().ok_or(Error::Invalid)?;
        let (used, slots) = j.packed_usage()?;
        let used = used + kitsunebi_core::tree::outboard_len(a.size);
        Ok((
            Self {
                bytes: p.storage_bytes.saturating_sub(used),
                slots,
                traffic: p.download_bytes,
            },
            used,
        ))
    }
    fn cost(a: &Assembly, i: u32) -> Result<(u64, u64)> {
        let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
        let at = u64::from(i) * G;
        if at >= a.size {
            return Err(Error::Invalid);
        }
        Ok((j.group_cost(*t, at)?, G.min(a.size - at)))
    }
    fn take(&mut self, cost: u64, len: u64, reserve: bool) -> bool {
        let slots = u64::from(cost != 0);
        let fits = cost <= self.bytes && slots <= self.slots && len <= self.traffic;
        if fits || reserve {
            self.bytes = self.bytes.saturating_sub(cost);
            self.slots = self.slots.saturating_sub(slots);
            self.traffic = self.traffic.saturating_sub(len);
        }
        fits
    }
}

fn selected(bits: &[u64], i: usize) -> bool {
    bits.get(i / 64).is_some_and(|b| b & (1 << (i % 64)) != 0)
}

impl Preservation {
    pub(in crate::portable::exchange::relay) fn admit(
        &mut self,
        a: &Assembly,
        groups: &[u32],
        flight: &Flight,
        assigned: Option<&[u64]>,
    ) -> Result<()> {
        let (mut space, _) = Space::new(a, *self)?;
        for &i in groups {
            if assigned.is_some_and(|b| !selected(b, i as usize))
                || flight.groups.binary_search(&i).is_err()
            {
                return Err(Error::Stale);
            }
            let (cost, len) = Space::cost(a, i)?;
            if !space.take(cost, len, false) {
                return Err(Error::Limit);
            }
        }
        self.download_bytes = space.traffic;
        Ok(())
    }
}

impl Card {
    fn holds(&self, root: &str, index: u32, count: usize, i: usize) -> bool {
        self.has(root, index as usize)
            || self.fragments.as_ref().is_some_and(|(k, b)| {
                *k == index && b.len() == count.div_ceil(8) && b[i / 8] & (1 << (i % 8)) != 0
            })
    }
    pub(super) fn reserve(&mut self, j: &Journal, index: u32, now: i64) {
        let mut groups = BTreeSet::new();
        let mut until = self.until;
        for f in j
            .flights
            .values()
            .filter(|f| f.index == index && f.retry > now)
        {
            until = until.min(f.retry);
            groups.extend(f.groups.iter().copied().take(MAX_REQUESTS - groups.len()));
        }
        self.reserved = (!groups.is_empty()).then(|| Reservations {
            index,
            until,
            groups: groups.into_iter().collect(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan(
    a: &Assembly,
    local: &Card,
    neighbors: &BTreeMap<String, Card>,
    j: &Journal,
    policy: Preservation,
    now: i64,
    assigned: Option<&[u64]>,
    cancel: &mut impl FnMut() -> bool,
) -> Result<(Health, BTreeMap<String, Sparse>)> {
    let index = local.fragments.as_ref().ok_or(Error::Invalid)?.0;
    let root = local.root.as_deref().ok_or(Error::Stale)?;
    let count = a.size.div_ceil(G) as usize;
    let (mut space, used) = Space::new(a, policy)?;
    let mut health = Health {
        storage_bytes: used,
        copies: Vec::with_capacity(count),
        ..Default::default()
    };
    let peers: Vec<_> = neighbors
        .iter()
        .filter(|(_, c)| c.root == local.root && c.sequence == local.sequence)
        .collect();
    let mut reserved = vec![0u8; count];
    for (_, card) in &peers {
        if let Some(r) = &card.reserved {
            if r.index == index
                && r.until > now
                && r.until <= card.until
                && sparse::validate(&r.groups, a.size).is_ok()
            {
                for &i in &r.groups {
                    if !card.holds(root, index, count, i as usize) {
                        reserved[i as usize] += 1;
                    }
                }
            }
        }
    }
    let mut active = BTreeSet::new();
    let mut previous = BTreeMap::new();
    for (peer, f) in &j.flights {
        if f.index != index {
            continue;
        }
        for &i in &f.groups {
            if f.retry <= now {
                previous.insert(i, peer);
                continue;
            }
            if !active.insert(i) {
                continue;
            }
            let (cost, len) = Space::cost(a, i)?;
            space.take(cost, len, true);
            health.pending_bytes += len;
        }
    }
    let mut ranks = vec![Vec::<u32>::new(); 34];
    for (i, &waiting) in reserved.iter().enumerate() {
        if i % 1024 == 0 {
            check(cancel)?;
        }
        let own = local.holds(root, index, count, i);
        let n = u8::from(own)
            + peers
                .iter()
                .filter(|(_, c)| c.holds(root, index, count, i))
                .count() as u8;
        health.copies.push(n);
        health.missing_copies += u64::from(policy.replicas.saturating_sub(n));
        if n == 0 {
            health.unavailable += 1;
            continue;
        }
        if n < policy.replicas {
            health.under_replicated += 1;
        }
        let needed = assigned.map_or(n + waiting < policy.replicas, |b| selected(b, i));
        if !own && needed && !active.contains(&(i as u32)) {
            ranks[n as usize].push(i as u32);
        }
    }
    let mut batches = BTreeMap::<String, Sparse>::new();
    if j.tickets.get(&index).is_some_and(|t| t.retry > now) {
        return Ok((health, batches));
    }
    let mut assigned = active.len();
    for group in ranks.into_iter().flatten() {
        if assigned >= MAX_REQUESTS || space.traffic == 0 {
            break;
        }
        check(cancel)?;
        let choice = peers
            .iter()
            .filter(|(id, c)| {
                c.holds(root, index, count, group as usize)
                    && !j.flights.get(*id).is_some_and(|f| f.retry > now)
            })
            .min_by_key(|(id, _)| {
                (
                    previous.get(&group) == Some(id),
                    batches.get(*id).map_or(0, |b| b.groups.len()),
                )
            });
        if let Some((id, _)) = choice {
            let (cost, len) = Space::cost(a, group)?;
            if !space.take(cost, len, false) {
                continue;
            }
            batches
                .entry((*id).clone())
                .or_insert_with(|| Sparse {
                    index,
                    groups: vec![],
                })
                .groups
                .push(group);
            assigned += 1;
        }
    }
    for b in batches.values_mut() {
        b.groups.sort_unstable();
    }
    Ok((health, batches))
}
