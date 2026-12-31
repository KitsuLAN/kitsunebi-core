// SPDX-License-Identifier: AGPL-3.0-or-later
//! Plan and audit a pinned object and its four KNE1 lanes. Each participant
//! belongs to one application-defined failure domain. No network discovery.
#![doc = include_str!("../../../PLACEMENT.md")]
use super::*;
pub mod distributed;
pub mod maintenance;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

type Identity = ([u8; 32], u64);
// One bit per participant or distinct failure domain. Ballots use seven bits.
const MAX_MEMBERS: usize = 100;
const _: () = assert!(MAX_MEMBERS <= u128::BITS as usize && MAX_MEMBERS <= 127);
const OBJECTS: usize = PARITY + 1;

/// Slot zero is the original object. Slots 1..=4 are KNE1 lanes 0..=3.
/// The caller pins the mapping from the publisher's write_recovery output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Archive([Identity; OBJECTS]);

#[derive(Clone, Copy, Debug)]
pub struct Goal {
    pub participants: u8,
    pub domains: u8,
}

/// Smallest simultaneous loss that leaves a stripe unrecoverable.
/// An empty list means the stripe already has fewer than ten symbols.
#[derive(Debug, Clone)]
pub struct Failure {
    pub stripe: u64,
    pub lost: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Risk {
    pub participants: Failure,
    pub domains: Failure,
}

impl Risk {
    pub fn meets(&self, goal: Goal) -> bool {
        self.participants.lost.len() > goal.participants as usize
            && self.domains.lost.len() > goal.domains as usize
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    bits: Vec<u64>,
    storage: u64,
}
impl Coverage {
    fn has(&self, g: u64) -> bool {
        self.bits
            .get((g / 64) as usize)
            .is_some_and(|b| b & (1 << (g % 64)) != 0)
    }
    fn mark(&mut self, g: u64) {
        self.bits
            .resize(self.bits.len().max((g / 64 + 1) as usize), 0);
        self.bits[(g / 64) as usize] |= 1 << (g % 64);
    }
}

#[derive(Clone)]
pub struct Volunteer {
    archive: Archive,
    id: String,
    domain: String,
    capacity: u64,
    coverage: [Coverage; OBJECTS],
}

impl Archive {
    pub fn new(root: [u8; 32], size: u64, lanes: &[Lane]) -> Result<Self> {
        if size == 0 || lanes.len() != PARITY {
            return Err(Error::Invalid);
        }
        if tree::outboard_len(size) > 64 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let len = encoded_bytes(size)? / PARITY as u64;
        let mut ids = [(root, size); OBJECTS];
        let mut unique = BTreeSet::from([root]);
        for l in lanes {
            let k = l.index as usize + 1;
            if k >= OBJECTS || ids[k].0 != root || !unique.insert(l.root) || l.size != len {
                return Err(Error::Invalid);
            }
            ids[k] = (l.root, len);
        }
        Ok(Self(ids))
    }

    pub fn objects(&self) -> &[Identity; OBJECTS] {
        &self.0
    }

    pub fn volunteer(&self, id: &str, domain: &str, storage_bytes: u64) -> Result<Volunteer> {
        if id.is_empty()
            || id.len() > 32
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            || domain.trim().is_empty()
            || domain.len() > 128
        {
            return Err(Error::Invalid);
        }
        Ok(Volunteer {
            archive: *self,
            id: id.into(),
            domain: domain.into(),
            capacity: storage_bytes,
            coverage: Default::default(),
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    round: u64,
    id: String,
    objects: [Identity; OBJECTS],
    coverage: [Coverage; OBJECTS],
}

impl Volunteer {
    /// Public availability data only. Transport must authenticate the sender.
    pub fn snapshot(&self, round: u64) -> Result<Vec<u8>> {
        serde_json::to_vec(&Snapshot {
            version: 1,
            round,
            id: self.id.clone(),
            objects: self.archive.0,
            coverage: self.coverage.clone(),
        })
        .map_err(|_| Error::Invalid)
    }

    /// The caller sets member identity, domain, quota and a fresh round.
    /// Snapshot hints cannot authorize transfers or certify physical storage.
    pub fn import_snapshot(&mut self, round: u64, bytes: &[u8]) -> Result<()> {
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let s: Snapshot = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if s.version != 1 || s.id != self.id || s.objects != self.archive.0 || s.round != round {
            return Err(Error::Stale);
        }
        for (state, &(_, size)) in s.coverage.iter().zip(&self.archive.0) {
            let groups = size.div_ceil(G);
            if state.bits.len() as u64 > groups.div_ceil(64) || state.storage > 1 << 40 {
                return Err(Error::Invalid);
            }
            let mut min = 0;
            for (word, &mask) in state.bits.iter().enumerate() {
                let mut pending = mask;
                while pending != 0 {
                    let i = word as u64 * 64 + u64::from(pending.trailing_zeros());
                    if i >= groups {
                        return Err(Error::Invalid);
                    }
                    min += Journal::packed_stride(G.min(size - i * G));
                    pending &= pending - 1;
                }
            }
            if (min != 0 || state.storage != 0) && state.storage < min + tree::outboard_len(size) {
                return Err(Error::Invalid);
            }
        }
        self.coverage = s.coverage;
        Ok(())
    }

    /// Replace the snapshot for one object. Keep a separate packed journal
    /// per participant and object. Failed scans never install partial results.
    pub fn observe(&mut self, a: &Assembly, mut cancel: impl FnMut() -> bool) -> Result<()> {
        let k = self
            .archive
            .0
            .iter()
            .position(|&id| id == (a.root, a.size))
            .ok_or(Error::Stale)?;
        let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
        if a.proofs.is_none() {
            return Err(Error::Invalid);
        }
        let mut state = Coverage {
            storage: j.packed_usage()?.0 + tree::outboard_len(a.size),
            ..Default::default()
        };
        for i in 0..a.size.div_ceil(G) {
            if cancel() {
                return Err(Error::Cancelled);
            }
            if a.fragment(i as u32)?.is_some() {
                state.mark(i);
            }
        }
        if k > 0 {
            let at = a.size / G * G;
            if state.has(at / G)
                && !j.read_group(*t, at)?.ends_with(&footer(
                    self.archive.0[0].0,
                    self.archive.0[0].1,
                    k - 1,
                ))
            {
                return Err(Error::Integrity);
            }
        }
        self.coverage[k] = state;
        Ok(())
    }

    fn used(&self) -> u64 {
        self.coverage.iter().map(|c| c.storage).sum()
    }
    fn cost(&self, k: usize, groups: &[u64]) -> u64 {
        let obj = &self.coverage[k];
        let n = self.archive.0[k].1;
        let table = if obj.storage == 0 {
            tree::outboard_len(n)
        } else {
            0
        };
        table
            + groups
                .iter()
                .filter(|&&g| !obj.has(g))
                .map(|&g| Journal::packed_stride(G.min(n - g * G)))
                .sum::<u64>()
    }
}

#[derive(Clone)]
pub struct Assignment(Volunteer);
impl Assignment {
    pub fn participant(&self) -> &str {
        &self.0.id
    }
    pub fn archive(&self) -> &Archive {
        &self.0.archive
    }
    pub fn storage_bytes(&self) -> u64 {
        self.0.used()
    }
    pub fn object_bytes(&self, k: usize) -> Option<u64> {
        self.0.coverage.get(k).map(|c| c.storage)
    }
    pub fn groups(&self, k: usize) -> impl Iterator<Item = u64> + '_ {
        self.0
            .coverage
            .get(k)
            .into_iter()
            .flat_map(|c| (0..c.bits.len() as u64 * 64).filter(move |&g| c.has(g)))
    }
    pub(crate) fn mask(&self, k: usize) -> &[u64] {
        &self.0.coverage[k].bits
    }
}

#[derive(Clone)]
pub struct Placement {
    pub observed: Risk,
    pub projected: Risk,
    pub additional_bytes: u64,
    pub assignments: Vec<Assignment>,
}

// A stripe is lost when five of its real symbols disappear. Absent symbols
// start with mask zero. Shortened data positions are known constants, so
// never include them in the five. Find the smallest union of five masks.
fn cut(masks: &[u128]) -> u128 {
    fn visit(rest: &[u128], need: usize, union: u128, best: &mut u128) {
        if union.count_ones() >= best.count_ones() {
            return;
        }
        if need == 0 {
            *best = union;
            return;
        }
        for i in 0..=rest.len() - need {
            visit(&rest[i + 1..], need - 1, union | rest[i], best);
        }
    }
    let mut sorted = [0u128; DATA + PARITY];
    let row = &mut sorted[..masks.len()];
    row.copy_from_slice(masks);
    row.sort_unstable_by_key(|m| m.count_ones());
    let mut best = row[..5].iter().fold(0, |v, m| v | m);
    let mut seen = 0;
    if best != 0
        && row.iter().any(|&m| {
            let duplicate = seen & m != 0;
            seen |= m;
            duplicate
        })
    {
        visit(row, 5, 0, &mut best);
    }
    best
}

struct Stripe {
    pieces: Vec<(usize, Vec<u64>)>,
    owners: Vec<u128>,
    domains: Vec<u128>,
}

impl Stripe {
    fn new(index: u64, members: &[Volunteer], domain_bits: &[u128]) -> Self {
        let size = members[0].archive.0[0].1;
        let first = index * DATA as u64;
        let end = (first + DATA as u64).min(size.div_ceil(G));
        let base = size.div_ceil(STRIPE);
        let mut pieces: Vec<_> = (first..end).map(|g| (0, vec![g])).collect();
        let mut lane = vec![index, base + tree::outboard_len(size) / G];
        for g in first..end {
            lane.extend(
                proof_offsets(size, g * G)
                    .into_iter()
                    .map(|pos| base + pos / G),
            );
        }
        lane.sort_unstable();
        lane.dedup();
        for k in 1..OBJECTS {
            pieces.push((k, lane.clone()));
        }
        let mut s = Self {
            owners: vec![0; pieces.len()],
            domains: vec![0; pieces.len()],
            pieces,
        };
        for (i, (k, groups)) in s.pieces.iter().enumerate() {
            for (p, v) in members.iter().enumerate() {
                if groups.iter().all(|&g| v.coverage[*k].has(g)) {
                    s.owners[i] |= 1 << p;
                    s.domains[i] |= domain_bits[p];
                }
            }
        }
        s
    }
}

#[derive(Default)]
struct Weakest(Option<(u64, u128)>);
impl Weakest {
    fn update(&mut self, stripe: u64, failed: u128) {
        if self
            .0
            .is_none_or(|(_, old)| old.count_ones() > failed.count_ones())
        {
            self.0 = Some((stripe, failed));
        }
    }
    fn finish(self, ids: &[String]) -> Failure {
        let (stripe, mask) = self.0.expect("nonempty archive");
        Failure {
            stripe,
            lost: ids
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, id)| id.clone())
                .collect(),
        }
    }
}

/// Greedy placement, exact loss assessment of the counted symbols. No deletion.
/// Pass fresh snapshots on every replan. A projected result is not a receipt.
pub fn plan(
    members: Vec<Volunteer>,
    goal: Goal,
    cancel: impl FnMut() -> bool,
) -> Result<Placement> {
    plan_inner(members, goal, false, cancel)
}

fn plan_inner(
    mut members: Vec<Volunteer>,
    goal: Goal,
    copies_only: bool,
    mut cancel: impl FnMut() -> bool,
) -> Result<Placement> {
    if members.is_empty()
        || members.len() > MAX_MEMBERS
        || goal.participants as usize >= MAX_MEMBERS
        || goal.domains as usize >= MAX_MEMBERS
    {
        return Err(Error::Invalid);
    }
    members.sort_by(|x, y| x.id.cmp(&y.id));
    let archive = members[0].archive;
    if members.windows(2).any(|p| p[0].id == p[1].id)
        || members.iter().any(|m| m.archive != archive)
    {
        return Err(Error::Invalid);
    }
    let ids: Vec<_> = members.iter().map(|m| m.id.clone()).collect();
    let domains: Vec<_> = members
        .iter()
        .map(|m| m.domain.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let bits: Vec<_> = members
        .iter()
        .map(|m| 1u128 << domains.binary_search(&m.domain).unwrap())
        .collect();
    let original = members.clone();
    let mut before = Weakest::default();
    let mut before_domains = Weakest::default();
    let mut after = Weakest::default();
    let mut after_domains = Weakest::default();
    let mut additional_bytes = 0;
    for stripe in 0..archive.0[0].1.div_ceil(STRIPE) {
        if cancel() {
            return Err(Error::Cancelled);
        }
        let start = Stripe::new(stripe, &original, &bits);
        before.update(stripe, cut(&start.owners));
        before_domains.update(stripe, cut(&start.domains));
        let mut s = Stripe::new(stripe, &members, &bits);
        // Add a placement outside a fatal set. Prefer previously absent
        // symbols, then spread symbols of this stripe across failure domains.
        loop {
            let peers = cut(&s.owners);
            let carriers = cut(&s.domains);

            if cancel() {
                return Err(Error::Cancelled);
            }
            let mut best = None;
            // A shared disk can make the domain goal impossible while the
            // independent participant goal is still reachable.
            for (domain_failure, loss, threshold, masks) in [
                (true, carriers, goal.domains, &s.domains),
                (false, peers, goal.participants, &s.owners),
            ] {
                if loss.count_ones() > u32::from(threshold) {
                    continue;
                }
                for (p, v) in members.iter().enumerate() {
                    let owner = 1u128 << p;
                    let bit = if domain_failure { bits[p] } else { owner };
                    if loss & bit != 0 {
                        continue;
                    }
                    let occupied = s.domains.iter().filter(|&&m| m & bits[p] != 0).count();
                    let personal = s.owners.iter().filter(|&&m| m & owner != 0).count();
                    let free = v.capacity.saturating_sub(v.used());
                    for (i, (k, groups)) in s.pieces.iter().enumerate() {
                        // Without a decoder, only assign symbols a live keeper already has.
                        if masks[i] & !loss != 0 || (copies_only && start.owners[i] == 0) {
                            continue;
                        }
                        let cost = v.cost(*k, groups);
                        if cost > free {
                            continue;
                        }
                        let rank = (
                            s.owners[i].count_ones(),
                            occupied,
                            personal,
                            cost,
                            v.used(),
                            i,
                            p,
                        );
                        if best.is_none_or(|old| rank < old) {
                            best = Some(rank);
                        }
                    }
                }
                if best.is_some() {
                    break;
                }
            }
            let Some((_, _, _, cost, _, i, p)) = best else {
                break;
            };
            let (k, groups) = &s.pieces[i];
            let obj = &mut members[p].coverage[*k];
            for &g in groups {
                obj.mark(g);
            }
            obj.storage += cost;
            additional_bytes += cost;
            s.owners[i] |= 1 << p;
            s.domains[i] |= bits[p];
        }
    }
    // A later stripe can have supplied a shared metadata group.
    for stripe in 0..archive.0[0].1.div_ceil(STRIPE) {
        if cancel() {
            return Err(Error::Cancelled);
        }
        let s = Stripe::new(stripe, &members, &bits);
        after.update(stripe, cut(&s.owners));
        after_domains.update(stripe, cut(&s.domains));
    }
    Ok(Placement {
        observed: Risk {
            participants: before.finish(&ids),
            domains: before_domains.finish(&domains),
        },
        projected: Risk {
            participants: after.finish(&ids),
            domains: after_domains.finish(&domains),
        },
        additional_bytes,
        assignments: members.into_iter().map(Assignment).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn set(n: u64) -> Archive {
        let len = encoded_bytes(n).unwrap() / 4;
        let lanes: Vec<_> = (0..4)
            .map(|i| Lane {
                index: i,
                root: [i + 2; 32],
                size: len,
            })
            .collect();
        Archive::new([1; 32], n, &lanes).unwrap()
    }
    #[test]
    fn wide_placement_cuts_include_high_participants_and_domains() {
        let archive = set(G);
        let mut members = Vec::new();
        for i in 0..=100 {
            let id = format!("k{i:03}");
            let mut member = archive.volunteer(&id, &id, 1 << 20).unwrap();
            member.coverage[0].mark(0);
            members.push(member);
        }
        let goal = Goal {
            participants: 99,
            domains: 99,
        };
        assert!(matches!(
            plan(members.clone(), goal, || false),
            Err(Error::Invalid)
        ));
        members.pop();
        let p = plan(members, goal, || false).unwrap();
        assert!(p.observed.meets(goal));
        assert_eq!(p.observed.participants.lost.len(), 100);
        assert_eq!(p.observed.domains.lost[99], "k099");
    }

    #[test]
    fn placement_cuts_match_exhaustive_loss_sets() {
        let mut seed = 69u64;
        for count in 5..=14 {
            for _ in 0..100 {
                let masks: Vec<_> = (0..count)
                    .map(|_| {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        u128::from((seed >> 32) & 127)
                    })
                    .collect();
                let witness = cut(&masks);
                let fatal = |loss: u128| masks.iter().filter(|&&m| m & !loss == 0).count() >= 5;
                assert!(fatal(witness));
                assert_eq!(
                    witness.count_ones(),
                    (0u128..128)
                        .filter(|&loss| fatal(loss))
                        .map(u128::count_ones)
                        .min()
                        .unwrap()
                );
            }
        }
    }
    #[test]
    fn placement_shared_disk_short_tail_and_limits() {
        let archive = set(10 * G + 731);
        let participants = |capacity| {
            (0..13)
                .map(|i| {
                    archive
                        .volunteer(&format!("v{i:02}"), "shared", capacity)
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let goal = Goal {
            participants: 3,
            domains: 0,
        };
        let p = plan(
            participants(200000),
            Goal {
                participants: 3,
                domains: 1,
            },
            || false,
        )
        .unwrap();
        assert!(p.projected.meets(goal));
        assert_eq!(p.projected.domains.lost, ["shared"]);
        assert!(!p.projected.meets(Goal {
            participants: 3,
            domains: 1
        }));
        assert_eq!(p.observed.participants.lost.len(), 0);
        let tiny = plan(participants(1), goal, || false).unwrap();
        assert_eq!(tiny.additional_bytes, 0);
        assert!(tiny.projected.participants.lost.is_empty());
        assert!(matches!(
            plan(participants(1), goal, || true),
            Err(Error::Cancelled)
        ));
        let v = archive.volunteer("a", "disk", 1).unwrap();
        assert!(matches!(
            plan(vec![v.clone(), v], goal, || false),
            Err(Error::Invalid)
        ));
    }
}
