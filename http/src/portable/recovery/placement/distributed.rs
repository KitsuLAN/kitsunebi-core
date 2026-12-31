// SPDX-License-Identifier: AGPL-3.0-or-later
//! Intermittent public repair. One trusted rendezvous directory per epoch.
//! Inventories are hints. Only locally authenticated groups enter the decoder.
#![doc = include_str!("../../../../DISTRIBUTED.md")]
use super::maintenance::{self as local, Budget, Keeper};
use super::*;
use crate::portable::exchange::relay::{Meeting, Preservation, Relay};

pub mod gossip;

type Release = (String, u64, [u8; 32]);

/// Each participant has one role. Helpers provide temporary space only.
pub struct Campaign {
    pub round: u64,
    pub opens: i64,
    pub closes: i64,
    pub expires: i64,
    pub goal: Goal,
    pub keepers: Vec<Volunteer>,
    pub helpers: Vec<Volunteer>,
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

// Concurrent sealers must agree byte for byte. Never overwrite another epoch.
fn freeze(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.join(name);
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    match f.persist_noclobber(&path) {
        Ok(_) => Ok(()),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            if read(&path, bytes.len() as u64)? == bytes {
                Ok(())
            } else {
                Err(Error::Stale)
            }
        }
        Err(e) => Err(Error::Io(e.error)),
    }
}

type Roster = (Release, Vec<(bool, Volunteer)>, [u8; 32]);

impl Campaign {
    fn roster(&self, relay: &Relay<'_>, dir: &Path) -> Result<Roster> {
        self.base_roster(relay, dir, false, false)
    }
    fn base_roster(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        replay: bool,
        community: bool,
    ) -> Result<Roster> {
        if (!community && relay.catalog.has_grant())
            || self.opens < 0
            || self.opens >= self.closes
            || self.closes >= self.expires
            || self.expires - self.opens > if community { 3660 * 86400 } else { 30 * 86400 }
            || self.keepers.is_empty()
            || self.keepers.len() + self.helpers.len() > MAX_MEMBERS
            || self.goal.domains as usize >= MAX_MEMBERS
            || self.goal.participants as usize >= MAX_MEMBERS
            || !fs::symlink_metadata(dir)?.is_dir()
        {
            return Err(Error::Invalid);
        }
        let archive = self.keepers[0].archive;
        let release = relay.repair_release(&archive)?;
        let mut members = Vec::new();
        let mut ids = BTreeSet::new();
        for (helper, group) in [(false, &self.keepers), (true, &self.helpers)] {
            for m in group {
                if m.archive != archive || !ids.insert(m.id.as_str()) {
                    return Err(Error::Invalid);
                }
                members.push((helper, archive.volunteer(&m.id, &m.domain, m.capacity)?));
            }
        }
        if !replay && !ids.contains(relay.routing.id.as_str()) {
            return Err(Error::Invalid);
        }
        members.sort_by(|a, b| a.1.id.cmp(&b.1.id));
        let roles: Vec<_> = members
            .iter()
            .map(|(h, m)| (*h, &m.id, &m.domain, m.capacity))
            .collect();
        let bytes = serde_json::to_vec(&(
            "repair-1",
            &release,
            archive.objects(),
            self.round,
            self.opens,
            self.closes,
            self.expires,
            self.goal.participants,
            self.goal.domains,
            roles,
        ))
        .map_err(|_| Error::Invalid)?;
        Ok((release, members, *blake3::hash(&bytes).as_bytes()))
    }

    /// Publish once during [opens, closes). Only this participant's journals are read.
    pub fn announce(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        site: &Keeper,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<()> {
        if !(self.opens..self.closes).contains(&relay.policy.now) {
            return Err(Error::Stale);
        }
        let (_, members, key) = self.roster(relay, dir)?;
        let (helper, mut m) = members
            .into_iter()
            .find(|(_, m)| m.id == relay.routing.id)
            .ok_or(Error::Invalid)?;
        if site.id() != m.id
            || site.member.archive != m.archive
            || site.member.capacity != m.capacity
            || site.member.domain != m.domain
            || (helper && !site.slots.is_empty())
        {
            return Err(Error::Invalid);
        }
        for a in site.slots.values() {
            m.observe(a, &mut cancel)?;
        }
        if cancel() {
            return Err(Error::Cancelled);
        }
        let mut bytes = key.to_vec();
        bytes.extend(m.snapshot(self.round)?);
        freeze(dir, &format!("{}.knv", m.id), &bytes)
    }

    /// Seal a common view after the reporting deadline. A changed set is stale.
    pub fn seal(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Work> {
        if !(self.closes..self.expires).contains(&relay.policy.now) {
            return Err(Error::Stale);
        }
        let (release, members, key) = self.roster(relay, dir)?;
        let mut view = blake3::Hasher::new();
        view.update(&key);
        let mut keepers = Vec::new();
        let mut helpers = Vec::new();
        let mut absent = Vec::new();
        for (helper, mut m) in members {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let bytes = match read(&dir.join(format!("{}.knv", m.id)), 32 + 2 * 1024 * 1024) {
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    absent.push(m.id);
                    continue;
                }
                other => other?,
            };
            let payload = bytes.strip_prefix(&key[..]).ok_or(Error::Stale)?;
            m.import_snapshot(self.round, payload)?;
            view.update(blake3::hash(&bytes).as_bytes());
            if helper {
                m.coverage = Default::default();
                helpers.push(m);
            } else {
                keepers.push(m);
            }
        }
        if absent.contains(&relay.routing.id) || keepers.is_empty() {
            return Err(Error::Stale);
        }
        let work = self.allocate::<false>(release, keepers, helpers, absent, view, cancel)?;
        freeze(dir, "repair.seal", &work.fingerprint)?;
        Ok(work)
    }

    fn allocate<const LIVE: bool>(
        &self,
        release: Release,
        keepers: Vec<Volunteer>,
        helpers: Vec<Volunteer>,
        absent: Vec<String>,
        mut view: blake3::Hasher,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Work> {
        let placement = plan(keepers.clone(), self.goal, &mut cancel)?;

        let mut work = Work {
            release,
            start: self.closes,
            expires: self.expires,
            absent,
            placement,
            copies_only: false,
            helper: None,
            outputs: Default::default(),
            inputs: Default::default(),
            fingerprint: [0; 32],
            local_view: None,
        };
        if !work.placement.observed.participants.lost.is_empty() {
            match work.schedule(&keepers, helpers, &mut cancel) {
                Err(Error::Limit) if LIVE => {
                    // A missing or undersized helper must not stall direct replication.
                    work.copies_only = true;
                    work.placement = plan_inner(keepers, self.goal, true, &mut cancel)?;
                    work.inputs = Default::default();
                    work.outputs = Default::default();
                }
                result => result?,
            }
        }
        if cancel() {
            return Err(Error::Cancelled);
        }
        // Bind the actual assignments too, so different planner versions
        // cannot silently disagree even with identical report files.
        for a in work.placement.assignments.iter().chain(work.helper.iter()) {
            if cancel() {
                return Err(Error::Cancelled);
            }
            view.update(blake3::hash(&a.0.snapshot(self.round)?).as_bytes());
        }
        work.fingerprint = *view.finalize().as_bytes();
        Ok(work)
    }
}

#[derive(Default, Debug)]
pub struct Progress {
    pub pending_inputs: u64,
    pub rebuilt_bytes: u64,
    pub stripes: u64,
    pub budget_limited: bool,
}

type Groups = [BTreeSet<u64>; OBJECTS];
pub struct Work {
    release: Release,
    start: i64,
    expires: i64,
    absent: Vec<String>,
    placement: Placement,
    copies_only: bool,
    helper: Option<Assignment>,
    outputs: Groups,
    inputs: Groups,
    fingerprint: [u8; 32],
    local_view: Option<gossip::Guard>,
}

impl Work {
    /// A decoder was required but unavailable. Only live copies can be replicated.
    pub fn copies_only(&self) -> bool {
        self.copies_only
    }

    pub fn expires(&self) -> i64 {
        self.expires
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
    pub fn absent(&self) -> &[String] {
        &self.absent
    }
    pub fn placement(&self) -> &Placement {
        &self.placement
    }
    pub fn helper(&self) -> Option<&Assignment> {
        self.helper.as_ref()
    }
    pub fn assignment(&self, id: &str) -> Option<&Assignment> {
        self.placement
            .assignments
            .iter()
            .chain(self.helper.iter())
            .find(|a| a.participant() == id)
    }

    fn schedule(
        &mut self,
        keepers: &[Volunteer],
        helpers: Vec<Volunteer>,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<()> {
        let size = keepers[0].archive.0[0].1;
        let mut stripes = BTreeSet::new();
        for a in &self.placement.assignments {
            for k in 0..OBJECTS {
                for g in a.groups(k) {
                    if cancel() {
                        return Err(Error::Cancelled);
                    }
                    if !keepers.iter().any(|m| m.coverage[k].has(g)) {
                        self.outputs[k].insert(g);
                        if k == 0 {
                            stripes.insert(g / DATA as u64);
                        }
                    }
                }
            }
        }
        if self.outputs[1..].iter().any(|v| !v.is_empty()) {
            stripes.extend(0..size.div_ceil(STRIPE));
        }
        if stripes.is_empty() {
            return Ok(());
        }
        let bits: Vec<_> = (0..keepers.len()).map(|i| 1u128 << i).collect();
        for index in stripes {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let row = Stripe::new(index, keepers, &bits);
            let mut need = row.pieces.len() - PARITY;
            for ((k, groups), owners) in row.pieces.into_iter().zip(row.owners) {
                if owners != 0 {
                    self.inputs[k].extend(groups);
                    need -= 1;
                    if need == 0 {
                        break;
                    }
                }
            }
            if need != 0 {
                return Err(Error::Integrity);
            }
        }
        // The temporary inputs and outputs are identical for every candidate.
        // Price them once, then choose the first eligible helper in ID order.
        if let Some(mut helper) = helpers.first().cloned() {
            for k in 0..OBJECTS {
                let groups: Vec<_> = self.inputs[k].union(&self.outputs[k]).copied().collect();
                if groups.is_empty() {
                    continue;
                }
                helper.coverage[k].storage = helper.cost(k, &groups);
                for g in groups {
                    helper.coverage[k].mark(g);
                }
            }
            let required = helper.used();
            if let Some(mut elected) = helpers.into_iter().find(|h| h.capacity >= required) {
                elected.coverage = helper.coverage;
                self.helper = Some(Assignment(elected));
                return Ok(());
            }
        }
        Err(Error::Limit)
    }

    fn check(&self, relay: &Relay<'_>, dir: &Path) -> Result<()> {
        if !(self.start..self.expires).contains(&relay.policy.now)
            || !fs::symlink_metadata(dir)?.is_dir()
            || match &self.local_view {
                Some(guard) => !guard.current(&relay.routing.id)?,
                None => read(&dir.join("repair.seal"), 32)? != self.fingerprint,
            }
            || relay.repair_release(self.placement.assignments[0].archive())? != self.release
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// One KNX2 encounter per slot. Supply independent routing spools per slot.
    pub fn meet(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        a: &mut Assembly,
        policy: Preservation,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if self
            .local_view
            .as_ref()
            .is_some_and(|guard| guard.restricted)
        {
            return Err(Error::Invalid);
        }
        self.meet_inner(relay, dir, a, policy, cancel)
    }

    fn meet_inner(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        a: &mut Assembly,
        policy: Preservation,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        self.check(relay, dir)?;
        let assignment = self.assignment(&relay.routing.id).ok_or(Error::Invalid)?;
        let k = assignment
            .archive()
            .objects()
            .iter()
            .position(|&id| id == (a.root, a.size))
            .ok_or(Error::Stale)?;
        let medium = dir.join(format!("slot-{k}"));
        fs::create_dir_all(&medium)?;
        let destinations = self
            .helper()
            .filter(|h| h.participant() == relay.routing.id)
            .map(|_| self.placement.assignments.as_slice());
        relay.place_for(&medium, a, assignment, destinations, policy, cancel)
    }

    /// Decode from this helper's verified KNJ1 slots only. Checkpoint every output.
    pub fn rebuild(
        &self,
        relay: &Relay<'_>,
        dir: &Path,
        site: &mut Keeper,
        budget: Budget,
        mut open: impl FnMut(&str, usize) -> Result<Assembly>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Progress> {
        self.check(relay, dir)?;
        let helper = self.helper.as_ref().ok_or(Error::Invalid)?;
        if site.id() != helper.participant()
            || site.id() != relay.routing.id
            || site.member.archive != *helper.archive()
            || site.member.capacity != helper.0.capacity
        {
            return Err(Error::Invalid);
        }
        let mut report = Progress::default();
        site.member.coverage = Default::default();
        for a in site.slots.values() {
            site.member.observe(a, &mut cancel)?;
        }
        for (k, groups) in self.inputs.iter().enumerate() {
            report.pending_inputs += groups
                .iter()
                .filter(|&&g| !site.member.coverage[k].has(g))
                .count() as u64;
        }
        if cancel() {
            return Err(Error::Cancelled);
        }
        if report.pending_inputs > 0 {
            return Ok(report);
        }
        let rs = codec()?;
        let mut left = budget.write_bytes;
        for (k, groups) in self.outputs.iter().enumerate() {
            let n = helper.archive().0[k].1;
            let mut wanted = BTreeSet::new();
            for &g in groups {
                if site.member.coverage[k].has(g) {
                    continue;
                }
                let len = G.min(n - g * G);
                if len > left || wanted.len() == 64 {
                    report.budget_limited = true;
                    continue;
                }
                wanted.insert(g);
                left -= len;
            }
            if wanted.is_empty() {
                continue;
            }
            let mut lane = if k == 0 {
                BTreeMap::new()
            } else {
                let stripes = helper.archive().0[0].1.div_ceil(STRIPE);
                if stripes > budget.stripes - report.stripes {
                    report.budget_limited = true;
                    continue;
                }
                report.stripes += stripes;
                local::rebuild_lane(std::slice::from_ref(site), k, &wanted, &rs, &mut cancel)?
            };
            for g in wanted {
                if cancel() {
                    return Err(Error::Cancelled);
                }
                let record = if k == 0 {
                    if report.stripes == budget.stripes {
                        report.budget_limited = true;
                        break;
                    }
                    report.stripes += 1;
                    local::restore(std::slice::from_ref(site), g, &rs)?
                } else {
                    lane.remove(&g).ok_or(Error::Integrity)?
                };
                local::put(site, k, g, &record, &mut open)?;
                report.rebuilt_bytes += G.min(n - g * G);
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_fallback_keeps_the_goal_and_never_invents_groups() {
        let n = 731;
        let lanes: Vec<_> = (0..4)
            .map(|i| Lane {
                index: i,
                root: [i + 2; 32],
                size: encoded_bytes(n).unwrap() / 4,
            })
            .collect();
        let archive = Archive::new([1; 32], n, &lanes).unwrap();
        let mut a = archive.volunteer("a", "one", 20000).unwrap();
        a.coverage[0].storage = a.cost(0, &[0]);
        a.coverage[0].mark(0);
        let b = archive.volunteer("b", "two", 20000).unwrap();
        let campaign = Campaign {
            round: 1,
            opens: 0,
            closes: 1,
            expires: 100,
            goal: Goal {
                participants: 1,
                domains: 1,
            },
            keepers: vec![a, b],
            helpers: vec![],
        };
        let run = |members| {
            campaign
                .allocate::<true>(
                    ("test".into(), 1, [1; 32]),
                    members,
                    vec![],
                    vec![],
                    blake3::Hasher::new(),
                    || false,
                )
                .unwrap()
        };
        let work = run(campaign.keepers.clone());
        assert!(work.copies_only());
        assert!(!work.placement.observed.meets(campaign.goal));
        assert!(work.placement.projected.meets(campaign.goal));
        assert_eq!(
            work.assignment("b").unwrap().groups(0).collect::<Vec<_>>(),
            [0]
        );
        assert!(work.outputs.iter().all(BTreeSet::is_empty));
        let mut constrained = campaign.keepers.clone();
        constrained[1].capacity = 0;
        assert!(!run(constrained).placement.projected.meets(campaign.goal));
    }

    #[test]
    fn distributed_repair_selects_one_helper_by_exact_quota() {
        let n = 731;
        let lanes: Vec<_> = (0..4)
            .map(|i| Lane {
                index: i,
                root: [i + 2; 32],
                size: encoded_bytes(n).unwrap() / 4,
            })
            .collect();
        let archive = Archive::new([1; 32], n, &lanes).unwrap();
        let mut holder = archive.volunteer("a", "disk-a", 18000).unwrap();
        holder.coverage[1].storage = holder.cost(1, &[0, 1]);
        holder.coverage[1].mark(0);
        holder.coverage[1].mark(1);
        let target = archive.volunteer("b", "disk-b", 2048).unwrap();
        let required = holder.used() + target.cost(0, &[0]);
        let members = vec![holder, target];
        let placement = plan(
            members.clone(),
            Goal {
                participants: 1,
                domains: 1,
            },
            || false,
        )
        .unwrap();
        assert_eq!(placement.assignments[1].groups(0).collect::<Vec<_>>(), [0]);
        let mut work = Work {
            release: ("test".into(), 1, [1; 32]),
            start: 0,
            expires: 10,
            absent: vec![],
            placement,
            copies_only: false,
            helper: None,
            outputs: Default::default(),
            inputs: Default::default(),
            fingerprint: [0; 32],
            local_view: None,
        };
        let small = archive.volunteer("c", "disk-c", required - 1).unwrap();
        let exact = archive.volunteer("d", "disk-d", required).unwrap();
        let extra = archive.volunteer("e", "disk-e", required + 1).unwrap();
        assert!(matches!(
            work.schedule(&members, vec![small.clone()], &mut || false),
            Err(Error::Limit)
        ));
        work.schedule(&members, vec![small, exact, extra], &mut || false)
            .unwrap();
        let elected = work.helper().unwrap();
        assert_eq!(elected.participant(), "d");
        assert_eq!(elected.storage_bytes(), required);
        assert!(work.assignment("e").is_none());
    }
}
