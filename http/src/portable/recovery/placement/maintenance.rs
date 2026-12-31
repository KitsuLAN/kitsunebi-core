// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cooperative repair of a pinned public archive on mounted volumes.
//! The caller controls authorization, scheduling and access to local journals.
use super::*;

/// A connected volunteer. Only freshly verified local journals count.
pub struct Keeper {
    pub(super) member: Volunteer,
    pub(super) slots: BTreeMap<usize, Assembly>,
}

impl Keeper {
    /// Length of the packed data files, excluding proof tables and filesystem overhead.
    pub fn packed_bytes(&self) -> Result<u64> {
        self.slots.values().try_fold(0u64, |sum, a| {
            sum.checked_add(a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0)
                .ok_or(Error::Limit)
        })
    }
}

impl Keeper {
    pub fn new(mut member: Volunteer) -> Self {
        member.coverage = Default::default();
        Self {
            member,
            slots: BTreeMap::new(),
        }
    }

    pub fn id(&self) -> &str {
        &self.member.id
    }

    /// Attach every existing journal before running a round.
    pub fn attach(&mut self, assembly: Assembly) -> Result<()> {
        self.attach_from(&mut Some(assembly)).map(|_| ())
    }

    /// Take ownership only after checking identity, proof retention and slot availability.
    pub fn attach_from(&mut self, source: &mut Option<Assembly>) -> Result<usize> {
        let assembly = source.as_ref().ok_or(Error::Invalid)?;
        let k = self
            .member
            .archive
            .0
            .iter()
            .position(|&id| id == (assembly.root, assembly.size))
            .ok_or(Error::Stale)?;
        if assembly.proofs.is_none() || self.slots.contains_key(&k) {
            return Err(Error::Invalid);
        }
        self.slots.insert(k, source.take().ok_or(Error::Invalid)?);
        Ok(k)
    }

    /// Return a journal to its owner. Reattach all existing journals before the next round.
    pub fn detach(&mut self, slot: usize) -> Option<Assembly> {
        let a = self.slots.remove(&slot)?;
        self.member.coverage[slot] = Default::default();
        Some(a)
    }

    /// Seed an explicitly selected local file into packed storage. Validate the
    /// entire identity and member quota before accepting the first new group.
    pub fn seed_file(
        &mut self,
        slot: usize,
        path: &Path,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<u64> {
        let &(root, size) = self
            .member
            .archive
            .objects()
            .get(slot)
            .ok_or(Error::Invalid)?;
        let mut source = Exporter::open(path, 64 * 1024 * 1024, |_, _| !cancel())?;
        if source.identity() != (root, size) {
            return Err(Error::Integrity);
        }
        self.member.coverage = Default::default();
        for a in self.slots.values() {
            self.member.observe(a, &mut cancel)?;
        }
        let (j, t) = self
            .slots
            .get(&slot)
            .and_then(|a| a.packed.as_ref())
            .ok_or(Error::Invalid)?;
        let (mut cost, mut free) = (self.member.used(), j.packed_usage()?.1);
        for at in (0..size).step_by(GROUP) {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let added = j.group_cost(*t, at)?;
            cost += added;
            if added != 0 {
                free = free.checked_sub(1).ok_or(Error::Limit)?;
            }
        }
        if cost > self.member.capacity {
            return Err(Error::Limit);
        }
        source.file.rewind()?;
        let mut imported = 0;
        let mut buf = vec![0; GROUP];
        for at in (0..size).step_by(GROUP) {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let b = &mut buf[..G.min(size - at) as usize];
            source.file.read_exact(b)?;
            let record = source.tree.verified_record(at, b).ok_or(Error::Integrity)?;
            if !self.member.coverage[slot].has(at / G) {
                put(self, slot, at / G, &record, &mut |_, _| Err(Error::Invalid))?;
                imported += b.len() as u64;
            }
        }
        Ok(imported)
    }

    /// Return the journals to the caller, for example for a KNX2 meeting.
    pub fn into_assemblies(self) -> BTreeMap<usize, Assembly> {
        self.slots
    }

    /// Borrow a single local journal for an intermittent KNX2 meeting.
    pub fn assembly_mut(&mut self, slot: usize) -> Option<&mut Assembly> {
        self.slots.get_mut(&slot)
    }

    pub fn assembly(&self, slot: usize) -> Option<&Assembly> {
        self.slots.get(&slot)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// New payload only. Journal overhead is charged separately to each member.
    pub write_bytes: u64,
    /// Original stripe reconstructions plus stripes processed to rebuild lanes.
    pub stripes: u64,
}

#[derive(Debug)]
pub struct Round {
    pub before: Risk,
    pub after: Risk,
    pub copied_bytes: u64,
    pub rebuilt_bytes: u64,
    pub stripes: u64,
    pub budget_limited: bool,
}

fn audit(sites: &mut [Keeper], goal: Goal, cancel: &mut impl FnMut() -> bool) -> Result<Placement> {
    let mut members = Vec::new();
    for site in sites {
        site.member.coverage = Default::default();
        for a in site.slots.values() {
            site.member.observe(a, &mut *cancel)?;
        }
        members.push(site.member.clone());
    }
    plan(members, goal, cancel)
}

fn find(sites: &[Keeper], k: usize, g: u64) -> Result<Option<Vec<u8>>> {
    for s in sites {
        if let Some(a) = s.slots.get(&k) {
            if let Some(record) = a.fragment(g as u32)? {
                return Ok(Some(record));
            }
        }
    }
    Ok(None)
}

fn payload(sites: &[Keeper], k: usize, g: u64) -> Result<Option<Vec<u8>>> {
    let (root, size) = sites[0].member.archive.0[k];
    let at = g * G;
    find(sites, k, g)?
        .map(|record| {
            tree::decode(root, size, at, (at + G).min(size), &record).map_err(|_| Error::Integrity)
        })
        .transpose()
}

// Read only enough recovery symbols to fill the holes. Shortened symbols are zero.
fn stripe(sites: &[Keeper], index: u64, rs: &ReedSolomon) -> Result<Vec<Vec<u8>>> {
    let size = sites[0].member.archive.0[0].1;
    let mut shards = Vec::with_capacity(DATA + PARITY);
    let mut count = 0;
    for i in 0..DATA {
        let g = index * DATA as u64 + i as u64;
        let mut b = if g * G >= size {
            Some(Vec::new())
        } else {
            payload(sites, 0, g)?
        };
        if let Some(bytes) = &mut b {
            bytes.resize(GROUP, 0);
            count += 1;
        }
        shards.push(b);
    }
    for k in 1..OBJECTS {
        let b = if count < DATA {
            payload(sites, k, index)?
        } else {
            None
        };
        count += usize::from(b.is_some());
        shards.push(b);
    }
    rs.reconstruct_data(&mut shards)
        .map_err(|_| Error::Integrity)?;
    shards
        .into_iter()
        .take(DATA)
        .map(|s| s.ok_or(Error::Integrity))
        .collect()
}

pub(super) fn restore(sites: &[Keeper], g: u64, rs: &ReedSolomon) -> Result<Vec<u8>> {
    let (root, size) = sites[0].member.archive.0[0];
    let at = g * G;
    let data = stripe(sites, g / DATA as u64, rs)?;
    let bytes = &data[g as usize % DATA][..G.min(size - at) as usize];
    let base = size.div_ceil(STRIPE);
    for k in 1..OBJECTS {
        let mut pairs = Pairs::new();
        let mut pages = BTreeMap::new();
        for pos in proof_offsets(size, at) {
            let page = base + pos / G;
            if let std::collections::btree_map::Entry::Vacant(e) = pages.entry(page) {
                let Some(b) = payload(sites, k, page)? else {
                    break;
                };
                e.insert(b);
            }
            let offset = (pos % G) as usize;
            let mut pair = [0; 64];
            pair.copy_from_slice(&pages[&page][offset..offset + 64]);
            pairs.insert(pos, pair);
        }
        if let Some(record) = verified(root, size, at, bytes, &[pairs]) {
            return Ok(record);
        }
    }
    Err(Error::Integrity)
}

// A missing lane also lost its Bao paths. Stream both trees once, retaining
// only the requested symbols and the outboards, never a full temporary file.
pub(super) fn rebuild_lane(
    sites: &[Keeper],
    k: usize,
    wanted: &BTreeSet<u64>,
    rs: &ReedSolomon,
    cancel: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<u64, Vec<u8>>> {
    let archive = sites[0].member.archive;
    let (root, size) = archive.0[0];
    let (pin, n) = archive.0[k];
    let mut original = TreeBuilder::new();
    let mut lane = TreeBuilder::new();
    let mut meta = Vec::with_capacity(tree::outboard_len(size) as usize + FOOTER);
    let mut pairs = Vec::with_capacity(tree::outboard_len(n) as usize);
    let mut parity = vec![vec![0; GROUP]; PARITY];
    let mut saved = BTreeMap::new();
    let base = size.div_ceil(STRIPE);
    for index in 0..base {
        if cancel() {
            return Err(Error::Cancelled);
        }
        let data = stripe(sites, index, rs)?;
        for (i, b) in data.iter().enumerate() {
            let len = size.saturating_sub(index * STRIPE + i as u64 * G).min(G);
            if len > 0 {
                meta.extend(original.update(&b[..len as usize]));
            }
        }
        rs.encode_sep(&data, &mut parity)
            .map_err(|_| Error::Integrity)?;
        let b = &parity[k - 1];
        pairs.extend(lane.update(b));
        if wanted.contains(&index) {
            saved.insert(index, b.clone());
        }
    }
    let (actual, end) = original.finish();
    if actual != root {
        return Err(Error::Integrity);
    }
    meta.extend(end);
    meta.extend(footer(root, size, k - 1));
    for (i, b) in meta.chunks(GROUP).enumerate() {
        if cancel() {
            return Err(Error::Cancelled);
        }
        pairs.extend(lane.update(b));
        let g = base + i as u64;
        if wanted.contains(&g) {
            saved.insert(g, b.to_vec());
        }
    }
    let (actual, end) = lane.finish();
    if actual != pin {
        return Err(Error::Integrity);
    }
    pairs.extend(end);
    let tree = Outboard::new(pin, n, pairs).ok_or(Error::Integrity)?;
    for (&g, b) in &mut saved {
        *b = tree.verified_record(g * G, b).ok_or(Error::Integrity)?;
    }
    Ok(saved)
}

pub(super) fn put(
    site: &mut Keeper,
    k: usize,
    g: u64,
    record: &[u8],
    open: &mut impl FnMut(&str, usize) -> Result<Assembly>,
) -> Result<()> {
    put_buffered(site, k, g, record, open)?;
    site.assembly(k).ok_or(Error::Invalid)?.checkpoint()
}

/// Caller must checkpoint the entire batch before confirming it to the sender.
pub(super) fn put_buffered(
    site: &mut Keeper,
    k: usize,
    g: u64,
    record: &[u8],
    open: &mut impl FnMut(&str, usize) -> Result<Assembly>,
) -> Result<()> {
    let (root, n) = site.member.archive.0[k];
    let at = g * G;
    let bytes = tree::decode(root, n, at, (at + G).min(n), record).map_err(|_| Error::Integrity)?;
    if !site.slots.contains_key(&k) {
        let a = open(site.id(), k)?;
        if (a.root, a.size) != (root, n)
            || a.report().missing_bytes != n
            || a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0 != 0
        {
            return Err(Error::Stale);
        }
        site.attach(a)?;
    }
    let a = site.slots.get_mut(&k).ok_or(Error::Invalid)?;
    let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
    let (used, slots) = j.packed_usage()?;
    let cost = j.group_cost(*t, at)?;
    let occupied = used + tree::outboard_len(n);
    let remaining = site.member.used() - site.member.coverage[k].storage;
    if (cost != 0 && slots == 0) || remaining + occupied + cost > site.member.capacity {
        return Err(Error::Limit);
    }
    let present = a.present(g as usize);
    if present {
        // A missing proof can hide an already accounted slot.
        if j.read_group(*t, at)? != bytes {
            return Err(Error::Integrity);
        }
    }
    a.remember_proof(at, record)?;
    if !present {
        a.store(at, &bytes)?;
        a.report.media_bytes += bytes.len() as u64;
    }
    site.member.coverage[k].storage = occupied + cost;
    site.member.coverage[k].mark(g);
    Ok(())
}

/// Run one idempotent round on authorized public media. Supply an empty packed
/// assembly with proof retention for each newly assigned (participant, slot).
/// Re-run on membership changes or after replenishing the work budget.
pub fn maintain(
    sites: &mut [Keeper],
    goal: Goal,
    budget: Budget,
    mut open: impl FnMut(&str, usize) -> Result<Assembly>,
    mut cancel: impl FnMut() -> bool,
) -> Result<Round> {
    if sites.is_empty() || sites.len() > MAX_MEMBERS {
        return Err(Error::Invalid);
    }
    if cancel() {
        return Err(Error::Cancelled);
    }
    let mut ids = BTreeSet::new();
    if sites
        .iter()
        .any(|s| s.member.archive != sites[0].member.archive || !ids.insert(s.id()))
    {
        return Err(Error::Invalid);
    }
    let p = audit(sites, goal, &mut cancel)?;
    let mut report = Round {
        before: p.observed.clone(),
        after: p.observed,
        copied_bytes: 0,
        rebuilt_bytes: 0,
        stripes: 0,
        budget_limited: false,
    };
    if report.before.meets(goal)
        || report.before.participants.lost.is_empty()
        || p.additional_bytes == 0
    {
        return Ok(report);
    }
    let rs = codec()?;
    let archive = sites[0].member.archive;
    let mut left = budget.write_bytes;
    for k in 0..OBJECTS {
        let mut pending = BTreeMap::<u64, Vec<usize>>::new();
        let size = archive.0[k].1;
        for assignment in &p.assignments {
            let i = sites
                .iter()
                .position(|s| s.id() == assignment.participant())
                .ok_or(Error::Invalid)?;
            for g in assignment.groups(k) {
                if cancel() {
                    return Err(Error::Cancelled);
                }
                if sites[i].member.coverage[k].has(g) {
                    continue;
                }
                let n = G.min(size - g * G);
                if n > left {
                    report.budget_limited = true;
                    continue;
                }
                if let Some(record) = find(sites, k, g)? {
                    put(&mut sites[i], k, g, &record, &mut open)?;
                    report.copied_bytes += n;
                } else {
                    if pending.len() >= 64 && !pending.contains_key(&g) {
                        report.budget_limited = true;
                        continue;
                    }
                    pending.entry(g).or_default().push(i);
                }
                left -= n;
            }
        }
        if pending.is_empty() {
            continue;
        }
        let mut lane = if k == 0 {
            BTreeMap::new()
        } else {
            let stripes = archive.0[0].1.div_ceil(STRIPE);
            if stripes > budget.stripes - report.stripes {
                report.budget_limited = true;
                continue;
            }
            report.stripes += stripes;
            rebuild_lane(
                sites,
                k,
                &pending.keys().copied().collect(),
                &rs,
                &mut cancel,
            )?
        };
        for (g, targets) in pending {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let record = if k == 0 {
                if report.stripes == budget.stripes {
                    report.budget_limited = true;
                    break;
                }
                report.stripes += 1;
                restore(sites, g, &rs)?
            } else {
                lane.remove(&g).ok_or(Error::Integrity)?
            };
            for i in targets {
                if cancel() {
                    return Err(Error::Cancelled);
                }
                put(&mut sites[i], k, g, &record, &mut open)?;
                report.rebuilt_bytes += G.min(size - g * G);
            }
        }
    }
    if report.rebuilt_bytes + report.copied_bytes > 0 {
        report.after = audit(sites, goal, &mut cancel)?.observed;
    }
    Ok(report)
}

#[cfg(test)]
mod sparse_swarm;
