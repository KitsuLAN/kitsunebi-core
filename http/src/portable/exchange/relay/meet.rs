// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in directory rendezvous. Inventories are hints, never authorization.
use super::*;
mod preserve;
pub use preserve::{Health, Preservation};

#[derive(Serialize, Deserialize)]
pub(super) struct Ticket {
    pub peer: String,
    pub retry: i64,
    pub until: i64,
}

#[derive(Default, Debug)]
pub struct Meeting {
    #[cfg(feature = "recovery")]
    pub recovery: Option<crate::portable::recovery::Recovery>,
    pub health: Option<Health>,
    pub neighbors: usize,
    pub imported: usize,
    pub ignored: usize,
    pub received: u64,
    pub outgoing: BTreeMap<String, Report>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Card {
    id: String,
    scope: String,
    at: i64,
    until: i64,
    sequence: Option<u64>,
    root: Option<String>,
    capacity: u64,
    bits: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragments: Option<(u32, Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved: Option<preserve::Reservations>,
}

impl Card {
    fn has(&self, root: &str, index: usize) -> bool {
        self.root.as_deref() == Some(root)
            && self
                .bits
                .get(index / 8)
                .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }
}

#[derive(Default)]
pub(super) struct Plan<'a> {
    pub share: Option<&'a Assembly>,
    pub distributed: bool,
    // A repair helper can hold a whole stripe. Limit replies to the
    // destination's slot mask even if the request used an older view.
    pub destination: Option<&'a [u64]>,
    pub preserve: Option<(u32, u64)>,
    pub groups: Option<Sparse>,
    pub routes: BTreeMap<u32, String>,
    pub fresh: BTreeSet<u32>,
    pub holders: Vec<u8>,
    pub refresh: BTreeSet<String>,
    pub satisfied: BTreeMap<String, BTreeSet<u32>>,
}

fn read_card(path: &Path) -> Result<Card> {
    let f = regular(path)?;
    if f.metadata()?.len() > 768 * 1024 {
        return Err(Error::Limit);
    }
    serde_json::from_reader(BufReader::new(f.take(768 * 1024))).map_err(|_| Error::Invalid)
}

fn publish(dir: &Path, card: &Card) -> Result<()> {
    let dest = dir.join(format!("{}.{}.knh", card.scope, card.id));
    if dest.try_exists()? {
        let old = read_card(&dest)?;
        if old.scope != card.scope || old.id != card.id {
            return Err(Error::Invalid);
        }
    }
    let mut tmp = NamedTempFile::new_in(dir)?;
    serde_json::to_writer(tmp.as_file_mut(), card).map_err(|_| Error::Integrity)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

enum Participation<'a> {
    Receive,
    Share(&'a Assembly),
    Swarm,
    Preserve(Preservation),
    #[cfg(feature = "recovery")]
    Place(
        Preservation,
        &'a crate::portable::recovery::placement::Assignment,
        usize,
        Option<&'a [crate::portable::recovery::placement::Assignment]>,
    ),
    #[cfg(feature = "recovery")]
    Heal(&'a [crate::portable::recovery::Source<'a>]),
}

impl Relay<'_> {
    /// Process one encounter on a dedicated, operator-approved medium.
    /// Use one writer per participant. The directory is never traversed recursively.
    pub fn meet(&self, dir: &Path, mut cancel: impl FnMut() -> bool) -> Result<Meeting> {
        self.meet_inner(dir, None, Participation::Receive, &mut cancel)
    }

    /// Direct KNX2 group exchange. Disjoint requests are assigned to advertised holders.
    pub fn meet_groups(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        self.meet_inner(dir, Some(assembly), Participation::Receive, cancel)
    }

    /// Advertise and serve only provable groups of this assembly. This does
    /// not subscribe the holder to the rest of the object.
    pub fn share_groups(
        &self,
        dir: &Path,
        assembly: &Assembly,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if assembly.proofs.is_none() {
            return Err(Error::Invalid);
        }
        self.meet_inner(dir, None, Participation::Share(assembly), cancel)
    }

    /// Receive, advertise and serve verified groups during the same encounter.
    pub fn swarm_groups(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if assembly.proofs.is_none() {
            return Err(Error::Invalid);
        }
        self.meet_inner(dir, Some(assembly), Participation::Swarm, cancel)
    }

    /// One bounded preservation encounter for a signed public object.
    pub fn preserve_groups(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        policy: Preservation,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if assembly.proofs.is_none() || !(1..=33).contains(&policy.replicas) {
            return Err(Error::Invalid);
        }
        self.meet_inner(dir, Some(assembly), Participation::Preserve(policy), cancel)
    }

    /// One KNX2 meeting for one object in a volunteer assignment.
    /// Use a separate medium, routing state and packed journal for each slot.
    #[cfg(feature = "recovery")]
    pub fn place_groups(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        assignment: &crate::portable::recovery::placement::Assignment,
        policy: Preservation,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        self.place_for(dir, assembly, assignment, None, policy, cancel)
    }

    #[cfg(feature = "recovery")]
    pub(crate) fn place_for(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        assignment: &crate::portable::recovery::placement::Assignment,
        destinations: Option<&[crate::portable::recovery::placement::Assignment]>,
        mut policy: Preservation,
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if assignment.participant() != self.routing.id
            || assembly.proofs.is_none()
            || !(1..=33).contains(&policy.replicas)
        {
            return Err(Error::Invalid);
        }
        let slot = assignment
            .archive()
            .objects()
            .iter()
            .position(|&id| id == (assembly.root, assembly.size))
            .ok_or(Error::Stale)?;
        let budget = assignment
            .object_bytes(slot)
            .filter(|n| *n > 0)
            .ok_or(Error::Invalid)?;
        policy.storage_bytes = policy.storage_bytes.min(budget);
        self.meet_inner(
            dir,
            Some(assembly),
            Participation::Place(policy, assignment, slot, destinations),
            cancel,
        )
    }

    /// Rebuild lost groups after incoming contacts and before advertising or requesting.
    #[cfg(feature = "recovery")]
    pub fn heal_groups(
        &self,
        dir: &Path,
        assembly: &mut Assembly,
        sources: &[crate::portable::recovery::Source<'_>],
        cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        if assembly.proofs.is_none() || sources.len() > 4 {
            return Err(Error::Invalid);
        }
        self.meet_inner(dir, Some(assembly), Participation::Heal(sources), cancel)
    }

    fn meet_inner(
        &self,
        dir: &Path,
        mut assembly: Option<&mut Assembly>,
        role: Participation<'_>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Meeting> {
        let r = self.routing;
        self.validate(r.peers.first().ok_or(Error::Invalid)?)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(Error::Invalid);
        }
        let scope = self.catalog.scope_key();
        let now = self.policy.now;
        let mut result = Meeting::default();
        let mut preserve = match role {
            Participation::Preserve(p) => Some(p),
            #[cfg(feature = "recovery")]
            Participation::Place(p, ..) => Some(p),
            _ => None,
        };
        #[cfg(feature = "recovery")]
        let assigned = match role {
            Participation::Place(_, a, k, _) => Some(a.mask(k)),
            _ => None,
        };
        #[cfg(not(feature = "recovery"))]
        let assigned: Option<&[u64]> = None;
        let duplex = !matches!(role, Participation::Receive | Participation::Share(_));
        let download = preserve.map_or(0, |p| p.download_bytes);
        let mut inbox = Vec::new();
        let mut sent = BTreeSet::new();
        // Only exact, locally derived names are considered. No path from a card.
        for (i, entry) in fs::read_dir(dir)?.enumerate() {
            check(&mut cancel)?;
            if i >= 4096 {
                return Err(Error::Limit);
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let parts: Vec<_> = name.split('.').collect();
            let [key, from, to, seq, serial, "knx"] = parts.as_slice() else {
                continue;
            };
            if *key != scope || !entry.file_type()?.is_file() {
                continue;
            }
            let (Ok(seq), Ok(serial)) = (seq.parse::<u64>(), serial.parse::<u64>()) else {
                continue;
            };
            if *from == r.id {
                sent.insert((to.to_string(), seq));
            }
            if *to == r.id && r.peers.iter().any(|id| id == from) {
                inbox.push((seq, serial, from.to_string(), entry.path()));
            }
        }
        inbox.sort_unstable();
        let mut seen = BTreeMap::new();
        let mut withdrawn = None;
        if let Ok(doc) = self.catalog.offline(None, &self.policy) {
            let j = self.journal(&doc.pointer)?;
            if doc.pointer.manifest.is_none() {
                withdrawn = Some(doc.pointer.seq);
            }
            for (p, m) in j.peers {
                seen.insert((doc.pointer.seq, p), m.serial);
            }
        }
        for (seq, serial, peer, path) in inbox {
            if withdrawn.is_some_and(|seq_no| seq <= seq_no) {
                continue;
            }
            if serial > 0
                && seen
                    .get(&(seq, peer.clone()))
                    .is_some_and(|old| *old >= serial)
            {
                continue;
            }
            match self.receive_inner(
                &peer,
                &path,
                assembly.as_deref_mut(),
                preserve.as_mut(),
                assigned,
                &mut cancel,
            ) {
                Ok(report) => {
                    result.imported += 1;
                    result.received += report.payload;
                }
                Err(
                    Error::Stale
                    | Error::Invalid
                    | Error::Integrity
                    | Error::Limit
                    | Error::NoRelease,
                ) => result.ignored += 1,
                Err(Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => result.ignored += 1,
                Err(e) => return Err(e),
            }
        }
        let mut neighbors = BTreeMap::new();
        for peer in &r.peers {
            let file = dir.join(format!("{scope}.{peer}.knh"));
            match read_card(&file) {
                Ok(c)
                    if c.id == *peer
                        && c.scope == scope
                        && c.at <= now
                        && now < c.until
                        && now.abs_diff(c.at) < r.lifetime.into() =>
                {
                    neighbors.insert(peer.clone(), c);
                }
                Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => (),
                _ => result.ignored += 1,
            }
        }
        result.neighbors = neighbors.len();
        let mut card = Card {
            id: r.id.clone(),
            scope,
            at: now,
            until: self.expiry(),
            sequence: None,
            root: None,
            capacity: r.cache_bytes,
            bits: vec![],
            fragments: None,
            reserved: None,
        };
        let doc = match self.catalog.offline(None, &self.policy) {
            Ok(doc) => doc,
            Err(Error::NoRelease) => {
                publish(dir, &card)?;
                return Ok(result);
            }
            Err(e) => return Err(e),
        };
        let seq = doc.pointer.seq;
        card.sequence = Some(seq);
        let j = self.journal(&doc.pointer)?;
        let mut plan = Plan::default();
        let mut split = BTreeMap::new();
        if let Some(root) = doc.pointer.manifest {
            let objects = graph(
                root,
                &doc.pointer.name,
                self.objects,
                None::<&mut std::io::Empty>,
                &mut Vec::new(),
            )?;
            #[cfg(feature = "recovery")]
            if let Participation::Place(_, assignment, ..) = role {
                if assignment
                    .archive()
                    .objects()
                    .iter()
                    .any(|id| objects.binary_search(id).is_err())
                {
                    return Err(Error::Stale);
                }
            }
            #[cfg(feature = "recovery")]
            if let Participation::Heal(sources) = role {
                let a = assembly.as_deref_mut().ok_or(Error::Invalid)?;
                objects
                    .binary_search(&(a.root, a.size))
                    .map_err(|_| Error::Stale)?;
                result.recovery = Some(a.recover(sources, |_| !cancel())?);
            }
            let assembly = assembly.as_deref();
            let share = match role {
                Participation::Share(a) => Some(a),
                _ if duplex => assembly,
                _ => None,
            };
            plan.share = share;
            let mut completed = None;
            let root = blake3::Hash::from(root).to_string();
            if let Some(a) = share {
                let index = objects
                    .binary_search(&(a.root, a.size))
                    .map_err(|_| Error::Stale)? as u32;
                let mut bits = vec![0; a.size.div_ceil(G * 8) as usize];
                for i in 0..a.size.div_ceil(G) as u32 {
                    check(&mut cancel)?;
                    if a.fragment(i)?.is_some() {
                        bits[i as usize / 8] |= 1 << (i % 8);
                    }
                }
                card.fragments = Some((index, bits));
                if !duplex || preserve.is_some() {
                    completed = Some(index);
                }
            }
            if let Some(a) = assembly.filter(|_| preserve.is_none()) {
                let index = objects
                    .binary_search(&(a.root, a.size))
                    .map_err(|_| Error::Stale)? as u32;
                if a.report().missing_bytes != 0
                    && (neighbors.values().any(|c| {
                        c.fragments.as_ref().is_some_and(|(k, _)| *k == index)
                            && c.root.as_ref() == Some(&root)
                            && c.sequence == Some(seq)
                    }) || j.flights.values().any(|f| f.index == index))
                {
                    completed = Some(index);
                    plan.distributed = true;
                    split = assign(a, index, &root, seq, &neighbors, &j, now, &mut cancel)?;
                } else if a.report().missing_bytes != 0 {
                    let groups = (0..a.size.div_ceil(G) as u32)
                        .filter(|i| !a.present(*i as usize))
                        .take(MAX_REQUESTS)
                        .collect();
                    plan.groups = Some(Sparse { index, groups });
                } else {
                    completed = Some(index);
                }
            }
            let wanted: BTreeSet<_> = self.wanted.iter().copied().collect();
            let mut paths: BTreeMap<u32, Vec<&Want>> = BTreeMap::new();
            for (peer, m) in &j.peers {
                for w in &m.pending {
                    if neighbors
                        .get(peer)
                        .is_some_and(|c| c.has(&root, w.index as usize))
                    {
                        plan.satisfied
                            .entry(peer.clone())
                            .or_default()
                            .insert(w.index);
                    } else if w.path.len() < w.hops as usize {
                        paths.entry(w.index).or_default().push(w);
                    }
                }
            }
            card.bits = vec![0; objects.len().div_ceil(8)];
            plan.holders = vec![0; objects.len()];
            let mut ranks = Vec::new();
            for (i, &(h, n)) in objects.iter().enumerate() {
                check(&mut cancel)?;
                let k = i as u32;
                // Preservation is scoped to one object. Do not inventory or
                // advertise unrelated files in the local public CAS.
                if preserve.is_some() && completed != Some(k) {
                    continue;
                }
                plan.holders[i] = neighbors.values().filter(|c| c.has(&root, i)).count() as u8;
                if self.source(&j, h, n, &mut cancel)?.is_some() {
                    card.bits[i / 8] |= 1 << (i % 8);
                    continue;
                }
                if preserve.is_some() || completed == Some(k) {
                    continue;
                }
                let local = wanted.contains(&h)
                    || j.queued.contains_key(&k)
                    || plan.groups.as_ref().is_some_and(|g| g.index == k);
                if !local && (!paths.contains_key(&k) || r.cache_bytes == 0 || n > r.cache_bytes) {
                    continue;
                }
                let urgent = self.priority.contains(&h)
                    || j.queued.get(&k).is_some_and(|q| q.1)
                    || paths.get(&k).is_some_and(|ws| ws.iter().any(|w| w.urgent));
                ranks.push((!urgent, plan.holders[i], n, k, local));
            }
            card.root = Some(root.clone());
            if let (Some(policy), Some(a)) = (preserve, assembly) {
                let (mut health, batches) =
                    preserve::plan(a, &card, &neighbors, &j, policy, now, assigned, &mut cancel)?;
                health.downloaded_bytes = download - policy.download_bytes;
                result.health = Some(health);
                plan.distributed = true;
                plan.preserve = Some((
                    card.fragments.as_ref().ok_or(Error::Invalid)?.0,
                    policy.upload_bytes,
                ));
                split = batches;
            }
            ranks.sort_unstable();
            let mut free = r.cache_bytes;
            for (_, _, n, k, local) in ranks {
                if !local && n > free {
                    continue;
                }
                let outstanding = j.tickets.get(&k);
                if let Some(t) = outstanding.filter(|t| t.retry > now) {
                    plan.routes.insert(k, t.peer.clone());
                    if !local {
                        free -= n;
                    }
                    continue;
                }
                let mut options = Vec::new();
                for (id, c) in &neighbors {
                    let direct = c.has(&root, k as usize);
                    if !direct && plan.groups.as_ref().is_some_and(|g| g.index == k) {
                        continue;
                    }
                    let can_relay = c.capacity >= n && c.capacity > 0;
                    let hops = if local {
                        r.hops
                    } else {
                        paths[&k]
                            .iter()
                            .filter(|w| !w.path.contains(id))
                            .map(|w| w.hops - w.path.len() as u8)
                            .max()
                            .unwrap_or(0)
                            .min(r.hops)
                    };
                    if hops == 0
                        || c.sequence.is_some_and(|s| s > seq)
                        || (!direct
                            && c.root.as_deref() == Some(&root)
                            && (!can_relay || hops == 1))
                    {
                        continue;
                    }
                    // Try another path after a timeout. Then prefer direct evidence,
                    // recent verified deliveries, fresh contact and a stable tie break.
                    options.push((
                        outstanding.is_some_and(|t| t.peer == *id),
                        !direct,
                        std::cmp::Reverse(j.delivered.get(id).copied()),
                        std::cmp::Reverse(c.at),
                        id,
                    ));
                }
                if let Some((_, _, _, _, id)) = options.into_iter().min() {
                    plan.routes.insert(k, id.clone());
                    plan.fresh.insert(k);
                    if !local {
                        free -= n;
                    }
                }
            }
        }
        check(&mut cancel)?;
        if plan.preserve.is_none() {
            publish(dir, &card)?;
        }
        let mut serial = j.serial;
        for (peer, c) in neighbors {
            if c.sequence.is_some_and(|s| s > seq) {
                continue;
            }
            if c.sequence.is_none_or(|s| s < seq) && !sent.contains(&(peer.clone(), seq)) {
                plan.refresh.insert(peer.clone());
            }
            if plan.distributed {
                if let Some(g) = plan.groups.take() {
                    plan.routes.remove(&g.index);
                    plan.fresh.remove(&g.index);
                }
                if let Some(g) = split.remove(&peer) {
                    plan.routes.insert(g.index, peer.clone());
                    plan.fresh.insert(g.index);
                    plan.groups = Some(g);
                }
            }
            let reply = j.peers.get(&peer).is_some_and(|m| !m.pending.is_empty());
            if !reply
                && !plan.refresh.contains(&peer)
                && !plan.fresh.iter().any(|k| plan.routes[k] == peer)
            {
                continue;
            }
            let next = if card.root.is_none() {
                0
            } else {
                serial.checked_add(1).ok_or(Error::Limit)?
            };
            let dest = dir.join(format!("{}.{}.{peer}.{seq}.{next}.knx", card.scope, r.id));
            if dest.try_exists()? {
                continue;
            }
            #[cfg(feature = "recovery")]
            if let Participation::Place(_, _, slot, Some(destinations)) = role {
                plan.destination = Some(
                    destinations
                        .iter()
                        .find(|a| a.participant() == peer)
                        .map_or(&[][..], |a| a.mask(slot)),
                );
            }
            let report = self.send_inner(&peer, &dest, Some(&plan), &mut cancel)?;
            if report.file_bytes > 0 {
                if let (Some(health), Some((_, left)), Some(a)) =
                    (&mut result.health, &mut plan.preserve, assembly.as_deref())
                {
                    *left = left.checked_sub(report.payload).ok_or(Error::Limit)?;
                    health.uploaded_bytes += report.payload;
                    if report.requests > 0 {
                        if let Some(g) = &plan.groups {
                            health.requested_bytes += g
                                .groups
                                .iter()
                                .map(|&i| G.min(a.size - u64::from(i) * G))
                                .sum::<u64>();
                        }
                    }
                }
                serial = next;
                result.outgoing.insert(peer, report);
            }
        }
        if let Some((index, _)) = plan.preserve {
            card.reserve(&self.journal(&doc.pointer)?, index, now);
            publish(dir, &card)?;
        }
        Ok(result)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Flight {
    pub index: u32,
    pub groups: Vec<u32>,
    pub retry: i64,
    pub until: i64,
}

// One owner per group per pass. A still outstanding batch reserves its groups
// even if the corresponding carrier is temporarily absent.
#[allow(clippy::too_many_arguments)]
fn assign(
    a: &Assembly,
    index: u32,
    root: &str,
    seq: u64,
    neighbors: &BTreeMap<String, Card>,
    j: &Journal,
    now: i64,
    cancel: &mut impl FnMut() -> bool,
) -> Result<BTreeMap<String, Sparse>> {
    let count = a.size.div_ceil(G) as usize;
    let sources: Vec<_> = neighbors
        .iter()
        .filter(|(_, c)| c.sequence == Some(seq) && c.root.as_deref() == Some(root))
        .filter_map(|(id, c)| {
            if c.has(root, index as usize) {
                Some((id, None))
            } else {
                let (k, bits) = c.fragments.as_ref()?;
                (*k == index && bits.len() == count.div_ceil(8)).then_some((id, Some(bits)))
            }
        })
        .collect();
    let mut batches = BTreeMap::<String, Sparse>::new();
    if sources.is_empty() || j.tickets.get(&index).is_some_and(|t| t.retry > now) {
        return Ok(batches);
    }
    let mut assigned = 0;
    for i in 0..count {
        if i % 1024 == 0 {
            check(cancel)?;
        }
        if a.present(i) {
            continue;
        }
        let group = i as u32;
        let old = j
            .flights
            .iter()
            .filter(|(_, f)| f.index == index && f.groups.binary_search(&group).is_ok())
            .max_by_key(|(_, f)| f.retry);
        if old.is_some_and(|(_, f)| f.retry > now) {
            continue;
        }
        let choice = sources
            .iter()
            .filter(|(id, bits)| {
                !j.flights.get(*id).is_some_and(|f| f.retry > now)
                    && bits.is_none_or(|b| b[i / 8] & (1 << (i % 8)) != 0)
            })
            .min_by_key(|(id, _)| {
                (
                    old.is_some_and(|(prev, _)| prev == *id),
                    batches.get(*id).map_or(0, |b| b.groups.len()),
                )
            });
        if let Some((id, _)) = choice {
            batches
                .entry((*id).clone())
                .or_insert_with(|| Sparse {
                    index,
                    groups: vec![],
                })
                .groups
                .push(group);
            assigned += 1;
            if assigned == MAX_REQUESTS {
                break;
            }
        }
    }
    Ok(batches)
}
