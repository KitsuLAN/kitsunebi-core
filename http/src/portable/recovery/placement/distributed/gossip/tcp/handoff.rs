// SPDX-License-Identifier: AGPL-3.0-or-later
//! Voluntary handoff between two permanent keepers. Never release on an inventory alone.
use super::*;

pub(super) type Storage<'a> = (
    &'a mut Keeper,
    &'a mut dyn FnMut(&str, usize) -> Result<Assembly>,
    &'a mut dyn FnMut() -> i64,
);
const BATCH: usize = 16;
const AUTO_BATCH: usize = 128;
const MAX_RECORD: usize = 32768;

impl Keeper {
    /// Length of the packed data files, excluding proof tables and filesystem overhead.
    pub fn packed_bytes(&self) -> Result<u64> {
        self.slots.values().try_fold(0u64, |sum, a| {
            sum.checked_add(a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0)
                .ok_or(Error::Limit)
        })
    }
}

impl Gossip<'_> {
    /// Local consent for this policy head only. The manager cannot opt in for a keeper.
    pub fn allow_handoff(&self, head: [u8; 32]) -> Result<()> {
        let target = self.handoff().ok_or(Error::Invalid)?.bytes;
        self.allow_handoff_to(head, target)
    }
    /// The local owner may retain more than the manager's signed minimum.
    pub fn allow_handoff_to(&self, head: [u8; 32], retain: u64) -> Result<()> {
        self.check_tip()?;
        let h = self
            .handoff()
            .filter(|h| h.from == self.owner)
            .ok_or(Error::Invalid)?;
        if self.head != head || retain < h.bytes {
            return Err(Error::Stale);
        }
        let mut data = head.to_vec();
        if retain != h.bytes {
            data.extend(retain.to_le_bytes());
        }
        save(&self.state, "handoff.local", &data)
    }
    pub(in crate::portable::recovery::placement::distributed::gossip) fn shared_sender(
        &self,
        p: &Peer,
        h: &Handoff,
    ) -> bool {
        self.stores(p) && self.allowed(p, Right::Relay) && p.member.capacity >= h.bytes
    }

    fn can_balance(&self, h: &Handoff) -> bool {
        h.to == "*"
            && (h.from == self.owner
                || (h.shared()
                    && self
                        .peers
                        .iter()
                        .any(|p| p.member.id == self.owner && self.shared_sender(p, h))))
    }

    /// Consent for equalization only. Never implies permission to leave.
    pub fn allow_balance(&self, head: [u8; 32]) -> Result<()> {
        self.check_tip()?;
        if self.head != head {
            return Err(Error::Stale);
        }
        if !self.handoff().is_some_and(|h| self.can_balance(h)) {
            return Err(Error::Invalid);
        }
        let mut data = head.to_vec();
        data.extend(b"BAL1");
        save(&self.state, "handoff.local", &data)
    }
    pub fn balancing(&self) -> Result<bool> {
        Ok(matches!(self.consent()?, Some((_, true))))
    }
    pub fn handoff_target(&self) -> Result<Option<u64>> {
        Ok(self.consent()?.map(|(floor, _)| floor))
    }
    fn consent(&self) -> Result<Option<(u64, bool)>> {
        let Some(h) = self
            .handoff()
            .filter(|h| h.from == self.owner || self.can_balance(h))
        else {
            return Ok(None);
        };
        let Some(data) = load(&self.state.join("handoff.local"))? else {
            return Ok(None);
        };
        let Some(extra) = data.strip_prefix(&self.head[..]) else {
            return Ok(None);
        };
        if h.shared() && extra != b"BAL1" {
            return Err(Error::Integrity);
        }
        if extra.is_empty() {
            return Ok(Some((h.bytes, false)));
        }
        if h.to == "*" && extra == b"BAL1" {
            return Ok(Some((h.bytes, true)));
        }
        let retain = u64::from_le_bytes(extra.try_into().map_err(|_| Error::Integrity)?);
        if retain < h.bytes {
            return Err(Error::Integrity);
        }
        Ok(Some((retain, false)))
    }
    pub fn cancel_handoff(&self) -> Result<()> {
        save(&self.state, "handoff.local", b"")
    }
    pub fn handoff_allowed(&self) -> Result<bool> {
        Ok(self.handoff_target()?.is_some())
    }

    /// Reopen the packed journals before calling this while the local worker is stopped.
    pub fn can_leave(&self, relay: &Relay<'_>, site: &Keeper) -> Result<bool> {
        self.check_tip()?;
        if site.id() != self.owner
            || site.packed_bytes()? != 0
            || self.consent()? != Some((0, false))
            || !self.handoff().is_some_and(|h| h.bytes == 0)
        {
            return Ok(false);
        }
        let now = self.now(relay)?;
        let mut keepers = Vec::new();
        for p in &self.peers {
            if p.member.id == self.owner || !self.stores(p) {
                continue;
            }
            if let Some(r) = self
                .local(p, now)?
                .filter(|r| r.current_handoff && r.until > now)
            {
                keepers.push(r.member)
            }
        }
        self.sufficient(&keepers, || Ok(()))
    }

    fn sufficient(
        &self,
        keepers: &[Volunteer],
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<bool> {
        if keepers.is_empty() {
            return Ok(false);
        }
        let domains: BTreeSet<_> = keepers.iter().map(|m| &m.domain).collect();
        let masks: Vec<_> = keepers
            .iter()
            .map(|m| 1u64 << domains.iter().position(|d| **d == m.domain).unwrap())
            .collect();
        let goal = self.campaign.goal;
        for i in 0..keepers[0].archive.0[0].1.div_ceil(STRIPE) {
            check()?;
            let row = Stripe::new(i, keepers, &masks);
            if cut(&row.owners).count_ones() <= goal.participants.into()
                || cut(&row.domains).count_ones() <= goal.domains.into()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Only verified local data, the receiver readback and fresh reports for this exact revision count.
    fn safe_after(
        &self,
        site: &Keeper,
        dest: &str,
        k: usize,
        groups: &[u32],
        now: i64,
        link: &mut Link<'_>,
    ) -> Result<bool> {
        let mut keepers = Vec::new();
        let mut until = self.campaign.expires;
        for p in &self.peers {
            if !self.stores(p) {
                continue;
            }
            let mut v = if p.member.id == self.owner {
                let mut v = p.member.clone();
                for a in site.slots.values() {
                    v.observe(a, || (link.cancel)() || Instant::now() >= link.end)?;
                }
                for &i in groups {
                    if !v.coverage[k].has(i.into()) {
                        return Err(Error::Integrity);
                    }
                    v.coverage[k].bits[i as usize / 64] &= !(1u64 << (i % 64));
                }
                v
            } else if let Some(record) = self.local(p, now)?.filter(|r| {
                r.current_handoff
                    && r.until > now
                    && (!self.handoff().is_some_and(Handoff::quorum)
                        || r.ballot
                            .as_ref()
                            .is_some_and(|b| b.end == self.epoch_end(now)))
            }) {
                until = until.min(record.until);
                record.member
            } else {
                p.member.clone()
            };
            if v.id == dest {
                for &i in groups {
                    v.coverage[k].mark(i.into())
                }
            }
            keepers.push(v);
        }
        Ok(self.sufficient(&keepers, || link.wait().map(|_| ()))?
            && now.saturating_add(link.start.elapsed().as_secs() as i64 + 1) < until)
    }
}

fn proof(context: &[u8], header: &[u8], a: &Assembly, groups: &[u32]) -> Result<[u8; 32]> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"Kitsunebi/handoff/1\0")
        .update(context)
        .update(header);
    for &i in groups {
        let record = a.fragment(i)?.ok_or(Error::Integrity)?;
        hash.update(&(record.len() as u32).to_le_bytes())
            .update(&record);
    }
    Ok(*hash.finalize().as_bytes())
}

fn score(free: u64, rate: u64, domains: u64, age: i64, ttl: i64) -> u64 {
    let room = free.min(AUTO_BATCH as u64 * G) / 1024;
    let speed = (rate / 1024).clamp(1, 1024 * 1024);
    let freshness = if age > ttl / 2 { 1 } else { 2 };
    room * speed * freshness / domains.max(1)
}

// Smallest source remainder for which lower-loaded neighbors have room
// to absorb the excess, without exceeding their own quotas or that level.
fn level(used: u64, floor: u64, disks: &[(u64, u64)]) -> u64 {
    let (mut lo, mut hi) = (floor, used);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let room = disks.iter().fold(0u64, |sum, &(n, cap)| {
            sum.saturating_add(cap.min(mid).saturating_sub(n))
        });
        if room >= used - mid {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

// A single sender may release groups of a stripe per policy revision
// (static) or election interval (quorum). Recipients cannot forward it.
// Shared KNE1 proof/footer groups belong to multiple stripes and stay put.
struct Partition {
    count: u64,
    index: u64,
    offset: u64,
    stripes: u64,
    election: Option<quorum::Election>,
}

impl Partition {
    fn new(g: &Gossip<'_>, h: &Handoff, id: &str, now: i64) -> Result<Self> {
        let mut ids: Vec<_> = g
            .peers
            .iter()
            .filter(|p| g.shared_sender(p, h))
            .map(|p| p.member.id.as_str())
            .collect();
        ids.sort_unstable();
        let index = ids.iter().position(|&s| s == id).ok_or(Error::Invalid)? as u64;
        Ok(Self {
            election: if h.quorum() {
                Some(g.election(id, now)?)
            } else {
                None
            },
            count: ids.len() as u64,
            index,
            offset: u32::from_le_bytes(g.head[..4].try_into().unwrap()).into(),
            stripes: g.campaign.keepers[0].archive.0[0].1.div_ceil(STRIPE),
        })
    }

    fn owns(&self, k: usize, group: u32) -> bool {
        let stripe = if k == 0 {
            u64::from(group) / DATA as u64
        } else {
            u64::from(group)
        };
        stripe < self.stripes
            && self.election.as_ref().map_or_else(
                || (stripe + self.offset) % self.count == self.index,
                |e| e.owned[stripe as usize],
            )
    }
}

fn pair_budget(source: u64, dest: u64, floor: u64) -> u64 {
    (source.saturating_sub(dest) / 2).min(source.saturating_sub(floor))
}

impl Node<'_> {
    fn balance_window(
        &self,
        peer: &Peer,
        before: u64,
        floor: u64,
        now: i64,
    ) -> Result<(u64, Option<Volunteer>)> {
        let g = &self.gossip;
        let mut disks = Vec::new();
        let mut dest = None;
        let neighbors = self.neighbors();
        for p in &g.peers {
            if !neighbors.contains(&p.member.id) || !g.stores(p) {
                continue;
            }
            if p.key != peer.key
                && self
                    .stats
                    .online
                    .get(&p.member.id)
                    .is_none_or(|t| now.saturating_sub(*t) >= g.ttl)
            {
                continue;
            }
            if let Some(r) = g
                .local(p, now)?
                .filter(|r| r.current_handoff && r.until > now)
            {
                disks.push((r.member.used(), r.member.capacity));
                if p.key == peer.key {
                    dest = Some(r.member);
                }
            }
        }
        let target = level(before, floor, &disks);
        let room = dest
            .as_ref()
            .map_or(0, |v| v.capacity.min(target).saturating_sub(v.used()));
        Ok((room.min(before.saturating_sub(target)), dest))
    }

    // Scale each direct encounter by its weight relative to other recent neighbors.
    fn share(&self, peer: &Peer, excess: u64, now: i64) -> Result<usize> {
        let g = &self.gossip;
        let neighbors = self.neighbors();
        let mut candidates = Vec::new();
        for p in &g.peers {
            let id = &p.member.id;
            if !neighbors.contains(id) || !g.stores(p) {
                continue;
            }
            let current = p.key == peer.key;
            let seen = self.stats.online.get(id).copied();
            if !current && seen.is_none_or(|at| now.saturating_sub(at) >= g.ttl) {
                continue;
            }
            let Some(r) = g
                .local(p, now)?
                .filter(|r| r.current_handoff && r.until > now)
            else {
                continue;
            };
            let free = r.member.capacity.saturating_sub(r.member.used());
            if !current && free == 0 {
                continue;
            }
            let age = if current {
                0
            } else {
                now.saturating_sub(seen.unwrap_or(now)).max(0)
            };
            candidates.push((
                current,
                r.member.domain,
                free,
                self.stats
                    .handoff_rates
                    .get(id)
                    .copied()
                    .unwrap_or(self.limits.bytes_per_second),
                age,
            ));
        }
        let mut peak = 0;
        let mut all = 0;
        let mut mine = 0;
        for (current, domain, free, rate, age) in &candidates {
            let count = candidates.iter().filter(|c| c.1 == *domain).count() as u64;
            let weight = score(*free, *rate, count, *age, g.ttl);
            peak = peak.max(weight);
            all += weight;
            if *current {
                mine = weight
            }
        }
        // A connected peer can still have an existing copy when its free quota is zero.
        let groups = excess.div_ceil(Journal::packed_stride(G)).max(1);
        let budget = (self.limits.preservation.upload_bytes / G).clamp(1, AUTO_BATCH as u64);
        Ok(if mine == 0 {
            1
        } else {
            weighted_batch(groups, budget, mine, peak, all)
        })
    }

    pub(super) fn transfer(
        &self,
        h: &Handoff,
        storage: Storage<'_>,
        link: &mut Link<'_>,
        peer: &Peer,
        mine: &[u8],
        theirs: &[u8],
    ) -> Result<()> {
        let (site, mut open, clock) = storage;
        let g = &self.gossip;
        if link.tls.is_none()
            || site.id() != g.owner
            || site.member.archive != g.campaign.keepers[0].archive
        {
            return Err(Error::Invalid);
        }
        g.check_tip()?;
        let limits = self.limits.preservation;
        let auto = h.to == "*";
        let max_groups = if auto { AUTO_BATCH } else { BATCH };
        let shared = h.shared();
        let packed_before = site.packed_bytes()?;
        let mut before = packed_before;
        for a in site.slots.values() {
            if a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0 != 0 {
                before += tree::outboard_len(a.size)
            }
        }
        let consent = g.consent()?;
        let (sending, window, partition) = if shared {
            // Both parties choose the same direction from live loads in this
            // authenticated session. Never grant release based on a remote flag.
            let mut offer = if h.quorum() { b"KBL2" } else { b"KBL1" }.to_vec();
            offer.push(u8::from(consent == Some((h.bytes, true))));
            offer.extend(before.to_le_bytes());
            if h.quorum() {
                offer.extend(g.epoch_end(self.routes[0].policy.now).to_le_bytes());
            }
            link.signed(self.signing, mine, &offer)?;
            let other = link.verified(&peer.key, theirs)?;
            if other.len() != offer.len()
                || other[..4] != offer[..4]
                || other[4] > 1
                || (other[4] == 1 && !g.shared_sender(peer, h))
            {
                return Err(Error::Invalid);
            }
            // The two local clocks can straddle the boundary. Skip the
            // handoff, but keep the completed inventory exchange.
            if other[13..] != offer[13..] {
                return Ok(());
            }
            let remote = u64::from_le_bytes(other[5..13].try_into().unwrap());
            let sending = before > remote;
            let (src, dst, id, enabled) = if sending {
                (before, remote, &g.owner, offer[4])
            } else {
                (remote, before, &peer.member.id, other[4])
            };
            let window = pair_budget(src, dst, h.bytes);
            if enabled == 0 || window == 0 {
                return Ok(());
            }
            (
                sending,
                window,
                Some(Partition::new(g, h, id, self.routes[0].policy.now)?),
            )
        } else {
            (g.owner == h.from, u64::MAX, None)
        };
        if sending {
            let mut header = Vec::new();
            let mut groups = Vec::new();
            let (target, balance) = consent.unwrap_or((u64::MAX, false));
            let (excess, dest) = if shared {
                let Some(r) = g
                    .local(peer, self.routes[0].policy.now)?
                    .filter(|r| r.current_handoff && r.until > self.routes[0].policy.now)
                else {
                    return link.signed(self.signing, mine, &[]);
                };
                (
                    window.min(r.member.capacity.saturating_sub(r.member.used())),
                    Some(r.member),
                )
            } else if balance {
                self.balance_window(peer, before, target, self.routes[0].policy.now)?
            } else {
                (before.saturating_sub(target), None)
            };
            if excess > 0 {
                let max_groups = if auto {
                    self.share(peer, excess, self.routes[0].policy.now)?
                } else {
                    max_groups
                };
                'slots: for (&k, a) in &site.slots {
                    let mut left = excess;
                    // Removing the final record also releases the source proof table.
                    // Account for that discontinuity even when the receiver has a table.
                    let keep_last = if shared {
                        let packed = a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0;
                        if packed + tree::outboard_len(a.size) > window {
                            Some(packed)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(v) = &dest {
                        if v.coverage[k].storage == 0 {
                            left = left.saturating_sub(tree::outboard_len(a.size));
                        }
                    }
                    if let Some(packed) = keep_last {
                        left = left.min(packed.saturating_sub(1));
                    }
                    let mut budget = limits.upload_bytes;
                    for i in 0..a.size.div_ceil(G) as u32 {
                        if partition.as_ref().is_some_and(|p| !p.owns(k, i))
                            || !a.present(i as usize)
                            || dest.as_ref().is_some_and(|v| v.coverage[k].has(i.into()))
                        {
                            continue;
                        }
                        let len = G.min(a.size - u64::from(i) * G);
                        if balance && left < Journal::packed_stride(len) {
                            continue;
                        }
                        if budget < len {
                            break;
                        }
                        budget -= len;
                        left = left.saturating_sub(Journal::packed_stride(len));
                        groups.push(i);
                        if groups.len() == max_groups || left == 0 {
                            break;
                        }
                    }
                    if !groups.is_empty() {
                        header.push(k as u8);
                        for i in &groups {
                            header.extend(i.to_le_bytes());
                        }
                        break 'slots;
                    }
                }
                if groups.is_empty() && !balance {
                    link.stats.handoff_blocked = true;
                }
            }
            // Avoid spending bandwidth on placements already known to be unsafe.
            // Recompute after the actual (possibly partial) durable receipt too.
            if shared
                && !header.is_empty()
                && !g.safe_after(
                    site,
                    &peer.member.id,
                    header[0] as usize,
                    &groups,
                    g.now(&self.routes[0])?,
                    link,
                )?
            {
                link.stats.handoff_blocked = true;
                header.clear();
            }
            if partition
                .as_ref()
                .and_then(|p| p.election.as_ref())
                .is_some_and(|e| !e.valid(clock()))
            {
                header.clear();
            }
            link.signed(self.signing, mine, &header)?;
            if header.is_empty() {
                return Ok(());
            }
            let k = header[0] as usize;
            let a = site.assembly(k).ok_or(Error::Invalid)?;
            let need = link.verified(&peer.key, theirs)?;
            if need.is_empty() {
                link.stats.handoff_blocked = true;
                return Ok(());
            }
            if need.len() != groups.len() {
                return Err(Error::Invalid);
            }
            let start = Instant::now();
            let mut selected = Vec::new();
            for (&i, &flag) in groups.iter().zip(&need) {
                if auto && flag == 2 {
                    continue;
                }
                selected.push(i);
                if flag == 0 {
                    continue;
                }
                if flag != 1 {
                    return Err(Error::Invalid);
                }
                let record = a.fragment(i)?.ok_or(Error::Integrity)?;
                link.send(&(record.len() as u32).to_le_bytes())?;
                link.send(&record)?;
                link.stats.handoff_sent += G.min(a.size - u64::from(i) * G);
            }
            if selected.is_empty() {
                return Err(Error::Invalid);
            }
            let groups = selected;
            if auto {
                header.extend(need);
            }
            let receipt = link.verified(&peer.key, theirs)?;
            if receipt != proof(theirs, &header, a, &groups)? {
                return Err(Error::Integrity);
            }
            if link.stats.handoff_sent > 0 {
                let sample = (link.stats.handoff_sent as u128 * 1_000_000
                    / start.elapsed().as_micros().max(1))
                .min(u128::from(limits.upload_bytes.saturating_mul(1000)))
                .min(1 << 40) as u64;
                link.stats
                    .handoff_rates
                    .insert(peer.member.id.clone(), sample);
            }
            link.stats.handoff_batches += 1;
            let mut now = g.now(&self.routes[0])?;
            if auto {
                // Carry the receiver's newly verified inventory into the next encounter.
                let mut len = [0; 4];
                link.recv(&mut len)?;
                let len = u32::from_le_bytes(len);
                if u64::from(len) > LIMIT {
                    return Err(Error::Limit);
                }
                let mut bytes = vec![0; len as usize];
                link.recv(&mut bytes)?;
                // A receipt can cross a second boundary after the connection starts.
                // Re-read the local clock, never widen the accepted remote timestamp.
                let received = clock();
                if received < now || received >= g.campaign.expires {
                    return Err(Error::Stale);
                }
                now = received;
                let r = g.parse(peer, bytes, now)?;
                if !r.current_handoff
                    || r.until <= now
                    || groups
                        .iter()
                        .any(|i| !r.member.coverage[k].has((*i).into()))
                {
                    return Err(Error::Stale);
                }
                if g.local(peer, now)?.is_none_or(|old| old.rank < r.rank) {
                    save(&g.state, &peer.file, &r.bytes)?;
                    link.stats.reports += 1;
                }
            }

            if !g.safe_after(site, &peer.member.id, k, &groups, now, link)? {
                link.stats.handoff_blocked = true;
                return Ok(());
            }
            link.wait()?;
            let mut current = self.routes[0].clone();
            current.policy.now = now.saturating_add(link.start.elapsed().as_secs() as i64 + 1);
            g.now(&current)?;
            g.check_tip()?;
            if let Some(e) = partition.as_ref().and_then(|p| p.election.as_ref()) {
                let at = clock();
                if at < now || !e.valid(at) {
                    return Err(Error::Stale);
                }
            }
            if g.consent()? != consent {
                return Err(Error::Stale);
            }
            let a = site.assembly_mut(k).ok_or(Error::Invalid)?;
            let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
            j.release_verified(*t, &groups)?;
            for i in groups {
                a.seen[i as usize / 64] &= !(1u64 << (i % 64));
                a.report.missing_bytes += G.min(a.size - u64::from(i) * G);
            }
            if j.packed_usage()?.0 == 0 {
                a.proofs.as_ref().ok_or(Error::Invalid)?.file.set_len(0)?;
                a.retain_proofs(64 * 1024 * 1024)?;
            }
            a.checkpoint()?;
            link.stats.released_bytes = packed_before.saturating_sub(site.packed_bytes()?);
            link.stats
                .released_by_peer
                .insert(peer.member.id.clone(), link.stats.released_bytes);
        } else {
            let mut header = link.verified(&peer.key, theirs)?;
            if header.is_empty() {
                return Ok(());
            }
            let k = header[0] as usize;
            if k >= OBJECTS
                || header.len() < 5
                || header.len() > 1 + max_groups * 4
                || (header.len() - 1) % 4 != 0
            {
                return Err(Error::Invalid);
            }
            let groups: Vec<_> = header[1..]
                .chunks_exact(4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .collect();
            let n = site.member.archive.0[k].1;
            if partition
                .as_ref()
                .is_some_and(|p| groups.iter().any(|&i| !p.owns(k, i)))
                || groups.windows(2).any(|p| p[0] >= p[1])
                || u64::from(*groups.last().unwrap()) * G >= n
            {
                return Err(Error::Invalid);
            }
            let mut need = Vec::new();
            let mut traffic = 0;
            site.member.coverage = Default::default();
            for (&slot, a) in &site.slots {
                let bytes = a.packed.as_ref().ok_or(Error::Invalid)?.0.packed_usage()?.0;
                site.member.coverage[slot].storage = bytes + tree::outboard_len(a.size);
            }
            let ceiling = site.member.capacity;
            let quota = g
                .member(site.id())
                .ok_or(Error::Invalid)?
                .bytes
                .min(limits.storage_bytes)
                .min(ceiling);
            // Reserve space before requesting content. Only automatic plans allow partial batches.
            let cap = quota.min(before.saturating_add(window));
            let mut required = site.member.used();
            if site.assembly(k).is_none() {
                required += tree::outboard_len(n);
            }
            let mut selected = Vec::new();
            for &i in &groups {
                let at = u64::from(i) * G;
                let len = G.min(n - at);
                if let Some(a) = site.assembly(k) {
                    if a.fragment(i)?.is_some() {
                        need.push(0);
                        selected.push(i);
                        continue;
                    }
                }
                let cost = if let Some(a) = site.assembly(k) {
                    let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
                    j.group_cost(*t, at)?
                } else {
                    Journal::packed_stride(len)
                };
                if traffic + len > limits.download_bytes || required + cost > cap {
                    if !auto {
                        return link.signed(self.signing, mine, &[]);
                    }
                    need.push(2);
                    continue;
                }
                required += cost;
                traffic += len;
                selected.push(i);
                need.push(1);
            }
            if selected.is_empty() {
                return link.signed(self.signing, mine, &[]);
            }
            if h.quorum() {
                if !partition
                    .as_ref()
                    .and_then(|p| p.election.as_ref())
                    .is_some_and(|e| e.valid(clock()))
                {
                    return link.signed(self.signing, mine, &[]);
                }
                g.pin_incoming(k, &selected)?;
            }
            link.signed(self.signing, mine, &need)?;
            if auto {
                header.extend(&need);
            }
            for (&i, flag) in groups.iter().zip(need) {
                if flag != 1 {
                    continue;
                }
                let mut len = [0; 4];
                link.recv(&mut len)?;
                let len = u32::from_le_bytes(len) as usize;
                if !(8..=MAX_RECORD).contains(&len) {
                    return Err(Error::Limit);
                }
                let mut record = vec![0; len];
                link.recv(&mut record)?;
                site.member.capacity = cap;
                let put = local::put_buffered(site, k, u64::from(i), &record, &mut open);
                site.member.capacity = ceiling;
                put?;
                link.stats.handoff_bytes += G.min(n - u64::from(i) * G);
            }
            let a = site.assembly_mut(k).ok_or(Error::Invalid)?;
            a.checkpoint()?;
            a.retain_proofs(64 * 1024 * 1024)?;
            let receipt = proof(mine, &header, a, &selected)?;
            g.check_tip()?;
            link.signed(self.signing, mine, &receipt)?;
            if auto {
                let me = g
                    .peers
                    .iter()
                    .find(|p| p.member.id == g.owner)
                    .ok_or(Error::Invalid)?;
                site.member.capacity = quota;
                let announced = g.announce(&self.routes[0], site, self.signing, || (link.cancel)());
                site.member.capacity = ceiling;
                announced?;
                let record = load(&g.state.join(&me.file))?.ok_or(Error::Stale)?;
                link.send(&(record.len() as u32).to_le_bytes())?;
                link.send(&record)?;
            }
        }
        Ok(())
    }
}

// Scale against the fastest eligible share even when the link caps the batch.
fn weighted_batch(groups: u64, budget: u64, mine: u64, peak: u64, all: u64) -> usize {
    let share = (u128::from(groups) * u128::from(mine)).div_ceil(u128::from(all));
    share.min(u128::from((budget * mine).div_ceil(peak))) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_stripe_has_one_source_including_parity() {
        for count in 1..=33 {
            let peers: Vec<_> = (0..count)
                .map(|index| Partition {
                    count,
                    index,
                    offset: 17,
                    stripes: 40,
                    election: None,
                })
                .collect();
            for row in 0..40 {
                let sources: Vec<_> = peers
                    .iter()
                    .filter(|p| p.owns(0, row * DATA as u32))
                    .collect();
                assert_eq!(sources.len(), 1);
                let source = sources[0];
                assert!(source.owns(0, (row + 1) * DATA as u32 - 1));
                for k in 1..OBJECTS {
                    assert!(source.owns(k, row));
                    assert!(!source.owns(k, 40));
                }
            }
        }
        assert_eq!(pair_budget(100, 20, 0), 40);
        assert_eq!(pair_budget(100, 20, 90), 10);
        assert_eq!(pair_budget(90, 90, 0), 0);
        assert_eq!(pair_budget(10, 20, 0), 0);
    }

    #[test]
    fn balance_level_respects_quota_floor_and_skew() {
        assert_eq!(level(90, 0, &[]), 90);
        assert_eq!(level(90, 0, &[(0, 100), (0, 100)]), 30);
        assert_eq!(level(90, 0, &[(0, 10), (0, 100)]), 40);
        assert_eq!(level(90, 0, &[(0, 100), (90, 100)]), 45);
        assert_eq!(level(90, 75, &[(0, 100)]), 75);
        assert_eq!(level(90, 0, &[(110, 100)]), 90);
        assert_eq!(level(91, 0, &[(0, 100)]), 46);
    }

    #[test]
    fn balance_weights_and_link_limit() {
        let w = score(G, 8192, 1, 0, 60);
        assert_eq!(score(G, 8192, 2, 0, 60), w / 2);
        assert_eq!(score(G, 8192, 1, 31, 60), w / 2);
        assert_eq!(score(G / 2, 8192, 1, 0, 60), w / 2);
        assert_eq!(score(G, 2048, 1, 0, 60), w / 4);
        assert_eq!(weighted_batch(512, 32, w / 4, w, w + w / 4), 8);
        assert_eq!(weighted_batch(512, 32, w, w, w + w / 4), 32);
        assert_eq!(weighted_batch(5, 32, w / 4, w, w + w / 4), 1);
    }
}
