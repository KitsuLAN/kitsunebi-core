// SPDX-License-Identifier: AGPL-3.0-or-later
//! KNX2. One immutable file per directed contact. Routing hints are untrusted.
//! Use an exclusive, persistent spool per release scope and local participant.
use super::*;
mod meet;
mod sparse;
pub use meet::{Health, Meeting, Preservation};
use serde::{Deserialize, Serialize};
use sparse::Sparse;
use std::io::ErrorKind;

const MAX_REQUESTS: usize = 4096;
const MAX_ROUTE: usize = 16;
const CONTROL: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub id: String,
    pub peers: Vec<String>,
    pub spool: PathBuf,
    pub cache_bytes: u64,
    pub lifetime: u32,
    pub hops: u8,
}

#[derive(Clone)]
pub struct Relay<'a> {
    pub catalog: &'a Catalog,
    pub policy: Policy<'a>,
    pub objects: &'a Path,
    pub routing: &'a Routing,
    pub quota: u64,
    /// Explicit local subscriptions. Empty means transit only.
    pub wanted: &'a [Hash],
    pub priority: &'a [Hash],
}

#[derive(Default, Debug)]
pub struct Report {
    pub release: u64,
    pub withdrawn: bool,
    pub requests: usize,
    pub forwarded: usize,
    pub payload: u64,
    pub damaged: usize,
    pub skipped: usize,
    pub cache_bytes: u64,
    pub file_bytes: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Want {
    index: u32,
    path: Vec<String>,
    hops: u8,
    until: i64,
    urgent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    groups: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contact {
    from: String,
    to: String,
    serial: u64,
    wants: Vec<Want>,
    frames: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sparse: Option<Sparse>,
}

#[derive(Default, Serialize, Deserialize)]
struct Mailbox {
    serial: u64,
    pending: Vec<Want>,
}

#[derive(Serialize, Deserialize)]
struct CopyInfo {
    size: u64,
    until: i64,
}

#[derive(Default, Serialize, Deserialize)]
struct Journal {
    owner: String,
    release: String,
    serial: u64,
    peers: BTreeMap<String, Mailbox>,
    copies: BTreeMap<String, CopyInfo>,
    #[serde(default)]
    tickets: BTreeMap<u32, meet::Ticket>,
    #[serde(default)]
    flights: BTreeMap<String, meet::Flight>,
    #[serde(default)]
    delivered: BTreeMap<String, i64>,
    #[serde(default)]
    queued: BTreeMap<u32, (i64, bool)>,
}

fn valid(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl Journal {
    fn bytes(&self) -> u64 {
        self.copies
            .values()
            .fold(0u64, |sum, c| sum.saturating_add(c.size))
    }
    fn evict(&mut self, dir: &Path, key: &str) -> Result<()> {
        let hash = blake3::Hash::from_hex(key).map_err(|_| Error::Integrity)?;
        match fs::remove_file(path(dir, *hash.as_bytes())) {
            Ok(()) => (),

            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        self.copies.remove(key);
        Ok(())
    }

    fn save(&self, dir: &Path) -> Result<()> {
        let mut f = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(f.as_file_mut(), self).map_err(|_| Error::Integrity)?;
        f.as_file().sync_all()?;
        f.persist(dir.join("journal.json"))
            .map_err(|e| Error::Io(e.error))?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
}

impl Relay<'_> {
    #[cfg(feature = "recovery")]
    pub(crate) fn repair_release(
        &self,
        archive: &crate::portable::recovery::placement::Archive,
    ) -> Result<(String, u64, Hash)> {
        self.validate(self.routing.peers.first().ok_or(Error::Invalid)?)?;
        let doc = self.catalog.offline(None, &self.policy)?;
        let root = doc
            .pointer
            .manifest
            .ok_or(Error::Withdrawn(doc.pointer.seq))?;
        let objects = graph(
            root,
            &doc.pointer.name,
            self.objects,
            None::<&mut std::io::Empty>,
            &mut Vec::new(),
        )?;
        if archive
            .objects()
            .iter()
            .any(|id| objects.binary_search(id).is_err())
        {
            return Err(Error::Stale);
        }
        Ok((self.catalog.scope_key(), doc.pointer.seq, root))
    }

    #[cfg(feature = "swarm-tcp")]
    pub(crate) fn received_serials(&self) -> Result<BTreeMap<String, u64>> {
        let doc = self.catalog.offline(None, &self.policy)?;
        let journal = self.journal(&doc.pointer)?;
        Ok(journal
            .peers
            .into_iter()
            .map(|(id, mail)| (id, mail.serial))
            .collect())
    }

    fn validate(&self, peer: &str) -> Result<()> {
        let r = self.routing;
        if !valid(&r.id)
            || !r.peers.iter().any(|p| p == peer)
            || r.peers.len() > 32
            || r.peers.iter().any(|p| !valid(p) || p == &r.id)
            || !(1..=MAX_ROUTE as u8).contains(&r.hops)
            || !(1..=2592000).contains(&r.lifetime)
            || self.policy.now < 0
            || self.wanted.len() > MAX_REQUESTS
            || !fs::symlink_metadata(self.objects)?.is_dir()
        {
            return Err(Error::Invalid);
        }
        fs::create_dir_all(&r.spool)?;
        if !fs::symlink_metadata(&r.spool)?.is_dir()
            || fs::canonicalize(&r.spool)? == fs::canonicalize(self.objects)?
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn expiry(&self) -> i64 {
        self.policy.now.saturating_add(self.routing.lifetime.into())
    }

    fn journal(&self, pointer: &crate::Pointer) -> Result<Journal> {
        let r = self.routing;
        let mut j: Journal = match regular(&r.spool.join("journal.json")) {
            Ok(f) => serde_json::from_reader(BufReader::new(f)).map_err(|_| Error::Integrity)?,
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Journal {
                owner: r.id.clone(),
                ..Default::default()
            },
            Err(e) => return Err(e),
        };
        if j.owner != r.id {
            return Err(Error::Invalid);
        }
        let scope = serde_json::to_vec(&(
            &pointer.issuer,
            &pointer.namespace,
            &pointer.name,
            pointer.seq,
            pointer.manifest,
        ))
        .map_err(|_| Error::Invalid)?;
        let release = blake3::hash(&scope).to_string();
        let changed = j.release != release;
        j.release = release;
        if changed {
            j.peers.clear();
            j.tickets.clear();
            j.flights.clear();
            j.delivered.clear();
            j.queued.clear();
        }
        j.queued.retain(|_, (until, _)| *until > self.policy.now);
        j.flights
            .retain(|p, f| r.peers.contains(p) && f.until > self.policy.now);
        j.tickets
            .retain(|_, t| t.until > self.policy.now && r.peers.contains(&t.peer));
        j.delivered
            .retain(|p, t| r.peers.contains(p) && self.policy.now.abs_diff(*t) < r.lifetime.into());
        j.peers.retain(|p, _| r.peers.contains(p));
        for mailbox in j.peers.values_mut() {
            mailbox.pending.retain(|w| w.until > self.policy.now);
        }
        // Only files listed in this private journal are eligible for removal.
        let mut used = j.bytes();
        for key in j.copies.keys().cloned().collect::<Vec<_>>() {
            let c = &j.copies[&key];
            if changed || c.until <= self.policy.now || used > r.cache_bytes {
                used = used.saturating_sub(c.size);
                j.evict(&r.spool, &key)?;
            }
        }
        j.save(&r.spool)?;
        Ok(j)
    }

    fn resolve(&self, h: Hash, n: u64) -> Result<(Journal, u32)> {
        self.validate(self.routing.peers.first().ok_or(Error::Invalid)?)?;
        let p = self.catalog.relay_pointer(&self.policy)?;
        let j = self.journal(&p)?;
        let objects = graph(
            p.manifest.ok_or(Error::Stale)?,
            &p.name,
            self.objects,
            None::<&mut std::io::Empty>,
            &mut Vec::new(),
        )?;
        let i = objects.binary_search(&(h, n)).map_err(|_| Error::Stale)?;
        Ok((j, i as u32))
    }

    pub(crate) fn lookup(
        &self,
        h: Hash,
        n: u64,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Option<PathBuf>> {
        let (j, _) = self.resolve(h, n)?;
        self.source(&j, h, n, &mut cancel)
    }

    /// Set or clear a release-scoped request. None leaves static configuration intact.
    pub fn request(&self, h: Hash, n: u64, urgent: Option<bool>) -> Result<()> {
        let (mut j, i) = self.resolve(h, n)?;
        if let Some(priority) = urgent {
            if !j.queued.contains_key(&i) && j.queued.len() + self.wanted.len() >= MAX_REQUESTS {
                return Err(Error::Limit);
            }
            j.queued.insert(i, (self.expiry(), priority));
        } else if j.queued.remove(&i).is_some() && !self.wanted.contains(&h) {
            j.tickets.remove(&i);
        }
        j.save(&self.routing.spool)
    }

    fn source(
        &self,
        j: &Journal,
        h: Hash,
        n: u64,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<Option<PathBuf>> {
        let file = path(self.objects, h);
        if available(&file, h, n, cancel)? {
            return Ok(Some(file));
        }
        let cached = path(&self.routing.spool, h);
        if j.copies.contains_key(&blake3::Hash::from(h).to_string())
            && available(&cached, h, n, cancel)?
        {
            return Ok(Some(cached));
        }
        Ok(None)
    }

    /// Build a contact for a configured neighbor. Never overwrite an earlier delivery.
    pub fn send(
        &self,
        peer: &str,
        dest: &Path,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Report> {
        self.send_inner(peer, dest, None, &mut cancel)
    }

    fn send_inner(
        &self,
        peer: &str,
        dest: &Path,
        auto: Option<&meet::Plan>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Report> {
        self.validate(peer)?;
        check(&mut cancel)?;
        if dest.try_exists()? {
            return Err(Error::OperationReused);
        }
        let doc = self.catalog.offline(None, &self.policy)?;
        let mut j = self.journal(&doc.pointer)?;
        let r = self.routing;
        let mut report = Report {
            release: doc.pointer.seq,
            withdrawn: doc.pointer.manifest.is_none(),
            cache_bytes: j.bytes(),
            ..Default::default()
        };
        let mut meta = b"KNX2".to_vec();
        put(&mut meta, doc.token.as_bytes())?;
        let mut frames = Vec::new();
        let mut partial = None;
        let mut answered = BTreeSet::new();
        let mut issued = BTreeMap::new();
        let mut flight = None;
        if let Some(root) = doc.pointer.manifest {
            put(&mut meta, doc.sources.as_bytes())?;
            let header_len = meta.len();
            let objects = graph(
                root,
                &doc.pointer.name,
                self.objects,
                None::<&mut std::io::Empty>,
                &mut meta,
            )?;
            let wanted: BTreeSet<_> = self.wanted.iter().copied().collect();
            let priority: BTreeSet<_> = self.priority.iter().copied().collect();
            let mut wants = BTreeMap::new();
            for (index, (h, _)) in objects.iter().enumerate() {
                let queued = j.queued.get(&(index as u32));
                let sparse = auto
                    .and_then(|p| p.groups.as_ref())
                    .filter(|g| g.index == index as u32);
                if wanted.contains(h) || queued.is_some() || sparse.is_some() {
                    wants.insert(
                        index as u32,
                        Want {
                            index: index as u32,
                            path: vec![r.id.clone()],
                            groups: sparse.map_or_else(Vec::new, |g| g.groups.clone()),
                            hops: if sparse.is_some() { 1 } else { r.hops },
                            until: if wanted.contains(h) || sparse.is_some() {
                                self.expiry()
                            } else {
                                queued.unwrap().0
                            },
                            urgent: priority.contains(h) || queued.is_some_and(|q| q.1),
                        },
                    );
                }
            }
            let mut free = r.cache_bytes;
            let mut accounted = BTreeSet::new();
            for w in j.peers.values().flat_map(|m| &m.pending) {
                let &(hash, n) = objects.get(w.index as usize).ok_or(Error::Integrity)?;
                if j.copies.contains_key(&blake3::Hash::from(hash).to_string())
                    && accounted.insert(w.index)
                {
                    free = free.saturating_sub(n);
                }
                if r.cache_bytes == 0
                    || w.path.iter().any(|p| p == peer)
                    || w.path.len() >= usize::from(w.hops)
                    || w.path.len() >= MAX_ROUTE
                    || objects[w.index as usize].1 > r.cache_bytes
                {
                    continue;
                }
                let mut next = w.clone();
                next.path.push(r.id.clone());
                next.hops = next
                    .hops
                    .min((next.path.len() as u8 - 1).saturating_add(r.hops));
                next.until = next.until.min(self.expiry());
                wants
                    .entry(w.index)
                    .and_modify(|prev| prev.urgent |= w.urgent)
                    .or_insert(next);
            }
            // Do not request more transit data than can be held between visits.
            let mut ranked = wants.into_values().collect::<Vec<_>>();
            let rarity = |i: u32| auto.map_or(0, |p| p.holders[i as usize]);
            ranked.sort_by_key(|w| {
                (
                    !w.urgent,
                    rarity(w.index),
                    objects[w.index as usize].1,
                    w.index,
                )
            });
            let mut fresh = false;
            let mut demand = Vec::new();
            for w in ranked {
                if auto
                    .and_then(|p| p.preserve)
                    .is_some_and(|(index, _)| w.groups.is_empty() || index != w.index)
                {
                    continue;
                }
                if auto.is_some_and(|p| p.routes.get(&w.index).is_none_or(|id| id != peer)) {
                    continue;
                }
                let (h, n) = objects[w.index as usize];
                if w.path.len() == 1 {
                    if available(&path(self.objects, h), h, n, &mut cancel)? {
                        continue;
                    }
                } else {
                    if self.source(&j, h, n, &mut cancel)?.is_some() {
                        continue;
                    }
                    if !accounted.contains(&w.index) {
                        if n > free {
                            report.skipped += 1;
                            continue;
                        }
                        free -= n;
                    }
                    report.forwarded += 1;
                }
                if let Some(plan) = auto {
                    if plan.fresh.contains(&w.index) {
                        fresh = true;
                        let retry = i64::from((r.lifetime / 3).clamp(1, 300));
                        if plan.distributed && !w.groups.is_empty() {
                            flight = Some(meet::Flight {
                                index: w.index,
                                groups: w.groups.clone(),
                                retry: self.policy.now.saturating_add(retry),
                                until: w.until,
                            });
                        } else {
                            issued.insert(
                                w.index,
                                meet::Ticket {
                                    peer: peer.into(),
                                    retry: self.policy.now.saturating_add(retry),
                                    until: w.until,
                                },
                            );
                        }
                    }
                }
                demand.push(w);
            }
            if demand.len() > MAX_REQUESTS {
                return Err(Error::Limit);
            }
            report.requests = demand.len();
            j.serial = j.serial.checked_add(1).ok_or(Error::Limit)?;
            let mut contact = Contact {
                from: r.id.clone(),
                to: peer.into(),
                serial: j.serial,
                wants: demand,
                frames: vec![],
                sparse: None,
            };
            let mut candidates = Vec::new();
            if let Some(m) = j.peers.get(peer) {
                for w in &m.pending {
                    if auto
                        .and_then(|p| p.preserve)
                        .is_some_and(|(k, _)| w.index != k || w.groups.is_empty())
                    {
                        continue;
                    }
                    if auto.is_some_and(|p| {
                        p.satisfied.get(peer).is_some_and(|x| x.contains(&w.index))
                    }) {
                        continue;
                    }
                    let &(h, n) = objects.get(w.index as usize).ok_or(Error::Integrity)?;
                    if let Some(file) = self.source(&j, h, n, &mut cancel)? {
                        if w.groups.is_empty() {
                            candidates.push((!w.urgent, rarity(w.index), n, w.index, h, file));
                        } else if partial.is_none()
                            && kitsunebi_core::tree::outboard_len(n) <= TREE
                            && !contact.wants.iter().any(|q| q.index == w.index)
                        {
                            partial = Some((
                                Some(file),
                                h,
                                n,
                                Sparse {
                                    index: w.index,
                                    groups: w.groups.clone(),
                                },
                            ));
                        }
                    } else if partial.is_none()
                        && !w.groups.is_empty()
                        && !contact
                            .wants
                            .iter()
                            .any(|q| q.index == w.index && q.groups.is_empty())
                    {
                        if let Some(a) = auto
                            .and_then(|p| p.share)
                            .filter(|a| (a.root, a.size) == (h, n))
                        {
                            let mut groups = Vec::new();
                            for &i in &w.groups {
                                check(&mut cancel)?;
                                if a.fragment(i)?.is_some() {
                                    groups.push(i);
                                }
                            }
                            if !groups.is_empty() {
                                partial = Some((
                                    None,
                                    h,
                                    n,
                                    Sparse {
                                        index: w.index,
                                        groups,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            candidates.sort_unstable();
            let encode = |c: &Contact| serde_json::to_vec(c).map_err(|_| Error::Integrity);
            let mut cost = meta.len() as u64 + 4 + encode(&contact)?.len() as u64;
            if let Some((_, _, n, g)) = &mut partial {
                if let Some((_, mut left)) = auto.and_then(|p| p.preserve) {
                    g.groups.retain(|&i| {
                        if let Some(bits) = auto.and_then(|p| p.destination) {
                            if !bits
                                .get(i as usize / 64)
                                .is_some_and(|word| word & (1u64 << (i % 64)) != 0)
                            {
                                return false;
                            }
                        }
                        let len = G.min(*n - u64::from(i) * G);
                        if len > left {
                            return false;
                        }
                        left -= len;
                        true
                    });
                }
                let extra = if g.groups.is_empty() {
                    0
                } else {
                    g.fit(*n, self.quota.saturating_sub(cost))?
                };
                if g.groups.is_empty() {
                    partial = None;
                    report.skipped += 1;
                } else {
                    cost += extra;
                    answered.insert(g.index);
                    contact.sparse = Some(g.clone());
                }
            }
            for (_, _, n, i, h, file) in candidates {
                let extra =
                    pack_size(n) + i.to_string().len() as u64 + u64::from(!frames.is_empty());
                if extra > self.quota.saturating_sub(cost)
                    || kitsunebi_core::tree::outboard_len(n) > TREE
                {
                    report.skipped += 1;
                    continue;
                }
                cost += extra;
                contact.frames.push(i);
                answered.insert(i);
                frames.push((file, h, n));
            }
            if auto.is_some_and(|p| !p.refresh.contains(peer))
                && !fresh
                && frames.is_empty()
                && partial.is_none()
            {
                return Ok(Report {
                    release: report.release,
                    skipped: report.skipped,
                    ..Default::default()
                });
            }
            let control = encode(&contact)?;
            if control.len() > CONTROL {
                return Err(Error::Limit);
            }
            let manifests = meta.split_off(header_len);
            put(&mut meta, &control)?;
            meta.extend(manifests);
        }
        if meta.len() as u64 > self.quota {
            return Err(Error::Limit);
        }
        let mut tmp = NamedTempFile::new_in(parent(dest))?;
        let mut out = BufWriter::new(tmp.as_file_mut());
        out.write_all(&meta)?;
        if let Some((file, h, n, g)) = partial {
            if let Some(file) = file {
                report.payload += g.write(&file, h, n, &mut out, &mut cancel)?;
            } else {
                let a = auto.and_then(|p| p.share).ok_or(Error::Stale)?;
                for i in g.groups {
                    check(&mut cancel)?;
                    out.write_all(&a.fragment(i)?.ok_or(Error::Stale)?)?;
                    report.payload += (n - u64::from(i) * G).min(G);
                }
            }
        }
        for (file, h, n) in frames {
            let mut e = Exporter::open(&file, TREE, |_, _| !cancel())?;
            if e.identity() != (h, n) {
                return Err(Error::Stale);
            }
            e.encode(&mut out, 0..n, |_, _| !cancel())?;
            report.payload += n;
        }
        out.flush()?;
        drop(out);
        check(&mut cancel)?;
        report.file_bytes = tmp.as_file().metadata()?.len();
        if report.file_bytes > self.quota {
            return Err(Error::Limit);
        }
        tmp.as_file().sync_all()?;
        // Reserve the serial before publication. A crash may skip a number.
        j.save(&r.spool)?;
        tmp.persist_noclobber(dest)
            .map_err(|e| Error::Io(e.error))?;
        // A later request refreshes demand if this file is lost.
        if let Some(m) = j.peers.get_mut(peer) {
            m.pending.retain(|w| !answered.contains(&w.index));
        }
        if flight.is_some() || !issued.is_empty() || !answered.is_empty() {
            if let Some(f) = flight {
                j.flights.insert(peer.into(), f);
            }
            j.tickets.extend(issued);
            j.save(&r.spool)?;
        }
        Ok(report)
    }
}

impl Relay<'_> {
    /// Import a single contact. The caller chooses the neighbor independently.
    pub fn receive(
        &self,
        peer: &str,
        file: &Path,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Report> {
        self.receive_inner(peer, file, None, None, None, &mut cancel)
    }

    fn receive_inner(
        &self,
        peer: &str,
        file: &Path,
        assembly: Option<&mut Assembly>,
        preserve: Option<&mut Preservation>,
        assigned: Option<&[u64]>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Report> {
        self.validate(peer)?;
        check(&mut cancel)?;
        let f = regular(file)?;
        let len = f.metadata()?.len();
        let mut input = BufReader::new(f);
        let mut magic = [0; 4];
        input.read_exact(&mut magic)?;
        if &magic != b"KNX2" {
            return Err(Error::Invalid);
        }
        let p = token(&mut input)?;
        let s = if crate::Pointer::verify(&p).is_ok_and(|p| p.manifest.is_none()) {
            String::new()
        } else {
            token(&mut input)?
        };
        let doc = self.catalog.offline(Some((&p, &s)), &self.policy)?;
        let mut report = Report {
            release: doc.pointer.seq,
            withdrawn: doc.pointer.manifest.is_none(),
            file_bytes: len,
            ..Default::default()
        };
        let Some(root) = doc.pointer.manifest else {
            self.journal(&doc.pointer)?;
            return Ok(report);
        };
        if !doc.incoming {
            return Err(Error::Stale);
        }
        if len > self.quota {
            return Err(Error::Limit);
        }
        let r = self.routing;
        let mut contact: Contact =
            serde_json::from_slice(&block(&mut input, CONTROL)?).map_err(|_| Error::Invalid)?;
        if contact.from != peer
            || contact.to != r.id
            || contact.wants.len() > MAX_REQUESTS
            || contact.frames.len() > MAX_REQUESTS
            || contact.serial == 0
        {
            return Err(Error::Invalid);
        }
        let mut meta = Vec::new();
        let objects = graph(
            root,
            &doc.pointer.name,
            self.objects,
            Some(&mut input),
            &mut meta,
        )?;
        let mut unique = BTreeSet::new();
        if preserve.is_some() && !contact.frames.is_empty() {
            return Err(Error::Invalid);
        }
        let mut group_count = 0;
        for w in &mut contact.wants {
            if !w.groups.is_empty() {
                group_count += w.groups.len();
                if w.hops != 1 || group_count > MAX_REQUESTS {
                    return Err(Error::Invalid);
                }
                sparse::validate(
                    &w.groups,
                    objects.get(w.index as usize).ok_or(Error::Invalid)?.1,
                )?;
            }
            if w.index as usize >= objects.len()
                || !unique.insert(w.index)
                || w.path.last() != Some(&contact.from)
                || w.path.len() > w.hops as usize
                || w.hops as usize > MAX_ROUTE
                || w.path.iter().any(|id| !valid(id) || id == &r.id)
                || w.path.iter().collect::<BTreeSet<_>>().len() != w.path.len()
            {
                return Err(Error::Invalid);
            }
            w.until = w.until.min(self.expiry());
        }
        let mut expected = 0u64;
        if let Some(g) = &contact.sparse {
            if !unique.insert(g.index) {
                // A duplex encounter can request and supply disjoint groups
                // of the same object. Never accept a whole-object collision.
                let want = contact
                    .wants
                    .iter()
                    .find(|q| q.index == g.index)
                    .ok_or(Error::Invalid)?;
                if want.groups.is_empty()
                    || g.groups.len() > MAX_REQUESTS
                    || g.groups
                        .iter()
                        .any(|i| want.groups.binary_search(i).is_ok())
                {
                    return Err(Error::Invalid);
                }
            }
            let &(h, n) = objects.get(g.index as usize).ok_or(Error::Invalid)?;
            if !assembly
                .as_ref()
                .is_some_and(|a| (a.root, a.size) == (h, n))
            {
                return Err(Error::Stale);
            }
            expected = g.bytes(n)?;
        }
        for &i in &contact.frames {
            if !unique.insert(i) {
                return Err(Error::Invalid);
            }
            let (_, n) = objects.get(i as usize).ok_or(Error::Integrity)?;
            expected = expected.checked_add(pack_size(*n)).ok_or(Error::Limit)?;
        }
        use std::io::Seek;
        if input.stream_position()?.checked_add(expected) != Some(len) {
            return Err(Error::Integrity);
        }
        contact.wants.retain(|w| w.until > self.policy.now);
        self.catalog.accept_offline(&doc)?;
        let mut j = self.journal(&doc.pointer)?;
        if j.peers
            .get(peer)
            .is_some_and(|m| m.serial >= contact.serial)
        {
            return Err(Error::Stale);
        }
        let retained: usize = j
            .peers
            .iter()
            .filter(|(p, _)| p.as_str() != peer)
            .map(|(_, m)| m.pending.len())
            .sum();
        if retained + contact.wants.len() > MAX_REQUESTS {
            return Err(Error::Limit);
        }
        if let (Some(g), Some(a)) = (&contact.sparse, assembly) {
            if let Some(policy) = preserve {
                let flight = j
                    .flights
                    .get(peer)
                    .filter(|f| f.index == g.index)
                    .ok_or(Error::Stale)?;
                policy.admit(a, &g.groups, flight, assigned)?;
            }
            g.read(a, &mut input, &mut report, &mut cancel)?;
            if a.packed.is_some() {
                a.checkpoint()?;
            }
            j.tickets.remove(&g.index);
            if j.flights.get(peer).is_some_and(|f| f.index == g.index) {
                j.flights.remove(peer);
            }
            if a.report().missing_bytes == 0 {
                j.queued.remove(&g.index);
            }
            if report.payload > 0 {
                j.delivered.insert(peer.into(), self.policy.now);
            }
        }
        report.requests = contact.wants.len();
        let wanted: BTreeSet<_> = self.wanted.iter().copied().collect();
        let mut pending = BTreeMap::new();
        for w in j
            .peers
            .iter()
            .filter(|(p, _)| p.as_str() != peer)
            .flat_map(|(_, m)| &m.pending)
        {
            pending
                .entry(w.index)
                .and_modify(|t: &mut i64| *t = (*t).max(w.until))
                .or_insert(w.until);
        }
        let protected = pending
            .keys()
            .map(|&i| {
                objects
                    .get(i as usize)
                    .map(|(h, _)| blake3::Hash::from(*h).to_string())
                    .ok_or(Error::Integrity)
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let mut evictable = j
            .copies
            .keys()
            .filter(|k| !protected.contains(*k))
            .cloned()
            .collect::<Vec<_>>();
        let mut used = j.bytes();
        for i in contact.frames {
            check(&mut cancel)?;
            let (h, n) = objects[i as usize];
            let local = wanted.contains(&h) || j.queued.contains_key(&i);
            let mut frame = Read::take(&mut input, pack_size(n));
            let dir = if local { self.objects } else { &r.spool };
            let dest = path(dir, h);
            let key = blake3::Hash::from(h).to_string();
            let known = j.copies.contains_key(&key);
            if !local && !known && pending.contains_key(&i) && n <= r.cache_bytes {
                while n > r.cache_bytes.saturating_sub(used) || j.copies.len() >= MAX_REQUESTS {
                    let Some(old) = evictable.pop() else {
                        break;
                    };
                    used = used.saturating_sub(j.copies[&old].size);
                    j.evict(&r.spool, &old)?;
                }
            }
            let permitted = local
                || (r.cache_bytes > 0
                    && pending.contains_key(&i)
                    && (known
                        || (j.copies.len() < MAX_REQUESTS
                            && n <= r.cache_bytes.saturating_sub(used))));
            if permitted && !available(&dest, h, n, &mut cancel)? {
                let mut assembly = Assembly::new(&dest, h, n)?;
                assembly.ingest(&mut frame, |_| !cancel())?;
                let stats = assembly.report();
                if stats.missing_bytes == 0 && stats.skipped_files == 0 && frame.limit() == 0 {
                    if !local {
                        // Reserve space durably before renaming a verified temporary file.
                        if !known {
                            used += n;
                        }
                        j.copies.insert(
                            key,
                            CopyInfo {
                                size: n,
                                until: pending[&i].min(self.expiry()),
                            },
                        );
                        j.save(&r.spool)?;
                    }
                    assembly.publish(|_, _| !cancel())?;
                    j.queued.remove(&i);
                    j.tickets.remove(&i);
                    j.delivered.insert(peer.to_owned(), self.policy.now);
                    report.payload += n;
                } else {
                    report.damaged += 1;
                }
            } else {
                report.skipped += 1;
            }
            let mut buf = [0; 16384];
            while frame.limit() != 0 {
                check(&mut cancel)?;
                if frame.read(&mut buf)? == 0 {
                    return Err(Error::Integrity);
                }
            }
        }
        check(&mut cancel)?;
        j.peers.insert(
            peer.into(),
            Mailbox {
                serial: contact.serial,
                pending: contact.wants,
            },
        );
        j.save(&r.spool)?;
        report.cache_bytes = j.bytes();
        Ok(report)
    }
}

// KNX2 combines requests and replies. A store-only peer can still request
// groups. Check the same control fields as the importer, before staging.
#[cfg(feature = "swarm-tcp")]
pub(crate) fn carries_groups(mut bytes: &[u8]) -> Result<bool> {
    bytes = bytes.strip_prefix(b"KNX2").ok_or(Error::Invalid)?;
    let pointer = token(&mut bytes)?;
    if crate::Pointer::verify(&pointer).is_ok_and(|p| p.manifest.is_none()) {
        if !bytes.is_empty() {
            return Err(Error::Invalid);
        }
        return Ok(false);
    }
    token(&mut bytes)?;
    let contact: Contact =
        serde_json::from_slice(&block(&mut bytes, CONTROL)?).map_err(|_| Error::Invalid)?;
    Ok(contact.sparse.is_some() || !contact.frames.is_empty())
}

#[cfg(all(test, feature = "swarm-tcp"))]
#[test]
fn permissions_classify_knx2_control_before_staging() {
    let mut raw = b"KNX2".to_vec();
    put(&mut raw, b"pointer").unwrap();
    put(&mut raw, b"sources").unwrap();
    assert!(carries_groups(&raw).is_err());
    let contact = serde_json::json!({"from":"a","to":"b","serial":1,"wants":[],"frames":[]});
    let encode = |c: &serde_json::Value| {
        let mut packet = raw.clone();
        put(&mut packet, &serde_json::to_vec(c).unwrap()).unwrap();
        packet
    };
    assert!(!carries_groups(&encode(&contact)).unwrap());
    let mut full = contact.clone();
    full["frames"] = serde_json::json!([0]);
    assert!(carries_groups(&encode(&full)).unwrap());
    let mut partial = contact;
    partial["sparse"] = serde_json::json!({"index":0,"groups":[1,4]});
    assert!(carries_groups(&encode(&partial)).unwrap());
}
