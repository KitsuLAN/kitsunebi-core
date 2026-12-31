// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in public TCP transport for pinned participants. Call require_tls for mutual TLS 1.3.
#![doc = include_str!("../../../../../../SWARM_TCP.md")]
use super::*;
mod discovery;
mod economy;
mod handoff;
mod sync;
mod tls;
use std::{
    io::ErrorKind,
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const MAX_FILE: u64 = 4 * 1024 * 1024;
const MAX_ITEMS: usize = 64;
const CARD: u64 = 768 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Dedicated KNX2 staging directory. Excludes signed inventories and journals.
    pub staging_bytes: u64,
    pub bytes_per_second: u64,
    pub timeout: Duration,
    pub interval: Duration,
    /// Cooperative duty cycle of the entire worker, including I/O, from 1 to 100.
    pub active_percent: u8,
    pub preservation: Preservation,
    pub repair: Budget,
}

#[derive(Default, Debug)]
pub struct Stats {
    pub inventory_offers: u64,
    pub inventory_known: u64,
    pub inventory_bytes: u64,
    pub inventory_age_secs: u64,
    pub archive_scans: u64,
    pub archive_bad_bytes: u64,
    pub archive_unproven_bytes: u64,
    pub sent: u64,
    pub received: u64,
    pub contacts: u64,
    pub reports: u64,
    pub imported: u64,
    pub rebuilt: u64,
    pub failures: u64,
    pub policy_sent: u64,
    pub policy_received: u64,
    pub policy_conflicts: u64,
    pub policy_pending: u64,
    pub released_bytes: u64,
    pub handoff_bytes: u64,
    pub handoff_sent: u64,
    pub handoff_batches: u64,
    pub handoff_rates: BTreeMap<String, u64>,
    pub released_by_peer: BTreeMap<String, u64>,
    pub packed_bytes: u64,
    pub handoff_blocked: bool,
    pub copies_only: bool,
    pub online: BTreeMap<String, i64>,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
enum Kind {
    Inventory(usize, u64),
    Card(usize),
    Contact(usize, u64),
}
#[derive(Serialize, Deserialize)]
struct Offer {
    kind: Kind,
    len: u64,
    digest: [u8; 32],
}

struct Link<'a> {
    tls: Option<rustls::Connection>,
    stream: TcpStream,
    rate: u64,
    start: Instant,
    end: Instant,
    total: u64,
    stats: &'a mut Stats,
    cancel: &'a mut dyn FnMut() -> bool,
}

impl Link<'_> {
    fn wait(&mut self) -> Result<Duration> {
        loop {
            if (self.cancel)() {
                return Err(Error::Cancelled);
            }
            let now = Instant::now();
            let left = self
                .end
                .checked_duration_since(now)
                .filter(|d| !d.is_zero())
                .ok_or(Error::Transport)?;
            let due = Duration::from_secs_f64(self.total as f64 / self.rate as f64);
            let delay = due.saturating_sub(now.duration_since(self.start));
            if delay.is_zero() {
                return Ok(left);
            }
            thread::sleep(delay.min(left).min(Duration::from_millis(50)));
        }
    }
    fn send_wire(&mut self, mut b: &[u8]) -> Result<()> {
        while !b.is_empty() {
            let t = self.wait()?;
            self.stream
                .set_write_timeout(Some(t.min(Duration::from_millis(200))))?;
            let n = match self.stream.write(&b[..b.len().min(8192)]) {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                other => other?,
            };
            if n == 0 {
                return Err(Error::Transport);
            }
            self.total += n as u64;
            self.stats.sent += n as u64;
            b = &b[n..];
        }
        Ok(())
    }
    fn recv_wire(&mut self, mut b: &mut [u8]) -> Result<()> {
        while !b.is_empty() {
            let t = self.wait()?;
            self.stream
                .set_read_timeout(Some(t.min(Duration::from_millis(200))))?;
            let len = b.len().min(8192);
            let n = match self.stream.read(&mut b[..len]) {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                other => other?,
            };
            if n == 0 {
                return Err(Error::Transport);
            }
            self.total += n as u64;
            self.stats.received += n as u64;
            b = &mut b[n..];
        }
        Ok(())
    }
    fn signed(&mut self, key: &SigningKey, context: &[u8], body: &[u8]) -> Result<()> {
        let msg = [context, body].concat();
        self.send(&(body.len() as u32).to_le_bytes())?;
        self.send(body)?;
        self.send(&key.sign(&msg).to_bytes())
    }
    fn verified(&mut self, key: &VerifyingKey, context: &[u8]) -> Result<Vec<u8>> {
        let mut size = [0; 4];
        self.recv(&mut size)?;
        let len = u32::from_le_bytes(size) as usize;
        if len > 16384 {
            return Err(Error::Limit);
        }
        let mut body = vec![0; len];
        self.recv(&mut body)?;
        let mut sig = [0; 64];
        self.recv(&mut sig)?;
        key.verify_strict(&[context, &body].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| Error::Integrity)?;
        Ok(body)
    }
}

fn space(dir: &Path) -> Result<u64> {
    let mut total = 0;
    for k in 0..OBJECTS {
        let slot = dir.join(format!("slot-{k}"));
        if !fs::symlink_metadata(&slot)?.is_dir() {
            return Err(Error::Invalid);
        }
        for (i, e) in fs::read_dir(slot)?.enumerate() {
            let e = e?;
            if i >= 4096 || !e.file_type()?.is_file() {
                return Err(Error::Limit);
            }
            total += e.metadata()?.len();
        }
    }
    Ok(total)
}

/// One writer owns the local journals and the dedicated staging directory.
pub struct Node<'a> {
    tls: Option<std::sync::Arc<rustls::sign::CertifiedKey>>,
    gossip: Gossip<'a>,
    signing: &'a SigningKey,
    routes: [Relay<'a>; OBJECTS],
    dir: PathBuf,
    limits: Limits,
    pub stats: Stats,
    refresh: i64,
    receipts: economy::Receipts,
    stability: economy::Stability,
    discovery: Option<std::net::SocketAddrV4>,
    temporary: bool,
}

impl<'a> Node<'a> {
    pub fn new(
        gossip: &'a Gossip<'a>,
        signing: &'a SigningKey,
        routes: [Relay<'a>; 5],
        dir: &Path,
        limits: Limits,
    ) -> Result<Self> {
        if limits.bytes_per_second == 0
            || !(1..=100).contains(&limits.active_percent)
            || limits.timeout.is_zero()
            || limits.timeout > Duration::from_secs(300)
            || limits.interval < Duration::from_millis(10)
            || limits.interval > Duration::from_secs(3600)
            || !fs::symlink_metadata(dir)?.is_dir()
            || fs::canonicalize(dir)? == gossip.state
            || !gossip.peers.iter().any(|p| {
                p.member.id == gossip.owner
                    && p.key == signing.verifying_key()
                    && (gossip.stores(p) || gossip.allowed(p, Right::Relay))
            })
        {
            return Err(Error::Invalid);
        }
        let marker = dir.join("permissions.scope");
        if gossip.permissions.is_none() && marker.try_exists()? {
            return Err(Error::Stale);
        }
        let mut spools = BTreeSet::new();
        for (k, r) in routes.iter().enumerate() {
            gossip.now(r)?;
            if r.quota == 0
                || r.quota > MAX_FILE
                || r.routing.peers != routes[0].routing.peers
                || !spools.insert(fs::canonicalize(&r.routing.spool)?)
            {
                return Err(Error::Invalid);
            }
            fs::create_dir_all(dir.join(format!("slot-{k}")))?;
        }
        let reserve = routes
            .iter()
            .map(|r| {
                r.quota
                    .saturating_mul(r.routing.peers.len() as u64)
                    .saturating_add(CARD)
            })
            .max()
            .unwrap_or_default();
        if space(dir)? > limits.staging_bytes
            || limits.staging_bytes < reserve + MAX_FILE.min(routes[0].quota.max(CARD))
        {
            return Err(Error::Limit);
        }
        if gossip.permissions.is_some() {
            if !marker.try_exists()? && space(dir)? != 0 {
                return Err(Error::Stale);
            }
            let mut binding = gossip.scope.to_vec();
            binding.extend_from_slice(gossip.owner.as_bytes());
            freeze(dir, "permissions.scope", &binding)?;
        }
        Ok(Self {
            tls: if gossip.permissions.is_some() {
                Some(tls::identity(signing)?)
            } else {
                None
            },
            gossip: gossip.clone(),
            signing,
            routes,
            dir: fs::canonicalize(dir)?,
            limits,
            stats: Stats::default(),
            refresh: 0,
            receipts: Default::default(),
            stability: Default::default(),
            discovery: None,
            temporary: false,
        })
    }

    /// Consume this node and require TLS 1.3 with enrolled Ed25519 keys on
    /// every inbound and outbound socket. No probing or cleartext fallback.
    pub fn require_tls(mut self) -> Result<Self> {
        self.tls = Some(tls::identity(self.signing)?);
        Ok(self)
    }

    /// Discover approved neighbors without static endpoints on a private IPv4 /24.
    /// Requires mutual TLS. Only run/run_observed open the multicast socket.
    pub fn enable_lan_discovery(&mut self, group: SocketAddr) -> Result<()> {
        let SocketAddr::V4(group) = group else {
            return Err(Error::Invalid);
        };
        if self.tls.is_none() || group.ip().octets()[..2] != [239, 255] || group.port() < 1024 {
            return Err(Error::Invalid);
        }
        self.discovery = Some(group);
        Ok(())
    }

    /// Opt in only for dedicated temporary helper journals. After sustained
    /// verified placement the worker may discard their packed groups.
    pub fn temporary_helper(mut self) -> Result<Self> {
        if !self
            .gossip
            .member(&self.gossip.owner)
            .is_some_and(|m| m.helper)
        {
            return Err(Error::Invalid);
        }
        self.temporary = true;
        Ok(self)
    }

    fn reload_policy(&mut self) -> Result<()> {
        let old = self.gossip.head;
        self.gossip.refresh_permissions()?;
        if old != self.gossip.head {
            self.receipts = Default::default();
            self.stability = Default::default();
            self.stats.online.clear();
            self.stats.handoff_rates.clear();
            self.stats.handoff_blocked = false;
            self.refresh = 0;
        }
        if !self.gossip.peers.iter().any(|p| {
            p.member.id == self.gossip.owner
                && (self.gossip.stores(p) || self.gossip.allowed(p, Right::Relay))
        }) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Set the trusted application clock before each encounter.
    pub fn set_time(&mut self, now: i64) {
        for r in &mut self.routes {
            r.policy.now = now;
        }
    }

    fn neighbors(&self) -> Vec<String> {
        let g = &self.gossip;
        let configured = &self.routes[0].routing.peers;
        if g.changes.via.is_empty() && g.changes.retired.is_empty() {
            return configured.clone();
        }
        g.peers
            .iter()
            .filter(|p| {
                let id = &p.member.id;
                id != &g.owner
                    && (g.stores(p) || g.allowed(p, Right::Relay))
                    && (g
                        .changes
                        .via
                        .get(id)
                        .is_some_and(|via| via.contains(&g.owner))
                        || (configured.contains(id)
                            && g.changes
                                .via
                                .get(&g.owner)
                                .is_none_or(|via| via.contains(id))))
            })
            .map(|p| p.member.id.clone())
            .collect()
    }
    fn reserve(&self) -> u64 {
        let count = self.neighbors().len() as u64;
        self.routes
            .iter()
            .map(|r| r.quota.saturating_mul(count).saturating_add(CARD))
            .max()
            .unwrap_or_default()
    }

    fn file(&self, kind: Kind, peer: &str, out: bool) -> Result<PathBuf> {
        let (scope, seq, _) = &self.gossip.release;
        let (from, to) = if out {
            (self.gossip.owner.as_str(), peer)
        } else {
            (peer, self.gossip.owner.as_str())
        };
        let (slot, name) = match kind {
            Kind::Inventory(i, _) => {
                return Ok(self
                    .gossip
                    .state
                    .join(&self.gossip.peers.get(i).ok_or(Error::Invalid)?.file));
            }
            Kind::Card(k) => (k, format!("{scope}.{from}.knh")),
            Kind::Contact(k, s) if s != 0 => (k, format!("{scope}.{from}.{to}.{seq}.{s}.knx")),
            _ => return Err(Error::Invalid),
        };
        if slot >= OBJECTS {
            return Err(Error::Invalid);
        }
        Ok(self.dir.join(format!("slot-{slot}")).join(name))
    }

    fn check_transfer(&self, from: &str, to: &str, kind: Kind, body: &[u8]) -> Result<()> {
        if self.gossip.permissions.is_none() {
            return Ok(());
        }
        let peer = |id: &str| {
            self.gossip
                .peers
                .iter()
                .find(|p| p.member.id == id)
                .ok_or(Error::Invalid)
        };
        let source = peer(from)?;
        let dest = peer(to)?;
        let relay = self.gossip.allowed(source, Right::Relay);
        match kind {
            Kind::Inventory(i, _)
                if !relay && self.gossip.peers.get(i).is_none_or(|p| p.member.id != from) =>
            {
                Err(Error::Invalid)
            }
            Kind::Contact(..)
                if !relay || !(self.gossip.stores(dest) || self.gossip.repairs(dest)) =>
            {
                if crate::portable::exchange::relay::carries_groups(body)? {
                    return Err(Error::Invalid);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn offers(&self, peer: &str, now: i64) -> Result<Vec<Offer>> {
        let mut list = Vec::new();
        let offer = |kind, bytes: &[u8]| Offer {
            kind,
            len: bytes.len() as u64,
            digest: *blake3::hash(bytes).as_bytes(),
        };
        let forward =
            self.gossip.permissions.as_ref().is_none_or(|acl| {
                acl.allows(self.signing.verifying_key().as_bytes(), Right::Relay)
            });
        for (i, p) in self.gossip.peers.iter().enumerate() {
            if !forward && p.member.id != self.gossip.owner {
                continue;
            }
            if let Some(r) = self.gossip.local(p, now)?.filter(|r| r.until > now) {
                list.push(offer(Kind::Inventory(i, r.rank.0), &r.bytes));
            }
        }
        let (scope, seq, _) = &self.gossip.release;
        for k in 0..OBJECTS {
            let card = Kind::Card(k);
            let path = self.file(card, peer, true)?;
            if path.try_exists()? {
                list.push(offer(card, &read(&path, CARD)?));
            }
            let prefix = format!("{scope}.{}.{peer}.{seq}.", self.gossip.owner);
            let mut serials = BTreeSet::new();
            for entry in fs::read_dir(self.dir.join(format!("slot-{k}")))? {
                let name = entry?.file_name();
                if let Some(s) = name
                    .to_str()
                    .and_then(|n| n.strip_prefix(&prefix))
                    .and_then(|n| n.strip_suffix(".knx"))
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    serials.insert(s);
                }
            }
            for serial in serials.into_iter().take(5) {
                let kind = Kind::Contact(k, serial);
                let body = read(&self.file(kind, peer, true)?, MAX_FILE)?;
                self.check_transfer(&self.gossip.owner, peer, kind, &body)?;
                list.push(offer(kind, &body));
            }
        }
        Ok(list)
    }

    fn push(
        &self,
        link: &mut Link<'_>,
        p: &Peer,
        ctx: &[u8],
        now: i64,
        receipts: &mut economy::Receipts,
    ) -> Result<()> {
        let mut offers = self.offers(&p.member.id, now)?;
        receipts.select(&p.member.id, &mut offers, now, self.gossip.ttl);
        let bytes = serde_json::to_vec(&offers).map_err(|_| Error::Invalid)?;
        link.signed(self.signing, ctx, &bytes)?;
        let tag = [ctx, blake3::hash(&bytes).as_bytes()].concat();
        let want = link.verified(&p.key, &[&tag[..], b"want"].concat())?;
        if want.len() != offers.len() || want.iter().any(|&v| v > 2) {
            return Err(Error::Invalid);
        }
        for (o, &requested) in offers.iter().zip(&want) {
            if matches!(o.kind, Kind::Inventory(..)) {
                link.stats.inventory_offers += 1;
                link.stats.inventory_known += u64::from(requested == 0);
                if requested == 1 {
                    link.stats.inventory_bytes += o.len;
                }
            }
            if requested == 1 {
                let b = read(&self.file(o.kind, &p.member.id, true)?, MAX_FILE)?;
                if b.len() as u64 != o.len || blake3::hash(&b).as_bytes() != &o.digest {
                    return Err(Error::Stale);
                }
                link.send(&b)?;
            }
        }
        if link.verified(&p.key, &[&tag[..], b"ack"].concat())? != want {
            return Err(Error::Integrity);
        }
        for (o, flag) in offers.iter().zip(want) {
            receipts.confirm(&p.member.id, o, flag, now);
            if flag <= 1 && matches!(o.kind, Kind::Contact(..)) {
                fs::remove_file(self.file(o.kind, &p.member.id, true)?)?;
            }
        }
        Ok(())
    }

    fn pull(
        &self,
        link: &mut Link<'_>,
        p: &Peer,
        ctx: &[u8],
        now: i64,
        receipts: &mut economy::Receipts,
    ) -> Result<()> {
        let bytes = link.verified(&p.key, ctx)?;
        let offers: Vec<Offer> = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if offers.len() > MAX_ITEMS {
            return Err(Error::Limit);
        }
        let tag = [ctx, blake3::hash(&bytes).as_bytes()].concat();
        // Preserve room for local replies even when the last input fills the inbox.
        let mut free = self
            .limits
            .staging_bytes
            .saturating_sub(space(&self.dir)?)
            .saturating_sub(self.reserve());
        let mut unique = BTreeSet::new();
        let mut want = Vec::new();
        let mut blocked = [false; OBJECTS];
        let mut previous = [0; OBJECTS];
        let mut consumed = [None; OBJECTS];
        for o in &offers {
            let path = self.file(o.kind, &p.member.id, false)?;
            if !unique.insert(path.clone()) || o.len == 0 || o.len > MAX_FILE {
                return Err(Error::Invalid);
            }
            // A lost ACK can leave a completed packet in the sender's outbox.
            // Never import it twice or admit a later serial ahead of a deferred one.
            if let Kind::Contact(k, serial) = o.kind {
                if serial <= previous[k] {
                    return Err(Error::Invalid);
                }
                previous[k] = serial;
                let last = match consumed[k] {
                    Some(n) => n,
                    None => {
                        let mut routing = self.routes[k].routing.clone();
                        routing.peers = self.neighbors();
                        let route = Relay {
                            routing: &routing,
                            ..self.routes[k].clone()
                        };
                        let n = route
                            .received_serials()?
                            .get(&p.member.id)
                            .copied()
                            .unwrap_or_default();
                        consumed[k] = Some(n);
                        n
                    }
                };
                if serial <= last {
                    want.push(0);
                    continue;
                }
                if blocked[k] || o.len > self.routes[k].quota {
                    blocked[k] = true;
                    want.push(2);
                    continue;
                }
            }
            let flag = match o.kind {
                Kind::Inventory(i, version) => {
                    if o.len > LIMIT {
                        return Err(Error::Limit);
                    }
                    u8::from(
                        self.gossip
                            .local(&self.gossip.peers[i], now)?
                            .is_none_or(|r| {
                                r.rank.0 < version
                                    || (r.rank.0 == version
                                        && blake3::hash(&r.bytes).as_bytes() != &o.digest)
                            }),
                    )
                }
                _ => {
                    if matches!(o.kind, Kind::Card(_)) && o.len > CARD {
                        return Err(Error::Limit);
                    }
                    if path.try_exists()?
                        && blake3::hash(&read(&path, MAX_FILE)?).as_bytes() == &o.digest
                    {
                        0
                    } else if o.len > free {
                        2
                    } else {
                        free -= o.len;
                        1
                    }
                }
            };
            if let Kind::Contact(k, _) = o.kind {
                blocked[k] = flag == 2;
            }
            want.push(flag);
        }
        link.signed(self.signing, &[&tag[..], b"want"].concat(), &want)?;
        for (o, &flag) in offers.iter().zip(&want) {
            if flag != 1 {
                continue;
            }
            let mut b = vec![0; o.len as usize];
            link.recv(&mut b)?;
            if blake3::hash(&b).as_bytes() != &o.digest {
                return Err(Error::Integrity);
            }
            self.check_transfer(&p.member.id, &self.gossip.owner, o.kind, &b)?;
            match o.kind {
                Kind::Inventory(i, version) => {
                    let src = &self.gossip.peers[i];
                    let r = self.gossip.parse(src, b, now)?;
                    if r.rank.0 != version {
                        return Err(Error::Invalid);
                    }
                    if self
                        .gossip
                        .local(src, now)?
                        .is_none_or(|prev| prev.rank < r.rank)
                    {
                        save(&self.gossip.state, &src.file, &r.bytes)?;
                        link.stats.inventory_age_secs += now.abs_diff(r.at);
                        link.stats.reports += 1;
                    }
                }
                _ => {
                    let path = self.file(o.kind, &p.member.id, false)?;
                    save(
                        parent(&path),
                        path.file_name()
                            .and_then(|v| v.to_str())
                            .ok_or(Error::Invalid)?,
                        &b,
                    )?;
                    if matches!(o.kind, Kind::Contact(..)) {
                        link.stats.contacts += 1;
                    }
                }
            }
        }
        // A signed offer is also evidence that this neighbor knows the digest.
        // This is a short-lived send hint only, never evidence of coverage.
        for (o, &requested) in offers.iter().zip(&want) {
            receipts.confirm(&p.member.id, o, requested, now);
        }
        link.signed(self.signing, &[&tag[..], b"ack"].concat(), &want)
    }

    /// Mutual proof of possession binds both nonces, identities and campaign.
    /// On outbound sockets require the configured peer ID.
    pub fn exchange(
        &mut self,
        stream: TcpStream,
        expected: Option<&str>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<String> {
        self.exchange_inner(stream, expected, &mut cancel, None)
    }

    fn exchange_inner(
        &mut self,
        stream: TcpStream,
        expected: Option<&str>,
        mut cancel: impl FnMut() -> bool,
        storage: Option<handoff::Storage<'_>>,
    ) -> Result<String> {
        self.reload_policy()?;
        let now = self.gossip.now(&self.routes[0])?;
        if space(&self.dir)? > self.limits.staging_bytes {
            return Err(Error::Limit);
        }
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        let mut stats = Stats::default();
        let start = Instant::now();
        let neighbors = self.neighbors();
        let tls = self
            .tls
            .as_ref()
            .map(|local| {
                let allowed = self
                    .gossip
                    .peers
                    .iter()
                    .filter(|p| {
                        let id = &p.member.id;
                        *id != self.gossip.owner
                            && (self.gossip.stores(p) || self.gossip.allowed(p, Right::Relay))
                            && neighbors.contains(id)
                            && expected.is_none_or(|e| e == id)
                    })
                    .map(|p| &p.key);
                tls::connection(local.clone(), allowed, expected.is_some(), true)
            })
            .transpose()?;
        let mut link = Link {
            tls,
            stream,
            rate: self.limits.bytes_per_second,
            start,
            end: start + self.limits.timeout,
            total: 0,
            stats: &mut stats,
            cancel: &mut cancel,
        };
        let result = (|| {
            let binding = link.handshake()?;
            let mut hello = [0; 68];
            let magic = if self.gossip.permissions.is_some() {
                b"KPS1"
            } else {
                b"KNS1"
            };
            hello[..4].copy_from_slice(magic);
            hello[4..36].copy_from_slice(self.signing.verifying_key().as_bytes());
            getrandom::fill(&mut hello[36..]).map_err(|_| Error::Transport)?;
            let mut remote = [0; 68];
            link.send(&hello)?;
            link.recv(&mut remote)?;
            let index = self
                .gossip
                .peers
                .iter()
                .position(|p| p.key.as_bytes() == &remote[4..36])
                .ok_or(Error::Invalid)?;
            let peer = &self.gossip.peers[index];
            let id = &peer.member.id;
            if &remote[..4] != magic
                || !link.matches_identity(&peer.key)
                || expected.is_some_and(|e| e != id)
                || !neighbors.contains(id)
            {
                return Err(Error::Invalid);
            }
            if self.gossip.permissions.is_some() {
                let before = self.gossip.head;
                let sync = self.sync_policy(&mut link);
                if self.gossip.head != before {
                    self.receipts = Default::default();
                    self.stability = Default::default();
                    self.stats.online.clear();
                    self.stats.handoff_rates.clear();
                    self.refresh = 0;
                }
                sync?;
                self.gossip.check_tip()?;
            }
            let peer = self
                .gossip
                .peers
                .iter()
                .find(|p| p.key.as_bytes() == &remote[4..36])
                .ok_or(Error::Stale)?;
            let id = &peer.member.id;
            if !self.neighbors().contains(id)
                || !(self.gossip.stores(peer) || self.gossip.allowed(peer, Right::Relay))
            {
                return Err(Error::Stale);
            }
            let context = |a: &[u8], b: &[u8]| {
                [
                    b"Kitsunebi/TCP/1\0".as_slice(),
                    &self.gossip.head,
                    &binding,
                    a,
                    b,
                ]
                .concat()
            };
            let mine = context(&hello, &remote);
            let theirs = context(&remote, &hello);
            link.signed(self.signing, &mine, b"hello")?;
            if link.verified(&peer.key, &theirs)? != b"hello" {
                return Err(Error::Integrity);
            }
            if link.reconciles() {
                self.sync_catalog(&mut link)?;
            }
            let mut receipts = std::mem::take(&mut self.receipts);
            let exchanged = (|| -> Result<()> {
                if expected.is_some() {
                    self.push(&mut link, peer, &mine, now, &mut receipts)?;
                    self.pull(&mut link, peer, &theirs, now, &mut receipts)?;
                } else {
                    self.pull(&mut link, peer, &theirs, now, &mut receipts)?;
                    self.push(&mut link, peer, &mine, now, &mut receipts)?;
                }
                Ok(())
            })();
            self.receipts = receipts;
            exchanged?;
            if let Some(h) = self.gossip.handoff().filter(|h| {
                let owner = &self.gossip.owner;
                if h.shared() {
                    self.gossip.stores(peer)
                        && self
                            .gossip
                            .peers
                            .iter()
                            .any(|p| p.member.id == *owner && self.gossip.stores(p))
                } else if h.to == "*" {
                    (h.from == *owner && self.gossip.stores(peer))
                        || (h.from == *id
                            && self
                                .gossip
                                .peers
                                .iter()
                                .any(|p| p.member.id == *owner && self.gossip.stores(p)))
                } else {
                    (h.from == *owner && h.to == *id) || (h.to == *owner && h.from == *id)
                }
            }) {
                let mut remote = [0; 1];
                link.send(&[u8::from(storage.is_some())])?;
                link.recv(&mut remote)?;
                if let Some(storage) = storage.filter(|_| remote == [1]) {
                    self.transfer(h, storage, &mut link, peer, &mine, &theirs)?;
                }
            }
            link.finish_tls()?;
            link.wait()?;
            Ok(id.clone())
        })();
        self.stats.policy_sent += stats.policy_sent;
        self.stats.policy_received += stats.policy_received;
        self.stats.policy_conflicts += stats.policy_conflicts;
        self.stats.policy_pending += stats.policy_pending;
        self.stats.released_bytes += stats.released_bytes;
        self.stats.handoff_bytes += stats.handoff_bytes;
        self.stats.handoff_sent += stats.handoff_sent;
        self.stats.handoff_batches += stats.handoff_batches;
        for (id, sample) in stats.handoff_rates {
            self.stats
                .handoff_rates
                .entry(id)
                .and_modify(|r| *r = (*r * 3 + sample) / 4)
                .or_insert(sample);
        }
        for (id, n) in stats.released_by_peer {
            *self.stats.released_by_peer.entry(id).or_default() += n;
        }
        if stats.released_bytes > 0 || stats.handoff_bytes > 0 {
            self.refresh = 0;
        }
        self.stats.handoff_blocked =
            stats.handoff_blocked || (self.stats.handoff_blocked && stats.released_bytes == 0);
        self.stats.sent += stats.sent;
        self.stats.received += stats.received;
        self.stats.contacts += stats.contacts;
        self.stats.inventory_offers += stats.inventory_offers;
        self.stats.inventory_known += stats.inventory_known;
        self.stats.inventory_bytes += stats.inventory_bytes;
        self.stats.inventory_age_secs += stats.inventory_age_secs;
        self.stats.reports += stats.reports;
        if let Ok(ref id) = result {
            self.stats.online.insert(id.clone(), now);
        }
        result
    }

    /// Drive local work once. Run serially with exchange on the same thread.
    pub fn advance(
        &mut self,
        site: &mut Keeper,
        mut open: impl FnMut(&str, usize) -> Result<Assembly>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<bool> {
        self.reload_policy()?;
        self.stats.packed_bytes = site.packed_bytes()?;
        if self.stats.handoff_blocked && !self.gossip.handoff_allowed()? {
            self.stats.handoff_blocked = false;
        }
        let ceiling = site.member.capacity;
        if self.gossip.permissions.is_some() {
            let signed = self.gossip.member(site.id()).ok_or(Error::Invalid)?.bytes;
            site.member.capacity = ceiling
                .min(signed)
                .min(self.limits.preservation.storage_bytes);
        }
        let result = self.advance_current(site, &mut open, &mut cancel);
        site.member.capacity = ceiling;
        result
    }

    // Refresh the on-disk proof table and reuse the signed inventory scan.
    // The in-memory presence bitmap must not suppress a verified replacement
    // of a slot that has failed authentication since the journal was opened.
    fn scrub_archive(
        &mut self,
        site: &mut Keeper,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<()> {
        for a in site.slots.values_mut() {
            if cancel() {
                return Err(Error::Cancelled);
            }
            a.retain_proofs(64 * 1024 * 1024)?;
        }
        let (_, observed) =
            self.gossip
                .announce_observed(&self.routes[0], site, self.signing, &mut *cancel)?;
        let mut unproven = 0;
        for (&slot, a) in &mut site.slots {
            let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
            for i in 0..a.size.div_ceil(G) {
                if cancel() {
                    return Err(Error::Cancelled);
                }
                if !a.present(i as usize) || observed.coverage[slot].has(i) {
                    continue;
                }
                let at = i * G;
                let len = G.min(a.size - at);
                match j.read_group(*t, at) {
                    Ok(_) => unproven += len,
                    Err(Error::Integrity) => {
                        a.seen[i as usize / 64] &= !(1u64 << (i % 64));
                        a.report.missing_bytes += len;
                        a.report.corrupt_groups += 1;
                        self.stats.archive_bad_bytes += len;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        self.stats.archive_unproven_bytes = unproven;
        self.stats.archive_scans += 1;
        Ok(())
    }

    fn advance_current(
        &mut self,
        site: &mut Keeper,
        mut open: impl FnMut(&str, usize) -> Result<Assembly>,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<bool> {
        let now = self.gossip.now(&self.routes[0])?;
        if site.id() != self.gossip.owner {
            return Err(Error::Invalid);
        }
        self.stats
            .online
            .retain(|_, at| now.saturating_sub(*at) < self.gossip.ttl);
        if now >= self.refresh {
            if self.gossip.community
                && self
                    .gossip
                    .peers
                    .iter()
                    .any(|p| p.member.id == site.id() && self.gossip.stores(p))
            {
                self.scrub_archive(site, &mut cancel)?;
            } else {
                self.gossip
                    .announce(&self.routes[0], site, self.signing, &mut cancel)?;
            }
            self.refresh = now.saturating_add((self.gossip.ttl / 2).max(1));
            if self.gossip.handoff().is_some_and(Handoff::quorum) {
                self.refresh = self.refresh.min(self.gossip.epoch_end(now));
            }
        }
        self.stats.copies_only = false;
        let work = match self.gossip.lease(&self.routes[0], &mut cancel) {
            Ok(w) => w,
            Err(Error::Stale | Error::Limit) => {
                self.stability = Default::default();
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        self.stats.copies_only = work.copies_only();
        let ready = work.placement().observed.meets(self.gossip.campaign.goal);
        if self.temporary {
            let helper = self
                .gossip
                .peers
                .iter()
                .any(|p| p.member.id == site.id() && self.gossip.repairs(p));
            if self
                .stability
                .reclaim(ready && helper, now, (self.gossip.ttl / 4).clamp(2, 30))
                && self.stats.packed_bytes > 0
            {
                work.check(&self.routes[0], &self.dir)?;
                economy::trim(site, &mut cancel)?;
                self.stats.packed_bytes = site.packed_bytes()?;
            }
            if !helper || work.helper().is_none_or(|h| h.participant() != site.id()) {
                self.stability.candidate = None;
            } else if !self.stability.settled(
                &work.outputs,
                now,
                (self.gossip.ttl / 10).clamp(1, 5),
            ) {
                return Ok(ready);
            }
        }
        let Some(assignment) = work.assignment(site.id()) else {
            return Ok(ready);
        };
        if work.placement().observed.participants.lost.is_empty() {
            return Ok(false);
        }
        let mut imported = 0;
        let peers = self.neighbors();
        if peers.is_empty() {
            return Ok(ready);
        }
        for (k, base) in self.routes.iter().enumerate() {
            let routing = crate::portable::exchange::relay::Routing {
                peers: peers.clone(),
                ..base.routing.clone()
            };
            let r = &Relay {
                routing: &routing,
                ..base.clone()
            };
            if assignment.object_bytes(k) == Some(0) {
                continue;
            }
            if site.assembly(k).is_none() {
                let a = open(site.id(), k)?;
                if (a.root, a.size) != assignment.archive().objects()[k] {
                    return Err(Error::Stale);
                }
                site.attach(a)?;
            }
            let reserve = r
                .quota
                .saturating_mul(r.routing.peers.len() as u64)
                .saturating_add(CARD);
            if space(&self.dir)?.saturating_add(reserve) > self.limits.staging_bytes {
                // Continue exchanging queued contacts so the next pass can make room.
                break;
            }
            let mut preservation = self.limits.preservation;
            if self.gossip.permissions.as_ref().is_some_and(|acl| {
                !acl.allows(self.signing.verifying_key().as_bytes(), Right::Relay)
            }) {
                preservation.upload_bytes = 0;
            }
            let m = work.meet_inner(
                r,
                &self.dir,
                site.assembly_mut(k).ok_or(Error::Invalid)?,
                preservation,
                &mut cancel,
            )?;
            imported += m.received;
            if m.imported > 0 || m.ignored > 0 {
                let serials = r.received_serials()?;
                let (scope, seq, _) = &self.gossip.release;
                for entry in fs::read_dir(self.dir.join(format!("slot-{k}")))? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let Some(rest) = name
                        .to_str()
                        .and_then(|n| n.strip_prefix(&format!("{scope}.")))
                    else {
                        continue;
                    };
                    let Some((from, tail)) = rest.split_once('.') else {
                        continue;
                    };
                    let Some(&last) = serials.get(from) else {
                        continue;
                    };
                    if tail
                        .strip_prefix(&format!("{}.{seq}.", site.id()))
                        .and_then(|s| s.strip_suffix(".knx"))
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_some_and(|n| n <= last)
                    {
                        fs::remove_file(entry.path())?;
                    }
                }
            }
        }
        self.stats.imported += imported;
        if work.helper().is_some_and(|h| h.participant() == site.id()) {
            let p = work.rebuild(
                &self.routes[0],
                &self.dir,
                site,
                self.limits.repair,
                &mut open,
                &mut cancel,
            )?;
            self.stats.rebuilt += p.rebuilt_bytes;
        } else if imported > 0 {
            self.gossip
                .announce(&self.routes[0], site, self.signing, &mut cancel)?;
        }
        Ok(ready)
    }

    /// Blocking cooperative worker. Only dial explicitly approved, pinned endpoints.
    /// Lower IDs dial higher IDs. One active connection at a time. Larger rosters can poll between disk passes.
    pub fn run(
        &mut self,
        listener: &TcpListener,
        endpoints: &BTreeMap<String, SocketAddr>,
        site: &mut Keeper,
        open: impl FnMut(&str, usize) -> Result<Assembly>,
        clock: impl FnMut() -> i64,
        stop: impl FnMut() -> bool,
    ) -> Result<()> {
        self.run_observed(listener, endpoints, site, open, clock, stop, |_, _| Ok(()))
    }

    /// Report a completed local pass and the most recent assessment before polling TCP.
    #[allow(clippy::too_many_arguments)]
    pub fn run_observed(
        &mut self,
        listener: &TcpListener,
        endpoints: &BTreeMap<String, SocketAddr>,
        site: &mut Keeper,
        mut open: impl FnMut(&str, usize) -> Result<Assembly>,
        mut clock: impl FnMut() -> i64,
        mut stop: impl FnMut() -> bool,
        mut observe: impl FnMut(&Stats, bool) -> Result<()>,
    ) -> Result<()> {
        if endpoints.keys().any(|id| {
            !self.routes[0].routing.peers.contains(id)
                || !(self.gossip.members().any(|p| p == id)
                    || self.gossip.changes.retired.contains_key(id))
        }) {
            return Err(Error::Invalid);
        }
        listener.set_nonblocking(true)?;
        let mut lan = self
            .discovery
            .map(|g| discovery::Discovery::open(g, listener))
            .transpose()?;
        let mut next = 0;
        let mut inbound = false;
        let mut next_pass = Instant::now();
        let mut healthy = false;
        while !stop() {
            let start = Instant::now();
            self.set_time(clock());
            // Poll contacts between local scans. Keep policy, handoff and
            // heartbeat deadlines independent of the disk cadence.
            let batch = self.gossip.peers.len() >= 8
                && self.gossip.ttl >= 8
                && self.gossip.handoff().is_none();
            if !batch || start >= next_pass || self.routes[0].policy.now >= self.refresh {
                match self.advance(site, &mut open, &mut stop) {
                    Err(Error::Cancelled) => return Ok(()),
                    Err(Error::Stale)
                        if self.gossip.permissions.is_some()
                            && self.gossip.next_policy().try_exists()? =>
                    {
                        continue;
                    }
                    other => {
                        healthy = other?;
                        observe(&self.stats, healthy)?;
                    }
                }
                // Above the legacy roster size a full placement pass and
                // status checkpoint per second can starve the TCP loop.
                // New policies, heartbeats and handoffs retain their deadlines.
                let seconds = if self.gossip.peers.len() > 33 {
                    (self.gossip.ttl as u64 / 8).clamp(1, 10)
                } else {
                    1
                };
                next_pass = Instant::now() + Duration::from_secs(seconds);
            }
            self.set_time(clock());
            if let Some(lan) = &mut lan {
                if lan.poll(self, endpoints, self.routes[0].policy.now) {
                    self.stats.failures += 1;
                }
            }
            let dial: Vec<_> = endpoints
                .iter()
                .chain(lan.iter().flat_map(discovery::Discovery::entries))
                .filter(|(id, _)| {
                    self.gossip
                        .changes
                        .via
                        .get(&self.gossip.owner)
                        .map_or(**id > self.gossip.owner, |via| via.contains(*id))
                })
                .collect();
            let accepted = if !inbound || dial.is_empty() {
                match listener.accept() {
                    Ok((s, _)) => Some(s),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => None,
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };
            inbound = accepted.is_some();
            let pending = self.stats.policy_pending;
            let result = if let Some(s) = accepted {
                self.exchange_inner(s, None, &mut stop, Some((site, &mut open, &mut clock)))
            } else if !dial.is_empty() {
                let (id, addr) = dial[next % dial.len()];
                next = (next + 1) % dial.len();
                if !self.neighbors().contains(id) {
                    Ok(String::new())
                } else {
                    TcpStream::connect_timeout(
                        addr,
                        if endpoints.contains_key(id) {
                            self.limits.timeout
                        } else {
                            self.limits.timeout.min(Duration::from_secs(1))
                        },
                    )
                    .map_err(Error::Io)
                    .and_then(|s| {
                        self.exchange_inner(
                            s,
                            Some(id),
                            &mut stop,
                            Some((site, &mut open, &mut clock)),
                        )
                    })
                }
            } else {
                Ok(String::new())
            };
            match result {
                Err(Error::Cancelled) => return Ok(()),
                Err(Error::Withdrawn(n)) => return Err(Error::Withdrawn(n)),
                Err(Error::Stale) if self.stats.policy_pending != pending => (),
                Err(_) => self.stats.failures += 1,
                Ok(_) => (),
            }
            let percent = u32::from(self.limits.active_percent);
            let cooldown = start.elapsed().saturating_mul(100 - percent) / percent;
            // One serial worker has to cover all its neighbors, including
            // inbound polls. Keep the signed lifetime and duty-cycle bound.
            let delay = poll_delay(
                self.limits.interval,
                self.gossip.ttl,
                self.gossip.peers.len(),
                endpoints.len() + lan.as_ref().map_or(0, |d| d.entries().count()),
                dial.len(),
                batch && healthy && !inbound,
            );
            let until = Instant::now() + delay.max(cooldown);
            while !stop() && Instant::now() < until {
                thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50)),
                );
            }
        }
        Ok(())
    }
}

fn poll_delay(
    interval: Duration,
    ttl: i64,
    members: usize,
    degree: usize,
    outbound: usize,
    idle: bool,
) -> Duration {
    let ms = ttl as u64 * 1000;
    if members >= 16 && ttl >= 8 {
        // Reserve time for signing, storage and multiple hops. Inbound-only
        // leaves must wake promptly or they serialize the whole hub's sweep.
        let budget = if outbound == 0 {
            10
        } else {
            (ms / (64 * degree.max(1) as u64)).clamp(10, 100)
        };
        let base = interval.min(Duration::from_millis(budget));
        return if idle && outbound > 0 {
            base.max(Duration::from_millis(
                (ms / (32 * degree.max(1) as u64)).min(150),
            ))
        } else {
            base
        };
    }
    if idle && outbound > 0 {
        interval.max(Duration::from_millis((ms / (8 * outbound as u64)).min(500)))
    } else {
        interval
    }
}
