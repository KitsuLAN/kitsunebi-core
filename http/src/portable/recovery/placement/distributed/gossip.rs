// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed, bounded, store-and-forward inventories for disconnected public repair.
#![doc = include_str!("../../../../../GOSSIP.md")]
use super::*;
pub use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, VerifyingKey};

mod access;
mod membership;
#[cfg(feature = "swarm-tcp")]
mod quorum;
pub use membership::{Enrollment, Handoff, Membership};
#[cfg(feature = "swarm-tcp")]
pub use quorum::QuorumStatus;
#[cfg(feature = "swarm-tcp")]
pub mod tcp;
mod updates;
pub use access::{Permissions, Right};

const LIMIT: u64 = 2 * 1024 * 1024 + 128;
const TAG: &[u8] = b"Kitsunebi/Gossip/1\0";

#[derive(Default, Debug)]
pub struct Exchange {
    pub imported: usize,
    pub exported: usize,
    pub rejected: usize,
    pub written_bytes: u64,
}

#[derive(Clone)]
struct Peer {
    // A positive signature hit applies only to these exact bytes and this key.
    verified: std::sync::Arc<std::sync::Mutex<Option<blake3::Hash>>>,
    key: VerifyingKey,
    file: String,
    helper: bool,
    member: Volunteer,
}

struct Record {
    #[cfg(feature = "swarm-tcp")]
    at: i64,
    #[cfg(feature = "swarm-tcp")]
    current_handoff: bool,
    #[cfg(feature = "swarm-tcp")]
    ballot: Option<quorum::Ballot>,
    bytes: Vec<u8>,
    rank: (u64, [u8; 32]),
    until: i64,
    member: Volunteer,
}

fn load(path: &Path) -> Result<Option<Vec<u8>>> {
    match read(path, LIMIT) {
        Ok(b) => Ok(Some(b)),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn save(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name))
        .map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) struct Guard {
    pub(super) restricted: bool,
    owner: String,
    files: Vec<(PathBuf, Option<blake3::Hash>)>,
}
impl Guard {
    pub(super) fn current(&self, id: &str) -> Result<bool> {
        if self.owner != id {
            return Ok(false);
        }
        for (file, expected) in &self.files {
            if load(file)?.as_deref().map(blake3::hash) != *expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// One private state directory per local identity and campaign. Single writer.
/// The caller pins a distinct public key for every configured ID.
#[derive(Clone)]
pub struct Gossip<'a> {
    changes: membership::Changes,
    history: Vec<[u8; 32]>,
    head: [u8; 32],
    revision: u32,
    publisher: Option<[u8; 32]>,
    permissions: Option<Permissions>,
    campaign: &'a Campaign,
    community: bool,
    term: [i64; 2],
    owner: String,
    state: PathBuf,
    peers: Vec<Peer>,
    release: Release,
    scope: [u8; 32],
    ttl: i64,
}

impl<'a> Gossip<'a> {
    pub fn open(
        campaign: &'a Campaign,
        relay: &Relay<'_>,
        state: &Path,
        keys: &BTreeMap<String, [u8; 32]>,
        ttl: u32,
    ) -> Result<Self> {
        Self::open_inner(campaign, relay, state, keys, ttl, None, false)
    }

    /// Pin the complete ACL in the signed inventory and TLS exchange scope.
    pub fn open_restricted(
        campaign: &'a Campaign,
        relay: &Relay<'_>,
        state: &Path,
        keys: &BTreeMap<String, [u8; 32]>,
        ttl: u32,
        permissions: Permissions,
    ) -> Result<Self> {
        Self::open_inner(campaign, relay, state, keys, ttl, Some(permissions), false)
    }

    /// Locally opt in to a pinned public archive with majority governance.
    /// Only a trusted initial roster is accepted. Keep a separate state directory.
    pub fn open_archive(
        campaign: &'a Campaign,
        relay: &Relay<'_>,
        state: &Path,
        keys: &BTreeMap<String, [u8; 32]>,
        ttl: u32,
        permissions: Permissions,
    ) -> Result<Self> {
        permissions.council()?;
        Self::open_inner(campaign, relay, state, keys, ttl, Some(permissions), true)
    }

    fn open_inner(
        campaign: &'a Campaign,
        relay: &Relay<'_>,
        state: &Path,
        keys: &BTreeMap<String, [u8; 32]>,
        ttl: u32,
        permissions: Option<Permissions>,
        community: bool,
    ) -> Result<Self> {
        let (release, members, key) = campaign.base_roster(
            relay,
            state,
            permissions.is_some() && state.join("policy-1").try_exists()?,
            community,
        )?;
        if ttl == 0 || ttl > 2592000 || keys.len() != members.len() {
            return Err(Error::Invalid);
        }
        let mut distinct = BTreeSet::new();
        let mut peers = Vec::new();
        let mut hash = blake3::Hasher::new();
        hash.update(TAG).update(&key).update(&ttl.to_le_bytes());
        let mut publisher = None;
        if let Some(acl) = &permissions {
            acl.validate()?;
            let pointer = relay.catalog.relay_pointer(&relay.policy)?;
            if community {
                if pointer.namespace != "public" {
                    return Err(Error::Invalid);
                }
                hash.update(b"Kitsunebi/community-archive/1\0");
            }
            let issuer = pointer
                .issuer
                .strip_prefix("kitsulan:")
                .ok_or(Error::Invalid)?;
            let pk = blake3::Hash::from_hex(issuer).map_err(|_| Error::Invalid)?;
            publisher = Some(*pk.as_bytes());
            if !acl.allows(pk.as_bytes(), Right::Publish)
                || keys
                    .values()
                    .any(|k| !acl.0.contains_key(&blake3::Hash::from(*k).to_string()))
            {
                return Err(Error::Invalid);
            }
            hash.update(b"Kitsunebi/permissions/1\0");
            hash.update(
                blake3::hash(&serde_json::to_vec(acl).map_err(|_| Error::Invalid)?).as_bytes(),
            );
        }
        for (helper, member) in members {
            let bytes = keys.get(&member.id).ok_or(Error::Invalid)?;
            let pk = VerifyingKey::from_bytes(bytes).map_err(|_| Error::Invalid)?;
            if pk.is_weak() || !distinct.insert(*bytes) {
                return Err(Error::Invalid);
            }
            hash.update(bytes);
            peers.push(Peer {
                verified: Default::default(),
                key: pk,
                file: format!("{}.kng", blake3::hash(bytes)),
                member,
                helper,
            });
        }
        let state = fs::canonicalize(state)?;
        let scope = *hash.finalize().as_bytes();
        let mut binding = scope.to_vec();
        binding.extend(relay.routing.id.as_bytes());
        freeze(&state, "gossip.scope", &binding)?;
        let mut gossip = Self {
            changes: Default::default(),
            history: vec![scope],
            head: scope,
            revision: 0,
            publisher,
            permissions,
            campaign,
            community,
            term: [campaign.opens, campaign.expires],
            owner: relay.routing.id.clone(),
            state,
            peers,
            release,
            scope,
            ttl: i64::from(ttl),
        };
        gossip.refresh_permissions()?;
        // Never silently fall back to an earlier policy across a gap in the journal.
        if gossip.permissions.is_some() {
            for entry in fs::read_dir(&gossip.state)? {
                let name = entry?.file_name();
                if let Some(number) = name.to_str().and_then(|n| {
                    n.strip_prefix("accepted-")
                        .or_else(|| n.strip_prefix("policy-"))
                }) {
                    let n = number.parse::<u32>().map_err(|_| Error::Integrity)?;
                    if n > gossip.revision && !gossip.next_policy().try_exists()? {
                        return Err(Error::Integrity);
                    }
                }
            }
        }
        if !gossip.members().any(|id| id == gossip.owner)
            && !gossip.changes.retired.contains_key(&gossip.owner)
        {
            return Err(Error::Invalid);
        }
        Ok(gossip)
    }

    fn now(&self, relay: &Relay<'_>) -> Result<i64> {
        let now = relay.policy.now;
        if relay.routing.id != self.owner
            || !(self.term[0]..self.term[1]).contains(&now)
            || relay.repair_release(&self.campaign.keepers[0].archive)? != self.release
        {
            return Err(Error::Stale);
        }
        Ok(now)
    }

    fn parse(&self, peer: &Peer, bytes: Vec<u8>, now: i64) -> Result<Record> {
        let end = bytes.len().checked_sub(64).ok_or(Error::Invalid)?;
        let (msg, sig) = bytes.split_at(end);
        let b = msg
            .strip_prefix(TAG)
            .and_then(|b| b.strip_prefix(&self.scope[..]))
            .filter(|b| b.len() >= 16)
            .ok_or(Error::Invalid)?;
        let digest = blake3::hash(&bytes);
        if *peer.verified.lock().map_err(|_| Error::Integrity)? != Some(digest) {
            peer.key
                .verify_strict(
                    msg,
                    &Signature::from_slice(sig).map_err(|_| Error::Invalid)?,
                )
                .map_err(|_| Error::Integrity)?;
            *peer.verified.lock().map_err(|_| Error::Integrity)? = Some(digest);
        }
        let counter = u64::from_le_bytes(b[..8].try_into().unwrap());
        let at = i64::from_le_bytes(b[8..16].try_into().unwrap());
        if counter == 0 || at < self.campaign.opens || at > now {
            return Err(Error::Stale);
        }
        // Retain the sequence floor across terms, never resurrect old coverage.
        let until = if at < self.term[0] {
            self.term[0]
        } else {
            at.saturating_add(self.ttl).min(self.term[1])
        };
        let mut member = peer.member.clone();
        let mut snapshot = &b[16..];
        #[cfg(feature = "swarm-tcp")]
        let mut current_handoff = false;
        if let Some(data) = snapshot.strip_prefix(b"KHD1") {
            if self.permissions.is_none() || data.len() < 32 {
                return Err(Error::Invalid);
            }
            #[cfg(feature = "swarm-tcp")]
            {
                current_handoff = self.handoff().is_some() && data[..32] == self.head;
            }
            snapshot = &data[32..];
        }
        #[cfg(feature = "swarm-tcp")]
        let ballot = self.parse_ballot(&mut snapshot, current_handoff, at)?;
        if let Some(data) = snapshot.strip_prefix(b"KQ1") {
            if self.permissions.is_none() || data.len() < 8 {
                return Err(Error::Invalid);
            }
            member.capacity = member
                .capacity
                .min(u64::from_le_bytes(data[..8].try_into().unwrap()));
            snapshot = &data[8..];
        }
        member.import_snapshot(self.campaign.round, snapshot)?;
        if !self.stores(peer) {
            member.coverage = Default::default();
        }
        let rank = (counter, *blake3::hash(msg).as_bytes());
        Ok(Record {
            #[cfg(feature = "swarm-tcp")]
            at,
            #[cfg(feature = "swarm-tcp")]
            current_handoff,
            #[cfg(feature = "swarm-tcp")]
            ballot,
            bytes,
            rank,
            until,
            member,
        })
    }

    fn local(&self, p: &Peer, now: i64) -> Result<Option<Record>> {
        load(&self.state.join(&p.file))?
            .map(|b| self.parse(p, b, now))
            .transpose()
    }

    /// Issue a new inventory or heartbeat. No private key is persisted.
    pub fn announce(
        &self,
        relay: &Relay<'_>,
        site: &Keeper,
        key: &SigningKey,
        cancel: impl FnMut() -> bool,
    ) -> Result<u64> {
        self.announce_observed(relay, site, key, cancel)
            .map(|(seq, _)| seq)
    }

    fn announce_observed(
        &self,
        relay: &Relay<'_>,
        site: &Keeper,
        key: &SigningKey,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<(u64, Volunteer)> {
        let now = self.now(relay)?;
        let peer = self
            .peers
            .iter()
            .find(|p| p.member.id == self.owner)
            .ok_or(Error::Invalid)?;
        let mut m = peer.member.clone();
        if key.verifying_key() != peer.key
            || site.id() != self.owner
            || site.member.archive != m.archive
            || site.member.domain != m.domain
            || (self.permissions.is_none() && site.member.capacity != m.capacity)
        {
            return Err(Error::Invalid);
        }
        if self.stores(peer) {
            for a in site.slots.values() {
                m.observe(a, &mut cancel)?;
            }
        }
        if cancel() {
            return Err(Error::Cancelled);
        }
        let previous = self.local(peer, now)?;
        let next = previous
            .as_ref()
            .map_or(0, |r| r.rank.0)
            .checked_add(1)
            .ok_or(Error::Limit)?;
        let mut msg = TAG.to_vec();
        msg.extend(self.scope);
        msg.extend(next.to_le_bytes());
        msg.extend(now.to_le_bytes());
        if self.handoff().is_some() {
            for a in site.slots.values() {
                a.checkpoint()?;
            }
            msg.extend(b"KHD1");
            msg.extend(self.head);
            #[cfg(feature = "swarm-tcp")]
            if let Some(h) = self.handoff().filter(|h| h.quorum()) {
                self.write_ballot(&mut msg, h, &m, previous.as_ref(), now, &mut cancel)?;
            }
        }
        if site.member.capacity < m.capacity {
            msg.extend(b"KQ1");
            msg.extend(site.member.capacity.to_le_bytes());
        }
        msg.extend(m.snapshot(self.campaign.round)?);
        if msg.len() + 64 > LIMIT as usize {
            return Err(Error::Limit);
        }
        msg.extend(key.sign(&msg).to_bytes());
        save(&self.state, &peer.file, &msg)?;
        #[cfg(feature = "swarm-tcp")]
        self.prune_ballot(previous.as_ref(), now)?;
        Ok((next, m))
    }

    /// Reconcile with one carrier, forwarding third-party records unchanged.
    /// Expired versions remain as replay barriers until the campaign ends.
    pub fn exchange(
        &self,
        relay: &Relay<'_>,
        medium: &Path,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<Exchange> {
        let now = self.now(relay)?;
        if self.permissions.is_some() {
            return Err(Error::Invalid);
        }
        if !fs::symlink_metadata(medium)?.is_dir() || fs::canonicalize(medium)? == self.state {
            return Err(Error::Invalid);
        }
        let mut stats = Exchange::default();
        for p in &self.peers {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let local = self.local(p, now)?;
            let path = medium.join(&p.file);
            let remote =
                match load(&path).and_then(|b| b.map(|b| self.parse(p, b, now)).transpose()) {
                    Ok(r) => r,
                    // A broken signature must not permanently block this channel.
                    // Preserve packets from other campaigns or future clocks.
                    Err(Error::Integrity) => {
                        stats.rejected += 1;
                        None
                    }
                    Err(Error::Invalid | Error::Stale | Error::Limit) => {
                        stats.rejected += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
            match (local, remote) {
                (Some(a), Some(b)) if a.rank == b.rank => (),
                (Some(a), b) if b.as_ref().is_none_or(|b| a.rank > b.rank) => {
                    save(medium, &p.file, &a.bytes)?;
                    stats.exported += 1;
                    stats.written_bytes += a.bytes.len() as u64;
                }
                (_, Some(b)) => {
                    save(&self.state, &p.file, &b.bytes)?;
                    stats.imported += 1;
                }
                _ => (),
            }
        }
        Ok(stats)
    }

    /// Compute a local lease. Any changed local report invalidates old work.
    pub fn lease(&self, relay: &Relay<'_>, mut cancel: impl FnMut() -> bool) -> Result<Work> {
        let now = self.now(relay)?;
        if now < self.campaign.closes
            || (self.permissions.is_some() && self.next_policy().try_exists()?)
        {
            return Err(Error::Stale);
        }
        let mut absent = Vec::new();
        let mut keepers = Vec::new();
        let mut helpers = Vec::new();
        let mut files = Vec::new();
        let mut expires = self.term[1];
        let mut view = blake3::Hasher::new();
        view.update(&self.head);
        if self.permissions.is_some() {
            files.push((self.next_policy(), None));
        }
        for p in &self.peers {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let r = self.local(p, now)?;
            files.push((
                self.state.join(&p.file),
                r.as_ref().map(|r| blake3::hash(&r.bytes)),
            ));
            if let Some(r) = r.filter(|r| r.until > now) {
                expires = expires.min(r.until);
                view.update(&r.rank.1);
                if self.repairs(p) {
                    helpers.push(r.member);
                } else if self.stores(p) {
                    keepers.push(r.member);
                }
            } else {
                absent.push(p.member.id.clone());
            }
        }
        if absent.contains(&self.owner) || keepers.is_empty() {
            return Err(Error::Stale);
        }
        let mut work = self.campaign.allocate::<true>(
            self.release.clone(),
            keepers,
            helpers,
            absent,
            view,
            cancel,
        )?;
        work.start = now;
        work.expires = expires;
        work.local_view = Some(Guard {
            restricted: self.permissions.is_some(),
            owner: self.owner.clone(),
            files,
        });
        Ok(work)
    }
}
