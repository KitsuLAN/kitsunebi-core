// SPDX-License-Identifier: AGPL-3.0-or-later
//! Public object background import. Peer bytes never enter the cache without Bao.
use super::*;
use bootstrap::Proof;
use scan::{Extent, MetadataCost};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

mod route;
pub use route::PeerRoute;
mod adaptive;
pub(super) use adaptive::History;
pub use adaptive::{AdaptiveReport, AdaptiveSources, AdaptiveStats, RouteStats};
mod udp;
mod wire;
pub use udp::{UdpAnnounce, UdpReply};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PeerOptions {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub piece_length: u32,
    pub timeout_ms: u32,
    pub tree_bytes: u64,
    pub payload_budget: u64,
}

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct PeerReport {
    pub selected_bytes: u64,
    pub cached_bytes: u64,
    pub accepted_bytes: u64,
    pub rejected_bytes: u64,
    pub payload_bytes: u64,
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub metadata_bytes: u64,
    pub metadata_requests: u64,
    pub connections: u64,
    pub requests: u64,
    pub failures: u64,
    pub handshake_us: u64,
    pub first_verified_us: u64,
}

impl PeerReport {
    fn merge_wire(&mut self, w: &PeerReport) {
        self.connections += w.connections;
        self.requests += w.requests;
        self.handshake_us += w.handshake_us;
        self.payload_bytes += w.payload_bytes;
        self.received_bytes += w.received_bytes;
        self.sent_bytes += w.sent_bytes;
    }
}

pub enum Peers<'a> {
    /// Explicitly approved addresses for an independent public swarm.
    Known(&'a [SocketAddr]),
    /// Only peers from this operation's authenticated tracker response.
    Tracker {
        namespace: &'a str,
        pass: &'a str,
        approve: &'a mut dyn FnMut(SocketAddr) -> bool,
    },
}

#[derive(serde::Deserialize)]
struct Entry {
    ip: IpAddr,
    port: u16,
}
#[derive(serde::Deserialize)]
struct Listing {
    format: String,
    root: String,
    size: u64,
    info_hash: String,
    piece_length: u32,
    peers: Vec<Entry>,
}

struct Peer {
    addr: SocketAddr,
    link: Option<wire::Link>,
}

struct Download {
    peer: Peer,
    group: Extent,
    wire: PeerReport,
    block: std::io::Result<Vec<u8>>,
}

impl Peer {
    fn request(mut self, group: Extent, o: PeerOptions, size: u64) -> Download {
        let until = Instant::now() + Duration::from_millis(o.timeout_ms as u64);
        let mut wire = PeerReport::default();
        let block = (|| {
            if self.link.is_none() {
                self.link = Some(wire::Link::connect(self.addr, &o, size, until, &mut wire)?);
            }
            self.link
                .as_mut()
                .unwrap()
                .block(group.offset, size, &o, until, &mut wire)
        })();
        Download {
            peer: self,
            group,
            wire,
            block,
        }
    }
}

// One outstanding request per peer. Join the entire wave before reserving
// more payload, even when a peer is slow or sends a partial block.
fn wave(mut jobs: Vec<(Peer, Extent)>, o: PeerOptions, size: u64) -> Result<Vec<Download>> {
    if jobs.len() == 1 {
        let (p, g) = jobs.pop().unwrap();
        return Ok(vec![p.request(g, o, size)]);
    }
    std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for (p, g) in jobs {
            tasks.push(
                std::thread::Builder::new().spawn_scoped(scope, move || p.request(g, o, size))?,
            );
        }
        tasks
            .into_iter()
            .map(|t| t.join().map_err(|_| Error::Transport))
            .collect()
    })
}

impl Session {
    fn validate_peers(&self, o: PeerOptions) -> Result<()> {
        if self.private
            || self.http()?.agent.config().proxy().is_some()
            || !(1..=30000).contains(&o.timeout_ms)
            || !o.piece_length.is_power_of_two()
            || !(G..=4 * BLOCK).contains(&(o.piece_length as u64))
            || self.size.div_ceil(o.piece_length as u64) > 8 * 1024 * 1024
            || o.peer_id == [0; 20]
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn peer_groups(&self, ranges: &[Extent], report: &mut PeerReport) -> Result<BTreeSet<u64>> {
        if !(1..=64).contains(&ranges.len()) {
            return Err(Error::Invalid);
        }
        let mut groups = BTreeSet::new();
        for r in ranges {
            let end = r.offset.checked_add(r.len).ok_or(Error::Invalid)?;
            if r.len == 0 || end > self.size {
                return Err(Error::Invalid);
            }
            for at in (r.offset / G * G..end).step_by(G as usize) {
                if groups.insert(at) {
                    report.selected_bytes += G.min(self.size - at);
                    if groups.len() > 256 {
                        return Err(Error::Limit);
                    }
                }
            }
        }
        Ok(groups)
    }
    fn peer_record(&self, proof: &Proof, at: u64, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        match proof {
            Proof::Full(tree) => Ok(tree.verified_record(at, bytes)),
            Proof::Pairs(pairs) => self.pair_record(pairs, at, bytes),
        }
    }
    fn candidates(
        &self,
        o: &PeerOptions,
        src: Peers<'_>,
        report: &mut PeerReport,
    ) -> Result<VecDeque<Peer>> {
        let mut list = VecDeque::<Peer>::new();
        let mut add = |addr: SocketAddr| {
            if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                return Err(Error::Invalid);
            }
            if list.len() < 8 && !list.iter().any(|p| p.addr == addr) {
                list.push_back(Peer { addr, link: None });
            }
            Ok(())
        };
        match src {
            Peers::Known(peers) => {
                if peers.is_empty() || peers.len() > 8 {
                    return Err(Error::Invalid);
                }
                for &addr in peers {
                    add(addr)?;
                }
            }
            Peers::Tracker {
                namespace,
                pass,
                approve,
            } => {
                use std::fmt::Write as _;
                let root = blake3::Hash::from(self.root).to_string();
                let mut info = String::new();
                for b in o.info_hash {
                    write!(info, "{b:02x}").unwrap();
                }
                let path = format!("ns/{}/blob/{root}/peers/{info}", crate::segment(namespace)?);
                report.metadata_requests += 1;
                let raw = self.http()?.get(&path, Some(pass), None, 8192)?;
                report.metadata_bytes += raw.len() as u64;
                let listing: Listing =
                    serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
                if listing.format != "kn-peers/1"
                    || listing.root != root
                    || listing.size != self.size
                    || listing.info_hash != info
                    || listing.piece_length != o.piece_length
                    || listing.peers.len() > 32
                {
                    return Err(Error::Integrity);
                }
                for e in listing.peers {
                    let addr = SocketAddr::new(e.ip, e.port);
                    if approve(addr) {
                        add(addr)?;
                    }
                }
            }
        }
        Ok(list)
    }

    /// Wait between requests, without occupying the foreground HTTP lane.
    fn peer_ready(
        &self,
        done: u64,
        total: u64,
        progress: &mut impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        loop {
            if !progress(done, total) {
                return Err(Error::Cancelled);
            }
            let s = self.state.lock().unwrap();
            if !s.paused && !s.busy && s.stats.active_reads == 0 {
                return Ok(());
            }
            drop(
                self.changed
                    .wait_timeout(s, Duration::from_millis(50))
                    .unwrap(),
            );
        }
    }

    /// Caller supplies a worker thread. The report remains valid on partial failure.
    pub fn prefetch_peers(
        &self,
        o: PeerOptions,
        src: Peers<'_>,
        ranges: &[Extent],
        report: &mut PeerReport,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.prefetch_peers_parallel(o, src, ranges, 1, report, progress)
    }

    /// Up to eight distinct peers. Progress and cache writes stay on the caller thread.
    pub fn prefetch_peers_parallel(
        &self,
        o: PeerOptions,
        src: Peers<'_>,
        ranges: &[Extent],
        parallelism: usize,
        report: &mut PeerReport,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        *report = PeerReport::default();
        let start = Instant::now();
        if !(1..=8).contains(&parallelism) {
            return Err(Error::Invalid);
        }
        self.validate_peers(o)?;
        let groups = self.peer_groups(ranges, report)?;
        let total = report.selected_bytes;
        self.peer_ready(0, total, &mut progress)?;
        let mut peers = self.candidates(&o, src, report)?;
        let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
        let mut missing = Vec::new();
        for at in groups {
            let len = G.min(self.size - at);
            if self.cached(at, &mut file)? {
                report.cached_bytes += len;
            } else {
                missing.push(Extent {
                    offset: at,
                    len,
                    status: scan::VERIFIED,
                });
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        if peers.is_empty() {
            return Err(Error::Transport);
        }
        if total - report.cached_bytes > o.payload_budget {
            return Err(Error::Limit);
        }
        let mut cost = MetadataCost {
            full_bytes: self.outboard_len(),
            ..Default::default()
        };
        let proof = self.install_proof(&missing, o.tree_bytes, None, &mut cost);
        report.metadata_bytes += cost.request_bytes + cost.response_bytes;
        report.metadata_requests += cost.requests;
        let proof = proof?;
        let mut done = report.cached_bytes;
        let mut pending = VecDeque::from(missing);
        let mut corrupt = BTreeSet::new();
        while !pending.is_empty() {
            self.peer_ready(done, total, &mut progress)?;
            let mut jobs = Vec::new();
            let mut available = o.payload_budget - report.payload_bytes;
            while jobs.len() < parallelism {
                let Some(group) = pending.pop_front() else {
                    break;
                };
                if self.cached(group.offset, &mut file)? {
                    report.cached_bytes += group.len;
                    done += group.len;
                    continue;
                }
                if peers.is_empty() || group.len > available {
                    pending.push_front(group);
                    break;
                }
                available -= group.len;
                jobs.push((peers.pop_front().unwrap(), group));
            }
            if jobs.is_empty() {
                let Some(first) = pending.front() else { break };
                return Err(if !peers.is_empty() {
                    Error::Limit
                } else if corrupt.contains(&first.offset) {
                    Error::Integrity
                } else {
                    Error::Transport
                });
            }
            let replies = wave(jobs, o, self.size)?;
            for d in &replies {
                let w = &d.wire;
                report.merge_wire(w);
            }
            for Download {
                peer, group, block, ..
            } in replies
            {
                let at = group.offset;
                let Ok(bytes) = block else {
                    report.failures += 1;
                    pending.push_front(group);
                    continue;
                };
                let record = self.peer_record(&proof, at, &bytes)?;
                let Some(record) = record else {
                    corrupt.insert(at);
                    pending.push_front(group);
                    report.rejected_bytes += group.len;
                    report.failures += 1;
                    continue;
                };
                // Complete an already issued request even if the user paused during I/O.
                let mut record = Some(record);
                self.import_records(at, &bytes, &mut ImportReport::default(), false, |_, _| {
                    record.take()
                })?;
                if report.accepted_bytes == 0 {
                    report.first_verified_us = start.elapsed().as_micros() as u64;
                }
                report.accepted_bytes += group.len;
                peers.push_back(peer);
                done += group.len;
            }
        }
        if !progress(done, total) {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}
