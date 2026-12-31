// SPDX-License-Identifier: AGPL-3.0-or-later
//! Prepared public peer candidate for the global delivery planner.
use super::*;
use crate::selection::delivery::{
    Revision, Target,
    cost::{Offer, Source, Work},
};

/// Preparation may fetch Bao metadata. Preview and construction of offers never
/// connect to a peer. One explicitly approved numeric address per candidate.
pub struct PeerRoute {
    target: Target,
    endpoint: [u8; 32],
    options: PeerOptions,
    addr: SocketAddr,
    ranges: Vec<Range<u64>>,
    proof: Proof,
    source: Source,
    paid: u64,
    stats: Mutex<PeerReport>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_peer_route(
        &self,
        target: Target,
        options: PeerOptions,
        addr: SocketAddr,
        ranges: &[Extent],
        bps: u64,
        latency_us: u64,
        cost: &mut MetadataCost,
    ) -> Result<PeerRoute> {
        *cost = MetadataCost {
            full_bytes: self.outboard_len(),
            ..Default::default()
        };
        self.validate_peers(options)?;
        if !self.route_http() || !self.matches_public(target.root, target.size) || bps == 0 {
            return Err(Error::Invalid);
        }
        let mut stats = PeerReport::default();
        self.candidates(&options, Peers::Known(&[addr]), &mut stats)?;
        let groups = self.peer_groups(ranges, &mut stats)?;
        if stats.selected_bytes > options.payload_budget {
            return Err(Error::Limit);
        }
        let extents: Vec<_> = groups
            .into_iter()
            .map(|offset| Extent {
                offset,
                len: G.min(self.size - offset),
                status: scan::VERIFIED,
            })
            .collect();
        let proof = self.install_proof(&extents, options.tree_bytes, None, cost)?;
        stats.metadata_bytes = cost
            .request_bytes
            .checked_add(cost.response_bytes)
            .ok_or(Error::Limit)?;
        stats.metadata_requests = cost.requests;
        Ok(PeerRoute {
            target,
            endpoint: self.tuning_scope()?,
            options,
            addr,
            ranges: extents.iter().map(|e| e.offset..e.offset + e.len).collect(),
            proof,
            source: Source::Peer { bps, latency_us },
            paid: stats.metadata_bytes,
            stats: Mutex::new(stats),
        })
    }
}

impl PeerRoute {
    pub(crate) fn delivery_ranges(
        &self,
        s: &Session,
        root: [u8; 32],
        size: u64,
    ) -> Result<&[Range<u64>]> {
        s.validate_peers(self.options)?;
        if self.target.root != root
            || self.target.size != size
            || s.tuning_scope()? != self.endpoint
        {
            return Err(Error::Stale);
        }
        Ok(&self.ranges)
    }

    pub fn report(&self) -> PeerReport {
        *self.stats.lock().unwrap()
    }
    pub(crate) fn offer(
        &self,
        s: &Session,
        target: Target,
        revision: Revision,
    ) -> Result<(Offer, u64)> {
        s.validate_peers(self.options)?;
        if target != self.target || s.tuning_scope()? != self.endpoint {
            return Err(Error::Stale);
        }
        Ok((
            Offer {
                revision,
                target,
                source: self.source,
                ranges: self.ranges.clone(),
                work: Work::default(),
            },
            self.paid,
        ))
    }
    pub(crate) fn reader(&self) -> impl FnMut(&Session, u64) -> Result<Arc<[u8]>> + '_ {
        let mut peer = Some(Peer {
            addr: self.addr,
            link: None,
        });
        let mut start = None;
        move |session, at| {
            let since = *start.get_or_insert_with(Instant::now);
            let d = peer.take().ok_or(Error::Transport)?.request(
                Extent {
                    offset: at,
                    len: G.min(self.target.size - at),
                    status: scan::VERIFIED,
                },
                self.options,
                self.target.size,
            );
            peer = Some(d.peer);
            self.stats.lock().unwrap().merge_wire(&d.wire);
            let Ok(bytes) = d.block else {
                self.stats.lock().unwrap().failures += 1;
                return Err(Error::Transport);
            };
            let Some(record) = session.peer_record(&self.proof, at, &bytes)? else {
                let mut stats = self.stats.lock().unwrap();
                stats.failures += 1;
                stats.rejected_bytes += bytes.len() as u64;
                return Err(Error::Integrity);
            };
            let mut record = Some(record);
            session.import_records(at, &bytes, &mut ImportReport::default(), false, |_, _| {
                record.take()
            })?;
            let mut stats = self.stats.lock().unwrap();
            if stats.accepted_bytes == 0 {
                stats.first_verified_us = since.elapsed().as_micros() as u64
            }
            stats.accepted_bytes += bytes.len() as u64;
            Ok(bytes.into())
        }
    }
}
