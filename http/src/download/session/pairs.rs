// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{
    scan::{Extent, ScanOptions, VERIFIED},
    *,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Pairs = BTreeMap<u64, [u8; 64]>;
const BATCH: usize = 4096;
// Cap planning memory separately from the caller's raw tree budget.
const MAX_PAIRS: usize = 262144;

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct MetadataCost {
    pub full_bytes: u64,
    pub required_bytes: u64,
    pub working_bytes: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub requests: u64,
    pub unchecked: u64,
    /// 0 cached/no tree, 1 full, 2 selective.
    pub method: u32,
}

impl Session {
    // All parents must authenticate before a bad leaf can mean local damage.
    fn prefix(&self, pairs: &Pairs, at: u64) -> Result<tree::Decoder> {
        let end = (at + G).min(self.size);
        let mut d = tree::Decoder::new(self.root, self.size, at, end);
        d.push(&self.size.to_le_bytes())
            .map_err(|_| Error::Integrity)?;
        for step in tree::plan(self.size, at, end).2 {
            if let tree::Step::Parent(pos) = step {
                d.push(pairs.get(&pos).ok_or(Error::Integrity)?)
                    .map_err(|_| Error::Integrity)?;
            }
        }
        Ok(d)
    }

    pub(super) fn check_local(&self, pairs: &Pairs, at: u64, data: &[u8]) -> Result<bool> {
        let mut d = self.prefix(pairs, at)?;
        Ok(d.push(data).is_ok() && d.finished())
    }

    pub(super) fn select_pairs(
        &self,
        ranges: &[Extent],
        opts: ScanOptions,
        token: Option<&str>,
        cost: &mut MetadataCost,
    ) -> Result<Option<Arc<Pairs>>> {
        if matches!(self.backend, Backend::External(_)) {
            return Ok(None);
        }
        let mut cache = self.pairs.lock().unwrap();
        let limit = (opts.tree_bytes / 64).min(MAX_PAIRS as u64) as usize;
        let mut wanted = BTreeSet::new();
        let mut groups = Vec::new();
        let mut left = opts.read_bytes;
        let cap = opts.buffer_bytes.min(BLOCK) / G * G;
        let readable: u64 = ranges
            .iter()
            .filter(|r| r.status == VERIFIED)
            .map(|r| r.len)
            .sum();
        if readable == self.size && left >= self.size {
            return Ok(None);
        }
        for r in ranges.iter().filter(|r| r.status == VERIFIED) {
            let mut at = r.offset;
            let end = at + r.len;
            while at < end {
                let (n, read) = super::scan::window(end - at, cap, left);
                if read {
                    left -= n;
                    for pos in (at..at + n).step_by(tree::GROUP) {
                        groups.push(pos);
                        for step in tree::plan(self.size, pos, (pos + G).min(self.size)).2 {
                            if let tree::Step::Parent(p) = step {
                                wanted.insert(p);
                            }
                        }
                        if wanted.len() > MAX_PAIRS {
                            return Ok(None);
                        }
                    }
                }
                at += n;
            }
        }
        let missing: Vec<_> = wanted
            .iter()
            .copied()
            .filter(|p| !cache.contains_key(p))
            .collect();
        let count = missing.len() as u64;
        let payload = count * 64;
        let batches = count.div_ceil(BATCH as u64);
        if count > 0
            && payload + count * 4 + batches * 44 >= cost.full_bytes
            && cost.full_bytes <= opts.tree_bytes
        {
            return Ok(None);
        }
        cost.required_bytes = payload;
        cost.working_bytes = wanted.len() as u64 * 64;
        if count == 0 {
            if wanted.len() > limit {
                return Err(Error::Limit);
            }
            return Ok(Some(cache.clone()));
        }
        cost.method = 2;
        let fresh = self
            .http()?
            .metadata_route(!self.private && token.is_none(), |attempt| {
                let client = attempt.client;
                {
                    let mut supported = client.pairs_supported.lock().unwrap();
                    if !*supported {
                        let timeout = attempt.timeout()?;
                        cost.requests += 1;
                        match client
                            .open_get_timed("features/pairs", None, None, timeout)
                            .and_then(|res| Client::body(res, 32))
                        {
                            Ok(bytes) => {
                                cost.response_bytes += bytes.len() as u64;
                                if bytes != b"KNP1" {
                                    return Ok(None);
                                }
                                *supported = true;
                            }
                            Err(Error::Status(404 | 405 | 501)) => return Ok(None),
                            Err(e) => return Err(e),
                        }
                    }
                }
                if wanted.len() > limit {
                    return Err(Error::Limit);
                }
                let base = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
                let mut fresh = Pairs::new();
                for batch in missing.chunks(BATCH) {
                    let mut body = b"KNP1".to_vec();
                    let n = (batch.len() as u16).to_be_bytes();
                    body.extend(n);
                    for p in batch {
                        body.extend(((p / 64) as u32).to_be_bytes());
                    }
                    let timeout = attempt.timeout()?;
                    cost.requests += 1;
                    cost.request_bytes += body.len() as u64;
                    let mut res =
                        client.post_ranges_timed(&format!("{base}/pairs"), token, body, timeout)?;
                    let status = res.status().as_u16();
                    if status != 200 {
                        if matches!(status, 404 | 405 | 501) {
                            *client.pairs_supported.lock().unwrap() = false;
                            if attempt.is_discovered() {
                                return Ok(None);
                            }
                        }
                        return Err(Error::Status(status));
                    }
                    let expected = 38 + 64 * batch.len();
                    let mut bytes = Vec::with_capacity(expected + 1);
                    let result = res
                        .body_mut()
                        .as_reader()
                        .take(expected as u64 + 1)
                        .read_to_end(&mut bytes);
                    cost.response_bytes += bytes.len() as u64;
                    self.state.lock().unwrap().stats.response_bytes += bytes.len() as u64;
                    result.map_err(|_| Error::Transport)?;
                    if bytes.len() != expected
                        || &bytes[..4] != b"KNP1"
                        || bytes[4..36] != self.root
                        || bytes[36..38] != n
                    {
                        return Err(Error::Integrity);
                    }
                    for (&pos, pair) in batch.iter().zip(bytes[38..].chunks_exact(64)) {
                        fresh.insert(pos, pair.try_into().map_err(|_| Error::Integrity)?);
                    }
                }
                // Never install a partial or unauthenticated response into a warm session.
                for (&pos, &pair) in cache.iter() {
                    if wanted.contains(&pos) || cache.len() + missing.len() <= limit {
                        fresh.insert(pos, pair);
                    }
                }
                for &at in &groups {
                    self.prefix(&fresh, at)?;
                }
                Ok(Some(fresh))
            })?;
        let Some(fresh) = fresh else {
            return Ok(None);
        };
        *cache = Arc::new(fresh);
        Ok(Some(cache.clone()))
    }
}
