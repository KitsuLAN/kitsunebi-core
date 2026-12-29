// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded forward DAG over application-pinned versions in one access context.
use super::*;
use crate::selection::delivery::{Checkpoints, Journal, Target};

// Aligned MiB requests partition the Bao tree into complete subtrees plus a
// short right edge. Each subtree sends its internal pairs once, and its own
// path to the root. Count paths arithmetically even for very large offers.
fn wire_cost(size: u64) -> crate::update::Cost {
    let requests = size.div_ceil(BLOCK).max(1);
    let mut pairs = size.div_ceil(G).saturating_sub(requests);
    let mut n = requests;
    while n > 1 {
        let depth = (n - 1).ilog2();
        let left = 1u64 << depth;
        pairs += n + left * u64::from(depth);
        n -= left;
    }
    crate::update::Cost {
        data_bytes: size,
        proof_bytes: 8 * requests + 64 * pairs,
        requests,
        ..Default::default()
    }
}

fn valid_base(path: &Path, id: Object, mut active: impl FnMut() -> bool) -> Result<bool> {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if file.metadata()?.len() != id.1 {
        return Ok(false);
    }
    let mut buf = vec![0; BLOCK as usize];
    let mut hash = blake3::Hasher::new();
    let mut left = id.1;
    while left > 0 {
        if !active() {
            return Err(Error::Cancelled);
        }
        let n = left.min(BLOCK) as usize;
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(hash.finalize() == id.0)
}

#[derive(Clone)]
struct Hop {
    from: Object,
    to: Object,
    patch: Object,
    route: String,
}
pub(super) struct Chain {
    checkpoints: Option<Checkpoints>,
    resumed: bool,
    source: PathBuf,
    hops: Vec<Hop>,
}

#[derive(Clone, Default)]
struct Candidate {
    resumed: bool,
    hops: Vec<Hop>,
    wire: u64,
    requests: u64,
    scratch: u64,
    decoded: u64,
}

impl Candidate {
    fn extend(&self, hop: Hop, cost: &crate::update::Cost) -> Self {
        let mut next = self.clone();
        next.wire += cost.data_bytes + cost.proof_bytes;
        next.requests += cost.requests;
        // The original installation is already on disk. Subsequent bases
        // live until their successor has been fully authenticated.
        let prior = if self.hops.is_empty() && !self.resumed {
            0
        } else {
            hop.from.1
        };
        next.scratch = next.scratch.max(prior + hop.patch.1 + hop.to.1);
        next.decoded += hop.to.1;
        next.hops.push(hop);
        next
    }
}

impl Session {
    /// Compare a fresh verified download and all reachable forward KND1 paths.
    /// Pass at most six distinct pinned intermediate versions in release order.
    pub fn plan_chain(
        &self,
        options: InstallOptions,
        previous: Object,
        source: &Path,
        intermediates: &[Object],
        token: Option<&str>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<InstallPlan> {
        self.build_chain(
            options,
            previous,
            source,
            intermediates,
            token,
            progress,
            None,
        )
    }

    /// Public pinned versions only. Use an exclusively managed compact journal.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_chain_resumable(
        &self,
        journal: &Journal,
        target: Target,
        options: InstallOptions,
        previous: Object,
        source: &Path,
        intermediates: &[Object],
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<InstallPlan> {
        if self.private || (target.root, target.size) != (self.root, self.size) {
            return Err(Error::Invalid);
        }
        let store = journal.checkpoints(target, intermediates)?;
        self.build_chain(
            options,
            previous,
            source,
            intermediates,
            None,
            progress,
            Some(store),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_chain(
        &self,
        options: InstallOptions,
        previous: Object,
        source: &Path,
        intermediates: &[Object],
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
        checkpoints: Option<Checkpoints>,
    ) -> Result<InstallPlan> {
        self.authorize(token)?;
        let client = self.http()?;
        if intermediates.len() > 6 {
            return Err(Error::Limit);
        }
        if options.bytes_per_second == 0 || source.as_os_str().is_empty() {
            return Err(Error::Invalid);
        }
        let mut nodes = vec![previous];
        nodes.extend_from_slice(intermediates);
        nodes.push((self.root, self.size));
        for (i, node) in nodes.iter().enumerate() {
            if node.1 > 262144 * BLOCK {
                return Err(Error::Limit);
            }
            if nodes[..i].iter().any(|o| o.0 == node.0) {
                return Err(Error::Invalid);
            }
        }
        let count = nodes.len();
        let probes = (count * (count - 1) / 2) as u64;
        if !progress(0, probes) {
            return Err(Error::Cancelled);
        }
        if self.private {
            self.check_download_access(token)?;
        }
        let prefix = self
            .path
            .strip_suffix("/verified")
            .and_then(|p| p.rsplit_once('/'))
            .ok_or(Error::Invalid)?
            .0;
        let mut paths = vec![Vec::<Candidate>::new(); count];
        let _lease = checkpoints.as_ref().map(Checkpoints::acquire).transpose()?;
        let mut ready = vec![false; count];
        if let Some(store) = &checkpoints {
            for i in 1..count - 1 {
                if store.verified(nodes[i], || progress(0, probes))?.is_some() {
                    ready[i] = true;
                    paths[i].push(Candidate {
                        resumed: true,
                        ..Default::default()
                    });
                }
            }
        }
        let mut metadata = 0;
        let auth = u64::from(self.private);
        let mut requests = 0;
        if valid_base(source, previous, || progress(0, probes))? {
            paths[0].push(Candidate::default());
        }
        // At most 28 probes and 64 complete paths. Preserve slower prefixes:
        // the cheapest prefix can exceed a later network or disk limit.
        for i in 0..count - 1 {
            if paths[i].is_empty() {
                continue;
            }
            let from = nodes[i];
            for (j, &to) in nodes.iter().enumerate().skip(i + 1) {
                if ready[j] {
                    continue;
                }
                let base = format!(
                    "{prefix}/{}/updates/{}",
                    blake3::Hash::from(to.0),
                    blake3::Hash::from(from.0)
                );
                if !progress(requests, probes) {
                    return Err(Error::Cancelled);
                }
                requests += 1;
                let raw = match client.get(&base, token, None, 4096) {
                    Err(Error::Status(404 | 405 | 501)) => continue,
                    r => r?,
                };
                metadata += raw.len() as u64;
                let Some(patch) = crate::download::catalog::parse(&raw, from, to)?.knd1 else {
                    continue;
                };
                let cost = wire_cost(patch.1);
                let hop = Hop {
                    from,
                    to,
                    patch,
                    route: format!("{base}/knd1/{}/verified", blake3::Hash::from(patch.0)),
                };
                let (prior, next) = paths.split_at_mut(j);
                next[0].extend(prior[i].iter().map(|p| {
                    let mut candidate = p.extend(hop.clone(), &cost);
                    if checkpoints.is_some() {
                        let prior = if i == 0 {
                            0
                        } else {
                            from.1 + from.1.div_ceil(G) * 32
                        };
                        let tags = if j == count - 1 {
                            0
                        } else {
                            to.1.div_ceil(G) * 32
                        };
                        candidate.scratch = candidate.scratch.max(prior + patch.1 + to.1 + tags);
                    }
                    candidate
                }));
            }
        }
        let full = wire_cost(self.size);
        let direct = Candidate {
            wire: full.data_bytes + full.proof_bytes,
            requests: full.requests,
            scratch: self.size,
            ..Default::default()
        };
        let (estimate, best) = std::iter::once(direct)
            .chain(paths.pop().unwrap())
            .map(|c| {
                let total = c.wire + metadata;
                let memory = if c.hops.is_empty() {
                    4 * BLOCK
                } else {
                    8 * BLOCK
                };
                let e = InstallEstimate {
                    selected_bytes: self.size,
                    metadata_bytes: metadata,
                    planning_requests: requests + auth,
                    transfer_bytes: c.wire,
                    transfer_requests: c.requests + auth,
                    temp_bytes: c.scratch,
                    memory_bytes: memory,
                    estimated_us: options.time(total, requests + c.requests + 2 * auth, c.decoded),
                    strategy: match c.hops.len() {
                        0 => 0,
                        1 => 2,
                        _ => 5,
                    },
                    fits: u32::from(
                        total <= options.network_budget
                            && c.scratch <= options.disk_budget
                            && memory <= options.memory_budget,
                    ),
                    ..Default::default()
                };
                (e, c)
            })
            .min_by_key(|(e, c)| {
                (
                    e.fits == 0,
                    e.estimated_us,
                    e.transfer_bytes,
                    e.temp_bytes,
                    c.hops.len(),
                )
            })
            .unwrap();
        Ok(InstallPlan {
            id: self.identity.clone(),
            full: true,
            steps: vec![],
            transfer: transfer(0),
            estimate,
            coverage: Default::default(),
            alternative: Some(Alternative::Chain(Chain {
                checkpoints,
                resumed: best.resumed,
                source: source.into(),
                hops: best.hops,
            })),
        })
    }
}

impl InstallPlan {
    // Retain the checkpoint until the last consumer acknowledges the output,
    // not merely until the route creates its scratch file.
    pub(crate) fn chain_commit(&self) -> Result<impl FnOnce() + '_> {
        let store = match &self.alternative {
            Some(Alternative::Chain(c)) => c.checkpoints.as_ref(),
            _ => None,
        };
        let lease = store.map(Checkpoints::acquire).transpose()?;
        Ok(move || {
            if let Some(store) = store {
                // The destination is already published. Cleanup is best effort.
                let _ = store.retire(None);
            }
            drop(lease);
        })
    }

    pub(crate) fn chain_binding(&self, installation: u64, t: Target) -> Result<()> {
        if let Some(Alternative::Chain(c)) = &self.alternative {
            if let Some(store) = &c.checkpoints {
                if store.target != t || installation != store.installation {
                    return Err(Error::Stale);
                }
            }
        }
        Ok(())
    }

    /// Ordered (source, target, artifact) identities. Empty for a full download.
    pub fn chain_steps(&self) -> Vec<(Object, Object, Object)> {
        match &self.alternative {
            Some(Alternative::Chain(c)) => c.hops.iter().map(|h| (h.from, h.to, h.patch)).collect(),
            _ => vec![],
        }
    }
}

impl Chain {
    pub(super) fn execute(
        &self,
        s: &Session,
        dest: &Path,
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        if let Some(store) = &self.checkpoints {
            store.allowed_destination(dest)?;
        }
        let parent = dest.parent().unwrap_or(Path::new("."));
        let mut staged: Option<NamedTempFile> = None;
        let fetch = |path: &str,
                     obj: Object,
                     progress: &mut dyn FnMut(u64, u64) -> bool|
         -> Result<NamedTempFile> {
            let mut f = NamedTempFile::new_in(parent)?;
            let mut hash = blake3::Hasher::new();
            for at in (0..obj.1.max(1)).step_by(BLOCK as usize) {
                if !progress(if self.hops.is_empty() { at } else { 0 }, s.size) {
                    return Err(Error::Cancelled);
                }
                let end = (at + BLOCK).min(obj.1);
                let range = (obj.1 > BLOCK).then(|| format!("bytes={at}-{}", end - 1));
                let raw = s.http()?.get(
                    path,
                    token,
                    range.as_deref(),
                    record_len(obj.1, at, end) as u64,
                )?;
                let data =
                    tree::decode(obj.0, obj.1, at, end, &raw).map_err(|_| Error::Integrity)?;
                f.write_all(&data)?;
                hash.update(&data);
            }
            if hash.finalize() != obj.0 {
                return Err(Error::Integrity);
            }
            Ok(f)
        };
        if self.hops.is_empty() {
            staged = Some(fetch(&s.path, (s.root, s.size), &mut progress)?);
        } else {
            let mut base = self.source.clone();
            let first = self.hops[0].from;
            if self.resumed {
                base = self
                    .checkpoints
                    .as_ref()
                    .ok_or(Error::Stale)?
                    .verified(first, || progress(0, s.size))?
                    .ok_or(Error::Stale)?;
            } else if !valid_base(&base, first, || progress(0, s.size))? {
                return Err(Error::Stale);
            }
            for hop in &self.hops {
                let input = fs::File::open(staged.as_ref().map_or(base.as_path(), |f| f.path()))?;
                let patch = fetch(&hop.route, hop.patch, &mut progress)?;
                let save = self.checkpoints.as_ref().filter(|_| hop.to.0 != s.root);
                let mut out = match save {
                    Some(store) => store.temporary()?,
                    None => NamedTempFile::new_in(parent)?,
                };
                crate::delta::replay(
                    hop.from,
                    hop.to,
                    hop.patch,
                    input,
                    patch.reopen()?,
                    &mut out,
                    |at, total| {
                        progress(
                            if hop.to.0 == s.root {
                                s.size.saturating_sub(total - at)
                            } else {
                                0
                            },
                            s.size,
                        )
                    },
                )?;
                if let Some(store) = save {
                    base = store.commit(hop.to, out, || progress(0, s.size))?;
                    store.retire(Some(hop.to))?;
                } else {
                    staged = Some(out);
                }
            }
        }
        let out = staged.ok_or(Error::Integrity)?;
        if out.as_file().metadata()?.len() != s.size {
            return Err(Error::Integrity);
        }
        out.as_file().sync_all()?;
        if !progress(s.size, s.size) {
            return Err(Error::Cancelled);
        }
        out.persist(dest).map_err(|e| Error::Io(e.error))?;
        s.state.lock().unwrap().stats.published_bytes += s.size;
        Ok(())
    }
}

#[test]
fn arithmetic_matches_verified_tree() {
    for blocks in [0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 16, 31, 32, 63] {
        for tail in [1, G, G + 1, BLOCK - 1, BLOCK] {
            let size = blocks * BLOCK + tail;
            let actual = crate::update::Cost::full(size);
            let predicted = wire_cost(size);
            assert_eq!(actual.proof_bytes, predicted.proof_bytes, "size={size}");
            assert_eq!(actual.requests, predicted.requests);
        }
    }
}
