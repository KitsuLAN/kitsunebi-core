// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
mod chain;
use crate::update::Object;
use scan::Extent;
use sparse::Delivery;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
/// Budgets apply to the estimate. Metadata may already have been fetched at
/// planning time. The cache and transport own their separate allocations.
pub struct InstallOptions {
    pub network_budget: u64,
    pub disk_budget: u64,
    pub memory_budget: u64,
    pub tree_bytes: u64,
    pub bytes_per_second: u64,
    pub latency_us: u64,
    pub decode_bytes_per_second: u64,
}
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct InstallEstimate {
    pub selected_bytes: u64,
    pub local_bytes: u64,
    pub metadata_bytes: u64,
    pub planning_requests: u64,
    pub transfer_bytes: u64,
    pub transfer_requests: u64,
    pub frames: u64,
    pub temp_bytes: u64,
    pub memory_bytes: u64,
    pub estimated_us: u64,
    pub strategy: u32,
    pub fits: u32,
}
/// Startup payload capacity after ranking, before any network budget check.
/// Full-file publication does not reserve cache space and returns zeros.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct InstallCoverage {
    pub requested_bytes: u64,
    pub disk_bytes: u64,
    pub memory_only_bytes: u64,
    pub deferred_bytes: u64,
    pub slot_conflicts: u64,
}

impl InstallOptions {
    fn time(self, bytes: u64, requests: u64, decoded: u64) -> u64 {
        let duration = |n: u64, r: u64| (n as u128 * 1_000_000).div_ceil(r.max(1) as u128);
        let us = duration(bytes, self.bytes_per_second)
            + requests as u128 * self.latency_us as u128
            + if self.decode_bytes_per_second > 0 {
                duration(decoded, self.decode_bytes_per_second)
            } else {
                0
            };
        us.min(u64::MAX as u128) as u64
    }
}
#[derive(Default)]
pub(crate) struct Placement {
    pub(crate) hot: Arc<HashSet<u64>>,
    pub(crate) relocated: Arc<HashMap<u64, u64>>,
}

impl Placement {
    fn ranked(
        disk: Option<&Disk>,
        rows: &[StartupRange],
        coverage: &mut InstallCoverage,
    ) -> (Self, Vec<Vec<Extent>>) {
        let slots = disk.map_or(0, |d| d.slots as usize);
        let (durable, rest) = rows.split_at(rows.len().min(slots));
        let (hot, deferred) = rest.split_at(rest.len().min(HOT));
        let bytes = |part: &[StartupRange]| part.iter().map(|r| r.len).sum::<u64>();
        coverage.requested_bytes = bytes(rows);
        coverage.disk_bytes = bytes(durable);
        coverage.memory_only_bytes = bytes(hot);
        coverage.deferred_bytes = bytes(deferred);

        // Reserve primary slots before moving colliding groups. Only the ranked
        // prefix occupies disk space. Placement is independent of hash iteration order.
        let mut layout = Self::default();
        if let Some(d) = disk {
            let mut used = HashSet::new();
            let spills: Vec<_> = durable
                .iter()
                .filter(|r| !used.insert(d.slot(r.offset)))
                .map(|r| r.offset)
                .collect();
            let free = (0..d.slots).filter(|n| !used.contains(n));
            layout.relocated = Arc::new(spills.into_iter().zip(free).collect());
            used.extend(rest.iter().map(|r| d.slot(r.offset)));
            coverage.slot_conflicts = (rows.len() - used.len()) as u64;
        }
        layout.hot = Arc::new(hot.iter().map(|r| r.offset).collect());
        // Rescue any memory-only hits before the durable batches reuse their disk slots.
        let batches = hot
            .chunks(64)
            .chain(durable.chunks(64))
            .map(|part| part.iter().map(|r| extent(r.offset, r.len)).collect())
            .collect();
        (layout, batches)
    }
}

pub(crate) struct Step {
    pub(crate) placement: Option<Arc<Placement>>,
    ranges: Vec<Extent>,
    pub(crate) runs: Vec<(u64, u64)>,
    pub(crate) frame: Option<Range<u64>>,
    pub(crate) batch: bool,
}
impl Step {
    fn len(&self) -> u64 {
        self.ranges.iter().map(|r| r.len).sum()
    }
    fn direct(&self, size: u64) -> (u64, u64) {
        let n = self.runs.len() as u64;
        let bytes = self
            .runs
            .iter()
            .map(|&(a, b)| record_len(size, a, b) as u64)
            .sum::<u64>();
        if self.batch {
            (bytes + 44 + 40 * n, 1)
        } else {
            (bytes, n)
        }
    }
}
pub struct InstallPlan {
    id: Arc<()>,
    full: bool,
    steps: Vec<Step>,
    transfer: Transfer,
    estimate: InstallEstimate,
    coverage: InstallCoverage,
    alternative: Option<Alternative>,
}
fn transfer(budget: u64) -> Transfer {
    Transfer {
        decode_sample: None,
        budget,
        parts: None,
        proof: None,
        unavailable: false,
        report: Default::default(),
    }
}
fn extent(offset: u64, len: u64) -> Extent {
    Extent {
        offset,
        len,
        status: 0,
    }
}
impl Session {
    fn counters(&self) -> (u64, u64, u64) {
        let state = self.state.lock().unwrap();
        (
            state.reuse.outboard_bytes + state.reuse.auth_bytes + state.meta_sent,
            state.meta_requests,
            state.reuse.auth_bytes,
        )
    }
    /// None selects atomic publication of the entire pinned object.
    pub fn plan_install(
        &self,
        options: InstallOptions,
        profile: Option<(&StartupProfile, u64)>,
        previous: Option<(Object, &Path)>,
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<InstallPlan> {
        self.authorize(token)?;
        if options.bytes_per_second == 0 || (profile.is_some() && previous.is_some()) {
            return Err(Error::Invalid);
        }
        let full = profile.is_none();
        let count = if full { self.size.div_ceil(BLOCK) } else { 0 };
        if count > 262144 {
            return Err(Error::Limit);
        }
        let seed_memory = if self.sources.is_empty() {
            0
        } else {
            self.seed_budget.unwrap_or(self.outboard_len())
        };
        let base_memory = 8 * BLOCK
            + options
                .tree_bytes
                .max(seed_memory)
                .min(self.outboard_len())
                .saturating_mul(6)
            + count * 2048;
        if base_memory > options.memory_budget {
            return Err(Error::Limit);
        }
        let mut coverage = InstallCoverage::default();
        let mut placement = None;
        let mut memory_bytes = base_memory;
        let batches: Vec<Vec<Extent>> = if let Some((profile, budget)) = profile {
            let rows = profile.ranked(Some((self.root, self.size)), budget);
            memory_bytes += rows.len() as u64 * 256;
            if memory_bytes > options.memory_budget {
                return Err(Error::Limit);
            }
            let (layout, batches) = Placement::ranked(self.disk.as_ref(), &rows, &mut coverage);
            placement = Some(Arc::new(layout));
            batches
        } else {
            (0..count)
                .map(|i| vec![extent(i * BLOCK, BLOCK.min(self.size - i * BLOCK))])
                .collect()
        };
        let mut e = InstallEstimate {
            selected_bytes: batches.iter().flatten().map(|r| r.len).sum(),
            temp_bytes: if full { self.size } else { 0 },
            memory_bytes,
            ..Default::default()
        };
        if !progress(0, e.selected_bytes) {
            return Err(Error::Cancelled);
        }
        let before = self.counters();
        if self.private && batches.is_empty() {
            self.check_download_access(token)?;
        }
        let empty_auth = u64::from(self.private && batches.is_empty());
        let mut steps = Vec::new();
        let mut done = 0;
        for ranges in batches {
            let mut runs = Vec::new();
            self.warm_ranges(
                &ranges,
                token,
                |_, _| true,
                Delivery::Probe(&mut runs, placement.as_deref()),
            )?;
            let step = Step {
                placement: placement.clone(),
                ranges,
                runs,
                frame: None,
                batch: false,
            };
            let missing = step.runs.iter().map(|(a, b)| b - a).sum::<u64>();
            e.local_bytes += step.len() - missing;
            done += step.len();
            steps.push(step);
            if !progress(done, e.selected_bytes) {
                return Err(Error::Cancelled);
            }
        }
        let after = self.counters();
        e.metadata_bytes = after.0 - before.0;
        e.planning_requests = after.1 - before.1 + empty_auth;
        // Re-check private access at execution even for hits.
        let auth = after.2 - before.2;
        let mut stream = transfer(options.tree_bytes);
        stream.unavailable = matches!(self.backend, Backend::External(_));
        let mut batch_support = None;
        let mut direct = (0, 0);
        let mut mixed = (0, 0);
        let mut decoded = 0;
        let mut needed = Vec::new();
        let mut last_group = None;
        let direct_floor = e.selected_bytes - e.local_bytes;
        let prefer_bytes = direct_floor > options.network_budget.saturating_sub(e.metadata_bytes);

        let mut range_requests = 0;
        for step in &mut steps {
            if step.runs.is_empty() {
                continue;
            }
            if matches!(self.backend, Backend::Http(_))
                && step.runs.len() > 1
                && options.latency_us > 0
                && !prefer_bytes
            {
                let mut supported = self.http()?.ranges_supported.lock().unwrap();
                if !*supported && batch_support.is_none() {
                    e.planning_requests += 1;
                    range_requests += 1;
                    *supported = match self.http()?.get("features/ranges", None, None, 32) {
                        Ok(data) => {
                            e.metadata_bytes += data.len() as u64;
                            data == b"KNR1"
                        }
                        Err(Error::Status(404 | 405 | 501)) => false,
                        Err(err) => return Err(err),
                    };
                }
                batch_support = Some(*supported);
                step.batch = *supported
                    && options.time(44 + 40 * step.runs.len() as u64, 1, 0)
                        < options.time(0, step.runs.len() as u64, 0);
            }
            let (bytes, requests) = step.direct(self.size);
            direct.0 += bytes;
            direct.1 += requests;
            mixed.0 += bytes;
            mixed.1 += requests;
            let at = step.runs[0].0 / BLOCK * BLOCK;
            let n = BLOCK.min(self.size - at);
            let useful = step.runs.iter().map(|(a, b)| b - a).sum::<u64>();
            if step.runs.last().unwrap().1 > at + BLOCK
                || useful < 4 * G
                || options.tree_bytes == 0
                || stream.unavailable
            {
                continue;
            }
            // Avoid probing an unused catalogue when even a zero-byte frame loses.
            let cold = stream.parts.is_none();
            if cold
                && steps_cost(
                    options,
                    bytes,
                    requests,
                    e.selected_bytes.div_ceil(BLOCK).max(1),
                )
                && !prefer_bytes
            {
                continue;
            }
            let prior = stream.report.index_bytes;
            if cold {
                e.planning_requests += 1;
            }
            let range = stream.locate(self, at, token)?;
            if stream.report.index_bytes > prior {
                e.planning_requests += 1;
            }
            let Some(range) = range else { continue };
            let patch = &stream.parts.as_ref().unwrap().1;
            let mut r = patch.missing(&range);
            if Some(r.start) == last_group {
                r.start += G;
            }
            let wire = if r.is_empty() {
                0
            } else {
                record_len(patch.size, r.start, r.end) as u64
            };
            if wire < useful
                && (prefer_bytes
                    || options.time(wire, u64::from(wire > 0), n)
                        < options.time(bytes, requests, 0))
            {
                mixed.0 = mixed.0 - bytes + wire;
                mixed.1 = mixed.1 - requests + u64::from(wire > 0);
                last_group = Some((r.end - 1) / G * G);
                decoded += n;
                step.frame = Some(range);
                needed.extend(step.runs.iter().map(|&(a, b)| extent(a, b - a)));
            }
        }
        let discovery = stream.report.index_bytes + stream.report.catalog_bytes;
        e.metadata_bytes += discovery;
        let mut meta = scan::MetadataCost {
            full_bytes: self.outboard_len(),
            ..Default::default()
        };
        let mut use_frames = false;
        if !needed.is_empty()
            && (prefer_bytes
                || options.time(
                    mixed.0 + discovery,
                    mixed.1 + e.planning_requests - (after.1 - before.1) - range_requests,
                    decoded,
                ) < options.time(direct.0, direct.1, 0))
        {
            let proof = self.install_proof(&needed, options.tree_bytes, token, &mut meta);
            match proof {
                Ok(p) => stream.proof = Some(p),
                Err(Error::Limit) => (),
                Err(err) => return Err(err),
            }
            e.metadata_bytes += meta.response_bytes + meta.request_bytes;
            e.planning_requests += meta.requests;
            use_frames = stream.proof.is_some()
                && (prefer_bytes
                    || options.time(
                        mixed.0 + discovery + meta.response_bytes + meta.request_bytes,
                        mixed.1 + e.planning_requests - (after.1 - before.1) - range_requests,
                        decoded,
                    ) < options.time(direct.0, direct.1, 0));
        }
        let complete = stream
            .parts
            .as_ref()
            .map(|(_, patch)| ((patch.root, patch.size), patch.path.clone()));
        if !use_frames {
            for step in &mut steps {
                step.frame = None;
            }
            decoded = 0;
            mixed = direct;
            stream = transfer(options.tree_bytes);
        }
        e.frames = steps.iter().filter(|s| s.frame.is_some()).count() as u64;
        e.strategy = u32::from(e.frames > 0);
        e.transfer_bytes = mixed.0 + auth;
        e.transfer_requests = mixed.1
            + if self.private {
                after.1 - before.1 + empty_auth
            } else {
                0
            };
        let mut alternative = if let Some((old, path)) = previous {
            self.compare_update(old, path, options, token, &mut e, &mut decoded)?
        } else {
            None
        };
        if let Some((patch, route)) = complete
            .filter(|(p, _)| full && e.local_bytes == 0 && self.size + p.1 <= options.disk_budget)
        {
            let cost = crate::update::Cost::full(patch.1);
            let wire = cost.data_bytes + cost.proof_bytes;
            let requests = cost.requests + u64::from(self.private);
            if options.time(wire, requests, self.size)
                < options.time(e.transfer_bytes, e.transfer_requests, decoded)
            {
                alternative = Some(Alternative::Patch(None, patch, route));
                e.transfer_bytes = wire;
                e.transfer_requests = requests;
                e.strategy = 4;
                e.frames = 0;
                e.temp_bytes = self.size + patch.1;
                decoded = self.size;
            }
        }
        let total = e.transfer_bytes.saturating_add(e.metadata_bytes);
        e.estimated_us = options.time(total, e.transfer_requests + e.planning_requests, decoded);
        e.fits = u32::from(
            total <= options.network_budget
                && e.temp_bytes <= options.disk_budget
                && e.memory_bytes <= options.memory_budget,
        );
        Ok(InstallPlan {
            id: self.identity.clone(),
            full,
            steps,
            transfer: stream,
            estimate: e,
            coverage,
            alternative,
        })
    }
    pub(in crate::download::session) fn install_proof(
        &self,
        ranges: &[Extent],
        budget: u64,
        token: Option<&str>,
        cost: &mut scan::MetadataCost,
    ) -> Result<Proof> {
        if let Some(tree) = self.outboard.lock().unwrap().clone() {
            return Ok(Proof::Full(tree));
        }
        let opts = scan::ScanOptions {
            tree_bytes: budget,
            buffer_bytes: BLOCK,
            read_bytes: u64::MAX,
            ..Default::default()
        };
        if let Some(p) = self.select_pairs(ranges, opts, token, cost)? {
            return Ok(Proof::Pairs(p));
        }
        Ok(Proof::Full(self.load_tree_counted(
            budget,
            token,
            &mut ImportReport::default(),
            false,
            Some(cost),
        )?))
    }
}
fn steps_cost(o: InstallOptions, bytes: u64, requests: u64, count: u64) -> bool {
    o.time(0, 2, 0) / count >= o.time(bytes, requests, 0)
}

enum Alternative {
    Chain(chain::Chain),
    Patch(Option<(Object, PathBuf)>, Object, String),
    Map(
        crate::update::Update,
        PathBuf,
        scan::ScanOptions,
        Box<scan::ScanReport>,
    ),
}
struct Reader<'a>(fs::File, &'a mut dyn FnMut(u64, u64) -> bool);
impl scan::ScanReader for Reader<'_> {
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize> {
        self.0.seek(SeekFrom::Start(at))?;
        Ok(self.0.read(buf)?)
    }
    fn run(&mut self, _: Extent, _: bool) -> Result<()> {
        Ok(())
    }
    fn progress(&mut self, d: u64, t: u64) -> Result<()> {
        if (self.1)(d, t) {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }
}
fn matches_source(path: &Path, id: Object) -> Result<bool> {
    let mut input = fs::File::open(path)?;
    if input.metadata()?.len() != id.1 {
        return Ok(false);
    }
    let mut hash = blake3::Hasher::new();
    Ok(
        std::io::copy(&mut Read::by_ref(&mut input).take(id.1 + 1), &mut hash)? == id.1
            && hash.finalize().as_bytes() == &id.0,
    )
}
impl Session {
    fn compare_update(
        &self,
        old: Object,
        path: &Path,
        o: InstallOptions,
        token: Option<&str>,
        e: &mut InstallEstimate,
        decoded: &mut u64,
    ) -> Result<Option<Alternative>> {
        if e.local_bytes == self.size || old.1.div_ceil(G) > 1 << 27 {
            return Ok(None);
        }
        let base = format!(
            "{}/updates/{}",
            self.path.strip_suffix("/verified").ok_or(Error::Invalid)?,
            blake3::Hash::from(old.0)
        );
        e.planning_requests += 1;
        let raw = match self.http()?.get(&base, token, None, 4096) {
            Err(Error::Status(404 | 405 | 501)) => return Ok(None),
            r => r?,
        };
        e.metadata_bytes += raw.len() as u64;
        let cat = crate::download::catalog::parse(&raw, old, (self.root, self.size))?;
        let mut choice = None;
        let auth = u64::from(self.private);
        if let Some(patch) = cat.knd1 {
            let cost = crate::update::Cost::full(patch.1);
            let wire = cost.data_bytes + cost.proof_bytes;
            if self.size + patch.1 <= o.disk_budget
                && o.time(wire, cost.requests + auth, self.size)
                    < o.time(e.transfer_bytes, e.transfer_requests, *decoded)
                && matches_source(path, old)?
            {
                choice = Some(Alternative::Patch(
                    Some((old, path.into())),
                    patch,
                    format!("{base}/knd1/{}/verified", blake3::Hash::from(patch.0)),
                ));
                e.temp_bytes = self.size + patch.1;
                e.transfer_bytes = wire;
                e.transfer_requests = cost.requests + auth;
                e.strategy = 2;
                e.frames = 0;
                e.local_bytes = 0;
                *decoded = self.size;
            }
        }
        if let Some(map) = cat.knm1 {
            let wire = record_len(map.1, 0, map.1) as u64;
            let tree = if self.outboard.lock().unwrap().is_some() {
                0
            } else {
                self.outboard_len()
            };
            let price = o.time(wire + tree, 1 + u64::from(tree > 0) + auth, 0);
            if self.outboard_len() <= o.tree_bytes
                && price < o.time(e.transfer_bytes, e.transfer_requests, *decoded)
            {
                let route = format!("{base}/knm1/{}/verified", blake3::Hash::from(map.0));
                let raw = self.http()?.get(&route, token, None, wire)?;
                let data =
                    tree::decode(map.0, map.1, 0, map.1, &raw).map_err(|_| Error::Integrity)?;
                let update = self.decode_update(&data, old)?;
                let opts = scan::ScanOptions {
                    tree_bytes: o.tree_bytes,
                    buffer_bytes: BLOCK,
                    read_bytes: u64::MAX,
                    ..Default::default()
                };
                let report = self.scan_update(
                    &update,
                    opts,
                    token,
                    &mut Reader(fs::File::open(path)?, &mut |_, _| true),
                    None,
                )?;
                e.metadata_bytes += wire + report.metadata_bytes;
                e.planning_requests += 1 + u64::from(report.metadata_bytes > 0 || self.private);
                let bytes = report.data_bytes + report.proof_bytes;
                let requests = report.data_bytes.div_ceil(G) + auth;
                if report.unchecked == 0
                    && price.saturating_add(o.time(bytes, requests, 0))
                        < o.time(e.transfer_bytes, e.transfer_requests, *decoded)
                {
                    e.local_bytes = self.size - report.data_bytes;
                    e.temp_bytes = self.size;
                    e.transfer_bytes = bytes;
                    e.transfer_requests = requests;
                    e.strategy = 3;
                    e.frames = 0;
                    *decoded = 0;
                    choice = Some(Alternative::Map(
                        update,
                        path.into(),
                        opts,
                        Box::new(report),
                    ));
                }
            }
        }
        Ok(choice)
    }
}
impl InstallPlan {
    pub(crate) fn route_source_available(&self) -> Result<bool> {
        if let Some(Alternative::Patch(Some((old, path)), _, _)) = &self.alternative {
            // Do not hash the base twice. execute() revalidates the full root.
            return match fs::metadata(path)
                .map(|m| m.len() == old.1)
                .map_err(Error::Io)
            {
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                result => result,
            };
        }
        Ok(true)
    }
    pub(crate) fn routed_full(&self, s: &Session) -> bool {
        self.full && Arc::ptr_eq(&self.id, &s.identity) && !s.private
    }

    pub fn coverage(&self) -> InstallCoverage {
        self.coverage
    }
    pub fn estimate(&self) -> InstallEstimate {
        self.estimate
    }
    pub fn execute(
        &self,
        s: &Session,
        destination: Option<&Path>,
        token: Option<&str>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        let commit = self.chain_commit()?;
        self.execute_timed(s, destination, token, progress, None)?;
        commit();
        Ok(())
    }

    pub(crate) fn execute_timed(
        &self,
        s: &Session,
        destination: Option<&Path>,
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
        timing: Option<(&mut std::time::Duration, &mut u64)>,
    ) -> Result<()> {
        s.authorize(token)?;
        if !Arc::ptr_eq(&self.id, &s.identity) || destination.is_some() != self.full {
            return Err(Error::Invalid);
        }
        if self.estimate.fits == 0 {
            return Err(Error::Limit);
        }
        let total = self.estimate.selected_bytes;
        if !progress(0, total) {
            return Err(Error::Cancelled);
        }
        if self.steps.is_empty() && s.private {
            s.check_download_access(token)?
        }
        if let (Some(route), Some(dest)) = (&self.alternative, destination) {
            if s.private && matches!(route, Alternative::Patch(..)) {
                s.check_download_access(token)?
            }
            match route {
                Alternative::Chain(c) => return c.execute(s, dest, token, progress),
                Alternative::Patch(source, patch, route) => {
                    if let Some((old, path)) = source {
                        if !matches_source(path, *old)? {
                            return Err(Error::Stale);
                        }
                    }
                    let mut temp = NamedTempFile::new_in(dest.parent().unwrap_or(Path::new(".")))?;
                    for at in (0..patch.1).step_by(BLOCK as usize) {
                        if !progress(at, patch.1) {
                            return Err(Error::Cancelled);
                        }
                        let end = (at + BLOCK).min(patch.1);
                        let raw = s.http()?.get(
                            route,
                            token,
                            Some(&format!("bytes={at}-{}", end - 1)),
                            record_len(patch.1, at, end) as u64,
                        )?;
                        let data = tree::decode(patch.0, patch.1, at, end, &raw)
                            .map_err(|_| Error::Integrity)?;
                        temp.write_all(&data)?;
                    }
                    let start = timing.as_ref().map(|_| std::time::Instant::now());
                    if let Some((old, path)) = source {
                        s.publish_patch(
                            *old,
                            *patch,
                            fs::File::open(path)?,
                            temp.path(),
                            dest,
                            progress,
                        )?;
                    } else {
                        s.publish_patch(
                            (*blake3::hash(&[]).as_bytes(), 0),
                            *patch,
                            std::io::Cursor::new([]),
                            temp.path(),
                            dest,
                            progress,
                        )?;
                    }
                    if let (Some((elapsed, bytes)), Some(start)) = (timing, start) {
                        *bytes = s.size;
                        *elapsed = start.elapsed();
                    }
                    return Ok(());
                }
                Alternative::Map(update, path, opts, approved) => {
                    let report = s.scan_update(
                        update,
                        *opts,
                        token,
                        &mut Reader(fs::File::open(path)?, &mut progress),
                        Some((approved, dest)),
                    )?;
                    return if report.published == 1 {
                        Ok(())
                    } else {
                        Err(Error::Stale)
                    };
                }
            }
        }
        let mut stream = transfer(self.transfer.budget);
        stream.decode_sample = timing.as_ref().map(|_| Default::default());
        stream.parts = self.transfer.parts.clone();
        stream.proof = self.transfer.proof.clone();
        let mut staged = destination
            .map(|dest| NamedTempFile::new_in(dest.parent().unwrap_or(Path::new("."))))
            .transpose()?;
        let mut hash = blake3::Hasher::new();
        let mut done = 0;
        for step in &self.steps {
            s.warm_ranges(
                &step.ranges,
                token,
                |_, _| true,
                Delivery::Planned(step, &mut stream),
            )?;
            if let Some(file) = &mut staged {
                let r = step.ranges[0];
                let mut disk = s.disk.as_ref().map(Disk::open).transpose()?;
                for at in (r.offset..r.offset + r.len).step_by(G as usize) {
                    if !s.cached(at, &mut disk)? {
                        return Err(Error::Stale);
                    }
                    let bytes = s
                        .state
                        .lock()
                        .unwrap()
                        .hot
                        .iter()
                        .find(|(pos, _)| *pos == at)
                        .map(|(_, data)| data.clone())
                        .ok_or(Error::Stale)?;
                    file.write_all(&bytes)?;
                    hash.update(&bytes);
                }
            }
            done += step.len();
            if !progress(done, total) {
                return Err(Error::Cancelled);
            }
        }
        if let (Some(file), Some(dest)) = (staged, destination) {
            if file.as_file().metadata()?.len() != s.size || hash.finalize().as_bytes() != &s.root {
                return Err(Error::Integrity);
            }
            file.persist(dest).map_err(|err| Error::Io(err.error))?;
            s.state.lock().unwrap().stats.published_bytes += s.size;
        }
        if let (Some((elapsed, bytes)), Some((time, n))) = (timing, stream.decode_sample) {
            *elapsed = time;
            *bytes = n;
        }
        Ok(())
    }
}
