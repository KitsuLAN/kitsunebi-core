// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct ImportReport {
    pub outboard_bytes: u64,
    pub fetch_ns: u64,
    pub verify_ns: u64,
    pub accepted_bytes: u64,
    pub rejected_bytes: u64,
}

impl Session {
    pub fn outboard_len(&self) -> u64 {
        tree::outboard_len(self.size)
    }

    // Only metadata users wait on this lock. Urgent reads keep their lane.
    pub(crate) fn metadata(
        &self,
        budget: u64,
        passport: Option<&str>,
        report: &mut ImportReport,
    ) -> Result<Arc<tree::Outboard>> {
        self.load_tree(budget, passport, report, true)
    }

    pub(super) fn load_tree(
        &self,
        budget: u64,
        passport: Option<&str>,
        report: &mut ImportReport,
        check_warm: bool,
    ) -> Result<Arc<tree::Outboard>> {
        self.load_tree_counted(budget, passport, report, check_warm, None)
    }

    pub(super) fn load_tree_counted(
        &self,
        budget: u64,
        passport: Option<&str>,
        report: &mut ImportReport,
        check_warm: bool,
        mut cost: Option<&mut scan::MetadataCost>,
    ) -> Result<Arc<tree::Outboard>> {
        self.authorize(passport)?;
        let len = self.outboard_len();
        if let Some(c) = cost.as_mut() {
            c.working_bytes = len;
        }
        if len > budget || len > isize::MAX as u64 {
            return Err(Error::Limit);
        }
        if let Backend::External(source) = &self.backend {
            if let Some(tree) = self.outboard.lock().unwrap().clone() {
                return Ok(tree);
            }
            let mut pairs = Vec::new();
            pairs
                .try_reserve_exact(len as usize)
                .map_err(|_| Error::Limit)?;
            pairs.resize(len as usize, 0);
            let start = Instant::now();
            if len > 0 {
                let control = self.control();
                source.outboard(&mut pairs, &control)?;
                control.check()?;
            }
            report.fetch_ns = start.elapsed().as_nanos() as u64;
            report.outboard_bytes = len;
            let start = Instant::now();
            let tree =
                Arc::new(tree::Outboard::new(self.root, self.size, pairs).ok_or(Error::Integrity)?);
            report.verify_ns = start.elapsed().as_nanos() as u64;
            *self.outboard.lock().unwrap() = Some(tree.clone());
            return Ok(tree);
        }
        let base = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        let mut slot = self.outboard.lock().unwrap();
        if let Some(tree) = slot.as_ref() {
            let tree = tree.clone();
            drop(slot);
            if self.private && check_warm {
                self.check_proof(&self.path, self.root, self.size, passport)?;
            }
            return Ok(tree);
        }
        let mut requests = 0;
        let tree = self
            .http()?
            .metadata_route(!self.private && passport.is_none() && len != 0, |attempt| {
                let mut pairs = Vec::new();
                if len != 0 || (self.private && cost.is_none()) {
                    let timeout = attempt.timeout()?;
                    if let Some(c) = cost.as_mut() {
                        c.requests += 1;
                    }
                    let start = Instant::now();
                    requests += 1;
                    let mut response = attempt.client.open_get_timed(
                        &format!("{base}/outboard"),
                        passport,
                        None,
                        timeout,
                    )?;
                    pairs
                        .try_reserve_exact(len as usize)
                        .map_err(|_| Error::Limit)?;
                    pairs.resize(len as usize, 0);
                    let mut reader = response.body_mut().as_reader();
                    let mut bounded = reader.by_ref().take(len);
                    let result = self.receive_exact(&mut bounded, &mut pairs);
                    if let Some(c) = cost.as_mut() {
                        c.response_bytes += len - bounded.limit();
                    }
                    result?;
                    if reader.read(&mut [0]).map_err(|_| Error::Transport)? != 0 {
                        if let Some(c) = cost.as_mut() {
                            c.response_bytes += 1;
                        }
                        self.state.lock().unwrap().stats.response_bytes += 1;
                        return Err(Error::Integrity);
                    }
                    report.fetch_ns = start.elapsed().as_nanos() as u64;
                    report.outboard_bytes = len;
                }
                let start = Instant::now();
                let tree = Arc::new(
                    tree::Outboard::new(self.root, self.size, pairs).ok_or(Error::Integrity)?,
                );
                report.verify_ns = start.elapsed().as_nanos() as u64;
                Ok(Some(tree))
            })?
            .ok_or(Error::Integrity)?;
        let mut s = self.state.lock().unwrap();
        s.reuse.outboard_bytes += report.outboard_bytes;
        s.meta_requests += requests;
        s.reuse.fetch_ns += report.fetch_ns;
        s.reuse.verify_ns += report.verify_ns;
        *slot = Some(tree.clone());
        Ok(tree)
    }

    /// Explicit warm-up. Import and repair also load metadata on demand.
    pub fn prepare_import(&self, budget: u64, passport: Option<&str>) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        self.metadata(budget, passport, &mut report)?;
        Ok(report)
    }

    /// Offset in the target. Supply whole groups including the exact final tail.
    pub fn import_range(
        &self,
        at: u64,
        data: &[u8],
        budget: u64,
        passport: Option<&str>,
    ) -> Result<ImportReport> {
        let end = at.checked_add(data.len() as u64).ok_or(Error::Invalid)?;
        if data.is_empty() || at % G != 0 || end > self.size || (end != self.size && end % G != 0) {
            return Err(Error::Invalid);
        }
        let mut report = ImportReport::default();
        let tree = self.metadata(budget, passport, &mut report)?;
        self.import_groups(&tree, at, data, &mut report, false)?;
        Ok(report)
    }

    fn import_groups(
        &self,
        tree: &tree::Outboard,
        at: u64,
        data: &[u8],
        report: &mut ImportReport,
        background: bool,
    ) -> Result<()> {
        self.import_records(at, data, report, background, |pos, bytes| {
            tree.verified_record(pos, bytes)
        })
    }

    pub(super) fn import_selected(
        &self,
        at: u64,
        data: &[u8],
        budget: u64,
        passport: Option<&str>,
    ) -> Result<ImportReport> {
        let len = data.len() as u64;
        if self.outboard.lock().unwrap().is_some() {
            return self.import_range(at, data, budget, passport);
        }
        let options = scan::ScanOptions {
            tree_bytes: budget,
            read_bytes: len,
            buffer_bytes: BLOCK,
            ..Default::default()
        };
        let mut cost = scan::MetadataCost {
            full_bytes: self.outboard_len(),
            ..Default::default()
        };
        let ranges = [scan::Extent {
            offset: at,
            len,
            status: scan::VERIFIED,
        }];
        let start = Instant::now();
        let Some(pairs) = self.select_pairs(&ranges, options, passport, &mut cost)? else {
            return self.import_range(at, data, budget, passport);
        };
        let mut report = ImportReport {
            outboard_bytes: cost.response_bytes,
            fetch_ns: start.elapsed().as_nanos() as u64,
            ..Default::default()
        };
        self.import_records(at, data, &mut report, false, |pos, bytes| {
            self.pair_record(&pairs, pos, bytes).ok().flatten()
        })?;
        Ok(report)
    }

    pub(super) fn pair_record(
        &self,
        pairs: &pairs::Pairs,
        pos: u64,
        bytes: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if !self.check_local(pairs, pos, bytes)? {
            return Ok(None);
        }
        let mut record = self.size.to_le_bytes().to_vec();
        for step in tree::plan(self.size, pos, pos + bytes.len() as u64).2 {
            match step {
                tree::Step::Parent(i) => {
                    record.extend_from_slice(pairs.get(&i).ok_or(Error::Integrity)?)
                }
                tree::Step::Leaf(..) => record.extend_from_slice(bytes),
            }
        }
        Ok(Some(record))
    }

    pub(super) fn store_verified(
        &self,
        state: &mut State,
        file: &mut Option<fs::File>,
        at: u64,
        bytes: &[u8],
        record: &[u8],
    ) -> Result<()> {
        if let Some(disk) = &self.disk {
            if file.is_none() {
                *file = Some(disk.open()?);
            }
            if let Some(f) = file.as_mut() {
                disk.seek(f, at)?;
                f.write_all(record)?;
            }
        }
        state.remember(at, bytes.into());
        Ok(())
    }

    pub(super) fn import_records(
        &self,
        mut at: u64,
        data: &[u8],
        report: &mut ImportReport,
        background: bool,
        mut record: impl FnMut(u64, &[u8]) -> Option<Vec<u8>>,
    ) -> Result<()> {
        let mut file = None;
        for bytes in data.chunks(tree::GROUP) {
            let n = bytes.len() as u64;
            let Some(record) = record(at, bytes) else {
                report.rejected_bytes += n;
                at += n;
                continue;
            };
            // Serialize slot writes with network fills. Never hold the scheduler
            // mutex while reading candidates, hashing or calling user code.
            let mut state = self.state.lock().unwrap();
            while state.busy || state.stats.active_reads != 0 || (background && state.paused) {
                state = self.changed.wait(state).unwrap();
            }
            self.store_verified(&mut state, &mut file, at, bytes, &record)?;
            drop(state);
            self.changed.notify_all();
            report.accepted_bytes += n;
            at += n;
        }
        Ok(())
    }

    /// Recheck a previous installation in bounded windows. Missing groups and
    /// changed groups are filled by the usual verified range scheduler.
    pub fn repair(
        &self,
        source: &Path,
        destination: &Path,
        budget: u64,
        passport: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<ImportReport> {
        self.authorize(passport)?;
        if !progress(0, self.size) {
            return Err(Error::Cancelled);
        }
        let mut report = ImportReport::default();
        let tree = self.metadata(budget, passport, &mut report)?;
        for old in &self.sources {
            if self.private {
                old.check_access(self, passport)?;
            }
        }
        let mut old = fs::File::open(source)?;
        let available = old.metadata()?.len().min(self.size);
        let mut buf = vec![0; BLOCK as usize];
        self.assemble(destination, passport, progress, false, |start, end| {
            let len = end.min(available).saturating_sub(start) as usize;
            if len != 0 {
                old.read_exact(&mut buf[..len])?;
                self.import_groups(&tree, start, &buf[..len], &mut report, true)?;
            }
            Ok(())
        })?;
        Ok(report)
    }
}
