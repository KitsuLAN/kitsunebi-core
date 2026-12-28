// SPDX-License-Identifier: AGPL-3.0-or-later
pub use super::pairs::MetadataCost;
use super::*;

pub const VERIFIED: u32 = 0;
pub const MISMATCH: u32 = 1;
pub const MISSING: u32 = 2;
pub const UNREADABLE: u32 = 3;
pub const UNCHECKED: u32 = 4;

/// Half-open, group aligned. Input status 0 requests the reader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Extent {
    pub offset: u64,
    pub len: u64,
    pub status: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanOptions {
    pub snapshot: [u8; 32],
    pub tree_bytes: u64,
    pub read_bytes: u64,
    pub buffer_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanReport {
    pub root: [u8; 32],
    pub snapshot: [u8; 32],
    pub size: u64,
    pub verified: u64,
    pub mismatch: u64,
    pub missing: u64,
    pub unreadable: u64,
    pub unchecked: u64,
    pub cached: u64,
    pub cache_read_bytes: u64,
    pub data_bytes: u64,
    pub proof_bytes: u64,
    pub metadata_bytes: u64,
    pub temp_bytes: u64,
    pub read_bytes: u64,
    pub calls: u64,
    pub changed: u32,
    pub published: u32,
}

pub trait ScanReader {
    /// Return the actual count. A short read makes only incomplete groups unreadable.
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize>;
    fn run(&mut self, range: Extent, needs_download: bool) -> Result<()>;
    fn progress(&mut self, _done: u64, _total: u64) -> Result<()> {
        Ok(())
    }
}

pub(super) fn window(len: u64, cap: u64, left: u64) -> (u64, bool) {
    let n = len.min(cap);
    if left >= n {
        (n, true)
    } else if left >= G {
        (left / G * G, true)
    } else {
        (n, false)
    }
}

struct Pending(Option<(Extent, bool)>);
impl Pending {
    fn push(&mut self, input: &mut impl ScanReader, e: Extent, fetch: bool) -> Result<()> {
        if let Some((prev, f)) = &mut self.0 {
            if *f == fetch && prev.status == e.status && prev.offset + prev.len == e.offset {
                prev.len += e.len;
                return Ok(());
            }
        }
        self.flush(input)?;
        self.0 = Some((e, fetch));
        Ok(())
    }
    fn flush(&mut self, input: &mut impl ScanReader) -> Result<()> {
        if let Some((e, f)) = self.0.take() {
            input.run(e, f)?;
        }
        Ok(())
    }
}

impl Session {
    /// No cache writes. Execution rescans into a temporary file before requesting data.
    pub fn verify_ranges(
        &self,
        ranges: &[Extent],
        opts: ScanOptions,
        passport: Option<&str>,
        reader: &mut impl ScanReader,
    ) -> Result<ScanReport> {
        self.scan(ranges, opts, passport, reader, None, None)
    }
    pub fn execute_plan(
        &self,
        ranges: &[Extent],
        opts: ScanOptions,
        passport: Option<&str>,
        reader: &mut impl ScanReader,
        approved: &ScanReport,
        dest: &Path,
    ) -> Result<ScanReport> {
        if self.root != approved.root
            || self.size != approved.size
            || opts.snapshot != approved.snapshot
        {
            return Err(Error::Stale);
        }
        self.scan(ranges, opts, passport, reader, Some((approved, dest)), None)
    }

    /// Select metadata for the complete map. Cost is also populated on errors.
    pub fn verify_local(
        &self,
        ranges: &[Extent],
        opts: ScanOptions,
        passport: Option<&str>,
        reader: &mut impl ScanReader,
        cost: &mut MetadataCost,
    ) -> Result<ScanReport> {
        *cost = MetadataCost {
            full_bytes: self.outboard_len(),
            ..Default::default()
        };
        let result = self.scan(ranges, opts, passport, reader, None, Some(cost));
        if result.is_err() && cost.unchecked > 0 {
            // No local data was read. Never report a proof failure as a repair candidate.
            for r in ranges.iter().filter(|r| r.status == VERIFIED) {
                reader.run(
                    Extent {
                        status: UNCHECKED,
                        ..*r
                    },
                    false,
                )?;
            }
        }
        result
    }

    pub(super) fn check_download_access(&self, passport: Option<&str>) -> Result<()> {
        let path = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        let response = self
            .client
            .agent
            .head(format!("{}/v1/{path}", self.client.base))
            .header(
                "Authorization",
                crate::bearer(passport.ok_or(Error::Invalid)?)?,
            )
            .call()
            .map_err(|_| Error::Transport)?;
        // 204 on this endpoint is the upload-only existence probe.
        if response.status() != 200 {
            return Err(Error::Status(response.status().as_u16()));
        }
        Ok(())
    }

    fn scan(
        &self,
        ranges: &[Extent],
        opts: ScanOptions,
        passport: Option<&str>,
        reader: &mut impl ScanReader,
        execution: Option<(&ScanReport, &Path)>,
        mut adaptive: Option<&mut MetadataCost>,
    ) -> Result<ScanReport> {
        self.authorize(passport)?;
        let mut last = 0;
        let mut need_tree = false;
        for r in ranges {
            let end = r.offset.checked_add(r.len).ok_or(Error::Invalid)?;
            if r.len == 0
                || end > self.size
                || r.offset < last
                || r.offset % G != 0
                || (end != self.size && end % G != 0)
                || (execution.is_some() && r.offset != last)
                || !matches!(r.status, VERIFIED | MISSING | UNREADABLE | UNCHECKED)
            {
                return Err(Error::Invalid);
            }
            need_tree |= r.status == VERIFIED && opts.read_bytes > 0;
            last = end;
        }
        if execution.is_some() && last != self.size {
            return Err(Error::Invalid);
        }
        let cap = opts.buffer_bytes.min(BLOCK) / G * G;
        if cap == 0 {
            return Err(Error::Limit);
        }
        let mut report = ScanReport {
            root: self.root,
            snapshot: opts.snapshot,
            size: self.size,
            temp_bytes: self.size,
            ..Default::default()
        };
        let mut meta = ImportReport::default();
        reader.progress(0, self.size)?;
        let use_tree = need_tree;
        // A warm private scan must not download even a size-proof tail.
        let warm = self.outboard.lock().unwrap().is_some();
        let reprice = !warm
            && use_tree
            && execution.is_some_and(|(p, _)| self.outboard_len() > p.metadata_bytes);
        if let Some(c) = adaptive.as_mut() {
            c.unchecked = ranges
                .iter()
                .filter(|r| r.status == VERIFIED)
                .map(|r| r.len)
                .sum();
        }
        if self.private && (adaptive.is_some() || warm || !use_tree || reprice) {
            if let Some(c) = adaptive.as_mut() {
                c.requests += 1;
            }
            self.check_download_access(passport)?;
        }
        if reprice {
            report.changed = 1;
            report.metadata_bytes = self.outboard_len();
            report.unchecked = self.size;
            return Ok(report);
        }
        let mut partial = None;
        if let Some(cost) = adaptive.as_mut() {
            if use_tree && !warm && self.outboard_len() > 0 {
                partial = self.select_pairs(ranges, opts, passport, cost)?;
            }
        }
        let tree = if use_tree && partial.is_none() {
            if let Some(c) = adaptive.as_mut() {
                if !warm && self.outboard_len() > 0 {
                    c.method = 1;
                    c.required_bytes = self.outboard_len();
                }
            }
            let tree = self.load_tree_counted(
                opts.tree_bytes,
                passport,
                &mut meta,
                !warm && adaptive.is_none(),
                adaptive.as_deref_mut(),
            )?;
            report.metadata_bytes = meta.outboard_bytes;
            Some(tree)
        } else {
            None
        };
        if let Some(c) = adaptive {
            report.metadata_bytes = c.response_bytes;
            c.unchecked = 0;
        }
        let mut staged = execution
            .map(|(_, p)| NamedTempFile::new_in(p.parent().unwrap_or(Path::new("."))))
            .transpose()?;
        let mut cache = self
            .disk
            .as_ref()
            .and_then(|d| fs::File::open(&d.path).ok());
        let mut buf = vec![0; cap as usize];
        let mut pending = Pending(None);
        // Only execution needs a bitmap. One bit per group, at most 16 MiB.
        let mut holes = if execution.is_some() {
            vec![0u64; self.size.div_ceil(G * 64) as usize]
        } else {
            vec![]
        };
        for r in ranges {
            let mut at = r.offset;
            let end = at + r.len;
            while at < end {
                let mut n = (end - at).min(cap);
                let mut status = r.status;
                let mut got = 0;
                if status == VERIFIED {
                    let left = opts.read_bytes - report.read_bytes;
                    let (size, read) = window(end - at, cap, left);
                    n = size;
                    if !read {
                        status = UNCHECKED;
                    } else {
                        report.calls += 1;
                        report.read_bytes += n;
                        got = match reader.read_at(at, &mut buf[..n as usize]) {
                            Ok(k) if k <= n as usize => k,
                            Ok(_) => return Err(Error::Invalid),
                            Err(Error::Io(_)) => 0,
                            Err(e) => return Err(e),
                        };
                    }
                }
                for (i, data) in buf[..n as usize].chunks(tree::GROUP).enumerate() {
                    let pos = at + i as u64 * G;
                    let len = data.len() as u64;
                    let kind = if status != VERIFIED {
                        status
                    } else if i * tree::GROUP + data.len() > got {
                        UNREADABLE
                    } else {
                        let valid = if let Some(pairs) = &partial {
                            self.check_local(pairs, pos, data)?
                        } else {
                            tree.as_ref()
                                .ok_or(Error::Integrity)?
                                .verified_record(pos, data)
                                .is_some()
                        };
                        if valid { VERIFIED } else { MISMATCH }
                    };
                    match kind {
                        VERIFIED => report.verified += len,
                        MISMATCH => report.mismatch += len,
                        MISSING => report.missing += len,
                        UNREADABLE => report.unreadable += len,
                        _ => report.unchecked += len,
                    }
                    let mut saved = None;
                    if kind != VERIFIED && kind != UNCHECKED {
                        saved = self
                            .state
                            .lock()
                            .unwrap()
                            .hot
                            .iter()
                            .find(|(offset, _)| *offset == pos)
                            .map(|(_, data)| data.to_vec());
                        if let (None, Some(d), Some(f)) = (&saved, &self.disk, &mut cache) {
                            let mut record = vec![0; record_len(self.size, pos, pos + len)];
                            if record.len() as u64 <= opts.read_bytes - report.cache_read_bytes
                                && d.seek(f, pos).is_ok()
                            {
                                report.cache_read_bytes += record.len() as u64;
                                if f.read_exact(&mut record).is_ok() {
                                    saved =
                                        tree::decode(self.root, self.size, pos, pos + len, &record)
                                            .ok();
                                }
                            }
                        }
                    }
                    if saved.is_some() {
                        report.cached += len;
                    }
                    let fetch = kind != VERIFIED && kind != UNCHECKED && saved.is_none();
                    if fetch {
                        report.data_bytes += len;
                        report.proof_bytes += record_len(self.size, pos, pos + len) as u64 - len;
                        if let Some(word) = holes.get_mut((pos / G / 64) as usize) {
                            *word |= 1 << (pos / G % 64);
                        }
                    } else if let Some(f) = &mut staged {
                        f.seek(SeekFrom::Start(pos))?;
                        f.write_all(saved.as_deref().unwrap_or(data))?;
                    }
                    pending.push(
                        reader,
                        Extent {
                            offset: pos,
                            len,
                            status: kind,
                        },
                        fetch,
                    )?;
                }
                at += n;
                reader.progress(at, self.size)?;
            }
        }
        pending.flush(reader)?;
        if let (Some((approved, dest)), Some(mut temp)) = (execution, staged) {
            if report.unchecked > 0
                || report.data_bytes > approved.data_bytes
                || report.proof_bytes > approved.proof_bytes
            {
                report.changed = 1;
                return Ok(report);
            }
            if self.private && self.source.is_some() {
                self.force_first(passport)?;
            }
            let mut done = 0;
            for (i, mut bits) in holes.into_iter().enumerate() {
                while bits != 0 {
                    let at = (i as u64 * 64 + bits.trailing_zeros() as u64) * G;
                    bits &= bits - 1;
                    let bytes =
                        self.collect(at..(at + G).min(self.size), passport, false, false)?;
                    temp.seek(SeekFrom::Start(at))?;
                    temp.write_all(&bytes)?;
                    done += bytes.len() as u64;
                    reader.progress(done, report.data_bytes)?;
                }
            }
            temp.rewind()?;
            let mut hash = blake3::Hasher::new();
            if std::io::copy(&mut temp, &mut hash)? != self.size
                || hash.finalize().as_bytes() != &self.root
            {
                return Err(Error::Integrity);
            }
            temp.persist(dest).map_err(|e| Error::Io(e.error))?;
            self.state.lock().unwrap().stats.published_bytes += self.size;
            report.published = 1;
        }
        Ok(report)
    }
}

impl Session {
    /// Read previous-file offsets and report target offsets. Execution always
    /// rechecks the input against this session's root before filling holes.
    pub fn scan_update(
        &self,
        map: &crate::update::Update,
        opts: ScanOptions,
        passport: Option<&str>,
        reader: &mut impl ScanReader,
        execution: Option<(&ScanReport, &Path)>,
    ) -> Result<ScanReport> {
        if map.target() != (self.root, self.size) {
            return Err(Error::Stale);
        }
        let mut mapped = map.reader(reader);
        let ranges = map.ranges();
        match execution {
            Some((plan, dest)) => {
                self.execute_plan(&ranges, opts, passport, &mut mapped, plan, dest)
            }
            None => self.verify_ranges(&ranges, opts, passport, &mut mapped),
        }
    }
}

impl Session {
    pub fn decode_update(
        &self,
        bytes: &[u8],
        previous: crate::update::Object,
    ) -> Result<crate::update::Update> {
        crate::update::Update::decode(bytes, previous, (self.root, self.size))
    }
}
