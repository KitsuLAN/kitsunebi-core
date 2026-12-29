// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
pub(crate) mod planner;
#[derive(Clone)]
pub(super) enum Proof {
    Full(Arc<tree::Outboard>),
    Pairs(Arc<pairs::Pairs>),
}
use serde::Deserialize;

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct BootstrapReport {
    pub frames: u64,
    pub imported_bytes: u64,
    pub fallback_bytes: u64,
    pub catalog_bytes: u64,
    pub index_bytes: u64,
    pub patch_bytes: u64,
    pub metadata_bytes: u64,
}

#[derive(Deserialize)]
struct Descriptor {
    blake3: String,
    size: u64,
}
impl Descriptor {
    fn root(&self) -> Result<[u8; 32]> {
        Ok(*blake3::Hash::from_hex(&self.blake3)
            .map_err(|_| Error::Integrity)?
            .as_bytes())
    }
}
#[derive(Deserialize)]
struct Variants {
    bootstrap: Descriptor,
    #[serde(rename = "bootstrap-index")]
    index: Descriptor,
}
#[derive(Deserialize)]
struct Catalog {
    format: String,
    from: Descriptor,
    to: Descriptor,
    artifacts: Variants,
}

// Retain the last aligned group to avoid refetching a shared frame boundary.
#[derive(Clone)]
struct Part {
    path: String,
    root: [u8; 32],
    size: u64,
    base: u64,
    tail: Vec<u8>,
}
impl Part {
    fn new(base: &str, kind: &str, id: Descriptor) -> Result<Self> {
        let root = id.root()?;
        Ok(Self {
            path: format!("{base}/{kind}/{}/verified", blake3::Hash::from(root)),
            root,
            size: id.size,
            base: 0,
            tail: vec![],
        })
    }
    fn missing(&self, range: &Range<u64>) -> Range<u64> {
        let first = range.start / G * G;
        let end = (range.end.div_ceil(G) * G).min(self.size);
        let start = if first == self.base {
            first + self.tail.len() as u64
        } else {
            first
        };
        start..end
    }
    fn read(
        &mut self,
        s: &Session,
        range: Range<u64>,
        token: Option<&str>,
        wire: &mut u64,
    ) -> Result<Vec<u8>> {
        if range.start >= range.end || range.end > self.size || range.end - range.start > BLOCK + 17
        {
            return Err(Error::Integrity);
        }
        let first = range.start / G * G;
        let missing = self.missing(&range);
        let mut bytes = if first == self.base {
            self.tail.clone()
        } else {
            vec![]
        };
        if !missing.is_empty() {
            let header = format!("bytes={}-{}", missing.start, missing.end - 1);
            let len = record_len(self.size, missing.start, missing.end) as u64;
            let body = s.http()?.get(&self.path, token, Some(&header), len)?;
            *wire += body.len() as u64;
            s.state.lock().unwrap().stats.response_bytes += body.len() as u64;
            bytes.extend(
                tree::decode(self.root, self.size, missing.start, missing.end, &body)
                    .map_err(|_| Error::Integrity)?,
            );
            self.base = (missing.end - 1) / G * G;
            self.tail = bytes
                .get((self.base - first) as usize..)
                .ok_or(Error::Integrity)?
                .to_vec();
        }
        Ok(bytes
            .get((range.start - first) as usize..(range.end - first) as usize)
            .ok_or(Error::Integrity)?
            .to_vec())
    }
}

pub(super) struct Transfer {
    decode_sample: Option<(std::time::Duration, u64)>,
    budget: u64,
    proof: Option<Proof>,
    parts: Option<(Part, Part)>,
    unavailable: bool,
    pub(super) report: BootstrapReport,
}

fn number(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}
impl Transfer {
    fn open(&mut self, s: &Session, token: Option<&str>) -> Result<()> {
        let prefix = s.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        let base = format!("{prefix}/updates/{}", blake3::Hash::from(s.root));
        let raw = s
            .http()?
            .get(&format!("{base}/bootstrap-index"), token, None, 4096)?;
        self.report.catalog_bytes += raw.len() as u64;
        s.state.lock().unwrap().stats.response_bytes += raw.len() as u64;
        let doc: Catalog = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        if doc.format != "kitsunebi-update/1"
            || doc.from.root()? != s.root
            || doc.to.root()? != s.root
            || doc.from.size != s.size
            || doc.to.size != s.size
        {
            return Err(Error::Stale);
        }
        let mut index = Part::new(&base, "bootstrap-index", doc.artifacts.index)?;
        let patch = Part::new(&base, "bootstrap", doc.artifacts.bootstrap)?;
        if index.size != 92 + 8 * s.size.div_ceil(BLOCK) || !(84..s.size).contains(&patch.size) {
            return Err(Error::Integrity);
        }
        let head = index.read(s, 0..84, token, &mut self.report.index_bytes)?;
        if &head[..4] != b"KBI1"
            || head[4..36] != s.root
            || number(&head[36..]) != s.size
            || head[44..76] != patch.root
            || number(&head[76..]) != patch.size
        {
            return Err(Error::Stale);
        }
        self.parts = Some((index, patch));
        Ok(())
    }

    fn locate(
        &mut self,
        s: &Session,
        offset: u64,
        token: Option<&str>,
    ) -> Result<Option<Range<u64>>> {
        if self.unavailable || matches!(s.backend, Backend::External(_)) {
            return Ok(None);
        }
        if self.parts.is_none() {
            match self.open(s, token) {
                Err(Error::Status(404 | 405 | 501)) => {
                    self.unavailable = true;
                    return Ok(None);
                }
                r => r?,
            }
        }
        let (index, patch) = self.parts.as_mut().unwrap();
        let block = offset / BLOCK;
        let at = block * BLOCK;
        let n = BLOCK.min(s.size - at);
        let pos = 84 + 8 * block;
        let entry = index.read(s, pos..pos + 16, token, &mut self.report.index_bytes)?;
        let (start, end) = (number(&entry), number(&entry[8..]));
        if start < 84
            || end > patch.size
            || end <= start.saturating_add(17)
            || end - start > n + 17
            || (block == 0 && start != 84)
            || (at + n == s.size && end != patch.size)
        {
            return Err(Error::Integrity);
        }
        Ok(Some(start..end))
    }

    pub(super) fn fill(
        &mut self,
        s: &Session,
        runs: &[(u64, u64)],
        token: Option<&str>,
        file: &mut Option<fs::File>,
    ) -> Result<bool> {
        let Some(range) = self.locate(s, runs[0].0, token)? else {
            return Ok(false);
        };
        self.restore(s, runs, token, file, range)
    }

    pub(super) fn restore(
        &mut self,
        s: &Session,
        runs: &[(u64, u64)],
        token: Option<&str>,
        file: &mut Option<fs::File>,
        range: Range<u64>,
    ) -> Result<bool> {
        let at = runs[0].0 / BLOCK * BLOCK;
        let n = BLOCK.min(s.size - at);
        let patch = &mut self.parts.as_mut().unwrap().1;
        let fetch = patch.missing(&range);
        let total: u64 = runs.iter().map(|(a, b)| b - a).sum();
        if !fetch.is_empty() && record_len(patch.size, fetch.start, fetch.end) as u64 >= total {
            return Ok(false);
        }
        let proof = if let Some(proof) = &self.proof {
            proof.clone()
        } else {
            let ranges: Vec<_> = runs
                .iter()
                .map(|&(a, b)| scan::Extent {
                    offset: a,
                    len: b - a,
                    status: 0,
                })
                .collect();
            let options = scan::ScanOptions {
                tree_bytes: self.budget,
                buffer_bytes: BLOCK,
                read_bytes: BLOCK,
                ..Default::default()
            };
            let mut cost = scan::MetadataCost {
                full_bytes: s.outboard_len(),
                ..Default::default()
            };
            let pairs = if s.outboard.lock().unwrap().is_some() {
                None
            } else {
                let selected = s.select_pairs(&ranges, options, token, &mut cost);
                self.report.metadata_bytes += cost.response_bytes;
                match selected {
                    Err(Error::Limit) => return Ok(false),
                    r => r?,
                }
            };
            let mut report = ImportReport::default();
            let tree = if pairs.is_some() {
                None
            } else {
                match s.load_tree(self.budget, token, &mut report, false) {
                    Err(Error::Limit) => return Ok(false),
                    r => Some(r?),
                }
            };
            self.report.metadata_bytes += report.outboard_bytes;
            if let Some(tree) = tree {
                Proof::Full(tree)
            } else {
                Proof::Pairs(pairs.ok_or(Error::Integrity)?)
            }
        };
        let frame = patch.read(s, range, token, &mut self.report.patch_bytes)?;
        let started = self.decode_sample.map(|_| std::time::Instant::now());
        let data = crate::delta::bootstrap_record(&frame, n as usize)?;
        if let (Some((time, bytes)), Some(start)) = (&mut self.decode_sample, started) {
            *time += start.elapsed();
            *bytes = bytes.saturating_add(n);
        }
        // A valid patch proof alone does not authenticate the target.
        for &(from, to) in runs {
            for p in (from..to).step_by(G as usize) {
                let bytes = &data[(p - at) as usize..(p + G - at).min(n) as usize];
                let record = match &proof {
                    Proof::Full(t) => t.verified_record(p, bytes),
                    Proof::Pairs(pairs) => s.pair_record(pairs, p, bytes)?,
                }
                .ok_or(Error::Integrity)?;
                if let (Some(disk), Some(f)) = (&s.disk, file.as_mut()) {
                    disk.seek(f, p)?;
                    f.write_all(&record)?;
                }
                s.remember(p, bytes.to_vec());
                self.report.imported_bytes += bytes.len() as u64;
            }
        }
        self.report.frames += 1;
        Ok(true)
    }
}

impl Session {
    /// Warm a target range, falling back to ordinary verified reads if no
    /// economical indexed bootstrap is available. Progress counts rounded bytes.
    pub fn prefetch_bootstrap(
        &self,
        range: Range<u64>,
        budget: u64,
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<BootstrapReport> {
        self.authorize(token)?;
        if range.start >= range.end || range.end > self.size {
            return Err(Error::Invalid);
        }
        let first = range.start / G * G;
        let last = (range.end.div_ceil(G) * G).min(self.size);
        let mut transfer = Transfer {
            decode_sample: None,
            budget,
            proof: None,
            parts: None,
            unavailable: false,
            report: Default::default(),
        };
        let mut at = first;
        while at < last {
            let end = ((at / BLOCK + 1) * BLOCK).min(last);
            if !progress(at - first, last - first) {
                return Err(Error::Cancelled);
            }
            self.warm_ranges(
                &[scan::Extent {
                    offset: at,
                    len: end - at,
                    status: 0,
                }],
                token,
                |_, _| true,
                sparse::Delivery::Bootstrap(&mut transfer),
            )?;
            at = end;
        }
        if !progress(last - first, last - first) {
            return Err(Error::Cancelled);
        }
        Ok(transfer.report)
    }
}
