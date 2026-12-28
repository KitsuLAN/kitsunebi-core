// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_delta::rolling;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ShiftOptions {
    pub disk_bytes: u64,
    pub tree_bytes: u64,
    pub scan_bytes: u64,
    pub index_bytes: u64,
}
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ShiftReport {
    pub scanned_bytes: u64,
    pub candidate_bytes: u64,
    pub shifted_bytes: u64,
    pub metadata_bytes: u64,
    pub requests: u64,
    pub index_bytes: u64,
}

#[derive(Deserialize)]
struct Descriptor {
    blake3: String,
    size: u64,
}
impl Descriptor {
    fn object(&self) -> Result<crate::update::Object> {
        Ok((
            *blake3::Hash::from_hex(&self.blake3)
                .map_err(|_| Error::Integrity)?
                .as_bytes(),
            self.size,
        ))
    }
}
#[derive(Deserialize)]
struct Catalog {
    format: String,
    from: Descriptor,
    to: Descriptor,
    artifacts: Artifacts,
}
#[derive(Deserialize)]
struct Artifacts {
    rolling: Descriptor,
}

impl Blob<'_> {
    /// Scan a local prefix once. Only per-group Bao verification authorizes reuse.
    pub fn session_from_shifted(
        &self,
        path: &Path,
        opts: ShiftOptions,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<(Session, ShiftReport)> {
        let mut session = self.open_seeds(opts.disk_bytes, opts.tree_bytes, &[], true)?;
        let target = (self.root, self.size);
        let mut report = ShiftReport::default();
        if self.size == 0 {
            if self.token.is_some() {
                session.check_download_access(self.token)?;
                report.requests += 1;
            }
            return Ok((session, report));
        }
        let len = rolling::index_size(self.size)?;
        if len > opts.index_bytes {
            return Err(Error::Limit);
        }

        let mut file = fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(Error::Invalid);
        }
        let limit = meta.len().min(opts.scan_bytes);
        if !progress(0, limit) {
            return Err(Error::Cancelled);
        }
        let Some(index) = self.rolling_index(len, &mut report, || progress(0, limit))? else {
            // An older node still supports same-offset candidates.
            session.sources.push(Source::Pinned(Pinned {
                origin: Origin::File {
                    source: 0,
                    target: 0,
                    end: limit.min(self.size),
                },
                file: Mutex::new(file),
            }));
            return Ok((session, report));
        };
        let offsets = rolling::locate(target, &index, &mut file, limit, |done, total| {
            done == 0 && total > 0 || progress(done, total)
        })?;
        report.scanned_bytes = limit;
        for (i, &pos) in offsets.iter().enumerate() {
            if pos == rolling::NONE {
                continue;
            }
            let at = i as u64 * G;
            let n = G.min(self.size - at);
            report.candidate_bytes += n;
            if at != pos {
                report.shifted_bytes += n
            }
        }
        session.sources.push(Source::Pinned(Pinned {
            origin: Origin::Shifted(offsets),
            file: Mutex::new(file),
        }));
        Ok((session, report))
    }

    pub(super) fn rolling_index(
        &self,
        len: u64,
        report: &mut ShiftReport,
        mut progress: impl FnMut() -> bool,
    ) -> Result<Option<Vec<u8>>> {
        let target = (self.root, self.size);
        let base = format!(
            "{}/updates/{}/rolling",
            self.path.strip_suffix("/verified").ok_or(Error::Invalid)?,
            blake3::Hash::from(self.root)
        );
        report.requests += 1;
        let raw = match self.client.get(&base, self.token, None, 4096) {
            Err(Error::Status(404 | 405 | 501)) => {
                return Ok(None);
            }
            r => r?,
        };
        report.metadata_bytes += raw.len() as u64;
        let catalog: Catalog = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        if catalog.format != "kitsunebi-update/1"
            || catalog.from.object()? != target
            || catalog.to.object()? != target
        {
            return Err(Error::Stale);
        }
        let (root, size) = catalog.artifacts.rolling.object()?;
        if size != len {
            return Err(Error::Integrity);
        }
        let route = format!("{base}/{}/verified", blake3::Hash::from(root));
        let mut index = Vec::with_capacity(len as usize);
        for at in (0..len).step_by(BLOCK as usize) {
            if at != 0 && !progress() {
                return Err(Error::Cancelled);
            }
            let end = (at + BLOCK).min(len);
            let wire = record_len(len, at, end) as u64;
            let response = self.client.get(
                &route,
                self.token,
                Some(&format!("bytes={at}-{}", end - 1)),
                wire,
            )?;
            report.requests += 1;
            report.metadata_bytes += response.len() as u64;
            index
                .extend(tree::decode(root, len, at, end, &response).map_err(|_| Error::Integrity)?);
        }
        report.index_bytes = len;
        Ok(Some(index))
    }
}
