// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline transport for explicitly selected, redistributable objects.
//! KNT1 carries a single aligned interval of independent Bao verified records.
//! The caller supplies the trusted object identity separately.
use crate::{
    Error, Result, Session,
    selection::delivery::{Journal, Target},
};
use kitsunebi_core::tree::{self, GROUP, Outboard, TreeBuilder};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub mod delivery;
pub mod exchange;
mod fragments;
#[cfg(feature = "recovery")]
pub mod recovery;

const G: u64 = GROUP as u64;
const MAX_SIZE: u64 = 1 << 40;
const MAX_ENTRIES: usize = 4096;

fn regular(path: &Path) -> Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Invalid);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Invalid);
    }
    Ok(file)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn aligned(size: u64, r: &Range<u64>) -> bool {
    r.start % G == 0
        && r.end <= size
        && (r.end == size || r.end % G == 0)
        && (r.start < r.end || (size == 0 && r.start == 0))
}

/// Index once, then export any number of intervals. The source stays open.
pub struct Exporter {
    file: File,
    tree: Outboard,
    root: [u8; 32],
    size: u64,
}

impl Exporter {
    pub fn open(
        path: &Path,
        metadata_budget: u64,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<Self> {
        let mut file = regular(path)?;
        let size = file.metadata()?.len();
        let cost = tree::outboard_len(size);
        if size > MAX_SIZE || cost > metadata_budget {
            return Err(Error::Limit);
        }
        let mut pairs = Vec::new();
        pairs
            .try_reserve_exact(cost as usize)
            .map_err(|_| Error::Limit)?;
        let mut tree = TreeBuilder::new();
        let mut buffer = vec![0; 256 * 1024];
        let mut at = 0;
        loop {
            if !progress(at, size) {
                return Err(Error::Cancelled);
            }
            if at == size {
                break;
            }
            let n = (size - at).min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..n])?;
            pairs.extend(tree.update(&buffer[..n]));
            at += n as u64;
        }
        let (root, end) = tree.finish();
        pairs.extend(end);
        if file.metadata()?.len() != size {
            return Err(Error::Stale);
        }
        let tree = Outboard::new(root, size, pairs).ok_or(Error::Integrity)?;
        Ok(Self {
            file,
            tree,
            root,
            size,
        })
    }

    pub fn identity(&self) -> ([u8; 32], u64) {
        (self.root, self.size)
    }

    /// Never overwrite another pack. Boundaries are exact and must be group-aligned.
    pub fn write(
        &mut self,
        path: &Path,
        range: Range<u64>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<u64> {
        if !aligned(self.size, &range) {
            return Err(Error::Invalid);
        }
        let mut tmp = NamedTempFile::new_in(parent(path))?;
        let mut out = BufWriter::new(tmp.as_file_mut());
        self.encode(&mut out, range, &mut progress)?;
        out.flush()?;
        drop(out);
        tmp.as_file().sync_all()?;
        let len = tmp.as_file().metadata()?.len();
        tmp.persist_noclobber(path)
            .map_err(|e| Error::Io(e.error))?;
        Ok(len)
    }
    fn encode(
        &mut self,
        mut out: impl Write,
        range: Range<u64>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        out.write_all(b"KNT1")?;
        out.write_all(&self.root)?;
        for n in [self.size, range.start, range.end] {
            out.write_all(&n.to_le_bytes())?;
        }
        self.file.seek(SeekFrom::Start(range.start))?;
        let mut buf = vec![0; GROUP];
        let mut at = range.start;
        loop {
            if !progress(at - range.start, range.end - range.start) {
                return Err(Error::Cancelled);
            }
            if at == range.end {
                break;
            }
            let n = (range.end - at).min(G) as usize;
            self.file.read_exact(&mut buf[..n])?;
            let record = self
                .tree
                .verified_record(at, &buf[..n])
                .ok_or(Error::Stale)?;
            out.write_all(&record)?;
            at += n as u64;
        }
        Ok(())
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Report {
    pub media_bytes: u64,
    pub session_bytes: u64,
    pub missing_bytes: u64,
    pub duplicate_bytes: u64,
    pub corrupt_groups: u64,
    pub skipped_files: u64,
}

/// In-process assembly. Remove a volume after scan returns and insert the next.
/// Dropping the assembly discards the staging file and leaves the target intact.
pub struct Assembly {
    root: [u8; 32],
    size: u64,
    target: PathBuf,
    tmp: NamedTempFile,
    packed: Option<(Journal, Target)>,
    proofs: Option<fragments::Proofs>,
    seen: Vec<u64>,
    report: Report,
}

impl Assembly {
    pub fn new(target: &Path, root: [u8; 32], size: u64) -> Result<Self> {
        if size > MAX_SIZE {
            return Err(Error::Limit);
        }
        if size == 0 && root != *blake3::hash(&[]).as_bytes() {
            return Err(Error::Integrity);
        }
        let target = std::path::absolute(target)?;
        let tmp = NamedTempFile::new_in(parent(&target))?;
        Ok(Self {
            root,
            size,
            target,
            tmp,
            packed: None,
            proofs: None,
            seen: vec![0; size.div_ceil(64 * G) as usize],
            report: Report {
                missing_bytes: size,
                ..Default::default()
            },
        })
    }
    /// Take exclusive ownership of an open_packed journal. Reauthenticate every slot.
    pub fn resume(
        dest: &Path,
        t: Target,
        journal: Journal,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<Self> {
        let mut a = Self::new(dest, t.root, t.size)?;
        journal.portable_target(&a.target)?;
        journal.packed_visit(t, |at, data| {
            if !progress(at, t.size) {
                return Err(Error::Cancelled);
            }
            if let Some(b) = data {
                a.mark(at, b.len());
            }
            Ok(())
        })?;
        a.packed = Some((journal, t));
        Ok(a)
    }

    /// Flush completed KNJ1 writes before disconnecting a volume.
    pub fn checkpoint(&self) -> Result<()> {
        if let Some(p) = &self.proofs {
            p.file.sync_all()?;
        }
        self.packed.as_ref().ok_or(Error::Invalid)?.0.sync_packed()
    }

    pub fn report(&self) -> Report {
        self.report
    }

    fn present(&self, group: usize) -> bool {
        self.seen[group / 64] & (1u64 << (group % 64)) != 0
    }

    fn store(&mut self, at: u64, data: &[u8]) -> Result<()> {
        if let Some((j, t)) = &self.packed {
            for (i, b) in data.chunks(GROUP).enumerate() {
                j.store(*t, at + i as u64 * G, b)?;
            }
        } else {
            self.tmp.seek(SeekFrom::Start(at))?;
            self.tmp.write_all(data)?;
        }
        self.mark(at, data.len());
        Ok(())
    }

    fn mark(&mut self, at: u64, len: usize) {
        let start = (at / G) as usize;
        for group in start..start + len.div_ceil(GROUP) {
            self.seen[group / 64] |= 1u64 << (group % 64);
        }
        self.report.missing_bytes -= len as u64;
    }

    /// Only immediate regular *.knt files in an operator-selected directory.
    /// No path, URL, credentials or allocation size is taken from a package.
    pub fn scan(&mut self, dir: &Path, mut progress: impl FnMut(Report) -> bool) -> Result<Report> {
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(Error::Invalid);
        }
        for (i, entry) in fs::read_dir(dir)?.enumerate() {
            if self.report.missing_bytes == 0 {
                break;
            }
            if i >= MAX_ENTRIES {
                return Err(Error::Limit);
            }
            if !progress(self.report) {
                return Err(Error::Cancelled);
            }
            let path = entry?.path();
            if path.extension().is_none_or(|x| x != "knt") {
                continue;
            }
            let Ok(file) = regular(&path) else {
                self.report.skipped_files += 1;
                continue;
            };
            let mut reader = BufReader::new(file);
            self.ingest(&mut reader, &mut progress)?;
        }
        Ok(self.report)
    }

    fn ingest(
        &mut self,
        reader: &mut impl Read,
        mut progress: impl FnMut(Report) -> bool,
    ) -> Result<()> {
        let mut header = [0; 60];
        if reader.read_exact(&mut header).is_err()
            || &header[..4] != b"KNT1"
            || header[4..36] != self.root
            || header[36..44] != self.size.to_le_bytes()
        {
            self.report.skipped_files += 1;
            return Ok(());
        }
        let start = u64::from_le_bytes(header[44..52].try_into().unwrap());
        let end = u64::from_le_bytes(header[52..60].try_into().unwrap());
        if !aligned(self.size, &(start..end)) {
            self.report.skipped_files += 1;
            return Ok(());
        }
        let first = (start / G) as usize;
        let last = end.div_ceil(G) as usize;
        // Do not stream an already covered pack on a later scan.
        if self.proofs.is_none() && (first..last).all(|group| self.present(group)) {
            self.report.duplicate_bytes = self.report.duplicate_bytes.saturating_add(end - start);
            return Ok(());
        }
        let mut buf = Vec::new();
        for at in (start..end).step_by(GROUP) {
            if !progress(self.report) {
                return Err(Error::Cancelled);
            }
            let next = (at + G).min(self.size);
            let len = 8 + tree::plan(self.size, at, next)
                .2
                .iter()
                .map(|s| match s {
                    tree::Step::Parent(_) => 64,
                    tree::Step::Leaf(_, n) => *n,
                })
                .sum::<usize>();
            buf.resize(len, 0);
            if reader.read_exact(&mut buf).is_err() {
                self.report.skipped_files += 1;
                break;
            }
            if self.proofs.is_none() && self.present((at / G) as usize) {
                self.report.duplicate_bytes = self.report.duplicate_bytes.saturating_add(next - at);
                continue;
            }
            match tree::decode(self.root, self.size, at, next, &buf) {
                Ok(bytes) if bytes.len() as u64 == next - at => {
                    self.remember_proof(at, &buf)?;
                    if self.present((at / G) as usize) {
                        self.report.duplicate_bytes =
                            self.report.duplicate_bytes.saturating_add(next - at);
                    } else {
                        self.store(at, &bytes)?;
                        self.report.media_bytes += next - at;
                    }
                }
                _ => self.report.corrupt_groups += 1,
            }
        }
        Ok(())
    }

    /// Explicit public fallback. Only request consecutive, still missing groups.
    pub fn fill(
        &mut self,
        session: &Session,
        mut progress: impl FnMut(Report) -> bool,
    ) -> Result<Report> {
        if !session.matches_public(self.root, self.size) {
            return Err(Error::Invalid);
        }
        let mut i = 0;
        while i < self.size.div_ceil(G) as usize {
            if self.present(i) {
                i += 1;
                continue;
            }
            if !progress(self.report) {
                return Err(Error::Cancelled);
            }
            let start = i;
            while i < self.size.div_ceil(G) as usize && !self.present(i) && i - start < 64 {
                i += 1;
            }
            let at = start as u64 * G;
            let end = (i as u64 * G).min(self.size);
            let bytes = session.read(at..end, None)?;
            if bytes.len() as u64 != end - at {
                return Err(Error::Integrity);
            }
            self.store(at, &bytes)?;
            self.report.session_bytes += end - at;
        }
        Ok(self.report)
    }

    /// Verify all staged data before atomic replacement.
    pub fn publish(mut self, mut progress: impl FnMut(u64, u64) -> bool) -> Result<Report> {
        if self.report.missing_bytes != 0 {
            return Err(Error::Stale);
        }
        let mut hash = blake3::Hasher::new();
        if let Some((j, t)) = &self.packed {
            self.checkpoint()?;
            self.tmp.rewind()?;
            j.packed_visit(*t, |at, data| {
                if !progress(at, t.size) {
                    return Err(Error::Cancelled);
                }
                let bytes = data.ok_or(Error::Integrity)?;
                self.tmp.write_all(bytes)?;
                hash.update(bytes);
                Ok(())
            })?;
            if !progress(t.size, t.size) {
                return Err(Error::Cancelled);
            }
        } else {
            self.tmp.rewind()?;
            let mut buf = vec![0; 256 * 1024];
            let mut at = 0;
            loop {
                if !progress(at, self.size) {
                    return Err(Error::Cancelled);
                }
                if at == self.size {
                    break;
                }
                let n = (self.size - at).min(buf.len() as u64) as usize;
                self.tmp.read_exact(&mut buf[..n])?;
                hash.update(&buf[..n]);
                at += n as u64;
            }
        }
        if hash.finalize().as_bytes() != &self.root
            || self.tmp.as_file().metadata()?.len() != self.size
        {
            return Err(Error::Integrity);
        }
        self.tmp.as_file().sync_all()?;
        self.tmp
            .persist(self.target)
            .map_err(|e| Error::Io(e.error))?;
        Ok(self.report)
    }
}

#[cfg(doctest)]
#[doc = include_str!("../AUTONOMOUS.md")]
pub struct DeliveryExamples;
