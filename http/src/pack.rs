// SPDX-License-Identifier: AGPL-3.0-or-later
//! KNF1. Sorted relative UTF-8 paths, absolute byte ranges and BLAKE3.
use super::{Client, Error, Result};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_FILES: usize = 1_000_000;
const MAX_INDEX: u64 = 128 << 20;
const MAX_FILE: usize = 65536;
const HEADER: u64 = 8;
const RECORD: u64 = 46;
type Hash = [u8; 32];

pub struct PackEntry {
    pub name: String,
    pub offset: u64,
    pub size: u32,
    pub hash: Hash,
}
pub struct FilePack {
    file: File,
    root: Hash,
    size: u64,
    entries: Vec<PackEntry>,
}

#[derive(Default)]
pub struct PackReport {
    pub unique: u64,
    pub present: u64,
    pub uploaded: u64,
    pub uploaded_bytes: u64,
}

fn valid(name: &str) -> bool {
    name.len() <= 4096
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').count() <= 64
        && name.split('/').all(|c| !matches!(c, "" | "." | ".."))
}

fn list(path: &Path, prefix: &str, names: &mut BTreeSet<String>, index: &mut u64) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = format!(
            "{prefix}{}",
            entry.file_name().to_str().ok_or(Error::Invalid)?
        );
        if !valid(&name) {
            return Err(Error::Invalid);
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            list(&entry.path(), &format!("{name}/"), names, index)?;
        } else if kind.is_file() {
            *index += RECORD + 4 + name.len() as u64;
            if *index > MAX_INDEX || names.len() >= MAX_FILES {
                return Err(Error::Limit);
            }
            if !names.insert(name) {
                return Err(Error::Invalid);
            }
        } else {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn digest(file: &mut File) -> Result<Hash> {
    file.rewind()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Ok(*hasher.finalize().as_bytes())
}

fn take<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut out = [0; N];
    r.read_exact(&mut out)?;
    Ok(out)
}

impl FilePack {
    /// Build from a trusted, stable directory. No symlinks or special files.
    /// The new file is published without replacing an existing destination.
    pub fn create(dir: &Path, dst: &Path) -> Result<Hash> {
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(Error::Invalid);
        }
        let mut names = BTreeSet::new();
        let mut index = HEADER + 4;
        list(dir, "", &mut names, &mut index)?;
        let mut tmp = tempfile::NamedTempFile::new_in(
            dst.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        let mut pos = index;
        let mut offsets = HashMap::new();
        let mut header = Vec::with_capacity(index as usize);
        header.extend_from_slice(b"KNF1");
        header.extend_from_slice(&(names.len() as u32).to_be_bytes());
        // Absolute u32 boundaries allow remote name lookup without a linear scan.
        let mut boundary = HEADER + 4 * (names.len() as u64 + 1);
        for name in &names {
            header.extend_from_slice(&(boundary as u32).to_be_bytes());
            boundary += RECORD + name.len() as u64;
        }
        header.extend_from_slice(&(boundary as u32).to_be_bytes());
        debug_assert_eq!(boundary, index);
        tmp.seek(SeekFrom::Start(index))?;
        {
            let mut out = BufWriter::new(&mut tmp);
            let mut data = Vec::new();
            for name in names {
                data.clear();
                let path = dir.join(&name);
                if !fs::symlink_metadata(&path)?.is_file() {
                    return Err(Error::Invalid);
                }
                File::open(path)?
                    .take(MAX_FILE as u64 + 1)
                    .read_to_end(&mut data)?;
                if data.len() > MAX_FILE {
                    return Err(Error::Limit);
                }
                let hash = *blake3::hash(&data).as_bytes();
                let offset = if let Some(&offset) = offsets.get(&hash) {
                    offset
                } else {
                    offsets.insert(hash, pos);
                    out.write_all(&data)?;
                    pos += data.len() as u64;
                    pos - data.len() as u64
                };
                header.extend_from_slice(&(name.len() as u16).to_be_bytes());
                header.extend_from_slice(name.as_bytes());
                header.extend_from_slice(&offset.to_be_bytes());
                header.extend_from_slice(&(data.len() as u32).to_be_bytes());
                header.extend_from_slice(&hash);
            }
            out.flush()?;
        }
        tmp.rewind()?;
        tmp.write_all(&header)?;
        tmp.as_file().sync_all()?;
        let hash = digest(tmp.as_file_mut())?;
        tmp.persist_noclobber(dst).map_err(|e| e.error)?;
        Ok(hash)
    }

    /// The root must come from the producer or another trusted source.
    pub fn open(path: &Path, root: Hash) -> Result<Self> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        if size < HEADER
            || size > MAX_INDEX + MAX_FILES as u64 * MAX_FILE as u64
            || digest(&mut file)? != root
        {
            return Err(Error::Integrity);
        }
        file.rewind()?;
        let mut reader = BufReader::new(&file);
        if &take::<4>(&mut reader)? != b"KNF1" {
            return Err(Error::Integrity);
        }
        let count = u32::from_be_bytes(take(&mut reader)?) as usize;
        if count > MAX_FILES || count as u64 * (RECORD + 5) + HEADER + 4 > size {
            return Err(Error::Limit);
        }
        let mut entries: Vec<PackEntry> = Vec::new();
        let mut pos = HEADER + 4 * (count as u64 + 1);
        let mut boundaries = Vec::with_capacity(count + 1);
        for _ in 0..=count {
            boundaries.push(u32::from_be_bytes(take(&mut reader)?) as u64);
        }
        if boundaries[0] != pos {
            return Err(Error::Integrity);
        }
        for end in boundaries.into_iter().skip(1) {
            let n = u16::from_be_bytes(take(&mut reader)?) as usize;
            pos += RECORD + n as u64;
            if n > 4096 || pos > MAX_INDEX || pos != end {
                return Err(Error::Limit);
            }
            let mut name = vec![0; n];
            reader.read_exact(&mut name)?;
            let name = String::from_utf8(name).map_err(|_| Error::Integrity)?;
            if !valid(&name) || entries.last().is_some_and(|e| e.name >= name) {
                return Err(Error::Integrity);
            }
            let offset = u64::from_be_bytes(take(&mut reader)?);
            let size = u32::from_be_bytes(take(&mut reader)?);
            if size as usize > MAX_FILE {
                return Err(Error::Limit);
            }
            entries.push(PackEntry {
                name,
                offset,
                size,
                hash: take(&mut reader)?,
            });
        }
        let mut seen = HashMap::new();
        for e in &entries {
            let loc = seen.entry(e.hash).or_insert_with(|| {
                let offset = pos;
                pos += u64::from(e.size);
                (offset, e.size)
            });
            if *loc != (e.offset, e.size) {
                return Err(Error::Integrity);
            }
        }
        if pos != size {
            return Err(Error::Integrity);
        }
        Ok(Self {
            file,
            root,
            size,
            entries,
        })
    }

    pub fn entries(&self) -> &[PackEntry] {
        &self.entries
    }

    pub fn read(&mut self, index: usize) -> Result<Vec<u8>> {
        let e = self.entries.get(index).ok_or(Error::Invalid)?;
        self.file.seek(SeekFrom::Start(e.offset))?;
        let mut data = vec![0; e.size as usize];
        self.file.read_exact(&mut data)?;
        if blake3::hash(&data).as_bytes() != &e.hash {
            return Err(Error::Integrity);
        }
        Ok(data)
    }

    /// Upload as a single ordinary CAS object, streaming directly from disk.
    pub fn upload(&mut self, client: &Client, ns: &str, write: &str) -> Result<Hash> {
        self.file.rewind()?;
        client.send_object(
            ns,
            write,
            &self.file,
            self.size,
            self.root,
            Some(std::time::Duration::from_secs(3600)),
        )
    }

    /// Store the original files individually and verify the returned flat manifest root.
    /// Publishing the manifest requires separate authorization.
    pub fn unpack(&mut self, client: &Client, ns: &str, write: &str) -> Result<Hash> {
        if self.size > 16 << 20
            || self.entries.len() > 16384
            || self.entries.iter().any(|e| e.name.len() > 1024)
        {
            return Err(Error::Limit);
        }
        let version = blake3::Hash::from(self.root).to_string();
        #[derive(serde::Serialize)]
        struct Row<'a> {
            blake3: String,
            path: &'a str,
            size: u32,
        }
        #[derive(serde::Serialize)]
        struct Manifest<'a> {
            files: Vec<Row<'a>>,
            format: &'static str,
            name: &'static str,
            version: &'a str,
        }
        let files = self
            .entries
            .iter()
            .map(|e| Row {
                blake3: blake3::Hash::from(e.hash).to_string(),
                path: &e.name,
                size: e.size,
            })
            .collect();
        let raw = serde_json::to_vec(&Manifest {
            files,
            format: "kitsunebi-release/1",
            name: "knf-files",
            version: &version,
        })
        .map_err(|_| Error::Invalid)?;
        if raw.len() > 4 << 20 {
            return Err(Error::Limit);
        }
        let expected = blake3::hash(&raw);
        self.file.rewind()?;
        let response = client
            .agent
            .put(format!(
                "{}/v1/ns/{}/packs/{version}/unpack",
                client.base,
                super::segment(ns)?
            ))
            .header("Authorization", super::bearer(write)?)
            .header("Content-Type", "application/octet-stream")
            .config()
            .timeout_global(Some(std::time::Duration::from_secs(3600)))
            .build()
            .send(&self.file)
            .map_err(|_| Error::Transport)?;
        if response.status() != 201 {
            return Err(Error::Status(response.status().as_u16()));
        }
        let result: serde_json::Value =
            serde_json::from_slice(&Client::body(response, 4096)?).map_err(|_| Error::Integrity)?;
        if result["pack"] != version
            || result["manifest"] != expected.to_string()
            || result["files"] != self.entries.len()
        {
            return Err(Error::Integrity);
        }
        Ok(*expected.as_bytes())
    }

    /// Import individual CAS objects. KNH1 is optional. Re-run to resume.
    pub fn import(
        &mut self,
        client: &Client,
        ns: &str,
        read: Option<&str>,
        write: &str,
        budget: usize,
    ) -> Result<PackReport> {
        if self.entries.iter().any(|e| e.size as usize > budget) {
            return Err(Error::Limit);
        }
        let mut queue = client.upload_queue(ns, write, budget, 10, 4)?;
        let mut check = read;
        let mut report = PackReport::default();
        let mut seen = std::collections::HashSet::new();
        for base in (0..self.entries.len()).step_by(4096) {
            let mut ids = Vec::new();
            let mut hashes = Vec::new();
            for (relative, entry) in self.entries[base..].iter().take(4096).enumerate() {
                let i = base + relative;
                let h = entry.hash;
                if seen.insert(h) {
                    ids.push(i);
                    hashes.push(h);
                }
            }
            if hashes.is_empty() {
                continue;
            }
            report.unique += ids.len() as u64;
            let mut found = vec![false; ids.len()];
            if let Some(token) = check {
                match client.present_batch(ns, token, write, &hashes) {
                    Ok(bits) => found = bits,
                    Err(Error::Status(404 | 405 | 501)) => check = None,
                    Err(e) => return Err(e),
                }
            }
            for (i, present) in ids.into_iter().zip(found) {
                if present {
                    report.present += 1;
                    continue;
                }
                let data = self.read(i)?;
                queue.push(&data)?;
                report.uploaded_bytes += data.len() as u64;
            }
            for row in queue.flush() {
                let item = row.map_err(|e| match *e {
                    Error::Status(s) => Error::Status(s),
                    Error::Integrity => Error::Integrity,
                    Error::Limit => Error::Limit,
                    _ => Error::Transport,
                })?;
                if item.status != 201 {
                    return Err(Error::Status(item.status));
                }
                report.uploaded += 1;
            }
        }
        Ok(report)
    }
}
