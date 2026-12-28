// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local KRS1 keys are only hints. The reuse lane authenticates every candidate.
use super::*;
use crate::Access;
use kitsunebi_delta::rolling;
use std::collections::HashSet;

const MAX_FILES: usize = 65_536;
const MAX_GROUPS: u64 = 4_194_304;
const MAX_DISK: u64 = 68 + 40 * MAX_FILES as u64 + 16 * MAX_GROUPS;

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct IndexOptions {
    pub index_bytes: u64,
    pub scan_bytes: u64,
}
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct IndexReport {
    pub files: u64,
    pub reused_files: u64,
    pub scanned_bytes: u64,
    pub groups: u64,
    pub unique_groups: u64,
    pub index_bytes: u64,
}
type Digest = [u8; 32];
type Key = ([u8; 16], u32);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    key: Key,
    file: u32,
    group: u32,
}
struct Data {
    files: Vec<PathBuf>,
    entries: Vec<Entry>,
}
pub struct LocalIndex {
    scope: Digest,
    data: Arc<Data>,
}
fn scope(client: &Client, access: Access<'_>) -> Result<Digest> {
    let mut h = blake3::Hasher::new_derive_key("kitsunebi-http/local-index/1");
    let mut field = |s: &[u8]| {
        h.update(&(s.len() as u64).to_le_bytes()).update(s);
    };
    field(client.base.as_bytes());
    field(
        client
            .cache
            .as_ref()
            .ok_or(Error::Invalid)?
            .canonicalize()?
            .as_os_str()
            .as_encoded_bytes(),
    );
    match access {
        Access::Public => field(b"public"),
        Access::Private {
            issuer,
            owner,
            namespace,
            scope,
            ..
        } => {
            field(b"private");
            for s in [issuer, owner, namespace, scope] {
                if s.is_empty() {
                    return Err(Error::Invalid);
                }
                field(s.as_bytes());
            }
        }
    }
    Ok(*h.finalize().as_bytes())
}
fn stamp(m: &fs::Metadata) -> Result<Digest> {
    if !m.is_file() {
        return Err(Error::Invalid);
    }
    let mut h = blake3::Hasher::new();
    h.update(&m.len().to_le_bytes());
    let time = m
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?;
    h.update(&time.as_nanos().to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        h.update(&m.dev().to_le_bytes())
            .update(&m.ino().to_le_bytes())
            .update(&m.ctime().to_le_bytes())
            .update(&m.ctime_nsec().to_le_bytes());
    }
    Ok(*h.finalize().as_bytes())
}
fn open(path: &Path) -> Result<fs::File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(Error::Invalid);
    }
    let f = fs::File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(Error::Invalid);
    }
    Ok(f)
}

// A snapshot only supplies signatures for the paths the caller supplies again.
// Corruption invalidates the snapshot, never the source files.
fn records<'a>(bytes: &'a [u8], scope: &Digest) -> Option<HashMap<Digest, &'a [u8]>> {
    if bytes.len() < 68 || &bytes[..4] != b"KLI1" || &bytes[4..36] != scope {
        return None;
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    if blake3::hash(body).as_bytes() != sum {
        return None;
    }
    let mut rest = &body[36..];
    let mut saved = HashMap::new();
    while !rest.is_empty() {
        let id = rest.get(..32)?.try_into().ok()?;
        let n = u64::from_le_bytes(rest.get(32..40)?.try_into().ok()?);
        if n > MAX_GROUPS || saved.len() >= MAX_FILES {
            return None;
        }
        let end = 40 + n as usize * 16;
        if saved.insert(id, rest.get(40..end)?).is_some() {
            return None;
        }
        rest = &rest[end..];
    }
    Some(saved)
}
impl Client {
    /// Replace the cache's local inventory with this explicit set of trusted paths.
    pub fn local_index(
        &self,
        paths: &[&Path],
        opts: IndexOptions,
        access: Access<'_>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<(LocalIndex, IndexReport)> {
        if paths.len() > MAX_FILES || opts.index_bytes < 68 {
            return Err(Error::Limit);
        }
        let dir = self.cache.as_ref().ok_or(Error::Invalid)?;
        fs::create_dir_all(dir)?;
        let scope = scope(self, access)?;
        let dest = dir.join(format!("{}.kli1", blake3::Hash::from(scope)));
        let cap = opts.index_bytes.min(MAX_DISK);
        let mut previous = Vec::new();
        match fs::File::open(&dest) {
            Ok(f) if f.metadata()?.len() <= cap => {
                f.take(cap + 1).read_to_end(&mut previous)?;
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => (),
        }
        let saved = records(&previous, &scope).unwrap_or_default();
        let mut report = IndexReport {
            index_bytes: 68,
            ..Default::default()
        };
        let mut files = Vec::new();
        let mut unique = HashSet::new();
        let mut total = 0;
        for &path in paths {
            if !path.symlink_metadata()?.is_file() {
                return Err(Error::Invalid);
            }
            let path = path.canonicalize()?;
            if !unique.insert(path.clone()) {
                continue;
            }
            let meta = path.metadata()?;
            let fingerprint = stamp(&meta)?;
            let mut id = blake3::Hasher::new();
            id.update(&scope)
                .update(&fingerprint)
                .update(path.as_os_str().as_encoded_bytes());
            let key = *id.finalize().as_bytes();
            let groups = meta.len().div_ceil(G);
            report.groups += groups;
            if report.groups > MAX_GROUPS {
                return Err(Error::Limit);
            }
            report.index_bytes += 40 + groups * 16;
            if report.index_bytes > cap {
                return Err(Error::Limit);
            }
            let hit = saved
                .get(&key)
                .copied()
                .filter(|v| v.len() as u64 == groups * 16);
            if hit.is_some() {
                report.reused_files += 1
            } else {
                total += meta.len()
            }
            files.push((path, key, fingerprint, meta.len(), hit));
        }
        report.files = files.len() as u64;
        if total > opts.scan_bytes {
            return Err(Error::Limit);
        }
        if !progress(0, total) {
            return Err(Error::Cancelled);
        }
        let mut entries = Vec::with_capacity(report.groups as usize);
        let mut paths = Vec::with_capacity(files.len());
        let mut output = Vec::with_capacity(report.index_bytes as usize);
        output.extend_from_slice(b"KLI1");
        output.extend_from_slice(&scope);
        let mut buf = vec![0; G as usize];
        let mut last_progress = 0;
        for (path, key, fingerprint, len, hit) in files {
            output.extend_from_slice(&key);
            output.extend_from_slice(&len.div_ceil(G).to_le_bytes());
            let start = output.len();
            if let Some(signatures) = hit {
                output.extend_from_slice(signatures);
            } else {
                let mut file = open(&path)?;
                for at in (0..len).step_by(G as usize) {
                    let chunk = &mut buf[..G.min(len - at) as usize];
                    file.read_exact(chunk)?;
                    output.extend_from_slice(&rolling::signature(chunk));
                    report.scanned_bytes += chunk.len() as u64;
                    if report.scanned_bytes - last_progress >= BLOCK {
                        last_progress = report.scanned_bytes;
                        if !progress(last_progress, total) {
                            return Err(Error::Cancelled);
                        }
                    }
                }
                if stamp(&file.metadata()?)? != fingerprint {
                    return Err(Error::Stale);
                }
            }
            if stamp(&path.symlink_metadata()?)? != fingerprint {
                return Err(Error::Stale);
            }
            for (i, sig) in output[start..].chunks_exact(16).enumerate() {
                entries.push(Entry {
                    key: (sig.try_into().unwrap(), G.min(len - i as u64 * G) as u32),
                    file: paths.len() as u32,
                    group: i as u32,
                });
            }
            paths.push(path);
        }
        entries.sort_unstable();
        report.unique_groups = entries.chunk_by(|a, b| a.key == b.key).count() as u64;
        if !progress(total, total) {
            return Err(Error::Cancelled);
        }
        let sum = blake3::hash(&output);
        output.extend_from_slice(sum.as_bytes());
        if output != previous {
            let mut tmp = NamedTempFile::new_in(dir)?;
            tmp.write_all(&output)?;
            tmp.as_file().sync_all()?;
            tmp.persist(dest).map_err(|e| Error::Io(e.error))?;
        }
        Ok((
            LocalIndex {
                scope,
                data: Arc::new(Data {
                    files: paths,
                    entries,
                }),
            },
            report,
        ))
    }
}

pub(in crate::download::session) struct Matches {
    data: Arc<Data>,
    keys: Vec<u8>,
}
impl Matches {
    pub(super) fn probes(&self, at: u64, n: u64) -> impl Iterator<Item = Probe<'_>> {
        let start = 44 + (at / G) as usize * 16;
        let key = (self.keys[start..start + 16].try_into().unwrap(), n as u32);
        let entries = &self.data.entries;
        let i = entries.partition_point(|e| e.key < key);
        let first = entries.get(i).filter(|e| e.key == key);
        // Prefer a second installation over another copy in the same file.
        let second = first.and_then(|e| {
            let next = entries.partition_point(|x| (x.key, x.file) <= (key, e.file));
            entries
                .get(next)
                .filter(|x| x.key == key)
                .or_else(|| entries.get(i + 1).filter(|x| x.key == key))
        });
        first
            .into_iter()
            .chain(second)
            .map(|e| Probe::File(&self.data.files[e.file as usize], e.group as u64 * G))
    }
}
pub(super) fn candidate(path: &Path, at: u64, n: u64) -> Candidate {
    let mut buf = vec![0; n as usize];
    let Ok(mut f) = open(path) else {
        return Candidate::Absent;
    };
    if f.seek(SeekFrom::Start(at))
        .and_then(|_| f.read_exact(&mut buf))
        .is_err()
    {
        return Candidate::Invalid;
    }
    Candidate::Bytes(buf)
}

impl Blob<'_> {
    pub fn session_from_index(
        &self,
        index: &LocalIndex,
        disk_bytes: u64,
        tree_bytes: u64,
        index_bytes: u64,
        read_bytes: u64,
    ) -> Result<(Session, ShiftReport)> {
        if scope(self.client, self.access)? != index.scope {
            return Err(Error::Invalid);
        }
        let mut s = self.open_seeds(disk_bytes, tree_bytes, &[], true)?;
        let mut report = ShiftReport::default();
        if self.size == 0 || index.data.entries.is_empty() || read_bytes == 0 {
            if self.token.is_some() {
                s.check_download_access(self.token)?;
                report.requests = 1;
            }
            return Ok((s, report));
        }
        let len = rolling::index_size(self.size)?;
        if len > index_bytes {
            return Err(Error::Limit);
        }
        let Some(keys) = self.rolling_index(len, &mut report, || true)? else {
            return Ok((s, report));
        };
        if &keys[..4] != b"KRS1"
            || keys[4..36] != self.root
            || keys[36..44] != self.size.to_le_bytes()
        {
            return Err(Error::Stale);
        }
        let matches = Matches {
            data: index.data.clone(),
            keys,
        };
        for at in (0..self.size).step_by(G as usize) {
            let n = G.min(self.size - at);
            if let Some(Probe::File(_, pos)) = matches.probes(at, n).next() {
                report.candidate_bytes += n;
                if at != pos {
                    report.shifted_bytes += n
                }
            }
        }
        s.sources.push(Source::Indexed(matches));
        s.seed_bytes = Some(Mutex::new(read_bytes));
        Ok((s, report))
    }
}
