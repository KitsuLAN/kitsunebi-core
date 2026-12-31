// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Client, Error, Result, segment};
use kitsunebi_core::{release::File, tree};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
};
use tempfile::NamedTempFile;

const BLOCK: u64 = 1024 * 1024;
// Допуск на округление до групп Bao и пары дерева.
const LIMIT: u64 = BLOCK + 64 * 1024;

/// Размер одного запроса и единица возобновления из кеша.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadBlock {
    MiB1,
    MiB4,
}

#[derive(Clone, Copy)]
pub enum Access<'a> {
    Public,
    /// Идентификаторы задаёт приложение. Паспорт отправляется только узлу.
    Private {
        issuer: &'a str,
        owner: &'a str,
        namespace: &'a str,
        scope: &'a str,
        passport: &'a str,
    },
}

pub struct Blob<'a> {
    client: &'a Client,
    root: [u8; 32],
    size: u64,
    path: String,
    access: Access<'a>,
    token: Option<&'a str>,
    cache_key: blake3::Hasher,
}

// Preserve the original HTTP disk identity for all pinned public sources.
// Private access appends its own origin and authorization scope below.
fn public_cache_key(root: [u8; 32], size: u64) -> blake3::Hasher {
    let mut key = blake3::Hasher::new();
    key.update(b"kitsunebi-http/1")
        .update(&root)
        .update(&size.to_le_bytes());
    key
}

impl Client {
    pub fn file(&self, file: &File) -> Result<Blob<'_>> {
        self.blob(file.blake3, file.size, Access::Public)
    }

    /// Корень и размер должны поступить из доверенного источника.
    pub fn blob<'a>(&'a self, root: [u8; 32], size: u64, access: Access<'a>) -> Result<Blob<'a>> {
        if size > i64::MAX as u64 {
            return Err(Error::Invalid);
        }
        let hex = blake3::Hash::from(root);
        let mut key = public_cache_key(root, size);
        let (path, token) = match access {
            Access::Public => (format!("public/{hex}/verified"), None),
            Access::Private {
                issuer,
                owner,
                namespace,
                scope,
                passport,
            } => {
                if passport.trim().is_empty() {
                    return Err(Error::Invalid);
                }
                for field in [&self.base[..], issuer, owner, namespace, scope] {
                    if field.trim().is_empty() {
                        return Err(Error::Invalid);
                    }
                    key.update(&(field.len() as u64).to_le_bytes())
                        .update(field.as_bytes());
                }
                (
                    format!("ns/{}/blob/{hex}/verified", segment(namespace)?),
                    Some(passport),
                )
            }
        };
        Ok(Blob {
            client: self,
            root,
            size,
            path,
            access,
            token,
            cache_key: key,
        })
    }
}

impl Blob<'_> {
    /// До 1 МиБ за вызов. Возвращает ровно запрошенные байты.
    pub fn read(&self, range: Range<u64>) -> Result<Vec<u8>> {
        if range.start > range.end || range.end > self.size || range.end - range.start > BLOCK {
            return Err(Error::Invalid);
        }
        if range.is_empty() && self.size != 0 {
            return Ok(Vec::new());
        }
        self.block(range, true)
    }

    /// Возобновление из проверенных блоков. false из progress отменяет
    /// загрузку до замены целевого файла. Путь задаёт приложение.
    pub fn download(
        &self,
        destination: &Path,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        if !progress(0, self.size) {
            return Err(Error::Cancelled);
        }
        let mut temp = NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
        let mut hash = blake3::Hasher::new();
        let mut start = 0;
        loop {
            let end = (start + BLOCK).min(self.size);
            let bytes = self.block(start..end, start == 0)?;
            temp.write_all(&bytes)?;
            hash.update(&bytes);
            if !progress(end, self.size) {
                return Err(Error::Cancelled);
            }
            if end == self.size {
                break;
            }
            start = end;
        }
        if hash.finalize().as_bytes() != &self.root {
            return Err(Error::Integrity);
        }
        temp.persist(destination).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }

    fn cache(&self, first: bool) -> Option<&Path> {
        // Каждая закрытая операция начинается с проверки доступа на узле.
        self.client
            .cache
            .as_deref()
            .filter(|_| !(first && self.token.is_some()))
    }

    fn entry(&self, dir: &Path, r: &Range<u64>) -> std::path::PathBuf {
        let mut key = self.cache_key.clone();
        let digest = key
            .update(&r.start.to_le_bytes())
            .update(&r.end.to_le_bytes())
            .finalize();
        dir.join(digest.to_string())
    }

    /// Проверка и запись по мере поступления групп Bao. Кешируются только
    /// целые ответы. Отмена сохраняет прежний файл назначения.
    pub fn download_streaming(
        &self,
        destination: &Path,
        block: DownloadBlock,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        if self.size == 0 {
            return self.download(destination, progress);
        }
        let length = match block {
            DownloadBlock::MiB1 => BLOCK,
            DownloadBlock::MiB4 => 4 * BLOCK,
        };
        if !progress(0, self.size) {
            return Err(Error::Cancelled);
        }
        let mut temp = NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
        let mut hash = blake3::Hasher::new();
        let mut reported = 0;
        let mut start = 0;
        while start < self.size {
            let end = (start + length).min(self.size);
            let range = start..end;
            let cache = self.cache(start == 0);
            let entry = cache.map(|dir| self.entry(dir, &range));
            let mut consume =
                |piece: tree::Piece, temp: &mut NamedTempFile, hash: &mut blake3::Hasher| {
                    temp.write_all(&piece.data)?;
                    hash.update(&piece.data);
                    let done = piece.offset + piece.data.len() as u64;
                    if done < end && done > reported {
                        reported = done;
                        if !progress(done, self.size) {
                            return Err(Error::Cancelled);
                        }
                    }
                    Ok(())
                };
            let hit = if let Some(path) = &entry {
                match fs::File::open(path) {
                    Ok(file) => {
                        let checkpoint = hash.clone();
                        match self.stream(&range, file, None, |p| consume(p, &mut temp, &mut hash))
                        {
                            Ok(()) => true,
                            Err(Error::Integrity) => {
                                // Повреждённый блок мог начаться с проверенных групп.
                                temp.seek(SeekFrom::Start(start))?;
                                hash = checkpoint;
                                false
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(e.into()),
                }
            } else {
                false
            };
            if !hit {
                let header = format!("bytes={start}-{}", end - 1);
                let mut response = self
                    .client
                    .open_get(&self.path, self.token, Some(&header))?;
                let mut saved = if let Some(dir) = cache {
                    fs::create_dir_all(dir)?;
                    Some(NamedTempFile::new_in(dir)?)
                } else {
                    None
                };
                self.stream(
                    &range,
                    response.body_mut().as_reader(),
                    saved.as_mut(),
                    |p| consume(p, &mut temp, &mut hash),
                )?;
                if let (Some(tmp), Some(path)) = (saved, entry) {
                    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
                }
            }
            if !progress(end, self.size) {
                return Err(Error::Cancelled);
            }
            start = end;
        }
        if hash.finalize().as_bytes() != &self.root {
            return Err(Error::Integrity);
        }
        temp.persist(destination).map_err(|e| Error::Io(e.error))?;
        Ok(())
    }

    pub(super) fn stream(
        &self,
        range: &Range<u64>,
        mut input: impl Read,
        mut cache: Option<&mut NamedTempFile>,
        mut accept: impl FnMut(tree::Piece) -> Result<()>,
    ) -> Result<()> {
        let mut decoder = tree::Decoder::new(self.root, self.size, range.start, range.end);
        let mut next = range.start;
        let mut buf = [0; 65536];
        loop {
            let n = input.read(&mut buf).map_err(|_| Error::Transport)?;
            if n == 0 {
                break;
            }
            let pieces = decoder.push(&buf[..n]).map_err(|_| Error::Integrity)?;
            if let Some(tmp) = &mut cache {
                tmp.write_all(&buf[..n])?;
            }
            for piece in pieces {
                if piece.offset != next {
                    return Err(Error::Integrity);
                }
                next += piece.data.len() as u64;
                accept(piece)?;
            }
        }
        if !decoder.finished() || next != range.end {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn decode(&self, r: &Range<u64>, body: &[u8]) -> Result<Vec<u8>> {
        if self.size == 0 {
            return if body == [0; 8] && blake3::hash(&[]).as_bytes() == &self.root {
                Ok(Vec::new())
            } else {
                Err(Error::Integrity)
            };
        }
        let bytes = tree::decode(self.root, self.size, r.start, r.end, body)
            .map_err(|_| Error::Integrity)?;
        let offset = (r.start % tree::GROUP as u64) as usize;
        if offset == 0 && bytes.len() as u64 == r.end - r.start {
            return Ok(bytes);
        }
        bytes
            .get(offset..offset + (r.end - r.start) as usize)
            .map(|slice| slice.to_vec())
            .ok_or(Error::Integrity)
    }

    fn block(&self, r: Range<u64>, first: bool) -> Result<Vec<u8>> {
        let cache = self.cache(first);
        let entry = cache.map(|dir| self.entry(dir, &r));
        if let Some(path) = &entry {
            match fs::File::open(path) {
                Ok(file) => {
                    let mut data = Vec::new();
                    file.take(LIMIT + 1).read_to_end(&mut data)?;
                    if let Ok(bytes) = self.decode(&r, &data) {
                        return Ok(bytes);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        let header = (!r.is_empty()).then(|| format!("bytes={}-{}", r.start, r.end - 1));
        let body = self
            .client
            .get(&self.path, self.token, header.as_deref(), LIMIT)?;
        let bytes = self.decode(&r, &body)?;
        if let (Some(dir), Some(path)) = (cache, entry) {
            fs::create_dir_all(dir)?;
            let mut tmp = NamedTempFile::new_in(dir)?;
            tmp.write_all(&body)?;
            tmp.persist(path).map_err(|e| Error::Io(e.error))?;
        }
        Ok(bytes)
    }
}
mod session;
pub use session::scan;
#[cfg(feature = "bittorrent")]
pub use session::{
    AdaptiveReport, AdaptiveSources, AdaptiveStats, PeerOptions, PeerReport, PeerRoute, Peers,
    RouteStats, UdpAnnounce, UdpReply,
};
pub use session::{
    BootstrapReport, ImportReport, IndexOptions, IndexReport, InstallCoverage, InstallEstimate,
    InstallOptions, InstallPlan, LocalIndex, LocalSource, RangeStats, ReadaheadStats, ReuseReport,
    Seed, Session, SessionStats, ShiftOptions, ShiftReport, StartupProfile, StartupRange,
};

mod catalog;
pub use catalog::{Artifact, Catalog};
