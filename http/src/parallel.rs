// SPDX-License-Identifier: AGPL-3.0-or-later
//! Один HTTP-поток на узел. Планировщик, файл и вызовы progress остаются у вызывающего.
use super::{Access, Client, Error, Result};
use kitsunebi_core::{
    fetch::{Action, Config, Fetch},
    tree::{GROUP, Piece},
};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    thread,
    time::Instant,
};
use tempfile::NamedTempFile;

const UNIT: u64 = GROUP as u64;

#[derive(Default, Debug)]
pub struct SourceReport {
    pub requests: u64,
    /// Байты тела, прочитанные SDK, включая доказательства и незавершённые ответы.
    pub body_bytes: u64,
    /// Байты на позициях данных в ответе Bao, включая неполные и повреждённые группы.
    pub payload_bytes: u64,
    /// Вклад узла без повторов.
    pub unique_bytes: u64,
    pub shortened: u64,
    pub failed: bool,
}

#[derive(Debug)]
pub struct ParallelReport {
    /// Сначала основной клиент, затем зеркала в переданном порядке.
    pub sources: Vec<SourceReport>,
    /// Проверенные байты, уже полученные с другого источника.
    pub duplicate_bytes: u64,
}

enum Event {
    Data(Piece),
    End(Result<()>),
}

struct Counted<'a, R>(R, &'a AtomicU64);
impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.fetch_add(n as u64, Relaxed);
        Ok(n)
    }
}

#[derive(Default)]
struct Lane {
    until: AtomicU64,
    bytes: AtomicU64,
    payload: AtomicU64,
}

// Из неполного HTTP-ответа учитываем лишь прочитанную часть каждого листа.
// Заголовок размера и 64-байтовые пары дерева не являются повторной загрузкой файла.
fn payload_bytes(size: u64, range: Range<u64>, bytes: u64) -> u64 {
    use kitsunebi_core::tree::{Step, plan};
    let mut left = bytes.saturating_sub(8);
    let mut total = 0;
    for step in plan(size, range.start, range.end).2 {
        match step {
            Step::Parent(_) => left = left.saturating_sub(64),
            Step::Leaf(_, n) => {
                let read = left.min(n as u64);
                left -= read;
                total += read;
            }
        }
        if left == 0 {
            break;
        }
    }
    total
}

impl Lane {
    fn request(
        &self,
        client: &Client,
        root: [u8; 32],
        size: u64,
        range: Range<u64>,
        mut emit: impl FnMut(Piece) -> Result<()>,
    ) -> Result<()> {
        let header = format!("bytes={}-{}", range.start, range.end - 1);
        let path = format!("public/{}/verified", blake3::Hash::from(root));
        let mut response = client.open_get(&path, None, Some(&header))?;
        let input = Counted(response.body_mut().as_reader(), &self.bytes);
        let blob = client.blob(root, size, Access::Public)?;
        // Не засчитывать последнюю группу до проверки конца ответа.
        let mut last = None;
        let result = blob.stream(&range, input, None, |piece| {
            if piece.offset >= self.until.load(Relaxed) {
                return Err(Error::Cancelled);
            }
            let end = piece.offset + piece.data.len() as u64;
            if end == range.end {
                last = Some(piece);
            } else {
                emit(piece)?;
                if end >= self.until.load(Relaxed) {
                    return Err(Error::Cancelled);
                }
            }
            Ok(())
        });
        match result {
            Err(Error::Cancelled) if self.until.load(Relaxed) < range.end => Ok(()),
            Ok(()) => emit(last.ok_or(Error::Integrity)?),
            other => other,
        }
    }
}

impl Client {
    /// Скачать публичный файл с этого узла и до семи явно выбранных зеркал.
    /// Корень и размер должны быть проверены вызывающим. Кеш и паспорта не используются.
    pub fn download_parallel(
        &self,
        mirrors: &[Client],
        root: [u8; 32],
        size: u64,
        destination: &Path,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<ParallelReport> {
        // Ограничиваем карту прогресса восемью МиБ.
        if mirrors.len() > 7 || size > 1 << 40 {
            return Err(Error::Invalid);
        }
        // An explicitly routed primary also owns the route for parallel lanes.
        let routed;
        let mirrors = if self.agent.config().proxy().is_some() || self.negotiating() {
            routed = mirrors
                .iter()
                .map(|m| self.mirror_client(&m.base))
                .collect::<Result<Vec<_>>>()?;
            routed.as_slice()
        } else {
            mirrors
        };
        let clients: Vec<_> = std::iter::once(self).chain(mirrors).collect();
        for (i, c) in clients.iter().enumerate() {
            if clients[..i].iter().any(|other| other.base == c.base) {
                return Err(Error::Invalid);
            }
        }
        if !progress(0, size) {
            return Err(Error::Cancelled);
        }
        let mut file = NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
        let mut fetch = Fetch::new(size, Config::default(), None, 0);
        let mut report = ParallelReport {
            sources: clients.iter().map(|_| SourceReport::default()).collect(),
            duplicate_bytes: 0,
        };
        let lanes: Vec<_> = clients.iter().map(|_| Lane::default()).collect();
        let start = Instant::now();
        let now = || start.elapsed().as_millis() as u64;
        thread::scope(|scope| -> Result<()> {
            let (events, rx) = mpsc::sync_channel::<(u32, Event)>(clients.len() * 2);
            let mut workers: Vec<SyncSender<Range<u64>>> = Vec::new();
            for (idx, client) in clients.iter().enumerate() {
                let id = idx as u32;
                let lane = &lanes[idx];
                let (send, jobs) = mpsc::sync_channel::<Range<u64>>(1);
                workers.push(send);
                let tx = events.clone();
                thread::Builder::new().spawn_scoped(scope, move || {
                    for range in jobs {
                        let before = lane.bytes.load(Relaxed);
                        let outcome = lane.request(client, root, size, range.clone(), |p| {
                            tx.send((id, Event::Data(p))).map_err(|_| Error::Cancelled)
                        });
                        let bytes = lane.bytes.load(Relaxed) - before;
                        lane.payload
                            .fetch_add(payload_bytes(size, range, bytes), Relaxed);
                        let failed = outcome.is_err();
                        if tx.send((id, Event::End(outcome))).is_err() || failed {
                            break;
                        }
                    }
                })?;
                fetch.add_source(id, now());
            }
            drop(events);
            loop {
                for action in fetch.poll() {
                    match action {
                        Action::Request { source, first, end } => {
                            let i = source as usize;
                            let range = first * UNIT..(end * UNIT).min(size);
                            lanes[i].until.store(range.end, Relaxed);
                            report.sources[i].requests += 1;
                            workers[i].send(range).map_err(|_| Error::Transport)?;
                        }
                        Action::Shorten { source, end } => {
                            lanes[source as usize].until.store(end * UNIT, Relaxed);
                            report.sources[source as usize].shortened += 1;
                        }
                        Action::Done => return Ok(()),
                        Action::GiveUp => return Err(Error::Transport),
                    }
                }
                let (id, event) = rx.recv().map_err(|_| Error::Transport)?;
                let stats = &mut report.sources[id as usize];
                match event {
                    Event::Data(piece) => {
                        let before = fetch.verified_bytes();
                        let n = piece.data.len() as u64;
                        fetch.verified(
                            id,
                            piece.offset / UNIT,
                            (piece.offset + n).div_ceil(UNIT),
                            now(),
                        );
                        let done = fetch.verified_bytes();
                        stats.unique_bytes += done - before;
                        report.duplicate_bytes += n - (done - before);
                        if done > before {
                            file.seek(SeekFrom::Start(piece.offset))?;
                            file.write_all(&piece.data)?;
                            if !progress(done, size) {
                                return Err(Error::Cancelled);
                            }
                        }
                    }
                    Event::End(Ok(())) => fetch.finished(id, now()),
                    Event::End(Err(error)) => {
                        stats.failed = true;
                        fetch.remove_source(id, now());
                        if report.sources.iter().all(|s| s.failed) {
                            return Err(error);
                        }
                    }
                }
            }
        })?;
        for (s, lane) in report.sources.iter_mut().zip(lanes) {
            s.body_bytes = lane.bytes.into_inner();
            s.payload_bytes = lane.payload.into_inner();
        }
        file.rewind()?;
        let mut hash = blake3::Hasher::new();
        hash.update_reader(file.as_file_mut())?;
        if hash.finalize().as_bytes() != &root {
            return Err(Error::Integrity);
        }
        file.persist(destination).map_err(|e| Error::Io(e.error))?;
        Ok(report)
    }
}
