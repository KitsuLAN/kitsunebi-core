// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::MirrorClass;
use crate::queue::Sample;
use crate::source::{Checked, Control, FileSource, HttpSource, RangeRequest, RangeSource};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
mod ahead;
mod sizing;
mod tuning;
pub use ahead::ReadaheadStats;
pub use sizing::RangeStats;
mod bootstrap;
#[cfg(feature = "bittorrent")]
mod torrent;
pub use bootstrap::{
    BootstrapReport,
    planner::{InstallCoverage, InstallEstimate, InstallOptions, InstallPlan},
};
#[cfg(feature = "bittorrent")]
pub use torrent::{
    AdaptiveReport, AdaptiveSources, AdaptiveStats, PeerOptions, PeerReport, PeerRoute, Peers,
    RouteStats, UdpAnnounce, UdpReply,
};
mod pairs;
mod sparse;
use super::{
    BLOCK, Blob, Client, Error, NamedTempFile, Range, Read, Result, Seek, SeekFrom, Write, fs, tree,
};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::Instant,
};

mod profile;
pub use profile::{StartupProfile, StartupRange};
mod reuse;
pub mod scan;
pub use reuse::{
    IndexOptions, IndexReport, LocalIndex, LocalSource, ReuseReport, Seed, ShiftOptions,
    ShiftReport,
};
mod import;
pub use import::ImportReport;

const G: u64 = tree::GROUP as u64;
const HOT: usize = 128;
// Size prefix + at most 32 parent pairs for the supported object sizes.
const SLOT: u64 = G + 8 + 32 * 64;

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct SessionStats {
    pub read_bytes: u64,
    pub published_bytes: u64,
    pub response_bytes: u64,
    pub data_bytes: u64,
    pub repeated_bytes: u64,
    pub hit_groups: u64,
    pub queue_ns: u64,
    pub active_reads: u64,
}

enum Backend {
    Http(Client),
    External(Arc<dyn RangeSource>),
}
pub struct Session {
    identity: Arc<()>,
    routed: Mutex<()>,
    backend: Backend,
    epoch: Arc<AtomicU64>,
    timeout_ms: AtomicU32,
    root: [u8; 32],
    size: u64,
    path: String,
    private: bool,
    sources: Vec<reuse::Source>,
    seed_budget: Option<u64>,
    seed_bytes: Option<Mutex<u64>>,
    profile: Mutex<Option<StartupProfile>>,
    disk: Option<Disk>,
    outboard: Mutex<Option<Arc<tree::Outboard>>>,
    pairs: Mutex<Arc<pairs::Pairs>>,
    #[cfg(feature = "bittorrent")]
    history: Mutex<torrent::History>,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    ahead: ahead::Ahead,
    sizing: sizing::Sizing,
    meta_requests: u64,
    meta_sent: u64,
    busy: bool,
    #[cfg(feature = "bittorrent")]
    in_flight: std::collections::BTreeSet<u64>,
    #[cfg(feature = "bittorrent")]
    joined: u64,
    paused: bool,
    // Held only by a startup batch while it owns the background lane.
    reserved: Option<Arc<std::collections::HashSet<u64>>>,
    hot: VecDeque<(u64, Arc<[u8]>)>,
    seen: Vec<u64>,
    stats: SessionStats,
    reuse: ReuseReport,
}

struct Disk {
    path: PathBuf,
    slots: u64,
    // Derived from the ranked profile. No new on-disk index or trusted tags.
    relocated: Mutex<Arc<HashMap<u64, u64>>>,
}

impl Blob<'_> {
    fn disk(&self, disk_bytes: u64) -> Option<Disk> {
        let groups = self.size.div_ceil(G);
        let slots = (disk_bytes / SLOT).min(groups);
        self.client
            .cache
            .as_ref()
            .filter(|_| slots > 0)
            .map(|dir| Disk {
                path: dir.join(format!("{}.groups-v1", self.cache_key.finalize())),
                slots,
                relocated: Default::default(),
            })
    }

    /// One shared handle per object and access context. No retained passport.
    pub fn session(&self, disk_bytes: u64) -> Result<Session> {
        Session::build(
            self.root,
            self.size,
            Backend::Http(self.client.clone()),
            self.path.clone(),
            self.token.is_some(),
            self.disk(disk_bytes),
        )
    }
}
impl Session {
    pub(crate) fn matches_public(&self, root: [u8; 32], size: u64) -> bool {
        !self.private && self.root == root && self.size == size
    }

    /// Cancel active external reads. The next request starts a fresh generation.
    pub fn cancel_source(&self) -> Result<()> {
        if !matches!(self.backend, Backend::External(_)) {
            return Err(Error::Invalid);
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    pub fn set_source_timeout(&self, ms: u32) -> Result<()> {
        if !matches!(self.backend, Backend::External(_)) {
            return Err(Error::Invalid);
        }
        self.timeout_ms.store(ms, Ordering::Release);
        Ok(())
    }
    fn control(&self) -> Control {
        let ms = self.timeout_ms.load(Ordering::Acquire);
        Control {
            deadline: (ms != 0)
                .then(|| Instant::now() + std::time::Duration::from_millis(ms as u64)),
            epoch: self.epoch.clone(),
            start: self.epoch.load(Ordering::Acquire),
        }
    }
    fn http(&self) -> Result<&Client> {
        match &self.backend {
            Backend::Http(c) => Ok(c),
            Backend::External(_) => Err(Error::Invalid),
        }
    }
    /// Public, offline session. The caller supplies the pinned identity independently.
    pub fn from_source(
        root: [u8; 32],
        size: u64,
        source: Arc<dyn RangeSource>,
        cache: Option<(&Path, u64)>,
    ) -> Result<Self> {
        if cache.is_some_and(|(path, _)| path.as_os_str().is_empty()) {
            return Err(Error::Invalid);
        }
        let slots = cache.map_or(0, |(_, n)| n / SLOT).min(size.div_ceil(G));
        let disk = cache.filter(|_| slots > 0).map(|(dir, _)| Disk {
            path: dir.join(format!(
                "{}.groups-v1",
                super::public_cache_key(root, size).finalize()
            )),
            slots,
            relocated: Default::default(),
        });
        Self::build(
            root,
            size,
            Backend::External(source),
            String::new(),
            false,
            disk,
        )
    }
    pub fn from_files(
        root: [u8; 32],
        size: u64,
        data: &Path,
        outboard: Option<&Path>,
        cache: Option<(&Path, u64)>,
    ) -> Result<Self> {
        Self::from_source(
            root,
            size,
            Arc::new(FileSource::new(data, outboard, size)?),
            cache,
        )
    }
    fn build(
        root: [u8; 32],
        size: u64,
        backend: Backend,
        path: String,
        private: bool,
        disk: Option<Disk>,
    ) -> Result<Self> {
        let groups = size.div_ceil(G);
        // Keep the retransmission bitmap bounded to 16 MiB (2 TiB object).
        if groups > 1 << 27 {
            return Err(Error::Limit);
        }
        Ok(Self {
            identity: Arc::new(()),
            routed: Mutex::new(()),
            backend,
            epoch: Arc::default(),
            timeout_ms: AtomicU32::new(0),
            root,
            size,
            path,
            private,
            sources: Vec::new(),
            seed_budget: None,
            seed_bytes: None,
            profile: Mutex::new(None),
            disk,
            outboard: Mutex::new(None),
            pairs: Default::default(),
            #[cfg(feature = "bittorrent")]
            history: Default::default(),
            state: Mutex::new(State {
                seen: vec![0; groups.div_ceil(64) as usize],
                ..State::default()
            }),
            changed: Condvar::new(),
        })
    }
}

// Direct-mapped slots. A collision, partial write or stale record cannot be
// trusted: decode against the requested offset and root on every disk hit.
impl Disk {
    fn open(&self) -> Result<fs::File> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.path)?;
        if file.metadata()?.len() > self.slots * SLOT {
            file.set_len(self.slots * SLOT)?;
        }
        Ok(file)
    }

    fn slot(&self, at: u64) -> u64 {
        at / G % self.slots
    }
    fn seek(&self, file: &mut fs::File, at: u64) -> Result<()> {
        let slot = self
            .relocated
            .lock()
            .unwrap()
            .get(&at)
            .copied()
            .unwrap_or_else(|| self.slot(at));
        file.seek(SeekFrom::Start(slot * SLOT))?;
        Ok(())
    }
}

impl Session {
    pub fn stats(&self) -> SessionStats {
        self.state.lock().unwrap().stats
    }

    pub fn pause(&self, paused: bool) {
        let mut s = self.state.lock().unwrap();
        s.paused = paused;
        if paused {
            s.ahead.reset();
        }
        self.changed.notify_all();
    }

    fn authorize(&self, passport: Option<&str>) -> Result<()> {
        if self.private != passport.is_some() || passport.is_some_and(|p| p.trim().is_empty()) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn read(&self, range: Range<u64>, passport: Option<&str>) -> Result<Vec<u8>> {
        self.read_checked(range, passport, true, None)
    }

    pub(crate) fn read_checked(
        &self,
        range: Range<u64>,
        passport: Option<&str>,
        track: bool,
        expected: Option<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        self.read_measured(range, passport, track, expected, &mut Sample::default())
    }
    pub(crate) fn read_measured(
        &self,
        range: Range<u64>,
        passport: Option<&str>,
        track: bool,
        expected: Option<[u8; 32]>,
        sample: &mut Sample,
    ) -> Result<Vec<u8>> {
        self.authorize(passport)?;
        if range.start > range.end || range.end > self.size || range.end - range.start > BLOCK {
            return Err(Error::Invalid);
        }
        if range.is_empty() && !self.private && self.size != 0 {
            if expected.is_some_and(|hash| blake3::hash(&[]).as_bytes() != &hash) {
                return Err(Error::Integrity);
            }
            return Ok(Vec::new());
        }
        let ticket = if track {
            self.profile
                .lock()
                .unwrap()
                .as_ref()
                .and_then(StartupProfile::ticket)
        } else {
            None
        };
        let mut s = self.state.lock().unwrap();
        s.stats.active_reads += 1;
        let proof_first = self.private
            && self.sources.is_empty()
            && s.ahead.enabled()
            && !range.is_empty()
            && (s.ahead.needs_proof(range.start / G * G)
                || s.hot.iter().any(|(at, _)| *at == range.start / G * G));
        drop(s);
        let result = (|| {
            let force = if proof_first {
                self.check_proof(&self.path, self.root, self.size, passport)?;
                false
            } else {
                self.force_first(passport)?
            };
            self.collect(range.clone(), passport, true, force, sample)
        })();
        let mismatch = result.as_ref().is_ok_and(|bytes| {
            expected.is_some_and(|hash| blake3::hash(bytes).as_bytes() != &hash)
        });
        let mut state = self.state.lock().unwrap();
        state.stats.active_reads -= 1;
        if track && state.ahead.enabled() && !range.is_empty() {
            if result.is_ok() && !mismatch {
                let paused = state.paused;
                let used = state.ahead.observe(&range, paused);
                state.sizing.feedback(used, 0);
            } else {
                state.ahead.reset();
            }
        }
        if let Ok(bytes) = &result {
            state.stats.read_bytes += bytes.len() as u64;
        }
        self.changed.notify_all();
        drop(state);
        let bytes = result?;
        if mismatch {
            return Err(Error::Integrity);
        }
        if !range.is_empty() {
            if let Some(ticket) = ticket {
                ticket.record(self.root, self.size, range);
            }
        }
        Ok(bytes)
    }

    pub fn download(
        &self,
        destination: &Path,
        passport: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.authorize(passport)?;
        if !progress(0, self.size) {
            return Err(Error::Cancelled);
        }
        self.assemble(
            destination,
            passport,
            progress,
            self.force_first(passport)?,
            |_, _| Ok(()),
        )
    }

    fn assemble(
        &self,
        destination: &Path,
        passport: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
        force_first: bool,
        mut prepare: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<()> {
        let mut temp = NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
        let mut hash = blake3::Hasher::new();
        let mut start = 0;
        loop {
            let end = (start + BLOCK).min(self.size);
            prepare(start, end)?;
            let bytes = self.collect(
                start..end,
                passport,
                false,
                start == 0 && force_first,
                &mut Sample::default(),
            )?;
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
        if temp.as_file().metadata()?.len() != self.size || hash.finalize().as_bytes() != &self.root
        {
            return Err(Error::Integrity);
        }
        temp.persist(destination).map_err(|e| Error::Io(e.error))?;
        self.state.lock().unwrap().stats.published_bytes += self.size;
        Ok(())
    }

    // Only one caller drives the network. Readers can consume already verified
    // groups while the rest of that response is still in flight.
    fn collect(
        &self,
        r: Range<u64>,
        token: Option<&str>,
        urgent: bool,
        mut force: bool,
        sample: &mut Sample,
    ) -> Result<Vec<u8>> {
        let mut at = r.start.min(self.size.saturating_sub(1)) / G * G;
        let mut out = Vec::with_capacity((r.end - r.start) as usize);
        let mut fetched_until = 0;
        let mut file = None;
        while at < r.end || force {
            let mut s = self.state.lock().unwrap();
            #[cfg(feature = "bittorrent")]
            let mut joined = false;
            let bytes = loop {
                let allowed = urgent || (!s.paused && s.stats.active_reads == 0);
                if allowed && !force {
                    if let Some((_, data)) = s.hot.iter().find(|(pos, _)| *pos == at) {
                        let data = data.clone();
                        if at >= fetched_until {
                            s.stats.hit_groups += 1;
                        }
                        break data;
                    }
                }
                #[cfg(feature = "bittorrent")]
                let allowed = if s.in_flight.contains(&at) {
                    if urgent && !joined {
                        s.joined += 1;
                        joined = true;
                    }
                    false
                } else {
                    allowed
                };
                if allowed && !s.busy {
                    s.busy = true;
                    let limit = r.end.min(at + s.sizing.limit());
                    // Never let a coalesced HTTP range overlap an adaptive worker.
                    #[cfg(feature = "bittorrent")]
                    let limit = s
                        .in_flight
                        .range(at..)
                        .next()
                        .map_or(limit, |next| limit.min(*next));
                    drop(s);
                    let class = if urgent && !sample.background {
                        MirrorClass::Foreground
                    } else {
                        MirrorClass::Background
                    };
                    let result = self.fill(at..limit, token, force, &mut file, sample, class);
                    s = self.state.lock().unwrap();
                    s.busy = false;
                    self.changed.notify_all();
                    let end = result?;
                    if self.size == 0 || r.is_empty() {
                        return Ok(out);
                    }
                    force = false;
                    fetched_until = end;
                    continue;
                }
                let since = Instant::now();
                s = self.changed.wait(s).unwrap();
                s.stats.queue_ns = s
                    .stats
                    .queue_ns
                    .saturating_add(since.elapsed().as_nanos() as u64);
            };
            drop(s);
            let left = r.start.saturating_sub(at) as usize;
            let right = (r.end - at).min(bytes.len() as u64) as usize;
            out.extend_from_slice(&bytes[left..right]);
            at += G;
        }
        Ok(out)
    }

    fn remember(&self, at: u64, bytes: Vec<u8>) {
        let mut s = self.state.lock().unwrap();
        s.remember(at, bytes.into());
        self.changed.notify_all();
    }

    pub(crate) fn external_backend(&self) -> bool {
        matches!(self.backend, Backend::External(_))
    }

    // Snapshot verified groups only. A failed read can leave a valid prefix
    // in the hot cache. Never issue another request to salvage that prefix.
    pub(crate) fn verified_hot(&self, range: Range<u64>) -> Vec<(u64, Arc<[u8]>)> {
        self.state
            .lock()
            .unwrap()
            .hot
            .iter()
            .filter(|(at, _)| range.contains(at))
            .cloned()
            .collect()
    }

    // Never fall through to the backend on a concurrent eviction.
    pub(crate) fn visit_public_cache(
        &self,
        mut needed: impl FnMut(u64, Option<&[u8]>) -> Result<bool>,
    ) -> Result<()> {
        if self.private {
            return Err(Error::Invalid);
        }
        let hot = self.state.lock().unwrap().hot.clone();
        for (at, data) in hot {
            if needed(at, None)? {
                needed(at, Some(&data))?;
            }
        }
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let mut file = disk.open()?;
        for at in (0..self.size).step_by(G as usize) {
            if needed(at, None)? {
                if let Some(data) = self.disk_group(disk, &mut file, at)? {
                    needed(at, Some(&data))?;
                }
            }
        }
        Ok(())
    }

    fn cached(&self, at: u64, file: &mut Option<fs::File>) -> Result<bool> {
        if self
            .state
            .lock()
            .unwrap()
            .hot
            .iter()
            .any(|(pos, _)| *pos == at)
        {
            return Ok(true);
        }
        self.cached_disk(at, file, true)
    }

    fn cached_disk(&self, at: u64, file: &mut Option<fs::File>, promote: bool) -> Result<bool> {
        let (Some(disk), Some(file)) = (&self.disk, file) else {
            return Ok(false);
        };
        let Some(bytes) = self.disk_group(disk, file, at)? else {
            return Ok(false);
        };
        if promote {
            self.remember(at, bytes);
        }
        Ok(true)
    }

    fn disk_group(&self, disk: &Disk, file: &mut fs::File, at: u64) -> Result<Option<Vec<u8>>> {
        disk.seek(file, at)?;
        let end = (at + G).min(self.size);
        let mut buf = vec![0; record_len(self.size, at, end)];
        match file.read_exact(&mut buf) {
            Ok(()) => Ok(tree::decode(self.root, self.size, at, end, &buf).ok()),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    // Stop at the next cached group. A private operation always starts with
    // a fresh authenticated GET, even for an empty slice or a warm cache.
    fn fill(
        &self,
        requested: Range<u64>,
        token: Option<&str>,
        force: bool,
        file: &mut Option<fs::File>,
        sample: &mut Sample,
        class: MirrorClass,
    ) -> Result<u64> {
        let Range {
            start: at,
            end: limit,
        } = requested;
        let mut end = (at + G).min(self.size);
        if !force {
            if file.is_none() {
                *file = self.disk.as_ref().map(Disk::open).transpose()?;
            }
            let ranges = [scan::Extent {
                offset: at,
                len: (limit.div_ceil(G) * G).min(self.size).min(at + BLOCK) - at,
                status: 0,
            }];
            if self.cached(at, file)? || self.reuse(at, token, file, &ranges)? {
                return Ok(0);
            }
            while end < limit
                && end - at < BLOCK
                && !self.cached(end, file)?
                && !self.reuse(end, token, file, &ranges)?
            {
                end = (end + G).min(self.size);
            }
        }
        sample.measure(end - at, || {
            self.fetch_range(at..end, token, force, false, file, class)
        })?;
        Ok(end)
    }

    fn fetch_range(
        &self,
        range: Range<u64>,
        token: Option<&str>,
        force: bool,
        once: bool,
        file: &mut Option<fs::File>,
        class: MirrorClass,
    ) -> Result<()> {
        let mut at = range.start;
        let end = range.end;
        let timing = {
            let s = self.state.lock().unwrap();
            s.sizing
                .enabled()
                .then(|| (s.sizing.serial, Instant::now()))
        };
        let request = RangeRequest {
            root: self.root,
            size: self.size,
            range: range.clone(),
            control: self.control(),
        };
        let client = match &self.backend {
            Backend::External(source) => {
                if force {
                    *file = self.disk.as_ref().map(Disk::open).transpose()?;
                }
                let control = request.control.clone();
                let reader = Checked(source.open(request)?, control);
                return self.receive(reader, &mut at, end, file, timing);
            }
            Backend::Http(c) => c,
        };
        if let Some(pool) = client.pool.as_ref().filter(|_| {
            !self.private
                && !force
                && token.is_none()
                && self.path == format!("public/{}/verified", blake3::Hash::from(self.root))
        }) {
            return pool.fetch(
                &self.path,
                range,
                class,
                once,
                client.recovery,
                |reader, cursor, sent| {
                    self.receive(
                        reader,
                        cursor,
                        end,
                        file,
                        timing.map(|(serial, _)| (serial, sent)),
                    )
                },
            );
        }
        let source = HttpSource {
            client,
            path: &self.path,
            token,
        };
        let reader = source.open(request)?;
        if force {
            *file = self.disk.as_ref().map(Disk::open).transpose()?;
        }
        self.receive(reader, &mut at, end, file, timing)
    }

    fn read_error(&self, e: std::io::Error) -> Error {
        if matches!(self.backend, Backend::External(_)) {
            return match e.downcast::<Error>() {
                Ok(error) => error,
                Err(e) => Error::Io(e),
            };
        }
        Error::Transport
    }

    fn receive(
        &self,
        mut reader: impl Read,
        cursor: &mut u64,
        end: u64,
        file: &mut Option<fs::File>,
        timing: Option<(u64, Instant)>,
    ) -> Result<()> {
        let start = *cursor;
        let mut decoder = tree::Decoder::new(self.root, self.size, start, end);
        let mut parents = HashMap::new();
        let mut size = [0; 8];
        self.receive_exact(&mut reader, &mut size)?;
        let first = timing.map(|_| Instant::now());
        if self.size == 0 {
            if size != [0; 8] || blake3::hash(&[]).as_bytes() != &self.root {
                return Err(Error::Integrity);
            }
        } else {
            decoder.push(&size).map_err(|_| Error::Integrity)?;
            for step in tree::plan(self.size, start, end).2 {
                match step {
                    tree::Step::Parent(pos) => {
                        let mut pair = [0; 64];
                        self.receive_exact(&mut reader, &mut pair)?;
                        decoder.push(&pair).map_err(|_| Error::Integrity)?;
                        parents.insert(pos, pair);
                    }
                    tree::Step::Leaf(at, n) => {
                        let mut data = vec![0; n];
                        self.receive_exact(&mut reader, &mut data)?;
                        {
                            let mut s = self.state.lock().unwrap();
                            let index = at / G;
                            let bit = 1 << (index % 64);
                            let word = &mut s.seen[(index / 64) as usize];
                            let repeated = *word & bit != 0;
                            *word |= bit;
                            s.stats.data_bytes += n as u64;
                            if repeated {
                                s.stats.repeated_bytes += n as u64;
                            }
                        }
                        let piece = decoder
                            .push(&data)
                            .map_err(|_| Error::Integrity)?
                            .pop()
                            .ok_or(Error::Integrity)?;
                        if piece.offset != at || piece.data.len() != n {
                            return Err(Error::Integrity);
                        }
                        {
                            let mut s = self.state.lock().unwrap();
                            s.ahead.verified(at, n as u64);
                            s.remember(at, piece.data.into());
                            self.changed.notify_all();
                        }
                        if let (Some(disk), Some(file)) = (&self.disk, file.as_mut()) {
                            let mut record = size.to_vec();
                            for part in tree::plan(self.size, at, at + n as u64).2 {
                                match part {
                                    tree::Step::Parent(pos) => record.extend_from_slice(
                                        parents.get(&pos).ok_or(Error::Integrity)?,
                                    ),
                                    tree::Step::Leaf(..) => record.extend_from_slice(&data),
                                }
                            }
                            disk.seek(file, at)?;
                            file.write_all(&record)?;
                        }
                        *cursor = at + n as u64;
                    }
                }
            }
            if !decoder.finished() {
                return Err(Error::Integrity);
            }
        }
        if reader.read(&mut [0]).map_err(|e| self.read_error(e))? != 0 {
            self.state.lock().unwrap().stats.response_bytes += 1;
            return Err(Error::Integrity);
        }
        if let (Some((serial, sent)), Some(first)) = (timing, first) {
            let elapsed = first.elapsed();
            let mut s = self.state.lock().unwrap();
            if s.sizing.serial == serial {
                s.sizing.observe(
                    end - start,
                    first.duration_since(sent).as_micros() as u64,
                    elapsed.as_micros() as u64,
                );
            }
        }
        Ok(())
    }

    fn receive_exact(&self, reader: &mut impl Read, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = reader.read(buf).map_err(|e| self.read_error(e))?;
            if n == 0 {
                return Err(Error::Integrity);
            }
            self.state.lock().unwrap().stats.response_bytes += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

fn record_len(size: u64, at: u64, end: u64) -> usize {
    8 + tree::plan(size, at, end)
        .2
        .iter()
        .map(|step| match step {
            tree::Step::Parent(_) => 64,
            tree::Step::Leaf(_, n) => *n,
        })
        .sum::<usize>()
}

impl State {
    fn remember(&mut self, at: u64, bytes: Arc<[u8]>) {
        self.hot.retain(|(pos, _)| *pos != at);
        if self.hot.len() == HOT {
            let victim = match &self.reserved {
                Some(keep) => match self.hot.iter().position(|(pos, _)| !keep.contains(pos)) {
                    Some(i) => i,
                    None => return, // All hot slots hold selected memory-only groups.
                },
                None => 0,
            };
            if let Some((old, _)) = self.hot.remove(victim) {
                let wasted = self.ahead.evicted(old);
                self.sizing.feedback(0, wasted);
            }
        }
        self.hot.push_back((at, bytes));
    }
}

impl Session {
    /// Apply a locally staged, pinned KND1 object to this target. The caller
    /// controls access to the source and patch files just as with repair().
    pub fn apply_delta(
        &self,
        previous: crate::update::Object,
        patch: crate::update::Object,
        paths: crate::delta::Paths<'_>,
        passport: Option<&str>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.authorize(passport)?;
        if self.private {
            self.check_download_access(passport)?;
        }
        let old = fs::File::open(paths.source)?;
        if old.metadata()?.len() != previous.1 {
            return Err(Error::Stale);
        }
        self.publish_patch(
            previous,
            patch,
            old,
            paths.patch,
            paths.destination,
            progress,
        )
    }

    pub fn apply_bootstrap(
        &self,
        patch: crate::update::Object,
        path: &Path,
        dest: &Path,
        passport: Option<&str>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.authorize(passport)?;
        if self.private {
            self.check_download_access(passport)?;
        }
        self.publish_patch(
            (*blake3::hash(&[]).as_bytes(), 0),
            patch,
            std::io::Cursor::new([]),
            path,
            dest,
            progress,
        )
    }

    /// The local slice is only a candidate. Authenticate reconstructed groups
    /// against the session's pinned full root before admitting them to cache.
    pub fn apply_range_patch(
        &self,
        at: u64,
        source: &[u8],
        patch: crate::update::Object,
        path: &Path,
        budget: u64,
        passport: Option<&str>,
    ) -> Result<ImportReport> {
        self.authorize(passport)?;
        let n = source.len() as u64;
        let end = at.checked_add(n).ok_or(Error::Invalid)?;
        if n > 2_097_152
            || !(84..n).contains(&patch.1)
            || at % G != 0
            || end > self.size
            || (end != self.size && end % G != 0)
        {
            return Err(Error::Invalid);
        }
        if self.private {
            self.check_download_access(passport)?;
        }
        let mut file = fs::File::open(path)?;
        if file.metadata()?.len() != patch.1 {
            return Err(Error::Integrity);
        }
        file.seek(SeekFrom::Start(44))?;
        let mut claimed = [0u8; 32];
        file.read_exact(&mut claimed)?;
        file.rewind()?;
        let mut data = Vec::with_capacity(source.len());
        crate::delta::replay(
            (*blake3::hash(source).as_bytes(), n),
            (claimed, n),
            patch,
            std::io::Cursor::new(source),
            file,
            &mut data,
            |_, _| true,
        )?;
        self.import_selected(at, &data, budget, passport)
    }

    fn publish_patch(
        &self,
        previous: crate::update::Object,
        patch: crate::update::Object,
        old: impl Read + Seek,
        path: &Path,
        dest: &Path,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        let delta = fs::File::open(path)?;
        if delta.metadata()?.len() != patch.1 {
            return Err(Error::Integrity);
        }
        let mut staged = NamedTempFile::new_in(dest.parent().unwrap_or(Path::new(".")))?;
        crate::delta::replay(
            previous,
            (self.root, self.size),
            patch,
            old,
            delta,
            &mut staged,
            progress,
        )?;
        if staged.as_file().metadata()?.len() != self.size {
            return Err(Error::Integrity);
        }
        staged.persist(dest).map_err(|e| Error::Io(e.error))?;
        self.state.lock().unwrap().stats.published_bytes += self.size;
        Ok(())
    }
}

mod routed;

#[cfg(test)]
mod fault_tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn storage_full_during_assembly_preserves_previous_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![37; BLOCK as usize + 731];
        let mut builder = tree::TreeBuilder::new();
        let mut outboard = builder.update(&data);
        let (root, tail) = builder.finish();
        outboard.extend(tail);
        let source = dir.path().join("source");
        let tree = dir.path().join("tree");
        let dest = dir.path().join("installed");
        fs::write(&source, &data).unwrap();
        fs::write(&tree, outboard).unwrap();
        fs::write(&dest, b"previous").unwrap();
        let session =
            Session::from_files(root, data.len() as u64, &source, Some(&tree), None).unwrap();

        // Simulate running out of staging space while preparing the last block.
        let mut written = 0;
        let result = session.assemble(
            &dest,
            None,
            |done, _| {
                written = done;
                true
            },
            false,
            |start, _| {
                if start == BLOCK {
                    return Err(Error::Io(ErrorKind::StorageFull.into()));
                }
                Ok(())
            },
        );
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == ErrorKind::StorageFull));
        assert_eq!(written, BLOCK);
        assert_eq!(fs::read(&dest).unwrap(), b"previous");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
        assert_eq!(session.stats().published_bytes, 0);
        session.download(&dest, None, |_, _| true).unwrap();
        assert_eq!(fs::read(dest).unwrap(), data);
        assert_eq!(session.stats().published_bytes, data.len() as u64);
    }
}
