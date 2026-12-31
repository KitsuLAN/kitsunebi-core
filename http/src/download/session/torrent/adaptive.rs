// SPDX-License-Identifier: AGPL-3.0-or-later
//! One adaptive public prefetch. Network reads do not hold the foreground lane.
use super::*;

pub struct AdaptiveSources<'a> {
    pub options: PeerOptions,
    pub peers: Option<Peers<'a>>,
    pub local: Option<&'a Path>,
    /// Logical HTTP content bytes reserved for attempts, including failed requests.
    pub http_budget: u64,
}

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct RouteStats {
    pub attempts: u64,
    pub failures: u64,
    pub verified_bytes: u64,
    pub elapsed_us: u64,
}

#[derive(Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct AdaptiveReport {
    pub peer: PeerReport,
    pub local: RouteStats,
    pub tcp: RouteStats,
    pub http: RouteStats,
    pub http_reserved: u64,
    pub http_body_bytes: u64,
    pub switches: u64,
    pub proof_fallbacks: u64,
}

enum Source {
    Local(fs::File),
    Tcp(Peer),
    Http,
}

// Keep only bounded, per-session hints. No credentials, paths or peer lists on disk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Http,
    Local(blake3::Hash),
    Tcp(SocketAddr),
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct AdaptiveStats {
    pub local: RouteStats,
    pub tcp: RouteStats,
    pub http: RouteStats,
    pub reused_estimates: u64,
    pub peak_in_flight: u64,
    pub joined_reads: u64,
}

#[derive(Default)]
pub(crate) struct History {
    hints: VecDeque<(Key, u64, Instant, bool)>,
    stats: AdaptiveStats,
}

struct Route {
    key: Key,
    cost: u64,
    last: usize,
    retry: usize,
    busy: bool,
}

impl History {
    fn route(&mut self, key: Key) -> Route {
        let mut r = Route {
            key,
            cost: 0,
            last: 0,
            retry: 0,
            busy: false,
        };
        if let Some((_, cost, time, failed)) = self
            .hints
            .iter()
            .find(|h| h.0 == key && h.2.elapsed() < Duration::from_secs(30))
        {
            r.cost = *cost;
            if *failed && time.elapsed() < Duration::from_secs(5) {
                r.retry = 8
            }
            self.stats.reused_estimates += 1;
        }
        r
    }

    fn observe(&mut self, route: &Route, elapsed: u64, bytes: u64) {
        let s = match route.key {
            Key::Http => &mut self.stats.http,
            Key::Tcp(_) => &mut self.stats.tcp,
            Key::Local(_) => &mut self.stats.local,
        };
        s.attempts += 1;
        s.elapsed_us += elapsed;
        s.verified_bytes += bytes;
        s.failures += u64::from(bytes == 0);
        self.hints.retain(|h| h.0 != route.key);
        if self.hints.len() == 32 {
            self.hints.pop_front();
        }
        self.hints
            .push_back((route.key, route.cost, Instant::now(), bytes == 0));
    }
}

struct Claim<'a>(&'a Session, u64);
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().in_flight.remove(&self.1);
        self.0.changed.notify_all();
    }
}

struct Task {
    group: Extent,
    tried: u16,
    http_left: usize,
    error: Option<Error>,
}

struct Finished {
    task: Task,
    route: usize,
    elapsed: u64,
    wire: AdaptiveReport,
    result: Result<()>,
    write_failed: bool,
}

impl Route {
    fn rank(&self, index: usize) -> u64 {
        // Prefer fast local hits even when network sources are unmeasured.
        if matches!(self.key, Key::Local(_)) && self.cost <= 2000 {
            return 0;
        }
        if self.cost == 0 || index.saturating_sub(self.last) >= 32 {
            return 1;
        }
        self.cost.saturating_add(2)
    }
    fn success(&mut self, index: usize, us: u64, len: u64) {
        // Comparable service time per 16 KiB, including request latency.
        let sample = us.max(1).saturating_mul(G) / len;
        self.cost = if self.cost == 0 {
            sample
        } else {
            self.cost.saturating_mul(3).saturating_add(sample) / 4
        };
        self.last = index;
        self.retry = 0;
    }
}

fn recoverable(e: &Error) -> bool {
    matches!(
        e,
        Error::Transport | Error::Integrity | Error::Status(404 | 408 | 429 | 500..=599)
    )
}

type Block = (Vec<u8>, Vec<u8>);

impl Session {
    fn adaptive_http(&self, g: Extent, received: &mut u64) -> Result<Block> {
        let c = self.http()?;
        let range = g.offset..g.offset + g.len;
        let len = record_len(self.size, range.start, range.end);
        let mut read = |r: &mut dyn Read| -> Result<Block> {
            let mut record = Vec::with_capacity(len + 1);
            let result = r.take(len as u64 + 1).read_to_end(&mut record);
            *received += record.len() as u64;
            result.map_err(|_| Error::Transport)?;
            if record.len() != len {
                return Err(Error::Integrity);
            }
            let data = tree::decode(self.root, self.size, range.start, range.end, &record)
                .map_err(|_| Error::Integrity)?;
            Ok((data, record))
        };
        if let Some(pool) = &c.pool {
            let mut block = None;
            pool.fetch(
                &self.path,
                range.clone(),
                crate::MirrorClass::Background,
                true,
                c.recovery,
                |r, cursor, _| {
                    block = Some(read(r)?);
                    *cursor = range.end;
                    Ok(())
                },
            )?;
            block.ok_or(Error::Transport)
        } else {
            let header = format!("bytes={}-{}", range.start, range.end - 1);
            let mut response = c.open_get(&self.path, None, Some(&header))?;
            read(&mut response.body_mut().as_reader())
        }
    }

    fn adaptive_block(
        &self,
        source: &mut Source,
        g: Extent,
        o: PeerOptions,
        proof: Option<&Proof>,
        r: &mut AdaptiveReport,
    ) -> Result<Block> {
        let data = match source {
            Source::Http => {
                return self.adaptive_http(g, &mut r.http_body_bytes);
            }
            Source::Local(f) => {
                let mut data = vec![0; g.len as usize];
                f.seek(SeekFrom::Start(g.offset))?;
                f.read_exact(&mut data)?;
                data
            }
            Source::Tcp(peer) => {
                let transfer = Peer {
                    addr: peer.addr,
                    link: peer.link.take(),
                }
                .request(g, o, self.size);
                r.peer.merge_wire(&transfer.wire);
                *peer = transfer.peer;
                transfer.block.map_err(|_| Error::Transport)?
            }
        };
        let record = self
            .peer_record(proof.ok_or(Error::Integrity)?, g.offset, &data)?
            .ok_or(Error::Integrity)?;
        Ok((data, record))
    }

    /// The caller pins a public HTTP session. No automatic peer discovery or announcement.
    pub fn prefetch_adaptive(
        &self,
        sources: AdaptiveSources<'_>,
        ranges: &[Extent],
        r: &mut AdaptiveReport,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.prefetch_adaptive_parallel(sources, ranges, 1, r, progress)
    }

    pub fn adaptive_stats(&self) -> AdaptiveStats {
        let joined = self.state.lock().unwrap().joined;
        AdaptiveStats {
            joined_reads: joined,
            ..self.history.lock().unwrap().stats
        }
    }

    pub fn prefetch_adaptive_parallel(
        &self,
        sources: AdaptiveSources<'_>,
        ranges: &[Extent],
        parallelism: usize,
        r: &mut AdaptiveReport,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        *r = AdaptiveReport::default();
        if !(1..=8).contains(&parallelism) {
            return Err(Error::Invalid);
        }
        let start = Instant::now();
        let o = sources.options;
        if self.private || self.path != format!("public/{}/verified", blake3::Hash::from(self.root))
        {
            return Err(Error::Invalid);
        }
        let http_attempts = self.http()?.source_stats().len().max(1);
        if sources.peers.is_some() {
            self.validate_peers(o)?
        }
        let groups = self.peer_groups(ranges, &mut r.peer)?;
        let total = r.peer.selected_bytes;
        self.peer_ready(0, total, &mut progress)?;
        let peers = match sources.peers {
            Some(src) => self.candidates(&o, src, &mut r.peer)?,
            None => VecDeque::new(),
        };
        let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
        let mut missing = Vec::new();
        for offset in groups {
            let len = G.min(self.size - offset);
            if self.cached(offset, &mut file)? {
                r.peer.cached_bytes += len
            } else {
                missing.push(Extent {
                    offset,
                    len,
                    status: scan::VERIFIED,
                })
            }
        }
        let mut done = r.peer.cached_bytes;
        let mut inputs = Vec::new();
        if !missing.is_empty() {
            if let Some(path) = sources.local {
                let file = fs::metadata(path)
                    .ok()
                    .filter(|m| m.is_file())
                    .and_then(|_| fs::File::open(path).ok())
                    .filter(|f| f.metadata().is_ok_and(|m| m.is_file()));
                match file {
                    Some(f) => inputs.push((
                        Key::Local(blake3::hash(path.as_os_str().as_encoded_bytes())),
                        Source::Local(f),
                    )),
                    _ => {
                        r.local.failures += 1;
                        r.local.attempts += 1;
                    }
                }
            }
            if o.payload_budget > 0 {
                inputs.extend(
                    peers
                        .into_iter()
                        .map(|p| (Key::Tcp(p.addr), Source::Tcp(p))),
                );
            }
        }
        let proof = if inputs.is_empty() {
            None
        } else {
            self.peer_ready(done, total, &mut progress)?;
            let mut cost = MetadataCost {
                full_bytes: self.outboard_len(),
                ..Default::default()
            };
            let result = self.install_proof(&missing, o.tree_bytes, None, &mut cost);
            r.peer.metadata_bytes += cost.request_bytes + cost.response_bytes;
            r.peer.metadata_requests += cost.requests;
            match result {
                Ok(p) => Some(p),
                Err(e)
                    if sources.http_budget > 0
                        && (recoverable(&e) || matches!(e, Error::Limit)) =>
                {
                    inputs.clear();
                    r.proof_fallbacks += 1;
                    None
                }
                Err(e) => return Err(e),
            }
        };
        if missing.is_empty() {
            return if progress(total, total) {
                Ok(())
            } else {
                Err(Error::Cancelled)
            };
        }
        if sources.http_budget > 0 {
            inputs.push((Key::Http, Source::Http));
        }
        let mut pending: VecDeque<_> = missing
            .into_iter()
            .map(|group| Task {
                group,
                tried: 0,
                http_left: http_attempts,
                error: None,
            })
            .collect();
        let mut routes = Vec::new();
        let mut previous = None;
        let mut active = 0;
        let mut reserved_tcp = 0;
        let mut stop = None;
        let proof = proof.as_ref();
        std::thread::scope(|scope| -> Result<()> {
            use std::sync::mpsc;
            let (send, finished) = mpsc::channel();
            let mut workers = Vec::new();
            // A route owns its socket or file for the call. Only one group per route
            // may be outstanding. The scheduler alone owns budgets and callbacks.
            for (i, (key, mut source)) in inputs.into_iter().enumerate() {
                routes.push(self.history.lock().unwrap().route(key));
                let (tx, rx) = mpsc::sync_channel::<(Task, Claim<'_>)>(1);
                workers.push(tx);
                let send = send.clone();
                std::thread::Builder::new().spawn_scoped(scope, move || {
                    let mut cache = None;
                    while let Ok((task, claim)) = rx.recv() {
                        let mut wire = AdaptiveReport::default();
                        let g = task.group;
                        let begin = Instant::now();
                        let result = self.adaptive_block(&mut source, g, o, proof, &mut wire);
                        let elapsed = begin.elapsed().as_micros() as u64;
                        let mut write_failed = false;
                        let result = result.and_then(|(data, record)| {
                            // A foreground reader may itself be waiting on this claim.
                            // Wait for other slot writers, never for that reader.
                            let mut state = self.state.lock().unwrap();
                            while state.busy {
                                state = self.changed.wait(state).unwrap();
                            }
                            let stored = self
                                .store_verified(&mut state, &mut cache, g.offset, &data, &record);
                            write_failed = stored.is_err();
                            stored
                        });
                        drop(claim);
                        if send
                            .send(Finished {
                                task,
                                route: i,
                                elapsed,
                                wire,
                                result,
                                write_failed,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                })?;
            }
            drop(send);
            let mut index = 0;
            while active != 0 || (!pending.is_empty() && stop.is_none()) {
                while stop.is_none() && active < parallelism && !pending.is_empty() {
                    if !progress(done, total) {
                        stop = Some(Error::Cancelled);
                        break;
                    }
                    let mut task = pending.pop_front().unwrap();
                    let g = task.group;
                    let mut state = self.state.lock().unwrap();
                    if state.paused
                        || state.busy
                        || state.stats.active_reads != 0
                        || state.in_flight.len() >= 8
                        || !state.in_flight.insert(g.offset)
                    {
                        pending.push_front(task);
                        if active != 0 {
                            break;
                        }
                        drop(
                            self.changed
                                .wait_timeout(state, Duration::from_millis(50))
                                .unwrap(),
                        );
                        continue;
                    }
                    drop(state);
                    let claim = Claim(self, g.offset);
                    if self.cached(g.offset, &mut file)? {
                        r.peer.cached_bytes += g.len;
                        done += g.len;
                        continue;
                    }
                    let choice = routes
                        .iter()
                        .enumerate()
                        .filter(|(i, route)| {
                            !route.busy
                                && task.tried & (1 << i) == 0
                                && route.retry != usize::MAX
                                && match route.key {
                                    Key::Http => sources.http_budget - r.http_reserved >= g.len,
                                    Key::Tcp(_) => {
                                        o.payload_budget - r.peer.payload_bytes - reserved_tcp
                                            >= g.len
                                    }
                                    Key::Local(_) => true,
                                }
                        })
                        .min_by_key(|(_, route)| {
                            (route.retry.saturating_sub(index), route.rank(index))
                        });
                    let Some((i, _)) = choice else {
                        if active == 0 {
                            stop = Some(task.error.unwrap_or(Error::Limit))
                        } else {
                            pending.push_front(task)
                        }
                        break;
                    };
                    task.tried |= 1 << i;
                    if previous.replace(i).is_some_and(|p| p != i) {
                        r.switches += 1
                    }
                    let route = &mut routes[i];
                    route.busy = true;
                    match route.key {
                        Key::Http => r.http_reserved += g.len,
                        Key::Tcp(_) => reserved_tcp += g.len,
                        Key::Local(_) => (),
                    }
                    workers[i]
                        .send((task, claim))
                        .map_err(|_| Error::Transport)?;
                    active += 1;
                    let mut history = self.history.lock().unwrap();
                    history.stats.peak_in_flight = history.stats.peak_in_flight.max(active as u64);
                }
                if active == 0 {
                    break;
                }
                let Finished {
                    mut task,
                    route: i,
                    elapsed,
                    wire,
                    result,
                    write_failed,
                } = finished.recv().map_err(|_| Error::Transport)?;
                active -= 1;
                let route = &mut routes[i];
                route.busy = false;
                let g = task.group;
                r.peer.merge_wire(&wire.peer);
                r.http_body_bytes += wire.http_body_bytes;
                let stats = match route.key {
                    Key::Local(_) => &mut r.local,
                    Key::Tcp(_) => {
                        reserved_tcp -= g.len;
                        &mut r.tcp
                    }
                    Key::Http => &mut r.http,
                };
                stats.attempts += 1;
                stats.elapsed_us += elapsed;
                if let Err(e) = result {
                    stats.failures += 1;
                    self.history.lock().unwrap().observe(route, elapsed, 0);
                    if write_failed || (matches!(route.key, Key::Http) && !recoverable(&e)) {
                        stop = Some(e);
                        continue;
                    }
                    match route.key {
                        Key::Tcp(_) => {
                            r.peer.failures += 1;
                            if matches!(e, Error::Integrity) {
                                r.peer.rejected_bytes += g.len
                            }
                            route.retry = usize::MAX;
                        }
                        Key::Local(_) => route.retry = index + 1,
                        Key::Http => {
                            route.retry = index + 8;
                            task.http_left -= 1;
                            if task.http_left > 0 {
                                task.tried &= !(1 << i)
                            }
                        }
                    }
                    task.error = Some(e);
                    pending.push_front(task);
                } else {
                    route.success(index, elapsed, g.len);
                    self.history.lock().unwrap().observe(route, elapsed, g.len);
                    stats.verified_bytes += g.len;
                    if matches!(route.key, Key::Tcp(_)) {
                        if r.peer.accepted_bytes == 0 {
                            r.peer.first_verified_us = start.elapsed().as_micros() as u64
                        }
                        r.peer.accepted_bytes += g.len;
                    }
                    done += g.len;
                    index += 1;
                }
            }
            if let Some(e) = stop {
                return Err(e);
            }
            if !progress(done, total) {
                return Err(Error::Cancelled);
            }
            Ok(())
        })
    }
}
