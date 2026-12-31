// SPDX-License-Identifier: AGPL-3.0-or-later
//! One bounded pass over explicitly approved providers of a pinned public object.
use super::{exchange::relay::Relay, *};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Urgent,
    Background,
}

/// Caller classifies the sessions. Local must never perform network I/O.
#[derive(Clone, Copy)]
pub enum Route<'a> {
    Local(&'a Session),
    Lan(&'a Session),
    Http(&'a Session),
    #[cfg(feature = "bittorrent")]
    Peer(&'a Session, &'a crate::PeerRoute),
}
impl<'a> Route<'a> {
    fn session(self) -> &'a Session {
        match self {
            Self::Local(s) | Self::Lan(s) | Self::Http(s) => s,
            #[cfg(feature = "bittorrent")]
            Self::Peer(s, _) => s,
        }
    }
    fn rank(self, priority: Priority) -> u8 {
        match self {
            Self::Local(_) => 0,
            Self::Lan(_) => 1,
            Self::Http(_) => {
                if priority == Priority::Urgent {
                    2
                } else {
                    3
                }
            }
            #[cfg(feature = "bittorrent")]
            Self::Peer(..) => {
                if priority == Priority::Urgent {
                    3
                } else {
                    2
                }
            }
        }
    }
}

pub struct Plan<'a> {
    pub media: &'a [&'a Path],
    pub routes: &'a [Route<'a>],
    pub priority: Priority,
    /// Sum of requested remote payload lengths, including failed attempts.
    pub remote_bytes: u64,
    pub remote_reads: u64,
    /// Opt in to whole-object KNX2 delivery under the relay's separate quota.
    pub relay: Option<&'a Relay<'a>>,
}

#[derive(Default, Debug)]
pub struct Outcome {
    pub cache_bytes: u64,
    pub media_bytes: u64,
    pub local_bytes: u64,
    pub relay_bytes: u64,
    pub lan_bytes: u64,
    pub http_bytes: u64,
    pub peer_bytes: u64,
    pub charged_bytes: u64,
    pub reads: u64,
    pub failed_routes: u64,
    pub last_error: Option<Error>,
    pub missing_bytes: u64,
    pub queued: bool,
}

impl Assembly {
    /// Keep the assembly for the next pass, or call publish after completion.
    pub fn deliver(
        &mut self,
        plan: Plan<'_>,
        progress: impl FnMut(Report) -> bool,
    ) -> Result<Outcome> {
        self.pass(plan, progress, false, |_, _, _| Ok(()))
    }

    /// Public objects only. Cache and local inputs, HTTP (including mirrors),
    /// LAN, peers, KNE1, then KNT1. Newly mounted media can unlock another stripe.
    /// Returns partial coverage under the same budgets as deliver.
    #[cfg(feature = "recovery")]
    pub fn deliver_resilient(
        &mut self,
        plan: Plan<'_>,
        lanes: &[recovery::Source<'_>],
        progress: impl FnMut(Report) -> bool,
    ) -> Result<(Outcome, recovery::Recovery)> {
        if lanes.len() > 4 {
            return Err(Error::Limit);
        }
        let dirs = plan.media;
        let mut repair = recovery::Recovery::default();
        let out = self.pass(plan, progress, true, |assembly, out, progress| {
            if !lanes.is_empty() && assembly.report.missing_bytes != 0 {
                repair = assembly.recover(lanes, &mut *progress)?;
            }
            let before = assembly.report.media_bytes;
            for dir in dirs {
                if assembly.report.missing_bytes == 0 {
                    break;
                }
                match assembly.scan(dir, &mut *progress) {
                    Ok(_) => (),
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        out.failed_routes += 1;
                        out.last_error = Some(Error::Io(e));
                    }
                    Err(e) => return Err(e),
                }
            }
            out.media_bytes = assembly.report.media_bytes - before;
            if out.media_bytes > 0 && !lanes.is_empty() && assembly.report.missing_bytes != 0 {
                let mut next = assembly.recover(lanes, progress)?;
                next.restored_bytes += repair.restored_bytes;
                next.restored_groups += repair.restored_groups;
                next.rejected_candidates += repair.rejected_candidates;
                repair = next;
            }
            repair.missing_bytes = assembly.report.missing_bytes;
            Ok(())
        })?;
        Ok((out, repair))
    }

    fn pass(
        &mut self,
        plan: Plan<'_>,
        mut progress: impl FnMut(Report) -> bool,
        resilient: bool,
        finish: impl FnOnce(&mut Self, &mut Outcome, &mut dyn FnMut(Report) -> bool) -> Result<()>,
    ) -> Result<Outcome> {
        if plan.routes.len() > 64 || plan.media.len() > 64 {
            return Err(Error::Limit);
        }
        for &r in plan.routes {
            if !r.session().matches_public(self.root, self.size)
                || (resilient && matches!(r, Route::Local(s) if !s.external_backend()))
            {
                return Err(Error::Invalid);
            }
            #[cfg(feature = "bittorrent")]
            if let Route::Peer(s, p) = r {
                p.delivery_ranges(s, self.root, self.size)?;
            }
        }
        let mut out = Outcome::default();
        let mut check = |report| {
            if progress(report) {
                Ok(())
            } else {
                Err(Error::Cancelled)
            }
        };
        check(self.report)?;
        if let Some(relay) = plan.relay {
            if let Some(path) =
                relay.lookup(self.root, self.size, || check(self.report).is_err())?
            {
                let mut file = regular(&path)?;
                let mut buf = vec![0; GROUP];
                let mut hash = blake3::Hasher::new();
                // Commit coverage only after checking the exact bytes copied.
                for at in (0..self.size).step_by(GROUP) {
                    check(self.report)?;
                    let part = &mut buf[..G.min(self.size - at) as usize];
                    file.read_exact(part)?;
                    hash.update(part);
                    if !self.present((at / G) as usize) {
                        self.tmp.seek(SeekFrom::Start(at))?;
                        self.tmp.write_all(part)?;
                    }
                }
                if hash.finalize().as_bytes() != &self.root {
                    return Err(Error::Integrity);
                }
                if let Some((j, t)) = &self.packed {
                    for at in (0..self.size).step_by(GROUP) {
                        if !self.present((at / G) as usize) {
                            check(self.report)?;
                            let part = &mut buf[..G.min(self.size - at) as usize];
                            self.tmp.seek(SeekFrom::Start(at))?;
                            self.tmp.read_exact(part)?;
                            j.store(*t, at, part)?;
                        }
                    }
                    self.tmp.as_file().set_len(0)?;
                }
                out.relay_bytes = self.report.missing_bytes;
                self.report.media_bytes += out.relay_bytes;
                self.report.missing_bytes = 0;
                self.seen.fill(u64::MAX);
            }
        }
        let before = self.report.media_bytes;
        for dir in if resilient { &[][..] } else { plan.media } {
            if self.report.missing_bytes == 0 {
                break;
            }
            self.scan(dir, |report| check(report).is_ok())?;
        }
        out.media_bytes = self.report.media_bytes - before;
        let mut routes = plan.routes.to_vec();
        if resilient {
            routes.sort_by_key(|r| match r {
                Route::Local(_) => 0,
                Route::Http(_) => 1,
                Route::Lan(_) => 2,
                #[cfg(feature = "bittorrent")]
                Route::Peer(..) => 3,
            });
        } else {
            routes.sort_by_key(|r| r.rank(plan.priority));
        }
        for (i, r) in routes.iter().enumerate() {
            if self.report.missing_bytes == 0 {
                break;
            }
            if routes[..i]
                .iter()
                .any(|other| std::ptr::eq(other.session(), r.session()))
            {
                continue;
            }
            r.session().visit_public_cache(|at, data| {
                if let Some(bytes) = data {
                    self.store(at, bytes)?;
                    out.cache_bytes += bytes.len() as u64;
                    self.report.session_bytes += bytes.len() as u64;
                } else if at % (64 * G) == 0 {
                    check(self.report)?;
                }
                Ok(!self.present((at / G) as usize))
            })?;
        }
        for r in routes {
            if self.report.missing_bytes == 0 {
                break;
            }
            let session = r.session();
            let remote = !matches!(r, Route::Local(_));
            #[cfg(feature = "bittorrent")]
            if let Route::Peer(_, p) = r {
                let mut read = p.reader();
                for range in p.delivery_ranges(session, self.root, self.size)? {
                    let at = range.start;
                    let len = range.end - at;
                    if out.reads == plan.remote_reads {
                        break;
                    }
                    if self.present((at / G) as usize)
                        || len > plan.remote_bytes - out.charged_bytes
                    {
                        continue;
                    }
                    check(self.report)?;
                    out.reads += 1;
                    out.charged_bytes += len;
                    match read(session, at) {
                        Ok(data) if data.len() as u64 == len => {
                            self.store(at, &data)?;
                            self.report.session_bytes += len;
                            out.peer_bytes += len;
                        }
                        Err(Error::Cancelled) => return Err(Error::Cancelled),
                        failure => {
                            out.last_error = Some(failure.err().unwrap_or(Error::Integrity));
                            out.failed_routes += 1;
                            break;
                        }
                    }
                }
                continue;
            }
            let mut at = 0;
            while at < self.size {
                if remote && out.reads == plan.remote_reads {
                    break;
                }
                let budget = if remote {
                    plan.remote_bytes - out.charged_bytes
                } else {
                    u64::MAX
                };
                if budget < G.min(self.size - at) {
                    at = self.size / G * G;
                    if at == self.size || self.size - at > budget {
                        break;
                    }
                }
                if self.present((at / G) as usize) {
                    at += G;
                    continue;
                }
                check(self.report)?;
                let mut end = at;
                while end < self.size && end - at < 64 * G && !self.present((end / G) as usize) {
                    let next = (end + G).min(self.size);
                    if next - at > budget {
                        break;
                    }
                    end = next;
                }
                let len = end - at;
                if remote {
                    out.reads += 1;
                    out.charged_bytes += len;
                }
                let counter = match r {
                    Route::Local(_) => &mut out.local_bytes,
                    Route::Lan(_) => &mut out.lan_bytes,
                    Route::Http(_) => &mut out.http_bytes,
                    #[cfg(feature = "bittorrent")]
                    Route::Peer(..) => unreachable!(),
                };
                let bytes = match session.read_checked(at..end, None, false, None) {
                    Ok(bytes) if bytes.len() as u64 == len => bytes,
                    Err(Error::Cancelled) => return Err(Error::Cancelled),
                    Err(e @ (Error::Withdrawn(_) | Error::Status(401 | 403))) if resilient => {
                        return Err(e);
                    }
                    failure => {
                        if resilient {
                            for (pos, data) in session.verified_hot(at..end) {
                                check(self.report)?;
                                self.store(pos, &data)?;
                                *counter += data.len() as u64;
                                self.report.session_bytes += data.len() as u64;
                            }
                        }
                        out.last_error = Some(failure.err().unwrap_or(Error::Integrity));
                        out.failed_routes += 1;
                        break;
                    }
                };
                self.store(at, &bytes)?;
                self.report.session_bytes += len;
                *counter += len;
                at = end;
            }
        }
        finish(self, &mut out, &mut |report| check(report).is_ok())?;
        check(self.report)?;
        out.missing_bytes = self.report.missing_bytes;
        if let Some(relay) = plan.relay {
            out.queued = out.missing_bytes != 0;
            relay.request(
                self.root,
                self.size,
                out.queued.then_some(plan.priority == Priority::Urgent),
            )?;
        }
        Ok(out)
    }
}
