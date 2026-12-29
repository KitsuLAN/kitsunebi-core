// SPDX-License-Identifier: AGPL-3.0-or-later
use super::scan::Extent;
use super::*;
const MAX: u64 = 4 * BLOCK;

pub(super) enum Delivery<'a> {
    Normal,
    Bootstrap(&'a mut bootstrap::Transfer),
    Probe(
        &'a mut Vec<(u64, u64)>,
        Option<&'a bootstrap::planner::Placement>,
    ),
    Planned(&'a bootstrap::planner::Step, &'a mut bootstrap::Transfer),
}
impl Session {
    /// Warm only missing groups. A verified prefix survives a truncated stream.
    pub fn prefetch_ranges(
        &self,
        ranges: &[Extent],
        token: Option<&str>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        self.warm_ranges(ranges, token, progress, Delivery::Normal)
    }

    pub(super) fn warm_ranges(
        &self,
        ranges: &[Extent],
        token: Option<&str>,
        mut progress: impl FnMut(u64, u64) -> bool,
        mut delivery: Delivery<'_>,
    ) -> Result<()> {
        self.authorize(token)?;
        if ranges.is_empty() || ranges.len() > 64 {
            return Err(Error::Invalid);
        }
        let mut spans = Vec::new();
        for r in ranges {
            let end = r.offset.checked_add(r.len).ok_or(Error::Invalid)?;
            if r.len == 0 || end > self.size {
                return Err(Error::Invalid);
            }
            spans.push((r.offset / G * G, (end.div_ceil(G) * G).min(self.size)));
        }
        spans.sort_unstable();
        let mut groups = Vec::new();
        for (start, end) in spans {
            let mut at = start;
            while at < end {
                if groups.last().is_none_or(|&prev| at > prev) {
                    groups.push(at);
                }
                if groups.len() as u64 > MAX / G {
                    return Err(Error::Limit);
                }
                at += G;
            }
        }
        if self.private {
            self.check_proof(&self.path, self.root, self.size, token)?;
            for old in &self.sources {
                old.check_access(self, token)?;
            }
        }
        let mut s = self.state.lock().unwrap();
        while s.busy || s.paused || s.stats.active_reads != 0 {
            s = self.changed.wait(s).unwrap();
        }
        let placement = match &delivery {
            Delivery::Probe(_, keep) => *keep,
            Delivery::Planned(step, _) => step.placement.as_deref(),
            _ => None,
        };
        if let (Some(d), Some(layout)) = (&self.disk, placement) {
            *d.relocated.lock().unwrap() = layout.relocated.clone();
        }
        let reserved = placement.map(|p| &p.hot);
        // Planner keeps memory-only and durable extents in separate batches.
        let memory_only = reserved.is_some_and(|keep| keep.contains(&ranges[0].offset));
        s.reserved = reserved.cloned();
        s.busy = true;
        drop(s);
        let release = Lane(self);
        let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut missing = Vec::new();
        for at in groups {
            let present = if reserved.is_some() && !memory_only {
                self.cached_disk(at, &mut file, false)?
            } else {
                self.cached(at, &mut file)?
            };
            if !present {
                missing.push(at);
            }
        }
        if memory_only {
            file = None;
        }
        let groups = missing;
        let wanted: Vec<_> = if self.seed_budget.is_some() {
            groups
                .iter()
                .map(|&at| Extent {
                    offset: at,
                    len: G.min(self.size - at),
                    status: 0,
                })
                .collect()
        } else {
            Vec::new()
        };
        for at in groups {
            if self.reuse(at, token, &mut file, &wanted)? {
                continue;
            }
            let end = (at + G).min(self.size);
            if let Some(last) = runs.last_mut() {
                if last.1 == at {
                    last.1 = end;
                    continue;
                }
            }
            runs.push((at, end));
        }
        if let Delivery::Probe(out, _) = delivery {
            *out = runs;
            return Ok(());
        }
        if runs.is_empty() {
            return Ok(());
        }
        let total = runs.iter().map(|(a, b)| b - a).sum();
        if !progress(0, total) {
            return Err(Error::Cancelled);
        }
        let planned = match &mut delivery {
            Delivery::Planned(step, transfer) => {
                if runs != step.runs {
                    return Err(Error::Stale);
                }
                if let Some(range) = step.frame.clone() {
                    if !transfer.restore(self, &runs, token, &mut file, range)? {
                        return Err(Error::Stale);
                    }
                    return Ok(());
                }
                Some(step.batch)
            }
            _ => None,
        };
        if let Delivery::Bootstrap(transfer) = delivery {
            if transfer.fill(self, &runs, token, &mut file)? {
                return Ok(());
            }
            transfer.report.fallback_bytes += total;
        }
        let mut supported = if matches!(self.backend, Backend::External(_)) {
            false
        } else if let Some(supported) = planned {
            supported
        } else {
            let mut cached = self.http()?.ranges_supported.lock().unwrap();
            if !*cached {
                *cached = match self.http()?.get("features/ranges", None, None, 32) {
                    Ok(bytes) => bytes == b"KNR1",
                    Err(Error::Status(404 | 405 | 501)) => false,
                    Err(e) => return Err(e),
                };
            }
            *cached
        };
        let mut done = 0;
        for batch in runs.chunks(64) {
            if supported {
                let base = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
                let mut req = self
                    .http()?
                    .agent
                    .post(format!("{}/v1/{base}/ranges", self.http()?.base))
                    .header("Content-Type", "application/octet-stream");
                if let Some(t) = token {
                    req = req.header("Authorization", crate::bearer(t)?);
                }
                let mut body = b"KNR1".to_vec();
                body.extend_from_slice(&(batch.len() as u16).to_be_bytes());
                for (a, b) in batch {
                    body.extend_from_slice(&a.to_be_bytes());
                    body.extend_from_slice(&b.to_be_bytes());
                }
                let mut response = req.send(body.as_slice()).map_err(|_| Error::Transport)?;
                if matches!(response.status().as_u16(), 404 | 405 | 501) {
                    *self.http()?.ranges_supported.lock().unwrap() = false;
                    if planned.is_some() {
                        return Err(Error::Stale);
                    }
                    supported = false;
                } else {
                    if response.status() != 200 {
                        return Err(Error::Status(response.status().as_u16()));
                    }
                    let mut reader = response.body_mut().as_reader();
                    let mut header = [0; 38];
                    self.receive_exact(&mut reader, &mut header)?;
                    if header[..4] != *b"KNR1"
                        || header[4..36] != self.root
                        || header[36..] != (batch.len() as u16).to_be_bytes()
                    {
                        return Err(Error::Integrity);
                    }
                    for &(a, b) in batch {
                        let mut frame = [0; 24];
                        self.receive_exact(&mut reader, &mut frame)?;
                        let len = record_len(self.size, a, b) as u64;
                        if frame[..8] != a.to_be_bytes()
                            || frame[8..16] != b.to_be_bytes()
                            || frame[16..] != len.to_be_bytes()
                        {
                            return Err(Error::Integrity);
                        }
                        let mut cursor = a;
                        self.receive(reader.by_ref().take(len), &mut cursor, b, &mut file, None)?;
                        done += b - a;
                        if !progress(done, total) {
                            return Err(Error::Cancelled);
                        }
                    }
                    if reader.read(&mut [0]).map_err(|_| Error::Transport)? != 0 {
                        return Err(Error::Integrity);
                    }
                }
            }
            if !supported {
                for &(a, b) in batch {
                    // A pinned plan already accounts for the proof cost of each run.
                    let mut at = a;
                    while at < b {
                        let end = {
                            let s = self.state.lock().unwrap();
                            if planned.is_some() || !s.sizing.enabled() {
                                b
                            } else {
                                b.min(at + s.sizing.limit())
                            }
                        };
                        self.fetch_range(at..end, token, false, false, &mut file)?;
                        at = end;
                    }
                    done += b - a;
                    if !progress(done, total) {
                        return Err(Error::Cancelled);
                    }
                }
            }
        }
        drop(release);
        Ok(())
    }
}
pub(super) struct Lane<'a>(pub(super) &'a Session);
impl Drop for Lane<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.reserved = None;
        state.busy = false;
        drop(state);
        self.0.changed.notify_all();
    }
}
