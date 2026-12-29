// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::selection::delivery::Run;

impl Session {
    pub(crate) fn route_guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.routed.try_lock().map_err(|_| Error::Stale)
    }
    pub(crate) fn route_endpoint(&self) -> Result<&str> {
        Ok(&self.http()?.base)
    }
    pub(crate) fn route_http(&self) -> bool {
        !self.private && matches!(&self.backend,Backend::Http(c) if c.pool.is_none())
    }
    fn route_lane(&self) -> Result<sparse::Lane<'_>> {
        if self.private {
            return Err(Error::Invalid);
        }
        let mut state = self.state.lock().unwrap();
        if state.busy {
            return Err(Error::Stale);
        }
        #[cfg(feature = "bittorrent")]
        if !state.in_flight.is_empty() {
            return Err(Error::Stale);
        }
        state.busy = true;
        Ok(sparse::Lane(self))
    }
    pub(crate) fn route_cached(&self, at: u64) -> Result<Arc<[u8]>> {
        let _lane = self.route_lane()?;
        let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
        if !self.cached(at, &mut file)? {
            return Err(Error::Stale);
        }
        let mut state = self.state.lock().unwrap();
        state.stats.hit_groups += 1;
        state
            .hot
            .iter()
            .find(|(pos, _)| *pos == at)
            .map(|(_, data)| data.clone())
            .ok_or(Error::Stale)
    }
    // A single endpoint and no automatic fallback: every HTTP body must have a reservation.
    pub(crate) fn route_open(&self, runs: &[Run]) -> Result<Box<dyn Read>> {
        if !self.route_http() || runs.is_empty() || runs.len() > 64 {
            return Err(Error::Invalid);
        }
        let c = self.http()?;
        if let [r] = runs {
            let range = format!("bytes={}-{}", r.offset, r.offset + r.len - 1);
            return Ok(Box::new(
                c.open_get(&self.path, None, Some(&range))?
                    .into_body()
                    .into_reader(),
            ));
        }
        let base = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        let mut body = b"KNR1".to_vec();
        body.extend_from_slice(&(runs.len() as u16).to_be_bytes());
        for r in runs {
            body.extend_from_slice(&r.offset.to_be_bytes());
            body.extend_from_slice(&(r.offset + r.len).to_be_bytes());
        }
        let response = c.post_ranges(&format!("{base}/ranges"), None, body)?;
        let code = response.status().as_u16();
        if code != 200 {
            if matches!(code, 404 | 405 | 501) {
                *c.ranges_supported.lock().unwrap() = false
            }
            return Err(Error::Status(code));
        }
        let mut reader = response.into_body().into_reader();
        let mut header = [0; 38];
        self.receive_exact(&mut reader, &mut header)?;
        if header[..4] != *b"KNR1"
            || header[4..36] != self.root
            || header[36..] != (runs.len() as u16).to_be_bytes()
        {
            return Err(Error::Integrity);
        }
        Ok(Box::new(reader))
    }
    pub(crate) fn route_part(
        &self,
        reader: &mut dyn Read,
        r: &Run,
        batch: bool,
        last: bool,
    ) -> Result<Vec<Arc<[u8]>>> {
        let mut reader = reader;
        let mut cursor = r.offset;
        let end = cursor + r.len;
        let len = record_len(self.size, cursor, end) as u64;
        if batch {
            let mut frame = [0; 24];
            self.receive_exact(&mut reader, &mut frame)?;
            if frame[..8] != cursor.to_be_bytes()
                || frame[8..16] != end.to_be_bytes()
                || frame[16..] != len.to_be_bytes()
            {
                return Err(Error::Integrity);
            }
        }
        let _lane = self.route_lane()?;
        let mut file = self.disk.as_ref().map(Disk::open).transpose()?;
        self.receive(
            Read::take(&mut reader, len),
            &mut cursor,
            end,
            &mut file,
            None,
        )?;
        if last && reader.read(&mut [0]).map_err(|_| Error::Transport)? != 0 {
            return Err(Error::Integrity);
        }
        let state = self.state.lock().unwrap();
        (r.offset..end)
            .step_by(G as usize)
            .map(|at| {
                state
                    .hot
                    .iter()
                    .find(|(pos, _)| *pos == at)
                    .map(|(_, data)| data.clone())
                    .ok_or(Error::Stale)
            })
            .collect()
    }
}
impl Session {
    pub(crate) fn route_local(&self, source: &FileSource, at: u64) -> Result<Vec<u8>> {
        let end = (at + G).min(self.size);
        let mut reader = source.open(RangeRequest {
            root: self.root,
            size: self.size,
            range: at..end,
            control: self.control(),
        })?;
        let mut raw = vec![0; record_len(self.size, at, end)];
        reader.read_exact(&mut raw)?;
        tree::decode(self.root, self.size, at, end, &raw).map_err(|_| Error::Integrity)
    }
}
