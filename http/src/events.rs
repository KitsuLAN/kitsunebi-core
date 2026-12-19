// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{
    Client, Error, Result, Snapshot, bearer,
    snapshots::{MAX, path},
};
use std::{
    io::{BufRead, BufReader, Read},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotEvent {
    pub reset: bool,
    /// None only for a reset to an empty branch.
    pub snapshot: Option<Snapshot>,
}
impl SnapshotEvent {
    pub fn revision(&self) -> u64 {
        self.snapshot.as_ref().map_or(0, |s| s.revision)
    }
}

type Frame = Result<Option<SnapshotEvent>>;
const INITIAL: Duration = Duration::from_millis(250);

/// Pull-based subscription. Drop to cancel. A poll timeout never acknowledges an event.
pub struct Subscription {
    url: String,
    branch: String,
    token: String,
    cursor: Option<u64>,
    pending: Option<SnapshotEvent>,
    reader: Option<Receiver<Frame>>,
    retry: Instant,
    delay: Duration,
    stopped: bool,
}

impl Client {
    /// None starts at the current head. Some(0) requests history from the beginning.
    pub fn subscribe(
        &self,
        ns: &str,
        passport: &str,
        branch: &str,
        after: Option<u64>,
    ) -> Result<Subscription> {
        if after.is_some_and(|n| n > MAX) {
            return Err(Error::Invalid);
        }
        bearer(passport)?;
        Ok(Subscription {
            url: format!("{}/v1/{}/events", self.base, path(ns, branch)?),
            branch: branch.into(),
            token: passport.into(),
            cursor: after,
            pending: None,
            reader: None,
            retry: Instant::now(),
            delay: INITIAL,
            stopped: false,
        })
    }
}
impl Subscription {
    pub fn cursor(&self) -> Option<u64> {
        self.cursor
    }

    /// Confirm only after the application has persisted the event or completed a reset.
    pub fn ack(&mut self, revision: u64) -> Result<()> {
        if self.pending.as_ref().map(SnapshotEvent::revision) != Some(revision) {
            return Err(Error::Invalid);
        }
        self.cursor = Some(revision);
        self.pending = None;
        self.delay = INITIAL;
        Ok(())
    }

    /// Supply a replacement read passport after an authorization failure.
    pub fn renew(&mut self, passport: &str) -> Result<()> {
        bearer(passport)?;
        if !self.stopped {
            return Err(Error::Invalid);
        }
        self.token = passport.into();
        self.stopped = false;
        self.retry = Instant::now();
        self.delay = INITIAL;
        Ok(())
    }

    /// Wait at most timeout. Repeated polls return the unacknowledged event.
    pub fn poll(&mut self, timeout: Duration) -> Frame {
        if self.stopped {
            return Err(Error::Cancelled);
        }
        if self.pending.is_some() {
            return Ok(self.pending.clone());
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
        loop {
            if self.reader.is_none() {
                let wait = self.retry.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    thread::sleep(wait.min(deadline.saturating_duration_since(Instant::now())));
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                }
                self.reader = Some(self.connect()?);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let frame = match self.reader.as_ref().unwrap().recv_timeout(remaining) {
                Ok(result) => result,
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => Err(Error::Transport),
            };
            match frame {
                Ok(Some(item)) => {
                    if !item.reset && self.cursor.is_some_and(|n| item.revision() != n + 1) {
                        self.reader = None;
                        self.stopped = true;
                        return Err(Error::Integrity);
                    }
                    self.pending = Some(item.clone());
                    return Ok(Some(item));
                }
                Ok(None) => {}
                Err(Error::Transport | Error::Status(408 | 429 | 500 | 502 | 503 | 504)) => {
                    self.reader = None;
                    self.retry = Instant::now() + self.delay;
                    self.delay = (self.delay * 2).min(Duration::from_secs(30));
                }
                Err(e) => {
                    self.reader = None;
                    self.stopped = true;
                    return Err(e);
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    fn connect(&self) -> Result<Receiver<Frame>> {
        let (tx, rx) = mpsc::sync_channel(0);
        let (url, token, branch, cursor) = (
            self.url.clone(),
            self.token.clone(),
            self.branch.clone(),
            self.cursor,
        );
        // No callback crosses the ABI. Dropping the receiver stops the reader at
        // its next frame (including a heartbeat) or the connection deadline.
        thread::Builder::new()
            .name("kitsunebi-sse".into())
            .spawn(move || {
                let result = (|| -> Result<()> {
                    let mut stream = open(&url, &token, cursor)?;
                    loop {
                        let event = frame(&mut stream, &branch)?;
                        if tx.send(Ok(event)).is_err() {
                            return Ok(());
                        }
                    }
                })();
                if let Err(e) = result {
                    let _ = tx.send(Err(e));
                }
            })?;
        Ok(rx)
    }
}

fn open(url: &str, token: &str, cursor: Option<u64>) -> Result<impl BufRead> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(20)))
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .into();
    let mut request = agent
        .get(url)
        .header("Authorization", bearer(token)?)
        .header("Accept", "text/event-stream");
    if let Some(n) = cursor {
        request = request.header("Last-Event-ID", n.to_string())
    }
    let response = request.call().map_err(|_| Error::Transport)?;
    if response.status() != 200 {
        return Err(Error::Status(response.status().as_u16()));
    }
    if !response
        .body()
        .mime_type()
        .is_some_and(|s| s.eq_ignore_ascii_case("text/event-stream"))
    {
        return Err(Error::Integrity);
    }
    Ok(BufReader::new(response.into_body().into_reader()))
}

// Parse the leader's UTF-8 SSE dialect. Only a blank line commits a frame.
fn frame(reader: &mut impl BufRead, branch: &str) -> Frame {
    let mut bytes = Vec::new();
    let mut bounded = reader.take(16385);
    loop {
        let n = bounded
            .read_until(b'\n', &mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() > 16384 {
            return Err(Error::Limit);
        }
        if n == 0 {
            return Err(Error::Transport);
        }
        if &bytes[bytes.len() - n..] == b"\n" || &bytes[bytes.len() - n..] == b"\r\n" {
            break;
        }
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Integrity)?;
    let (mut id, mut kind, mut data) = (None, None, String::new());
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        match key {
            "id" if id.is_none() => id = Some(value),
            "event" if kind.is_none() => kind = Some(value),
            "id" | "event" => return Err(Error::Integrity),
            "data" => {
                data.push_str(value);
                data.push('\n')
            }
            _ => {}
        }
    }
    if data.is_empty() && id.is_none() && kind.is_none() {
        return Ok(None);
    }
    let reset = match kind {
        Some("snapshot") => false,
        Some("reset") => true,
        _ => return Err(Error::Integrity),
    };
    let snapshot = if reset && id == Some("0") {
        let empty: serde_json::Value = serde_json::from_str(&data).map_err(|_| Error::Integrity)?;
        if empty != serde_json::json!({"branch":branch,"revision":0,"manifest":null}) {
            return Err(Error::Integrity);
        }
        None
    } else {
        let s: Snapshot = serde_json::from_str(&data).map_err(|_| Error::Integrity)?;
        s.check(branch)?;
        if id != Some(s.revision.to_string().as_str()) {
            return Err(Error::Integrity);
        }
        Some(s)
    };
    Ok(Some(SnapshotEvent { reset, snapshot }))
}
