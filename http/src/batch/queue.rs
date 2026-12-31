// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::{
    sync::{
        Arc, Condvar, Mutex,
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// An HTTP/transport failure applies to the whole affected packet.
/// Successful decoding still requires checking the individual item status.
pub type UploadOutcome = std::result::Result<BatchItem, Arc<Error>>;

struct Entry {
    bytes: Vec<u8>,
    deadline: Instant,
    reply: mpsc::Sender<UploadOutcome>,
}

enum Message {
    Push(Entry),
    Flush,
}

struct Input {
    rx: Receiver<Message>,
    carry: Option<Entry>,
}

impl Input {
    // Only one collector at a time, so parallel HTTP workers don't split a burst.
    fn packet(&mut self, limit: usize) -> Option<Vec<Entry>> {
        let first = loop {
            if let Some(item) = self.carry.take() {
                break item;
            }
            if let Message::Push(item) = self.rx.recv().ok()? {
                break item;
            }
        };
        let deadline = first.deadline;
        let mut bytes = first.bytes.len();
        let mut packet = vec![first];
        while packet.len() < COUNT && bytes < limit {
            // Drain an existing backlog even if the first deadline expired.
            let Ok(Message::Push(item)) = self
                .rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                break;
            };
            if bytes + item.bytes.len() > limit {
                self.carry = Some(item);
                break;
            }
            bytes += item.bytes.len();
            packet.push(item);
        }
        Some(packet)
    }
}

struct Window {
    active: usize,
    limit: usize,
    successes: usize,
}

impl Window {
    fn observe(&mut self, response: &Result<Vec<BatchItem>>, max: usize) {
        match response {
            Err(Error::Status(429 | 503) | Error::Transport) => {
                self.limit = (self.limit / 2).max(1);
                self.successes = 0;
            }
            Ok(rows) if self.limit < max && rows.iter().all(BatchItem::ok) => {
                self.successes += 1;
                if self.successes >= self.limit {
                    self.limit += 1;
                    self.successes = 0;
                }
            }
            _ => self.successes = 0,
        }
    }
}

struct Pool {
    input: Mutex<Input>,
    max: usize,
    window: Mutex<Window>,
    ready: Condvar,
}

struct Permit<'a>(&'a Pool);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.window.lock().unwrap().active -= 1;
        self.0.ready.notify_all();
    }
}

impl Pool {
    fn run(&self, endpoint: Endpoint<'_>, limit: usize) {
        loop {
            let packet = self.input.lock().unwrap().packet(limit);
            let Some(entries) = packet else { break };
            let data: Vec<_> = entries.iter().map(|e| e.bytes.as_slice()).collect();
            let hashes: Vec<_> = data.iter().map(|b| *blake3::hash(b).as_bytes()).collect();
            let response = {
                let mut state = self
                    .ready
                    .wait_while(self.window.lock().unwrap(), |w| w.active >= w.limit)
                    .unwrap();
                state.active += 1;
                drop(state);
                let _permit = Permit(self);
                let response = endpoint.send(&hashes, Some(&data));
                self.window.lock().unwrap().observe(&response, self.max);
                response
            };
            match response {
                Ok(items) => {
                    for (e, item) in entries.into_iter().zip(items) {
                        let _ = e.reply.send(Ok(item));
                    }
                }
                Err(err) => {
                    let err = Arc::new(err);
                    for e in entries {
                        let _ = e.reply.send(Err(err.clone()));
                    }
                }
            }
        }
    }
}

/// One producer, one access context. Flush before publication or dropping.
/// At most 4096 outstanding receipts. Ingress blocks at 128 buffered objects.
pub struct UploadQueue {
    sender: Option<SyncSender<Message>>,
    pending: Vec<Receiver<UploadOutcome>>,
    workers: Vec<JoinHandle<()>>,
    limit: usize,
    wait: Duration,
}

impl Client {
    /// Start 1..=16 workers. max_bytes is the per-request passport allowance.
    /// wait_ms (1..=1000) controls collection time, not network timeout.
    pub fn upload_queue(
        &self,
        ns: &str,
        passport: &str,
        max_bytes: usize,
        wait_ms: u32,
        workers: usize,
    ) -> Result<UploadQueue> {
        if max_bytes == 0 || !(1..=16).contains(&workers) || !(1..=1000).contains(&wait_ms) {
            return Err(Error::Invalid);
        }
        let endpoint = Endpoint::new(self, ns, passport, "upload")?;
        let limit = max_bytes.min(PAYLOAD);
        let (sender, rx) = mpsc::sync_channel(COUNT);
        let pool = Arc::new(Pool {
            input: Mutex::new(Input { rx, carry: None }),
            max: workers,
            window: Mutex::new(Window {
                active: 0,
                limit: workers,
                successes: 0,
            }),
            ready: Condvar::new(),
        });
        let mut queue = UploadQueue {
            sender: Some(sender),
            pending: Vec::new(),
            workers: Vec::new(),
            limit,
            wait: Duration::from_millis(wait_ms.into()),
        };
        for _ in 0..workers {
            let client = self.clone();
            let pool = pool.clone();
            let auth = endpoint.auth.clone();
            let url = endpoint.url.clone();
            let worker = thread::Builder::new()
                .name("kn-upload".into())
                .spawn(move || {
                    pool.run(
                        Endpoint {
                            client: &client,
                            auth,
                            url,
                        },
                        limit,
                    )
                })?;
            queue.workers.push(worker);
        }
        Ok(queue)
    }
}

impl UploadQueue {
    /// Copy an object and return its zero-based position in the next flush.
    /// Limit means the object did not enter the queue.
    pub fn push(&mut self, bytes: &[u8]) -> Result<usize> {
        if bytes.len() > OBJECT.min(self.limit) || self.pending.len() >= 4096 {
            return Err(Error::Limit);
        }
        let (reply, result) = mpsc::channel();
        self.sender
            .as_ref()
            .unwrap()
            .send(Message::Push(Entry {
                bytes: bytes.to_vec(),
                deadline: Instant::now() + self.wait,
                reply,
            }))
            .map_err(|_| Error::Transport)?;
        let index = self.pending.len();
        self.pending.push(result);
        Ok(index)
    }

    /// Submit the partial packet immediately. Return all outcomes in input order,
    /// even if a different packet failed. No automatic replay on ambiguous writes.
    pub fn flush(&mut self) -> Vec<UploadOutcome> {
        if !self.pending.is_empty() {
            let _ = self.sender.as_ref().unwrap().send(Message::Flush);
        }
        self.pending
            .drain(..)
            .map(|rx| {
                rx.recv()
                    .unwrap_or_else(|_| Err(Arc::new(Error::Transport)))
            })
            .collect()
    }
}

impl Drop for UploadQueue {
    fn drop(&mut self) {
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn congestion_reduces_parallelism_and_success_recovers() {
        let mut w = Window {
            limit: 8,
            active: 0,
            successes: 0,
        };
        w.observe(&Err(Error::Status(503)), 8);
        assert_eq!(w.limit, 4);
        w.observe(&Err(Error::Status(429)), 8);
        assert_eq!(w.limit, 2);
        let ok = Ok(vec![BatchItem {
            hash: [0; 32],
            status: 201,
            data: vec![],
        }]);
        w.observe(&ok, 8);
        assert_eq!(w.limit, 2);
        w.observe(&ok, 8);
        assert_eq!(w.limit, 3);
        for _ in 0..10 {
            w.observe(&Err(Error::Transport), 8);
        }
        assert_eq!(w.limit, 1);
        for _ in 0..40 {
            w.observe(&ok, 8);
        }
        assert_eq!(w.limit, 8);
    }
}
