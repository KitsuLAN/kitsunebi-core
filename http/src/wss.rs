// SPDX-License-Identifier: AGPL-3.0-or-later
//! KNW1 public verified ranges. One worker owns the socket and assigns IDs.
use crate::{
    Client, Error, Result,
    source::{RangeRequest, RangeSource},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    io::{Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Notify, mpsc as queue},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Bytes, Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

const MAX: u64 = 4 << 20;
const WAIT: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(10);
type Socket = WebSocketStream<reqwest::Upgraded>;

pub struct Wss {
    tx: queue::Sender<Job>,
    wake: Arc<Notify>,
}
struct Job {
    request: RangeRequest,
    cancelled: Arc<AtomicBool>,
    result: mpsc::SyncSender<Result<Bytes>>,
}

impl Client {
    /// Explicit WSS source for public blobs. Connect lazily, never redirect or downgrade.
    pub fn wss(&self, pem: Option<&[u8]>) -> Result<Arc<Wss>> {
        if !self.base.starts_with("https://") {
            return Err(Error::Invalid);
        }
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if let Some(p) = self.reqwest_proxy()? {
            builder = builder.proxy(p);
        }
        if let Some(bytes) = pem {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(bytes).map_err(|_| Error::Invalid)?,
            );
        }
        let client = builder.build().map_err(|_| Error::Transport)?;
        let url = format!("{}/v1/public/ws", self.base);
        let (tx, rx) = queue::channel(8);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let wake = Arc::new(Notify::new());
        let worker_wake = wake.clone();
        std::thread::Builder::new()
            .name("kn-wss".into())
            .spawn(move || runtime.block_on(worker(client, url, rx, worker_wake)))?;
        Ok(Arc::new(Wss { tx, wake }))
    }
}

impl RangeSource for Wss {
    fn open(&self, request: RangeRequest) -> Result<Box<dyn Read + '_>> {
        let r = &request.range;
        if r.is_empty() || r.end > request.size || r.end - r.start > MAX {
            return Err(Error::Invalid);
        }
        let control = request.control.clone();
        control.check()?;
        let (result, rx) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.tx
            .try_send(Job {
                request,
                result,
                cancelled: cancelled.clone(),
            })
            .map_err(|e| match e {
                queue::error::TrySendError::Full(_) => Error::Limit,
                _ => Error::Transport,
            })?;
        let until = Instant::now() + WAIT;
        loop {
            if let Err(e) = control.check().and_then(|_| {
                if Instant::now() >= until {
                    Err(Error::Transport)
                } else {
                    Ok(())
                }
            }) {
                cancelled.store(true, Ordering::Release);
                self.wake.notify_one();
                return Err(e);
            }
            match rx.recv_timeout(TICK) {
                Ok(result) => {
                    control.check()?;
                    return Ok(Box::new(Cursor::new(result?)));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Transport),
                _ => {}
            }
        }
    }
}

async fn connect(c: &reqwest::Client, url: &str) -> Result<Socket> {
    let key = generate_key();
    let response = c
        .get(url)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", &key)
        .send()
        .await
        .map_err(|_| Error::Transport)?;
    if response.status() != 101 {
        return Err(Error::Status(response.status().as_u16()));
    }
    let h = response.headers();
    let token = |name: &str, value: &str| {
        h.get(name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case(value))
    };
    if !token("upgrade", "websocket")
        || !token("connection", "upgrade")
        || h.get("sec-websocket-accept")
            .is_none_or(|v| v.as_bytes() != derive_accept_key(key.as_bytes()).as_bytes())
        || h.contains_key("sec-websocket-extensions")
        || h.contains_key("sec-websocket-protocol")
    {
        return Err(Error::Transport);
    }
    let stream = response.upgrade().await.map_err(|_| Error::Transport)?;
    let limit = Some(MAX as usize + 65536);
    let config = WebSocketConfig::default()
        .max_frame_size(limit)
        .max_message_size(limit);
    Ok(WebSocketStream::from_raw_socket(stream, Role::Client, Some(config)).await)
}

async fn send(socket: &mut Socket, data: Vec<u8>) -> Result<()> {
    timeout(
        Duration::from_secs(5),
        socket.send(Message::Binary(data.into())),
    )
    .await
    .map_err(|_| Error::Transport)?
    .map_err(|_| Error::Transport)
}
fn header(op: u8, id: u64) -> Vec<u8> {
    let mut frame = b"KNW1".to_vec();
    frame.push(op);
    frame.extend(id.to_be_bytes());
    frame
}

async fn worker(
    client: reqwest::Client,
    url: String,
    mut rx: queue::Receiver<Job>,
    wake: Arc<Notify>,
) {
    while let Some(first) = rx.recv().await {
        if first.cancelled.load(Ordering::Acquire) {
            continue;
        }
        match timeout(Duration::from_secs(10), connect(&client, &url)).await {
            Ok(Ok(socket)) => {
                let _ = serve(socket, first, &mut rx, &wake).await;
            }
            Ok(Err(e)) => {
                let _ = first.result.send(Err(e));
            }
            Err(_) => {
                let _ = first.result.send(Err(Error::Transport));
            }
        }
    }
}

async fn serve(
    mut socket: Socket,
    first: Job,
    rx: &mut queue::Receiver<Job>,
    wake: &Notify,
) -> Result<()> {
    let mut active = HashMap::<u64, Job>::new();
    let mut next = Some(first);
    let mut id = 0u64;
    loop {
        // Drain cancellations before accepting another ID, even if both woke us.
        let cancelled: Vec<_> = active
            .iter()
            .filter(|(_, job)| job.cancelled.load(Ordering::Acquire))
            .map(|(&id, _)| id)
            .collect();
        for n in cancelled {
            active.remove(&n);
            send(&mut socket, header(2, n)).await?;
        }
        if let Some(job) = next.take() {
            if job.cancelled.load(Ordering::Acquire) {
                continue;
            }
            id = id.checked_add(1).ok_or(Error::Limit)?;
            let r = &job.request;
            let mut data = header(1, id);
            data.extend(r.root);
            data.extend(r.range.start.to_be_bytes());
            data.extend(((r.range.end - r.range.start) as u32).to_be_bytes());
            send(&mut socket, data).await?;
            active.insert(id, job);
        }
        tokio::select! {
            job = rx.recv(), if active.len() < 8 => {
                let Some(job) = job else { return Ok(()) };
                next = Some(job);
            }
            _ = wake.notified() => {}
            msg = socket.next() => match msg {
                Some(Ok(Message::Binary(data))) => deliver(data, id, &mut active)?,
                Some(Ok(Message::Ping(_))) => {
                    timeout(Duration::from_secs(5), socket.flush()).await
                        .map_err(|_| Error::Transport)?.map_err(|_| Error::Transport)?;
                }
                Some(Ok(Message::Pong(_))) => {}
                _ => return Err(Error::Transport),
            }
        }
    }
}

fn deliver(data: Bytes, last: u64, active: &mut HashMap<u64, Job>) -> Result<()> {
    if data.len() < 15 || &data[..5] != b"KNW1\x03" {
        return Err(Error::Transport);
    }
    let n = u64::from_be_bytes(data[5..13].try_into().unwrap());
    if n == 0 || n > last {
        return Err(Error::Transport);
    }
    let status = u16::from_be_bytes([data[13], data[14]]);
    let result = match status {
        200 => Ok(data.slice(15..)),
        400..=599 if data.len() == 15 => Err(Error::Status(status)),
        _ => return Err(Error::Transport),
    };
    // A reply already in flight may follow cancellation. IDs are never reused.
    if let Some(job) = active.remove(&n) {
        let _ = job.result.send(result);
    }
    Ok(())
}
