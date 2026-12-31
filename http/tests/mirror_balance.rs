// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{GROUP, TreeBuilder};
use kitsunebi_http::{
    Access, Client, Error,
    MirrorClass::{Background, Foreground},
    queue::{InstallQueue, Job},
};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU16, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

const G: usize = GROUP;
struct Fixture {
    data: Vec<u8>,
    root: [u8; 32],
    bodies: [Vec<u8>; 2],
}
impl Fixture {
    fn new() -> Arc<Self> {
        let mut data = vec![0; 2 * G];
        blake3::Hasher::new()
            .update(b"mirror-98")
            .finalize_xof()
            .fill(&mut data);
        let mut b = TreeBuilder::new();
        let mut pairs = b.update(&data);
        let (root, end) = b.finish();
        pairs.extend(end);
        let bodies = std::array::from_fn(|i| {
            [
                (data.len() as u64).to_le_bytes().as_slice(),
                &pairs,
                &data[i * G..(i + 1) * G],
            ]
            .concat()
        });
        Arc::new(Self { data, root, bodies })
    }
}

// One worker per source models a finite service rate. Each GET owns a connection.
struct Server {
    url: String,
    status: Arc<AtomicU16>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new(f: &Arc<Fixture>, delays: [u64; 2], code: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let status = Arc::new(AtomicU16::new(code));
        let stop = Arc::new(AtomicBool::new(false));
        let (f, st, shutdown) = (f.clone(), status.clone(), stop.clone());
        let worker = thread::spawn(move || {
            loop {
                let (mut socket, _) = listener.accept().unwrap();
                if shutdown.load(SeqCst) {
                    break;
                }
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let headers = BufReader::new(&socket)
                    .lines()
                    .map(|l| l.unwrap())
                    .take_while(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_lowercase();
                assert!(headers.starts_with("get /v1/public/"));
                assert!(!headers.contains("authorization:"));
                let i = if headers.contains("range: bytes=0-16383") {
                    0
                } else {
                    assert!(headers.contains("range: bytes=16384-32767"));
                    1
                };
                let code = st.load(SeqCst);
                let body = if code == 200 {
                    f.bodies[i].as_slice()
                } else {
                    &[]
                };
                thread::sleep(Duration::from_millis(delays[i]));
                write!(
                    socket,
                    "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .unwrap();
                socket.write_all(body).unwrap();
            }
        });
        Self {
            url,
            status,
            stop,
            worker: Some(worker),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        let _ = TcpStream::connect(self.url.strip_prefix("http://").unwrap());
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.unwrap()
            }
        }
    }
}

fn client(nodes: &[Server]) -> Client {
    let urls = nodes[1..]
        .iter()
        .map(|n| n.url.as_str())
        .collect::<Vec<_>>();
    Client::new(&nodes[0].url)
        .unwrap()
        .with_mirrors(&urls)
        .unwrap()
}

fn read(c: &Client, f: &Fixture, class: u32) -> Result<u128, Error> {
    let s = c.blob(f.root, (2 * G) as u64, Access::Public)?.session(0)?;
    let at = usize::from(class == 2) * G;
    let queue = InstallQueue::new(1, G as u64, 0)?;
    let start = Instant::now();
    let data = queue.read(
        &s,
        Job {
            offset: at as u64,
            len: G as u64,
            generation: 0,
            class,
            rank: 0,
        },
        None,
    )?;
    let us = start.elapsed().as_micros();
    assert_eq!(data, f.data[at..at + G]);
    Ok(us)
}

#[test]
fn classes_learn_separately_and_report_totals() {
    let f = Fixture::new();
    let nodes = [Server::new(&f, [0, 20], 200), Server::new(&f, [20, 0], 200)];
    let c = client(&nodes);
    for class in [0, 1, 2, 2, 1, 2, 0, 2] {
        read(&c, &f, class).unwrap();
    }
    let fg = c.source_stats_for(Foreground);
    let bg = c.source_stats_for(Background);
    assert_eq!((fg[0].successes, fg[1].successes), (3, 1));
    assert_eq!((bg[0].successes, bg[1].successes), (1, 3));
    for (i, s) in c.source_stats().iter().enumerate() {
        assert_eq!(s.active, 0);
        assert_eq!(s.requests, fg[i].requests + bg[i].requests);
        assert_eq!(s.verified_bytes, s.requests * G as u64);
    }
}

#[test]
fn outages_are_shared_without_spending_another_attempt() {
    let f = Fixture::new();
    let nodes = [Server::new(&f, [0; 2], 503), Server::new(&f, [0; 2], 429)];
    let c = client(&nodes).with_recovery(3, 500).unwrap();
    assert!(matches!(read(&c, &f, 2), Err(Error::Status(429))));
    assert!(matches!(read(&c, &f, 0), Err(Error::Transport)));
    assert!(
        c.source_stats()
            .iter()
            .all(|n| n.failures == 1 && n.active == 0)
    );
    assert!(
        c.source_stats_for(Foreground)
            .iter()
            .all(|n| n.requests == 0)
    );
}

#[test]
fn waiters_share_recovery_with_one_attempt_each() {
    let f = Fixture::new();
    let nodes = [Server::new(&f, [30, 0], 503), Server::new(&f, [30, 0], 429)];
    let c = client(&nodes);
    assert!(matches!(read(&c, &f, 2), Err(Error::Status(429))));
    for server in &nodes {
        server.status.store(200, SeqCst);
    }
    // Both nodes are cooling down. After the first two requests start,
    // the other readers must wait for a probe without consuming a GET.
    let bounded = c.with_recovery(1, 4000).unwrap();
    assert_eq!(burst(&vec![bounded; 8], &f).len(), 8);
    let stats = c.source_stats();
    assert_eq!(stats.iter().map(|n| n.requests).sum::<u64>(), 10);
    assert!(stats.iter().all(|n| n.failures == 1 && n.active == 0));
}

fn burst(clients: &[Client], f: &Fixture) -> Vec<u128> {
    let gate = Barrier::new(clients.len());
    thread::scope(|scope| {
        clients
            .iter()
            .map(|c| {
                scope.spawn(|| {
                    gate.wait();
                    read(c, f, 0).unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect()
    })
}

fn report(mode: &str, mut us: Vec<u128>, clients: &[Client]) {
    us.sort_unstable();
    let mut ok = vec![0; clients[0].source_stats().len()];
    let mut failed = ok.clone();
    for c in clients {
        for (i, s) in c.source_stats().iter().enumerate() {
            assert_eq!(s.active, 0);
            ok[i] += s.successes;
            failed[i] += s.failures;
        }
    }
    assert_eq!(ok.iter().sum::<u64>(), us.len() as u64);
    println!(
        "CDN98 {}",
        serde_json::json!({"case":mode,"ok":ok,"failed":failed,
        "p50_us":us[us.len().div_ceil(2)-1],"p95_us":us[(95*us.len()).div_ceil(100)-1]})
    );
}

#[test]
#[ignore = "loopback measurements with controlled latency and outages"]
fn mirror_load() {
    let f = Fixture::new();
    for _ in 0..5 {
        let nodes = [
            Server::new(&f, [6; 2], 200),
            Server::new(&f, [6; 2], 200),
            Server::new(&f, [6; 2], 200),
        ];
        for n in [1, 3] {
            let c = client(&nodes[..n]);
            let workers = vec![c.clone(); 12];
            let times = (0..4).flat_map(|_| burst(&workers, &f)).collect();
            report(if n == 1 { "single" } else { "shared" }, times, &[c]);
        }
        nodes[0].status.store(503, SeqCst);
        let clients = (0..48).map(|_| client(&nodes)).collect::<Vec<_>>();
        let times = burst(&clients, &f);
        report("failover", times, &clients);
        nodes[1].status.store(429, SeqCst);
        let c = client(&nodes);
        let mut times = (0..12)
            .map(|_| read(&c, &f, 0).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(c.source_stats().iter().map(|n| n.failures).sum::<u64>(), 2);
        for n in &nodes {
            n.status.store(200, SeqCst);
        }
        thread::sleep(Duration::from_millis(1300));
        times.extend((0..12).map(|_| read(&c, &f, 0).unwrap()));
        assert!(c.source_stats().iter().all(|n| n.successes > 0));
        report("recovered", times, &[c]);
    }
}
