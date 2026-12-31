// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{
    install::{indices, pairs},
    *,
};
use kitsunebi_http::{
    Session,
    discovery::{Discovery, Provider::*},
    scan::*,
};
use std::time::Duration;
const TTL: Duration = Duration::from_secs(30);

fn active(urls: &[&str]) -> Discovery {
    let d = Discovery::new(urls, Duration::from_secs(3)).unwrap();
    for url in urls {
        d.offer(Application, url, TTL).unwrap();
    }
    d
}
fn open(d: &Discovery, data: &[u8]) -> Session {
    Client::new("https://unused.invalid")
        .unwrap()
        .discovered_session(d, *blake3::hash(data).as_bytes(), data.len() as u64, 0)
        .unwrap()
}
struct Local(Vec<u8>);
impl ScanReader for Local {
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize, Error> {
        buf.copy_from_slice(&self.0[at as usize..at as usize + buf.len()]);
        Ok(buf.len())
    }
    fn run(&mut self, _: Extent, needs: bool) -> Result<(), Error> {
        assert!(!needs);
        Ok(())
    }
}
fn scan(
    s: &Session,
    local: &mut Local,
    cost: &mut MetadataCost,
    tree_bytes: u64,
) -> Result<ScanReport, Error> {
    s.verify_local(
        &[Extent {
            offset: 0,
            len: G as u64,
            status: VERIFIED,
        }],
        ScanOptions {
            snapshot: [0; 32],
            tree_bytes,
            read_bytes: G as u64,
            buffer_bytes: G as u64,
        },
        None,
        local,
        cost,
    )
}

#[test]
fn leases_wakeup_and_terminal_cancel() {
    let url = "https://a.example";
    let d = Discovery::new(&[url, url], TTL).unwrap();
    assert!(
        d.offer(
            kitsunebi_http::discovery::Provider::Local,
            "https://other.example",
            TTL
        )
        .is_err()
    );
    let worker = d.clone();
    let result = thread::spawn(move || worker.wait_first());
    d.offer(Application, url, TTL).unwrap();
    assert_eq!(result.join().unwrap().unwrap(), url);
    d.offer(Catalog, url, TTL).unwrap();
    d.offer(Application, url, Duration::ZERO).unwrap();
    assert_eq!(d.snapshot().unwrap(), [url]);
    d.offer(Catalog, url, Duration::from_millis(1)).unwrap();
    thread::sleep(Duration::from_millis(5));
    assert!(d.snapshot().unwrap().is_empty());
    let worker = d.clone();
    let result = thread::spawn(move || worker.wait_first());
    d.cancel();
    assert!(matches!(result.join().unwrap(), Err(Error::Cancelled)));
    assert!(matches!(
        d.offer(Application, url, TTL),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        Discovery::new(&[url], Duration::from_millis(1))
            .unwrap()
            .wait_first(),
        Err(Error::NoRelease)
    ));
}

#[test]
fn outboard_and_verified_reach_last_of_sixteen() {
    let data = sample_bytes();
    let mut bad = outboard(&data);
    bad[0] ^= 1;
    let mut urls = vec![];
    let mut logs = vec![];
    for i in 0..15 {
        let response = if i == 0 {
            (200, bad.clone())
        } else {
            (503, vec![])
        };
        let (url, log) = server(vec![response, (503, vec![])]);
        urls.push(url);
        logs.push(log);
    }
    let (url, ok) = server(vec![
        (200, outboard(&data)),
        (200, answer(&data, SIZE - 731, SIZE)),
    ]);
    urls.push(url);
    let d = active(&urls.iter().map(String::as_str).collect::<Vec<_>>());
    let s = open(&d, &data);
    assert_eq!(
        s.import_range(0, &data[..G], M as u64, None)
            .unwrap()
            .accepted_bytes,
        G as u64
    );
    assert_eq!(
        s.read((SIZE - 731) as u64..SIZE as u64, None).unwrap(),
        data[SIZE - 731..]
    );
    for log in logs {
        assert_eq!(log.join().unwrap().len(), 2);
    }
    assert_eq!(ok.join().unwrap().len(), 2);
}

#[test]
fn knp_retries_bad_proof_and_counts_all_attempts() {
    let data = sample_bytes();
    let good = pairs(&data, &indices(0, G));
    let mut bad = good.clone();
    bad[40] ^= 1;
    let (a, old) = server(vec![(404, vec![])]);
    let (b, broken) = server(vec![(200, b"KNP1".to_vec()), (200, bad)]);
    let (c, last) = server(vec![(200, b"KNP1".to_vec()), (200, good.clone())]);
    let d = active(&[&a, &b, &c]);
    let s = open(&d, &data);
    let mut cost = MetadataCost::default();
    let mut local = Local(data);
    let report = scan(&s, &mut local, &mut cost, 1024).unwrap();
    assert_eq!(
        (cost.method, cost.requests, cost.response_bytes),
        (2, 5, 8 + 2 * good.len() as u64)
    );
    assert_eq!(cost.request_bytes, 2 * (6 + 4 * indices(0, G).len() as u64));
    assert_eq!((report.verified, report.mismatch), (G as u64, 0));
    scan(&s, &mut local, &mut cost, 1024).unwrap();
    assert_eq!(cost.requests, 0);
    for log in [old, broken, last] {
        assert!(
            log.join()
                .unwrap()
                .iter()
                .all(|r| !r.contains("/verified") && !r.contains("authorization:"))
        );
    }
}

#[test]
fn old_nodes_respect_tree_budget_and_retry_outboard() {
    let data = sample_bytes();
    let (a, left) = server(vec![(404, vec![]), (404, vec![]), (503, vec![])]);
    let (b, right) = server(vec![(404, vec![]), (404, vec![]), (200, outboard(&data))]);
    let s = open(&active(&[&a, &b]), &data);
    let mut local = Local(data);
    let mut cost = MetadataCost::default();
    assert!(matches!(
        scan(&s, &mut local, &mut cost, 1024),
        Err(Error::Limit)
    ));
    assert_eq!((cost.requests, cost.unchecked), (2, G as u64));
    scan(&s, &mut local, &mut cost, M as u64).unwrap();
    assert_eq!(
        (cost.method, cost.requests, cost.response_bytes),
        (1, 4, 8192)
    );
    for log in [left, right] {
        assert!(log.join().unwrap()[2].contains("/outboard"));
    }
}

#[test]
fn cancel_during_discovery_stops_before_post() {
    let data = sample_bytes();
    let (tx, rx) = std::sync::mpsc::channel::<Discovery>();
    let (a, log) = server_with_hook(vec![(200, b"KNP1".to_vec())], move |_| {
        rx.recv().unwrap().cancel()
    });
    let d = active(&[&a]);
    tx.send(d.clone()).unwrap();
    let s = open(&d, &data);
    let mut cost = MetadataCost::default();
    assert!(matches!(
        scan(&s, &mut Local(data), &mut cost, 1024),
        Err(Error::Cancelled)
    ));
    assert_eq!((cost.requests, cost.unchecked), (1, G as u64));
    assert_eq!(log.join().unwrap().len(), 1);
}

#[test]
fn denied_metadata_never_falls_through_and_private_keeps_origin() {
    let data = sample_bytes();
    let (a, denied) = server(vec![(200, b"KNP1".to_vec()), (403, vec![]), (401, vec![])]);
    let (b, private) = server(vec![(200, outboard(&data))]);
    let d = active(&[&a, &b]);
    let client = Client::new(&b).unwrap().with_discovery(&d).unwrap();
    let s = open(&d, &data);
    let mut cost = MetadataCost::default();
    assert!(matches!(
        scan(&s, &mut Local(data.clone()), &mut cost, 1024),
        Err(Error::Status(403))
    ));
    assert_eq!(cost.unchecked, G as u64);
    assert!(matches!(
        s.prepare_import(M as u64, None),
        Err(Error::Status(401))
    ));
    client
        .blob(
            *blake3::hash(&data).as_bytes(),
            SIZE as u64,
            Access::Private {
                issuer: "publisher",
                owner: "user",
                namespace: "private",
                scope: "read",
                passport: "initial",
            },
        )
        .unwrap()
        .session(0)
        .unwrap()
        .prepare_import(M as u64, Some("current"))
        .unwrap();
    assert!(
        denied
            .join()
            .unwrap()
            .iter()
            .all(|r| !r.contains("authorization:"))
    );
    assert!(private.join().unwrap()[0].contains("bearer current"));
}

#[test]
fn existing_session_changes_provider_and_keeps_verified_groups() {
    let data = sample_bytes();
    let (a, left) = server(vec![(200, answer(&data, 0, G))]);
    let (b, right) = server(vec![(200, answer(&data, G, 2 * G)), (200, outboard(&data))]);
    let d = Discovery::new(&[&a, &b], TTL).unwrap();
    d.offer(Application, &a, TTL).unwrap();
    let s = open(&d, &data);
    assert_eq!(s.read(0..G as u64, None).unwrap(), data[..G]);
    d.offer(Application, &a, Duration::ZERO).unwrap();
    d.offer(kitsunebi_http::discovery::Provider::Local, &b, TTL)
        .unwrap();
    assert_eq!(s.read(0..(2 * G) as u64, None).unwrap(), data[..2 * G]);
    assert_eq!(s.stats().repeated_bytes, 0);
    s.prepare_import(M as u64, None).unwrap();
    assert_eq!(s.prepare_import(M as u64, None).unwrap().outboard_bytes, 0);
    assert_eq!(left.join().unwrap().len(), 1);
    assert_eq!(right.join().unwrap().len(), 2);
}

#[test]
fn vanished_knp_post_falls_back_to_authenticated_tree() {
    let data = sample_bytes();
    let (a, log) = server(vec![
        (200, b"KNP1".to_vec()),
        (405, vec![]),
        (200, outboard(&data)),
    ]);
    let s = open(&active(&[&a]), &data);
    let mut cost = MetadataCost::default();
    let r = scan(&s, &mut Local(data), &mut cost, M as u64).unwrap();
    assert_eq!(
        (r.verified, cost.method, cost.requests, cost.response_bytes),
        (G as u64, 1, 3, 8196)
    );
    assert!(log.join().unwrap()[2].contains("/outboard"));
}

#[test]
fn silent_primary_leaves_time_for_another_outboard() {
    let data = sample_bytes();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled = format!("http://{}", socket.local_addr().unwrap());
    // Listening socket accepts in the kernel, but never sends response headers.
    let (b, log) = server(vec![(200, outboard(&data))]);
    let d = Discovery::new(&[&stalled, &b], Duration::from_secs(2)).unwrap();
    d.offer(Application, &stalled, TTL).unwrap();
    d.offer(Application, &b, TTL).unwrap();
    let s = open(&d, &data);
    assert_eq!(
        s.prepare_import(M as u64, None).unwrap().outboard_bytes,
        8192
    );
    socket.set_nonblocking(true).unwrap();
    assert!(socket.accept().is_ok());
    assert_eq!(log.join().unwrap().len(), 1);
}

#[cfg(feature = "bittorrent")]
#[test]
fn discovered_public_endpoint_never_receives_tracker_grant() {
    use kitsunebi_http::{PeerReport, Peers};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let s = open(&active(&[&url]), &sample_bytes());
    let result = s.prefetch_peers(
        super::bittorrent::options(),
        Peers::Tracker {
            namespace: "test",
            pass: "origin-only",
            approve: &mut |_| true,
        },
        &[super::bittorrent::range(0, G)],
        &mut PeerReport::default(),
        |_, _| true,
    );
    assert!(matches!(result, Err(Error::Invalid)));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
