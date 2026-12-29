// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{PeerOptions, PeerReport, Peers, scan::Extent};
use std::{
    io::Read,
    net::SocketAddr,
    time::{Duration, Instant},
};

fn options() -> PeerOptions {
    PeerOptions {
        info_hash: [3; 20],
        peer_id: [4; 20],
        piece_length: 262144,
        timeout_ms: 2000,
        tree_bytes: 1 << 20,
        payload_budget: 4 << 20,
    }
}
fn range(offset: usize, len: usize) -> Extent {
    Extent {
        offset: offset as u64,
        len: len as u64,
        status: 0,
    }
}
fn sparse() -> [Extent; 4] {
    [
        range(G + 5, 1),
        range(64 * G, G),
        range(G, G),
        range(SIZE - 1, 1),
    ]
}

#[derive(Clone, Copy)]
enum Mode {
    Good,
    Corrupt,
    WrongHash,
    WrongOffset,
    Truncated,
}
fn seed(mode: Mode, count: usize) -> (SocketAddr, thread::JoinHandle<Vec<usize>>) {
    seed_with_hook(mode, count, || {})
}
fn seed_with_hook(
    mode: Mode,
    count: usize,
    mut hook: impl FnMut() + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<Vec<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let data = sample_bytes();
    (
        l.local_addr().unwrap(),
        thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.set_nodelay(true).unwrap();
            let mut h = [0; 68];
            s.read_exact(&mut h).unwrap();
            assert_eq!(&h[..20], b"\x13BitTorrent protocol");
            assert_eq!(h[28..48], [3; 20]);
            h[48..].fill(8);
            if matches!(mode, Mode::WrongHash) {
                h[28] ^= 1;
            }
            s.write_all(&h).unwrap();
            if matches!(mode, Mode::WrongHash) {
                return vec![];
            }
            let mut interested = [0; 5];
            s.read_exact(&mut interested).unwrap();
            assert_eq!(interested, [0, 0, 0, 1, 2]);
            s.write_all(&[0, 0, 0, 3, 5, 255, 128, 0, 0, 0, 1, 1])
                .unwrap();
            let mut offsets = vec![];
            for _ in 0..count {
                let mut q = [0; 17];
                s.read_exact(&mut q).unwrap();
                assert_eq!(q[..5], [0, 0, 0, 13, 6]);
                let int = |i: usize| u32::from_be_bytes(q[i..i + 4].try_into().unwrap()) as usize;
                let at = int(5) * 262144 + int(9);
                let n = int(13);
                assert_eq!(n, G.min(SIZE - at));
                offsets.push(at);
                hook();
                let mut frame = ((9 + n) as u32).to_be_bytes().to_vec();
                frame.push(7);
                frame.extend(&q[5..13]);
                frame.extend(&data[at..at + n]);
                match mode {
                    Mode::Corrupt => frame[13] ^= 1,
                    Mode::WrongOffset => frame[12] ^= 1,
                    Mode::Truncated => frame.truncate(20),
                    _ => (),
                }
                s.write_all(&frame).unwrap();
            }
            offsets
        }),
    )
}
#[test]
fn cancel_resume_and_warm() {
    let data = sample_bytes();
    let ids = [G, 64 * G, 2 * M]
        .into_iter()
        .flat_map(|at| install::indices(at, SIZE.min(at + G)))
        .collect();
    let (base, log) = server(vec![
        (200, b"KNP1".to_vec()),
        (200, install::pairs(&data, &ids)),
    ]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);

    let mut r = PeerReport::default();
    let (a, h) = seed(Mode::Good, 1);
    assert!(matches!(
        s.prefetch_peers(options(), Peers::Known(&[a]), &sparse(), &mut r, |n, _| n
            == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(r.selected_bytes, 33499);
    assert_eq!(r.metadata_requests, 2);
    assert_eq!(r.metadata_bytes, 48 + 68 * ids.len() as u64);
    eprintln!("sparse before cancellation {r:?}");
    assert_eq!(h.join().unwrap(), [G]);
    assert_eq!(r.accepted_bytes, 16384);
    let (a, h) = seed(Mode::Good, 2);
    s.prefetch_peers(options(), Peers::Known(&[a]), &sparse(), &mut r, |_, _| {
        true
    })
    .unwrap();
    assert_eq!(h.join().unwrap(), [64 * G, 2 * M]);
    assert_eq!(r.payload_bytes, 17115);
    assert_eq!(r.metadata_requests, 0);
    s.prefetch_peers(options(), Peers::Known(&[a]), &sparse(), &mut r, |_, _| {
        true
    })
    .unwrap();
    assert_eq!((r.cached_bytes, r.connections), (33499, 0));
    assert_eq!(
        s.read(2 * M as u64..SIZE as u64, None).unwrap(),
        data[2 * M..]
    );
    assert_eq!(log.join().unwrap().len(), 2);
}
#[test]
fn hostile_and_truncated_peers() {
    let data = sample_bytes();
    let (base, _) = server(vec![(200, outboard(&data))]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);
    s.prepare_import(1 << 20, None).unwrap();
    let mut r = PeerReport::default();
    let mut o = options();
    o.payload_budget = 33499;
    let (a, h) = seed(Mode::Corrupt, 1);
    assert!(matches!(
        s.prefetch_peers(o, Peers::Known(&[a]), &sparse(), &mut r, |_, _| true),
        Err(Error::Integrity)
    ));
    h.join().unwrap();
    assert_eq!(r.accepted_bytes, 0);
    let seeds = [
        seed(Mode::WrongHash, 0),
        seed(Mode::WrongOffset, 1),
        seed(Mode::Truncated, 1),
        seed(Mode::Corrupt, 1),
        seed(Mode::Good, 3),
    ];
    let addresses: Vec<_> = seeds.iter().map(|p| p.0).collect();
    s.prefetch_peers(
        options(),
        Peers::Known(&addresses),
        &sparse(),
        &mut r,
        |_, _| true,
    )
    .unwrap();
    for (_, h) in seeds {
        h.join().unwrap();
    }
    assert_eq!(
        (r.failures, r.rejected_bytes, r.payload_bytes),
        (4, 16384, 33499 + 16384 + 7)
    );
    assert_eq!(
        s.read(G as u64..2 * G as u64, None).unwrap(),
        data[G..2 * G]
    );
}
#[test]
fn tracker_and_revoke() {
    let data = sample_bytes();
    let (a, h) = seed(Mode::Good, 3);
    let listing=serde_json::json!({"format":"kn-peers/1","root":blake3::hash(&data).to_string(),"size":SIZE,"piece_length":262144,"info_hash":"03".repeat(20),"peers":[{"ip":"127.0.0.1","port":a.port()}]}).to_string().into_bytes();
    let (base, log) = server(vec![(200, outboard(&data)), (200, listing), (403, vec![])]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);
    s.prepare_import(1 << 20, None).unwrap();
    let mut r = PeerReport::default();
    let run = |r: &mut PeerReport| {
        s.prefetch_peers(
            options(),
            Peers::Tracker {
                namespace: "test",
                pass: "grant",
                approve: &mut |ip| ip == a,
            },
            &sparse(),
            r,
            |_, _| true,
        )
    };
    run(&mut r).unwrap();
    h.join().unwrap();
    assert_eq!(r.payload_bytes, 33499);
    assert!(matches!(run(&mut r), Err(Error::Status(403))));
    assert_eq!(r.cached_bytes, 0);
    let log = log.join().unwrap();
    assert!(log[1].contains("/peers/") && log[1].contains("authorization: bearer grant"));
    assert!(!log[0].contains("grant"));
}
#[test]
fn full() {
    let data = sample_bytes();
    let (base, log) = server(vec![(200, outboard(&data))]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);
    let mut r = PeerReport::default();
    let (a, h) = seed(Mode::Good, 129);
    let t = Instant::now();
    s.prefetch_peers(
        options(),
        Peers::Known(&[a]),
        &[range(0, SIZE)],
        &mut r,
        |_, _| true,
    )
    .unwrap();
    eprintln!("peer import {:?} {r:?}", t.elapsed());
    assert_eq!(r.payload_bytes, SIZE as u64);
    assert_eq!(h.join().unwrap().len(), 129);
    let path = dir.path().join("assembled");
    s.download(&path, None, |_, _| true).unwrap();
    assert_eq!(fs::read(path).unwrap(), data);
    assert!(log.join().unwrap()[0].contains("outboard"));
}

#[test]
fn policy_limits_and_pause_before_connect() {
    let c = Client::new("http://127.0.0.1:1").unwrap();
    let proxy = c.with_proxy("http://127.0.0.1:2", None).unwrap();
    let endpoints = ["127.0.0.1:3".parse().unwrap()];
    let mut r = PeerReport::default();
    let session = |client: &Client, access| {
        client
            .blob([7; 32], SIZE as u64, access)
            .unwrap()
            .session(0)
            .unwrap()
    };
    for s in [
        session(&proxy, Access::Public),
        session(
            &c,
            Access::Private {
                issuer: "a",
                namespace: "test",
                owner: "b",
                scope: "c",
                passport: "secret",
            },
        ),
    ] {
        assert!(matches!(
            s.prefetch_peers(
                options(),
                Peers::Known(&endpoints),
                &sparse(),
                &mut r,
                |_, _| true
            ),
            Err(Error::Invalid)
        ));
    }
    let s = session(&c, Access::Public);
    let mut o = options();
    o.payload_budget = 33498;
    assert!(matches!(
        s.prefetch_peers(o, Peers::Known(&endpoints), &sparse(), &mut r, |_, _| true),
        Err(Error::Limit)
    ));
    s.pause(true);
    let mut calls = 0;
    assert!(matches!(
        s.prefetch_peers(
            options(),
            Peers::Known(&endpoints),
            &sparse(),
            &mut r,
            |_, _| {
                calls += 1;
                calls == 1
            }
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!((r.metadata_requests, r.connections), (0, 0));
}

#[test]
fn foreground_during_stalled_peer() {
    let data = sample_bytes();
    let (base, log) = server(vec![
        (200, outboard(&data)),
        (200, answer(&data, 2 * M, SIZE)),
    ]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);
    s.prepare_import(1 << 20, None).unwrap();
    let (sent, ready) = std::sync::mpsc::channel();
    let (resume, go) = std::sync::mpsc::channel();
    let (a, h) = seed_with_hook(Mode::Good, 1, move || {
        sent.send(()).unwrap();
        go.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let mut r = PeerReport::default();
            let mut o = options();
            o.timeout_ms = 6000;
            s.prefetch_peers(o, Peers::Known(&[a]), &[range(G, G)], &mut r, |_, _| true)
                .unwrap();
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut times = vec![];
        for _ in 0..1502 {
            let t = Instant::now();
            let tail = s.read(2 * M as u64..SIZE as u64, None).unwrap();
            times.push(t.elapsed().as_nanos());
            assert_eq!(tail, data[2 * M..]);
        }
        resume.send(()).unwrap();
        worker.join().unwrap();
        let cold = times.remove(0);
        times.sort_unstable();
        eprintln!(
            "foreground cold {cold} ns, warm p50 {} ns p95 {} ns",
            times[750], times[1425]
        );
    });
    assert_eq!(h.join().unwrap(), [G]);
    assert_eq!(log.join().unwrap().len(), 2);
}
