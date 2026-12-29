// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{PeerOptions, PeerReport, Peers, scan::Extent};
use std::{
    io::Read,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub(super) fn options() -> PeerOptions {
    PeerOptions {
        info_hash: [3; 20],
        peer_id: [4; 20],
        piece_length: 262144,
        timeout_ms: 2000,
        tree_bytes: 1 << 20,
        payload_budget: 4 << 20,
    }
}
pub(super) fn range(offset: usize, len: usize) -> Extent {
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
pub(super) enum Mode {
    Good,
    Corrupt,
    WrongHash,
    WrongOffset,
    Truncated,
}
pub(super) fn seed(mode: Mode, count: usize) -> (SocketAddr, thread::JoinHandle<Vec<usize>>) {
    seed_with_hook(mode, count, || {})
}
pub(super) fn seed_with_hook(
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
                if count == usize::MAX {
                    if s.read(&mut q[..1]).unwrap() == 0 {
                        break;
                    }
                    s.read_exact(&mut q[1..]).unwrap();
                } else {
                    s.read_exact(&mut q).unwrap();
                }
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
        let t = kitsunebi_http::selection::delivery::Target {
            root: [7; 32],
            size: SIZE as u64,
            scope: [0; 32],
            representation: 0,
        };
        assert!(matches!(
            s.prepare_peer_route(
                t,
                options(),
                endpoints[0],
                &sparse(),
                1,
                1,
                &mut Default::default()
            ),
            Err(Error::Invalid)
        ));
        let announce = kitsunebi_http::UdpAnnounce {
            downloaded: 0,
            left: SIZE as u64,
            uploaded: 0,
            key: 17,
            event: 2,
            port: 6881,
        };
        assert!(matches!(
            s.announce_udp(endpoints[0], options(), announce),
            Err(Error::Invalid)
        ));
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

#[test]
fn parallel_distinct_requests_retry_and_budget() {
    for spare in [0, G as u64] {
        let data = sample_bytes();
        let (base, _) = server(vec![(200, outboard(&data))]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (a, h) = seed_with_hook(Mode::Corrupt, 1, move || {
            rx.recv_timeout(Duration::from_secs(2)).unwrap()
        });
        let mut signal = Some(tx);
        let (b, k) = seed_with_hook(Mode::Good, if spare == 0 { 1 } else { 3 }, move || {
            if let Some(tx) = signal.take() {
                tx.send(()).unwrap()
            }
        });
        let mut o = options();
        o.payload_budget = 33499 + spare;
        let mut r = PeerReport::default();
        let res =
            s.prefetch_peers_parallel(o, Peers::Known(&[a, b]), &sparse(), 2, &mut r, |_, _| true);
        if spare == 0 {
            assert!(matches!(res, Err(Error::Limit)));
        } else {
            res.unwrap();
        }
        assert_eq!(h.join().unwrap(), [G]);
        assert_eq!(
            k.join().unwrap(),
            if spare == 0 {
                vec![64 * G]
            } else {
                vec![64 * G, G, 2 * M]
            }
        );
        assert_eq!(r.connections, 2);
        assert_eq!(r.rejected_bytes, G as u64);
        assert!(r.payload_bytes <= o.payload_budget);
    }
}

#[test]
fn udp_tracker_v4_v6_and_invalid_reply() {
    use kitsunebi_http::UdpAnnounce;
    use std::net::UdpSocket;
    let c = Client::new("http://127.0.0.1:1").unwrap();
    let s = c
        .blob([7; 32], SIZE as u64, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    let a = UdpAnnounce {
        downloaded: 0,
        left: SIZE as u64,
        uploaded: 0,
        key: 17,
        event: 2,
        port: 6881,
    };
    for (bind, bad) in [
        ("127.0.0.1:0", false),
        ("[::1]:0", false),
        ("127.0.0.1:0", true),
    ] {
        let Ok(socket) = UdpSocket::bind(bind) else {
            assert!(bind.starts_with('['));
            continue;
        };
        let endpoint = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = thread::spawn(move || {
            let mut buf = [0; 512];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(n, 16);
            assert_eq!(&buf[..8], &0x41727101980u64.to_be_bytes());
            let mut connect = buf[8..16].to_vec();
            connect.extend([5; 8]);
            connect[4] ^= 1;
            socket.send_to(&connect, from).unwrap();
            connect[4] ^= 1;
            socket.send_to(&connect, from).unwrap();
            let (n, src) = socket.recv_from(&mut buf).unwrap();
            assert_eq!((n, src), (98, from));
            assert_eq!(buf[..8], [5; 8]);
            assert_eq!(buf[16..36], [3; 20]);
            assert_eq!(buf[36..56], [4; 20]);
            assert_eq!(buf[64..72], (SIZE as u64).to_be_bytes());
            assert_eq!(buf[80..84], 2u32.to_be_bytes());
            assert_eq!(buf[96..98], 6881u16.to_be_bytes());
            let mut reply = buf[8..16].to_vec();
            for v in [120u32, 2, 9] {
                reply.extend(v.to_be_bytes())
            }
            for _ in 0..2 {
                match endpoint.ip() {
                    std::net::IpAddr::V4(ip) => reply.extend(ip.octets()),
                    std::net::IpAddr::V6(ip) => reply.extend(ip.octets()),
                }
                reply.extend(6882u16.to_be_bytes());
            }
            if bad {
                reply.pop();
            }
            socket.send_to(&reply, from).unwrap();
        });
        let result = s.announce_udp(endpoint, options(), a);
        server.join().unwrap();
        if bad {
            assert!(matches!(result, Err(Error::Integrity)));
            continue;
        }
        let r = result.unwrap();
        assert_eq!((r.interval, r.leechers, r.seeders), (120, 2, 9));
        assert_eq!(r.peers, [SocketAddr::new(endpoint.ip(), 6882)]);
    }
}

#[test]
fn parallel_latency() {
    let data = sample_bytes();
    for width in [1usize, 2, 4] {
        let (base, log) = server(vec![(200, outboard(&data))]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let seeds: Vec<_> = (0..width)
            .map(|i| {
                seed_with_hook(Mode::Good, (129 - i).div_ceil(width), || {
                    thread::sleep(Duration::from_millis(5))
                })
            })
            .collect();
        let endpoints: Vec<_> = seeds.iter().map(|seed| seed.0).collect();
        let mut r = PeerReport::default();
        let t = Instant::now();
        s.prefetch_peers_parallel(
            options(),
            Peers::Known(&endpoints),
            &[range(0, SIZE)],
            width,
            &mut r,
            |_, _| true,
        )
        .unwrap();
        eprintln!("width={width} {:?} {r:?}", t.elapsed());
        let mut offsets = vec![];
        for (_, h) in seeds {
            offsets.extend(h.join().unwrap())
        }
        offsets.sort_unstable();
        assert_eq!(offsets, (0..SIZE).step_by(G).collect::<Vec<_>>());
        assert_eq!(r.accepted_bytes, SIZE as u64);
        assert_eq!(r.payload_bytes, SIZE as u64);
        let path = dir.path().join("assembled");
        s.download(&path, None, |_, _| true).unwrap();
        assert_eq!(fs::read(path).unwrap(), data);
        assert_eq!(log.join().unwrap().len(), 1);
    }
}

mod adaptive {
    use super::*;
    use kitsunebi_http::{AdaptiveReport, AdaptiveSources};

    fn sources(addr: &[SocketAddr]) -> AdaptiveSources<'_> {
        AdaptiveSources {
            options: options(),
            peers: (!addr.is_empty()).then_some(Peers::Known(addr)),
            local: None,
            http_budget: SIZE as u64,
        }
    }

    #[test]
    fn mixed_resume() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let path = dir.path().join("candidate");
        let mut local = data[..2 * M].to_vec();
        local[64 * G] ^= 1;
        fs::write(&path, local).unwrap();
        let (base, log) = server(vec![
            (200, outboard(&data)),
            (200, answer(&data, 2 * M, SIZE)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (a, h) = seed(Mode::Good, 1);
        let mut src = sources(std::slice::from_ref(&a));
        src.local = Some(&path);
        src.options.payload_budget = G as u64;
        let mut r = AdaptiveReport::default();
        s.prefetch_adaptive(src, &sparse(), &mut r, |_, _| true)
            .unwrap();
        assert_eq!(h.join().unwrap(), [64 * G]);
        assert_eq!(log.join().unwrap().len(), 2);
        assert_eq!(
            (
                r.local.verified_bytes,
                r.tcp.verified_bytes,
                r.http.verified_bytes
            ),
            (16384, 16384, 731)
        );
        assert_eq!(r.http_reserved, 731);
        assert_eq!(
            s.read(M as u64..(M + G) as u64, None).unwrap(),
            data[M..M + G]
        );
        s.prefetch_adaptive(sources(&[]), &sparse(), &mut r, |_, _| true)
            .unwrap();
        assert_eq!(r.peer.cached_bytes, 33499);
        assert_eq!(r.http.attempts, 0);
    }

    #[test]
    fn slow_tcp_switches_to_http() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let mut replies = vec![(200, outboard(&data))];
        for i in 1..5 {
            replies.push((200, answer(&data, i * G, (i + 1) * G)))
        }
        let (base, log) = server(replies);
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (a, h) = seed_with_hook(Mode::Good, 1, || thread::sleep(Duration::from_millis(100)));
        let mut r = AdaptiveReport::default();
        s.prefetch_adaptive(sources(&[a]), &[range(0, 5 * G)], &mut r, |_, _| true)
            .unwrap();
        assert_eq!(h.join().unwrap(), [0]);
        assert_eq!(log.join().unwrap().len(), 5);
        assert_eq!((r.tcp.attempts, r.http.attempts, r.switches), (1, 4, 1));
        eprintln!("slow TCP {r:?}");
    }

    #[test]
    fn corrupt_peer_fallback_and_http_deny() {
        for status in [200, 403] {
            let data = sample_bytes();
            let dir = tempdir().unwrap();
            let (base, log) = server(vec![(200, outboard(&data)), (status, answer(&data, 0, G))]);
            let s = public_session(&base, dir.path(), &data);
            s.prepare_import(1 << 20, None).unwrap();
            let (a, h) = seed(Mode::Corrupt, 1);
            let mut r = AdaptiveReport::default();
            let result = s.prefetch_adaptive(sources(&[a]), &[range(0, G)], &mut r, |_, _| true);
            assert_eq!(h.join().unwrap(), [0]);
            assert_eq!(log.join().unwrap().len(), 2);
            assert_eq!((r.peer.rejected_bytes, r.tcp.failures), (G as u64, 1));
            if status == 403 {
                assert!(matches!(result, Err(Error::Status(403))));
                assert_eq!(r.http.verified_bytes, 0)
            } else {
                result.unwrap();
                assert_eq!(s.read(0..G as u64, None).unwrap(), data[..G]);
            }
        }
    }

    #[test]
    fn urgent_read_and_cancel_during_http() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (sent, ready) = std::sync::mpsc::channel();
        let (resume, go) = std::sync::mpsc::channel();
        let (base, log) = server_with_hook(vec![(200, answer(&data, 0, G))], move |_| {
            sent.send(()).unwrap();
            go.recv_timeout(Duration::from_secs(5)).unwrap()
        });
        let s = public_session(&base, dir.path(), &data);
        // Warm an unrelated group before holding the background HTTP response.
        let (other, tree_log) = server(vec![(200, outboard(&data))]);
        public_session(&other, dir.path(), &data)
            .import_range((2 * M) as u64, &data[2 * M..], 1 << 20, None)
            .unwrap();
        tree_log.join().unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut r = AdaptiveReport::default();
                let result =
                    s.prefetch_adaptive(sources(&[]), &[range(0, 2 * G)], &mut r, |done, _| {
                        done == 0
                    });
                assert!(matches!(result, Err(Error::Cancelled)));
                assert_eq!(r.http.verified_bytes, G as u64);
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            s.pause(true);
            assert_eq!(
                s.read((2 * M) as u64..SIZE as u64, None).unwrap(),
                data[2 * M..]
            );
            resume.send(()).unwrap();
            worker.join().unwrap();
            s.pause(false);
        });
        assert_eq!(log.join().unwrap().len(), 1);
        assert_eq!(s.read(0..G as u64, None).unwrap(), data[..G]);
    }

    #[test]
    fn metadata_denial_is_terminal_and_limit_allows_verified() {
        let data = sample_bytes();
        for status in [403, 404] {
            let dir = tempdir().unwrap();
            let local = dir.path().join("candidate");
            fs::write(&local, &data).unwrap();
            let mut replies = vec![(status, vec![])];
            if status == 404 {
                replies.push((200, answer(&data, 0, G)))
            }
            let (base, log) = server(replies);
            let s = public_session(&base, dir.path(), &data);
            let mut src = sources(&[]);
            src.local = Some(&local);
            src.options.tree_bytes = 0;
            let mut r = AdaptiveReport::default();
            let result = s.prefetch_adaptive(src, &[range(0, G)], &mut r, |_, _| true);
            if status == 403 {
                assert!(matches!(result, Err(Error::Status(403))));
                assert_eq!(r.http.attempts, 0);
            } else {
                result.unwrap();
                assert_eq!((r.proof_fallbacks, r.http.verified_bytes), (1, G as u64));
            }
            log.join().unwrap();
        }
    }
    #[test]
    fn slow_http_and_failure_return_to_live_peer() {
        for status in [200, 503, 403] {
            let data = sample_bytes();
            let dir = tempdir().unwrap();
            let (base, log) = server_with_hook(
                vec![(200, outboard(&data)), (status, answer(&data, G, 2 * G))],
                move |n| {
                    if n == 2 && status == 200 {
                        thread::sleep(Duration::from_millis(100))
                    }
                },
            );
            let s = public_session(&base, dir.path(), &data);
            s.prepare_import(1 << 20, None).unwrap();
            let count = match status {
                200 => 4,
                503 => 5,
                _ => 1,
            };
            let (a, h) = seed(Mode::Good, count);
            let mut r = AdaptiveReport::default();
            let t = Instant::now();
            let result =
                s.prefetch_adaptive(sources(&[a]), &[range(0, 5 * G)], &mut r, |_, _| true);
            eprintln!("HTTP {status} {:?} {r:?}", t.elapsed());
            let actual = h.join().unwrap();
            assert_eq!(log.join().unwrap().len(), 2);
            assert_eq!(r.http.attempts, 1);
            if status == 403 {
                assert!(matches!(result, Err(Error::Status(403))));
                assert_eq!(actual, [0]);
            } else {
                result.unwrap();
                assert_eq!(r.switches, 2);
                assert_eq!(
                    actual,
                    if status == 200 {
                        vec![0, 2 * G, 3 * G, 4 * G]
                    } else {
                        vec![0, G, 2 * G, 3 * G, 4 * G]
                    }
                );
                assert_eq!(s.read(0..5 * G as u64, None).unwrap(), data[..5 * G]);
            }
        }
    }

    #[test]
    fn no_network_content_when_local_is_valid_and_explicit_budget_is_zero() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let local = dir.path().join("base");
        fs::write(&local, &data).unwrap();
        let (base, log) = server(vec![(200, outboard(&data))]);
        let s = public_session(&base, dir.path(), &data);
        let mut src = sources(&[]);
        src.local = Some(&local);
        src.http_budget = 0;
        let mut r = AdaptiveReport::default();
        s.prefetch_adaptive(src, &[range(0, SIZE)], &mut r, |_, _| true)
            .unwrap();
        assert_eq!(r.local.verified_bytes, SIZE as u64);
        assert_eq!(r.http.attempts, 0);
        assert_eq!(r.peer.metadata_bytes, 8192);
        let dest = dir.path().join("result");
        s.download(&dest, None, |_, _| true).unwrap();
        assert_eq!(fs::read(dest).unwrap(), data);
        assert_eq!(log.join().unwrap().len(), 1);
    }
    #[test]
    fn mirrors_retry_only_inside_budget() {
        let data = sample_bytes();
        for attempts in [1, 2] {
            let (origin, first) = server(vec![(503, vec![])]);
            let (mirror, second) = server(if attempts == 2 {
                vec![(200, answer(&data, 0, G))]
            } else {
                vec![]
            });
            let c = Client::new(&origin)
                .unwrap()
                .with_mirrors(&[&mirror])
                .unwrap();
            let s = c
                .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
                .unwrap()
                .session(0)
                .unwrap();
            let mut src = sources(&[]);
            src.http_budget = attempts * G as u64;
            let mut r = AdaptiveReport::default();
            let result = s.prefetch_adaptive(src, &[range(0, G)], &mut r, |_, _| true);
            if attempts == 1 {
                assert!(matches!(result, Err(Error::Status(503))))
            } else {
                result.unwrap();
                assert_eq!(s.read(0..G as u64, None).unwrap(), data[..G]);
            }
            assert_eq!(r.http_reserved, attempts * G as u64);
            assert_eq!(first.join().unwrap().len(), 1);
            assert_eq!(second.join().unwrap().len() as u64, attempts - 1);
        }
    }
    #[test]
    fn parallel_mixed_refills_without_barrier() {
        use std::sync::mpsc::channel;
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let local = dir.path().join("candidate");
        fs::write(&local, &data).unwrap();
        let (ready, events) = channel();
        let (release_http, wait_http) = channel();
        let (release_tcp, wait_tcp) = channel();
        let http = ready.clone();
        let (base, log) = server_with_hook(
            vec![(200, outboard(&data)), (200, answer(&data, 2 * G, 3 * G))],
            move |n| {
                if n == 2 {
                    http.send("http").unwrap();
                    wait_http.recv_timeout(Duration::from_secs(5)).unwrap()
                }
            },
        );
        let (a, h) = seed_with_hook(Mode::Good, 1, move || {
            ready.send("tcp").unwrap();
            wait_tcp.recv_timeout(Duration::from_secs(5)).unwrap()
        });
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut src = sources(std::slice::from_ref(&a));
                src.local = Some(&local);
                let mut r = AdaptiveReport::default();
                s.prefetch_adaptive_parallel(src, &[range(0, 4 * G)], 3, &mut r, |_, _| true)
                    .unwrap();
                r
            });
            for _ in 0..2 {
                events.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            let start = Instant::now();
            while s.adaptive_stats().local.verified_bytes < 2 * G as u64 {
                assert!(start.elapsed() < Duration::from_secs(4));
                thread::sleep(Duration::from_millis(1))
            }
            // Both network sources are still stalled. Local work must already be readable.
            assert_eq!(
                s.read(3 * G as u64..4 * G as u64, None).unwrap(),
                data[3 * G..4 * G]
            );
            release_http.send(()).unwrap();
            release_tcp.send(()).unwrap();
            let r = worker.join().unwrap();
            assert_eq!(
                (
                    r.local.verified_bytes,
                    r.tcp.verified_bytes,
                    r.http.verified_bytes
                ),
                (32768, 16384, 16384)
            );
        });
        assert_eq!(s.adaptive_stats().peak_in_flight, 3);
        assert_eq!(h.join().unwrap(), [G]);
        assert_eq!(log.join().unwrap().len(), 2);
        assert_eq!(s.read(0..4 * G as u64, None).unwrap(), data[..4 * G]);
    }

    #[test]
    fn parallel_urgent_joins_middle_of_range() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![(200, outboard(&data)), (200, answer(&data, 0, G))]);
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (ready, started) = std::sync::mpsc::channel();
        let (resume, go) = std::sync::mpsc::channel();
        let (a, h) = seed_with_hook(Mode::Good, 1, move || {
            ready.send(()).unwrap();
            go.recv_timeout(Duration::from_secs(5)).unwrap()
        });
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut src = sources(std::slice::from_ref(&a));
                src.options.timeout_ms = 6000;
                let mut r = AdaptiveReport::default();
                s.prefetch_adaptive_parallel(src, &[range(G, G)], 2, &mut r, |_, _| true)
                    .unwrap();
                assert_eq!(r.peer.requests, 1);
            });
            started.recv_timeout(Duration::from_secs(5)).unwrap();
            s.pause(true);
            let reader = scope.spawn(|| s.read(0..2 * G as u64, None).unwrap());
            let start = Instant::now();
            while s.adaptive_stats().joined_reads == 0 {
                assert!(start.elapsed() < Duration::from_secs(4));
                thread::sleep(Duration::from_millis(1))
            }
            resume.send(()).unwrap();
            assert_eq!(reader.join().unwrap(), data[..2 * G]);
            worker.join().unwrap();
            s.pause(false);
        });
        assert_eq!(h.join().unwrap(), [G]);
        assert_eq!(requested(log.join().unwrap()[1..].to_vec()), [(0, G)]);
        assert_eq!(s.adaptive_stats().joined_reads, 1);
    }

    #[test]
    fn parallel_history_across_calls() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![
            (200, outboard(&data)),
            (200, answer(&data, G, 2 * G)),
            (200, answer(&data, 2 * G, 3 * G)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (a, h) = seed_with_hook(Mode::Good, 1, || thread::sleep(Duration::from_millis(100)));
        let mut r = AdaptiveReport::default();
        s.prefetch_adaptive_parallel(sources(&[a]), &[range(0, 2 * G)], 2, &mut r, |_, _| true)
            .unwrap();
        assert_eq!(h.join().unwrap(), [0]);
        assert_eq!(s.adaptive_stats().reused_estimates, 0);
        s.prefetch_adaptive(sources(&[a]), &[range(2 * G, G)], &mut r, |_, _| true)
            .unwrap();
        let stats = s.adaptive_stats();
        assert_eq!(
            (
                stats.reused_estimates,
                stats.tcp.attempts,
                stats.http.attempts
            ),
            (2, 1, 2)
        );
        assert_eq!(r.tcp.attempts, 0);
        assert_eq!(log.join().unwrap().len(), 3);
    }

    #[test]
    fn parallel_cancel_drains_and_resumes() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![
            (200, outboard(&data)),
            (200, answer(&data, G, 2 * G)),
            (200, answer(&data, 2 * G, 3 * G)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        s.prepare_import(1 << 20, None).unwrap();
        let (a, h) = seed(Mode::Good, 1);
        let mut r = AdaptiveReport::default();
        let ranges = [range(0, 3 * G)];
        let res = s.prefetch_adaptive_parallel(sources(&[a]), &ranges, 2, &mut r, |n, _| n == 0);
        assert!(matches!(res, Err(Error::Cancelled)));
        assert_eq!(r.http.verified_bytes + r.tcp.verified_bytes, 2 * G as u64);
        assert_eq!(h.join().unwrap(), [0]);
        s.prefetch_adaptive_parallel(sources(&[]), &ranges, 2, &mut r, |_, _| true)
            .unwrap();
        assert_eq!((r.peer.cached_bytes, r.http_reserved), (32768, 16384));
        assert_eq!(log.join().unwrap().len(), 3);
    }
    #[test]
    fn parallel_benchmark() {
        use std::net::TcpStream;
        for width in [1, 2] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let data = sample_bytes();
            let bytes = data.clone();
            let http = thread::spawn(move || {
                let tree = outboard(&bytes);
                let mut offsets = vec![];
                loop {
                    let (mut socket, _) = l.accept().unwrap();
                    let mut reader = BufReader::new(&socket);
                    let mut headers = String::new();
                    while !headers.ends_with("\r\n\r\n") {
                        assert!(reader.read_line(&mut headers).unwrap() > 0)
                    }
                    if headers.starts_with("STOP") {
                        return offsets;
                    }
                    let body = if headers.contains("/outboard") {
                        tree.clone()
                    } else {
                        let (at, end) = requested(vec![headers.to_ascii_lowercase()])[0];
                        offsets.push(at);
                        thread::sleep(Duration::from_millis(5));
                        answer_from_tree(&bytes, at, end, &tree)
                    };
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    socket.write_all(&body).unwrap()
                }
            });
            let dir = tempdir().unwrap();
            let s = public_session(&format!("http://{addr}"), dir.path(), &data);
            s.prepare_import(1 << 20, None).unwrap();
            let (a, tcp) = seed_with_hook(Mode::Good, usize::MAX, || {
                thread::sleep(Duration::from_millis(5))
            });
            let mut r = AdaptiveReport::default();
            let start = Instant::now();
            s.prefetch_adaptive_parallel(
                sources(&[a]),
                &[range(0, SIZE)],
                width,
                &mut r,
                |_, _| true,
            )
            .unwrap();
            eprintln!(
                "mixed width={width} elapsed={:?} http={} tcp={} peak={}",
                start.elapsed(),
                r.http.attempts,
                r.tcp.attempts,
                s.adaptive_stats().peak_in_flight
            );
            TcpStream::connect(addr)
                .unwrap()
                .write_all(b"STOP\r\n\r\n")
                .unwrap();
            let mut offsets = http.join().unwrap();
            offsets.extend(tcp.join().unwrap());
            offsets.sort_unstable();
            assert_eq!(offsets, (0..SIZE).step_by(G).collect::<Vec<_>>());
            let path = dir.path().join("assembled");
            s.download(&path, None, |_, _| true).unwrap();
            assert_eq!(fs::read(path).unwrap(), data);
        }
    }
}
