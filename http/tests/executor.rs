// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{self, Step};
use kitsunebi_http::{Access, Client, Error, Session, queue::InstallQueue, selection::delivery::*};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};
const G: u64 = tree::GROUP as u64;
const REV: Revision = Revision {
    installation: 1,
    generation: 0,
    snapshot: [1; 32],
};
fn target(data: &[u8]) -> Target {
    Target {
        root: *blake3::hash(data).as_bytes(),
        size: data.len() as u64,
        scope: [2; 32],
        representation: 0,
    }
}
fn request(t: Target, id: u64) -> Request {
    Request {
        target: t,
        consumer: id,
        required: true,
        rank: 0,
        offset: 0,
        len: t.size,
    }
}
fn make(jobs: &[Request]) -> Plan {
    plan(
        REV,
        jobs,
        Coverage {
            revision: REV,
            ranges: &[],
        },
    )
    .unwrap()
}
fn local(data: &[u8]) -> Session {
    let dir = tempfile::tempdir().unwrap();
    let mut b = tree::TreeBuilder::new();
    let mut tree = b.update(data);
    tree.extend(b.finish().1);
    let path = dir.path().join("data");
    let out = dir.path().join("tree");
    std::fs::write(&path, data).unwrap();
    std::fs::write(&out, tree).unwrap();
    Session::from_files(
        target(data).root,
        data.len() as u64,
        &path,
        Some(&out),
        None,
    )
    .unwrap()
}

#[test]
fn shared_http_response_and_failure() {
    for corrupt in [false, true] {
        let data = vec![43; G as usize + 731];
        let t = target(&data);
        let mut b = tree::TreeBuilder::new();
        let mut tree = b.update(&data);
        tree.extend(b.finish().1);
        let mut body = t.size.to_le_bytes().to_vec();
        for step in tree::plan(t.size, 0, t.size).2 {
            match step {
                Step::Parent(p) => body.extend(&tree[p as usize..][..64]),
                Step::Leaf(p, n) => body.extend(&data[p as usize..][..n]),
            }
        }
        if corrupt {
            body[8] ^= 1
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let session = Client::new(&format!("http://{}", listener.local_addr().unwrap()))
            .unwrap()
            .blob(t.root, t.size, Access::Public)
            .unwrap()
            .session(0)
            .unwrap();
        let q = InstallQueue::new(1, t.size, 0).unwrap();
        let ex = Executor::new(&q, REV, [(t, &session)]).unwrap();
        let token = Cancellation::default();
        let tokens = BTreeMap::from([(1, token.clone())]);
        thread::scope(|scope| {
            let first = scope.spawn(|| {
                ex.execute(&make(&[request(t, 1)]), &tokens, |_, _, _| panic!())
                    .unwrap()
            });
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut headers).unwrap() > 0)
            }
            assert!(headers.contains("/verified "));
            let second = scope.spawn(|| {
                ex.execute(
                    &make(&[Request {
                        offset: G + 7,
                        len: 724,
                        ..request(t, 2)
                    }]),
                    &BTreeMap::new(),
                    |_, s, bytes| {
                        assert_eq!(s.offset, G + 7);
                        assert_eq!(bytes, &data[G as usize + 7..]);
                        Ok(())
                    },
                )
                .unwrap()
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            while ex.joins() == 0 {
                assert!(Instant::now() < deadline);
                thread::yield_now()
            }
            if !corrupt {
                token.cancel()
            }
            drop(listener);
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
            drop(socket);
            let a = first.join().unwrap();
            let b = second.join().unwrap();
            assert_eq!(q.stats().calls, [0, 1, 0]);
            assert_eq!(b.joins, 1);
            if corrupt {
                let err = a.consumers[&1].error.as_ref().unwrap();
                assert!(matches!(**err, Error::Integrity));
                assert!(Arc::ptr_eq(err, b.consumers[&2].error.as_ref().unwrap()));
            } else {
                assert!(matches!(
                    a.consumers[&1].error.as_deref(),
                    Some(Error::Cancelled)
                ));
                assert_eq!(b.consumers[&2].delivered, 724);
                assert_eq!(session.stats().read_bytes, t.size);
            }
        });
    }
}
#[test]
fn split_fanout_and_independent_writers() {
    let data: Vec<_> = (0..2 * G + 731).map(|i| (i % 251) as u8).collect();
    let t = target(&data);
    let session = local(&data);
    let q = InstallQueue::new(2, G, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &session)]).unwrap();
    let cancel = Cancellation::default();
    let p = make(&[request(t, 1), request(t, 2), request(t, 3), request(t, 4)]);
    let mut outputs = [Vec::new(), Vec::new()];
    let r = ex
        .execute(&p, &BTreeMap::from([(3, cancel.clone())]), |_, s, b| {
            match s.consumer {
                2 => return Err(Error::Io(std::io::Error::other("full"))),
                3 => cancel.cancel(),
                id => outputs[(id == 4) as usize].extend_from_slice(b),
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(r.reads, 3);
    assert_eq!(session.stats().read_bytes, t.size);
    assert_eq!(q.stats().peak_bytes, G);
    assert_eq!(outputs[0], data);
    assert_eq!(outputs[1], data);
    outputs[0][0] ^= 1;
    assert_eq!(target(&outputs[1]), t);
    assert_eq!(r.consumers[&3].delivered, G);
    assert!(matches!(
        r.consumers[&2].error.as_deref(),
        Some(Error::Io(_))
    ));
    assert!(matches!(
        r.consumers[&3].error.as_deref(),
        Some(Error::Cancelled)
    ));
}
#[test]
fn admission_and_generation() {
    let data = vec![5; G as usize];
    let t = target(&data);
    let session = local(&data);
    let p = make(&[Request {
        required: false,
        ..request(t, 0)
    }]);
    let small = InstallQueue::new(1, G - 1, 0).unwrap();
    assert!(matches!(
        Executor::new(&small, REV, [(t, &session)])
            .unwrap()
            .execute(&p, &BTreeMap::new(), |_, _, _| Ok(())),
        Err(Error::Limit)
    ));
    let q = InstallQueue::new(1, G, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &session)]).unwrap();
    let token = Cancellation::default();
    let tokens = BTreeMap::from([(0, token.clone())]);
    q.pause(true);
    thread::scope(|scope| {
        let worker = scope.spawn(|| ex.execute(&p, &tokens, |_, _, _| panic!()).unwrap());
        thread::sleep(Duration::from_millis(30));
        token.cancel();
        assert!(matches!(
            worker.join().unwrap().consumers[&0].error.as_deref(),
            Some(Error::Cancelled)
        ));
    });
    assert_eq!(q.stats().peak_bytes, 0);
    q.pause(false);
    let (tx, rx) = mpsc::channel();
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            ex.execute(&p, &BTreeMap::new(), |_, _, _| {
                tx.send(()).unwrap();
                thread::sleep(Duration::from_millis(50));
                Ok(())
            })
            .unwrap()
        });
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(q.freeze(), 0);
        assert_eq!(worker.join().unwrap().consumers[&0].delivered, G);
    });
    q.resume(1).unwrap();
    assert!(matches!(
        ex.execute(&p, &tokens, |_, _, _| panic!()),
        Err(Error::Stale)
    ));
    let private = Client::new("http://127.0.0.1:1")
        .unwrap()
        .blob(
            t.root,
            t.size,
            Access::Private {
                issuer: "a",
                namespace: "test",
                owner: "b",
                scope: "c",
                passport: "test",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    assert!(matches!(
        Executor::new(&q, REV, [(t, &private)]),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        Executor::new(&q, REV, [(Target { size: 1, ..t }, &session)]),
        Err(Error::Invalid)
    ));
}

#[test]
fn paused_background_does_not_block_required_or_cancelled_subscriber() {
    let data = vec![7; G as usize];
    let t = target(&data);
    let s = local(&data);
    let q = InstallQueue::new(1, G, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
    let bg = make(&[Request {
        required: false,
        ..request(t, 1)
    }]);
    let required = make(&[request(t, 2)]);
    let token = Cancellation::default();
    let tokens = BTreeMap::from([(1, token.clone())]);
    let (tx, rx) = mpsc::channel();
    q.pause(true);
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            ex.execute(&bg, &BTreeMap::new(), |_, _, d| {
                assert_eq!(d, data);
                Ok(())
            })
        });
        let second = scope.spawn(|| ex.execute(&bg, &tokens, |_, _, _| panic!()));
        let deadline = Instant::now() + Duration::from_secs(3);
        while ex.joins() == 0 && Instant::now() < deadline {
            thread::yield_now()
        }
        token.cancel();

        scope.spawn(|| {
            let report = ex.execute(&required, &BTreeMap::new(), |_, _, d| {
                assert_eq!(d, data);
                Ok(())
            });
            tx.send(report).unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(3));
        q.pause(false);
        assert_eq!(result.unwrap().unwrap().consumers[&2].delivered, G);
        assert_eq!(first.join().unwrap().unwrap().consumers[&1].delivered, G);
        assert!(matches!(
            second.join().unwrap().unwrap().consumers[&1]
                .error
                .as_deref(),
            Some(Error::Cancelled)
        ));
        assert!(ex.joins() > 0);
    });
}

#[test]
fn last_writer_owns_permit_across_targets() {
    let a = vec![1; G as usize];
    let b = vec![2; G as usize];
    let (ta, tb) = (target(&a), target(&b));
    let (sa, sb) = (local(&a), local(&b));
    let q = InstallQueue::new(2, G, 0).unwrap();
    let ex = Executor::new(&q, REV, [(ta, &sa), (tb, &sb)]).unwrap();
    let pa = make(&[request(ta, 1)]);
    let pb = make(&[request(tb, 2)]);
    let (entered, wait) = mpsc::channel();
    let (unlock, block) = mpsc::channel();
    let token = Cancellation::default();
    let tokens = BTreeMap::from([(2, token.clone())]);
    thread::scope(|scope| {
        let exec = &ex;
        let pp = &pa;
        let worker = scope.spawn(move || {
            exec.execute(pp, &BTreeMap::new(), |_, _, _| {
                entered.send(()).unwrap();
                block.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(())
            })
            .unwrap()
        });
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
        let joined = ex
            .execute(&pa, &BTreeMap::new(), |_, _, d| {
                assert_eq!(d, a);
                Ok(())
            })
            .unwrap();
        assert_eq!(joined.joins, 1);

        let waiting = scope.spawn(|| ex.execute(&pb, &tokens, |_, _, _| panic!()).unwrap());
        thread::sleep(Duration::from_millis(30));
        token.cancel();
        assert!(matches!(
            waiting.join().unwrap().consumers[&2].error.as_deref(),
            Some(Error::Cancelled)
        ));
        assert_eq!(sb.stats().read_bytes, 0);
        unlock.send(()).unwrap();
        assert_eq!(worker.join().unwrap().consumers[&1].delivered, G);
    });
    let r = ex
        .execute(&pb, &BTreeMap::new(), |_, _, d| {
            assert_eq!(d, b);
            Ok(())
        })
        .unwrap();
    assert_eq!(r.consumers[&2].delivered, G);
    assert_eq!(q.stats().peak_bytes, G);
}
