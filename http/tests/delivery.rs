// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{self, Step};
use kitsunebi_http::{
    Client, Error,
    selection::{Component, delivery::*},
};

const G: u64 = tree::GROUP as u64;
const REV: Revision = Revision {
    snapshot: [1; 32],
    installation: 42,
    generation: 7,
};
fn target(size: u64) -> Target {
    Target {
        scope: [2; 32],
        root: [3; 32],
        size,
        representation: 0,
    }
}
fn q(target: Target, offset: u64, len: u64, consumer: u64) -> Request {
    Request {
        target,
        offset,
        len,
        consumer,
        required: false,
        rank: 5,
    }
}
fn have(ranges: &[Verified]) -> Coverage<'_> {
    Coverage {
        revision: REV,
        ranges,
    }
}

#[test]
fn sparse_tail_is_deterministic() {
    let t = target(65 * G + 731);
    let a = q(t, G, G, 1);
    let b = Request {
        required: true,
        rank: 8,
        ..q(t, G + 8, 11, 2)
    };
    let c = q(t, 64 * G, G, 1);
    let d = q(t, 65 * G, 731, 2);
    let v = Verified {
        target: t,
        offset: G,
        len: G,
    };
    let p = plan(REV, &[a, b, c, d, a], have(&[v, v])).unwrap();
    assert_eq!(p, plan(REV, &[d, c, b, a], have(&[v])).unwrap());
    let e = p.estimate();
    assert_eq!(
        (e.unique_payload, e.local_verified, e.pending),
        (33499, G, 17115)
    );
    assert_eq!(
        (e.required_payload, e.required_pending, e.requests),
        (G, 0, 1)
    );
    assert_eq!(p.runs().len(), 2);
    let tail = p.window(0, 1, 1).unwrap().next().unwrap();
    assert_eq!((tail.offset, tail.len), (65 * G, 731));
    let cold = plan(REV, &[c, b, a, d], have(&[])).unwrap();
    let w = cold.window(0, 0, 1).unwrap().next().unwrap();
    assert!(w.run.required);
    assert_eq!(w.run.rank, 8);
    assert_eq!(
        w.slices()
            .map(|s| (s.consumer, s.offset, s.len))
            .collect::<Vec<_>>(),
        [(1, G, G), (2, G + 8, 11)]
    );
}

#[test]
fn isolated_targets_and_revisions() {
    let t = target(3 * G);
    let targets = [
        t,
        Target {
            scope: [7; 32],
            ..t
        },
        Target {
            representation: 1,
            ..t
        },
        Target { root: [0; 32], ..t },
        Target { size: 2 * G, ..t },
    ];
    let qs = targets.map(|t| q(t, 3, 2, 1));
    let p = plan(
        REV,
        &qs,
        have(&[Verified {
            target: t,
            offset: 0,
            len: G,
        }]),
    )
    .unwrap();
    assert_eq!(p.estimate().pending, 4 * G);
    for rev in [
        Revision {
            generation: 8,
            ..REV
        },
        Revision {
            installation: 7,
            ..REV
        },
        Revision {
            snapshot: [0; 32],
            ..REV
        },
    ] {
        assert!(matches!(plan(rev, &qs, have(&[])), Err(Error::Stale)));
    }
}

#[test]
fn invalid_ranges_overflow_and_empty_file() {
    let t = target(G + 1);
    for r in [q(t, G, 2, 0), q(t, 0, 0, 0), q(t, u64::MAX, 1, 0)] {
        assert!(matches!(plan(REV, &[r], have(&[])), Err(Error::Invalid)));
    }
    for (offset, len) in [(0, 1), (1, G), (G, 2)] {
        assert!(matches!(
            plan(
                REV,
                &[],
                have(&[Verified {
                    target: t,
                    offset,
                    len
                }])
            ),
            Err(Error::Invalid)
        ));
    }
    let empty = plan(REV, &[q(target(0), 0, 0, 0)], have(&[])).unwrap();
    assert!(empty.runs().is_empty());
    assert_eq!(empty.requests().len(), 1);
    assert_eq!(empty.estimate().requests, 0);
    assert!(matches!(
        plan(REV, &[q(target(u64::MAX), 0, u64::MAX, 0)], have(&[])),
        Err(Error::Limit)
    ));
    let t = target(u64::MAX);
    let p = plan(REV, &[q(t, u64::MAX - 1, 1, 0)], have(&[])).unwrap();
    assert_eq!(p.estimate().pending, G - 1);
}

#[test]
fn bounded_window_on_two_tib() {
    let size = (2u64 << 40) - G + 731;
    let p = plan(REV, &[q(target(size), 0, size, 0)], have(&[])).unwrap();
    assert_eq!(p.runs().len(), 1);
    assert_eq!(p.estimate().requests, 1 << 21);
    let last = p.window(0, (1 << 27) - 1, 64).unwrap().next().unwrap();
    assert_eq!((last.offset, last.len), (size - 731, 731));
    assert_eq!(p.window(0, 0, 64).unwrap().count(), 64);
    assert!(p.window(0, 0, 65).is_err());
    assert!(p.window(0, u64::MAX, 1).is_err());
    assert!(p.window(1, 0, 1).is_err());
}

fn verified(size: u64, at: u64, end: u64) -> u64 {
    8 + tree::plan(size, at, end)
        .2
        .into_iter()
        .map(|s| match s {
            Step::Parent(_) => 64,
            Step::Leaf(_, n) => n as u64,
        })
        .sum::<u64>()
}
#[test]
fn python_reference_costs() {
    let size = 64 * G;
    let t = target(size);
    let p = plan(REV, &[q(t, 0, G, 1), q(t, 2 * G, G, 2)], have(&[])).unwrap();
    let separate = verified(size, 0, G) + verified(size, 2 * G, 3 * G);
    assert_eq!(p.estimate().transport_body, separate);
    assert_eq!(
        [separate, separate + 44 + 40 * 2, verified(size, 0, 3 * G)],
        [33552, 33676, 49608]
    );
}

#[test]
fn proof_cost_matches_tree_for_offset_windows() {
    for leaves in [
        1, 2, 3, 7, 8, 17, 63, 64, 65, 66, 95, 127, 128, 129, 130, 193, 256, 257, 511, 512, 1025,
    ] {
        for tail in [731, G] {
            let size = (leaves - 1) * G + tail;
            for first in [0, 1, 2, 7, 31, 63, 64, 65, 127, 128, leaves - 1] {
                if first >= leaves {
                    continue;
                }
                for count in [1, 2, 63, 64, 65, 129, leaves] {
                    let at = first * G;
                    let end = size.min(at + count * G);
                    let p = plan(REV, &[q(target(size), at, end - at, 0)], have(&[])).unwrap();
                    let expected = (at..end)
                        .step_by((64 * G) as usize)
                        .map(|pos| verified(size, pos, end.min(pos + 64 * G)))
                        .sum::<u64>();
                    assert_eq!(
                        p.estimate().transport_body,
                        expected,
                        "size {size}, {at}..{end}"
                    );
                }
            }
        }
    }
}

#[test]
fn overlapping_priority_and_coverage_endpoints() {
    let t = target(10 * G);
    let requests = [
        q(t, 5, 9 * G, 0),
        Request {
            required: true,
            rank: 2,
            ..q(t, G + 9, 3 * G, 1)
        },
        Request {
            rank: 1,
            ..q(t, G * 3, 3 * G, 2)
        },
    ];
    let vs = [
        Verified {
            target: t,
            offset: 0,
            len: 3 * G,
        },
        Verified {
            target: t,
            offset: G * 2,
            len: G * 2,
        },
    ];
    let p = plan(REV, &requests, have(&vs)).unwrap();
    assert_eq!(
        (
            p.estimate().required_payload,
            p.estimate().required_pending,
            p.estimate().pending
        ),
        (4 * G, G, 6 * G)
    );
    assert_eq!(p.runs()[0].offset, 4 * G);
    let mut bytes = [0; 3];
    for i in 0..p.runs().len() {
        for group in p.window(i, 0, 64).unwrap() {
            for s in group.slices() {
                bytes[s.consumer as usize] += s.len
            }
        }
    }
    assert_eq!(bytes, [9 * G, 3 * G, 3 * G]);
}

#[test]
fn resolved_paths_preserve_set_summary() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };
    let file = |path: &str, n: u8| serde_json::json!({"path":path,"blake3":blake3::Hash::from([n;32]).to_string(),"size":G});
    let part=serde_json::json!({"format":"kitsunebi-release/1","name":"part","version":"1","files":[file("b",1),file("c",2)]}).to_string();
    let root = blake3::hash(part.as_bytes());
    let top=serde_json::json!({"format":"kitsunebi-release/1","name":"top","version":"1","files":[file("a",1)],"includes":[root.to_string()]}).to_string();
    let id = Revision {
        snapshot: *blake3::hash(top.as_bytes()).as_bytes(),
        ..REV
    };
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = Client::new(&format!("http://{}", l.local_addr().unwrap())).unwrap();
    let h = thread::spawn(move || {
        for body in [&top, &part, &top, &part] {
            let (mut socket, _) = l.accept().unwrap();
            let mut headers = vec![];
            while !headers.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                headers.push(b[0]);
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap()
        }
    });
    let selected = [Component {
        root: *root.as_bytes(),
        required: 0,
    }];
    let old = c.plan_set(id.snapshot, "1", &selected, &[[1; 32]]).unwrap();
    assert_eq!(
        (
            old.objects,
            old.bytes,
            old.delta,
            old.required_bytes,
            old.required_delta,
            old.missing,
            old.playable,
            old.complete
        ),
        (2, 2 * G, G, G, 0, 1, 1, 0)
    );
    let resolved = c.resolve_set(id.snapshot, "1", &selected).unwrap();
    h.join().unwrap();
    assert_eq!(resolved.files().len(), 3);
    assert!(matches!(
        resolved.delivery_requests(REV, [0; 32], 0),
        Err(Error::Stale)
    ));
    let qs = resolved.delivery_requests(id, [0; 32], 0).unwrap();
    let vs = [Verified {
        target: qs[0].target,
        offset: 0,
        len: G,
    }];
    let p = plan(
        id,
        &qs,
        Coverage {
            revision: id,
            ranges: &vs,
        },
    )
    .unwrap();
    assert_eq!(
        (
            p.estimate().unique_payload,
            p.estimate().pending,
            p.estimate().required_pending
        ),
        (old.bytes, old.delta, old.required_delta)
    );
    assert_eq!(
        p.window(1, 0, 1).unwrap().next().unwrap().slices().count(),
        2
    );
}
