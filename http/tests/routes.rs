// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{self, Step};
use kitsunebi_http::{
    Error, InstallEstimate,
    selection::delivery::{
        cost::{self, *},
        *,
    },
};
use std::ops::Range;
const G: u64 = tree::GROUP as u64;
const M: u64 = 1 << 20;
const REV: Revision = Revision {
    snapshot: [1; 32],
    installation: 3,
    generation: 0,
};
fn target(size: u64) -> Target {
    Target {
        scope: [0; 32],
        root: [1; 32],
        representation: 0,
        size,
    }
}
fn policy() -> Policy {
    Policy {
        network_bps: 10 * M,
        disk_bps: 500 * M,
        decode_bps: 200 * M,
        verify_bps: 1000 * M,
        latency_us: 20_000,
        seek_us: 100,
        network_budget: u64::MAX,
        buffer_budget: M,
        temporary_budget: u64::MAX,
        paid_metadata: 0,
        knr1: true,
        bridge_budget: G,
    }
}
fn make(t: Target, needs: &[Range<u64>], have: &[Range<u64>]) -> Plan {
    let reqs: Vec<_> = needs
        .iter()
        .map(|r| Request {
            target: t,
            offset: r.start,
            len: r.end - r.start,
            consumer: 0,
            rank: 0,
            required: true,
        })
        .collect();
    let ranges: Vec<_> = have
        .iter()
        .map(|r| Verified {
            target: t,
            offset: r.start,
            len: r.end - r.start,
        })
        .collect();
    plan(
        REV,
        &reqs,
        Coverage {
            revision: REV,
            ranges: &ranges,
        },
    )
    .unwrap()
}
fn full(t: Target, have: &[Range<u64>]) -> Plan {
    make(t, std::slice::from_ref(&(0..t.size)), have)
}
fn gap() -> Plan {
    make(
        target(M),
        std::slice::from_ref(&(0..3 * G)),
        std::slice::from_ref(&(G..2 * G)),
    )
}
#[test]
fn gap_reference_and_policy() {
    let t = target(M);
    let p = gap();
    let mut opt = policy();
    let c = p.compare_routes(t, opt, &[]).unwrap();
    assert_eq!(c.pending, 32768);
    assert_eq!(c.reason(), Reason::FasterCompletion);
    assert_eq!(c.best().unwrap().transport, Transport::Knr1);
    let actual: Vec<_> = c
        .alternatives
        .iter()
        .map(|q| (q.work.transfer, q.work.requests, q.extra))
        .collect();
    assert_eq!(actual, [(33552, 2, 0), (33676, 1, 0), (49608, 1, G)]);
    for (rate, rtt) in [(1, 1000), (10, 20000), (10, 0)] {
        let r = p
            .compare_routes(
                t,
                Policy {
                    network_bps: rate * M,
                    latency_us: rtt,
                    ..opt
                },
                &[],
            )
            .unwrap();
        for q in &r.alternatives {
            println!(
                "{rate} MiB/s {rtt} us {:?} {} B {} us",
                q.transport, q.work.transfer, q.total_us
            )
        }
    }
    opt.knr1 = false;
    assert_eq!(
        p.compare_routes(t, opt, &[])
            .unwrap()
            .best()
            .unwrap()
            .transport,
        Transport::Bridge
    );
    opt.bridge_budget = G - 1;
    assert_eq!(p.compare_routes(t, opt, &[]).unwrap().alternatives.len(), 1);
    opt = policy();
    opt.latency_us = 0;
    assert_eq!(
        p.compare_routes(t, opt, &[])
            .unwrap()
            .best()
            .unwrap()
            .transport,
        Transport::Verified
    );
    let sparse = make(t, &[0..G, 2 * G..3 * G], &[]);
    assert_eq!(
        sparse
            .compare_routes(t, policy(), &[])
            .unwrap()
            .alternatives
            .len(),
        2
    );
}
#[test]
fn paid_future_and_rejections() {
    let t = target(M);
    let p = gap();
    let mut o = policy();
    o.paid_metadata = 20;
    o.network_budget = 33572;
    let c = p.compare_routes(t, o, &[]).unwrap();
    assert_eq!(c.reason(), Reason::OnlyFeasibleRoute);
    assert_eq!(c.best().unwrap().work.transfer, 33552);
    assert_eq!(c.alternatives[1].rejected, Some(Rejection::Network));
    o.network_budget -= 1;
    assert_eq!(
        p.compare_routes(t, o, &[]).unwrap().reason(),
        Reason::NoFeasibleRoute
    );
    let mut local = Offer::local(REV, t, Source::Local, vec![0..G, 2 * G..3 * G]).unwrap();
    local.work.metadata = 33552;
    local.work.requests = 1;
    assert!(
        p.compare_routes(t, o, &[local.clone()])
            .unwrap()
            .best()
            .is_none()
    );
    local.work.metadata = 0;
    let c = p.compare_routes(t, o, &[local]).unwrap();
    assert_eq!(c.best().unwrap().supplied, 2 * G);
    assert_eq!(c.best().unwrap().work.disk_read, 2 * G);
    assert_eq!(c.best().unwrap().transport, Transport::None);
}
#[test]
fn local_fragmentation_and_frames() {
    let t = target(M);
    let p = full(t, &[]);
    let mut o = policy();
    let contiguous = Offer::local(REV, t, Source::Local, std::iter::once(0..M).collect()).unwrap();
    let fragments = Offer::local(
        REV,
        t,
        Source::Cache,
        (0..64).map(|i| i * G..(i + 1) * G).collect(),
    )
    .unwrap();
    let frame = Offer {
        revision: REV,
        target: t,
        source: Source::Kbi1,
        ranges: vec![0..32 * G, 32 * G..M],
        work: cost::Work {
            transfer: 20_000,
            metadata: 500,
            requests: 1,
            verify: M,
            decode: M,
            buffer: M,
            ..Default::default()
        },
    };
    o.seek_us = 3000;
    let c = p
        .compare_routes(t, o, &[fragments.clone(), frame.clone(), contiguous])
        .unwrap();
    assert_eq!(c.best().unwrap().source, Some(Source::Local));
    let c = p.compare_routes(t, o, &[fragments.clone(), frame]).unwrap();
    assert_eq!(c.best().unwrap().source, Some(Source::Kbi1));
    let c = p
        .compare_routes(t, o, std::slice::from_ref(&fragments))
        .unwrap();
    assert_eq!(c.best().unwrap().source, None);
    o.seek_us = 10;
    assert_eq!(
        p.compare_routes(t, o, &[fragments])
            .unwrap()
            .best()
            .unwrap()
            .source,
        Some(Source::Cache)
    );
}
#[test]
fn whole_patches_compete_with_residual_only() {
    let t = target(M);
    for (strategy, source) in [(2, Source::Knd1), (3, Source::Knm1), (4, Source::Bootstrap)] {
        let patch = Offer::installation(
            REV,
            t,
            InstallEstimate {
                strategy,
                selected_bytes: M,
                fits: 1,
                temp_bytes: 2 * M,
                transfer_bytes: G * 3,
                transfer_requests: 1,
                ..Default::default()
            },
            M,
            1,
        )
        .unwrap();
        let routes = |p: Plan, o| {
            p.compare_routes(t, o, std::slice::from_ref(&patch))
                .unwrap()
        };
        let c = routes(full(t, &[]), policy());
        let q = c.best().unwrap();
        assert_eq!(
            (q.source, q.work.transfer, q.supplied),
            (Some(source), G * 3, M)
        );
        let c = routes(full(t, std::slice::from_ref(&(G..M))), policy());
        assert_eq!(c.best().unwrap().source, None);
        assert_eq!(c.alternatives[1].work.transfer, 3 * G);
        assert_eq!(
            routes(make(t, std::slice::from_ref(&(1..M)), &[]), policy()).alternatives[1].rejected,
            Some(Rejection::WholeFileOnly)
        );
        assert_eq!(
            routes(
                full(t, &[]),
                Policy {
                    temporary_budget: M,
                    ..policy()
                }
            )
            .alternatives[1]
                .rejected,
            Some(Rejection::Temporary)
        );
    }
}
#[test]
fn batch_limits_and_tail() {
    for (count, len, calls) in [(65, G, 2), (5, M, 2), (130, G, 3)] {
        let t = target(count * 2 * len);
        let needs: Vec<_> = (0..count).map(|i| 2 * i * len..(2 * i + 1) * len).collect();
        let c = make(t, &needs, &[])
            .compare_routes(t, policy(), &[])
            .unwrap();
        let b = &c.alternatives[1];
        assert_eq!(b.work.requests, calls);
        assert_eq!(b.work.verify, count * len);
    }
    let t = target(65 * G + 731);
    let p = make(t, &[G..2 * G, 64 * G..t.size], &[]);
    let local = Offer::local(REV, t, Source::Cache, std::iter::once(G..2 * G).collect()).unwrap();
    let c = p.compare_routes(t, policy(), &[local]).unwrap();
    assert_eq!(c.pending, 33499);
    assert_eq!(c.alternatives.last().unwrap().supplied, G);
    assert_eq!(c.alternatives.last().unwrap().work.requests, 1);
}
#[test]
fn bounds_and_coverage() {
    let t = target(M);
    let p = full(t, &[]);
    let mut local = Offer::local(REV, t, Source::Local, vec![0..G, 2 * G..M]).unwrap();
    local.revision.generation += 1;
    assert!(matches!(
        p.compare_routes(t, policy(), &[local]),
        Err(Error::Stale)
    ));
    assert!(Offer::local(REV, t, Source::Cache, vec![0..2 * G, G..M]).is_err());
    assert!(
        p.compare_routes(
            t,
            Policy {
                network_bps: 0,
                ..policy()
            },
            &[]
        )
        .is_err()
    );
    assert!(matches!(
        p.compare_routes(
            t,
            Policy {
                latency_us: u64::MAX,
                ..policy()
            },
            &[]
        ),
        Err(Error::Limit)
    ));
    let c = full(t, std::slice::from_ref(&(0..M)))
        .compare_routes(t, policy(), &[])
        .unwrap();
    assert_eq!(c.best().unwrap().total_us, 0);
    assert_eq!(
        p.compare_routes(
            t,
            Policy {
                buffer_budget: G - 1,
                ..policy()
            },
            &[]
        )
        .unwrap()
        .alternatives[0]
            .rejected,
        Some(Rejection::Buffer)
    );
    let t = target((2 << 40) - G + 731);
    let c = full(t, &[]).compare_routes(t, policy(), &[]).unwrap();
    assert_eq!(c.best().unwrap().work.requests, 1 << 21);
}
#[test]
fn split_cost_matches_bao() {
    let t = target(139 * G + 731);
    for groups in [1, 2, 4, 8, 16, 32, 64] {
        let cap = groups * G;
        let p = make(t, std::slice::from_ref(&(3 * G..t.size)), &[]);
        let c = p
            .compare_routes(
                t,
                Policy {
                    buffer_budget: cap,
                    ..policy()
                },
                &[],
            )
            .unwrap();
        let mut bytes = 0;
        for a in (3 * G..t.size).step_by(cap as usize) {
            let b = (a + cap).min(t.size);
            bytes += 8 + b - a
                + 64 * tree::plan(t.size, a, b)
                    .2
                    .iter()
                    .filter(|s| matches!(s, Step::Parent(_)))
                    .count() as u64;
        }
        assert_eq!(c.best().unwrap().work.transfer, bytes);
    }
}

#[test]
fn frame_boundary_is_paid_once_and_metadata_can_reverse_choice() {
    let t = target(M);
    let p = full(t, &[]);
    let frames = [
        Frame {
            output: 0..M / 2,
            encoded: 10..900,
        },
        Frame {
            output: M / 2..M,
            encoded: 900..4000,
        },
    ];
    let mut offer = Offer::frames(REV, t, 5000, &frames).unwrap();
    assert_eq!(offer.work.requests, 1);
    assert_eq!(offer.work.transfer, 5008);
    assert_eq!(offer.work.verify, M + 5000);
    assert_eq!(offer.work.decode, M);
    let c = p
        .compare_routes(t, policy(), std::slice::from_ref(&offer))
        .unwrap();
    assert_eq!(c.best().unwrap().source, Some(Source::Kbi1));
    offer.work.metadata = M;
    offer.work.requests += 1;
    let c = p.compare_routes(t, policy(), &[offer]).unwrap();
    assert_eq!(c.best().unwrap().source, None);
    assert!(Offer::frames(REV, t, 2000, &frames).is_err());
}

#[test]
fn no_dominated_route_in_matrix() {
    let t = target(M);
    let p = gap();
    let offers = [
        Offer::local(REV, t, Source::Local, std::iter::once(0..G).collect()).unwrap(),
        Offer::local(REV, t, Source::Cache, vec![0..G, 2 * G..3 * G]).unwrap(),
    ];
    let mut cases = 0;
    for network_bps in [M, 10 * M, 1000 * M] {
        for latency_us in [0, 1000, 20_000] {
            for seek_us in [1, 1000, 50000] {
                for network_budget in [0, 33552, 33676, u64::MAX] {
                    for buffer_budget in [G - 1, G, M] {
                        for knr1 in [false, true] {
                            let policy = Policy {
                                network_bps,
                                latency_us,
                                seek_us,
                                network_budget,
                                buffer_budget,
                                knr1,
                                ..policy()
                            };
                            let c = p.compare_routes(t, policy, &offers).unwrap();
                            let valid: Vec<_> = c
                                .alternatives
                                .iter()
                                .filter(|q| q.rejected.is_none())
                                .collect();
                            assert_eq!(c.best().is_none(), valid.is_empty());
                            if let Some(winner) = c.best() {
                                assert!(winner.rejected.is_none());
                                let metrics = |q: &Quote| {
                                    [
                                        q.total_us,
                                        q.required_us,
                                        q.work.network().unwrap(),
                                        q.work.requests,
                                        q.work.disk_read,
                                        q.work.seeks,
                                        q.work.verify,
                                        q.work.decode,
                                        q.work.buffer,
                                        q.work.temporary,
                                        q.extra,
                                    ]
                                };
                                let w = metrics(winner);
                                for other in valid {
                                    let v = metrics(other);
                                    assert!(v[0] >= w[0]);
                                    assert!(v == w || v.iter().zip(w).any(|(x, y)| *x > y));
                                }
                            }
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 648);
}

#[test]
fn required_only_price_and_no_priority_coalescing() {
    let t = target(M);
    let first = Request {
        target: t,
        offset: 0,
        len: G,
        consumer: 0,
        required: true,
        rank: 0,
    };
    let second = Request {
        offset: 2 * G,
        required: false,
        ..first
    };
    let p = plan(
        REV,
        &[first, second],
        Coverage {
            revision: REV,
            ranges: &[],
        },
    )
    .unwrap();
    let only = make(t, std::slice::from_ref(&(0..G)), &[]);
    let launch = only
        .compare_routes(t, policy(), &[])
        .unwrap()
        .best()
        .unwrap()
        .total_us;
    let cache = Offer::local(
        REV,
        t,
        Source::Cache,
        std::iter::once(2 * G..3 * G).collect(),
    )
    .unwrap();
    let c = p.compare_routes(t, policy(), &[cache]).unwrap();
    assert_eq!(c.alternatives.len(), 2);
    assert!(
        c.alternatives
            .iter()
            .all(|q| q.required_us == launch && q.total_us > launch)
    );
}

mod global_set {
    use super::*;
    use global::{Goal, Limits};
    fn limits(network: u64, goal: Goal) -> Limits {
        Limits {
            network,
            goal,
            temporary: M,
            buffer: M,
            max_states: 10000,
        }
    }
    fn fixture() -> (Plan, Vec<Comparison>) {
        let mut reqs = vec![];
        let mut targets = vec![];
        for i in 0..4 {
            let mut t = target(M);
            t.scope[0] = i;
            targets.push(t);
            for offset in [0, 2 * G] {
                reqs.push(Request {
                    target: t,
                    offset,
                    len: G,
                    rank: 0,
                    consumer: 0,
                    required: i % 2 == 0,
                });
            }
        }
        let p = plan(
            REV,
            &reqs,
            Coverage {
                revision: REV,
                ranges: &[],
            },
        )
        .unwrap();
        let quotes = targets
            .iter()
            .enumerate()
            .map(|(i, &t)| {
                let mut pol = policy();
                pol.paid_metadata = 7;
                pol.latency_us = 1000 * (i as u64 + 1);
                p.compare_routes(t, pol, &[]).unwrap()
            })
            .collect();
        (p, quotes)
    }
    #[test]
    fn matches_exhaustive_search_under_both_objectives() {
        let (p, mut cs) = fixture();
        let low = p
            .optimize_set(&cs, limits(0, Goal::Launch))
            .unwrap()
            .minimum_network
            .unwrap();
        let delta = cs[0].best().unwrap().work.network().unwrap()
            - cs[0].alternatives[0].work.network().unwrap();
        assert!(delta > 0);
        for goal in [Goal::Launch, Goal::Complete] {
            for budget in [
                low - 1,
                low,
                low + delta,
                low + 2 * delta,
                low + 3 * delta,
                u64::MAX,
            ] {
                let mut oracle = None;
                for mask in 0..16 {
                    let (mut bytes, mut launch, mut total, mut calls) = (0, 0, 0, 0);
                    for (i, c) in cs.iter().enumerate() {
                        assert_eq!(c.alternatives.len(), 2);
                        let q = &c.alternatives[(mask >> i) & 1usize];
                        bytes += q.work.network().unwrap() + c.paid_metadata;
                        launch += q.required_us;
                        total += q.total_us;
                        calls += q.work.requests;
                    }
                    if bytes <= budget {
                        let score = if goal == Goal::Launch {
                            (launch, total, calls, bytes)
                        } else {
                            (total, launch, calls, bytes)
                        };
                        oracle = Some(score.min(oracle.unwrap_or(score)));
                    }
                }
                let preview = p.optimize_set(&cs, limits(budget, goal)).unwrap();
                assert_eq!(preview.paid_metadata, 28);
                let got = preview.selected.map(|s| {
                    if budget == low + delta {
                        let owner = s
                            .routes
                            .iter()
                            .find(|(_, q)| q.transport == Transport::Knr1)
                            .unwrap()
                            .0;
                        assert_eq!(owner.scope[0], if goal == Goal::Launch { 2 } else { 3 });
                    }
                    if goal == Goal::Launch {
                        (s.required_us, s.total_us, s.requests, s.network)
                    } else {
                        (s.total_us, s.required_us, s.requests, s.network)
                    }
                });
                assert_eq!(got, oracle);
                cs.reverse();
            }
        }
    }
    #[test]
    fn validates_inputs_and_bounds() {
        let (p, mut cs) = fixture();
        let l = limits(u64::MAX, Goal::Complete);
        assert_eq!(p.optimize_set(&cs, l).unwrap().states, 4);
        assert!(matches!(
            p.optimize_set(&cs, Limits { max_states: 3, ..l }),
            Err(Error::Limit)
        ));
        assert_eq!(
            p.optimize_set(&cs, Limits { buffer: 0, ..l })
                .unwrap()
                .blocked
                .len(),
            4
        );
        assert!(matches!(p.optimize_set(&cs[..3], l), Err(Error::Invalid)));
        cs[0].revision.generation += 1;
        assert!(matches!(p.optimize_set(&cs, l), Err(Error::Stale)));
        cs[0].revision = REV;
        cs[0].target = cs[1].target;
        assert!(matches!(p.optimize_set(&cs, l), Err(Error::Invalid)));
    }
}
