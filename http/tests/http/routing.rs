// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    InstallOptions, delta,
    queue::InstallQueue,
    selection::delivery::{
        cost::{Policy, Source},
        *,
    },
    source::FileSource,
};
const G: usize = tree::GROUP;
const REV: Revision = Revision {
    snapshot: [1; 32],
    generation: 0,
    installation: 1,
};
fn target(d: &[u8]) -> Target {
    Target {
        size: d.len() as u64,
        root: *blake3::hash(d).as_bytes(),
        scope: [0; 32],
        representation: 0,
    }
}
fn req(t: Target, offset: usize, len: usize, consumer: u64) -> Request {
    Request {
        target: t,
        consumer,
        offset: offset as u64,
        len: len as u64,
        rank: 0,
        required: true,
    }
}
fn pending(q: &[Request]) -> Plan {
    plan(
        REV,
        q,
        Coverage {
            revision: REV,
            ranges: &[],
        },
    )
    .unwrap()
}
fn settings<'a>(target: Target, inputs: &'a [RouteInput<'a>]) -> Routing<'a> {
    Routing {
        target,
        inputs,
        max_replans: 1,
        policy: Policy {
            network_bps: M as u64,
            disk_bps: 500 << 20,
            decode_bps: 500 << 20,
            verify_bps: 800 << 20,
            latency_us: 20000,
            seek_us: 10,
            network_budget: 4 << 20,
            buffer_budget: 32 << 20,
            temporary_budget: 4 << 20,
            paid_metadata: 0,
            knr1: true,
            bridge_budget: 0,
        },
    }
}
#[test]
fn cache_miss_replans_only_remainder_with_original_credit() {
    for enough in [false, true] {
        let d = vec![8; G + 731];
        let t = target(&d);
        let wire = answer(&d, G, d.len());
        let n = wire.len() as u64;
        let mut responses = vec![(200, answer(&d, 0, G))];
        if enough {
            responses.push((200, wire))
        }
        let (base, log) = server(responses);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &d);
        s.read(0..1, None).unwrap();
        let q = InstallQueue::new(1, G as u64, 0).unwrap();
        let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
        let ranges = [0..G as u64, G as u64..t.size];
        let inputs = [RouteInput::Cache(&ranges)];
        let mut opts = settings(t, &inputs);
        opts.policy.paid_metadata = 55;
        opts.policy.network_budget = n + 55 - u64::from(!enough);
        let mut report = RoutedReport::default();
        let mut out = vec![];
        let p = pending(&[req(t, 0, d.len(), 0), req(t, 4, 10, 1)]);
        let result =
            ex.execute_routed(&p, opts, &Default::default(), &mut report, |_, slice, b| {
                if slice.consumer == 1 {
                    return Err(Error::Transport);
                }
                out.extend_from_slice(b);
                Ok(())
            });
        assert_eq!(report.replans, 1);
        assert!(report.delivery.consumers[&1].error.is_some());
        if enough {
            result.unwrap();
            assert_eq!(out, d);
            assert_eq!(report.charged, n + 55);
            assert_eq!(report.choices.len(), 2);
            assert_eq!(s.stats().repeated_bytes, 0);
        } else {
            assert!(matches!(result, Err(Error::Limit)));
            assert_eq!(out, d[..G]);
            assert_eq!(report.needed, Some(n));
            assert_eq!(report.charged, 55);
        }
        assert_eq!(log.join().unwrap().len(), 1 + usize::from(enough));
    }
}
#[test]
fn local_read_rechecks_proof_before_output() {
    let d = vec![13; 3 * G];
    let t = target(&d);
    let dir = tempdir().unwrap();
    let data = dir.path().join("local");
    let proof = dir.path().join("proof");
    fs::write(&data, &d).unwrap();
    fs::write(&proof, outboard(&d)).unwrap();
    let local = FileSource::new(&data, Some(&proof), t.size).unwrap();
    let s = public_session("http://127.0.0.1:1", dir.path(), &d);
    let q = InstallQueue::new(1, G as u64, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
    let ranges = std::iter::once(0..t.size).collect::<Vec<_>>();
    let inputs = [RouteInput::Local(&local, &ranges)];
    let p = pending(&[req(t, 7, d.len() - 14, 0)]);
    for corrupt in [false, true] {
        if corrupt {
            fs::write(&data, vec![14; d.len()]).unwrap()
        }
        let mut out = vec![];
        let mut report = RoutedReport::default();
        let result = ex.execute_routed(
            &p,
            settings(t, &inputs),
            &Default::default(),
            &mut report,
            |_, _, b| {
                out.extend_from_slice(b);
                Ok(())
            },
        );
        if corrupt {
            assert!(matches!(result, Err(Error::Integrity)));
            assert!(out.is_empty());
        } else {
            result.unwrap();
            assert_eq!(out, d[7..d.len() - 7]);
        }
        assert_eq!((report.charged, report.replans), (0, 0));
    }
}
#[test]
fn damaged_batch_does_not_retry_or_issue_bad_bytes() {
    let d = vec![14; 3 * G];
    let t = target(&d);
    let mut body = b"KNR1".to_vec();
    body.extend(t.root);
    body.extend(2u16.to_be_bytes());
    for at in [0, 2 * G] {
        let frame = answer(&d, at, at + G);
        for n in [at, at + G, frame.len()] {
            body.extend((n as u64).to_be_bytes())
        }
        body.extend(frame);
    }
    *body.last_mut().unwrap() ^= 1;
    let (base, log) = server(vec![(200, body)]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &d);
    let q = InstallQueue::new(1, G as u64, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
    let mut report = RoutedReport::default();
    let mut out = Vec::new();
    let p = pending(&[req(t, 0, G, 1), req(t, 2 * G, G, 2)]);
    let result = ex.execute_routed(
        &p,
        settings(t, &[]),
        &Default::default(),
        &mut report,
        |_, slice, _| {
            out.push(slice.offset);
            Ok(())
        },
    );
    assert!(matches!(result, Err(Error::Integrity)));
    assert_eq!(out, [0]);
    assert_eq!(report.completed.len(), 1);
    assert_eq!(report.replans, 0);
    assert_eq!(log.join().unwrap().len(), 1);
}
#[test]
fn pinned_delta_is_staged_once_and_fanned_out() {
    let (d, old, patch, catalog) = patch_fixture();
    let t = target(&d);
    let id = (*blake3::hash(&old).as_bytes(), M as u64);
    let (base, log) = server(vec![(200, catalog), (200, answer(&patch, 0, patch.len()))]);
    let dir = tempdir().unwrap();
    let source = dir.path().join("old");
    fs::write(&source, &old).unwrap();
    let s = public_session(&base, dir.path(), &d);
    let o = InstallOptions {
        network_budget: 4 << 20,
        disk_budget: 4 << 20,
        memory_budget: 32 << 20,
        tree_bytes: 0,
        bytes_per_second: M as u64,
        latency_us: 20000,
        decode_bytes_per_second: 0,
    };
    let install = s
        .plan_install(o, None, Some((id, &source)), None, |_, _| true)
        .unwrap();
    let estimate = install.estimate();
    assert_eq!(estimate.strategy, 2);
    let q = InstallQueue::new(1, 32 << 20, 0).unwrap();
    let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
    let inputs = [RouteInput::Install {
        plan: &install,
        scratch: dir.path(),
        disk_read: t.size,
        seeks: 1,
    }];
    let mut opts = settings(t, &inputs);
    opts.policy.paid_metadata = estimate.metadata_bytes;
    let mut report = RoutedReport::default();
    let mut out = [vec![], vec![]];
    ex.execute_routed(
        &pending(&[req(t, 0, M, 0), req(t, 0, M, 1)]),
        opts,
        &Default::default(),
        &mut report,
        |_, slice, b| {
            out[slice.consumer as usize].extend_from_slice(b);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(report.choices[0].source, Some(Source::Knd1));
    assert_eq!(
        report.charged,
        estimate.transfer_bytes + estimate.metadata_bytes
    );
    assert_eq!(out[0], d);
    assert_eq!(out[1], d);
    assert_eq!(fs::read(source).unwrap(), old);
    assert_eq!(log.join().unwrap().len(), 2);
}

#[test]
fn retry_limit_and_cancellation_stop_before_second_request() {
    let d = vec![7; 3 * G];
    let t = target(&d);
    for cancel in [true, false] {
        let (base, log) = server(if cancel {
            vec![(200, answer(&d, 0, G))]
        } else {
            vec![(404, vec![])]
        });
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &d);
        let q = InstallQueue::new(1, G as u64, 0).unwrap();
        let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
        let mut report = RoutedReport::default();
        let p = pending(&[req(t, 0, G, 1), req(t, 2 * G, G, 1)]);
        let mut route = settings(t, &[]);
        route.policy.knr1 = !cancel;
        route.max_replans = 0;
        let token = Cancellation::default();
        let result = ex.execute_routed(
            &p,
            route,
            &std::collections::BTreeMap::from([(1, token.clone())]),
            &mut report,
            |_, _, _| {
                token.cancel();
                Ok(())
            },
        );
        if cancel {
            assert!(matches!(result, Err(Error::Cancelled)));
            assert_eq!(report.completed[0].len, G as u64);
            assert!(matches!(
                report.delivery.consumers[&1].error.as_deref(),
                Some(Error::Cancelled)
            ));
        } else {
            assert!(matches!(result, Err(Error::Status(404))));
            assert_eq!(report.charged, 38);
        }
        assert_eq!(report.replans, 0);
        assert_eq!(log.join().unwrap().len(), 1);
    }
}

fn shared(network: u64) -> global::Limits {
    global::Limits {
        network,
        buffer: 4 << 20,
        temporary: 4 << 20,
        goal: global::Goal::Launch,
        max_states: 100,
    }
}
#[test]
fn shared_budget_pins_direct_route_and_orders_launch_before_tail() {
    let a = vec![42; 3 * G + 731];
    let b = vec![33; G];
    let (t, u) = (target(&a), target(&b));
    let mut tail = req(t, 3 * G, 731, 1);
    tail.required = false;
    let mut other = req(u, 0, G, 2);
    other.rank = 1;
    let p = pending(&[tail, other, req(t, 0, G, 1), req(t, 2 * G, G, 1)]);
    let responses = vec![
        (200, answer(&a, 0, G)),
        (200, answer(&a, 2 * G, 3 * G)),
        (200, answer(&b, 0, G)),
        (200, answer(&a, 3 * G, a.len())),
    ];
    let budget = responses.iter().map(|(_, b)| b.len() as u64).sum::<u64>() + 7;
    let (base, log) = server(responses);
    let dir = tempdir().unwrap();
    let sa = public_session(&base, dir.path(), &a);
    let sb = public_session(&base, dir.path(), &b);
    let queue = InstallQueue::new(1, 4 * M as u64, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
    let mut opts = settings(t, &[]);
    opts.policy.paid_metadata = 7;
    assert_eq!(
        ex.preview_routed(&p, &opts)
            .unwrap()
            .best()
            .unwrap()
            .transport,
        cost::Transport::Knr1
    );
    let routes = [settings(u, &[]), opts];
    let mut report = global::SetReport::default();
    let tokens = Default::default();
    assert!(matches!(
        ex.execute_set(
            &p,
            &routes,
            shared(budget - 1),
            &tokens,
            &mut report,
            |_, _, _| panic!()
        ),
        Err(Error::Limit)
    ));
    assert!(report.steps.is_empty());
    assert_eq!(
        report.preview.as_ref().unwrap().minimum_network,
        Some(budget)
    );
    let mut sent = vec![];
    ex.execute_set(
        &p,
        &routes,
        shared(budget),
        &tokens,
        &mut report,
        |obj, s, data| {
            let source = if obj == t { &a } else { &b };
            assert_eq!(data, &source[s.offset as usize..][..data.len()]);
            sent.push((obj, s.offset));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(sent, [(t, 0), (t, 2 * G as u64), (u, 0), (t, 3 * G as u64)]);
    assert_eq!(report.charged, budget);
    assert_eq!(report.steps.len(), 3);
    assert!(report.steps.iter().all(|s| s.reserved == s.charged));
    assert_eq!(log.join().unwrap().len(), 4);
}

#[test]
fn failed_cache_cannot_consume_next_targets_credit() {
    let a = vec![23; G];
    let b = vec![24; G];
    let (t, u) = (target(&a), target(&b));
    let mut other = req(u, 0, G, 2);
    other.rank = 1;
    let p = pending(&[req(t, 0, G, 1), other]);
    let dir = tempdir().unwrap();
    let sa = public_session("http://127.0.0.1:1", dir.path(), &a);
    let sb = public_session("http://127.0.0.1:1", dir.path(), &b);
    let queue = InstallQueue::new(1, G as u64, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
    let spans = std::iter::once(0..t.size).collect::<Vec<_>>();
    let inputs = [RouteInput::Cache(&spans)];
    let routes = [settings(t, &inputs), settings(u, &[])];
    let mut report = global::SetReport::default();
    let n = answer(&b, 0, G).len() as u64;
    assert!(matches!(
        ex.execute_set(
            &p,
            &routes,
            shared(n),
            &Default::default(),
            &mut report,
            |_, _, _| panic!()
        ),
        Err(Error::Limit)
    ));
    assert_eq!(report.charged, 0);
    assert_eq!(report.steps.len(), 1);
    assert_eq!(report.steps[0].result.needed, Some(n));
}

#[test]
fn batch_fallback_survives_phase_boundary() {
    let d = vec![46; 7 * G];
    let t = target(&d);
    let mut replies = vec![(404, vec![])];
    let mut requests = vec![];
    for i in [0, 2, 4, 6] {
        let mut r = req(t, i * G, G, 1);
        r.required = i < 4;
        requests.push(r);
        replies.push((200, answer(&d, i * G, (i + 1) * G)));
    }
    let expected = 38 + replies.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
    let (base, log) = server(replies);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &d);
    let queue = InstallQueue::new(1, G as u64, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
    let mut report = global::SetReport::default();
    let mut count = 0;
    ex.execute_set(
        &pending(&requests),
        &[settings(t, &[])],
        shared(M as u64),
        &Default::default(),
        &mut report,
        |_, _, _| {
            count += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(report.steps[0].result.replans, 1);
    assert_eq!(report.steps[1].result.replans, 0);
    assert_eq!(count, 4);
    assert_eq!(report.charged, expected);
    assert_eq!(log.join().unwrap().len(), 5);
}

#[test]
fn shared_slack_cannot_borrow_the_same_objects_tail_credit() {
    let d = vec![22; 2 * G];
    let t = target(&d);
    let mut tail = req(t, G, G, 2);
    tail.required = false;
    let p = pending(&[req(t, 0, G, 1), tail]);
    let dir = tempdir().unwrap();
    let s = public_session("http://127.0.0.1:1", dir.path(), &d);
    let queue = InstallQueue::new(1, G as u64, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
    let spans = std::iter::once(0..G as u64).collect::<Vec<_>>();
    let inputs = [RouteInput::Cache(&spans)];
    let mut route = settings(t, &inputs);
    route.policy.network_budget = answer(&d, G, 2 * G).len() as u64;
    let mut report = global::SetReport::default();
    let status = ex.execute_set(
        &p,
        &[route],
        shared(M as u64),
        &Default::default(),
        &mut report,
        |_, _, _| panic!(),
    );
    assert!(matches!(status, Err(Error::Limit)));
    assert_eq!(report.charged, 0);
    assert_eq!(report.steps.len(), 1);
    assert_eq!(report.steps[0].result.replans, 1);
}

mod parallel_set {
    use super::*;
    use global::{Parallel, ParallelReport};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    fn run_delayed(workers: usize, groups: usize, delay: u64) -> Duration {
        let data: Vec<_> = (1..=4).map(|i| vec![i; G]).collect();
        let dir = tempdir().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(AtomicUsize::new(0));
        let mut logs = vec![];
        let mut bytes = 0;
        let sessions: Vec<_> = data
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let (active, peak, ready) = (active.clone(), peak.clone(), ready.clone());
                let body = answer(d, 0, G);
                bytes += body.len() as u64;
                let (base, log) = server_with_hook(vec![(200, body)], move |_| {
                    if i >= 2 {
                        assert_eq!(ready.load(Ordering::SeqCst), 2);
                    }
                    let n = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(n, Ordering::SeqCst);
                    // Synchronize the first two requests without an unbounded barrier.
                    if delay == 0 && i < 2 && workers.min(groups) > 1 {
                        let start = Instant::now();
                        while peak.load(Ordering::SeqCst) < 2
                            && start.elapsed() < Duration::from_secs(3)
                        {
                            thread::sleep(Duration::from_millis(1));
                        }
                    }
                    thread::sleep(Duration::from_millis(delay));
                    active.fetch_sub(1, Ordering::SeqCst);
                });
                logs.push(log);
                public_session(&base, dir.path(), d)
            })
            .collect();
        let targets: Vec<_> = data.iter().map(|d| target(d)).collect();
        let routes: Vec<_> = targets.iter().map(|&t| settings(t, &[])).collect();
        let requests: Vec<_> = targets
            .iter()
            .enumerate()
            .map(|(i, &t)| {
                let mut r = req(t, 0, G, i as u64);
                r.required = i < 2;
                r
            })
            .collect();
        let plan = pending(&requests);
        let queue = InstallQueue::new(2, 4 * G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, targets.into_iter().zip(&sessions)).unwrap();
        let mut limits = shared(bytes);
        limits.buffer = (groups * G) as u64;
        let mut report = ParallelReport::default();
        let mut count = 0;
        let start = Instant::now();
        ex.execute_set_parallel(
            &plan,
            &routes,
            Parallel { limits, workers },
            &Default::default(),
            &mut report,
            |_, s, b| {
                assert_eq!(b, data[s.consumer as usize]);
                if s.required {
                    ready.fetch_add(1, Ordering::SeqCst);
                }
                count += 1;
                Ok(())
            },
        )
        .unwrap();
        let elapsed = start.elapsed();
        for log in logs {
            assert_eq!(log.join().unwrap().len(), 1)
        }
        assert_eq!(count, 4);
        assert_eq!(report.set.charged, bytes);
        let expected = workers.min(groups).min(2);
        assert!(report.peak_active <= expected);
        assert_eq!(report.peak_buffer, (report.peak_active * G) as u64);
        if delay == 0 {
            assert_eq!(peak.load(Ordering::SeqCst), expected);
            assert_eq!(report.peak_active, expected);
        }
        assert_eq!(report.peak_temporary, 0);
        elapsed
    }

    #[test]
    fn parallel_admission_and_launch_barrier() {
        run_delayed(4, 4, 0);
        run_delayed(2, 1, 0);
        run_delayed(1, 2, 0);
    }

    #[test]
    fn delayed_loopback() {
        for workers in [1, 2] {
            let mut times: Vec<_> = (0..5).map(|_| run_delayed(workers, 2, 20)).collect();
            times.sort();
            eprintln!("workers={workers} elapsed={times:?}");
        }
    }

    #[test]
    fn smaller_retry_releases_credit_for_a_different_target() {
        let d = vec![15; 3 * G];
        let b = [72; 78];
        let (t, u) = (target(&d), target(&b));
        let mut tail = req(u, 0, b.len(), 2);
        tail.required = false;
        let p = pending(&[req(t, 0, G, 1), req(t, 2 * G, G, 1), tail]);
        let replies = vec![
            (404, vec![]),
            (200, answer(&d, 0, G)),
            (200, answer(&d, 2 * G, 3 * G)),
            (200, answer(&b, 0, b.len())),
        ];
        let bytes = 38 + replies.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
        let (base, log) = server(replies);
        let dir = tempdir().unwrap();
        let sa = public_session(&base, dir.path(), &d);
        let sb = public_session(&base, dir.path(), &b);
        let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
        let ranges = std::iter::once(0..u.size).collect::<Vec<_>>();
        let inputs = [RouteInput::Cache(&ranges)];
        let mut a = settings(t, &[]);
        a.policy.paid_metadata = 17;
        let mut report = ParallelReport::default();
        let opts = Parallel {
            workers: 2,
            limits: shared(bytes + 17),
        };
        ex.execute_set_parallel(
            &p,
            &[a, settings(u, &inputs)],
            opts,
            &Default::default(),
            &mut report,
            |_, _, _| Ok(()),
        )
        .unwrap();
        assert_eq!(report.set.charged, bytes + 17);
        let steps = &report.set.steps;
        assert_eq!(steps[0].reserved - steps[0].charged, 86);
        assert_eq!((steps[1].reserved, steps[1].charged), (0, 86));
        assert_eq!(log.join().unwrap().len(), 4);
    }
    #[test]
    fn concurrent_misses_cannot_double_spend() {
        let d = vec![82; G];
        let t = target(&d);
        let u = Target {
            scope: [2; 32],
            ..t
        };
        let body = answer(&d, 0, G);
        let budget = body.len() as u64;
        let (base, log) = server_with_hook(vec![(200, body)], |_| {
            thread::sleep(Duration::from_millis(20))
        });
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        let sa = public_session(&base, a.path(), &d);
        let sb = public_session(&base, b.path(), &d);
        let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
        let ranges = std::iter::once(0..t.size).collect::<Vec<_>>();
        let inputs = [RouteInput::Cache(&ranges)];
        let routes = [settings(t, &inputs), settings(u, &inputs)];
        let plan = pending(&[req(t, 0, G, 1), req(u, 0, G, 2)]);
        let mut report = ParallelReport::default();
        let mut count = 0;
        let status = ex.execute_set_parallel(
            &plan,
            &routes,
            Parallel {
                workers: 2,
                limits: shared(budget),
            },
            &Default::default(),
            &mut report,
            |_, _, b| {
                assert_eq!(b, d);
                count += 1;
                Ok(())
            },
        );
        assert!(matches!(status, Err(Error::Limit)));
        assert_eq!(count, 1);
        assert_eq!(report.set.steps.len(), 2);
        assert_eq!(report.set.charged, budget);
        assert_eq!(
            report
                .set
                .steps
                .iter()
                .filter(|s| s.result.needed == Some(budget))
                .count(),
            1
        );
        assert_eq!(log.join().unwrap().len(), 1);
    }

    #[test]
    fn parallel_preflight_and_cancellation() {
        let d = vec![85; G];
        let t = target(&d);
        let dir = tempdir().unwrap();
        let s = public_session("http://127.0.0.1:1", dir.path(), &d);
        let queue = InstallQueue::new(2, G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
        let p = pending(&[req(t, 0, G, 7)]);
        let token = Cancellation::default();
        token.cancel();
        let tokens = std::collections::BTreeMap::from([(7, token)]);
        let mut report = ParallelReport::default();
        let mut run = |workers, network| {
            ex.execute_set_parallel(
                &p,
                &[settings(t, &[])],
                Parallel {
                    workers,
                    limits: shared(network),
                },
                &tokens,
                &mut report,
                |_, _, _| panic!(),
            )
        };
        assert!(matches!(run(0, M as u64), Err(Error::Invalid)));
        assert!(matches!(run(2, 0), Err(Error::Limit)));
        assert!(matches!(run(2, M as u64), Err(Error::Cancelled)));
        queue.freeze();
        assert!(matches!(run(2, M as u64), Err(Error::Stale)));
        assert_eq!(report.set.charged, 0);
    }
}

fn patch_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let d = vec![11; M];
    let t = target(&d);
    let old = vec![13; M];
    let id = (*blake3::hash(&old).as_bytes(), M as u64);
    let mut patch = vec![];
    delta::build_with_spans(
        id,
        (t.root, t.size),
        [],
        std::io::Cursor::new(&old),
        d.as_slice(),
        &mut patch,
    )
    .unwrap();
    let desc = |b: &[u8]| serde_json::json!({"blake3":blake3::hash(b).to_string(),"size":b.len()});
    let catalog=serde_json::to_vec(&serde_json::json!({"format":"kitsunebi-update/1","from":desc(&old),"to":desc(&d),"artifacts":{"knd1":desc(&patch)}})).unwrap();

    (d, old, patch, catalog)
}

#[test]
fn parallel_patches_share_one_scratch_reservation() {
    check_patch_pair(false);
}

#[test]
fn adaptive_patch_application_is_timed() {
    check_patch_pair(true);
}

fn check_patch_pair(adaptive: bool) {
    let (d, old, patch, catalog) = patch_fixture();
    let t = target(&d);
    let u = Target {
        representation: 1,
        ..t
    };
    let id = (*blake3::hash(&old).as_bytes(), M as u64);
    let patch_body = answer(&patch, 0, patch.len());
    let (base, log) = server(vec![
        (200, catalog.clone()),
        (200, catalog),
        (200, patch_body.clone()),
        (200, patch_body),
    ]);
    let dir = tempdir().unwrap();
    let source = dir.path().join("old");
    fs::write(&source, &old).unwrap();
    let a = public_session(&base, &dir.path().join("a"), &d);
    let b = public_session(&base, &dir.path().join("b"), &d);
    let install = |session: &kitsunebi_http::Session| {
        session
            .plan_install(
                InstallOptions {
                    network_budget: 4 << 20,
                    disk_budget: 4 << 20,
                    memory_budget: 32 << 20,
                    tree_bytes: 0,
                    bytes_per_second: M as u64,
                    latency_us: 20000,
                    decode_bytes_per_second: 0,
                },
                None,
                Some((id, &source)),
                None,
                |_, _| true,
            )
            .unwrap()
    };
    let pa = install(&a);
    let pb = install(&b);
    let e = pa.estimate();
    assert_eq!(e.strategy, 2);
    assert!(e.temp_bytes > 0);
    let inputs = [&pa, &pb].map(|plan| {
        [RouteInput::Install {
            plan,
            scratch: dir.path(),
            disk_read: t.size,
            seeks: 1,
        }]
    });
    let mut routes = [settings(t, &inputs[0]), settings(u, &inputs[1])];
    for r in &mut routes {
        r.policy.paid_metadata = e.metadata_bytes;
    }
    let queue = InstallQueue::new(2, 64 << 20, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &a), (u, &b)]).unwrap();
    let mut limits = shared(2 * (e.metadata_bytes + e.transfer_bytes));
    limits.buffer = 64 << 20;
    limits.temporary = e.temp_bytes;
    let mut report = global::ParallelReport::default();
    let mut received = 0;
    let p = pending(&[req(t, 0, M, 1), req(u, 0, M, 2)]);
    let parallel = global::Parallel { limits, workers: 2 };
    let write = |_: Target, _: Slice, data: &[u8]| {
        received += data.len();
        Ok(())
    };
    if adaptive {
        let mut measured = global::AdaptiveReport::default();
        ex.execute_set_adaptive(
            &p,
            &routes,
            global::Adaptive {
                parallel,
                every_steps: 1,
                max_updates: 1,
            },
            &Default::default(),
            &mut measured,
            write,
        )
        .unwrap();
        assert_eq!(measured.updates.len(), 1);
        assert!(
            measured
                .samples
                .iter()
                .all(|m| m.decoded_bytes == t.size && !m.apply_time.is_zero())
        );
        report = measured.parallel;
    } else {
        ex.execute_set_parallel(
            &p,
            &routes,
            parallel,
            &Default::default(),
            &mut report,
            write,
        )
        .unwrap();
    }
    assert_eq!(received, 2 * M);
    assert_eq!(report.peak_active, 1);
    assert_eq!(report.peak_temporary, e.temp_bytes);
    assert_eq!(report.set.charged, limits.network);
    assert_eq!(log.join().unwrap().len(), 4);
}

mod adaptive {
    use super::*;
    use global::{Adaptive, AdaptiveReport, Parallel};
    fn options(network: u64) -> Adaptive {
        Adaptive {
            parallel: Parallel {
                workers: 2,
                limits: shared(network),
            },
            every_steps: 1,
            max_updates: 3,
        }
    }

    #[test]
    fn history_reopens_on_new_object_without_reusing_content_or_permissions() {
        let dir = tempdir().unwrap();
        let a = vec![80; G];
        let b = vec![81; G];
        let (t, u) = (target(&a), target(&b));
        let (base, log) = server_with_hook(vec![(200, answer(&a, 0, G))], |_| {
            thread::sleep(std::time::Duration::from_millis(40))
        });
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let opts = options(M as u64);
        let mut report = AdaptiveReport::default();
        {
            let history = History::open(dir.path(), 600).unwrap();
            let sa = public_session(&base, dir.path(), &a);
            let ex = Executor::new(&queue, REV, [(t, &sa)])
                .unwrap()
                .with_history(&history);
            ex.execute_set_adaptive(
                &pending(&[req(t, 0, G, 1)]),
                &[settings(t, &[])],
                opts,
                &Default::default(),
                &mut report,
                |_, _, d| {
                    assert_eq!(d, a);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(history.save().unwrap(), 1);
        }
        assert_eq!(log.join().unwrap().len(), 1);
        let file = dir.path().join("delivery-history.v1");
        let mut bytes = fs::read(&file).unwrap();
        let data = std::str::from_utf8(&bytes[32..]).unwrap();
        assert!(!data.contains(&base) && !data.contains(&blake3::hash(&a).to_hex().to_string()));
        let path = dir.path().join("candidate");
        fs::write(&path, &b).unwrap();
        let spans = std::iter::once(0..u.size).collect::<Vec<_>>();
        let inputs = [RouteInput::LocalPath(&path, None, &spans)];
        let history = History::open(dir.path(), 600).unwrap();
        let configured = |v| {
            let mut r = settings(v, &inputs);
            r.policy.network_bps = 1 << 30;
            r.policy.latency_us = 0;
            r.policy.disk_bps = 2 << 20;
            r
        };
        let check = |url: &str, v: Target, h: &History| {
            let sb = public_session(url, dir.path(), &b);
            let ex = Executor::new(&queue, REV, [(v, &sb)])
                .unwrap()
                .with_history(h);
            let plan = pending(&[req(v, 0, G, 1)]);
            let preview = ex
                .preview_set(&plan, &[configured(v)], opts.parallel.limits)
                .unwrap();
            preview.selected.unwrap().routes[&v].source
        };
        assert_eq!(check(&base, u, &history), Some(Source::Local));
        assert_eq!(
            check(
                &base,
                Target {
                    scope: [2; 32],
                    ..u
                },
                &history
            ),
            None
        );
        assert_eq!(
            check(
                &base,
                Target {
                    representation: 2,
                    ..u
                },
                &history
            ),
            None
        );
        assert_eq!(check("http://127.0.0.1:1", u, &history), None);
        let sb = public_session(&base, dir.path(), &b);
        let ex = Executor::new(&queue, REV, [(u, &sb)])
            .unwrap()
            .with_history(&history);
        let plan = pending(&[req(u, 0, G, 1)]);
        ex.execute_set_adaptive(
            &plan,
            &[configured(u)],
            opts,
            &Default::default(),
            &mut report,
            |_, _, d| {
                assert_eq!(d, b);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(report.parallel.set.charged, 0);
        assert_eq!(report.samples[0].local_bytes, G as u64);
        let mut invalid = configured(u);
        invalid.policy.network_bps = 0;
        assert!(matches!(
            ex.preview_set(&plan, &[invalid], opts.parallel.limits),
            Err(Error::Invalid)
        ));
        bytes[0] ^= 1;
        fs::write(file, bytes).unwrap();
        assert_eq!(
            check(&base, u, &History::open(dir.path(), 600).unwrap()),
            None
        );
    }

    #[test]
    fn history_prices_failed_knr1_without_disabling_routes_or_relaxing_caps() {
        let data = vec![77; 3 * G];
        let t = target(&data);
        let (base, log) = server(vec![
            (404, vec![]),
            (200, answer(&data, 0, G)),
            (200, answer(&data, 2 * G, 3 * G)),
        ]);
        let dir = tempdir().unwrap();
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let plan = pending(&[req(t, 0, G, 1), req(t, 2 * G, G, 2)]);
        let route = settings(t, &[]);
        let opts = options(M as u64);
        {
            let history = History::open(dir.path(), 3600).unwrap();
            let s = public_session(&base, dir.path(), &data);
            let ex = Executor::new(&queue, REV, [(t, &s)])
                .unwrap()
                .with_history(&history);
            let mut r = AdaptiveReport::default();
            ex.execute_set_adaptive(
                &plan,
                &[route],
                opts,
                &Default::default(),
                &mut r,
                |_, _, _| Ok(()),
            )
            .unwrap();
            assert!(r.samples[0].unsupported_batch);
            assert_eq!(history.save().unwrap(), 1);
        }
        assert_eq!(log.join().unwrap().len(), 3);
        let history = History::open(dir.path(), 3600).unwrap();
        let s = public_session(&base, dir.path(), &data);
        let ex = Executor::new(&queue, REV, [(t, &s)])
            .unwrap()
            .with_history(&history);
        let cmp = ex.preview_routed(&plan, &route).unwrap();
        assert_eq!(cmp.best().unwrap().transport, cost::Transport::Verified);
        assert!(
            cmp.alternatives
                .iter()
                .any(|q| q.transport == cost::Transport::Knr1)
        );
        let mut restricted = route;
        restricted.policy.knr1 = false;
        restricted.policy.network_budget = 0;
        let cmp = ex.preview_routed(&plan, &restricted).unwrap();
        assert!(cmp.best().is_none());
        assert!(
            cmp.alternatives
                .iter()
                .all(|q| q.transport != cost::Transport::Knr1)
        );
    }

    #[test]
    fn history_distinguishes_denial_from_service_failure() {
        for status in [403, 503] {
            let dir = tempdir().unwrap();
            let h = History::open(dir.path(), 60).unwrap();
            let a = vec![12; G];
            let t = target(&a);
            let (base, log) = server(vec![(status, vec![])]);
            let s = public_session(&base, dir.path(), &a);
            let queue = InstallQueue::new(1, G as u64, 0).unwrap();
            let ex = Executor::new(&queue, REV, [(t, &s)])
                .unwrap()
                .with_history(&h);
            let result = ex.execute_set_adaptive(
                &pending(&[req(t, 0, G, 1)]),
                &[settings(t, &[])],
                options(M as u64),
                &Default::default(),
                &mut AdaptiveReport::default(),
                |_, _, _| panic!(),
            );
            assert!(matches!(result,Err(Error::Status(c)) if c==status));
            assert_eq!(h.save().unwrap(), usize::from(status == 503));
            assert_eq!(log.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn slow_verified_read_switches_only_untouched_target_to_local() {
        for adaptive in [false, true] {
            let mut times: Vec<_> = (0..5).map(|_| slow_read(adaptive)).collect();
            times.sort_unstable();
            eprintln!("adaptive={adaptive} times={times:?}");
        }
    }

    fn slow_read(adaptive: bool) -> std::time::Duration {
        let a = vec![43; G];
        let b = vec![54; G];
        let (t, u) = (target(&a), target(&b));
        let body = answer(&a, 0, G);
        let n = body.len() as u64;
        let mut replies = vec![(200, body)];
        if !adaptive {
            replies.push((200, answer(&b, 0, G)));
        }
        let (base, log) = server_with_hook(replies, |_| {
            thread::sleep(std::time::Duration::from_millis(40))
        });
        let dir = tempdir().unwrap();
        let path = dir.path().join("b");
        fs::write(&path, &b).unwrap();
        let sa = public_session(&base, dir.path(), &a);
        let sb = public_session(&base, dir.path(), &b);
        let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
        let spans = std::iter::once(0..u.size).collect::<Vec<_>>();
        let inputs = [RouteInput::LocalPath(&path, None, &spans)];
        let mut route = settings(u, &inputs);
        route.policy.network_bps = 1 << 30;
        route.policy.latency_us = 0;
        route.policy.disk_bps = 2 << 20;
        route.policy.paid_metadata = 11;
        let mut next = req(u, 0, G, 2);
        next.required = false;
        let plan = pending(&[req(t, 0, G, 1), next]);
        let mut report = AdaptiveReport::default();
        let mut count = 0;
        let start = std::time::Instant::now();
        if !adaptive {
            ex.execute_set_parallel(
                &plan,
                &[settings(t, &[]), route],
                options(2 * n + 11).parallel,
                &Default::default(),
                &mut report.parallel,
                |_, s, bytes| {
                    assert_eq!(bytes, if s.consumer == 1 { &a } else { &b });
                    count += 1;
                    Ok(())
                },
            )
            .unwrap();
            let elapsed = start.elapsed();
            assert_eq!(count, 2);
            assert_eq!(report.parallel.set.charged, 2 * n + 11);
            assert_eq!(log.join().unwrap().len(), 2);
            return elapsed;
        }
        ex.execute_set_adaptive(
            &plan,
            &[settings(t, &[]), route],
            options(2 * n + 11),
            &Default::default(),
            &mut report,
            |_, s, bytes| {
                assert_eq!(bytes, if s.consumer == 1 { &a } else { &b });
                count += 1;
                Ok(())
            },
        )
        .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(count, 2);
        assert_eq!(report.updates.len(), 1);
        let event = &report.updates[0];
        assert_eq!((event.changed, event.before, event.after), (1, n, 0));
        assert_eq!(report.parallel.set.charged, n + 11);
        assert_eq!(report.samples[0].network_bytes, n);
        assert_eq!(report.samples[1].local_bytes, G as u64);
        assert_eq!(
            report.parallel.set.steps[1].result.choices[0].source,
            Some(Source::Local)
        );
        assert_eq!(log.join().unwrap().len(), 1);
        elapsed
    }

    #[test]
    fn missing_local_path_respects_remaining_credit() {
        for enough in [false, true] {
            let a = vec![17; G];
            let b = vec![18; G];
            let (t, u) = (target(&a), target(&b));
            let first = answer(&a, 0, G);
            let n = first.len() as u64;
            let mut replies = vec![(200, first)];
            if enough {
                replies.push((200, answer(&b, 0, G)))
            }
            let (base, log) = server(replies);
            let dir = tempdir().unwrap();
            let path = dir.path().join("candidate");
            fs::write(&path, &b).unwrap();
            let sa = public_session(&base, dir.path(), &a);
            let sb = public_session(&base, dir.path(), &b);
            let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
            let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
            let spans = std::iter::once(0..u.size).collect::<Vec<_>>();
            let inputs = [RouteInput::LocalPath(&path, None, &spans)];
            let mut next = req(u, 0, G, 2);
            next.required = false;
            let plan = pending(&[req(t, 0, G, 1), next]);
            let mut report = AdaptiveReport::default();
            let budget = 2 * n - u64::from(!enough);
            let result = ex.execute_set_adaptive(
                &plan,
                &[settings(t, &[]), settings(u, &inputs)],
                options(budget),
                &Default::default(),
                &mut report,
                |target, _, _| {
                    if target == t {
                        fs::remove_file(&path).unwrap();
                    }
                    Ok(())
                },
            );
            assert_eq!(report.updates[0].skipped, !enough);
            if enough {
                result.unwrap();
                assert_eq!(report.updates[0].after, n);
                assert_eq!(report.parallel.set.steps[1].result.replans, 0);
            } else {
                assert!(matches!(result, Err(Error::Limit)))
            }
            assert_eq!(report.parallel.set.charged, if enough { 2 * n } else { n });
            assert_eq!(log.join().unwrap().len(), 1 + usize::from(enough));
        }
    }

    #[test]
    fn unavailable_batch_is_shared_within_endpoint_only() {
        let a = vec![73; 3 * G];
        let b = vec![74; 3 * G];
        for same in [true, false] {
            let (t, u) = (target(&a), target(&b));
            let mut replies = vec![
                (404, vec![]),
                (200, answer(&a, 0, G)),
                (200, answer(&a, 2 * G, 3 * G)),
            ];
            let mut other = vec![(200, answer(&b, 0, G)), (200, answer(&b, 2 * G, 3 * G))];
            let second = if same {
                replies.append(&mut other);
                None
            } else {
                other.insert(0, (404, vec![]));
                Some(server(other))
            };
            let (base, log) = server(replies);
            let dir = tempdir().unwrap();
            let sa = public_session(&base, dir.path(), &a);
            let sb = public_session(second.as_ref().map_or(&base, |v| &v.0), dir.path(), &b);
            let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
            let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb)]).unwrap();
            let mut jobs = vec![];
            for i in [0, 2 * G] {
                jobs.push(req(t, i, G, 1));
                let mut r = req(u, i, G, 2);
                r.required = false;
                jobs.push(r);
            }
            let mut opts = options(M as u64);
            opts.every_steps = 10;
            let mut report = AdaptiveReport::default();
            ex.execute_set_adaptive(
                &pending(&jobs),
                &[settings(t, &[]), settings(u, &[])],
                opts,
                &Default::default(),
                &mut report,
                |_, _, _| Ok(()),
            )
            .unwrap();
            assert!(report.samples[0].unsupported_batch);
            assert_eq!(report.updates[0].changed, usize::from(same));
            assert_eq!(
                report.parallel.set.steps[1].result.replans,
                u32::from(!same)
            );
            assert_eq!(log.join().unwrap().len(), if same { 5 } else { 3 });
            if let Some((_, log)) = second {
                assert_eq!(log.join().unwrap().len(), 3);
            }
        }
    }

    #[test]
    fn refresh_excludes_inflight_and_split_targets() {
        let a = vec![55; G + 731];
        let b = vec![56; G];
        let c = vec![57; G];
        let (t, u, v) = (target(&a), target(&b), target(&c));
        let dir = tempdir().unwrap();
        let data = dir.path().join("third");
        fs::write(&data, &c).unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let (base, log) = server_with_hook(
            vec![(200, answer(&a, 0, G)), (200, answer(&a, G, a.len()))],
            move |i| {
                if i == 1 {
                    recv.recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                }
            },
        );
        let (base2, log2) = server_with_hook(vec![(200, answer(&b, 0, G))], move |_| {
            send.send(()).unwrap()
        });
        let sa = public_session(&base, dir.path(), &a);
        let sb = public_session(&base2, dir.path(), &b);
        let sc = public_session("http://127.0.0.1:1", dir.path(), &c);
        let queue = InstallQueue::new(2, 2 * G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &sa), (u, &sb), (v, &sc)]).unwrap();
        let mut tail = req(t, G, 731, 1);
        tail.required = false;
        let mut second = req(u, 0, G, 2);
        second.rank = 1;
        let mut third = req(v, 0, G, 3);
        third.required = false;
        third.rank = 2;
        let p = pending(&[req(t, 0, G, 1), tail, second, third]);
        let spans = std::iter::once(0..v.size).collect::<Vec<_>>();
        let inputs = [RouteInput::LocalPath(&data, None, &spans)];
        let routes = [settings(t, &[]), settings(u, &[]), settings(v, &inputs)];
        let network = ex
            .preview_set(&p, &routes, shared(M as u64))
            .unwrap()
            .selected
            .unwrap()
            .network;
        let mut report = AdaptiveReport::default();
        let mut total = 0;
        ex.execute_set_adaptive(
            &p,
            &routes,
            options(network),
            &Default::default(),
            &mut report,
            |_, _, bytes| {
                total += bytes.len();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(total, 3 * G + 731);
        assert_eq!(report.parallel.set.charged, network);
        assert_eq!(report.parallel.set.steps.len(), 4);
        assert!(
            report
                .updates
                .iter()
                .all(|e| e.targets == 1 && e.before == 0 && e.after == 0)
        );
        assert!(!report.updates.is_empty());
        assert_eq!(log.join().unwrap().len(), 2);
        assert_eq!(log2.join().unwrap().len(), 1);
    }
}

mod journal {
    use super::*;
    use std::io::{Seek, SeekFrom};
    fn options(network: u64) -> global::Adaptive {
        global::Adaptive {
            parallel: global::Parallel {
                limits: shared(network),
                workers: 2,
            },
            every_steps: 1,
            max_updates: 3,
        }
    }

    #[test]
    fn cancelled_second_phase_leaves_verified_prefix_only() {
        let d = vec![11; G + 731];
        let t = target(&d);
        let mut tail = req(t, G, 731, 1);
        tail.required = false;
        let desired = pending(&[req(t, 0, G, 1), tail]);
        let dir = tempdir().unwrap();
        let journal = Journal::open(&dir.path().join("stage"), REV.installation, [42; 32]).unwrap();
        let work = journal.resume(&desired, None).unwrap();
        let stop = Cancellation::default();
        let tokens = std::collections::BTreeMap::from([(1, stop.clone())]);
        let (base, log) = server_with_hook(
            vec![(200, answer(&d, 0, G)), (200, answer(&d, G, d.len()))],
            move |n| {
                if n == 2 {
                    stop.cancel()
                }
            },
        );
        let s = public_session(&base, dir.path(), &d);
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
        let mut report = global::AdaptiveReport::default();
        let mut run = |p: &Plan| {
            ex.stage_set(
                &journal,
                p,
                &[settings(t, &[])],
                options(M as u64),
                M as u64,
                &tokens,
                &mut report,
            )
        };
        assert!(matches!(run(&work), Err(Error::Cancelled)));
        assert_eq!(log.join().unwrap().len(), 2);
        let after = journal.resume(&desired, None).unwrap();
        assert_eq!(after.estimate().pending, 731);
        assert_eq!(after.estimate().required_pending, 0);
        assert!(matches!(run(&after), Err(Error::Cancelled)));
    }

    #[test]
    fn empty_publication_checks_root_and_installation() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(&dir.path().join("stage"), REV.installation, [7; 32]).unwrap();
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let t = target(&[]);
        let dest = dir.path().join("installed");
        fs::write(&dest, b"old").unwrap();
        let wrong = Revision {
            installation: 2,
            ..REV
        };
        assert!(matches!(
            journal.publish(&queue, wrong, t, &dest, None),
            Err(Error::Stale)
        ));
        assert!(matches!(
            journal.publish(&queue, REV, Target { root: [0; 32], ..t }, &dest, None),
            Err(Error::Integrity)
        ));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        journal.publish(&queue, REV, t, &dest, None).unwrap();
        assert_eq!(fs::metadata(dest).unwrap().len(), 0);
    }

    #[test]
    fn restart_rechecks_changed_groups_and_reuses_only_common_components() {
        let d = vec![42; 2 * G + 731];
        let t = target(&d);
        let b = vec![80; G];
        let u = target(&b);
        let dir = tempdir().unwrap();
        let storage = dir.path().join("journal");
        let open = || Journal::open(&storage, REV.installation, [13; 32]).unwrap();
        let dest = dir.path().join("installed");
        fs::write(&dest, b"old").unwrap();
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let opts = options(M as u64);
        let mut report = global::AdaptiveReport::default();
        {
            // Diagnostics may claim an object is already installed. No journal record yet.
            let p = plan(
                REV,
                &[req(t, 9, 13, 1), req(t, 1, 7, 2)],
                Coverage {
                    revision: REV,
                    ranges: &[Verified {
                        target: t,
                        offset: 0,
                        len: G as u64,
                    }],
                },
            )
            .unwrap();
            let j = open();
            let work = j.resume(&p, None).unwrap();
            assert_eq!(work.estimate().pending, G as u64);
            let budget = work.estimate().staged_disk.unwrap();
            assert_eq!(budget, G as u64 + 32);
            let (base, log) = server(vec![(200, answer(&d, 0, G))]);
            let sa = public_session(&base, dir.path(), &d);
            let ex = Executor::new(&queue, REV, [(t, &sa)]).unwrap();
            let routes = [settings(t, &[])];
            assert!(matches!(
                ex.stage_set(
                    &j,
                    &work,
                    &routes,
                    opts,
                    budget - 1,
                    &Default::default(),
                    &mut report
                ),
                Err(Error::Limit)
            ));
            ex.stage_set(
                &j,
                &work,
                &routes,
                opts,
                budget,
                &Default::default(),
                &mut report,
            )
            .unwrap();
            assert_eq!(log.join().unwrap().len(), 1);
            assert_eq!(j.read_group(t, 0).unwrap(), d[..G]);
            assert!(matches!(
                j.publish(&queue, REV, t, &dest, None),
                Err(Error::Integrity)
            ));
            assert_eq!(fs::read(&dest).unwrap(), b"old");
        }
        let rev = Revision {
            snapshot: [8; 32],
            ..REV
        };
        let full = plan(
            rev,
            &[req(t, 0, d.len(), 3), req(u, 0, G, 4)],
            Coverage {
                revision: rev,
                ranges: &[],
            },
        )
        .unwrap();
        let j = open();
        let work = j.resume(&full, None).unwrap();
        assert_eq!(work.estimate().local_verified, G as u64);
        assert_eq!(work.estimate().pending, (2 * G + 731) as u64);
        assert_eq!(
            work.estimate().staged_disk,
            Some((2 * G + 731 + 3 * 32) as u64)
        );
        let other = Journal::open(&storage, REV.installation, [12; 32]).unwrap();
        assert_eq!(
            other.resume(&full, None).unwrap().estimate().local_verified,
            0
        );
        for changed in [
            Target {
                scope: [1; 32],
                ..t
            },
            Target {
                representation: 4,
                ..t
            },
            Target { root: [0; 32], ..t },
        ] {
            assert_eq!(
                j.resume(&pending(&[req(changed, 0, G, 1)]), None)
                    .unwrap()
                    .estimate()
                    .local_verified,
                0
            );
        }
        let cache = tempdir().unwrap();
        let (base, log) = server(vec![(200, answer(&d, G, d.len()))]);
        let (base2, log2) = server(vec![(200, answer(&b, 0, G))]);
        let sa = public_session(&base, cache.path(), &d);
        let sb = public_session(&base2, cache.path(), &b);
        let ex = Executor::new(&queue, rev, [(t, &sa), (u, &sb)]).unwrap();
        let routes = [settings(t, &[]), settings(u, &[])];
        // The cap must accommodate both missing groups in a single verified response.
        let queue2 = InstallQueue::new(2, 4 * G as u64, 0).unwrap();
        let ex2 = Executor::new(&queue2, rev, [(t, &sa), (u, &sb)]).unwrap();
        let cap = work.estimate().staged_disk.unwrap();
        assert!(matches!(
            ex.stage_set(
                &j,
                &work,
                &routes,
                options(0),
                cap,
                &Default::default(),
                &mut report
            ),
            Err(Error::Limit)
        ));
        ex2.stage_set(
            &j,
            &work,
            &routes,
            opts,
            cap,
            &Default::default(),
            &mut report,
        )
        .unwrap();
        assert_eq!(requested(log.join().unwrap()), [(G, d.len())]);
        assert_eq!(log2.join().unwrap().len(), 1);
        let done = j.resume(&full, None).unwrap();
        assert_eq!(done.estimate().pending, 0);
        assert_eq!(j.read_group(t, (2 * G) as u64).unwrap(), d[2 * G..]);
        let stop = Cancellation::default();
        stop.cancel();
        assert!(matches!(
            j.resume(&full, Some(&stop)),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            j.publish(&queue, rev, t, &dest, Some(&stop)),
            Err(Error::Cancelled)
        ));
        queue.freeze();
        assert!(matches!(
            j.publish(&queue, rev, t, &dest, None),
            Err(Error::Stale)
        ));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        let path = fs::read_dir(&storage)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.metadata().unwrap().len() > 2 * G as u64)
            .unwrap();
        let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start((G + 32) as u64)).unwrap();
        f.write_all(b"X").unwrap();
        drop(f);
        assert!(matches!(
            ex2.stage_set(
                &j,
                &done,
                &routes,
                opts,
                cap,
                &Default::default(),
                &mut report
            ),
            Err(Error::Stale)
        ));
        assert!(matches!(
            j.publish(&queue2, rev, t, &dest, None),
            Err(Error::Integrity)
        ));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        let repair = j.resume(&full, None).unwrap();
        assert_eq!(repair.estimate().pending, G as u64);
        let (base, log) = server(vec![(200, answer(&d, G, 2 * G))]);
        let sa = public_session(&base, cache.path(), &d);
        let ex = Executor::new(&queue2, rev, [(t, &sa), (u, &sb)]).unwrap();
        ex.stage_set(
            &j,
            &repair,
            &routes,
            opts,
            G as u64 + 32,
            &Default::default(),
            &mut report,
        )
        .unwrap();
        assert_eq!(requested(log.join().unwrap()), [(G, 2 * G)]);
        j.publish(&queue2, rev, t, &dest, None).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), d);
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len((2 * (G + 32) + 731 + 5) as u64)
            .unwrap();
        assert_eq!(j.resume(&full, None).unwrap().estimate().pending, 731);
    }
}

#[cfg(feature = "bittorrent")]
mod peers {
    use super::super::bittorrent::{Mode, options, range, seed, seed_with_hook};
    use super::*;
    use kitsunebi_http::scan::MetadataCost;
    use std::{sync::mpsc, time::Duration};

    #[cfg(feature = "recovery")]
    #[test]
    fn resilient_delivery_keeps_verified_prefix_across_transports() {
        use kitsunebi_http::portable::{
            Assembly, Exporter,
            delivery::{Plan, Priority, Route},
            recovery::Source as Lane,
        };
        let data = sample_bytes();
        let t = target(&data);
        let dir = tempdir().unwrap();
        let dest = dir.path().join("installed");
        let input = dir.path().join("source");
        fs::write(&dest, b"old").unwrap();
        fs::write(&input, &data).unwrap();
        let mut export = Exporter::open(&input, 8192, |_, _| true).unwrap();
        export
            .write_recovery(dir.path(), 1 << 20, |_, _| true)
            .unwrap();
        export
            .write(
                &dir.path().join("middle.knt"),
                4 * G as u64..2 * M as u64,
                |_, _| true,
            )
            .unwrap();
        drop(export);
        fs::remove_file(input).unwrap();

        // Warm group 0. Origin stops after group 1. Its mirror is unavailable.
        let mut cut = answer(&data, G, M + G);
        cut.truncate(cut.len() - 63 * G);
        let (origin, primary) = server(vec![(200, answer(&data, 0, G)), (0, cut)]);
        let (mirror, backup) = server(vec![(503, vec![])]);
        let origin_client = Client::new(&origin).unwrap();
        let warm = origin_client
            .with_cache(dir.path())
            .blob(t.root, t.size, Access::Public)
            .unwrap()
            .session(3 * M as u64)
            .unwrap();
        warm.read(0..1, None).unwrap();
        drop(warm);
        let http = Client::new(&origin)
            .unwrap()
            .with_cache(dir.path())
            .with_mirrors(&[&mirror])
            .unwrap()
            .blob(t.root, t.size, Access::Public)
            .unwrap()
            .session(3 * M as u64)
            .unwrap();

        // LAN returns group 2 but corrupts the next one. Only group 3 may go to TCP.
        let mut bad = answer(&data, 2 * G, M + 2 * G);
        let pos = bad.len() - 63 * G + 100;
        bad[pos] ^= 1;
        // Don't keep writing a megabyte after the decoder rejects group 3.
        bad.truncate(bad.len() - 62 * G);
        let (near, lan_log) = server(vec![(200, bad)]);
        let lan = Client::new(&near)
            .unwrap()
            .blob(t.root, t.size, Access::Public)
            .unwrap()
            .session(0)
            .unwrap();
        let (addr, seeder) = seed(Mode::Good, 1);
        let (meta, meta_log) = server(vec![(200, outboard(&data))]);
        let peer_session = public_session(&meta, &dir.path().join("peer"), &data);
        peer_session.prepare_import(M as u64, None).unwrap();
        let peer = peer_session
            .prepare_peer_route(
                t,
                options(),
                addr,
                &[range(3 * G, 1)],
                1,
                1,
                &mut MetadataCost::default(),
            )
            .unwrap();
        let mut job = Assembly::new(&dest, t.root, t.size).unwrap();
        let plan = Plan {
            routes: &[
                Route::Peer(&peer_session, &peer),
                Route::Lan(&lan),
                Route::Http(&http),
            ],
            media: &[dir.path()],
            priority: Priority::Background,
            remote_reads: 3,
            remote_bytes: (2 * M + G) as u64,
            relay: None,
        };
        let (r, repair) = job
            .deliver_resilient(plan, &[Lane::File(&dir.path().join("0.kne1"))], |_| true)
            .unwrap();
        assert_eq!(
            (r.cache_bytes, r.http_bytes, r.lan_bytes, r.peer_bytes),
            (G as u64, G as u64, G as u64, G as u64)
        );
        assert_eq!(
            (r.reads, r.failed_routes, r.charged_bytes),
            (3, 2, (2 * M + G) as u64)
        );
        assert!(matches!(r.last_error, Some(Error::Integrity)));
        assert_eq!(r.media_bytes, (2 * M - 4 * G) as u64);
        assert_eq!(
            (r.missing_bytes, repair.restored_bytes, repair.missing_bytes),
            (0, 731, 0)
        );
        assert_eq!(requested(primary.join().unwrap()), [(0, G), (G, M + G)]);
        assert_eq!(requested(backup.join().unwrap()), [(2 * G, M + G)]);
        assert_eq!(requested(lan_log.join().unwrap()), [(2 * G, M + 2 * G)]);
        assert_eq!(meta_log.join().unwrap().len(), 1);
        assert_eq!(seeder.join().unwrap(), [3 * G]);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        job.publish(|_, _| true).unwrap();
        assert_eq!(fs::read(dest).unwrap(), data);
    }

    #[test]
    fn unified_delivery_peer_only_requested_group() {
        use kitsunebi_http::portable::{
            Assembly,
            delivery::{Plan, Priority, Route},
        };
        let d = sample_bytes();
        let t = target(&d);
        let (addr, seeder) = seed(Mode::Good, 1);
        let (base, log) = server(vec![(200, outboard(&d))]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &d);
        s.prepare_import(M as u64, None).unwrap();
        let peer = s
            .prepare_peer_route(
                t,
                options(),
                addr,
                &[range(G, 1)],
                1,
                1,
                &mut MetadataCost::default(),
            )
            .unwrap();
        let mut a = Assembly::new(&dir.path().join("out"), t.root, t.size).unwrap();
        let r = a
            .deliver(
                Plan {
                    media: &[],
                    routes: &[Route::Http(&s), Route::Peer(&s, &peer)],
                    priority: Priority::Background,
                    remote_bytes: G as u64,
                    remote_reads: 1,
                    relay: None,
                },
                |_| true,
            )
            .unwrap();
        assert_eq!((r.peer_bytes, r.http_bytes, r.reads), (G as u64, 0, 1));
        assert_eq!(seeder.join().unwrap(), [G]);
        assert_eq!(log.join().unwrap().len(), 1);
    }

    #[test]
    fn concurrent_peer_http_and_local_under_one_budget() {
        let a = sample_bytes();
        let b = vec![92; G];
        let (t, u) = (target(&a), target(&b));
        let (http_tx, http_rx) = mpsc::channel();
        let (peer_tx, peer_rx) = mpsc::channel();
        let (addr, seeder) = seed_with_hook(Mode::Good, 1, move || {
            peer_tx.send(()).unwrap();
            http_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        let tree = outboard(&a);
        let wire = answer(&a, 2 * M, SIZE);
        let budget = tree.len() as u64 + wire.len() as u64 + G as u64;
        let (base, log) = server_with_hook(vec![(200, tree), (200, wire)], move |n| {
            if n == 2 {
                http_tx.send(()).unwrap();
                peer_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            }
        });
        let dir = tempdir().unwrap();
        let sa = public_session(&base, dir.path(), &a);
        let sb = public_session(&base, dir.path(), &b);
        let paid = sa.prepare_import(M as u64, None).unwrap().outboard_bytes;
        let mut cost = MetadataCost::default();
        let route = sa
            .prepare_peer_route(
                t,
                options(),
                addr,
                &[range(G + 5, 1), range(G, G)],
                1 << 30,
                1,
                &mut cost,
            )
            .unwrap();
        assert_eq!(cost.requests, 0);
        let peer = [RouteInput::Peer(&route)];
        let file = dir.path().join("candidate");
        fs::write(&file, &b).unwrap();
        let spans = std::iter::once(0..u.size).collect::<Vec<_>>();
        let local = [RouteInput::LocalPath(&file, None, &spans)];
        let mut routes = [settings(t, &peer), settings(u, &local)];
        routes[0].policy.paid_metadata = paid;
        let q = InstallQueue::new(3, 3 * G as u64, 0).unwrap();
        let ex = Executor::new(&q, REV, [(t, &sa), (u, &sb)]).unwrap();
        let p = pending(&[
            req(t, G, G, 1),
            req(t, G + 5, 1, 2),
            req(t, 2 * M, 731, 1),
            req(u, 0, G, 3),
        ]);
        let preview = ex
            .preview_set(&p, &routes, shared(budget))
            .unwrap()
            .selected
            .unwrap();
        assert_eq!(preview.network, budget);
        assert!(matches!(
            preview.routes[&t].source,
            Some(Source::Peer { .. })
        ));
        assert_eq!(preview.routes[&u].source, Some(Source::Local));
        assert_eq!(route.report().connections, 0);
        assert!(
            ex.preview_set(&p, &routes, shared(budget - 1))
                .unwrap()
                .selected
                .is_none()
        );
        let mut report = global::ParallelReport::default();
        let mut n = 0;
        ex.execute_set_parallel(
            &p,
            &routes,
            global::Parallel {
                limits: shared(budget),
                workers: 3,
            },
            &Default::default(),
            &mut report,
            |v, s, bytes| {
                let data = if v == t { &a } else { &b };
                assert_eq!(bytes, &data[s.offset as usize..(s.offset + s.len) as usize]);
                n += bytes.len();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(n, G * 2 + 732);
        assert_eq!(report.set.charged, budget);
        assert!(report.peak_buffer <= 3 * G as u64);
        assert_eq!(seeder.join().unwrap(), [G]);
        assert_eq!(
            requested(log.join().unwrap().into_iter().skip(1).collect()),
            [(2 * M, SIZE)]
        );
        let r = route.report();
        assert_eq!(
            (r.requests, r.payload_bytes, r.accepted_bytes),
            (1, G as u64, G as u64)
        );
        eprintln!(
            "mixed charged={budget} peak={} peer={r:?}",
            report.peak_buffer
        );
    }

    #[test]
    fn journal_reuses_peer_group_before_http_tail_and_skips_stale_context() {
        let d = sample_bytes();
        let t = target(&d);
        let (addr, seeder) = seed(Mode::Good, 1);
        let wire = answer(&d, 2 * M, SIZE);
        let n = wire.len() as u64;
        let (base, log) = server(vec![(200, outboard(&d)), (200, wire)]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &d);
        let mut o = options();
        o.payload_budget = G as u64 - 1;
        let mut cost = MetadataCost::default();
        assert!(matches!(
            s.prepare_peer_route(t, o, addr, &[range(G, 1)], 1, 1, &mut cost),
            Err(Error::Limit)
        ));
        assert_eq!(cost.requests, 0);
        let paid = s.prepare_import(M as u64, None).unwrap().outboard_bytes;
        let peer = s
            .prepare_peer_route(t, options(), addr, &[range(G, 1)], 1 << 30, 1, &mut cost)
            .unwrap();
        let input = [RouteInput::Peer(&peer)];
        let mut r = settings(t, &input);
        r.policy.paid_metadata = paid;
        let queue = InstallQueue::new(1, G as u64, 0).unwrap();
        let other = Target {
            scope: [5; 32],
            ..t
        };
        let diff = Executor::new(&queue, REV, [(other, &s)]).unwrap();
        assert!(matches!(
            diff.preview_routed(&pending(&[req(other, G, G, 1)]), &settings(other, &input)),
            Err(Error::Stale)
        ));
        let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
        let journal = Journal::open(&dir.path().join("stage"), REV.installation, [42; 32]).unwrap();
        let mut tail = req(t, 2 * M, 731, 2);
        tail.required = false;
        let desired = pending(&[tail, req(t, G + 7, 1, 1)]);
        let p = journal.resume(&desired, None).unwrap();
        let budget = paid + G as u64 + n;
        let opts = global::Adaptive {
            parallel: global::Parallel {
                limits: shared(budget),
                workers: 2,
            },
            every_steps: 1,
            max_updates: 2,
        };
        let choice = ex
            .preview_set(&p, &[r], shared(budget))
            .unwrap()
            .selected
            .unwrap();
        assert_eq!(choice.routes[&t].required_network, G as u64);
        let mut report = global::AdaptiveReport::default();
        ex.stage_set(
            &journal,
            &p,
            &[r],
            opts,
            p.estimate().staged_disk.unwrap(),
            &Default::default(),
            &mut report,
        )
        .unwrap();
        assert_eq!(report.parallel.set.charged, budget);
        assert_eq!(report.parallel.set.steps.len(), 2);
        assert_eq!(report.parallel.set.steps[1].charged, n);
        assert_eq!(seeder.join().unwrap(), [G]);
        assert_eq!(log.join().unwrap().len(), 2);
        assert_eq!(
            journal.resume(&desired, None).unwrap().estimate().pending,
            0
        );
        assert_eq!(journal.read_group(t, G as u64).unwrap(), d[G..2 * G]);
        assert_eq!(journal.read_group(t, (2 * M) as u64).unwrap(), d[2 * M..]);
        assert_eq!(peer.report().requests, 1);
    }

    #[test]
    fn corrupt_peer_never_escapes_or_spends_unapproved_credit() {
        for enough in [false, true] {
            let d = sample_bytes();
            let t = target(&d);
            let (addr, h) = seed(Mode::Corrupt, 1);
            let ids = install::indices(G, 2 * G);
            let mut replies = vec![(200, b"KNP1".to_vec()), (200, install::pairs(&d, &ids))];
            let wire = answer(&d, G, 2 * G);
            let n = wire.len() as u64;
            if enough {
                replies.push((200, wire))
            }
            let (base, log) = server(replies);
            let dir = tempdir().unwrap();
            let s = public_session(&base, dir.path(), &d);
            let mut cost = MetadataCost::default();
            let peer = s
                .prepare_peer_route(t, options(), addr, &[range(G, G)], 1 << 30, 1, &mut cost)
                .unwrap();
            let paid = cost.request_bytes + cost.response_bytes;
            assert!(paid > 0);
            let input = [RouteInput::Peer(&peer)];
            let mut r = settings(t, &input);
            let q = InstallQueue::new(1, G as u64, 0).unwrap();
            let ex = Executor::new(&q, REV, [(t, &s)]).unwrap();
            let p = pending(&[req(t, G, G, 1)]);
            assert!(matches!(ex.preview_routed(&p, &r), Err(Error::Invalid)));
            r.policy.paid_metadata = paid;
            let cap = paid + G as u64 + n - u64::from(!enough);
            let mut report = global::ParallelReport::default();
            let mut out = Vec::new();
            let result = ex.execute_set_parallel(
                &p,
                &[r],
                global::Parallel {
                    limits: shared(cap),
                    workers: 1,
                },
                &Default::default(),
                &mut report,
                |_, _, b| {
                    out.extend_from_slice(b);
                    Ok(())
                },
            );
            if enough {
                result.unwrap();
                assert_eq!(out, d[G..2 * G]);
                assert_eq!(report.set.charged, cap)
            } else {
                assert!(matches!(result, Err(Error::Limit)));
                assert!(out.is_empty());
                assert_eq!(report.set.charged, paid + G as u64)
            }
            assert_eq!(peer.report().rejected_bytes, G as u64);
            assert_eq!(h.join().unwrap(), [G]);
            assert_eq!(log.join().unwrap().len(), 2 + usize::from(enough));
        }
    }
}

#[test]
fn global_chain_to_packed_journal() {
    use super::chain::{edge, id, opts, versions};
    let (a, b, c) = versions();
    let t = target(&c);
    let (ab, p) = edge(&a, &b);
    let (bc, q) = edge(&b, &c);
    let (base, log) = server(vec![
        (200, ab),
        (404, vec![]),
        (200, bc),
        (200, answer(&p, 0, p.len())),
        (200, answer(&q, 0, q.len())),
    ]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("live");
    fs::write(&path, &a).unwrap();
    let s = public_session(&base, dir.path(), &c);
    let queue = InstallQueue::new(1, 32 << 20, 0).unwrap();
    let ex = Executor::new(&queue, REV, [(t, &s)]).unwrap();
    let compact =
        Journal::open_compact(&dir.path().join("chain"), REV.installation, [3; 32]).unwrap();
    let pack =
        Journal::open_packed(&dir.path().join("packed"), REV.installation, [3; 32], 5).unwrap();
    let install = s
        .plan_chain_resumable(&compact, t, opts(), id(&a), &path, &[id(&b)], |_, _| true)
        .unwrap();
    let e = install.estimate();
    let inputs = [RouteInput::Install {
        plan: &install,
        scratch: dir.path(),
        disk_read: t.size,
        seeks: 1,
    }];
    let mut route = settings(t, &inputs);
    route.policy.paid_metadata = e.metadata_bytes;
    route.policy.latency_us = 0;
    let desired = pending(&[req(t, 0, c.len(), 1)]);
    let work = pack.resume(&desired, None).unwrap();
    let mut limits = shared(e.metadata_bytes + e.transfer_bytes);
    limits.buffer = 32 << 20;
    let preview = ex.preview_set(&work, &[route], limits).unwrap();
    let quote = &preview.selected.as_ref().unwrap().routes[&t];
    assert_eq!(quote.source, Some(Source::Knd1));
    assert_eq!(quote.work.decode, t.size * 2);
    let mut report = global::AdaptiveReport::default();
    let options = global::Adaptive {
        parallel: global::Parallel { limits, workers: 1 },
        every_steps: 1,
        max_updates: 1,
    };
    ex.stage_set(
        &pack,
        &work,
        &[route],
        options,
        5 * (G as u64 + 64),
        &Default::default(),
        &mut report,
    )
    .unwrap();
    assert_eq!(pack.resume(&desired, None).unwrap().estimate().pending, 0);
    assert_eq!(pack.read_group(t, 4 * G as u64).unwrap(), c[4 * G..]);
    assert_eq!(fs::read(&path).unwrap(), a);
    pack.publish(&queue, REV, t, &path, None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), c);
    assert_eq!(log.join().unwrap().len(), 5);
}
