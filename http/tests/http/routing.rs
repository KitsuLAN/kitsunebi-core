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
