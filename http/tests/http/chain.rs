// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    InstallOptions, delta,
    update::{Object, Update},
};
use std::io::Cursor;

pub(super) fn id(data: &[u8]) -> Object {
    (*blake3::hash(data).as_bytes(), data.len() as u64)
}
pub(super) fn edge(a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut map = Update::build(a, b).unwrap();
    map.refine(Cursor::new(a), Cursor::new(b)).unwrap();
    let mut patch = vec![];
    delta::build(&map, Cursor::new(a), b, &mut patch).unwrap();
    let desc = |d: &[u8]| serde_json::json!({"size":d.len(),"blake3":blake3::hash(d).to_string()});
    let doc = serde_json::json!({"format":"kitsunebi-update/1","from":desc(a),"to":desc(b),"artifacts":{"knd1":desc(&patch)}});
    (serde_json::to_vec(&doc).unwrap(), patch)
}
pub(super) fn opts() -> InstallOptions {
    InstallOptions {
        network_budget: M as u64,
        disk_budget: M as u64,
        memory_budget: 16 * M as u64,
        bytes_per_second: M as u64,
        decode_bytes_per_second: 100 * M as u64,
        ..Default::default()
    }
}
pub(super) fn versions() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut a = vec![0; 65536 + 731];
    blake3::Hasher::new()
        .update(b"chain")
        .finalize_xof()
        .fill(&mut a);
    let mut b = a.clone();
    b[8] ^= 1;
    let mut c = b.clone();
    c[65536] ^= 1;
    (a, b, c)
}
#[test]
fn two_hops_are_atomic_and_authenticated() {
    let (a, b, c) = versions();
    let (ab, p) = edge(&a, &b);
    let (bc, q) = edge(&b, &c);
    let mut broken = answer(&q, 0, q.len());
    *broken.last_mut().unwrap() ^= 1;
    let (url, log) = server(vec![
        (200, ab.clone()),
        (404, vec![]),
        (200, bc.clone()),
        (200, answer(&p, 0, p.len())),
        (200, broken),
        (200, answer(&p, 0, p.len())),
        (200, answer(&q, 0, q.len())),
    ]);
    let dir = tempdir().unwrap();
    let dest = dir.path().join("live");
    fs::write(&dest, &a).unwrap();
    let s = public_session(&url, dir.path(), &c);
    let plan = s
        .plan_chain(opts(), id(&a), &dest, &[id(&b)], None, |_, _| true)
        .unwrap();
    let e = plan.estimate();
    assert_eq!(e.strategy, 5);
    assert_eq!(
        plan.chain_steps(),
        vec![(id(&a), id(&b), id(&p)), (id(&b), id(&c), id(&q))]
    );
    assert_eq!(e.temp_bytes, (b.len() + c.len() + q.len()) as u64);
    assert_eq!(e.metadata_bytes, (ab.len() + bc.len()) as u64);
    assert_eq!(e.transfer_bytes, (p.len() + q.len() + 16) as u64);
    assert_eq!((e.planning_requests, e.transfer_requests), (3, 2));
    let run = || plan.execute(&s, Some(&dest), None, |_, _| true);
    fs::write(&dest, &b).unwrap();
    assert!(matches!(run(), Err(Error::Stale)));
    fs::write(&dest, &a).unwrap();
    assert!(matches!(run(), Err(Error::Integrity)));
    assert_eq!(fs::read(&dest).unwrap(), a);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    run().unwrap();
    assert_eq!(fs::read(&dest).unwrap(), c);
    let log = log.join().unwrap();
    assert_eq!(log.len(), 7);
    assert!(log[3].contains(&format!("/knd1/{}/verified", blake3::hash(&p))));
    println!(
        "full={} chain={} metadata={} peak={}",
        c.len(),
        e.transfer_bytes,
        e.metadata_bytes,
        e.temp_bytes
    );
}
#[test]
fn compare_direct_chain_and_full_with_budgets() {
    let (a, b, c) = versions();
    let (ab, _) = edge(&a, &b);
    let (ac, _) = edge(&a, &c);
    let (bc, _) = edge(&b, &c);
    let dir = tempdir().unwrap();
    let dest = dir.path().join("live");
    fs::write(&dest, &a).unwrap();
    for (direct, options, strategy, fits) in [
        (true, opts(), 2, 1),
        (
            false,
            InstallOptions {
                latency_us: 1_000_000,
                ..opts()
            },
            0,
            1,
        ),
        (
            false,
            InstallOptions {
                disk_budget: c.len() as u64,
                ..opts()
            },
            0,
            1,
        ),
        (
            false,
            InstallOptions {
                network_budget: 1,
                ..opts()
            },
            5,
            0,
        ),
    ] {
        let (url, log) = server(vec![
            (200, ab.clone()),
            if direct {
                (200, ac.clone())
            } else {
                (404, vec![])
            },
            (200, bc.clone()),
        ]);
        let s = public_session(&url, dir.path(), &c);
        let plan = s
            .plan_chain(options, id(&a), &dest, &[id(&b)], None, |_, _| true)
            .unwrap();
        let e = plan.estimate();
        assert_eq!((e.strategy, e.fits), (strategy, fits));
        if fits == 0 {
            assert!(matches!(
                plan.execute(&s, Some(&dest), None, |_, _| true),
                Err(Error::Limit)
            ));
        }
        assert_eq!(log.join().unwrap().len(), 3);
    }
}
#[test]
fn old_node_full_download_denial_and_cancellation() {
    let (a, b, c) = versions();
    let (url, log) = server(vec![
        (403, vec![]),
        (404, vec![]),
        (200, answer(&c, 0, c.len())),
        (200, answer(&c, 0, c.len())),
    ]);
    let dir = tempdir().unwrap();
    let dest = dir.path().join("live");
    fs::write(&dest, &a).unwrap();
    let s = public_session(&url, dir.path(), &c);
    let plan =
        |versions: &[Object]| s.plan_chain(opts(), id(&a), &dest, versions, None, |_, _| true);
    assert!(matches!(plan(&[id(&b); 7]), Err(Error::Limit)));
    assert!(matches!(plan(&[id(&b); 2]), Err(Error::Invalid)));
    assert!(matches!(plan(&[]), Err(Error::Status(403))));
    let full = plan(&[]).unwrap();
    assert_eq!(full.estimate().strategy, 0);
    assert!(matches!(
        full.execute(&s, Some(&dest), None, |n, total| n < total),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&dest).unwrap(), a);
    full.execute(&s, Some(&dest), None, |_, _| true).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), c);
    assert_eq!(log.join().unwrap().len(), 4);
}

#[test]
fn choose_between_competing_intermediates() {
    let (a, c, d) = versions();
    let mut b = a.clone();
    b[..4096].reverse();
    let (ab, _) = edge(&a, &b);
    let (ac, p) = edge(&a, &c);
    let (bd, _) = edge(&b, &d);
    let (cd, q) = edge(&c, &d);
    let (url, log) = server(vec![
        (200, ab),
        (200, ac),
        (404, vec![]),
        (404, vec![]),
        (200, bd),
        (200, cd),
    ]);
    let dir = tempdir().unwrap();
    let source = dir.path().join("live");
    fs::write(&source, &a).unwrap();
    let session = public_session(&url, dir.path(), &d);
    let plan = session
        .plan_chain(opts(), id(&a), &source, &[id(&b), id(&c)], None, |_, _| {
            true
        })
        .unwrap();
    assert_eq!(
        plan.chain_steps(),
        vec![(id(&a), id(&c), id(&p)), (id(&c), id(&d), id(&q))]
    );
    assert_eq!(log.join().unwrap().len(), 6);
}

#[test]
fn check_access_again_before_downloading() {
    let (a, b, _) = versions();
    let (ab, _) = edge(&a, &b);
    let (url, log) = server(vec![(200, vec![]), (200, ab), (403, vec![])]);
    let dir = tempdir().unwrap();
    let path = dir.path().join("live");
    fs::write(&path, &a).unwrap();
    let s = Client::new(&url)
        .unwrap()
        .blob(
            id(&b).0,
            id(&b).1,
            Access::Private {
                issuer: "publisher",
                owner: "owner",
                namespace: "test",
                scope: "update",
                passport: "fixture",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    let plan = s
        .plan_chain(opts(), id(&a), &path, &[], Some("fixture"), |_, _| true)
        .unwrap();
    assert_eq!(plan.estimate().strategy, 2);
    assert!(matches!(
        plan.execute(&s, Some(&path), Some("revoked"), |_, _| true),
        Err(Error::Status(403))
    ));
    assert_eq!(fs::read(path).unwrap(), a);
    let reqs = log.join().unwrap();
    assert!(reqs[2].starts_with("head "));
    assert!(reqs[1].contains("/v1/ns/test/blob/"));
}

#[test]
fn interrupted_chain_checks_checkpoint_before_retry() {
    use kitsunebi_http::selection::delivery::{Journal, Target};
    let (a, b, c) = versions();
    let t = Target {
        root: id(&c).0,
        size: id(&c).1,
        scope: [7; 32],
        representation: 0,
    };
    let (ab, p) = edge(&a, &b);
    let (bc, q) = edge(&b, &c);
    let dir = tempdir().unwrap();
    let path = dir.path().join("live");
    fs::write(&path, &a).unwrap();
    let stage = dir.path().join("stage");
    let open = || Journal::open_compact(&stage, 1, [3; 32]).unwrap();
    {
        let (url, log) = server(vec![
            (200, ab.clone()),
            (404, vec![]),
            (200, bc.clone()),
            (200, answer(&p, 0, p.len())),
        ]);
        let s = public_session(&url, dir.path(), &c);
        let j = open();
        let plan = s
            .plan_chain_resumable(&j, t, opts(), id(&a), &path, &[id(&b)], |_, _| true)
            .unwrap();
        assert_eq!(plan.chain_steps().len(), 2);
        let result = plan.execute(&s, Some(&path), None, |_, _| {
            stage
                .read_dir()
                .unwrap()
                .flatten()
                .all(|e| e.path().extension().unwrap_or_default() != "knj1")
        });
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(log.join().unwrap().len(), 4);
        assert_eq!(fs::read(&path).unwrap(), a);
    }
    let file = stage
        .read_dir()
        .unwrap()
        .flatten()
        .find(|e| e.path().extension().unwrap_or_default() == "part")
        .unwrap()
        .path();
    assert_eq!(fs::read(&file).unwrap(), b);
    let (url, log) = server(vec![
        (404, vec![]),
        (200, bc.clone()),
        (200, ab),
        (404, vec![]),
        (200, bc.clone()),
        (404, vec![]),
        (200, bc),
        (200, answer(&q, 0, q.len())),
    ]);
    let s = public_session(&url, dir.path(), &c);
    let j = open();
    let plan = || {
        s.plan_chain_resumable(&j, t, opts(), id(&a), &path, &[id(&b)], |_, _| true)
            .unwrap()
    };
    let resumed = plan();
    assert_eq!(resumed.chain_steps(), vec![(id(&b), id(&c), id(&q))]);
    assert_eq!(resumed.estimate().transfer_bytes, q.len() as u64 + 8);
    fs::write(&file, &a).unwrap();
    assert!(matches!(
        resumed.execute(&s, Some(&path), None, |_, _| true),
        Err(Error::Stale)
    ));
    assert_eq!(plan().chain_steps().len(), 2);
    fs::write(&file, &b).unwrap();
    plan().execute(&s, Some(&path), None, |_, _| true).unwrap();
    assert_eq!(log.join().unwrap().len(), 8);
    assert_eq!(fs::read(&path).unwrap(), c);
    assert_eq!(stage.read_dir().unwrap().count(), 0);
}
