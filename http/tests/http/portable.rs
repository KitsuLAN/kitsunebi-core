// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::portable::{Assembly, Exporter};
const SIZE: usize = 2 * M + 731;
fn fixture(dir: &std::path::Path) -> (Vec<u8>, Exporter) {
    let data: Vec<_> = (0..SIZE)
        .map(|i| (i.wrapping_mul(47) ^ (i >> 14)) as u8)
        .collect();
    let path = dir.join("data");
    fs::write(&path, &data).unwrap();
    let export = Exporter::open(&path, 8192, |_, _| true).unwrap();
    assert_eq!(
        export.identity(),
        (*blake3::hash(&data).as_bytes(), SIZE as u64)
    );
    (data, export)
}

#[test]
fn separate_media_overlap_and_cancel() {
    let tmp = tempdir().unwrap();
    let (data, mut export) = fixture(tmp.path());
    let (root, size) = export.identity();
    let a = tempdir().unwrap();
    let b = tempdir().unwrap();
    let dst = tmp.path().join("result");
    fs::write(&dst, "old").unwrap();
    let one = a.path().join("1.knt");
    let two = b.path().join("2.knt");
    let n = export.write(&one, 0..M as u64, |_, _| true).unwrap();
    assert!(export.write(&one, 0..size, |_, _| true).is_err());
    let m = export
        .write(&two, (M - G) as u64..size, |_, _| true)
        .unwrap();
    println!("overlap packs: {n} + {m}");
    let mut x = Assembly::new(&dst, root, size).unwrap();
    assert!(matches!(
        x.scan(a.path(), |r| r.media_bytes == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(x.report().media_bytes, G as u64);
    x.scan(a.path(), |_| true).unwrap();
    a.close().unwrap();
    let stats = x.scan(b.path(), |_| true).unwrap();
    assert_eq!(stats.duplicate_bytes, 2 * G as u64);
    assert_eq!(stats.media_bytes, size);
    assert_eq!(stats.session_bytes, 0);
    assert_eq!(fs::read(&dst).unwrap(), b"old");
    x.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dst).unwrap(), data);
}

#[test]
fn bad_proof_hole_and_tail_only() {
    let tmp = tempdir().unwrap();
    let (data, mut export) = fixture(tmp.path());
    let (root, size) = export.identity();
    let dir = tempdir().unwrap();
    let first = dir.path().join("1.knt");
    export.write(&first, 0..M as u64, |_, _| true).unwrap();
    export
        .write(
            &dir.path().join("2.knt"),
            (M + G) as u64..(2 * M) as u64,
            |_, _| true,
        )
        .unwrap();
    let mut bytes = fs::read(&first).unwrap();
    bytes[60 + answer(&data, 0, G).len() + 8] ^= 1;
    fs::write(first, bytes).unwrap();
    let dst = tmp.path().join("out");
    let mut x = Assembly::new(&dst, root, size).unwrap();
    let r = x.scan(dir.path(), |_| true).unwrap();
    assert_eq!(r.corrupt_groups, 1);
    assert_eq!(r.missing_bytes, 33499);
    let spans = [(G, 2 * G), (M, M + G), (2 * M, SIZE)];
    let (base, log) = server(
        spans
            .iter()
            .map(|&(s, e)| (200, answer(&data, s, e)))
            .collect(),
    );
    let client = Client::new(&base).unwrap();
    let session = client
        .blob(root, size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    let stats = x.fill(&session, |_| true).unwrap();
    assert_eq!(stats.session_bytes, 33499);
    assert_eq!(requested(log.join().unwrap()), spans);
    println!("hybrid {stats:?} {:?}", session.stats());
    x.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dst).unwrap(), data);
}

#[test]
fn hostile_and_truncated_media() {
    let tmp = tempdir().unwrap();
    let (_, mut export) = fixture(tmp.path());
    let (root, size) = export.identity();
    let dir = tempdir().unwrap();
    let dst = tmp.path().join("target");
    fs::write(&dst, "old").unwrap();
    let pack = dir.path().join("cut.knt");
    assert!(matches!(
        export.write(&pack, 1..size, |_, _| true),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        export.write(&pack, 0..size, |_, _| false),
        Err(Error::Cancelled)
    ));
    assert!(!pack.exists());
    let len = export.write(&pack, 0..size, |_, _| true).unwrap();
    println!("full pack {len}");
    let mut header = fs::read(&pack).unwrap()[..60].to_vec();
    header[52..].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(dir.path().join("huge.knt"), &header).unwrap();
    header[4] ^= 1;
    fs::write(dir.path().join("other.knt"), header).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&pack, dir.path().join("link.knt")).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(pack)
        .unwrap()
        .set_len(len - 1)
        .unwrap();
    let mut x = Assembly::new(&dst, root, size).unwrap();
    let r = x.scan(dir.path(), |_| true).unwrap();
    assert!(r.skipped_files >= 3);
    assert_eq!(r.missing_bytes, 731);
    assert!(matches!(x.publish(|_, _| true), Err(Error::Stale)));
    assert_eq!(fs::read(&dst).unwrap(), b"old");
    fs::write(tmp.path().join("data"), vec![0; SIZE]).unwrap();
    assert!(matches!(
        export.write(&dir.path().join("bad.knt"), 0..size, |_, _| true),
        Err(Error::Stale)
    ));
}

#[test]
fn empty_and_final_cancellation() {
    let tmp = tempdir().unwrap();
    let dst = tmp.path().join("dst");
    fs::write(&dst, "old").unwrap();
    assert!(matches!(
        Assembly::new(&dst, [0; 32], 0),
        Err(Error::Integrity)
    ));
    let root = *blake3::hash(b"").as_bytes();
    assert!(matches!(
        Assembly::new(&dst, root, 0).unwrap().publish(|_, _| false),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&dst).unwrap(), b"old");
    Assembly::new(&dst, root, 0)
        .unwrap()
        .publish(|_, _| true)
        .unwrap();
    assert_eq!(fs::read(dst).unwrap(), b"");
}

#[test]
fn rejects_private_or_different_object_before_io() {
    let dir = tempdir().unwrap();
    let client = Client::new("http://127.0.0.1:1").unwrap();
    let mut x = Assembly::new(&dir.path().join("result"), [9; 32], G as u64).unwrap();
    for (root, access) in [
        ([8; 32], Access::Public),
        (
            [9; 32],
            Access::Private {
                issuer: "issuer",
                owner: "owner",
                namespace: "ns",
                scope: "scope",
                passport: "test",
            },
        ),
    ] {
        let session = client
            .blob(root, G as u64, access)
            .unwrap()
            .session(0)
            .unwrap();
        use kitsunebi_http::portable::delivery::{Plan, Priority, Route};
        assert!(matches!(
            x.deliver(
                Plan {
                    media: &[],
                    routes: &[Route::Http(&session)],
                    priority: Priority::Urgent,
                    remote_bytes: 0,
                    remote_reads: 0,
                    relay: None
                },
                |_| true
            ),
            Err(Error::Invalid)
        ));
        assert!(matches!(x.fill(&session, |_| true), Err(Error::Invalid)));
    }
}

#[test]
fn bad_group_can_be_replaced_from_another_medium() {
    let tmp = tempdir().unwrap();
    let (data, mut export) = fixture(tmp.path());
    let (root, size) = export.identity();
    let dir = tempdir().unwrap();
    let path = dir.path().join("data.knt");
    export.write(&path, 0..size, |_, _| true).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, bytes).unwrap();
    let dst = tmp.path().join("copy");
    let mut x = Assembly::new(&dst, root, size).unwrap();
    let r = x.scan(dir.path(), |_| true).unwrap();
    assert_eq!((r.corrupt_groups, r.missing_bytes), (1, 731));
    let tail = tempdir().unwrap();
    export
        .write(
            &tail.path().join("tail.knt"),
            (2 * M) as u64..size,
            |_, _| true,
        )
        .unwrap();
    x.scan(tail.path(), |_| true).unwrap();
    assert_eq!(x.publish(|_, _| true).unwrap().session_bytes, 0);
    assert_eq!(fs::read(dst).unwrap(), data);
}

#[test]
fn unified_delivery_cache_media_lan_http_budget() {
    use kitsunebi_http::portable::delivery::{Plan, Priority, Route};
    let d = tempdir().unwrap();
    let (data, mut e) = fixture(d.path());
    let (root, size) = e.identity();
    let p = d.path().join("out");
    fs::write(&p, "old").unwrap();
    e.write(&d.path().join("a.knt"), (2 * G) as u64..M as u64, |_, _| {
        true
    })
    .unwrap();
    e.write(
        &d.path().join("b.knt"),
        (M + G) as u64..(2 * M) as u64,
        |_, _| true,
    )
    .unwrap();
    let (base, log) = server(vec![
        (200, answer(&data, 0, G)),
        (200, answer(&data, M, M + G)),
    ]);
    let (near, log2) = server(vec![(200, answer(&data, G, 2 * G)), (503, vec![])]);
    let make = |url: &str| {
        Client::new(url)
            .unwrap()
            .blob(root, size, Access::Public)
            .unwrap()
            .session(0)
            .unwrap()
    };
    let http = make(&base);
    http.read(0..G as u64, None).unwrap();
    let lan = make(&near);
    let mut a = Assembly::new(&p, root, size).unwrap();
    let routes = [Route::Http(&http), Route::Lan(&lan)];
    let plan = |remote_bytes| Plan {
        media: &[],
        routes: &routes,
        priority: Priority::Urgent,
        remote_bytes,
        remote_reads: 3,
        relay: None,
    };
    let r = a
        .deliver(
            Plan {
                media: &[d.path()],
                ..plan((3 * G) as u64)
            },
            |_| true,
        )
        .unwrap();
    println!("{r:?}");
    assert_eq!(
        (r.cache_bytes, r.lan_bytes, r.http_bytes),
        (G as u64, G as u64, G as u64)
    );
    assert_eq!(
        (r.failed_routes, r.charged_bytes, r.missing_bytes),
        (1, 3 * G as u64, 731)
    );
    assert_eq!(requested(log.join().unwrap()), [(0, G), (M, M + G)]);
    assert_eq!(requested(log2.join().unwrap()), [(G, 2 * G), (M, M + G)]);
    assert_eq!(a.deliver(plan(730), |_| true).unwrap().reads, 0);
    assert!(matches!(
        a.deliver(plan(731), |_| false),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&p).unwrap(), b"old");
    let (last, log) = server(vec![(200, answer(&data, 2 * M, SIZE))]);
    let s = make(&last);
    let r = a
        .deliver(
            Plan {
                routes: &[Route::Http(&s)],
                ..plan(731)
            },
            |_| true,
        )
        .unwrap();
    assert_eq!((r.http_bytes, r.missing_bytes), (731, 0));
    assert_eq!(requested(log.join().unwrap()), [(2 * M, SIZE)]);
    a.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(p).unwrap(), data);
}

#[test]
fn unified_delivery_zero_network_local_and_tail_first() {
    use kitsunebi_http::portable::delivery::{Plan, Priority, Route};
    let d = tempdir().unwrap();
    let (data, e) = fixture(d.path());
    let (root, size) = e.identity();
    let p = d.path().join("dest");
    let mut a = Assembly::new(&p, root, size).unwrap();
    let (base, log) = server(vec![(200, answer(&data, 2 * M, SIZE))]);
    let http = Client::new(&base)
        .unwrap()
        .blob(root, size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    let plan = Plan {
        media: &[],
        routes: &[Route::Http(&http)],
        priority: Priority::Urgent,
        remote_bytes: 731,
        remote_reads: 1,
        relay: None,
    };
    assert_eq!(a.deliver(plan, |_| true).unwrap().http_bytes, 731);
    assert_eq!(requested(log.join().unwrap()), [(2 * M, SIZE)]);
    let tree = d.path().join("tree");
    fs::write(&tree, outboard(&data)).unwrap();
    let local =
        kitsunebi_http::Session::from_files(root, size, &d.path().join("data"), Some(&tree), None)
            .unwrap();
    let r = a
        .deliver(
            Plan {
                media: &[],
                routes: &[Route::Http(&http), Route::Local(&local)],
                priority: Priority::Background,
                remote_bytes: 0,
                remote_reads: 0,
                relay: None,
            },
            |_| true,
        )
        .unwrap();
    assert_eq!(
        (r.local_bytes, r.reads, r.missing_bytes),
        (2 * M as u64, 0, 0)
    );
    a.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(p).unwrap(), data);
}

#[cfg(feature = "recovery")]
#[path = "recovery.rs"]
mod recovery;
