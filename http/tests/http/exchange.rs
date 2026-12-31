// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::portable::exchange::{Exchange, Side};
use std::fs;

fn store(dir: &tempfile::TempDir, bytes: &[u8]) -> [u8; 32] {
    let h = blake3::hash(bytes);
    fs::write(dir.path().join(h.to_hex().as_str()), bytes).unwrap();
    *h.as_bytes()
}
fn file(path: &str, data: &[u8]) -> Value {
    json!({"path":path,"blake3":blake3::hash(data).to_string(),"size":data.len()})
}
fn release(files: Vec<Value>, includes: Vec<String>) -> String {
    json!({"format":"kitsunebi-release/1","name":"demo","version":"1","files":files,"includes":includes}).to_string()
}
fn seed(dir: &tempfile::TempDir, manifest: &str, seq: u64) {
    store(dir, manifest.as_bytes());
    catalog(dir)
        .import(&package(
            &pointer(seq, Some(manifest)),
            &contacts(1, &["https://example.org"]),
        ))
        .unwrap();
}
fn site<'a>(c: &'a Catalog, d: &'a tempfile::TempDir, side: Side) -> Exchange<'a> {
    Exchange {
        catalog: c,
        policy: policy(&[]),
        objects: d.path(),
        side,
        quota: 1 << 20,
        priority: &[],
    }
}

#[test]
fn round_trip_quota_priority_dedup_and_withdrawal() {
    let (a, b, drive) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let carrier = drive.path().join("trip.knx");
    let (ca, cb) = (catalog(&a), catalog(&b));
    let large = vec![42; 2 * 16384 + 731];
    let small = vec![11; 8192];
    let back = vec![88; 12000];
    let important = store(&a, &large);
    store(&a, &small);
    store(&b, &back);
    let include = release(vec![file("back", &back), file("duplicate", &small)], vec![]);
    let hash = store(&a, include.as_bytes());
    let m = release(
        vec![file("small", &small), file("large", &large)],
        vec![blake3::Hash::from(hash).to_string()],
    );
    seed(&a, &m, 1);
    let mut left = site(&ca, &a, Side::A);
    let mut right = site(&cb, &b, Side::B);
    right.priority = std::slice::from_ref(&important);
    let first = left.sync(&carrier, || false).unwrap();
    println!("A {first:?}");
    assert_eq!((first.objects, first.missing, first.sent), (3, 1, 0));
    assert!(matches!(
        left.sync(&carrier, || false),
        Err(Error::OperationReused)
    ));
    let reply = right.sync(&carrier, || false).unwrap();
    println!("B {reply:?}");
    assert_eq!((reply.missing, reply.sent), (2, 12000));
    let old = fs::read(&carrier).unwrap();
    left.quota = 38000;
    let r = left.sync(&carrier, || false).unwrap();
    println!("A {r:?}");
    assert!(r.carrier_bytes <= left.quota);
    assert_eq!(
        (r.received, r.sent, r.deferred, r.missing),
        (12000, 33499, 1, 0)
    );
    assert_eq!(
        fs::read(a.path().join(blake3::hash(&back).to_string())).unwrap(),
        back
    );
    let r = right.sync(&carrier, || false).unwrap();
    println!("B {r:?}");
    assert_eq!((r.received, r.missing, r.sent), (33499, 1, 0));
    let r = left.sync(&carrier, || false).unwrap();
    assert_eq!(r.sent, 8192);
    let r = right.sync(&carrier, || false).unwrap();
    assert_eq!((r.missing, r.received), (0, 8192));
    assert_eq!(left.sync(&carrier, || false).unwrap().sent, 0);
    assert!(matches!(
        cb.import(&package(&pointer(2, None), "invalid")),
        Err(Error::Withdrawn(2))
    ));
    assert!(right.sync(&carrier, || false).unwrap().withdrawn);
    assert!(left.sync(&carrier, || false).unwrap().withdrawn);
    assert!(matches!(
        catalog(&a).inspect(&policy(&[])),
        Err(Error::Withdrawn(2))
    ));
    fs::write(&carrier, old).unwrap();
    let r = left.sync(&carrier, || false).unwrap();
    assert!(r.withdrawn && r.sent == 0);
    assert!(r.carrier_bytes < first.carrier_bytes);
}

#[test]
fn corrupt_frame_is_requested_again_and_cancel_preserves_carrier() {
    let (a, b, d) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let path = d.path().join("round");
    let data = vec![1; 9 * 16384 + 1];
    let hash = store(&a, &data);
    seed(&a, &release(vec![file("one", &data)], vec![]), 1);
    let (ca, cb) = (catalog(&a), catalog(&b));
    let left = site(&ca, &a, Side::A);
    let right = site(&cb, &b, Side::B);
    left.sync(&path, || false).unwrap();
    right.sync(&path, || false).unwrap();
    let before = fs::read(&path).unwrap();
    let mut calls = 0;
    assert!(matches!(
        left.sync(&path, || {
            calls += 1;
            calls >= 7
        }),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    left.sync(&path, || false).unwrap();
    let mut raw = fs::read(&path).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    fs::write(&path, raw).unwrap();
    let r = right.sync(&path, || false).unwrap();
    assert_eq!((r.damaged, r.received, r.missing), (1, 0, 1));
    let target = b.path().join(blake3::Hash::from(hash).to_string());
    assert!(!target.exists());
    left.sync(&path, || false).unwrap();
    right.sync(&path, || false).unwrap();
    assert_eq!(fs::read(target).unwrap(), data);
}

#[test]
fn new_release_supersedes_old_requests_and_invalid_graph_never_activates() {
    let (a, b, d) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let path = d.path().join("round");
    let (ca, cb) = (catalog(&a), catalog(&b));
    let left = site(&ca, &a, Side::A);
    let mut right = site(&cb, &b, Side::B);
    seed(&a, &release(vec![file("old", b"old")], vec![]), 1);
    store(&a, b"old");
    left.sync(&path, || false).unwrap();
    let original = fs::read(&path).unwrap();
    let mut tampered = original.clone();
    let off = tampered.windows(3).position(|w| w == b"old").unwrap();
    tampered[off] ^= 1;
    fs::write(&path, &tampered).unwrap();
    assert!(matches!(right.sync(&path, || false), Err(Error::Integrity)));
    assert!(matches!(cb.inspect(&policy(&[])), Err(Error::NoRelease)));
    assert_eq!(fs::read(&path).unwrap(), tampered);
    fs::write(&path, &original).unwrap();
    right.quota = 1;
    assert!(matches!(right.sync(&path, || false), Err(Error::Limit)));
    assert_eq!(fs::read(&path).unwrap(), original);
    right.quota = 10000;
    right.sync(&path, || false).unwrap();
    seed(&a, &release(vec![file("new", b"new")], vec![]), 2);
    store(&a, b"new");
    let r = left.sync(&path, || false).unwrap();
    assert_eq!((r.sequence, r.sent), (2, 0));
    right.sync(&path, || false).unwrap();
    assert_eq!(cb.inspect(&policy(&[])).unwrap().0.seq, 2);
}

#[test]
fn separate_cli_processes() {
    let (a, b, medium) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let data = vec![7; 16384 * 17 + 731];
    let manifest = release(vec![file("data", &data)], vec![]);
    fs::write(a.path().join("manifest"), &manifest).unwrap();
    fs::write(a.path().join("data"), &data).unwrap();
    fs::write(
        a.path().join("contacts"),
        package(
            &pointer(3, Some(&manifest)),
            &contacts(4, &["https://example.org"]),
        ),
    )
    .unwrap();
    let trip = medium.path().join("trip.knx");
    let trip = trip.to_str().unwrap();
    for (d, side) in [(&a, "A"), (&b, "B")] {
        fs::create_dir(d.path().join("objects")).unwrap();
        fs::write(
            d.path().join("local.json"),
            json!({"state":"state","objects":"objects","issuer":issuer(),
            "namespace":"public","name":"demo","side":side,"quota":500000,"minimum_release":3,
            "minimum_sources":4,"max_age":4000000000u64})
            .to_string(),
        )
        .unwrap();
    }
    let run = |d: &tempfile::TempDir, args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_kn-carry"))
            .args(args)
            .current_dir(d.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        println!("{}", String::from_utf8_lossy(&out.stdout));
    };
    run(&a, &["stage", "objects", "data", "manifest"]);
    run(&a, &["accept", "local.json", "contacts"]);
    for d in [&a, &b, &a, &b] {
        run(d, &["sync", "local.json", trip]);
    }
    assert_eq!(
        fs::read(
            b.path()
                .join("objects")
                .join(blake3::hash(&data).to_string())
        )
        .unwrap(),
        data
    );
    assert!(!b.path().join("data").exists());
    fs::write(a.path().join("contacts"), package(&pointer(4, None), "")).unwrap();
    run(&a, &["accept", "local.json", "contacts"]);
    for d in [&a, &b] {
        run(d, &["sync", "local.json", trip]);
    }
    let saved = Catalog::new(b.path().join("state"), &issuer(), "public", "demo").unwrap();
    assert!(matches!(
        saved.inspect(&policy(&[])),
        Err(Error::Withdrawn(4))
    ));
}

#[test]
fn skips_oversized_and_blocks_forged_pointer() {
    let (a, b, d) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let path = d.path().join("trip");
    let (ca, cb) = (catalog(&a), catalog(&b));
    let mut left = site(&ca, &a, Side::A);
    let mut right = site(&cb, &b, Side::B);
    left.quota = 4096;
    let data = vec![5; 5000];
    let priority = [store(&a, &data)];
    right.priority = &priority;
    store(&a, b"ok");
    seed(
        &a,
        &release(vec![file("big", &data), file("small", b"ok")], vec![]),
        3,
    );
    left.sync(&path, || false).unwrap();
    let good = fs::read(&path).unwrap();
    let mut bad = good.clone();
    bad[15] ^= 1;
    fs::write(&path, &bad).unwrap();
    assert!(matches!(right.sync(&path, || false), Err(Error::Integrity)));
    assert_eq!(fs::read(&path).unwrap(), bad);
    assert!(matches!(cb.inspect(&policy(&[])), Err(Error::NoRelease)));
    fs::write(&path, good).unwrap();
    right.sync(&path, || false).unwrap();
    let r = left.sync(&path, || false).unwrap();
    assert_eq!((r.oversized, r.deferred, r.sent), (1, 0, 2));
    assert_eq!(right.sync(&path, || false).unwrap().missing, 1);
}

#[path = "relay.rs"]
mod relay;

#[cfg(feature = "swarm-tcp")]
#[path = "home_cli.rs"]
mod home_cli;
