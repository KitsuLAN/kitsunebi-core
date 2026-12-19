// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Client, Error, Target};
fn env(key: &str) -> String {
    std::env::var(key).unwrap()
}

#[test]
#[ignore = "run via tests/leader/run.exs"]
fn initialise() {
    let c = Client::new(&env("KN_URL")).unwrap();
    let ns = &env("KN_NS");
    let upload = &env("KN_UPLOAD");
    let values: &[&[u8]] = &[b"a\0b", b"", b"private"];
    let receipts = c.upload_batch(ns, upload, values, 1_000_000).unwrap();
    assert!(receipts.iter().all(|i| i.status == 201));
    let hashes: Vec<_> = receipts.iter().map(|i| i.hash).collect();
    let files = c.download_batch(ns, &env("KN_DOWNLOAD"), &hashes).unwrap();
    for (item, expected) in files.iter().zip(values) {
        assert!(item.ok());
        assert_eq!(item.data, *expected);
    }
    let partial = c
        .upload_batch(ns, &env("KN_TINY"), &[b"abc", b"1234"], 4)
        .unwrap_err();
    assert!(matches!(partial.source, Error::Status(413)));
    assert_eq!(partial.completed.len(), 1);
    let root = c.upload(ns, upload, env("KN_FIRST").as_bytes()).unwrap();
    let target = Target::Manifest(root);
    let p = c
        .publish(ns, &env("KN_A"), "main", 0, "init", target)
        .unwrap();
    assert!(!p.replayed);
    assert_eq!(p.snapshot.revision, 1);
    let read = &env("KN_READ");
    let mut sub = c.subscribe(ns, read, "main", Some(0)).unwrap();
    let item = sub
        .poll(std::time::Duration::from_secs(3))
        .unwrap()
        .unwrap();
    assert_eq!(item.snapshot.as_ref(), Some(&p.snapshot));
    sub.ack(1).unwrap();
    assert_eq!(sub.cursor(), Some(1));
    assert_eq!(c.snapshot(ns, read, "main", None).unwrap(), p.snapshot);
    assert_eq!(
        c.history(ns, read, "main", None).unwrap().items,
        [p.snapshot]
    );
    assert_eq!(c.branches(ns, read, None).unwrap().items[0].branch, "main");
    assert_eq!(c.private_manifest(ns, read, root).unwrap().files.len(), 1);
    assert!(matches!(
        c.publish(ns, &env("KN_A"), "main", 0, "other", target),
        Err(Error::Conflict(1))
    ));
}

#[test]
fn invalid_inputs() {
    let c = Client::new("http://127.0.0.1:1").unwrap();
    for bad in ["..", "*", "a/b", "a?b", "", &"a".repeat(129)] {
        assert!(matches!(
            c.snapshot("ns", "token", bad, None),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            c.branches("ns", "token", Some(bad)),
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        c.publish("ns", "token", "main", 0, "op", Target::Restore(0)),
        Err(Error::Invalid)
    ));
}
