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
    c.upload(ns, upload, b"a\0b").unwrap();
    let root = c.upload(ns, upload, env("KN_FIRST").as_bytes()).unwrap();
    let target = Target::Manifest(root);
    let p = c
        .publish(ns, &env("KN_A"), "main", 0, "init", target)
        .unwrap();
    assert!(!p.replayed);
    assert_eq!(p.snapshot.revision, 1);
    let read = &env("KN_READ");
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
