// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{
    Error,
    update::{MAX_BYTES, Update},
};
use std::{fs, io::Cursor, process::Command};

#[test]
fn map_bounds_and_identity() {
    let a = vec![7u8; 65536];
    let b = &a[1..];
    let map = Update::build(&a[..], b).unwrap();
    let mut bytes = map.encode();
    let parse = |buf: &[u8]| Update::decode(buf, map.previous(), map.target());
    assert!(matches!(parse(&vec![0; MAX_BYTES + 1]), Err(Error::Limit)));
    assert!(parse(&bytes[..83]).is_err());
    bytes[4] ^= 1;
    assert!(matches!(parse(&bytes), Err(Error::Stale)));
    bytes[4] ^= 1;
    for n in [1u64, 0, b.len() as u64] {
        bytes.extend(n.to_le_bytes())
    }
    assert!(parse(&bytes).is_ok());
    let mut doubled = bytes.clone();
    doubled.extend_from_slice(&bytes[84..]);
    assert!(parse(&doubled).is_err());
    bytes[84..92].fill(255);
    assert!(parse(&bytes).is_err());
    bytes[84..92].fill(0);
    bytes[92] = 1;
    assert!(parse(&bytes).is_err());
}

#[test]
fn empty_identical_and_unrelated() {
    for size in [0, 731, 16384, 16385, 2 << 20] {
        let a = vec![9u8; size];
        for value in [9, 8] {
            let b = vec![value; size];
            let u = Update::build(&a[..], &b[..]).unwrap();
            let report = u.analyze(Cursor::new(&a), &b[..]).unwrap();
            if value == 9 {
                assert_eq!(report.aligned.data_bytes, 0)
            } else {
                assert_eq!(report.choose(0, 0).0, "full")
            }
        }
    }
}

#[test]
fn cli_certification() {
    let dir = tempfile::tempdir().unwrap();
    let run = |cmd: &str, cap: &str| {
        Command::new(env!("CARGO_BIN_EXE_kn-update"))
            .current_dir(dir.path())
            .args([cmd, "a", "b", "map", "0", "0", cap])
            .output()
            .unwrap()
            .status
            .success()
    };
    fs::write(dir.path().join("a"), b"before").unwrap();
    fs::write(dir.path().join("b"), b"after").unwrap();
    assert!(run("analyze", "5"));
    assert!(!run("analyze", "5"));
    assert!(run("certify", "5"));
    assert!(!run("certify", "4"));
    fs::write(dir.path().join("a"), b"staler").unwrap();
    assert!(!run("certify", "5"));
}

#[test]
fn release_includes_dedup_rename_and_corruption() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let put = |bytes: &[u8]| {
        let hash = blake3::hash(bytes).to_string();
        fs::write(dir.path().join(&hash), bytes).unwrap();
        hash
    };
    let doc = |files, includes| {
        put(json!({"format":"kitsunebi-release/1","name":"test","version":"1","files":files,"includes":includes}).to_string().as_bytes())
    };
    let a = put(b"first");
    let b = put(b"second");
    let old = doc(json!([{"path":"original","blake3":a,"size":5}]), json!([]));
    let child = doc(json!([{"path":"copy","blake3":b,"size":6}]), json!([]));
    let new = doc(
        json!([{"path":"renamed","blake3":a,"size":5},{"path":"other","blake3":b,"size":6}]),
        json!([child, child]),
    );
    let run = |limit: &str| {
        Command::new(env!("CARGO_BIN_EXE_kn-update"))
            .current_dir(dir.path())
            .args(["release", ".", &old, &new, limit])
            .output()
            .unwrap()
    };
    let ok = run("6");
    assert!(ok.status.success());
    let report: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["unique_bytes"], 11);
    assert_eq!(report["cost"]["data_bytes"], 6);
    assert!(!run("5").status.success());
    fs::write(dir.path().join(b), b"broken").unwrap();
    assert!(!run("6").status.success());
}

#[test]
fn insert_and_relocate_with_short_tail() {
    let mut a = vec![0; 4 * 1024 * 1024 + 731];
    blake3::Hasher::new()
        .update(b"update fixture 1")
        .finalize_xof()
        .fill(&mut a);
    for insert in [true, false] {
        let mut b = a.clone();
        if insert {
            b.insert(0, 42)
        } else {
            b[..4 * 1024 * 1024].rotate_left(2 * 1024 * 1024)
        }
        let mut map = Update::build(&a[..], &b[..]).unwrap();
        map.refine(Cursor::new(&a), Cursor::new(&b)).unwrap();
        let raw = map.encode();
        let map = Update::decode(&raw, map.previous(), map.target()).unwrap();
        let report = map.analyze(Cursor::new(&a), &b[..]).unwrap();
        assert_eq!(
            report.mapped.data_bytes,
            if b.len() > a.len() { 16384 } else { 0 }
        );
        assert_eq!(report.choose(0, 0).0, "mapped");
        assert_eq!(report.choose(0, 1 << 30).0, "full");
        assert_eq!(
            map.ranges().iter().map(|r| r.len).sum::<u64>(),
            b.len() as u64
        );
    }
}
