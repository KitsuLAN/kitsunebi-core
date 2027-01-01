// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg(feature = "archive")]
use std::{fs, path::Path, process::Command};

fn run(dir: &Path, args: &[&str], ok: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_kn-archive"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        ok,
        "{:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}
fn fixture() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir_all(p.join("src/ru")).unwrap();
    fs::write(p.join("src/ru/слово"), b"abc").unwrap();
    fs::write(p.join("src/also"), b"abc").unwrap();
    fs::write(p.join("src/binary"), [0, 255, 13, 10]).unwrap();
    fs::write(p.join("src/empty"), []).unwrap();
    fs::write(p.join("meta"),r#"{"title":"Test","files":{"ru/слово":{"original_name":"Слово","author":"Автор","license":"CC0","created":-42,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}"#).unwrap();
    let public = run(p, &["keygen", "key"], true);
    run(p, &["create", "src", "a", "meta", "key"], true);
    (dir, public)
}
#[test]
fn offline_and_no_overwrite() {
    let (dir, key) = fixture();
    let p = dir.path();
    run(p, &["create", "src", "b", "meta", "key"], true);
    for f in ["catalog.kac", "originals.knf"] {
        assert_eq!(
            fs::read(p.join("a").join(f)).unwrap(),
            fs::read(p.join("b").join(f)).unwrap()
        );
    }
    fs::remove_file(p.join("key")).unwrap();
    fs::remove_dir_all(p.join("src")).unwrap();
    let doc = run(p, &["inspect", "a", &key], true);
    assert!(doc.contains("Автор"));
    run(p, &["restore", "a", &key, "out"], true);
    for (name, data) in [
        ("ru/слово", b"abc".as_slice()),
        ("also", b"abc"),
        ("empty", b""),
        ("binary", &[0, 255, 13, 10]),
    ] {
        assert_eq!(fs::read(p.join("out").join(name)).unwrap(), data);
    }
    fs::write(p.join("out/also"), b"keep").unwrap();
    run(p, &["restore", "a", &key, "out"], false);
    assert_eq!(fs::read(p.join("out/also")).unwrap(), b"keep");
}
#[test]
fn reject_tampering_and_untrusted_signer() {
    let (dir, key) = fixture();
    let p = dir.path();
    let wrong = run(p, &["keygen", "other"], true);
    run(p, &["verify", "a", &wrong], false);
    for (file, index) in [
        ("catalog.kac", 7),
        ("catalog.kac", 100),
        ("originals.knf", 0),
    ] {
        let path = p.join("a").join(file);
        let mut bytes = fs::read(&path).unwrap();
        bytes[index] ^= 1;
        fs::write(&path, &bytes).unwrap();
        run(p, &["restore", "a", &key, "out"], false);
        assert!(!p.join("out").exists());
        bytes[index] ^= 1;
        fs::write(path, bytes).unwrap();
    }
}
#[test]
fn provenance_and_predecessor() {
    let (dir, key) = fixture();
    let p = dir.path();
    fs::rename(p.join("src/also"), p.join("src/new")).unwrap();
    fs::write(
        p.join("meta"),
        r#"{"title":"Next","files":{"new":{"previous_path":"also"}}}"#,
    )
    .unwrap();
    run(p, &["create", "src", "b", "meta", "key"], false);
    run(p, &["create", "src", "b", "meta", "key", "a"], true);
    run(p, &["verify", "b", &key, "a"], true);
    run(p, &["verify", "b", &key, "b"], false);
    fs::write(
        p.join("meta"),
        r#"{"title":"Next","files":{"new":{"previous_path":"absent"}}}"#,
    )
    .unwrap();
    run(p, &["create", "src", "c", "meta", "key", "a"], false);
}
#[test]
fn bad_metadata_and_key_in_tree() {
    let (dir, _) = fixture();
    let p = dir.path();
    for m in [
        r#"{"missing":{}}"#,
        r#"{"also":{"sha256":"bad"}}"#,
        r#"{"also":{},"also":{}}"#,
    ] {
        fs::write(p.join("meta"), format!(r#"{{"title":"Test","files":{m}}}"#)).unwrap();
        run(p, &["create", "src", "b", "meta", "key"], false);
        assert!(!p.join("b").exists());
    }
    fs::write(p.join("meta"), r#"{"title":"Test"}"#).unwrap();
    fs::rename(p.join("key"), p.join("src/key")).unwrap();
    run(p, &["create", "src", "b", "meta", "src/key"], false);
}

#[test]
fn blocks_survive_rename_and_removal_of_the_predecessor() {
    let (dir, key) = fixture();
    let p = dir.path();
    let mut data = vec![42; 4 * 1024 * 1024 + 731];
    fs::write(p.join("src/large"), &data).unwrap();
    let create = |out: &str, old: &str| -> serde_json::Value {
        serde_json::from_str(&run(
            p,
            &["create", "--incremental", "src", out, "meta", "key", old],
            true,
        ))
        .unwrap()
    };
    let first = create("b", "a");
    assert_eq!(first["objects"], 4);
    assert_eq!(first["linked_bytes"], 0);
    fs::rename(p.join("src/large"), p.join("src/moved")).unwrap();
    *data.last_mut().unwrap() = 4;
    fs::write(p.join("src/moved"), &data).unwrap();
    fs::remove_file(p.join("src/binary")).unwrap();
    let second = create("c", "b");
    assert_eq!(second["linked_bytes"], 4194304 + 3);
    run(p, &["verify", "c", &key, "b"], true);
    run(p, &["verify", "c", &key, "a"], false);
    fs::remove_dir_all(p.join("b")).unwrap();
    run(p, &["restore", "c", &key, "restored"], true);
    assert_eq!(fs::read(p.join("restored/moved")).unwrap(), data);
    assert!(!p.join("restored/binary").exists());
    assert_eq!(fs::metadata(p.join("restored/empty")).unwrap().len(), 0);
}

#[test]
fn damaged_block_never_reaches_restore_or_reuse() {
    let (dir, key) = fixture();
    let p = dir.path();
    run(
        p,
        &["create", "--incremental", "src", "b", "meta", "key"],
        true,
    );
    let path = p.join("b/objects").join(blake3::hash(b"abc").to_string());
    fs::write(&path, b"xyz").unwrap();
    run(p, &["verify", "b", &key], false);
    run(p, &["restore", "b", &key, "out"], false);
    run(
        p,
        &["create", "--incremental", "src", "c", "meta", "key", "b"],
        false,
    );
    assert!(!p.join("c").exists());
    assert!(!p.join("out").exists());
}

#[test]
fn empty_incremental_snapshot_and_tampered_signature() {
    let (dir, key) = fixture();
    let p = dir.path();
    fs::create_dir(p.join("empty")).unwrap();
    fs::write(p.join("meta"), r#"{"title":"Test"}"#).unwrap();
    run(
        p,
        &["create", "--incremental", "empty", "b", "meta", "key"],
        true,
    );
    run(p, &["verify", "b", &key], true);
    let path = p.join("b/catalog.kac");
    let mut bytes = fs::read(&path).unwrap();
    bytes[8] ^= 1;
    fs::write(path, bytes).unwrap();
    run(p, &["restore", "b", &key, "out"], false);
    assert!(!p.join("out").exists());
}
