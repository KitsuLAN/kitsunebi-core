// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{
    Access, Client, Error,
    delta::{self, Paths, Policy, Span},
    update::{Object, Update},
};
use std::{fs, io::Cursor, process::Command};

fn id(data: &[u8]) -> Object {
    (*blake3::hash(data).as_bytes(), data.len() as u64)
}
fn random(n: usize, seed: u8) -> Vec<u8> {
    let mut data = vec![0; n];
    blake3::Hasher::new()
        .update(&[seed])
        .finalize_xof()
        .fill(&mut data);
    data
}
fn make(a: &[u8], b: &[u8]) -> (delta::Patch, Vec<u8>) {
    let mut map = Update::build(a, b).unwrap();
    map.refine(Cursor::new(a), Cursor::new(b)).unwrap();
    let mut buf = vec![];
    let stats = delta::build(&map, Cursor::new(a), b, &mut buf).unwrap();
    assert_eq!(stats.root, blake3::hash(&buf).to_string());
    assert_eq!(stats.size, buf.len() as u64);
    (stats, buf)
}
fn replay(a: &[u8], b: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    let mut result = vec![];
    delta::replay(
        id(a),
        id(b),
        id(patch),
        Cursor::new(a),
        Cursor::new(patch),
        &mut result,
        |_, _| true,
    )?;
    Ok(result)
}

#[test]
fn round_trip() {
    let a = random(2 * 1024 * 1024 + 731, 1);
    let mut b = a.clone();
    for x in b.iter_mut().step_by(16384) {
        *x ^= 1
    }
    let (stats, p) = make(&a, &b);
    assert_eq!(stats.xor, b.len() as u64);
    assert!(p.len() < 4096);
    assert_eq!(replay(&a, &b, &p).unwrap(), b);
    b.insert(0, 123);
    let (_, p) = make(&a, &b);
    assert_eq!(replay(&a, &b, &p).unwrap(), b);
    for (old, new) in [
        (&a[..], &a[..]),
        (&a[..], &[][..]),
        (&[][..], &a[..]),
        (&[][..], &[][..]),
        (&a[..], &[0; 65536][..]),
    ] {
        let (_, p) = make(old, new);
        assert_eq!(replay(old, new, &p).unwrap(), new);
    }
}

#[test]
fn sectors_and_malformed_records() {
    let a = random(8192, 4);
    let mut b = a.clone();
    b.rotate_left(4096);
    let sectors = [
        Span {
            source: 4096,
            target: 0,
            len: 4096,
        },
        Span {
            source: 0,
            target: 4096,
            len: 4096,
        },
    ];
    let mut patch = vec![];
    let stats =
        delta::build_with_spans(id(&a), id(&b), sectors, Cursor::new(&a), &b[..], &mut patch)
            .unwrap();
    assert_eq!(stats.copied, 8192);
    assert_eq!(replay(&a, &b, &patch).unwrap(), b);
    for i in [0, 83, 84, 85, 101, patch.len() - 1] {
        assert!(replay(&a, &b, &patch[..i]).is_err());
    }
    for i in [0, 4, 50, 84, 85, 93, 97] {
        let mut bad = patch.clone();
        bad[i] ^= 255;
        assert!(replay(&a, &b, &bad).is_err());
    }
    patch.push(0);
    assert!(replay(&a, &b, &patch).is_err());
    let mut bad = sectors;
    bad[1].target = 1;
    assert!(delta::build_with_spans(id(&a), id(&b), bad, Cursor::new(&a), &b[..], vec![]).is_err());
    let zeros = vec![0; 65536];
    let (_, mut p) = make(&a, &zeros);
    p[101] ^= 1;
    assert!(replay(&a, &zeros, &p).is_err());
}

#[test]
fn atomic_retry_and_stale_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("a");
    let delta = dir.path().join("p");
    let dest = dir.path().join("b");
    let a = random(2 << 20, 2);
    let mut b = a.clone();
    b[15] ^= 1;
    let (_, p) = make(&a, &b);
    let s = Client::new("http://127.0.0.1:1")
        .unwrap()
        .blob(id(&b).0, id(&b).1, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    let apply = |cancel: bool| {
        s.apply_delta(
            id(&a),
            id(&p),
            Paths {
                source: &old,
                patch: &delta,
                destination: &dest,
            },
            None,
            |done, total| !cancel || done <= total - b.len() as u64,
        )
    };
    fs::write(&dest, b"keep").unwrap();
    fs::write(&old, &a).unwrap();
    fs::write(&delta, &p).unwrap();
    assert!(matches!(apply(true), Err(Error::Cancelled)));
    assert_eq!(fs::read(&dest).unwrap(), b"keep");
    fs::write(&old, &b).unwrap();
    assert!(matches!(apply(false), Err(Error::Stale)));
    fs::write(&old, &a).unwrap();
    let mut bad = p.clone();
    bad[0] ^= 1;
    fs::write(&delta, bad).unwrap();
    assert!(matches!(apply(false), Err(Error::Integrity)));
    assert_eq!(fs::read(&dest).unwrap(), b"keep");
    fs::write(&delta, &p).unwrap();
    apply(false).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b);
}

#[test]
fn routes_and_caps() {
    let a = random(2 << 20, 8);
    let mut b = a.clone();
    for v in b.iter_mut().step_by(16384) {
        *v ^= 1
    }
    let map = Update::build(&a[..], &b[..]).unwrap();
    let report = map.analyze(Cursor::new(&a), &b[..]).unwrap();
    let cost = make(&a, &b).0.cost(a.len() as u64);
    let choose = |policy| delta::compare(&report, &cost, policy).map(|p| p.0);
    assert_eq!(choose(Policy::default()).unwrap(), "delta");
    assert_eq!(
        choose(Policy {
            max_temp: b.len() as u64,
            ..Default::default()
        })
        .unwrap(),
        "full"
    );
    assert_eq!(
        choose(Policy {
            read_mib_price: 1 << 25,
            ..Default::default()
        })
        .unwrap(),
        "full"
    );
    assert!(matches!(
        choose(Policy {
            max_data: 1,
            ..Default::default()
        }),
        Err(Error::Limit)
    ));
}

#[test]
fn publisher_cli_and_release() {
    let tmp = tempfile::tempdir().unwrap();
    let put = |bytes: &[u8]| {
        let hash = blake3::hash(bytes).to_string();
        fs::write(tmp.path().join(&hash), bytes).unwrap();
        hash
    };
    let a = random(65536, 1);
    let mut b = a.clone();
    b[2] ^= 1;
    let (old, new) = (put(&a), put(&b));
    let doc = |root: &str| {
        put(
            serde_json::json!({"format":"kitsunebi-release/1","name":"demo","version":"1",
        "files":[{"path":"data","size":65536,"blake3":root}]})
            .to_string()
            .as_bytes(),
        )
    };
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kn-update"))
            .current_dir(tmp.path())
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["delta", &old, &new, "patch"]);
    assert!(out.status.success());
    assert!(
        run(&["certify-delta", &old, &new, "patch"])
            .status
            .success()
    );
    assert!(!run(&["delta", &old, &new, "patch"]).status.success());
    let row: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["route"], "delta");
    let release = run(&["release-delta", ".", &doc(&old), &doc(&new)]);
    let set: serde_json::Value = serde_json::from_slice(&release.stdout).unwrap();
    assert_eq!(set["objects"][0]["patch"], row["patch"]);
    fs::write(tmp.path().join("patch"), b"bad").unwrap();
    assert!(
        !run(&["certify-delta", &old, &new, "patch"])
            .status
            .success()
    );
}
