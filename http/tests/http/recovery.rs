// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    portable::recovery::{Source, encoded_bytes},
    selection::delivery::{Journal, Target},
};
use std::{path::Path, process::Command};

fn seed_knt(ex: &mut Exporter, dir: &Path, holes: &[usize]) {
    let n = ex.identity().1 as usize;
    let mut start = 0;
    for end in holes.iter().map(|i| i * G).chain([n]) {
        if start < end {
            ex.write(
                &dir.join(format!("{start}.knt")),
                start as u64..end as u64,
                |_, _| true,
            )
            .unwrap();
        }
        start = end + G;
    }
}

#[test]
fn kne1_four_losses_tail_and_corrupt_spare() {
    let d = tempdir().unwrap();
    let (data, mut e) = fixture(d.path());
    let (root, size) = e.identity();
    let dir = d.path();
    let dest = dir.join("old");
    fs::write(&dest, b"previous").unwrap();
    let budget = encoded_bytes(size).unwrap();
    assert!(matches!(
        e.write_recovery(dir, budget - 1, |_, _| true),
        Err(Error::Limit)
    ));
    assert!(matches!(
        e.write_recovery(dir, budget, |at, _| at == 0),
        Err(Error::Cancelled)
    ));
    let lanes = e.write_recovery(dir, budget, |_, _| true).unwrap();
    assert_eq!(lanes.len(), 4);
    assert!(matches!(
        e.write_recovery(dir, budget, |_, _| true),
        Err(Error::OperationReused)
    ));
    let paths: Vec<_> = (0..4).map(|i| dir.join(format!("{i}.kne1"))).collect();
    for (p, l) in paths.iter().zip(&lanes) {
        let bytes = fs::read(p).unwrap();
        assert_eq!(l.size * 4, budget);
        assert_eq!(*blake3::hash(&bytes).as_bytes(), l.root);
    }
    // Four erasures in the first stripe, one in the last shortened stripe.
    seed_knt(&mut e, dir, &[0, 2, 7, 9, 128]);
    drop(e);
    fs::remove_file(dir.join("data")).unwrap();
    let sources: Vec<_> = paths.iter().map(|p| Source::File(p)).collect();
    let mut a = Assembly::new(&dest, root, size).unwrap();
    a.scan(dir, |_| true).unwrap();
    let needs: Vec<_> = a
        .recovery_needs()
        .map(|r| (r.stripe, r.missing_groups, r.metadata_groups))
        .collect();
    assert_eq!(needs, [(0, 4, vec![13]), (12, 1, vec![13])]);
    let before = a.report().missing_bytes;
    assert_eq!(before, 4 * G as u64 + 731);
    assert!(matches!(
        a.recover(&sources, |_| false),
        Err(Error::Cancelled)
    ));
    let result = a.recover(&sources, |_| true).unwrap();
    println!("KNE1 size {size} total {budget} {result:?}");
    assert_eq!((result.restored_bytes, result.missing_bytes), (before, 0));
    a.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), data);

    let mut bad = fs::read(&paths[0]).unwrap();
    bad[0] ^= 1;
    bad[12 * G] ^= 1;
    fs::write(&paths[0], bad).unwrap();
    let mut broken = Assembly::new(&dest, root, size).unwrap();
    broken.scan(dir, |_| true).unwrap();
    let stats = broken.recover(&sources, |_| true).unwrap();
    assert_eq!(
        (
            stats.missing_bytes,
            stats.restored_bytes,
            stats.unverified_stripes
        ),
        (4 * G as u64, 731, 1)
    );
    assert!(stats.rejected_candidates >= 2);
    assert!(matches!(broken.publish(|_, _| true), Err(Error::Stale)));
    assert_eq!(fs::read(&dest).unwrap(), data);
}

#[test]
fn kne1_packed_partial_lanes_no_full_copy() {
    let d = tempdir().unwrap();
    let (data, mut e) = fixture(d.path());
    let (root, size) = e.identity();
    let dir = d.path();
    let lanes = e.write_recovery(dir, u64::MAX, |_, _| true).unwrap();
    let mk = |index: usize, h, n| {
        let j = Journal::open_packed(&dir.join(format!("pack-{index}")), 1, [5; 32], 129).unwrap();
        let mut a = Assembly::resume(
            &dir.join(format!("out-{index}")),
            Target {
                root: h,
                size: n,
                scope: [4; 32],
                representation: 0,
            },
            j,
            |_, _| true,
        )
        .unwrap();
        a.retain_proofs(8192).unwrap();
        a
    };
    let mut shares = Vec::new();
    for (i, lane) in lanes.iter().enumerate().take(2) {
        let usb = tempdir().unwrap();
        let p = dir.join(format!("{i}.kne1"));
        let mut exporter = Exporter::open(&p, 8192, |_, _| true).unwrap();
        // Keep only parity for stripe 6 and the metadata group of each lane.
        exporter
            .write(
                &usb.path().join("one.knt"),
                (6 * G) as u64..(7 * G) as u64,
                |_, _| true,
            )
            .unwrap();
        exporter
            .write(
                &usb.path().join("two.knt"),
                (13 * G) as u64..lane.size,
                |_, _| true,
            )
            .unwrap();
        let mut share = mk(i, lane.root, lane.size);
        share.scan(usb.path(), |_| true).unwrap();
        assert!(share.report().missing_bytes > 0);
        shares.push(share);
    }
    let usb = tempdir().unwrap();
    seed_knt(&mut e, usb.path(), &[60, 64]);
    drop(e);
    for name in ["data", "0.kne1", "1.kne1", "2.kne1", "3.kne1"] {
        fs::remove_file(dir.join(name)).unwrap();
    }
    let mut a = mk(4, root, size);
    a.scan(usb.path(), |_| true).unwrap();
    let mut independent = mk(5, root, size);
    independent.scan(usb.path(), |_| true).unwrap();
    usb.close().unwrap();
    let sources: Vec<_> = shares.iter().map(Source::Packed).collect();
    // No original, media, complete lanes or reachable network. Only
    // independently authenticated records in three packed journals remain.
    use kitsunebi_http::portable::delivery::{Plan, Priority};
    let (out, repaired) = independent
        .deliver_resilient(
            Plan {
                media: &[],
                routes: &[],
                priority: Priority::Urgent,
                remote_reads: 0,
                remote_bytes: 0,
                relay: None,
            },
            &sources,
            |_| true,
        )
        .unwrap();
    assert_eq!(
        (out.missing_bytes, out.reads, repaired.restored_groups),
        (0, 0, 2)
    );
    independent.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dir.join("out-5")).unwrap(), data);
    let result = a.recover(&sources, |_| true).unwrap();
    assert_eq!((result.restored_groups, result.missing_bytes), (2, 0));
    drop(a);
    mk(4, root, size).publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dir.join("out-4")).unwrap(), data);
}

#[test]
fn kne1_cli_insufficient_and_wrong_metadata() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    let data: Vec<_> = (0..(10 * G))
        .map(|i| ((i * 31) ^ (i >> 12)) as u8)
        .collect();
    fs::write(p.join("file"), &data).unwrap();
    let mut e = Exporter::open(&p.join("file"), 1024, |_, _| true).unwrap();
    let (h, size) = e.identity();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kn-carry"))
            .args(args)
            .current_dir(p)
            .output()
            .unwrap()
    };
    let output = run(&["parity", "file", ".", "100000"]);
    assert!(output.status.success(), "{output:?}");
    let root = blake3::Hash::from(h).to_string();
    let len = size.to_string();
    let cmd = [
        "recover", &root, &len, "out", ".", "0.kne1", "1.kne1", "2.kne1", "3.kne1",
    ];
    seed_knt(&mut e, p, &[0, 1, 2, 3, 4]);
    fs::write(p.join("out"), "old").unwrap();
    assert!(!run(&cmd).status.success());
    assert_eq!(fs::read(p.join("out")).unwrap(), b"old");
    e.write(&p.join("one.knt"), 0..G as u64, |_, _| true)
        .unwrap();
    let path = p.join("0.kne1");
    let mut wrong = fs::read(&path).unwrap();
    let last = wrong.len() - 1;
    wrong[last] ^= 1;
    fs::write(&path, &wrong).unwrap();
    assert!(!run(&cmd).status.success());
    wrong[last] ^= 1;
    wrong[G] ^= 1; // damaged proof table, other lanes still carry valid proofs
    fs::write(&path, wrong).unwrap();
    let output = run(&cmd);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(p.join("out")).unwrap(), data);
}

#[test]
fn kne1_empty_short_and_duplicate_lanes() {
    for n in [0, 731, G, 2 * G + 731] {
        let d = tempdir().unwrap();
        let data: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
        let src = d.path().join("input");
        fs::write(&src, &data).unwrap();
        let mut export = Exporter::open(&src, 128, |_, _| true).unwrap();
        let (root, size) = export.identity();
        let files = export
            .write_recovery(d.path(), encoded_bytes(size).unwrap(), |_, _| true)
            .unwrap();
        assert_eq!(files.len(), 4);
        let dest = d.path().join("dest");
        let mut a = Assembly::new(&dest, root, size).unwrap();
        let paths: Vec<_> = (0..3).map(|i| d.path().join(format!("{i}.kne1"))).collect();
        let lanes: Vec<_> = paths.iter().map(|p| Source::File(p)).collect();
        if n > G {
            let r = a.recover(&[lanes[0]; 3], |_| true).unwrap();
            assert_eq!(
                (r.rejected_files, r.insufficient_stripes, r.restored_bytes),
                (2, 1, 0)
            );
        }
        let r = a.recover(&lanes[..n.div_ceil(G)], |_| true).unwrap();
        assert_eq!((r.restored_bytes, r.missing_bytes), (size, 0));
        a.publish(|_, _| true).unwrap();
        assert_eq!(fs::read(dest).unwrap(), data);
    }
}

#[test]
fn maintenance_streams_multiple_stripes_and_resumes_after_cancellation() {
    use kitsunebi_http::portable::recovery::placement::{
        Archive, Goal,
        maintenance::{Budget, Keeper, maintain},
    };
    let origin = tempdir().unwrap();
    let work = tempdir().unwrap();
    let (_, mut ex) = fixture(origin.path());
    let (root, size) = ex.identity();
    let lanes = ex
        .write_recovery(origin.path(), u64::MAX, |_, _| true)
        .unwrap();
    let set = Archive::new(root, size, &lanes).unwrap();
    let open = |id: &str, k: usize| {
        let (root, size) = set.objects()[k];
        let t = Target {
            root,
            size,
            scope: [4; 32],
            representation: 0,
        };
        let j = Journal::open_packed(&work.path().join(format!("{id}-{k}")), 1, [5; 32], 129)?;
        let mut a = Assembly::resume(&work.path().join("out"), t, j, |_, _| true)?;
        a.retain_proofs(8192)?;
        Ok(a)
    };
    let mut a = open("a", 0).unwrap();
    seed_knt(&mut ex, origin.path(), &[]);
    a.scan(origin.path(), |_| true).unwrap();
    assert_eq!(a.report().missing_bytes, 0);
    drop(ex);
    origin.close().unwrap();
    let mut sites =
        ["a", "b"].map(|id| Keeper::new(set.volunteer(id, id, 4 * 1024 * 1024).unwrap()));
    sites[0].attach(a).unwrap();
    let goal = Goal {
        participants: 1,
        domains: 1,
    };
    let budget = Budget {
        write_bytes: 4 * 1024 * 1024,
        stripes: 52,
    };
    let started = std::cell::Cell::new(false);
    assert!(matches!(
        maintain(
            &mut sites,
            goal,
            budget,
            |id, k| {
                started.set(true);
                open(id, k)
            },
            || started.get()
        ),
        Err(Error::Cancelled)
    ));
    let partial = sites[1].assembly(0).unwrap().report().media_bytes;
    assert_eq!(partial, 16384);
    sites[1] = Keeper::new(set.volunteer("b", "b", 4 * 1024 * 1024).unwrap());
    let reopened = open("b", 0).unwrap();
    assert_eq!(reopened.report().missing_bytes, size - partial);
    sites[1].attach(reopened).unwrap();
    let r = maintain(&mut sites, goal, budget, open, || false).unwrap();
    assert!(r.after.meets(goal));
    assert!(r.copied_bytes > 0 && r.rebuilt_bytes > 0);
    assert_eq!(r.stripes, 52);
    let bytes: u64 = (0..5)
        .filter_map(|k| sites[1].assembly(k))
        .map(|a| a.report().media_bytes)
        .sum::<u64>()
        + partial;
    assert_eq!(bytes, partial + r.copied_bytes + r.rebuilt_bytes);
    println!(
        "maintenance multi-stripe copied {} rebuilt {} stripes {}",
        r.copied_bytes, r.rebuilt_bytes, r.stripes
    );
}

#[test]
fn resilient_delivery_rejects_private_wrong_identity_and_denial() {
    use kitsunebi_http::portable::delivery::{Plan, Priority, Route};
    let d = tempdir().unwrap();
    let (_, mut export) = fixture(d.path());
    let (root, size) = export.identity();
    let dest = d.path().join("installed");
    fs::write(&dest, b"old").unwrap();
    export
        .write(&d.path().join("all.knt"), 0..size, |_, _| true)
        .unwrap();
    let (base, log) = server(vec![(403, vec![])]);
    let client = Client::new(&base).unwrap();
    let open = |root, access| client.blob(root, size, access).unwrap().session(0).unwrap();
    let public = open(root, Access::Public);
    let private = open(
        root,
        Access::Private {
            issuer: "fixture",
            owner: "alice",
            namespace: "demo",
            scope: "basic",
            passport: "fixture",
        },
    );
    let other = open([19; 32], Access::Public);
    let mut job = Assembly::new(&dest, root, size).unwrap();
    let mut run = |routes: &[Route<'_>]| {
        job.deliver_resilient(
            Plan {
                media: &[d.path()],
                routes,
                priority: Priority::Urgent,
                remote_bytes: size,
                remote_reads: 3,
                relay: None,
            },
            &[],
            |_| true,
        )
    };
    for route in [
        Route::Http(&private),
        Route::Lan(&other),
        Route::Local(&public),
    ] {
        assert!(matches!(
            run(&[Route::Http(&public), route]),
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        run(&[Route::Http(&public)]),
        Err(Error::Status(403))
    ));
    assert_eq!(job.report().missing_bytes, size);
    assert_eq!(fs::read(dest).unwrap(), b"old");
    assert_eq!(log.join().unwrap().len(), 1);
}
