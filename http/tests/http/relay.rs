// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::portable::exchange::relay::{Relay, Routing};
use tempfile::TempDir;

fn command(site: &TempDir, args: &[&str]) -> String {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kn-carry"))
        .args(args)
        .current_dir(site.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn four_sites_three_carriers() {
    let sites = [
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    ];
    let media = [tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap()];
    let data = vec![0x62; 2 * 1024 * 1024 + 731];
    let hash = blake3::hash(&data).to_string();
    let m = release(vec![file("data", &data)], vec![]);
    let names = ["A", "B", "C", "D"];
    for (i, d) in sites.iter().enumerate() {
        let peers: Vec<_> = names
            .iter()
            .enumerate()
            .filter(|(j, _)| i.abs_diff(*j) == 1)
            .map(|(_, p)| p)
            .collect();
        let wanted = if i == 0 { vec![&hash] } else { vec![] };
        fs::create_dir(d.path().join("objects")).unwrap();
        fs::write(d.path().join("config"),json!({
            "issuer":issuer(),"namespace":"public","name":"demo","state":"state","objects":"objects",
            "minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"quota":3000000,
            "routing":{"id":names[i],"peers":peers,"spool":"spool","hops":3,"lifetime":600,"cache_bytes":data.len()},
            "wanted":wanted}).to_string()).unwrap();
    }
    let a = &sites[0];
    fs::write(a.path().join("manifest"), &m).unwrap();
    fs::write(
        a.path().join("contacts"),
        package(
            &pointer(1, Some(&m)),
            &contacts(1, &["https://example.org"]),
        ),
    )
    .unwrap();
    command(a, &["accept", "config", "contacts"]);
    command(a, &["stage", "objects", "manifest"]);
    fs::write(sites[3].path().join("data"), &data).unwrap();
    command(&sites[3], &["stage", "objects", "data"]);
    let trip = |i: usize, j: usize, label: &str| {
        let p = media[i.min(j)].path().join(label);
        let path = p.to_str().unwrap();
        let send = command(&sites[i], &["send", "config", names[j], path]);
        println!("{} -> {} {send}", names[i], names[j]);
        command(&sites[j], &["receive", "config", names[i], path])
    };
    for i in 0..3 {
        let r = trip(i, i + 1, "request");
        assert!(r.contains("requests: 1") && r.contains("payload: 0"));
    }
    for i in (1..=3).rev() {
        let r = trip(i, i - 1, "answer");
        assert!(r.contains("payload: 2097883"));
    }
    assert_eq!(
        fs::read(a.path().join("objects").join(&hash)).unwrap(),
        data
    );
    for d in &sites[1..3] {
        assert!(!d.path().join("objects").join(&hash).exists());
        assert_eq!(fs::read(d.path().join("spool").join(&hash)).unwrap(), data);
    }
    assert!(trip(1, 0, "empty").contains("payload: 0"));
    let d = &sites[3];
    fs::write(d.path().join("contacts"), package(&pointer(2, None), "")).unwrap();
    command(d, &["accept", "config", "contacts"]);
    for i in (1..=3).rev() {
        assert!(trip(i, i - 1, "revoked").contains("withdrawn: true"));
    }
    for d in &sites[1..3] {
        assert!(!d.path().join("spool").join(&hash).exists());
    }
    assert!(a.path().join("objects").join(&hash).exists());
    let saved = Catalog::new(a.path().join("state"), &issuer(), "public", "demo").unwrap();
    assert!(matches!(
        saved.inspect(&policy(&[])),
        Err(Error::Withdrawn(2))
    ));
}

fn config(d: &TempDir, id: &str) -> Routing {
    Routing {
        id: id.into(),
        spool: d.path().join("spool"),
        peers: ["a", "b", "c", "d"]
            .into_iter()
            .filter(|p| *p != id)
            .map(String::from)
            .collect(),
        cache_bytes: 50000,
        lifetime: 10,
        hops: 3,
    }
}
fn node<'a>(c: &'a Catalog, d: &'a TempDir, r: &'a Routing, wanted: &'a [[u8; 32]]) -> Relay<'a> {
    Relay {
        catalog: c,
        policy: policy(&[]),
        routing: r,
        objects: d.path(),
        quota: 100000,
        wanted,
        priority: &[],
    }
}

#[test]
fn expires_stops_cycles_replay_and_bounds_hops() {
    let (a, b, c, media) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (mut ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    ra.hops = 2;
    let data = vec![44; 17000];
    let h = [*blake3::hash(&data).as_bytes()];
    seed(&a, &release(vec![file("one", &data)], vec![]), 1);
    let left = node(&ca, &a, &ra, &h);
    let mut mid = node(&cb, &b, &rb, &[]);
    let right = node(&cc, &c, &rc, &[]);
    let p = |name: &str| media.path().join(name);
    assert!(matches!(
        left.send("unknown", &p("missing"), || false),
        Err(Error::Invalid)
    ));
    left.send("b", &p("ab"), || false).unwrap();
    assert!(matches!(
        mid.receive("c", &p("ab"), || false),
        Err(Error::Invalid)
    ));
    mid.receive("a", &p("ab"), || false).unwrap();
    assert!(matches!(
        mid.receive("a", &p("ab"), || false),
        Err(Error::Stale)
    ));
    assert_eq!(mid.send("a", &p("ba"), || false).unwrap().requests, 0);
    assert_eq!(mid.send("c", &p("bc"), || false).unwrap().forwarded, 1);
    right.receive("b", &p("bc"), || false).unwrap();
    assert_eq!(right.send("d", &p("cd"), || false).unwrap().requests, 0);
    mid.policy.max_age = 100;
    mid.policy.now = 120;
    assert_eq!(mid.send("c", &p("late"), || false).unwrap().requests, 0);
}

#[test]
fn cache_budget_corruption_cancel_and_recovery() {
    let (a, b, c, m) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (ra, mut rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    let data = vec![77; 33000];
    let h = [store(&c, &data)];
    seed(&a, &release(vec![file("one", &data)], vec![]), 1);
    let left = node(&ca, &a, &ra, &h);
    let right = node(&cc, &c, &rc, &[]);
    let p = |name: &str| m.path().join(name);
    left.send("b", &p("ab"), || false).unwrap();
    rb.cache_bytes = 32999;
    let mid = node(&cb, &b, &rb, &[]);
    mid.receive("a", &p("ab"), || false).unwrap();
    assert_eq!(mid.send("c", &p("no-room"), || false).unwrap().requests, 0);
    rb.cache_bytes = 33000;
    let mut mid = node(&cb, &b, &rb, &[]);
    for i in 1..=2 {
        let bc = p(&format!("bc{i}"));
        let cb = p(&format!("cb{i}"));
        mid.send("c", &bc, || false).unwrap();
        right.receive("b", &bc, || false).unwrap();
        right.send("b", &cb, || false).unwrap();
        if i == 1 {
            let mut raw = fs::read(&cb).unwrap();
            *raw.last_mut().unwrap() ^= 1;
            fs::write(&cb, raw).unwrap();
            let report = mid.receive("c", &cb, || false).unwrap();
            assert_eq!((report.damaged, report.cache_bytes), (1, 0));
        } else {
            assert!(matches!(
                mid.receive("c", &cb, || true),
                Err(Error::Cancelled)
            ));
            assert_eq!(mid.receive("c", &cb, || false).unwrap().cache_bytes, 33000);
        }
    }
    mid.policy.max_age = 100;
    mid.policy.now = 120;
    let report = mid.send("a", &p("expired"), || false).unwrap();
    assert_eq!((report.payload, report.cache_bytes), (0, 0));
    assert!(!rb.spool.join(blake3::hash(&data).to_string()).exists());
}

#[test]
fn one_slot_two_trips_priority_and_reuse() {
    let (a, b, c, m) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (ra, mut rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    let first = vec![42; 33000];
    let last = vec![33; 17000];
    let h = [store(&c, &first), store(&c, &last)];
    seed(
        &a,
        &release(vec![file("one", &first), file("two", &last)], vec![]),
        1,
    );
    rb.cache_bytes = 33000;
    let mut left = node(&ca, &a, &ra, &h);
    left.priority = &h[..1];
    let mid = node(&cb, &b, &rb, &[]);
    let right = node(&cc, &c, &rc, &[]);
    let p = |name: &str| m.path().join(name);
    left.send("b", &p("ab"), || false).unwrap();
    mid.receive("a", &p("ab"), || false).unwrap();
    for size in [33000, 17000] {
        let bc = p(&format!("bc{size}"));
        let cb = p(&format!("cb{size}"));
        let ba = p(&format!("ba{size}"));
        assert_eq!(mid.send("c", &bc, || false).unwrap().forwarded, 1);
        right.receive("b", &bc, || false).unwrap();
        assert_eq!(right.send("b", &cb, || false).unwrap().payload, size);
        assert_eq!(mid.receive("c", &cb, || false).unwrap().cache_bytes, size);
        mid.send("a", &ba, || false).unwrap();
        assert_eq!(left.receive("b", &ba, || false).unwrap().payload, size);
    }
    assert_eq!(left.send("b", &p("done"), || false).unwrap().requests, 0);
}

#[test]
fn meet_rare_first_and_retry_another_copy() {
    let (a, b, c, dir) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    let common = vec![8; 8000];
    let rare = vec![9; 9000];
    let h = [store(&b, &common), store(&b, &rare)];
    store(&c, &common);
    let m = release(vec![file("common", &common), file("rare", &rare)], vec![]);
    for d in [&a, &b, &c] {
        seed(d, &m, 1);
    }
    let mut left = node(&ca, &a, &ra, &h);
    let mut both = node(&cb, &b, &rb, &[]);
    both.quota = 12500;
    let mut other = node(&cc, &c, &rc, &[]);
    let medium = dir.path();
    both.meet(medium, || false).unwrap();
    other.meet(medium, || false).unwrap();
    let first = left.meet(medium, || false).unwrap();
    println!("request {first:?}");
    assert_eq!(first.neighbors, 2);
    assert_eq!(first.outgoing.len(), 1);
    assert_eq!(first.outgoing["b"].requests, 2);
    assert!(left.meet(medium, || false).unwrap().outgoing.is_empty());
    let reply = both.meet(medium, || false).unwrap();
    println!("rare {reply:?}");
    assert_eq!(reply.outgoing["a"].payload, 9000);
    assert_eq!(left.meet(medium, || false).unwrap().received, 9000);
    assert!(!a.path().join(blake3::hash(&common).to_string()).exists());
    left.policy.now += 4;
    left.policy.max_age += 4;
    for participant in [&mut other, &mut both] {
        participant.policy.now += 4;
        participant.policy.max_age += 4;
    }
    let retry = left.meet(medium, || false).unwrap();
    assert_eq!(retry.outgoing.len(), 1);
    assert_eq!(retry.outgoing["c"].requests, 1);
    assert_eq!(
        other.meet(medium, || false).unwrap().outgoing["a"].payload,
        8000
    );
    let done = left.meet(medium, || false).unwrap();
    assert_eq!(done.received, 8000);
    assert!(done.outgoing.is_empty());
    assert!(both.meet(medium, || false).unwrap().outgoing.is_empty());
    assert_eq!(
        fs::read(a.path().join(blake3::hash(&common).to_string())).unwrap(),
        common
    );
}

#[test]
fn meet_cli_chain_without_manual_routing() {
    let nodes = [
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    ];
    let media = [tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap()];
    let data = vec![63; 2097883];
    let hash = blake3::hash(&data).to_string();
    let m = release(vec![file("data", &data)], vec![]);
    for (i, d) in nodes.iter().enumerate() {
        let peers: Vec<_> = (0usize..4)
            .filter(|j| i.abs_diff(*j) == 1)
            .map(|p| p.to_string())
            .collect();
        let wanted = if i == 0 { vec![&hash] } else { vec![] };
        fs::create_dir(d.path().join("objects")).unwrap();
        fs::write(d.path().join("config"),json!({
            "issuer":issuer(),"namespace":"public","name":"demo","state":"state","objects":"objects",
            "minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"quota":3000000,
            "routing":{"id":i.to_string(),"peers":peers,"spool":"spool","hops":3,"lifetime":600,"cache_bytes":data.len()},
            "wanted":wanted}).to_string()).unwrap();
    }
    let a = &nodes[0];
    fs::write(a.path().join("manifest"), &m).unwrap();
    fs::write(
        a.path().join("contacts"),
        package(
            &pointer(1, Some(&m)),
            &contacts(1, &["https://example.org"]),
        ),
    )
    .unwrap();
    command(a, &["accept", "config", "contacts"]);
    command(a, &["stage", "objects", "manifest"]);
    fs::write(nodes[3].path().join("data"), &data).unwrap();
    command(&nodes[3], &["stage", "objects", "data"]);
    let meet = |i: usize, edge: usize| {
        let result = command(
            &nodes[i],
            &["meet", "config", media[edge].path().to_str().unwrap()],
        );
        println!("{i} on {edge}: {result}");
        result
    };
    for edge in 0..3 {
        meet(edge + 1, edge);
        assert!(meet(edge, edge).contains("requests: 1"));
        meet(edge + 1, edge);
    }
    for edge in (0..3).rev() {
        assert!(meet(edge, edge).contains("received: 2097883"));
        if edge > 0 {
            assert!(meet(edge, edge - 1).contains("payload: 2097883"));
        }
    }
    assert_eq!(
        fs::read(a.path().join("objects").join(&hash)).unwrap(),
        data
    );
    assert!(meet(0, 0).contains("outgoing: {}"));
    fs::write(
        nodes[3].path().join("contacts"),
        package(&pointer(2, None), ""),
    )
    .unwrap();
    command(&nodes[3], &["accept", "config", "contacts"]);
    for edge in (0..3).rev() {
        assert!(meet(edge + 1, edge).contains("withdrawn: true"));
        meet(edge, edge);
    }
    let saved = Catalog::new(a.path().join("state"), &issuer(), "public", "demo").unwrap();
    assert!(matches!(
        saved.inspect(&policy(&[])),
        Err(Error::Withdrawn(2))
    ));
}

#[test]
fn meet_three_holders_vs_send_to_all() {
    let data = vec![63; 2 * 1024 * 1024 + 731];
    let h = [*blake3::hash(&data).as_bytes()];
    let manifest = release(vec![file("data", &data)], vec![]);
    for auto in [false, true] {
        let nodes = [
            tempdir().unwrap(),
            tempdir().unwrap(),
            tempdir().unwrap(),
            tempdir().unwrap(),
        ];
        let drive = tempdir().unwrap();
        let dir = drive.path();
        for d in &nodes {
            seed(d, &manifest, 1);
        }
        let configs: Vec<_> = nodes
            .iter()
            .zip(["a", "b", "c", "d"])
            .map(|(d, id)| config(d, id))
            .collect();
        let catalogs: Vec<_> = nodes.iter().map(catalog).collect();
        let mut users: Vec<_> = (0..4)
            .map(|i| {
                let mut n = node(&catalogs[i], &nodes[i], &configs[i], &[]);
                n.quota = 3000000;
                n
            })
            .collect();
        users[0].wanted = &h;
        for i in 1..4 {
            store(&nodes[i], &data);
            if auto {
                users[i].meet(dir, || false).unwrap();
            }
        }
        let mut payload = 0;
        if auto {
            let report = users[0].meet(dir, || false).unwrap();
            assert_eq!(report.neighbors, 3);
            assert_eq!(report.outgoing.len(), 1);
            for u in &users[1..] {
                let r = u.meet(dir, || false).unwrap();
                payload += r.outgoing.values().map(|p| p.payload).sum::<u64>();
            }
            assert_eq!(
                users[0].meet(dir, || false).unwrap().received,
                data.len() as u64
            );
        } else {
            for u in &users[1..] {
                let id = &u.routing.id;
                let path = dir.join(format!("request-{id}"));
                users[0].send(id, &path, || false).unwrap();
                u.receive("a", &path, || false).unwrap();
                payload += u
                    .send("a", &dir.join(format!("answer-{id}")), || false)
                    .unwrap()
                    .payload;
            }
            for id in ["b", "c", "d"] {
                users[0]
                    .receive(id, &dir.join(format!("answer-{id}")), || false)
                    .unwrap();
            }
        }
        let total: u64 = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        println!("auto={auto} payload={payload} all_files={total}");
        assert_eq!(payload, data.len() as u64 * if auto { 1 } else { 3 });
        assert_eq!(
            fs::read(nodes[0].path().join(blake3::hash(&data).to_string())).unwrap(),
            data
        );
    }
}

#[test]
fn meet_only_valid_current_allowed_contacts() {
    let (a, b, c, media) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (mut ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    ra.peers = vec!["b".into()];
    let hash = [store(&b, b"example")];
    let manifest = release(vec![file("file", b"example")], vec![]);
    for d in [&a, &b, &c] {
        seed(d, &manifest, 1);
    }
    let mut left = node(&ca, &a, &ra, &hash);
    let mut right = node(&cb, &b, &rb, &[]);
    let medium = media.path();
    node(&cc, &c, &rc, &[]).meet(medium, || false).unwrap();
    right.policy.now = 109;
    right.meet(medium, || false).unwrap();
    left.policy.now = 108;
    assert_eq!(left.meet(medium, || false).unwrap().neighbors, 0);
    left.policy.now = 119;
    left.policy.max_age = 100;
    let stale = left.meet(medium, || false).unwrap();
    assert_eq!(stale.neighbors, 0);
    assert!(stale.outgoing.is_empty());
    let card = fs::read_dir(medium)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".b.knh"))
        .unwrap();
    fs::write(&card, b"invalid").unwrap();
    let result = left.meet(medium, || false).unwrap();
    assert_eq!((result.ignored, result.neighbors), (1, 0));
    assert!(matches!(left.meet(medium, || true), Err(Error::Cancelled)));
}

#[test]
fn unified_delivery_next_meeting_without_static_wants() {
    use kitsunebi_http::portable::{
        Assembly,
        delivery::{Plan, Priority},
    };
    let (a, b, dir) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let (ra, rb) = (config(&a, "a"), config(&b, "b"));
    let data = vec![42; 17115];
    let h = store(&b, &data);
    let m = release(vec![file("one", &data)], vec![]);
    for d in [&a, &b] {
        seed(d, &m, 1);
    }
    let n = data.len() as u64;
    let path = a.path().join("out");
    let run = |assembly: &mut Assembly| {
        let c = catalog(&a);
        let relay = node(&c, &a, &ra, &[]);
        assembly.deliver(
            Plan {
                media: &[],
                routes: &[],
                priority: Priority::Urgent,
                remote_bytes: 0,
                remote_reads: 0,
                relay: Some(&relay),
            },
            |_| true,
        )
    };
    assert!(
        run(&mut Assembly::new(&path, h, n).unwrap())
            .unwrap()
            .queued
    );
    let (ca, cb) = (catalog(&a), catalog(&b));
    let left = node(&ca, &a, &ra, &[]);
    let right = node(&cb, &b, &rb, &[]);
    assert!(matches!(
        left.request(h, n + 1, Some(true)),
        Err(Error::Stale)
    ));
    let medium = dir.path();
    right.meet(medium, || false).unwrap();
    assert_eq!(
        left.meet(medium, || false).unwrap().outgoing["b"].requests,
        1
    );
    right.meet(medium, || false).unwrap();
    assert_eq!(left.meet(medium, || false).unwrap().received, n);
    let mut assembly = Assembly::new(&path, h, n).unwrap();
    let out = run(&mut assembly).unwrap();
    assert_eq!((out.relay_bytes, out.queued, out.reads), (n, false, 0));
    assembly.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(path).unwrap(), data);
    assert!(matches!(
        ca.import(&package(&pointer(2, None), "")),
        Err(Error::Withdrawn(2))
    ));
    assert!(matches!(
        run(&mut Assembly::new(&a.path().join("next"), h, n).unwrap()),
        Err(Error::Withdrawn(2))
    ));
}

#[test]
fn unified_delivery_cancel_expiry_and_release_change() {
    let (a, dir) = (tempdir().unwrap(), tempdir().unwrap());
    let c = catalog(&a);
    let r = config(&a, "a");
    let mut left = node(&c, &a, &r, &[]);
    let data = [55; 500];
    let h = *blake3::hash(&data).as_bytes();
    seed(&a, &release(vec![file("one", &data)], vec![]), 1);
    let send = |relay: &Relay<'_>, name: &str| {
        relay
            .send("b", &dir.path().join(name), || false)
            .unwrap()
            .requests
    };
    left.request(h, 500, Some(true)).unwrap();
    left.request(h, 500, None).unwrap();
    assert_eq!(send(&left, "cancel"), 0);
    left.request(h, 500, Some(true)).unwrap();
    left.policy.max_age = 100;
    left.policy.now += 10;
    assert_eq!(send(&left, "expired"), 0);
    left.request(h, 500, Some(false)).unwrap();
    seed(&a, &release(vec![file("two", &[99; 500])], vec![]), 2);
    assert_eq!(send(&left, "changed"), 0);
}

#[test]
fn sparse_knx2_restart_change_carrier_and_repair() {
    use kitsunebi_http::{
        portable::{Assembly, Exporter},
        selection::delivery::{Journal, Target},
    };
    let (a, b, c, dir, work, usb) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    let data: Vec<_> = (0..2097883usize)
        .map(|i| (i.wrapping_mul(59) ^ (i >> 14)) as u8)
        .collect();
    let h = store(&b, &data);
    store(&c, &data);
    let m = release(vec![file("file", &data)], vec![]);
    for d in [&a, &b, &c] {
        seed(d, &m, 1);
    }
    let n = data.len() as u64;
    let target = Target {
        root: h,
        size: n,
        scope: [4; 32],
        representation: 0,
    };
    let journal = work.path().join("journal");
    let dest = work.path().join("out");
    fs::write(&dest, b"old").unwrap();
    let resume = || {
        Assembly::resume(
            &dest,
            target,
            Journal::open_packed(&journal, 1, [3; 32], 129).unwrap(),
            |_, _| true,
        )
        .unwrap()
    };
    let mut exporter = Exporter::open(
        &b.path().join(blake3::hash(&data).to_string()),
        8192,
        |_, _| true,
    )
    .unwrap();
    for (i, r) in [0..16384, 32768..1048576, 1064960..2097152]
        .into_iter()
        .enumerate()
    {
        exporter
            .write(&usb.path().join(format!("{i}.knt")), r, |_, _| true)
            .unwrap();
    }
    let mut x = resume();
    x.scan(usb.path(), |_| true).unwrap();
    x.checkpoint().unwrap();
    drop(x);
    usb.close().unwrap();
    let mut x = resume();
    assert_eq!(x.report().missing_bytes, 33499);
    let left = node(&ca, &a, &ra, &[]);
    let mut first = node(&cb, &b, &rb, &[]);
    first.quota = 22000;
    let second = node(&cc, &c, &rc, &[]);
    let medium = dir.path();
    first.meet(medium, || false).unwrap();
    let request = left.meet_groups(medium, &mut x, || false).unwrap();
    assert_eq!(request.outgoing["b"].requests, 1);
    let reply = first.meet(medium, || false).unwrap();
    let sent = &reply.outgoing["a"];
    println!("first {sent:?}");
    assert_eq!(sent.payload, 17115);
    assert!(sent.file_bytes <= first.quota);
    // Remove the first inventory so the next request must go to another holder.
    for entry in fs::read_dir(medium).unwrap() {
        let path = entry.unwrap().path();
        if path.to_str().unwrap().ends_with(".b.knh") {
            fs::remove_file(path).unwrap();
        }
    }
    assert_eq!(
        left.meet_groups(medium, &mut x, || false).unwrap().received,
        17115
    );
    drop(x);
    let mut x = resume();
    assert_eq!(x.report().missing_bytes, 16384);
    second.meet(medium, || false).unwrap();
    assert_eq!(
        left.meet_groups(medium, &mut x, || false).unwrap().outgoing["c"].requests,
        1
    );
    let answer = second.meet(medium, || false).unwrap();
    println!("second {:?}", answer.outgoing["a"]);
    assert_eq!(answer.outgoing["a"].payload, 16384);
    for entry in fs::read_dir(medium).unwrap() {
        let path = entry.unwrap().path();
        if path.to_str().unwrap().contains(".c.a.") {
            let mut raw = fs::read(&path).unwrap();
            let at = raw.len() - 16384 - 1;
            raw[at] ^= 1;
            fs::write(path, raw).unwrap();
        }
    }
    assert_eq!(
        left.meet_groups(medium, &mut x, || false).unwrap().received,
        0
    );
    assert_eq!(x.report().corrupt_groups, 1);
    assert_eq!(
        second.meet(medium, || false).unwrap().outgoing["a"].payload,
        16384
    );
    assert_eq!(
        left.meet_groups(medium, &mut x, || false).unwrap().received,
        16384
    );
    assert_eq!(x.report().missing_bytes, 0);
    assert!(matches!(x.publish(|_, _| false), Err(Error::Cancelled)));
    assert_eq!(fs::read(&dest).unwrap(), b"old");
    for file in fs::read_dir(&journal).unwrap() {
        let path = file.unwrap().path();
        if path.metadata().unwrap().len() > 16384 {
            let mut raw = fs::read(&path).unwrap();
            raw[64] ^= 1;
            fs::write(path, raw).unwrap();
        }
    }
    let mut x = resume();
    assert_eq!(x.report().missing_bytes, 16384);
    left.meet_groups(medium, &mut x, || false).unwrap();
    assert_eq!(
        second.meet(medium, || false).unwrap().outgoing["a"].payload,
        16384
    );
    left.meet_groups(medium, &mut x, || false).unwrap();
    drop(x);
    resume().publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dest).unwrap(), data);
}

#[test]
fn distributed_fragments_four_partial_holders_no_origin() {
    use kitsunebi_http::{
        portable::{Assembly, Exporter},
        selection::delivery::{Journal, Target},
    };
    const BLOCK: u64 = 16384;
    let size = 99 * BLOCK + 731;
    let media = tempdir().unwrap();
    let dir = media.path();
    let sites: Vec<_> = (0..5).map(|_| tempdir().unwrap()).collect();
    let catalogs: Vec<_> = sites.iter().map(catalog).collect();
    let mut routes: Vec<_> = sites
        .iter()
        .zip(["a", "b", "c", "d", "e"])
        .map(|(d, id)| config(d, id))
        .collect();
    for r in &mut routes[..4] {
        r.peers = vec!["e".into()];
    }
    let users: Vec<_> = (0..5)
        .map(|i| {
            let mut u = node(&catalogs[i], &sites[i], &routes[i], &[]);
            u.quota = 800000;
            u
        })
        .collect();
    let data: Vec<_> = (0..size).map(|i| ((i * 73) ^ (i >> 14)) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    let t = Target {
        root,
        size,
        scope: [4; 32],
        representation: 0,
    };
    let manifest = release(vec![file("file", &data)], vec![]);
    let open = |i: usize| {
        let site = sites[i].path();
        let j = Journal::open_packed(&site.join("private"), 1, [i as u8 + 1; 32], 100).unwrap();
        let mut a = Assembly::resume(&site.join("dest"), t, j, |_, _| true).unwrap();
        assert!(matches!(a.retain_proofs(6335), Err(Error::Limit)));
        a.retain_proofs(6336).unwrap();
        a
    };
    for d in &sites {
        seed(d, &manifest, 1);
    }
    {
        let origin = tempdir().unwrap();
        let src = origin.path().join("source");
        fs::write(&src, &data).unwrap();
        let mut ex = Exporter::open(&src, 6336, |_, _| true).unwrap();
        for (i, (start, end)) in [(0, 30), (25, 60), (60, 90), (90, 100)]
            .into_iter()
            .enumerate()
        {
            let usb = tempdir().unwrap();
            let span = start * BLOCK..(end * BLOCK).min(size);
            ex.write(&usb.path().join("part.knt"), span.clone(), |_, _| true)
                .unwrap();
            let mut a = open(i);
            assert_eq!(
                a.scan(usb.path(), |_| true).unwrap().missing_bytes,
                size - (span.end - span.start)
            );
            a.checkpoint().unwrap();
        }
    }
    for i in 0..4 {
        let a = open(i);
        assert!(a.report().missing_bytes > 0);
        let ad = users[i].share_groups(dir, &a, || false).unwrap();
        assert!(ad.outgoing.is_empty());
    }
    let mut dest = open(4);
    let first = users[4].meet_groups(dir, &mut dest, || false).unwrap();
    assert_eq!(first.outgoing.len(), 4);
    let requests: u64 = first.outgoing.values().map(|r| r.file_bytes).sum();
    drop(dest);
    let mut dest = open(4);
    assert!(
        users[4]
            .meet_groups(dir, &mut dest, || false)
            .unwrap()
            .outgoing
            .is_empty()
    );
    let mut payload = 0;
    let mut wire = 0;
    for i in 0..4 {
        let a = open(i);
        let reply = users[i].share_groups(dir, &a, || false).unwrap();
        let sent = &reply.outgoing["e"];
        println!("holder {i}: {sent:?}");
        assert!(sent.payload > 0 && sent.payload < size);
        payload += sent.payload;
        wire += sent.file_bytes;
    }
    println!("request files {requests}, response files {wire}, payload {payload}");
    assert_eq!(payload, size);
    let done = users[4].meet_groups(dir, &mut dest, || false).unwrap();
    assert_eq!(done.received, size);
    assert_eq!(dest.report().duplicate_bytes, 0);
    assert_eq!(dest.report().missing_bytes, 0);
    assert!(done.outgoing.is_empty());
    drop(dest);
    assert_eq!(open(4).report().missing_bytes, 0);
    // The receiver can serve from its journal before publishing a file.
    let other = tempdir().unwrap();
    let mut ra = config(&sites[0], "a");
    ra.peers = vec!["e".into()];
    let client = node(&catalogs[0], &sites[0], &ra, &[]);
    users[4]
        .share_groups(other.path(), &open(4), || false)
        .unwrap();
    let mut part = open(0);
    client
        .meet_groups(other.path(), &mut part, || false)
        .unwrap();
    let reply = users[4]
        .share_groups(other.path(), &open(4), || false)
        .unwrap();
    assert!(reply.outgoing["a"].payload > 0);
    open(4).publish(|_, _| true).unwrap();
    assert_eq!(fs::read(sites[4].path().join("dest")).unwrap(), data);
}

#[test]
fn distributed_fragments_proof_loss_timeout_and_withdrawal() {
    use kitsunebi_http::{
        portable::{Assembly, Exporter},
        selection::delivery::{Journal, Target},
    };
    let (a, b, c, dir, usb) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
    let (ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
    let first = node(&ca, &a, &ra, &[]);
    let mut second = node(&cb, &b, &rb, &[]);
    let mut client = node(&cc, &c, &rc, &[]);
    let data = vec![39; 32768 + 731];
    let h = *blake3::hash(&data).as_bytes();
    let size = data.len() as u64;
    let m = release(vec![file("file", &data)], vec![]);
    for d in [&a, &b, &c] {
        seed(d, &m, 1);
    }
    let path = usb.path().join("input");
    fs::write(&path, &data).unwrap();
    let mut e = Exporter::open(&path, 128, |_, _| true).unwrap();
    e.write(&usb.path().join("part.knt"), 16384..32768, |_, _| true)
        .unwrap();
    let t = Target {
        root: h,
        size,
        scope: [4; 32],
        representation: 0,
    };
    let reopen = |d: &TempDir| {
        Assembly::resume(
            &d.path().join("dest"),
            t,
            Journal::open_packed(&d.path().join("private"), 1, [7; 32], 3).unwrap(),
            |_, _| true,
        )
        .unwrap()
    };
    let medium = dir.path();
    let mut dest = reopen(&c);
    let mut x = reopen(&a);
    x.scan(usb.path(), |_| true).unwrap();
    assert!(matches!(
        first.share_groups(medium, &x, || false),
        Err(Error::Invalid)
    ));
    x.retain_proofs(128).unwrap();
    first.share_groups(medium, &x, || false).unwrap();
    assert!(
        client
            .meet_groups(medium, &mut dest, || false)
            .unwrap()
            .outgoing
            .is_empty()
    );
    let (url, log) = server(vec![(200, crate::outboard(&data))]);
    let s = Client::new(&url)
        .unwrap()
        .blob(h, size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    assert!(matches!(
        x.restore_proofs(&s, 127, |_, _| true),
        Err(Error::Limit)
    ));
    let proof = x.restore_proofs(&s, 128, |_, _| true).unwrap();
    assert_eq!((proof.outboard_bytes, proof.accepted_bytes), (128, 16384));
    assert_eq!(log.join().unwrap().len(), 1);
    first.share_groups(medium, &x, || false).unwrap();
    let mut y = reopen(&b);
    y.retain_proofs(128).unwrap();
    y.scan(usb.path(), |_| true).unwrap();
    second.share_groups(medium, &y, || false).unwrap();
    assert_eq!(
        client
            .meet_groups(medium, &mut dest, || false)
            .unwrap()
            .outgoing["a"]
            .requests,
        1
    );
    drop(x);
    // Loss of the proof must not cause a stale advertised group to be sent.
    for entry in fs::read_dir(a.path().join("private")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "bao-fragments") {
            fs::write(path, [0; 128]).unwrap();
        }
    }
    let mut x = reopen(&a);
    x.retain_proofs(128).unwrap();
    assert_eq!(x.report().missing_bytes, size - 16384);
    assert!(
        first
            .share_groups(medium, &x, || false)
            .unwrap()
            .outgoing
            .is_empty()
    );
    assert!(
        client
            .meet_groups(medium, &mut dest, || false)
            .unwrap()
            .outgoing
            .is_empty()
    );
    for r in [&mut client, &mut second] {
        r.policy.now += 3;
        r.policy.max_age = 100;
    }
    assert_eq!(
        client
            .meet_groups(medium, &mut dest, || false)
            .unwrap()
            .outgoing["b"]
            .requests,
        1
    );
    assert_eq!(
        second.share_groups(medium, &y, || false).unwrap().outgoing["c"].payload,
        16384
    );
    assert_eq!(
        client
            .meet_groups(medium, &mut dest, || false)
            .unwrap()
            .received,
        16384
    );
    assert_eq!(dest.report().missing_bytes, 17115);
    assert!(matches!(
        cb.import(&package(&pointer(2, None), "")),
        Err(Error::Withdrawn(2))
    ));
    let revoked = second.share_groups(medium, &y, || false).unwrap();
    assert!(revoked.outgoing.values().all(|r| r.payload == 0));
    client.meet_groups(medium, &mut dest, || false).unwrap();
    assert!(matches!(
        cc.inspect(&client.policy),
        Err(Error::Withdrawn(2))
    ));
}

#[test]
fn distributed_fragments_duplex_two_incomplete_copies() {
    use kitsunebi_http::{
        portable::{Assembly, Exporter},
        selection::delivery::{Journal, Target},
    };
    let (a, b, dir) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let (ca, cb) = (catalog(&a), catalog(&b));
    let (ra, rb) = (config(&a, "a"), config(&b, "b"));
    let left = node(&ca, &a, &ra, &[]);
    let right = node(&cb, &b, &rb, &[]);
    let data: Vec<_> = (0..17115usize).map(|i| (i % 113) as u8).collect();
    let t = Target {
        root: *blake3::hash(&data).as_bytes(),
        size: 17115,
        scope: [4; 32],
        representation: 0,
    };
    let setup = |d: &TempDir, span| {
        seed(d, &release(vec![file("file", &data)], vec![]), 1);
        let mut x = Assembly::resume(
            &d.path().join("dest"),
            t,
            Journal::open_packed(&d.path().join("private"), 1, [9; 32], 2).unwrap(),
            |_, _| true,
        )
        .unwrap();
        x.retain_proofs(64).unwrap();
        let usb = tempdir().unwrap();
        let source = usb.path().join("source");
        fs::write(&source, &data).unwrap();
        Exporter::open(&source, 64, |_, _| true)
            .unwrap()
            .write(&usb.path().join("part.knt"), span, |_, _| true)
            .unwrap();
        x.scan(usb.path(), |_| true).unwrap();
        x
    };
    let mut x = setup(&a, 0..16384);
    let mut y = setup(&b, 16384..17115);
    let medium = dir.path();
    left.swarm_groups(medium, &mut x, || false).unwrap();
    let r = right.swarm_groups(medium, &mut y, || false).unwrap();
    assert_eq!(r.outgoing["a"].requests, 1);
    let r = left.swarm_groups(medium, &mut x, || false).unwrap();
    assert_eq!(
        (r.outgoing["b"].requests, r.outgoing["b"].payload),
        (1, 16384)
    );
    let r = right.swarm_groups(medium, &mut y, || false).unwrap();
    assert_eq!((r.received, r.outgoing["a"].payload), (16384, 731));
    assert_eq!(
        left.swarm_groups(medium, &mut x, || false)
            .unwrap()
            .received,
        731
    );
    for (d, x) in [(&a, x), (&b, y)] {
        assert_eq!(x.report().duplicate_bytes, 0);
        x.publish(|_, _| true).unwrap();
        assert_eq!(fs::read(d.path().join("dest")).unwrap(), data);
    }
}

mod preservation {
    use super::*;
    use kitsunebi_http::{
        portable::{Assembly, Exporter, exchange::relay::Preservation},
        selection::delivery::{Journal, Target},
    };
    const BLOCK: u64 = 16384;
    const SIZE: u64 = 2 * BLOCK + 731;
    const SLOT: u64 = BLOCK + 64;
    const TABLE: u64 = 128;
    const P: Preservation = Preservation {
        replicas: 2,
        storage_bytes: TABLE + 2 * SLOT + 1088,
        download_bytes: SIZE,
        upload_bytes: SIZE,
    };

    fn setup(d: &TempDir, span: std::ops::Range<u64>) -> Assembly {
        let data: Vec<_> = (0..SIZE).map(|i| (i % 113) as u8).collect();
        let t = Target {
            root: *blake3::hash(&data).as_bytes(),
            size: SIZE,
            scope: [4; 32],
            representation: 0,
        };
        seed(d, &release(vec![file("file", &data)], vec![]), 1);
        let mut a = Assembly::resume(
            &d.path().join("dest"),
            t,
            Journal::open_packed(&d.path().join("private"), 1, [9; 32], 3).unwrap(),
            |_, _| true,
        )
        .unwrap();
        a.retain_proofs(TABLE).unwrap();
        if !span.is_empty() {
            let usb = tempdir().unwrap();
            let source = usb.path().join("source");
            fs::write(&source, data).unwrap();
            Exporter::open(&source, TABLE, |_, _| true)
                .unwrap()
                .write(&usb.path().join("part.knt"), span, |_, _| true)
                .unwrap();
            a.scan(usb.path(), |_| true).unwrap();
            a.checkpoint().unwrap();
        }
        a
    }

    #[test]
    fn reservations_limits_and_repair_after_expired_holder() {
        let sites: Vec<_> = (0..4).map(|_| tempdir().unwrap()).collect();
        let catalogs: Vec<_> = sites.iter().map(catalog).collect();
        let routes: Vec<_> = sites
            .iter()
            .zip(["a", "b", "c", "d"])
            .map(|(d, id)| config(d, id))
            .collect();
        let mut users: Vec<_> = (0..4)
            .map(|i| node(&catalogs[i], &sites[i], &routes[i], &[]))
            .collect();
        let mut a = setup(&sites[0], 0..2 * BLOCK);
        let b = setup(&sites[1], 0..BLOCK);
        let mut c = setup(&sites[2], 0..0);
        let mut d = setup(&sites[3], 0..0);
        let dir = tempdir().unwrap();
        let m = dir.path();
        users[0].share_groups(m, &a, || false).unwrap();
        users[1].share_groups(m, &b, || false).unwrap();
        let pass = |r: &Relay<'_>, x: &mut Assembly, p| {
            r.preserve_groups(m, x, p, || false)
                .unwrap()
                .health
                .unwrap()
        };
        let no_rx = Preservation {
            download_bytes: 0,
            ..P
        };
        let tight = Preservation {
            storage_bytes: TABLE + SLOT - 1,
            ..P
        };
        let h = pass(&users[2], &mut c, tight);
        assert_eq!(h.copies, [2, 1, 0]);
        assert_eq!(
            (
                h.requested_bytes,
                h.unavailable,
                h.under_replicated,
                h.missing_copies
            ),
            (0, 1, 1, 3)
        );
        let h = pass(&users[2], &mut c, P);
        assert_eq!(h.requested_bytes, BLOCK);
        assert_eq!(pass(&users[2], &mut c, P).pending_bytes, BLOCK);
        let other = pass(&users[3], &mut d, P);
        assert_eq!((other.requested_bytes, other.copies), (0, vec![2, 1, 0]));
        assert_eq!(
            pass(
                &users[0],
                &mut a,
                Preservation {
                    upload_bytes: 0,
                    ..no_rx
                }
            )
            .uploaded_bytes,
            0
        );
        assert_eq!(pass(&users[0], &mut a, no_rx).uploaded_bytes, BLOCK);
        assert_eq!(pass(&users[2], &mut c, no_rx).downloaded_bytes, 0);
        assert_eq!(pass(&users[2], &mut c, tight).downloaded_bytes, 0);
        assert_eq!(c.report().missing_bytes, SIZE);
        let restored = pass(&users[2], &mut c, P);
        assert_eq!(restored.copies, [2, 2, 0]);
        assert_eq!(restored.storage_bytes, TABLE + SLOT);
        assert_eq!(restored.downloaded_bytes, BLOCK);
        // Holder A disappears. Only B and C renew their inventories.
        for u in &mut users[1..] {
            u.policy.now += 11;
            u.policy.max_age = 100;
        }
        users[1].share_groups(m, &b, || false).unwrap();
        users[2].share_groups(m, &c, || false).unwrap();
        let h = pass(&users[3], &mut d, P);
        println!("after loss {h:?}");
        assert_eq!((h.copies, h.requested_bytes), (vec![1, 1, 0], 2 * BLOCK));
        users[1].share_groups(m, &b, || false).unwrap();
        users[2].share_groups(m, &c, || false).unwrap();
        let h = pass(&users[3], &mut d, P);
        println!("after repair {h:?}");
        assert_eq!(h.copies, [2, 2, 0]);
        assert_eq!(
            (h.downloaded_bytes, h.requested_bytes, h.unavailable),
            (2 * BLOCK, 0, 1)
        );
        assert_eq!(d.report().missing_bytes, 731);
        let h = pass(
            &users[3],
            &mut d,
            Preservation {
                storage_bytes: 0,
                ..P
            },
        );
        assert_eq!((h.storage_bytes, h.requested_bytes), (TABLE + 2 * SLOT, 0));
        assert_eq!(d.report().missing_bytes, 731);
    }

    #[test]
    fn rare_before_common_and_short_tail() {
        let (a, b, c, dir) = (
            tempdir().unwrap(),
            tempdir().unwrap(),
            tempdir().unwrap(),
            tempdir().unwrap(),
        );
        let (ca, cb, cc) = (catalog(&a), catalog(&b), catalog(&c));
        let (ra, rb, rc) = (config(&a, "a"), config(&b, "b"), config(&c, "c"));
        let first = node(&ca, &a, &ra, &[]);
        let second = node(&cb, &b, &rb, &[]);
        let volunteer = node(&cc, &c, &rc, &[]);
        let x = setup(&a, 0..SIZE);
        let y = setup(&b, 0..BLOCK);
        let mut z = setup(&c, 0..0);
        let m = dir.path();
        first.share_groups(m, &x, || false).unwrap();
        second.share_groups(m, &y, || false).unwrap();
        let p = Preservation {
            replicas: 3,
            download_bytes: BLOCK,
            ..P
        };
        assert!(matches!(
            volunteer.preserve_groups(m, &mut z, Preservation { replicas: 0, ..P }, || false),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            volunteer.preserve_groups(m, &mut z, p, || true),
            Err(Error::Cancelled)
        ));
        let h = volunteer
            .preserve_groups(m, &mut z, p, || false)
            .unwrap()
            .health
            .unwrap();
        assert_eq!((h.copies, h.requested_bytes), (vec![2, 1, 1], BLOCK));
        first.share_groups(m, &x, || false).unwrap();
        let h = volunteer
            .preserve_groups(m, &mut z, p, || false)
            .unwrap()
            .health
            .unwrap();
        assert_eq!(
            (h.copies, h.downloaded_bytes, h.requested_bytes),
            (vec![2, 2, 1], BLOCK, 0)
        );
        let tail = Preservation {
            download_bytes: 731,
            storage_bytes: TABLE + SLOT + 1088,
            ..p
        };
        let h = volunteer
            .preserve_groups(m, &mut z, tail, || false)
            .unwrap()
            .health
            .unwrap();
        assert_eq!(h.requested_bytes, 731);
        first.share_groups(m, &x, || false).unwrap();
        let h = volunteer
            .preserve_groups(m, &mut z, tail, || false)
            .unwrap()
            .health
            .unwrap();
        assert_eq!(
            (h.copies, h.storage_bytes, h.downloaded_bytes),
            (vec![2, 2, 2], TABLE + SLOT + 1088, 731)
        );
    }
    #[test]
    fn volunteers_rebuild_whole_object_after_origin_loss() {
        let sites: Vec<_> = (0..4).map(|_| tempdir().unwrap()).collect();
        let catalogs: Vec<_> = sites.iter().map(catalog).collect();
        let routes: Vec<_> = sites
            .iter()
            .zip(["a", "b", "c", "d"])
            .map(|(d, id)| config(d, id))
            .collect();
        let mut users: Vec<_> = (0..4)
            .map(|i| node(&catalogs[i], &sites[i], &routes[i], &[]))
            .collect();
        let mut source = setup(&sites[0], 0..SIZE);
        let mut b = setup(&sites[1], 0..0);
        let mut c = setup(&sites[2], 0..0);
        let mut d = setup(&sites[3], 0..0);
        let dir = tempdir().unwrap();
        let m = dir.path();
        let pass = |r: &Relay<'_>, x: &mut Assembly, p| {
            r.preserve_groups(m, x, p, || false)
                .unwrap()
                .health
                .unwrap()
        };
        let one = Preservation {
            storage_bytes: TABLE + SLOT,
            ..P
        };
        let rest = Preservation {
            storage_bytes: TABLE + SLOT + 1088,
            ..P
        };
        users[0].share_groups(m, &source, || false).unwrap();
        assert_eq!(pass(&users[1], &mut b, one).requested_bytes, BLOCK);
        assert_eq!(pass(&users[2], &mut c, rest).requested_bytes, BLOCK + 731);
        // Upload allowance is shared across peers, including direct replies.
        let limited = Preservation {
            upload_bytes: BLOCK,
            ..P
        };
        assert_eq!(pass(&users[0], &mut source, limited).uploaded_bytes, BLOCK);
        assert_eq!(pass(&users[0], &mut source, P).uploaded_bytes, BLOCK + 731);
        assert_eq!(pass(&users[1], &mut b, one).downloaded_bytes, BLOCK);
        assert_eq!(pass(&users[2], &mut c, rest).downloaded_bytes, BLOCK + 731);
        assert_eq!(pass(&users[3], &mut d, P).copies, [2, 2, 2]);
        drop(source);
        // Only the two partial volunteers are present on the new medium.
        let new_medium = tempdir().unwrap();
        for r in &mut users[1..] {
            r.policy.now += 11;
            r.policy.max_age = 100;
        }
        users[1]
            .preserve_groups(new_medium.path(), &mut b, one, || false)
            .unwrap();
        users[2]
            .preserve_groups(new_medium.path(), &mut c, rest, || false)
            .unwrap();
        let plan = users[3]
            .preserve_groups(new_medium.path(), &mut d, P, || false)
            .unwrap();
        assert_eq!(plan.outgoing.len(), 2);
        let before = plan.health.unwrap();
        assert_eq!(
            (before.copies, before.requested_bytes),
            (vec![1, 1, 1], SIZE)
        );
        users[1]
            .preserve_groups(new_medium.path(), &mut b, one, || false)
            .unwrap();
        users[2]
            .preserve_groups(new_medium.path(), &mut c, rest, || false)
            .unwrap();
        let done = users[3]
            .preserve_groups(new_medium.path(), &mut d, P, || false)
            .unwrap();
        let health = done.health.unwrap();
        println!("recovered {health:?}");
        assert_eq!(
            (
                health.copies,
                health.missing_copies,
                health.downloaded_bytes
            ),
            (vec![2, 2, 2], 0, SIZE)
        );
        assert_eq!(d.report().duplicate_bytes, 0);
        d.publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(sites[3].path().join("dest")).unwrap(),
            (0..SIZE).map(|i| (i % 113) as u8).collect::<Vec<_>>()
        );
    }
}

#[cfg(feature = "recovery")]
#[test]
fn kne1_swarm_heals_before_announcement_and_respects_withdrawal() {
    use kitsunebi_http::{
        portable::{Assembly, Exporter, recovery::Source},
        selection::delivery::{Journal, Target},
    };
    let (a, b, dir, usb) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let (ca, cb) = (catalog(&a), catalog(&b));
    let (ra, rb) = (config(&a, "a"), config(&b, "b"));
    let left = node(&ca, &a, &ra, &[]);
    let right = node(&cb, &b, &rb, &[]);
    let data: Vec<_> = (0..17115usize).map(|i| (i % 113) as u8).collect();
    let t = Target {
        root: *blake3::hash(&data).as_bytes(),
        size: 17115,
        scope: [4; 32],
        representation: 0,
    };
    for d in [&a, &b] {
        seed(d, &release(vec![file("file", &data)], vec![]), 1);
    }
    let open = |d: &TempDir, k: u8| {
        let mut x = Assembly::resume(
            &d.path().join("dest"),
            t,
            Journal::open_packed(&d.path().join(format!("private-{k}")), 1, [k; 32], 2).unwrap(),
            |_, _| true,
        )
        .unwrap();
        x.retain_proofs(64).unwrap();
        x
    };
    let p = usb.path();
    let mut x = open(&a, 1);
    let mut y = open(&b, 2);
    let mut revoked = open(&a, 3);
    {
        let origin = tempdir().unwrap();
        let src = origin.path().join("source");
        fs::write(&src, &data).unwrap();
        let mut e = Exporter::open(&src, 64, |_, _| true).unwrap();
        e.write(&p.join("head.knt"), 0..16384, |_, _| true).unwrap();
        e.write_recovery(p, 100000, |_, _| true).unwrap();
    }
    for a in [&mut x, &mut y, &mut revoked] {
        a.scan(p, |_| true).unwrap();
    }
    let lane = p.join("2.kne1");
    let sources = [Source::File(&lane)];
    let m = dir.path();
    let outcome = left.heal_groups(m, &mut x, &sources, || false).unwrap();
    assert_eq!(outcome.recovery.unwrap().restored_bytes, 731);
    assert_eq!(
        right.meet_groups(m, &mut y, || false).unwrap().outgoing["a"].requests,
        1
    );
    assert_eq!(
        left.heal_groups(m, &mut x, &sources, || false)
            .unwrap()
            .outgoing["b"]
            .payload,
        731
    );
    assert_eq!(
        right.meet_groups(m, &mut y, || false).unwrap().received,
        731
    );
    y.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(b.path().join("dest")).unwrap(), data);
    assert!(matches!(
        ca.import(&package(&pointer(2, None), "")),
        Err(Error::Withdrawn(2))
    ));
    let outcome = left
        .heal_groups(m, &mut revoked, &sources, || false)
        .unwrap();
    assert!(outcome.recovery.is_none());
    assert_eq!(revoked.report().missing_bytes, 731);
    assert!(outcome.outgoing.values().all(|r| r.payload == 0));
}

#[cfg(feature = "recovery")]
#[test]
fn placement_survives_three_failures_with_real_knx2_and_kne1() {
    placement_fixture(false, false);
}

#[cfg(feature = "recovery")]
#[test]
fn maintenance_rebuilds_after_origin_and_three_holders_disappear() {
    placement_fixture(true, false);
}

#[cfg(feature = "recovery")]
#[test]
fn distributed_repair_across_intermittent_contacts() {
    placement_fixture(false, true);
}

#[cfg(feature = "recovery")]
fn placement_fixture(automatic: bool, distributed: bool) {
    use kitsunebi_http::{
        portable::{
            Assembly, Exporter,
            exchange::relay::Preservation,
            recovery::{
                Source,
                placement::{Archive, Goal, plan},
            },
        },
        selection::delivery::{Journal, Target},
    };
    let origin = tempdir().unwrap();
    let data: Vec<_> = (0..163840usize)
        .map(|i| ((i * 73) ^ (i >> 12)) as u8)
        .collect();
    let src = origin.path().join("input");
    fs::write(&src, &data).unwrap();
    let mut e = Exporter::open(&src, 1024, |_, _| true).unwrap();
    let (h, size) = e.identity();
    let lanes = e
        .write_recovery(origin.path(), 100000, |_, _| true)
        .unwrap();
    drop(e);
    let set = Archive::new(h, size, &lanes).unwrap();
    let mut files = vec![file("data", &data)];
    store(&origin, &data);
    for lane in &lanes {
        let name = format!("{}.kne1", lane.index);
        let bytes = fs::read(origin.path().join(&name)).unwrap();
        store(&origin, &bytes);
        files.push(file(&name, &bytes));
    }
    let manifest = release(files, vec![]);
    seed(&origin, &manifest, 1);
    let ids: Vec<_> = (0..13).map(|i| format!("v{i:02}")).collect();
    let mut roster: Vec<_> = ids
        .iter()
        .map(|id| set.volunteer(id, id, 18000).unwrap())
        .collect();
    let goal = Goal {
        participants: 3,
        domains: 3,
    };
    let p = plan(roster.clone(), goal, || false).unwrap();
    assert!(!p.observed.meets(goal));
    assert!(p.projected.meets(goal));
    let sites: Vec<_> = ids.iter().map(|_| tempdir().unwrap()).collect();
    let coordinator = catalog(&origin);
    let mut holders = Vec::new();
    let mut sent = 0;
    for (i, assignment) in p.assignments.iter().enumerate() {
        let site = &sites[i];
        seed(site, &manifest, 1);
        let c = catalog(site);
        let mut r = config(site, &ids[i]);
        r.peers = vec!["seed".into()];
        let mut sr = config(&origin, "seed");
        sr.peers = vec![ids[i].clone()];
        sr.spool = origin.path().join(format!("spool{i}"));
        let seed_node = node(&coordinator, &origin, &sr, &[]);
        let volunteer = node(&c, site, &r, &[]);
        let medium = tempdir().unwrap();
        let m = medium.path();
        let slots: Vec<_> = (0..5)
            .filter(|&k| assignment.object_bytes(k).unwrap() > 0)
            .collect();
        assert_eq!(slots.len(), 1);
        let k = slots[0];
        let (root, n) = set.objects()[k];
        let t = Target {
            root,
            size: n,
            scope: [4; 32],
            representation: 0,
        };
        let j = Journal::open_packed(&site.path().join("private"), 1, [7; 32], 2).unwrap();
        let mut a = Assembly::resume(&site.path().join("out"), t, j, |_, _| true).unwrap();
        a.retain_proofs(1024).unwrap();
        let policy = Preservation {
            replicas: 1,
            storage_bytes: 18000,
            download_bytes: 20000,
            upload_bytes: 20000,
        };
        seed_node.meet(m, || false).unwrap();
        assert!(matches!(
            volunteer.place_groups(m, &mut a, &p.assignments[(i + 1) % 13], policy, || false),
            Err(Error::Invalid)
        ));
        let request = volunteer
            .place_groups(m, &mut a, assignment, policy, || false)
            .unwrap();
        assert_eq!(request.outgoing["seed"].requests, 1);
        let answer = seed_node.meet(m, || false).unwrap();
        sent += answer.outgoing[&ids[i]].payload;
        let received = volunteer
            .place_groups(m, &mut a, assignment, policy, || false)
            .unwrap();
        assert_eq!(
            received.health.unwrap().storage_bytes,
            assignment.storage_bytes()
        );
        assert!(received.outgoing.is_empty());
        let mut local = roster[i].clone();
        local.observe(&a, || false).unwrap();
        let snapshot = local.snapshot(69).unwrap();
        assert!(matches!(
            roster[i].import_snapshot(70, &snapshot),
            Err(Error::Stale)
        ));
        assert!(matches!(
            roster[(i + 1) % 13].import_snapshot(69, &snapshot),
            Err(Error::Stale)
        ));
        roster[i].import_snapshot(69, &snapshot).unwrap();
        holders.push((k, a));
    }
    let audit = plan(roster.clone(), goal, || false).unwrap();
    assert!(audit.observed.meets(goal));
    assert_eq!(audit.additional_bytes, 0);
    assert_eq!(audit.observed.participants.lost.len(), 4);
    let mut changed = roster.clone();
    changed.remove(0);
    changed.push(set.volunteer("new", "spare", 18000).unwrap());
    let repaired = plan(changed, goal, || false).unwrap();
    assert!(!repaired.observed.meets(goal));
    assert!(repaired.projected.meets(goal));
    assert_eq!(repaired.additional_bytes, 17024);
    let mut checks = 0;
    for loss in (0u16..1 << 13).filter(|v| v.count_ones() == 3) {
        let mut symbols = std::collections::BTreeSet::new();
        for (i, assignment) in audit.assignments.iter().enumerate() {
            if loss & (1 << i) != 0 {
                continue;
            }
            if holders[i].0 == 0 {
                for g in assignment.groups(0) {
                    symbols.insert(g);
                }
            } else {
                let k = holders[i].0;
                assert_eq!(assignment.groups(k).collect::<Vec<_>>(), [0, 1]);
                symbols.insert(9 + k as u64);
            }
        }
        assert_eq!(symbols.len(), 10);
        checks += 1;
    }
    assert_eq!(checks, 286);
    println!(
        "placement checks {checks} sent {sent} disk {} risk {:?}",
        p.additional_bytes, audit.observed
    );
    origin.close().unwrap();
    if distributed {
        use kitsunebi_http::portable::recovery::placement::{
            distributed::Campaign,
            maintenance::{Budget, Keeper},
        };
        let medium = tempdir().unwrap();
        let dir = medium.path();
        let mut sites = sites;
        let mut campaign = Campaign {
            round: 71,
            opens: 109,
            closes: 111,
            expires: 130,
            goal,
            keepers: roster.clone(),
            helpers: vec![set.volunteer("worker", "tmp", 200000).unwrap()],
        };
        campaign
            .keepers
            .push(set.volunteer("new", "spare", 18000).unwrap());
        let lost = holders.iter().position(|(k, _)| *k == 0).unwrap();
        let mut active = Vec::new();
        for (i, (_, a)) in holders.into_iter().enumerate() {
            if i == lost {
                continue;
            }
            let mut s = Keeper::new(roster[i].clone());
            s.attach(a).unwrap();
            active.push(s);
        }
        sites.remove(lost);
        for m in [campaign.keepers.last().unwrap(), &campaign.helpers[0]] {
            let d = tempdir().unwrap();
            seed(&d, &manifest, 1);
            sites.push(d);
            active.push(Keeper::new(m.clone()));
        }
        let worker = active.len() - 1;
        let new = worker - 1;
        let names: Vec<_> = active.iter().map(|s| s.id().to_owned()).collect();
        let route = |i: usize, k: usize| {
            let mut r = config(&sites[i], &names[i]);
            r.spool = sites[i].path().join(format!("repair-{k}"));
            r.peers = if i == worker {
                names[..worker].to_vec()
            } else {
                vec!["worker".to_owned()]
            };
            r.lifetime = 20;
            r
        };
        let open = |i: usize, k: usize| {
            let (root, size) = set.objects()[k];
            let t = Target {
                root,
                size,
                scope: [4; 32],
                representation: 0,
            };
            let j = Journal::open_packed(
                &sites[i].path().join(format!("repair-slot-{k}")),
                1,
                [7; 32],
                16,
            )?;
            let mut a = Assembly::resume(&sites[i].path().join("out"), t, j, |_, _| true)?;
            a.retain_proofs(1024)?;
            Ok::<_, Error>(a)
        };
        for (i, s) in active.iter().enumerate() {
            let c = catalog(&sites[i]);
            let r = route(i, 0);
            let relay = node(&c, &sites[i], &r, &[]);
            campaign.announce(&relay, dir, s, || false).unwrap();
            assert!(matches!(
                campaign.seal(&relay, dir, || false),
                Err(Error::Stale)
            ));
        }
        let nc = catalog(&sites[new]);
        let nr = route(new, 0);
        let mut verifier = node(&nc, &sites[new], &nr, &[]);
        verifier.policy.now = 111;
        verifier.policy.max_age = 100;
        assert!(matches!(
            campaign.seal(&verifier, dir, || true),
            Err(Error::Cancelled)
        ));
        let worker_report = dir.join("worker.knv");
        let parked = dir.join("parked");
        fs::rename(&worker_report, &parked).unwrap();
        assert!(matches!(
            campaign.seal(&verifier, dir, || false),
            Err(Error::Limit)
        ));
        assert!(!dir.join("repair.seal").exists());
        fs::rename(&parked, &worker_report).unwrap();
        campaign.round += 1;
        assert!(matches!(
            campaign.seal(&verifier, dir, || false),
            Err(Error::Stale)
        ));
        campaign.round -= 1;
        let plans: Vec<_> = (0..active.len())
            .map(|i| {
                let c = catalog(&sites[i]);
                let r = route(i, 0);
                let mut relay = node(&c, &sites[i], &r, &[]);
                relay.policy.now = 111;
                relay.policy.max_age = 100;
                campaign.seal(&relay, dir, || false).unwrap()
            })
            .collect();
        let w = &plans[worker];
        assert!(plans.iter().all(|p| p.fingerprint() == w.fingerprint()));
        assert_eq!(w.absent(), &[ids[lost].clone()]);
        assert!(!w.placement().observed.meets(goal));
        assert!(w.placement().projected.meets(goal));
        let offer = dir.join("new.knv");
        fs::rename(&offer, &parked).unwrap();
        let other_c = catalog(&sites[0]);
        let other_r = route(0, 0);
        let mut other = node(&other_c, &sites[0], &other_r, &[]);
        other.policy.now = 111;
        other.policy.max_age = 100;
        assert!(matches!(
            campaign.seal(&other, dir, || false),
            Err(Error::Stale)
        ));
        fs::rename(&parked, &offer).unwrap();
        let job = w.helper().unwrap();
        assert_eq!(job.participant(), "worker");
        assert_eq!(job.groups(0).count(), 10);
        assert_eq!(job.groups(1).count(), 2);
        for (i, k) in [(worker, 0), (worker, 1), (new, 0)] {
            active[i].attach(open(i, k).unwrap()).unwrap();
        }
        let visit = |i: usize, k: usize, s: &mut Keeper, now| {
            let c = catalog(&sites[i]);
            let r = route(i, k);
            let mut relay = node(&c, &sites[i], &r, &[]);
            relay.policy.now = now;
            relay.policy.max_age = 100;
            let p = Preservation {
                replicas: 1,
                storage_bytes: 200000,
                download_bytes: 200000,
                upload_bytes: 200000,
            };
            plans[i]
                .meet(&relay, dir, s.assembly_mut(k).unwrap(), p, || false)
                .unwrap()
        };
        let c = catalog(&sites[worker]);
        let r = route(worker, 0);
        let mut relay = node(&c, &sites[worker], &r, &[]);
        relay.policy.now = 111;
        relay.policy.max_age = 100;
        let budget = Budget {
            write_bytes: 16384,
            stripes: 1,
        };
        let run = |s: &mut Keeper, relay: &Relay<'_>| {
            w.rebuild(relay, dir, s, budget, |_, _| panic!(), || false)
        };
        assert_eq!(run(&mut active[worker], &relay).unwrap().pending_inputs, 11);
        let mut inputs = 0;
        for k in 0..=1 {
            for (i, s) in active[..new].iter_mut().enumerate() {
                if s.assembly(k).is_some() {
                    visit(i, k, s, 111);
                }
            }
            visit(worker, k, &mut active[worker], 112);
            for (i, s) in active[..new].iter_mut().enumerate() {
                if s.assembly(k).is_some() {
                    visit(i, k, s, 113);
                }
            }
            inputs += visit(worker, k, &mut active[worker], 114).received;
        }
        assert_eq!(inputs, 9 * 16384 + 17008);
        relay.policy.now = 115;
        assert!(matches!(run(&mut active[new], &relay), Err(Error::Invalid)));
        let blocked = w
            .rebuild(
                &relay,
                dir,
                &mut active[worker],
                Budget {
                    stripes: 0,
                    ..budget
                },
                |_, _| panic!(),
                || false,
            )
            .unwrap();
        assert!(blocked.budget_limited && blocked.rebuilt_bytes == 0);
        let p = run(&mut active[worker], &relay).unwrap();
        assert_eq!(p.rebuilt_bytes, 16384);
        assert_eq!(run(&mut active[worker], &relay).unwrap().rebuilt_bytes, 0);
        visit(worker, 0, &mut active[worker], 115);
        // A peer with a different view asks for data while the actual spare
        // does too. The helper has the whole stripe, but only one destination.
        let other = active[..new]
            .iter()
            .position(|s| s.assembly(0).is_none())
            .unwrap();
        let other_catalog = catalog(&sites[other]);
        let other_route = route(other, 0);
        let mut stale = node(&other_catalog, &sites[other], &other_route, &[]);
        stale.policy.now = 116;
        stale.policy.max_age = 100;
        let mut empty = open(other, 0).unwrap();
        let slot = dir.join("slot-0");
        let request = stale.swarm_groups(&slot, &mut empty, || false).unwrap();
        assert!(request.outgoing["worker"].requests > 0);
        visit(new, 0, &mut active[new], 116);
        let replies = visit(worker, 0, &mut active[worker], 117);
        assert!(
            replies
                .outgoing
                .get(&names[other])
                .is_none_or(|r| r.payload == 0)
        );
        stale.policy.now = 118;
        assert_eq!(
            stale
                .swarm_groups(&slot, &mut empty, || false)
                .unwrap()
                .received,
            0
        );
        assert_eq!(empty.report().missing_bytes, size);
        assert_eq!(visit(new, 0, &mut active[new], 118).received, 16384);
        assert_eq!(visit(new, 0, &mut active[new], 119).received, 0);
        let next = tempdir().unwrap();
        campaign.round += 1;
        campaign.opens = 120;
        campaign.closes = 122;
        for (i, s) in active[..worker].iter().enumerate() {
            let c = catalog(&sites[i]);
            let r = route(i, 0);
            let mut v = node(&c, &sites[i], &r, &[]);
            v.policy.now = 121;
            v.policy.max_age = 100;
            campaign.announce(&v, next.path(), s, || false).unwrap();
        }
        let nc = catalog(&sites[new]);
        let nr = route(new, 0);
        let mut audit = node(&nc, &sites[new], &nr, &[]);
        audit.policy.now = 122;
        audit.policy.max_age = 100;
        let checked = campaign.seal(&audit, next.path(), || false).unwrap();
        assert!(checked.placement().observed.meets(goal));
        assert!(checked.helper().is_none());
        assert_eq!(checked.placement().additional_bytes, 0);
        relay.policy.now = 130;
        assert!(matches!(
            run(&mut active[worker], &relay),
            Err(Error::Stale)
        ));
        relay.policy.now = 123;
        assert!(matches!(
            c.import(&package(&pointer(2, None), "")),
            Err(Error::Withdrawn(2))
        ));
        assert!(matches!(
            run(&mut active[worker], &relay),
            Err(Error::Withdrawn(2))
        ));
        println!(
            "distributed inputs {inputs} restored {} target 16384",
            p.rebuilt_bytes
        );
        return;
    }
    if automatic {
        use kitsunebi_http::portable::recovery::placement::maintenance::{
            Budget, Keeper, maintain,
        };
        let spare = tempdir().unwrap();
        let open = |id: &str, k: usize| {
            let (root, size) = set.objects()[k];
            let t = Target {
                root,
                size,
                scope: [4; 32],
                representation: 0,
            };
            let j = Journal::open_packed(&spare.path().join(format!("{id}-{k}")), 1, [7; 32], 2)?;
            let mut a = Assembly::resume(&spare.path().join("out"), t, j, |_, _| true)?;
            a.retain_proofs(1024)?;
            Ok(a)
        };
        let empty = |id: &str| Keeper::new(set.volunteer(id, id, 18000).unwrap());
        let mut active = Vec::new();
        let mut lost = 0;
        for ((k, a), m) in holders.into_iter().zip(roster) {
            if k == 0 && lost < 3 {
                lost += 1;
                continue;
            }
            let mut site = Keeper::new(m);
            site.attach(a).unwrap();
            active.push(site);
        }
        active.extend([empty("x"), empty("y"), empty("z")]);
        let budget = Budget {
            write_bytes: 3 * 16384,
            stripes: 3,
        };
        assert!(matches!(
            maintain(&mut active, goal, budget, open, || true),
            Err(Error::Cancelled)
        ));
        let first = maintain(
            &mut active,
            goal,
            Budget {
                stripes: 1,
                ..budget
            },
            open,
            || false,
        )
        .unwrap();
        assert!(!first.before.meets(goal) && !first.after.meets(goal));
        assert!(first.budget_limited);
        assert_eq!(first.rebuilt_bytes, 16384);
        let second = maintain(&mut active, goal, budget, open, || false).unwrap();
        assert_eq!(second.rebuilt_bytes, 32768);
        assert!(second.after.meets(goal));
        let steady = maintain(&mut active, goal, budget, |_, _| panic!(), || false).unwrap();
        assert_eq!(steady.rebuilt_bytes + steady.copied_bytes, 0);
        let parity = active.iter().position(|v| v.assembly(1).is_some()).unwrap();
        active.remove(parity);
        active.push(empty("replacement"));
        let small = maintain(
            &mut active,
            goal,
            Budget {
                write_bytes: 16384,
                ..budget
            },
            open,
            || false,
        )
        .unwrap();
        assert!(small.budget_limited && !small.after.meets(goal));
        assert_eq!(small.rebuilt_bytes, 16384);
        let fixed = maintain(&mut active, goal, budget, open, || false).unwrap();
        assert_eq!(fixed.rebuilt_bytes, 624);
        assert!(fixed.after.meets(goal));
        active.drain(0..5);
        let failed = maintain(&mut active, goal, budget, |_, _| panic!(), || false).unwrap();
        assert!(failed.before.participants.lost.is_empty());
        assert_eq!(failed.rebuilt_bytes + failed.copied_bytes, 0);
        return;
    }
    // Simulate three unavailable original holders. Gather the remaining
    // seven through a fresh KNX2 directory without the publisher.
    let sink = tempdir().unwrap();
    let media = tempdir().unwrap();
    seed(&sink, &manifest, 1);
    let sc = catalog(&sink);
    let mut sr = config(&sink, "sink");
    let mut lost = 0;
    let mut live = Vec::new();
    let mut parity = Vec::new();
    for (i, (k, a)) in holders.into_iter().enumerate() {
        if k != 0 {
            parity.push(a);
            continue;
        }
        if lost < 3 {
            lost += 1;
            continue;
        }
        let mut r = config(&sites[i], &ids[i]);
        r.peers = vec!["sink".into()];
        live.push((catalog(&sites[i]), r, i, a));
    }
    sr.peers = live.iter().map(|(_, r, _, _)| r.id.clone()).collect();
    let sink_node = node(&sc, &sink, &sr, &[]);
    let share = || {
        for (c, r, i, a) in &live {
            node(c, &sites[*i], r, &[])
                .share_groups(media.path(), a, || false)
                .unwrap();
        }
    };
    share();
    let dest = sink.path().join("restored");
    let mut a = Assembly::new(&dest, h, size).unwrap();
    assert_eq!(
        sink_node
            .meet_groups(media.path(), &mut a, || false)
            .unwrap()
            .outgoing
            .len(),
        7
    );
    share();
    assert_eq!(
        sink_node
            .meet_groups(media.path(), &mut a, || false)
            .unwrap()
            .received,
        7 * 16384
    );
    let sources: Vec<_> = parity.iter().map(Source::Packed).collect();
    assert_eq!(a.recover(&sources, |_| true).unwrap().restored_groups, 3);
    a.publish(|_, _| true).unwrap();
    assert_eq!(fs::read(dest).unwrap(), data);
}

#[cfg(feature = "recovery")]
#[test]
fn gossip_rejoins_signed_partitions_and_rejects_stale_repair() {
    gossip_fixture(false, false, false, None)
}
#[cfg(feature = "swarm-tcp")]
#[test]
fn swarm_tcp_repair() {
    gossip_fixture(true, false, false, None)
}

#[cfg(feature = "swarm-tcp")]
#[test]
fn swarm_tcp_tls_repair() {
    gossip_fixture(true, true, false, None)
}

#[cfg(all(feature = "swarm-tcp", feature = "vault"))]
#[test]
fn permissions_encrypted_repair_and_read_grant() {
    gossip_fixture(true, false, true, None)
}

#[cfg(feature = "recovery")]
#[test]
fn isolation_30_days() {
    gossip_fixture(true, true, true, Some(30))
}
#[cfg(feature = "recovery")]
#[test]
fn isolation_90_days() {
    gossip_fixture(true, true, true, Some(90))
}
#[cfg(feature = "recovery")]
#[test]
fn isolation_365_days() {
    gossip_fixture(true, true, true, Some(365))
}

#[cfg(feature = "recovery")]
fn gossip_fixture(_tcp: bool, _tls: bool, restricted: bool, isolation: Option<i64>) {
    use kitsunebi_http::{
        portable::{
            Assembly, Exporter,
            exchange::relay::Preservation,
            recovery::placement::{
                Archive, Goal,
                distributed::{
                    Campaign,
                    gossip::{Gossip, SigningKey},
                },
                maintenance::{Budget, Keeper},
            },
        },
        selection::delivery::{Journal, Target},
    };
    let origin = tempdir().unwrap();
    #[cfg(feature = "vault")]
    use kitsunebi_http::confidential::{Method, VaultKey, vault::Vault};
    #[cfg(feature = "vault")]
    let key_dir = tempdir().unwrap();
    #[cfg(feature = "vault")]
    let source = Vault::open(
        key_dir.path(),
        [12; 32],
        Method::DeviceOrPersonalVault,
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let data = vec![42u8; 731];
    #[cfg(feature = "vault")]
    let data = if restricted {
        let mut ciphertext = vec![];
        source
            .seal(&[8; 32], &data[..715], 715, &mut ciphertext)
            .unwrap();
        assert_eq!(ciphertext.len(), 731);
        ciphertext
    } else {
        data
    };
    let input = origin.path().join("input");
    fs::write(&input, &data).unwrap();
    let mut exporter = Exporter::open(&input, 1024, |_, _| true).unwrap();
    let lanes = exporter
        .write_recovery(origin.path(), 100000, |_, _| true)
        .unwrap();
    let (h, size) = exporter.identity();
    let archive = Archive::new(h, size, &lanes).unwrap();
    let mut files = vec![file("data", &data)];
    for lane in &lanes {
        let name = format!("{}.kne1", lane.index);
        files.push(file(&name, &fs::read(origin.path().join(&name)).unwrap()));
    }
    let manifest = release(files, vec![]);
    let ids = ["a", "b", "c", "d"];
    let sites = ids.map(|_| tempdir().unwrap());
    for d in &sites {
        seed(d, &manifest, 1);
    }
    let catalogs = sites.each_ref().map(catalog);
    let routes: Vec<_> = (0..4).map(|i| config(&sites[i], ids[i])).collect();
    let relay = |i: usize, now| {
        let mut v = node(&catalogs[i], &sites[i], &routes[i], &[]);
        v.policy.now = now;
        v.policy.max_age = 100;
        v
    };
    let members = ids.map(|id| {
        archive
            .volunteer(id, id, if id == "a" { 2048 } else { 20000 })
            .unwrap()
    });
    let campaign = Campaign {
        round: 72,
        opens: 110,
        closes: 111,
        expires: if isolation.is_some() {
            110 + 30 * 86400
        } else {
            170
        },
        goal: Goal {
            participants: 1,
            domains: 1,
        },
        keepers: members[..2].to_vec(),
        helpers: members[2..].to_vec(),
    };
    let mut local = members.map(Keeper::new);
    let open = |i: usize, k: usize| {
        let (root, size) = archive.objects()[k];
        let t = Target {
            root,
            size,
            scope: [4; 32],
            representation: 0,
        };
        let j = Journal::open_packed(&sites[i].path().join(format!("slot{k}")), 1, [7; 32], 4)?;
        let mut a = Assembly::resume(&sites[i].path().join("out"), t, j, |_, _| true)?;
        a.retain_proofs(1024)?;
        Ok::<_, Error>(a)
    };
    let mut a = open(0, 0).unwrap();
    exporter
        .write(&origin.path().join("seed.knt"), 0..size, |_, _| true)
        .unwrap();
    a.scan(origin.path(), |_| true).unwrap();
    local[0].attach(a).unwrap();
    drop(exporter);
    origin.close().unwrap();
    let secret = [1, 2, 3, 4].map(|v| SigningKey::from_bytes(&[v; 32]));
    let keys = ids
        .iter()
        .zip(&secret)
        .map(|(id, k)| (id.to_string(), k.verifying_key().to_bytes()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let state = ids.map(|_| tempdir().unwrap());
    use kitsunebi_http::portable::recovery::placement::distributed::gossip::{
        Permissions, Right::*,
    };
    let hex = |k: &SigningKey| blake3::Hash::from(k.verifying_key().to_bytes()).to_string();
    let acl = Permissions(std::collections::BTreeMap::from([
        (hex(&super::super::key()), [Publish].into()),
        (hex(&secret[0]), [Store, Relay, Manage].into()),
        (hex(&secret[1]), [Store].into()),
        (hex(&secret[2]), [Relay, Repair].into()),
        (hex(&secret[3]), [Read].into()),
    ]));
    let connect = |i: usize, now| {
        if restricted {
            Gossip::open_restricted(
                &campaign,
                &relay(i, now),
                state[i].path(),
                &keys,
                20,
                acl.clone(),
            )
            .unwrap()
        } else {
            Gossip::open(&campaign, &relay(i, now), state[i].path(), &keys, 20).unwrap()
        }
    };
    let nodes: Vec<_> = (0..4).map(|i| connect(i, 110)).collect();
    if let Some(days) = isolation {
        let at = 110 + days * 86400;
        let end = at + 86400;
        let hash = |v: &[u8]| *blake3::hash(v).as_bytes();
        let initial = nodes[0].policy_head();
        let mut next = acl.clone();
        next.0.get_mut(&hex(&secret[3])).unwrap().remove(&Read);
        let revoke = next.clone().sign_update(initial, &secret[0]).unwrap();
        let parent = hash(&revoke);
        let sign_term = |start, until| next.clone().sign_renewal(parent, &secret[0], start, until);
        let renewal = sign_term(at, end).unwrap();
        assert!(sign_term(at, at + 30 * 86400 + 1).is_err());
        assert!(sign_term(at, at).is_err());
        let tip = hash(&renewal);
        let records = [revoke.as_slice(), renewal.as_slice()];
        let fresh = sign(
            "kitsunebi-sources",
            json!({"iss":issuer(),"namespace":"public","seq":2,"iat":at,"sources":["https://new.example.org"]}),
        );
        let release = pointer(1, Some(&manifest));
        let mut workers = vec![];
        for i in 0..2 {
            let mut g = nodes[i].clone();
            let start = relay(i, 112);
            assert_eq!(
                g.announce(&start, &local[i], &secret[i], || false).unwrap(),
                1
            );
            let mut boundary = relay(i, campaign.expires - 1);
            boundary.policy.max_age = u64::MAX;
            g.authorize(&boundary, &secret[3], Read).unwrap();
            boundary.policy.now += 1;
            assert!(matches!(
                g.authorize(&boundary, &secret[3], Read),
                Err(Error::Stale)
            ));
            let r = relay(i, at);
            assert!(matches!(g.renew(&r, &records, tip), Err(Error::Stale)));
            catalogs[i].import(&package(&release, &fresh)).unwrap();
            assert!(matches!(
                catalogs[i].import(&package(&release, &contacts(1, &["https://example.org"]))),
                Err(Error::Stale)
            ));
            assert!(g.renew(&r, &records, [0; 32]).is_err());
            assert!(g.renew(&r, &records[1..], tip).is_err());
            let mut damaged = renewal.clone();
            *damaged.last_mut().unwrap() ^= 1;
            assert!(g.renew(&r, &[&revoke, &damaged], hash(&damaged)).is_err());
            let rollback = acl
                .clone()
                .sign_renewal(parent, &secret[0], at, end)
                .unwrap();
            assert!(g.renew(&r, &[&revoke, &rollback], hash(&rollback)).is_err());
            assert_eq!(g.revision(), 0);
            assert!(!state[i].path().join("policy-1").exists());
            g.renew(&r, &records, tip).unwrap();
            assert!(g.renew(&r, &records, tip).is_err());
            let restored = connect(i, at);
            restored.require_checkpoint(2, tip).unwrap();
            assert_eq!(restored.term(), [at, end]);
            assert!(restored.authorize(&r, &secret[3], Read).is_err());
            assert!(
                restored
                    .authorize(&relay(i, at - 1), &secret[0], Manage)
                    .is_err()
            );
            assert!(restored.lease(&r, || false).is_err());
            if i == 0 {
                drop(local[0].detach(0));
                let resumed = open(0, 0).unwrap();
                assert_eq!(resumed.report().missing_bytes, 0);
                local[0].attach(resumed).unwrap();
            }
            assert_eq!(
                restored
                    .announce(&r, &local[i], &secret[i], || false)
                    .unwrap(),
                2
            );
            assert_eq!(restored.lease(&r, || false).unwrap().expires(), at + 20);
            workers.push(restored);
        }
        #[cfg(feature = "swarm-tcp")]
        {
            use kitsunebi_http::portable::{
                exchange::relay::Routing,
                recovery::placement::distributed::gossip::tcp::{Limits, Node},
            };
            use std::{
                net::{TcpListener, TcpStream},
                time::Duration,
            };
            let dirs = [0, 1].map(|_| tempdir().unwrap());
            let routes: [[_; 5]; 2] = [0usize, 1].map(|i| {
                std::array::from_fn(|k| Routing {
                    peers: vec![ids[1 - i].into()],
                    spool: sites[i].path().join(format!("tcp{k}")),
                    ..config(&sites[i], ids[i])
                })
            });
            let make = |i: usize| {
                let rs = std::array::from_fn(|k| {
                    let mut v = relay(i, at);
                    v.routing = &routes[i][k];
                    v
                });
                Node::new(
                    &workers[i],
                    &secret[i],
                    rs,
                    dirs[i].path(),
                    Limits {
                        staging_bytes: 4 << 20,
                        bytes_per_second: 500000,
                        active_percent: 100,
                        interval: Duration::from_millis(25),
                        timeout: Duration::from_secs(5),
                        preservation: Preservation {
                            replicas: 1,
                            storage_bytes: 20000,
                            upload_bytes: 20000,
                            download_bytes: 20000,
                        },
                        repair: Budget {
                            write_bytes: 20000,
                            stripes: 2,
                        },
                    },
                )
                .unwrap()
                .require_tls()
                .unwrap()
            };
            let (mut a, mut b) = (make(0), make(1));
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            std::thread::scope(|scope| {
                let recv = scope.spawn(|| b.exchange(socket.accept().unwrap().0, None, || false));
                assert_eq!(
                    a.exchange(TcpStream::connect(addr).unwrap(), Some("b"), || false)
                        .unwrap(),
                    "b"
                );
                assert_eq!(recv.join().unwrap().unwrap(), "a");
            });
            assert_eq!(
                workers[0]
                    .lease(&relay(0, at), || false)
                    .unwrap()
                    .absent()
                    .len(),
                2
            );
            assert_eq!(a.stats.imported + b.stats.imported, 0);
        }
        local[0].detach(0).unwrap().publish(|_, _| true).unwrap();
        assert_eq!(fs::read(sites[0].path().join("out")).unwrap(), data);
        assert!(matches!(
            catalogs[0].import(&package(&pointer(2, None), "")),
            Err(Error::Withdrawn(2))
        ));
        assert!(matches!(
            workers[0].announce(&relay(0, at), &local[0], &secret[0], || false),
            Err(Error::Withdrawn(2))
        ));
        assert!(catalogs[0].import(&package(&release, &fresh)).is_err());
        println!("days={days} revision=2 release=1 journal_bytes={size} withdrawn=2");
        return;
    }
    if restricted {
        let r = relay(0, 112);
        let mut changed = acl.clone();
        changed.0.get_mut(&hex(&secret[1])).unwrap().insert(Read);
        assert!(matches!(
            Gossip::open_restricted(&campaign, &r, state[0].path(), &keys, 20, changed),
            Err(Error::Stale)
        ));
        let mut bad = acl.clone();
        bad.0.remove(&hex(&super::super::key()));
        assert!(
            Gossip::open_restricted(&campaign, &r, tempdir().unwrap().path(), &keys, 20, bad)
                .is_err()
        );
        assert!(nodes[0].authorize(&r, &secret[1], Relay).is_err());
        assert!(nodes[0].authorize(&r, &secret[1], Store).is_ok());
        assert!(nodes[0].authorize(&r, &secret[2], Read).is_err());
        assert!(nodes[0].authorize(&r, &secret[2], Repair).is_ok());
        assert!(
            nodes[0]
                .authorize(&relay(0, 170), &secret[0], Manage)
                .is_err()
        );
        assert!(
            nodes[0]
                .exchange(&r, tempdir().unwrap().path(), || false)
                .is_err()
        );
        #[cfg(feature = "vault")]
        {
            let to = tempdir().unwrap();
            let wrong = Vault::open(
                to.path(),
                [11; 32],
                Method::DeviceOrPersonalVault,
                VaultKey::generate().unwrap(),
            )
            .unwrap();
            assert!(
                nodes[0]
                    .grant_read(
                        &r,
                        &secret[0],
                        &secret[3].verifying_key(),
                        &source,
                        &wrong,
                        &[8; 32]
                    )
                    .is_err()
            );
            assert!(wrong.restore(&[8; 32], h).is_err());
            for n in [1, 2] {
                let denied = Vault::open(
                    to.path(),
                    secret[n].verifying_key().to_bytes(),
                    Method::DeviceOrPersonalVault,
                    VaultKey::generate().unwrap(),
                )
                .unwrap();
                assert!(
                    nodes[0]
                        .grant_read(
                            &r,
                            &secret[0],
                            &secret[n].verifying_key(),
                            &source,
                            &denied,
                            &[8; 32]
                        )
                        .is_err()
                );
                assert!(denied.restore(&[8; 32], h).is_err());
            }
            let target = Vault::open(
                to.path(),
                secret[3].verifying_key().to_bytes(),
                Method::DeviceOrPersonalVault,
                VaultKey::generate().unwrap(),
            )
            .unwrap();
            let issue = |admin: usize, recipient: usize| {
                nodes[0].grant_read(
                    &r,
                    &secret[admin],
                    &secret[recipient].verifying_key(),
                    &source,
                    &target,
                    &[8; 32],
                )
            };
            assert!(issue(0, 1).is_err());
            assert!(issue(0, 2).is_err());
            assert!(issue(1, 3).is_err());
            assert!(target.restore(&[8; 32], h).is_err());
            issue(0, 3).unwrap();
            let file = target.restore(&[8; 32], h).unwrap();
            let (base, log) = super::super::super::server(vec![(
                200,
                super::super::super::answer(&data, 0, data.len()),
            )]);
            let c = kitsunebi_http::Client::new(&base).unwrap();
            let reader = file
                .session(
                    &c,
                    kitsunebi_http::Access::Private {
                        issuer: "fixture",
                        owner: "test",
                        namespace: "closed",
                        scope: "test",
                        passport: "test",
                    },
                    0,
                )
                .unwrap();
            assert_eq!(reader.read(0..715, "test").unwrap().as_slice(), &[42; 715]);
            assert_eq!(log.join().unwrap().len(), 1);
        }
    }
    #[cfg(feature = "swarm-tcp")]
    if _tcp {
        use kitsunebi_http::portable::recovery::placement::distributed::gossip::tcp::{
            Limits, Node,
        };
        use std::{
            io::{Read, Write},
            net::{Shutdown, TcpListener, TcpStream},
            sync::atomic::{AtomicBool, Ordering},
            thread,
            time::{Duration, Instant},
        };
        let staging = ids.map(|_| tempdir().unwrap());
        let listeners = ids.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let target = listeners[2].local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let links: Vec<[Routing; 5]> = (0..3)
            .map(|i| {
                std::array::from_fn(|k| {
                    let mut r = config(&sites[i], ids[i]);
                    r.spool = sites[i].path().join(format!("tcp-spool{k}"));
                    r.peers = if i == 2 {
                        vec!["a".into(), "b".into()]
                    } else {
                        vec!["c".into()]
                    };
                    r
                })
            })
            .collect();
        let limits = Limits {
            staging_bytes: 4 * 1024 * 1024,
            bytes_per_second: 500000,
            active_percent: 100,
            interval: Duration::from_millis(25),
            timeout: Duration::from_secs(4),
            preservation: Preservation {
                replicas: 1,
                storage_bytes: 20000,
                upload_bytes: 20000,
                download_bytes: 20000,
            },
            repair: Budget {
                write_bytes: 20000,
                stripes: 2,
            },
        };
        let make = |i: usize, limits| {
            let rs = std::array::from_fn(|k| {
                let mut v = node(&catalogs[i], &sites[i], &links[i][k], &[]);
                v.policy.max_age = 100;
                v.policy.now = 112;
                v
            });
            let n = Node::new(&nodes[i], &secret[i], rs, staging[i].path(), limits)?;
            if _tls { n.require_tls() } else { Ok(n) }
        };
        assert!(matches!(
            make(
                0,
                Limits {
                    interval: Duration::ZERO,
                    ..limits
                }
            ),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            make(
                0,
                Limits {
                    active_percent: 0,
                    ..limits
                }
            ),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            make(
                0,
                Limits {
                    staging_bytes: 1024,
                    ..limits
                }
            ),
            Err(Error::Limit)
        ));
        let mut group: Vec<_> = (0..3).map(|i| make(i, limits).unwrap()).collect();
        // An allowed key that does not match the pinned destination must not receive inventory.
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        thread::scope(|s| {
            let (a, c) = group.split_at_mut(2);
            let other = s.spawn(|| c[0].exchange(probe.accept().unwrap().0, None, || false));
            assert!(matches!(
                a[0].exchange(TcpStream::connect(addr).unwrap(), Some("b"), || false),
                Err(Error::Invalid)
            ));
            assert!(other.join().unwrap().is_err());
        });
        assert!(
            group
                .iter()
                .all(|n| n.stats.online.is_empty() && n.stats.reports == 0)
        );
        if _tls && !restricted {
            // Different publisher-signed lists at one sequence are a conflict.
            // Neither side may count the other as online or accept inventories.
            for (i, url) in [
                (0, "https://west.example.org"),
                (2, "https://east.example.org"),
            ] {
                catalogs[i]
                    .import(&package(&pointer(1, Some(&manifest)), &contacts(2, &[url])))
                    .unwrap();
            }
            let before = catalogs.each_ref().map(|cat| cat.export().unwrap());
            thread::scope(|s| {
                let (a, c) = group.split_at_mut(2);
                let other = s.spawn(|| c[0].exchange(probe.accept().unwrap().0, None, || false));
                let local = a[0].exchange(TcpStream::connect(addr).unwrap(), Some("c"), || false);
                let remote = other.join().unwrap();
                assert!(local.is_err() && remote.is_err());
                assert!(
                    matches!(local, Err(Error::Conflict(2)))
                        || matches!(remote, Err(Error::Conflict(2)))
                );
            });
            assert_eq!(before, catalogs.each_ref().map(|cat| cat.export().unwrap()));
            assert!(
                group
                    .iter()
                    .all(|n| n.stats.online.is_empty() && n.stats.reports == 0)
            );
            catalogs[0]
                .import(&package(
                    &pointer(1, Some(&manifest)),
                    &contacts(3, &["https://example.org"]),
                ))
                .unwrap();
        }
        let idle = TcpStream::connect(addr).unwrap();
        let (_blocked, _) = probe.accept().unwrap();
        assert!(matches!(
            group[0].exchange(idle, Some("c"), || true),
            Err(Error::Cancelled)
        ));
        let mut short = make(
            0,
            Limits {
                timeout: Duration::from_millis(80),
                ..limits
            },
        )
        .unwrap();
        assert!(matches!(
            short.exchange(TcpStream::connect(addr).unwrap(), Some("c"), || false),
            Err(Error::Transport) | Err(Error::Io(_))
        ));
        let done = AtomicBool::new(false);
        let wire = std::sync::Mutex::new(Vec::new());
        let cut = AtomicBool::new(false);
        let stop = || done.load(Ordering::SeqCst);
        let start = Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| {
                while !stop() {
                    let Ok((mut client, _)) = proxy.accept() else {
                        thread::sleep(Duration::from_millis(3));
                        continue;
                    };
                    let mut server = TcpStream::connect(target).unwrap();
                    client.set_nonblocking(false).unwrap();
                    for s in [&client, &server] {
                        s.set_nodelay(true).unwrap();
                        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    }
                    thread::sleep(Duration::from_millis(20));
                    let mut up = client.try_clone().unwrap();
                    let mut dest = server.try_clone().unwrap();
                    thread::scope(|s| {
                        s.spawn(move || {
                            let _ = std::io::copy(&mut up, &mut dest);
                            let _ = dest.shutdown(Shutdown::Write);
                        });
                        let mut buf = [0; 4096];
                        let mut seen = 0;
                        while let Ok(n) = server.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            wire.lock().unwrap().extend_from_slice(&buf[..n]);
                            seen += n;
                            // Only the KNE1 response is larger than 12 KiB.
                            if seen > 12288 && !cut.swap(true, Ordering::SeqCst) {
                                break;
                            }
                            if client.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = client.shutdown(Shutdown::Both);
                        let _ = server.shutdown(Shutdown::Both);
                    });
                }
            });
            for (i, (n, s)) in group.iter_mut().zip(local.iter_mut()).enumerate() {
                let listener = &listeners[i];
                let end = if i == 2 {
                    std::collections::BTreeMap::new()
                } else {
                    std::collections::BTreeMap::from([(
                        "c".to_owned(),
                        if i == 1 { proxy_addr } else { target },
                    )])
                };
                let open = &open;
                let done = &done;
                scope.spawn(move || {
                    let res = n.run(listener, &end, s, |_, k| open(i, k), || 112, stop);
                    if !matches!(res, Ok(()) | Err(Error::Cancelled)) {
                        done.store(true, Ordering::SeqCst);
                        panic!("worker {i}: {res:?}");
                    }
                });
            }
            while start.elapsed() < Duration::from_secs(35) && !stop() {
                thread::sleep(Duration::from_millis(120));
                if nodes[0]
                    .lease(&relay(0, 112), || false)
                    .is_ok_and(|w| w.placement().observed.meets(campaign.goal))
                {
                    break;
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        for (i, n) in group.iter().enumerate() {
            println!("peer {i} {:?}", n.stats);
        }
        println!(
            "TCP {} ms, cut {}",
            start.elapsed().as_millis(),
            cut.load(Ordering::SeqCst)
        );
        let wire = wire.into_inner().unwrap();
        let server_key = secret[2].verifying_key().to_bytes();
        assert_eq!(
            wire.windows(32).any(|s| s == server_key),
            !(_tls || restricted)
        );
        if _tls || restricted {
            assert!(wire.starts_with(&[22, 3, 3]));
            assert!(!wire.windows(32).any(|s| s == h));
        } else {
            assert!(wire.starts_with(b"KNS1"));
        }
        assert!(cut.load(Ordering::SeqCst));
        assert!(group[1].stats.failures >= 1);
        assert!(group[0].stats.online.contains_key("c"));
        assert_eq!(group[2].stats.imported, 731);
        assert_eq!(group[2].stats.rebuilt, 16432);
        assert_eq!(group[1].stats.imported, 16432);
        assert!(
            nodes[0]
                .lease(&relay(0, 112), || false)
                .unwrap()
                .placement()
                .observed
                .meets(campaign.goal)
        );
        #[cfg(feature = "vault")]
        if restricted {
            let r = relay(0, 112);
            let mut live = connect(0, 112);
            let dir = tempdir().unwrap();
            let device = |k: &SigningKey| {
                Vault::open(
                    dir.path(),
                    k.verifying_key().to_bytes(),
                    Method::DeviceOrPersonalVault,
                    VaultKey::generate().unwrap(),
                )
                .unwrap()
            };
            let lost = device(&secret[3]);
            let kept = device(&secret[1]);
            let replacement = SigningKey::from_bytes(&[9; 32]);
            let phone = device(&replacement);
            let prior = live.policy_head();
            let mut next = acl.clone();
            next.0.get_mut(&hex(&secret[0])).unwrap().insert(Publish);
            next.0.get_mut(&hex(&secret[1])).unwrap().insert(Read);
            let forged = next.clone().sign_update(prior, &secret[1]).unwrap();
            assert!(live.apply_update(&r, &forged).is_err());
            let first = next.clone().sign_update(prior, &secret[0]).unwrap();
            let mut corrupt = first.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            assert!(live.apply_update(&r, &corrupt).is_err());
            live.apply_update(&r, &first).unwrap();
            assert!(live.apply_update(&r, &first).is_err());
            for (k, v) in [(&secret[3], &lost), (&secret[1], &kept)] {
                live.grant_read(&r, &secret[0], &k.verifying_key(), &source, v, &[8; 32])
                    .unwrap();
            }
            // The helper has no manager key. It can forward signed changes.
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            let exchange_policy = |group: &mut [Node<'_>], i: usize, ok: bool| {
                thread::scope(|s| {
                    let (a, c) = group.split_at_mut(2);
                    let other =
                        s.spawn(|| c[0].exchange(probe.accept().unwrap().0, None, || false));
                    let local =
                        a[i].exchange(TcpStream::connect(addr).unwrap(), Some("c"), || false);
                    let remote = other.join().unwrap();
                    assert_eq!(local.is_ok(), ok, "{local:?}");
                    assert_eq!(remote.is_ok(), ok, "{remote:?}");
                });
            };
            exchange_policy(&mut group, 0, true);
            assert_eq!(connect(2, 112).policy_head(), live.policy_head());
            exchange_policy(&mut group, 0, true);
            assert_eq!(group[2].stats.policy_received, 1);
            assert_eq!(group[0].stats.policy_sent, 1);
            let stale = live.clone();
            next.0.insert(hex(&secret[3]), Default::default());

            next.0.insert(hex(&replacement), [Read].into());
            let second = next
                .clone()
                .sign_update(live.policy_head(), &secret[0])
                .unwrap();
            live.apply_update(&r, &second).unwrap();
            assert!(matches!(
                stale.authorize(&r, &secret[3], Read),
                Err(Error::Stale)
            ));
            let current = connect(0, 112);
            assert_eq!(current.revision(), 2);
            assert_eq!(current.policy_head(), live.policy_head());
            assert!(
                current
                    .grant_read(
                        &r,
                        &secret[0],
                        &secret[3].verifying_key(),
                        &source,
                        &lost,
                        &[8; 32]
                    )
                    .is_err()
            );
            current
                .grant_read(
                    &r,
                    &secret[0],
                    &replacement.verifying_key(),
                    &source,
                    &phone,
                    &[8; 32],
                )
                .unwrap();
            for device in [&lost, &kept, &phone] {
                device.verify(&[([8; 32], h)]).unwrap();
            }
            let mut out = vec![];
            let seal = |readers: &[(ed25519_dalek::VerifyingKey, &Vault)], out: &mut Vec<u8>| {
                current.seal_for_readers(
                    &r,
                    &secret[0],
                    &source,
                    &[10; 32],
                    &[42u8; 715][..],
                    715,
                    out,
                    readers,
                )
            };
            let laptop = (secret[1].verifying_key(), &kept);
            assert!(seal(&[laptop, (secret[3].verifying_key(), &lost)], &mut out).is_err());
            assert!(out.is_empty());
            let root = seal(&[laptop, (replacement.verifying_key(), &phone)], &mut out)
                .unwrap()
                .root();
            assert_ne!(root, h);
            assert_eq!(blake3::hash(&out).as_bytes(), &root);
            assert!(lost.restore(&[10; 32], root).is_err());
            for device in [&kept, &phone] {
                let file = device.restore(&[10; 32], root).unwrap();
                let (base, log) = super::super::super::server(vec![(
                    200,
                    super::super::super::answer(&out, 0, out.len()),
                )]);
                let client = kitsunebi_http::Client::new(&base).unwrap();
                let reader = file
                    .session(
                        &client,
                        kitsunebi_http::Access::Private {
                            issuer: "fixture",
                            owner: "test",
                            namespace: "closed",
                            scope: "test",
                            passport: "test",
                        },
                        0,
                    )
                    .unwrap();
                assert_eq!(reader.read(0..715, "test").unwrap().as_slice(), &[42; 715]);
                assert_eq!(log.join().unwrap().len(), 1);
            }
            // 17 records behind. Only the missing suffix crosses each link.
            for _ in 2..17 {
                let bytes = next
                    .clone()
                    .sign_update(live.policy_head(), &secret[0])
                    .unwrap();
                live.apply_update(&r, &bytes).unwrap();
            }
            exchange_policy(&mut group, 0, true);
            let reports = group[1].stats.reports;
            exchange_policy(&mut group, 1, false);
            assert_eq!(group[1].stats.reports, reports);
            assert_eq!(connect(1, 112).revision(), 16);
            assert_eq!(group[1].stats.policy_pending, 1);
            exchange_policy(&mut group, 1, true);
            let mut b = connect(1, 112);
            assert_eq!(group[1].stats.policy_received, 17);
            assert_eq!(group[2].stats.policy_sent, 17);
            assert_eq!(b.policy_head(), live.policy_head());
            assert!(b.authorize(&relay(1, 112), &secret[3], Read).is_err());
            b.require_checkpoint(2, current.policy_head()).unwrap();
            assert!(b.require_checkpoint(1, current.policy_head()).is_err());
            // Two valid manager signatures on the same parent. Do not select by length.
            let fork = acl
                .clone()
                .sign_update(b.policy_head(), &secret[0])
                .unwrap();
            b.apply_update(&relay(1, 112), &fork).unwrap();
            for _ in 0..2 {
                let bytes = next
                    .clone()
                    .sign_update(live.policy_head(), &secret[0])
                    .unwrap();
                live.apply_update(&r, &bytes).unwrap();
            }
            exchange_policy(&mut group, 0, true);
            exchange_policy(&mut group, 1, false);
            assert_eq!(group[1].stats.policy_conflicts, 1);
            assert_eq!(group[2].stats.policy_conflicts, 1);
            assert_eq!(connect(1, 112).policy_head(), b.policy_head());
            let mut helper = connect(2, 112);
            assert_eq!(helper.policy_head(), live.policy_head());
            next.0.insert(hex(&secret[2]), Default::default());
            let revoke = next.sign_update(live.policy_head(), &secret[0]).unwrap();
            live.apply_update(&r, &revoke).unwrap();
            exchange_policy(&mut group, 0, false);
            assert_eq!(connect(2, 112).revision(), 19);
            helper.apply_update(&relay(2, 112), &revoke).unwrap();
            fs::remove_file(state[1].path().join("policy-18")).unwrap();
            assert!(b.authorize(&relay(1, 112), &secret[3], Read).is_err());
            assert!(matches!(
                Gossip::open_restricted(
                    &campaign,
                    &relay(1, 112),
                    state[1].path(),
                    &keys,
                    20,
                    acl.clone()
                ),
                Err(Error::Integrity)
            ));
            assert!(matches!(
                group[2].advance(&mut local[2], |_, k| open(2, k), || false),
                Err(Error::Invalid)
            ));
            group[0]
                .advance(&mut local[0], |_, k| open(0, k), || false)
                .unwrap();
            assert!(!group[0].stats.online.contains_key("c"));
            fs::remove_file(state[0].path().join("policy-1")).unwrap();
            assert!(matches!(
                Gossip::open_restricted(&campaign, &r, state[0].path(), &keys, 20, acl.clone()),
                Err(Error::Integrity)
            ));
        }
        return;
    }
    assert!(matches!(
        nodes[0].announce(&relay(0, 110), &local[0], &secret[1], || false),
        Err(Error::Invalid)
    ));
    for i in 0..4 {
        assert_eq!(
            nodes[i]
                .announce(&relay(i, 110), &local[i], &secret[i], || false)
                .unwrap(),
            1
        );
    }
    let left = tempdir().unwrap();
    let right = tempdir().unwrap();
    let sync = |i: usize, d: &TempDir, at| {
        nodes[i]
            .exchange(&relay(i, at), d.path(), || false)
            .unwrap()
    };
    // Two independent carriers each see both keepers and only one helper.
    for d in [&left, &right] {
        sync(0, d, 110);
        sync(1, d, 110);
    }
    sync(2, &left, 111);
    sync(3, &right, 111);
    let first = nodes[2].lease(&relay(2, 111), || false).unwrap();
    // A cached signature never authenticates a changed file, even if
    // the sender, report counter and the complete message are unchanged.
    let path = state[2]
        .path()
        .join(format!("{}.kng", blake3::hash(&keys["a"])));
    let good = fs::read(&path).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&path, bad).unwrap();
    assert!(matches!(
        nodes[2].lease(&relay(2, 111), || false),
        Err(Error::Integrity)
    ));
    fs::write(&path, good).unwrap();
    assert_eq!(
        nodes[2]
            .lease(&relay(2, 111), || false)
            .unwrap()
            .fingerprint(),
        first.fingerprint()
    );
    let other = nodes[3].lease(&relay(3, 111), || false).unwrap();
    assert_eq!(first.helper().unwrap().participant(), "c");
    assert_eq!(other.helper().unwrap().participant(), "d");
    assert_ne!(first.fingerprint(), other.fingerprint());
    let budget = Budget {
        stripes: 1,
        write_bytes: 20000,
    };
    assert_eq!(
        other
            .rebuild(
                &relay(3, 111),
                right.path(),
                &mut local[3],
                budget,
                |_, _| panic!(),
                || false
            )
            .unwrap()
            .pending_inputs,
        1
    );
    // A third party forwards inventories. Helpers never meet each other.
    sync(0, &left, 112);
    sync(0, &right, 112);
    sync(0, &left, 112);
    sync(3, &right, 112);
    sync(2, &left, 112);
    sync(1, &right, 112);
    assert!(matches!(
        other.rebuild(
            &relay(3, 112),
            right.path(),
            &mut local[3],
            budget,
            |_, _| panic!(),
            || false
        ),
        Err(Error::Stale)
    ));
    let work: Vec<_> = (0..4)
        .map(|i| nodes[i].lease(&relay(i, 112), || false).unwrap())
        .collect();
    for w in &work {
        assert_eq!(w.fingerprint(), work[0].fingerprint());
        assert_eq!(w.expires(), 130);
        assert_eq!(w.helper().unwrap().participant(), "c");
    }
    assert_eq!(sync(2, &left, 112).written_bytes, 0);
    local[2].attach(open(2, 0).unwrap()).unwrap();
    let visit = |i: usize, k: usize, s: &mut Keeper, at, carrier: &TempDir| {
        let mut route = config(&sites[i], ids[i]);
        route.spool = sites[i].path().join(format!("spool{k}"));
        let mut v = node(&catalogs[i], &sites[i], &route, &[]);
        v.policy.now = at;
        v.policy.max_age = 100;
        work[i]
            .meet(
                &v,
                carrier.path(),
                s.assembly_mut(k).unwrap(),
                Preservation {
                    storage_bytes: 20000,
                    upload_bytes: 20000,
                    download_bytes: 20000,
                    replicas: 1,
                },
                || false,
            )
            .unwrap()
    };
    visit(0, 0, &mut local[0], 113, &left);
    visit(2, 0, &mut local[2], 114, &left);
    visit(0, 0, &mut local[0], 115, &left);
    assert_eq!(visit(2, 0, &mut local[2], 116, &left).received, 731);
    let result = work[2]
        .rebuild(
            &relay(2, 117),
            left.path(),
            &mut local[2],
            budget,
            |_, k| open(2, k),
            || false,
        )
        .unwrap();
    assert_eq!(result.rebuilt_bytes, 16432);
    local[1].attach(open(1, 1).unwrap()).unwrap();
    visit(2, 1, &mut local[2], 118, &right);
    visit(1, 1, &mut local[1], 119, &right);
    visit(2, 1, &mut local[2], 120, &right);
    assert_eq!(visit(1, 1, &mut local[1], 121, &right).received, 16432);
    let restarted = connect(1, 122);
    assert_eq!(
        restarted
            .announce(&relay(1, 122), &local[1], &secret[1], || false)
            .unwrap(),
        2
    );
    restarted
        .exchange(&relay(1, 122), right.path(), || false)
        .unwrap();
    sync(0, &right, 123);
    // A stale carrier cannot roll back a newer report.
    assert_eq!(sync(0, &left, 124).imported, 0);
    let healthy = nodes[0].lease(&relay(0, 124), || false).unwrap();
    assert!(healthy.placement().observed.meets(campaign.goal));
    assert!(healthy.helper().is_none());
    let bad = tempdir().unwrap();
    let name = format!("{}.kng", blake3::hash(&keys["b"]));
    let mut bytes = fs::read(right.path().join(&name)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(bad.path().join(name), bytes).unwrap();
    assert_eq!(sync(0, &bad, 125).rejected, 1);
    let unchanged = sync(0, &bad, 125);
    assert_eq!((unchanged.rejected, unchanged.written_bytes), (0, 0));
    // A changed key roster or lifetime cannot reuse local state.
    assert!(matches!(
        Gossip::open(&campaign, &relay(0, 125), state[0].path(), &keys, 21),
        Err(Error::Stale)
    ));
    let mut duplicates = keys.clone();
    duplicates.insert("d".to_owned(), keys["c"]);
    assert!(matches!(
        Gossip::open(&campaign, &relay(0, 125), state[0].path(), &duplicates, 20),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        nodes[0].exchange(&relay(0, 125), bad.path(), || true),
        Err(Error::Cancelled)
    ));
    // Keep only the two holders and helper D online. Expired C stays excluded even
    // when an old carrier returns with C's correctly signed inventory.
    nodes[3]
        .announce(&relay(3, 126), &local[3], &secret[3], || false)
        .unwrap();
    sync(3, &right, 126);
    nodes[1]
        .announce(&relay(1, 127), &local[1], &secret[1], || false)
        .unwrap();
    sync(1, &right, 127);
    assert!(matches!(
        work[2].rebuild(
            &relay(2, 130),
            left.path(),
            &mut local[2],
            budget,
            |_, _| panic!(),
            || false
        ),
        Err(Error::Stale)
    ));
    assert!(matches!(
        nodes[0].lease(&relay(0, 130), || false),
        Err(Error::Stale)
    ));
    nodes[0]
        .announce(&relay(0, 131), &local[0], &secret[0], || false)
        .unwrap();
    sync(0, &right, 131);
    sync(0, &left, 132);
    let fresh = nodes[0].lease(&relay(0, 132), || false).unwrap();
    assert_eq!(fresh.absent(), &["c"]);
    assert!(fresh.placement().observed.meets(campaign.goal));
    assert!(matches!(
        catalogs[0].import(&package(&pointer(2, None), "")),
        Err(Error::Withdrawn(2))
    ));
    assert!(matches!(
        nodes[0].exchange(&relay(0, 133), left.path(), || false),
        Err(Error::Withdrawn(2))
    ));
}

#[cfg(feature = "recovery")]
#[path = "swarm_lab.rs"]
mod swarm_lab;
