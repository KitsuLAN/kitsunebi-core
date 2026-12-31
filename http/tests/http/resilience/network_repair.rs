// SPDX-License-Identifier: AGPL-3.0-or-later
//! Two repair candidates, fourteen symbols and two vacant keepers.
use super::*;

const SIZE: usize = 9 * G + 731;
// One helper dials 16 keepers sequentially. Leave headroom for two
// complete sweeps including KNX2 imports and durable journal writes.
const TTL92: u64 = 60;
fn journal(c: &Client, k: usize, root: [u8; 32], size: usize) -> (Journal, Target) {
    let raw = fs::read(c.0.path().join("identity")).unwrap();
    let dir = c.0.path().join(format!("subscriptions/lab/pack{k}"));
    let j = Journal::open_packed(
        &dir,
        75,
        raw[32..].try_into().unwrap(),
        size.div_ceil(G) as u64,
    )
    .unwrap();
    (
        j,
        Target {
            root,
            size: size as u64,
            scope: *blake3::hash(b"demo").as_bytes(),
            representation: 0,
        },
    )
}

fn crash(worker: &mut Worker) {
    worker.0.kill().unwrap();
    worker.0.wait().unwrap();
}

#[test]
#[ignore = "18 loopback TLS workers, helper failover and partition"]
fn home_network_repair() {
    let sites = [0; 18].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|c| c.ok(&["init"])["public_key"].clone());
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let mut data = vec![0; SIZE];
    blake3::Hasher::new()
        .update(b"kn-home-drill-92")
        .finalize_xof()
        .fill(&mut data);
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, keys[..3].try_into().unwrap(), data);
    let mut exporter = Exporter::open(&dir.join("input"), 1 << 20, |_, _| true).unwrap();
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["members"] = json!({});
    campaign["ttl"] = json!(TTL92);
    campaign["expires"] = json!(campaign["opens"].as_u64().unwrap() + 1200);
    campaign["participants"] = json!(4);
    campaign["domains"] = json!(4);
    // Even an opened but unfilled slot reserves its proof table.
    let quota = |i: usize| match i {
        0 | 1 => 262144,
        16 | 17 => 18400,
        _ => 18000,
    };
    for (i, key) in keys.iter().enumerate() {
        campaign["members"][format!("v{i:02}")] =
            json!({"key":key,"domain":format!("disk{i}"),"bytes":quota(i),"helper":i<2});
    }
    fs::write(path, campaign.to_string()).unwrap();
    let sockets = [0; 18].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let mut bridges = vec![];
    let local = dir.join("local.json");
    for (i, c) in sites.iter().enumerate() {
        let mut peers = json!({});
        for (k, &a) in addr.iter().enumerate() {
            if i == k || (i >= 2 && k >= 2) {
                continue;
            }
            let endpoint = if i == 1 && (3..8).contains(&k) {
                let gate = TcpListener::bind("127.0.0.1:0").unwrap();
                let endpoint = gate.local_addr().unwrap();
                bridges.push(Bridge::start(gate, a));
                endpoint
            } else {
                a
            };
            peers[format!("v{k:02}")] = json!(endpoint);
        }
        let interval = if i < 2 { 40 } else { 160 };
        let cfg = json!({"id":format!("v{i:02}"),"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":quota(i),"staging_bytes":67108864,"bytes_per_second":8000000,"active_percent":100,"interval_ms":interval,"repair_stripes":4,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        c.ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        if (2..12).contains(&i) {
            let start = (i - 2) * G;
            let end = (start + G).min(SIZE);
            let transfer = tempdir().unwrap();
            exporter
                .write(
                    &transfer.path().join("one.knt"),
                    start as u64..end as u64,
                    |_, _| true,
                )
                .unwrap();
            let (j, t) = journal(c, 0, root, SIZE);
            let mut a = Assembly::resume(
                &c.0.path().join("subscriptions/lab/output0"),
                t,
                j,
                |_, _| true,
            )
            .unwrap();
            a.retain_proofs(1 << 20).unwrap();
            assert_eq!(
                a.scan(transfer.path(), |_| true).unwrap().media_bytes,
                (end - start) as u64
            );
            transfer.close().unwrap();
        } else if (12..16).contains(&i) {
            c.ok(&[
                "seed",
                "lab",
                &(i - 11).to_string(),
                dir.join(format!("{}.kne1", i - 12)).to_str().unwrap(),
            ]);
        }
    }
    drop(exporter);
    origin.close().unwrap();
    drop(sockets);
    let observer = &sites[1];
    let healthy = |s: &Value| s["last"]["ready"] == true;
    let mut workers: Vec<_> = sites[..16].iter().map(run).collect();
    wait(observer, healthy);
    workers.extend(sites[16..].iter().map(run));
    for c in &sites {
        wait(c, healthy);
    }
    let baseline = observer.status();
    println!("connected {}", baseline["last"]);
    assert_eq!(baseline["last"]["totals"]["rebuilt"], 0);
    let start = Instant::now();
    crash(&mut workers[0]);
    crash(&mut workers[2]);
    // Measure writes at the destinations separately from the helper's
    // reconstruction cost. Stale reports can cause additional local work.
    let imports = || {
        let mut bytes = [16, 17].map(|i| {
            sites[i].status()["last"]["totals"]["imported"]
                .as_u64()
                .unwrap()
        });
        bytes.sort_unstable();
        bytes
    };
    let first = wait_for(observer, 300, |s| {
        healthy(s)
            && s["last"]["totals"]["rebuilt"].as_u64().unwrap() >= G as u64
            && imports() == [0, G as u64]
    });
    println!("first_ms={} {}", start.elapsed().as_millis(), first["last"]);
    let second = Instant::now();
    crash(&mut workers[15]);
    let lane = campaign["objects"][4][1].as_u64().unwrap();
    // A prior repair may already have fetched this lane as an input.
    // Require durable imports on two separate keepers, whether the helper
    // decoded the lane again or reused it from its verified journal.
    let done = wait_for(observer, 300, |s| {
        healthy(s)
            && s["last"]["online"].as_array().unwrap().len() == 14
            && imports() == [G as u64, lane]
    });
    println!(
        "second_ms={} {}",
        second.elapsed().as_millis(),
        done["last"]
    );
    let split = Instant::now();
    for b in &bridges {
        b.open.store(false, Ordering::Release);
    }
    let isolated = wait_for(observer, 150, |s| {
        !healthy(s) && s["last"]["online"].as_array().unwrap().len() == 9
    });
    assert_eq!(
        isolated["last"]["totals"]["rebuilt"],
        done["last"]["totals"]["rebuilt"]
    );
    wait_for(&sites[3], 150, |s| !healthy(s));
    println!("partition_ms={}", split.elapsed().as_millis());
    let join = Instant::now();
    for b in &bridges {
        b.open.store(true, Ordering::Release);
    }
    wait(observer, |s| {
        healthy(s) && s["last"]["online"].as_array().unwrap().len() == 14
    });
    wait(&sites[3], healthy);
    println!("rejoin_ms={}", join.elapsed().as_millis());
    // Temporary helper data must go away even when no further assignment arrives.
    let clean = wait(observer, |s| healthy(s) && s["last"]["packed_bytes"] == 0);
    println!(
        "helper_packed={} after_rejoin_ms={}",
        clean["last"]["packed_bytes"],
        join.elapsed().as_millis()
    );
    for (i, w) in workers.iter_mut().enumerate() {
        if [0, 2, 15].contains(&i) {
            continue;
        }
        sites[i].ok(&["pause", "lab"]);
        assert!(w.0.wait().unwrap().success());
    }
    let mut recovered = vec![None; 10];
    let mut parity = 0;
    for (i, c) in sites.iter().enumerate().skip(3) {
        if i == 15 {
            continue;
        }
        let mut symbols = 0;
        for k in 0..5 {
            if !c
                .0
                .path()
                .join(format!("subscriptions/lab/pack{k}"))
                .exists()
            {
                continue;
            }
            let obj = &campaign["objects"][k];
            let pin = blake3::Hash::from_hex(obj[0].as_str().unwrap()).unwrap();
            let size = obj[1].as_u64().unwrap() as usize;
            let (j, t) = journal(c, k, *pin.as_bytes(), size);
            let mut bytes = vec![];
            for at in (0..size).step_by(G) {
                if let Ok(b) = j.read_group(t, at as u64) {
                    if k == 0 {
                        assert!(recovered[at / G].replace(b).is_none());
                        symbols += 1;
                    } else {
                        bytes.extend(b);
                    }
                }
            }
            if !bytes.is_empty() {
                assert_eq!(bytes.len(), size);
                assert_eq!(blake3::hash(&bytes), pin);
                assert_eq!(parity & (1 << k), 0);
                parity |= 1 << k;
                symbols += 1;
            }
        }
        assert_eq!(symbols, 1, "v{i:02}");
    }
    assert_eq!(parity, 30);
    let result: Vec<_> = recovered.into_iter().flat_map(Option::unwrap).collect();
    assert_eq!(result.len(), SIZE);
    assert_eq!(blake3::hash(&result).as_bytes(), &root);
}
