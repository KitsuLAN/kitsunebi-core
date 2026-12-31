// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in loopback fault drill. Only temporary profiles and child handles owned here.
use super::*;
use kitsunebi_http::{
    portable::Assembly,
    selection::delivery::{Journal, Target},
};
use std::{
    io::{self, Seek, SeekFrom, Write},
    net::{Shutdown, TcpStream},
    process::{Child, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

const G: usize = 16384;
const N: usize = 8 * G + 731;
const TTL: u64 = 16;
struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn run(c: &Client) -> Worker {
    Worker(
        Command::new(env!("CARGO_BIN_EXE_kn-home"))
            .arg(c.0.path())
            .args(["run", "lab"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn wait(c: &Client, check: impl Fn(&Value) -> bool) -> Value {
    wait_for(c, 90, check)
}

fn wait_for(c: &Client, seconds: u64, check: impl Fn(&Value) -> bool) -> Value {
    let start = Instant::now();
    loop {
        let v = c.status();
        if v["state"] == "running" && check(&v) {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(seconds),
            "timeout {v}"
        );
        thread::sleep(Duration::from_millis(250));
    }
}

// Forward opaque TLS connections only across the one link between stars.
// Disabling the link lets an already accepted session finish before the cut.
struct Bridge {
    open: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}
impl Bridge {
    fn start(listener: TcpListener, dest: std::net::SocketAddr) -> Self {
        listener.set_nonblocking(true).unwrap();
        let open = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let (pass, done) = (open.clone(), stop.clone());
        let task = thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let Ok((mut left, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                if !pass.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(mut right) = TcpStream::connect(dest) else {
                    continue;
                };
                for s in [&left, &right] {
                    // Accepted sockets can inherit O_NONBLOCK on BSD platforms.
                    s.set_nonblocking(false).unwrap();
                    s.set_nodelay(true).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                }
                let mut l = left.try_clone().unwrap();
                let mut r = right.try_clone().unwrap();
                thread::scope(|scope| {
                    scope.spawn(move || {
                        let _ = io::copy(&mut l, &mut r);
                        let _ = r.shutdown(Shutdown::Write);
                    });
                    let _ = io::copy(&mut right, &mut left);
                    let _ = left.shutdown(Shutdown::Write);
                });
            }
        });
        Self {
            open,
            stop,
            task: Some(task),
        }
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.task.take().unwrap().join();
    }
}

fn assembly(c: &Client, root: [u8; 32]) -> Assembly {
    let base = c.0.path().join("subscriptions/lab");
    let raw = fs::read(c.0.path().join("identity")).unwrap();
    let j = Journal::open_packed(
        &base.join("pack0"),
        75,
        raw[32..].try_into().unwrap(),
        N.div_ceil(G) as u64,
    )
    .unwrap();
    let t = Target {
        root,
        size: N as u64,
        scope: *blake3::hash(b"demo").as_bytes(),
        representation: 0,
    };
    Assembly::resume(&base.join("output0"), t, j, |_, _| true).unwrap()
}

fn damage(c: &Client, width: usize, slot: usize) {
    let path = fs::read_dir(c.0.path().join("subscriptions/lab/pack0"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(&format!(".{width}.knj1")))
        .unwrap();
    let off = slot * width + 64 + 17;
    let byte = fs::read(&path).unwrap()[off];
    let mut f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(off as u64)).unwrap();
    f.write_all(&[byte ^ 1]).unwrap();
    f.sync_all().unwrap();
}

#[test]
#[ignore = "10 local TLS workers, partition, crash and disk repair"]
fn home_resilience_ten_keepers() {
    let sites = [0; 10].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut data = vec![0; N];
    blake3::Hasher::new()
        .update(b"kn-home-drill-90")
        .finalize_xof()
        .fill(&mut data);
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, keys[..3].try_into().unwrap(), data.clone());
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["members"] = json!({});
    campaign["ttl"] = json!(TTL);
    campaign["expires"] = json!(campaign["opens"].as_u64().unwrap() + 1200);
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    for (i, key) in keys.iter().enumerate() {
        campaign["members"][format!("k{i}")] =
            json!({"key":key,"domain":format!("disk{i}"),"bytes":3*N,"helper":false});
        rights[key.as_str().unwrap()] = if i == 0 {
            json!(["manage", "publish", "store", "relay"])
        } else {
            json!(["publish", "store", "relay"])
        };
    }
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 10].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addrs = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let link = TcpListener::bind("127.0.0.1:0").unwrap();
    let bridge_addr = link.local_addr().unwrap();
    let local = dir.join("local.json");
    let acl = dir.join("rights");
    let delta = dir.join("delta");
    let record = dir.join("record");
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"handoff":{"from":"@quorum","to":"*","bytes":0}}).to_string(),
    )
    .unwrap();
    for (i, s) in sites.iter().enumerate() {
        let mut peers = json!({});
        match i {
            0 => {
                for (k, addr) in addrs.iter().enumerate().take(6).skip(1) {
                    peers[format!("k{k}")] = json!(addr);
                }
                peers["k6"] = json!(bridge_addr);
            }
            6 => {
                for k in [0, 7, 8, 9] {
                    peers[format!("k{k}")] = json!(addrs[k]);
                }
            }
            _ => {
                let k = if i < 6 { 0 } else { 6 };
                peers[format!("k{k}")] = json!(addrs[k]);
            }
        }
        let cfg = json!({"id":format!("k{i}"),"issuer":issuer(),"listen":addrs[i],"peers":peers,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":80,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        s.ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        s.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
    }
    let a = &sites[0];
    let b = &sites[1];
    let minority = &sites[6];
    let plan = a.ok(&[
        "sign-members",
        a.status()["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        record.to_str().unwrap(),
    ]);
    for site in &sites {
        site.ok(&["apply-rights", "lab", record.to_str().unwrap()]);
        site.ok(&["balance", "lab", plan["policy_head"].as_str().unwrap()]);
    }
    drop(sockets);
    let bridge = Bridge::start(link, addrs[6]);
    let start = Instant::now();
    let mut workers: Vec<_> = sites.iter().map(run).collect();
    wait(a, |s| {
        s["quorum"]["reports"] == 10 && s["quorum"]["owned"] == 1 && s["last"]["ready"] == true
    });
    println!("connected_ms={}", start.elapsed().as_millis());
    bridge.open.store(false, Ordering::Release);
    let split = Instant::now();
    let epoch = a.status()["quorum"]["end"].as_u64().unwrap();
    let majority = wait(a, |s| {
        s["quorum"]["end"].as_u64().unwrap_or(0) > epoch
            && s["quorum"]["reports"] == 6
            && s["quorum"]["owned"] == 1
    });
    let isolated = wait(minority, |s| {
        s["quorum"]["end"].as_u64().unwrap_or(0) > epoch
            && s["quorum"]["reports"] == 4
            && s["last"]["ready"] == true
    });
    assert_eq!(isolated["quorum"]["required"], 6);
    assert_eq!(isolated["quorum"]["owned"], 0);
    println!(
        "split_ms={} majority={} minority={}",
        split.elapsed().as_millis(),
        majority["quorum"],
        isolated["quorum"]
    );
    let next = dir.join("next");
    let update = a.ok(&[
        "sign-rights",
        plan["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        next.to_str().unwrap(),
    ]);
    a.ok(&["apply-rights", "lab", next.to_str().unwrap()]);
    wait(b, |s| s["revision"] == 2);
    assert_eq!(minority.status()["revision"], 1);
    let heal = Instant::now();
    bridge.open.store(true, Ordering::Release);
    for site in &sites {
        let state = wait(site, |s| {
            s["policy_head"] == update["policy_head"] && s["last"]["ready"] == true
        });
        assert_eq!(state["balancing"], false);
        assert_eq!(state["last"]["totals"]["released_bytes"], 0);
    }
    println!("converged_ms={}", heal.elapsed().as_millis());
    // Terminate only the eight child processes spawned by this test.
    let loss = Instant::now();
    for w in &mut workers[2..] {
        w.0.kill().unwrap();
    }
    for w in &mut workers[2..] {
        assert!(!w.0.wait().unwrap().success());
    }
    workers.truncate(2);
    // Expire even the last pre-crash heartbeat before testing two survivors.
    thread::sleep(Duration::from_secs(TTL + 1));
    wait(a, |s| {
        s["last"]["ready"] == true && s["last"]["online"] == json!(["k1"])
    });
    wait(b, |s| {
        s["last"]["ready"] == true && s["last"]["online"] == json!(["k0"])
    });
    println!("two_survivors_ms={}", loss.elapsed().as_millis());
    let last_loss = Instant::now();
    b.ok(&["pause", "lab"]);
    assert!(workers.pop().unwrap().0.wait().unwrap().success());
    wait(a, |s| {
        s["last"]["ready"] == false && s["last"]["online"] == json!([])
    });
    println!("loss_detected_ms={}", last_loss.elapsed().as_millis());
    damage(b, 16448, 1);
    damage(b, 1088, 0);
    let out = b.0.path().join("subscriptions/lab/output0");
    fs::write(&out, b"previous").unwrap();
    let broken = assembly(b, root);
    assert_eq!(broken.report().missing_bytes, G as u64 + 731);
    assert!(broken.publish(|_, _| true).is_err());
    assert_eq!(fs::read(&out).unwrap(), b"previous");
    let baseline = b.status();
    let base = baseline["last"]["totals"]["imported"].as_u64().unwrap();
    let repair = Instant::now();
    workers.push(run(b));
    wait(b, |s| {
        s["last"]["ready"] == true
            && s["last"]["totals"]["imported"].as_u64().unwrap() >= base + G as u64 + 731
    });
    wait(a, |s| s["last"]["ready"] == true);
    let elapsed = repair.elapsed().as_millis();
    let state = b.ok(&["pause", "lab"]);
    assert!(workers.pop().unwrap().0.wait().unwrap().success());
    let bytes = state["last"]["totals"]["imported"].as_u64().unwrap() - base;
    assert_eq!(bytes, G as u64 + 731);
    assembly(b, root).publish(|_, _| true).unwrap();
    assert_eq!(fs::read(out).unwrap(), data);
    let rx = state["last"]["totals"]["received"].as_u64().unwrap()
        - baseline["last"]["totals"]["received"].as_u64().unwrap();
    let tx = state["last"]["totals"]["sent"].as_u64().unwrap()
        - baseline["last"]["totals"]["sent"].as_u64().unwrap();
    println!("repair_ms={elapsed} imported={bytes} verified={N} rx={rx} tx={tx}");
    // Change the ACL while eight disks still have revision 2. Bring the
    // old processes' profiles back without installing the new record by hand.
    rights[keys[9].as_str().unwrap()] = json!(["store", "relay"]);
    fs::write(&acl, rights.to_string()).unwrap();
    let latest = dir.join("latest");
    let head = a.ok(&[
        "sign-rights",
        update["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        latest.to_str().unwrap(),
    ]);
    a.ok(&["apply-rights", "lab", latest.to_str().unwrap()]);
    for site in &sites[2..] {
        assert_eq!(site.status()["revision"], 2);
    }
    let restart = Instant::now();
    workers.extend(sites[1..].iter().map(run));
    for site in &sites {
        wait(site, |s| {
            s["revision"] == 3
                && s["policy_head"] == head["policy_head"]
                && s["last"]["ready"] == true
        });
    }
    let recovered = restart.elapsed().as_millis();
    assert!(
        !sites[9].status()["rights"]
            .as_array()
            .unwrap()
            .contains(&json!("publish"))
    );
    assert!(
        !sites[9]
            .exec(&["apply-rights", "lab", next.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(sites[9].status()["revision"], 3);
    for (site, worker) in sites.iter().zip(workers.iter_mut()) {
        site.ok(&["pause", "lab"]);
        assert!(worker.0.wait().unwrap().success());
        assembly(site, root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(site.0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
    println!("restart_ms={recovered} verified_copies={}", sites.len());
}

#[path = "resilience/network_repair.rs"]
mod network_repair;

#[test]
#[ignore = "requires IPv4 multicast on loopback"]
fn home_lan_repair() {
    let ids = ["a", "b", "c"];
    let sites = ids.map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|c| c.ok(&["init"])["public_key"].clone());
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let data: Vec<_> = (0..N).map(|i| (i % 251) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, &keys, data.clone());
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["ttl"] = json!(12);
    for id in ids {
        campaign["members"][id]["bytes"] = json!(3 * N);
        campaign["members"][id]["helper"] = json!(false);
    }
    fs::write(path, campaign.to_string()).unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let group = format!("239.255.42.92:{}", udp.local_addr().unwrap().port());
    drop(udp);
    let local = dir.join("local.json");
    for (i, c) in sites.iter().enumerate() {
        let others: Vec<_> = ids.into_iter().filter(|id| *id != ids[i]).collect();
        let mut cfg = json!({"id":ids[i],"issuer":issuer(),"listen":"127.0.0.1:0","peers":{},"lan_group":group,"lan_peers":others,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":80,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":false});
        let args = [
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ];
        fs::write(&local, cfg.to_string()).unwrap();
        assert!(!c.exec(&args).status.success());
        cfg["tls_required"] = json!(true);
        fs::write(&local, cfg.to_string()).unwrap();
        c.ok(&args);
        if i < 2 {
            c.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
        }
    }
    origin.close().unwrap();
    let mut primary = run(&sites[0]);
    let mut survivor = run(&sites[1]);
    let ready = |s: &Value| s["last"]["ready"] == true;
    wait_for(&sites[1], 45, ready);
    primary.0.kill().unwrap();
    primary.0.wait().unwrap();
    let loss = Instant::now();
    wait_for(&sites[1], 40, |s| {
        !ready(s) && s["last"]["online"] == json!([])
    });
    println!("loss_ms={}", loss.elapsed().as_millis());
    let repair = Instant::now();
    let start_spare = || {
        use std::io::BufRead;
        let mut w = Worker(
            Command::new(env!("CARGO_BIN_EXE_kn-home"))
                .arg(sites[2].0.path())
                .args(["run", "lab"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let hello = io::BufReader::new(w.0.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap();
        let addr = serde_json::from_str::<Value>(&hello).unwrap()["listen"].clone();
        assert!(addr.is_string());
        (w, addr)
    };
    let (mut spare, old) = start_spare();
    wait_for(&sites[2], 60, |s| {
        ready(s) && s["last"]["totals"]["imported"] == N
    });
    wait_for(&sites[1], 30, |s| {
        ready(s) && s["last"]["online"] == json!(["c"])
    });
    println!("repair_ms={} imported={N}", repair.elapsed().as_millis());
    sites[2].ok(&["pause", "lab"]);
    assert!(spare.0.wait().unwrap().success());
    damage(&sites[2], 16448, 1);
    assert_eq!(assembly(&sites[2], root).report().missing_bytes, G as u64);
    wait_for(&sites[1], 40, |s| {
        !ready(s) && s["last"]["online"] == json!([])
    });
    let restart = Instant::now();
    let (mut spare, new) = start_spare();
    assert_ne!(old, new);
    wait_for(&sites[2], 60, |s| {
        ready(s) && s["last"]["totals"]["imported"] == N + G
    });
    wait_for(&sites[1], 30, |s| {
        ready(s) && s["last"]["online"] == json!(["c"])
    });
    println!(
        "new_port_repair_ms={} imported={G}",
        restart.elapsed().as_millis()
    );
    for (site, w) in [(&sites[1], &mut survivor), (&sites[2], &mut spare)] {
        site.ok(&["pause", "lab"]);
        assert!(w.0.wait().unwrap().success());
        assembly(site, root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(site.0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
}

#[test]
#[ignore = "four isolated TLS workers and a switchable cross-site link"]
fn home_rejoin() {
    let sites = [0; 4].map(|_| Client(tempdir().unwrap()));
    let [a, b, c, d] = &sites;
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let data: Vec<_> = (0..N).map(|i| (i % 251) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, keys[..3].try_into().unwrap(), data.clone());
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    let ids = ["a", "b", "c", "d"];
    for (i, key) in keys[..3].iter().enumerate() {
        campaign["members"][ids[i]]["bytes"] = json!(3 * N);
        campaign["members"][ids[i]]["helper"] = json!(false);
        rights[key.as_str().unwrap()] = match i {
            0 => json!(["relay", "publish"]),
            1 => json!(["relay", "store", "publish"]),
            _ => json!(["relay", "store", "publish", "manage"]),
        };
    }
    campaign["ttl"] = json!(12);
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 4].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|l| l.local_addr().unwrap());
    let gate = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = gate.local_addr().unwrap();
    let bridge = Bridge::start(gate, addr[2]);
    bridge.open.store(false, Ordering::Release);
    let local = dir.join("local.json");
    let config = |i: usize, peers: Value| {
        let cfg = json!({"id":ids[i],"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":120,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
    };
    for (i, peers) in [
        json!({"b":addr[1]}),
        json!({"a":addr[0],"c":endpoint}),
        json!({"b":addr[1]}),
    ]
    .into_iter()
    .enumerate()
    {
        config(i, peers);
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
    }
    for (site, slot) in [(b, 1), (c, 3)] {
        site.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
        damage(site, 16448, slot);
        assert_eq!(assembly(site, root).report().missing_bytes, G as u64);
    }
    // West receives new publisher contacts. East changes the signed roster.
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(dir.join("contacts.json")).unwrap()).unwrap();
    envelope["sources"] = json!(contacts(2, &["https://second.example.org"]));
    let update = dir.join("updated");
    fs::write(&update, envelope.to_string()).unwrap();
    assert!(
        a.exec(&["contacts", "lab", update.to_str().unwrap()])
            .status
            .success()
    );
    rights[keys[0].as_str().unwrap()] = json!(["relay"]);
    rights[keys[3].as_str().unwrap()] = json!(["relay"]);
    let (acl, delta, record) = (dir.join("rights"), dir.join("change"), dir.join("signed"));
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"add":{"d":{"key":keys[3],"domain":"d","helper":false,"bytes":3*N,"via":["c"]}}})
            .to_string(),
    )
    .unwrap();
    let change = c.ok(&[
        "sign-members",
        c.status()["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        record.to_str().unwrap(),
    ]);
    c.ok(&["apply-rights", "lab", record.to_str().unwrap()]);
    let export = dir.join("east");
    c.ok(&["export-members", "lab", export.to_str().unwrap()]);
    config(3, json!({"c":addr[2]}));
    d.ok(&[
        "subscribe",
        "lab",
        export.to_str().unwrap(),
        local.to_str().unwrap(),
        change["policy_head"].as_str().unwrap(),
    ]);
    origin.close().unwrap();
    drop(sockets);
    let mut workers = sites.each_ref().map(run);
    wait_for(b, 25, |s| {
        s["sources_seq"] == 2 && s["last"]["online"] == json!(["a"])
    });
    wait_for(c, 25, |s| s["last"]["online"] == json!(["d"]));
    for (i, site) in sites.iter().enumerate() {
        let state = site.status();
        assert_eq!(state["revision"], usize::from(i >= 2));
        assert_eq!(state["sources_seq"], if i < 2 { 2 } else { 1 });
        assert_eq!(state["last"]["ready"], false);
        assert_eq!(state["last"]["totals"]["imported"], 0);
    }
    let start = Instant::now();
    bridge.open.store(true, Ordering::Release);
    for site in &sites {
        wait_for(site, 40, |s| {
            s["policy_head"] == change["policy_head"] && s["sources_seq"] == 2
        });
    }
    println!("metadata_ms={}", start.elapsed().as_millis());
    for site in &sites {
        let s = wait_for(site, 50, |s| s["last"]["ready"] == true);
        assert_eq!(s["release_seq"], 1);
        assert_eq!(s["last"]["totals"]["released_bytes"], 0);
    }
    println!("ready_ms={}", start.elapsed().as_millis());
    assert_eq!(a.status()["rights"], json!(["relay"]));
    for site in [b, c] {
        assert_eq!(site.status()["last"]["totals"]["imported"], G);
    }
    // A second signed decision admits the new relay as a permanent keeper.
    // The local source still has to consent separately to release its copy.
    let control = tempdir().unwrap();
    let acl = control.path().join("acl");
    let delta = control.path().join("change");
    let record = control.path().join("signed");
    rights[keys[3].as_str().unwrap()] = json!(["store", "relay"]);
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"handoff":{"from":"c","to":"d","bytes":0}}).to_string(),
    )
    .unwrap();
    let head = change["policy_head"].as_str().unwrap();
    let approved = c.ok(&[
        "sign-members",
        head,
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        record.to_str().unwrap(),
    ]);
    c.ok(&["apply-rights", "lab", record.to_str().unwrap()]);
    wait_for(d, 30, |s| s["revision"] == 2);
    assert!(!c.exec(&["drain", "lab", head]).status.success());
    assert_eq!(c.status()["last"]["totals"]["released_bytes"], 0);
    let transfer = Instant::now();
    c.ok(&["drain", "lab", approved["policy_head"].as_str().unwrap()]);
    wait_for(c, 60, |s| {
        s["last"]["packed_bytes"] == 0 && s["last"]["totals"]["released_bytes"] == 8 * 16448 + 1088
    });
    for site in &sites {
        wait_for(site, 40, |s| {
            s["revision"] == 2 && s["last"]["ready"] == true
        });
    }
    println!(
        "handoff_ms={} handoff_bytes={}",
        transfer.elapsed().as_millis(),
        d.status()["last"]["totals"]["handoff_bytes"]
    );
    for (site, w) in sites.iter().zip(workers.iter_mut()) {
        site.ok(&["pause", "lab"]);
        assert!(w.0.wait().unwrap().success());
    }
    for site in [b, d] {
        assembly(site, root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(site.0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
}

#[test]
#[ignore = "uses a short real-time campaign and two loopback TLS workers"]
fn home_expired_renewal() {
    let sites = [0; 3].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let data: Vec<_> = (0..N).map(|i| (i % 251) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, &keys, data.clone());
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    for (i, id) in ["a", "b"].iter().enumerate() {
        campaign["members"][*id]["bytes"] = json!(3 * N);
        rights[keys[i].as_str().unwrap()] = json!(["publish", "relay", "store"]);
    }
    rights[keys[2].as_str().unwrap()] = json!(["manage", "relay", "repair"]);
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let expires = now() + 8;
    campaign["expires"] = json!(expires);
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addrs = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = dir.join("local.json");
    for (i, id) in ["a", "b"].iter().enumerate() {
        let mut peers = json!({});
        peers[["b", "a"][i]] = json!(addrs[1 - i]);
        let cfg = json!({"id":id,"issuer":issuer(),"listen":addrs[i],"peers":peers,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":80,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        sites[i].ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
    }
    damage(&sites[1], 16448, 1);
    let control = tempdir().unwrap();
    let acl = control.path().join("rights");
    let record = control.path().join("renewal");
    fs::write(&acl, rights.to_string()).unwrap();
    let before = sites[0].status();
    let old = before["policy_head"].as_str().unwrap();
    let signed = sites[2].ok(&[
        "sign-renewal",
        old,
        acl.to_str().unwrap(),
        &expires.to_string(),
        &(expires + 86400).to_string(),
        record.to_str().unwrap(),
    ]);
    let head = signed["policy_head"].as_str().unwrap();
    let file = record.to_str().unwrap();
    let renew = ["renew", "lab", head, file];
    assert!(
        !sites[0]
            .exec(&["apply-rights", "lab", file])
            .status
            .success()
    );
    assert!(!sites[0].exec(&renew).status.success());
    origin.close().unwrap();
    while now() < expires {
        thread::sleep(Duration::from_millis(100));
    }
    for site in &sites[..2] {
        assert_eq!(site.status()["term_active"], false);
        assert!(!site.exec(&["renew", "lab", old, file]).status.success());
        assert_eq!(site.ok(&renew)["revision"], 1);
        assert_eq!(site.status()["term_active"], true);
        assert!(!site.exec(&renew).status.success());
    }
    drop(sockets);
    let mut workers: Vec<_> = sites[..2].iter().map(run).collect();
    for site in &sites[..2] {
        wait_for(site, 45, |s| s["last"]["ready"] == true);
    }
    for (i, w) in workers.iter_mut().enumerate() {
        let last = sites[i].ok(&["pause", "lab"]);
        assert!(w.0.wait().unwrap().success());
        assert_eq!(last["last"]["totals"]["imported"], i * G);
        assembly(&sites[i], root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(sites[i].0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
}

#[test]
fn community_archive_survives_founder_and_live_disk_damage() {
    archive_drill(false)
}

#[test]
fn community_archive_autonomous_after_contact_expiry() {
    archive_drill(true)
}

fn archive_drill(autonomous: bool) {
    // The founder and trustees hold no object data. The two workers have
    // different disks. Only authorized public bytes can enter this archive.
    let [a, b, founder, m1, m2, m3] = [0; 6].map(|_| Client(tempdir().unwrap()));
    let [ka, kb, k0, k1, k2, k3] = [&a, &b, &founder, &m1, &m2, &m3]
        .map(|s| s.ok(&["init"])["public_key"].as_str().unwrap().to_string());
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let data: Vec<_> = (0..N).map(|i| (i % 251) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, &[json!(ka), json!(kb), json!(k0)], data.clone());
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["members"].as_object_mut().unwrap().remove("c");
    campaign["community_archive"] = json!(true);
    campaign["ttl"] = json!(8);
    campaign["expires"] = json!(campaign["opens"].as_u64().unwrap() + 5 * 365 * 86400);
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    for key in [&k0, &k1, &k2] {
        rights[key] = json!(["manage"]);
    }
    for (id, key) in [("a", &ka), ("b", &kb)] {
        campaign["members"][id]["bytes"] = json!(3 * N);
        rights[key] = json!(["publish", "relay", "store"]);
    }
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let permit = if autonomous {
        let publisher = Client(tempdir().unwrap());
        publisher.ok(&["init"]);
        // Only this synthetic fixture uses the deterministic release signer.
        fs::write(publisher.0.path().join("identity"), [56u8; 64]).unwrap();
        let root = fs::read_dir(dir.join("objects"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name();
        Some(
            publisher.ok(&[
                "sign-archive-permit",
                "demo",
                "1",
                root.to_str().unwrap(),
                "4102444800",
            ])["archive_permit"]
                .clone(),
        )
    } else {
        None
    };
    let cfg = dir.join("local.json");
    for (i, (site, id)) in [(&a, "a"), (&b, "b")].into_iter().enumerate() {
        let mut peers = json!({});
        peers[["b", "a"][i]] = json!(addr[1 - i]);
        let mut local = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":80,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        let args = [
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            cfg.to_str().unwrap(),
        ];
        fs::write(&cfg, local.to_string()).unwrap();
        assert!(!site.exec(&args).status.success());
        local["community_archive"] = json!(true);
        if let Some(token) = &permit {
            local["max_age"] = json!(86400);
            fs::write(&cfg, local.to_string()).unwrap();
            assert!(!site.exec(&args).status.success());
            local["archive_permit"] = token.clone();
        }
        fs::write(&cfg, local.to_string()).unwrap();
        assert_eq!(site.ok(&args)["archive"]["required"], 2);
        if autonomous {
            assert_eq!(site.status()["preservation"]["using_permit"], true);
        }
        site.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
    }
    origin.close().unwrap();
    drop(founder);
    let controls = tempdir().unwrap();
    let file = |name: &str| controls.path().join(name).to_str().unwrap().to_owned();
    let head = a.status()["policy_head"].as_str().unwrap().to_string();
    rights.as_object_mut().unwrap().remove(&k0);
    rights[&k3] = json!(["manage"]);
    fs::write(file("acl"), rights.to_string()).unwrap();
    for (i, voter) in [&m1, &m2, &m3].iter().enumerate() {
        voter.ok(&["sign-rights", &head, &file("acl"), &file(&i.to_string())]);
    }
    let apply = |name: &str| {
        a.exec(&["apply-rights", "lab", &file(name)])
            .status
            .success()
    };
    let combine = |out: &str, x: &str, y: &str| {
        m1.exec(&["archive-assemble", &file(out), &file(x), &file(y)])
            .status
            .success()
    };
    assert!(!apply("0"));
    assert!(!combine("dupe", "0", "0"));
    assert!(combine("rogue", "0", "2"));
    assert!(!apply("rogue"));
    assert_eq!(a.status()["revision"], 0);
    assert!(combine("rotation", "0", "1"));
    assert!(combine("other_order", "1", "0"));
    assert_eq!(
        fs::read(file("rotation")).unwrap(),
        fs::read(file("other_order")).unwrap()
    );
    assert!(apply("rotation"));
    assert!(!apply("rotation"));
    drop(sockets);
    let start = Instant::now();
    let mut workers = [run(&a), run(&b)];
    let ready = |s: &Value| s["revision"] == 1 && s["last"]["ready"] == true;
    let before = wait(&b, ready);
    assert!(
        before["archive"]["council"]
            .as_array()
            .unwrap()
            .contains(&json!(k3))
    );
    assert!(
        !before["archive"]["council"]
            .as_array()
            .unwrap()
            .contains(&json!(k0))
    );
    wait(&a, ready);
    println!("rotation_ms={}", start.elapsed().as_millis());
    let repair = Instant::now();
    damage(&b, 16448, 1);
    let done = wait_for(&b, 60, |s| {
        ready(s)
            && s["last"]["totals"]["archive_bad_bytes"] == G
            && s["last"]["totals"]["imported"] == G
    });
    assert_eq!(done["last"]["pid"], before["last"]["pid"]);
    println!(
        "repair_ms={} imported={G} scans={}",
        repair.elapsed().as_millis(),
        done["last"]["totals"]["archive_scans"]
    );
    for (site, w) in [&a, &b].iter().zip(workers.iter_mut()) {
        site.ok(&["pause", "lab"]);
        assert!(w.0.wait().unwrap().success());
        assembly(site, root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(site.0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
    if autonomous {
        fs::write(
            file("withdrawn"),
            package(&pointer(2, None), &contacts(2, &["https://example.org"])),
        )
        .unwrap();
        let result = a.exec(&["contacts", "lab", &file("withdrawn")]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("withdrawn"));
        assert_eq!(a.status()["policy_unavailable"], true);
        assert!(!a.exec(&["start", "lab"]).status.success());
    }
}

// Negative control: six intact copies suffice locally, but the campaign
// requires all 18 survivors before reporting global readiness.
#[test]
#[ignore = "24 local TLS workers with fault injection, or 50/100 for convergence"]
fn home_blackout() {
    let count = std::env::var("KN_BLACKOUT_NODES").map_or(24, |v| v.parse::<usize>().unwrap());
    assert!(matches!(count, 24 | 50 | 100));
    let width = if count == 24 { 8 } else { 10 };
    let hubs = count / width;
    println!("nodes={count}");
    let lifetime = std::env::var("KN_BLACKOUT_TTL").map_or(
        match count {
            24 => 36,
            50 => 120,
            _ => 300,
        },
        |v| v.parse::<u64>().unwrap(),
    );
    assert!((8..=600).contains(&lifetime));
    println!("ttl_seconds={lifetime}");
    let sites = (0..count)
        .map(|_| Client(tempdir().unwrap()))
        .collect::<Vec<_>>();
    let keys = sites
        .iter()
        .map(|s| s.ok(&["init"])["public_key"].clone())
        .collect::<Vec<_>>();
    let origin = tempdir().unwrap();
    let dir = origin.path();
    let mut data = vec![0; N];
    blake3::Hasher::new()
        .update(b"kn-home-blackout-1")
        .finalize_xof()
        .fill(&mut data);
    let root = *blake3::hash(&data).as_bytes();
    data_fixture(dir, keys[..3].try_into().unwrap(), data.clone());
    let manifest = fs::read_dir(dir.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name();
    // A real loopback HTTP catalog bootstraps the bundle. Keep the listener
    // alive until the cut. Only numeric peer addresses are usable afterwards.
    let doc = fs::read_to_string(dir.join("objects").join(&manifest)).unwrap();
    let (url, requests) = server(vec![
        (
            200,
            json!({"pointers":[pointer(1,Some(&doc))]})
                .to_string()
                .into_bytes(),
        ),
        (
            200,
            json!({"sources":[contacts(1,&["https://archive.invalid"])]})
                .to_string()
                .into_bytes(),
        ),
        (503, vec![]),
    ]);
    let catalog_dir = tempdir().unwrap();
    let bootstrap = catalog(&catalog_dir);
    bootstrap
        .refresh(&kitsunebi_http::Client::new(&url).unwrap())
        .unwrap();
    fs::write(dir.join("contacts.json"), bootstrap.export().unwrap()).unwrap();
    drop(bootstrap);
    catalog_dir.close().unwrap();
    let publisher = Client(tempdir().unwrap());
    publisher.ok(&["init"]);
    fs::write(publisher.0.path().join("identity"), [56u8; 64]).unwrap();
    let permit = publisher.ok(&[
        "sign-archive-permit",
        "demo",
        "1",
        manifest.to_str().unwrap(),
        "4102444800",
    ]);
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["members"] = json!({});
    campaign["ttl"] = json!(lifetime);
    campaign["community_archive"] = json!(true);
    campaign["expires"] = json!(campaign["opens"].as_u64().unwrap() + 3600);
    campaign["participants"] = json!(if count == 24 { 17 } else { count - 1 });
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    let id = |i: usize| format!("k{i:02}");
    for (i, key) in keys.iter().enumerate() {
        campaign["members"][id(i)] =
            json!({"key":key,"domain":format!("disk{i}"),"bytes":3*N,"helper":false});
        rights[key.as_str().unwrap()] = if i % width == 0 {
            json!(["manage", "publish", "store", "relay"])
        } else {
            json!(["publish", "store", "relay"])
        };
    }
    campaign["permissions"] = rights;
    fs::write(path, campaign.to_string()).unwrap();
    let sockets = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect::<Vec<_>>();
    let addrs = sockets
        .iter()
        .map(|s| s.local_addr().unwrap())
        .collect::<Vec<_>>();
    // Lower IDs initiate. Each of the three inter-island edges has a gate.
    let gates = (0..hubs)
        .filter(|_| count == 24)
        .flat_map(|i| (i + 1..hubs).map(move |j| (i * width, j * width)))
        .map(|(from, to)| {
            let gate = TcpListener::bind("127.0.0.1:0").unwrap();
            (
                from,
                to,
                gate.local_addr().unwrap(),
                Bridge::start(gate, addrs[to]),
            )
        })
        .collect::<Vec<_>>();
    let local = dir.join("local.json");
    for (i, site) in sites.iter().enumerate() {
        let mut peers = json!({});
        if i % width == 0 {
            for (k, addr) in addrs.iter().enumerate().take(i + width).skip(i + 1) {
                peers[id(k)] = json!(addr);
            }
            // Scale-only trials do not need cut switches. Use the same
            // complete graph of hubs without proxy threads or proxy timeouts.
            if count > 24 {
                for k in (0..count).step_by(width).filter(|&k| k != i) {
                    peers[id(k)] = json!(addrs[k]);
                }
            }
            for &(from, to, addr, _) in &gates {
                if i == from {
                    peers[id(to)] = json!(addr);
                }
                if i == to {
                    peers[id(from)] = json!(addrs[from]);
                }
            }
        } else {
            peers[id(i / width * width)] = json!(addrs[i / width * width]);
        }
        let cfg = json!({"id":id(i),"issuer":issuer(),"listen":addrs[i],"peers":peers,"storage_bytes":3*N,"staging_bytes":33554432,"bytes_per_second":8000000,"active_percent":100,"interval_ms":120,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":86400,"tls_required":true,"community_archive":true,"archive_permit":permit["archive_permit"]});
        fs::write(&local, cfg.to_string()).unwrap();
        let state = site.ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        assert_eq!(state["preservation"]["using_permit"], true);
        site.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
    }
    drop(sockets);
    let mut sites = sites.into_iter().map(Some).collect::<Vec<_>>();
    // On a failed barrier drop workers before profiles.
    let mut workers = sites
        .iter()
        .map(|s| run(s.as_ref().unwrap()))
        .collect::<Vec<_>>();
    let profiles: Vec<_> = sites
        .iter()
        .map(|s| s.as_ref().unwrap().0.path().to_owned())
        .collect();
    let snapshot = |i: usize| -> Value {
        serde_json::from_slice(
            &fs::read(profiles[i].join("subscriptions/lab/status.json")).unwrap(),
        )
        .unwrap()
    };
    let barrier = |phase: &str, ids: &[usize], condition: &dyn Fn(usize, &Value) -> bool| {
        let start = Instant::now();
        let mut first = vec![None; count];
        let mut last = 0;
        loop {
            let pending: Vec<_> = ids
                .iter()
                .copied()
                .filter(|&i| {
                    let ok = condition(i, &snapshot(i));
                    if ok {
                        first[i].get_or_insert(start.elapsed().as_millis());
                    }
                    !ok
                })
                .collect();
            if pending.is_empty() {
                let mut times: Vec<_> = first.into_iter().flatten().collect();
                times.sort_unstable();
                let mut counters = std::collections::BTreeMap::new();
                for &i in ids {
                    let s = snapshot(i);
                    for key in [
                        "inventory_offers",
                        "inventory_known",
                        "inventory_bytes",
                        "reports",
                        "inventory_age_secs",
                        "sent",
                    ] {
                        *counters.entry(key).or_insert(0u64) += s["totals"][key].as_u64().unwrap();
                    }
                }
                println!(
                    "{phase}_ms={} first_p50_ms={} first_p95_ms={} cumulative={counters:?}",
                    start.elapsed().as_millis(),
                    times[(times.len() * 50).div_ceil(100) - 1],
                    times[(times.len() * 95).div_ceil(100) - 1]
                );
                break;
            }
            if start.elapsed().as_secs() >= last + 10 {
                println!(
                    "{phase} pending={pending:?} sample={}",
                    snapshot(pending[0])
                );
                last += 10;
            }
            assert!(
                start.elapsed() < Duration::from_secs(lifetime.max(120)),
                "{phase}: {pending:?}"
            );
            thread::sleep(Duration::from_millis(250));
        }
    };
    barrier("connected", &(0..count).collect::<Vec<_>>(), &|i, s| {
        s["ready"] == true
            && s["online"].as_array().unwrap().len()
                == if i % width == 0 { width + hubs - 2 } else { 1 }
    });
    let central = url.strip_prefix("http://").unwrap();
    TcpStream::connect(central)
        .unwrap()
        .write_all(b"STOP\r\n\r\n")
        .unwrap();
    assert_eq!(requests.join().unwrap().len(), 2);
    assert!(TcpStream::connect(central).is_err());
    drop(publisher);
    origin.close().unwrap();
    if count > 24 {
        for path in &profiles {
            let base = path.join("subscriptions/lab");
            let mut mode = tempfile::NamedTempFile::new_in(&base).unwrap();
            mode.write_all(b"paused").unwrap();
            mode.persist(base.join("mode")).unwrap();
        }
        for (i, w) in workers.iter_mut().enumerate() {
            let c = sites[i].as_ref().unwrap();
            assert!(w.0.wait().unwrap().success());
            assembly(c, root).publish(|_, _| true).unwrap();
            assert_eq!(
                fs::read(profiles[i].join("subscriptions/lab/output0")).unwrap(),
                data
            );
        }
        println!("verified={count}");
        return;
    }
    let live: Vec<_> = (0..count).filter(|i| i % 8 < 6).collect();
    for (_, _, _, bridge) in &gates {
        bridge.open.store(false, Ordering::Release);
    }
    for (i, w) in workers.iter_mut().enumerate() {
        if !live.contains(&i) {
            w.0.kill().unwrap();
            w.0.wait().unwrap();
            drop(sites[i].take());
            assert!(!profiles[i].exists());
        }
    }
    let site = |i: usize| sites[i].as_ref().unwrap();
    // Drain in-flight sessions and expire all pre-cut inventories before damage.
    thread::sleep(Duration::from_secs(lifetime + 2));
    barrier("partition", &live, &|i, s| {
        s["ready"] == false
            && s["online"].as_array().unwrap().len() == if i % width == 0 { 5 } else { 1 }
    });
    for &i in &live {
        assert_eq!(snapshot(i)["totals"]["imported"], 0);
        if i == 1 || i >= 8 {
            damage(site(i), G + 64, [2, 3, 5][i / 8]);
        }
    }
    barrier("islands", &live, &|i, s| {
        let bad = if i == 1 || i >= 8 { G } else { 0 };
        s["totals"]["archive_bad_bytes"] == bad
            && s["totals"]["imported"] == if i == 1 { G } else { 0 }
            && s["ready"] == false
    });
    for (_, _, _, bridge) in &gates {
        bridge.open.store(true, Ordering::Release);
    }
    barrier("rejoin", &live, &|i, s| {
        s["ready"] == true && s["totals"]["imported"] == if i == 1 || i >= 8 { G } else { 0 }
    });
    let mut imported = 0;
    for &i in &live {
        let stopped = site(i).ok(&["pause", "lab"]);
        assert!(workers[i].0.wait().unwrap().success());
        assert_eq!(stopped["preservation"]["using_permit"], true);
        assert_eq!(stopped["last"]["totals"]["released_bytes"], 0);
        imported += stopped["last"]["totals"]["imported"].as_u64().unwrap();
        assembly(site(i), root).publish(|_, _| true).unwrap();
        assert_eq!(
            fs::read(site(i).0.path().join("subscriptions/lab/output0")).unwrap(),
            data
        );
    }
    assert_eq!(imported, 13 * G as u64);
    println!("verified={} imported={imported}", live.len());
}
