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
