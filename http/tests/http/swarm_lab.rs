// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opt-in fault injection lab. Every participant runs in its own test process.
use super::*;
use kitsunebi_http::{
    portable::{
        Assembly, Exporter,
        exchange::relay::Preservation,
        recovery::{
            Lane,
            placement::{
                Archive, Goal,
                distributed::{Campaign, gossip::Gossip},
                maintenance::{Budget, Keeper},
            },
        },
    },
    selection::delivery::{Journal, Target},
};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const N: usize = 22;
const HELPER: usize = 20;
const GROUP: u64 = 16384;

const TEST: &str = "catalog::exchange::relay::swarm_lab::swarm_processes";
fn id(i: usize) -> String {
    format!("v{i:02}")
}
fn key_for(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[i as u8 + 1; 32])
}
fn open(base: &Path, archive: &Archive, k: usize) -> Assembly {
    let (root, size) = archive.objects()[k];
    let j = Journal::open_packed(&base.join(format!("pack{k}")), 1, [7; 32], 16).unwrap();
    let mut a = Assembly::resume(
        &base.join(format!("out{k}")),
        Target {
            root,
            size,
            scope: [4; 32],
            representation: 0,
        },
        j,
        |_, _| true,
    )
    .unwrap();
    a.retain_proofs(1024).unwrap();
    a
}

fn worker(i: usize) {
    let home = std::env::current_dir().unwrap();
    let objects: [([u8; 32], u64); 5] = serde_json::from_slice(&fs::read("pins").unwrap()).unwrap();
    let lanes: Vec<_> = (1..5)
        .map(|k| Lane {
            index: (k - 1) as u8,
            root: objects[k].0,
            size: objects[k].1,
        })
        .collect();
    let archive = Archive::new(objects[0].0, objects[0].1, &lanes).unwrap();
    let members: Vec<_> = (0..N)
        .map(|x| {
            archive
                .volunteer(&id(x), &id(x), if x < HELPER { 18000 } else { 250000 })
                .unwrap()
        })
        .collect();
    let mut site = Keeper::new(members[i].clone());
    for k in 0..5 {
        if home.join(format!("pack{k}")).exists() {
            site.attach(open(&home, &archive, k)).unwrap();
        }
    }
    let campaign = Campaign {
        round: 73,
        opens: 110,
        closes: 111,
        expires: 1000,
        goal: Goal {
            participants: 3,
            domains: 3,
        },
        keepers: members[..HELPER].to_vec(),
        helpers: members[HELPER..].to_vec(),
    };
    let c = Catalog::new(&home, &issuer(), "public", "demo").unwrap();
    let keys = (0..N)
        .map(|x| (id(x), key_for(x).verifying_key().to_bytes()))
        .collect();
    let signing = key_for(i);
    let route = |k: usize| Routing {
        id: id(i),
        peers: if i < HELPER {
            vec![id(HELPER), id(HELPER + 1)]
        } else {
            (0..HELPER).map(id).collect()
        },
        spool: home.join(format!("spool{k}")),
        cache_bytes: 0,
        lifetime: 80,
        hops: 1,
    };
    let routes: Vec<_> = (0..5).map(route).collect();
    let relay = |k: usize, now: i64| {
        let mut p = policy(&[]);
        p.now = now;
        p.max_age = 2000;
        Relay {
            catalog: &c,
            policy: p,
            routing: &routes[k],
            objects: &home,
            quota: 1000000,
            wanted: &[],
            priority: &[],
        }
    };
    fs::create_dir_all("state").unwrap();
    let gossip = Gossip::open(&campaign, &relay(0, 110), Path::new("state"), &keys, 100).unwrap();
    let mut work = None;
    for line in std::io::stdin().lock().lines() {
        let (cmd, now, path): (String, i64, String) = serde_json::from_str(&line.unwrap()).unwrap();
        let medium = Path::new(&path);
        let r = relay(0, now);
        let result = match cmd.as_str() {
            "announce" => json!(gossip.announce(&r, &site, &signing, || false).unwrap()),
            "sync" => json!(gossip.exchange(&r, medium, || false).unwrap().written_bytes),
            "plan" => {
                let w = gossip.lease(&r, || false).unwrap();
                let p = w.placement();
                let v = json!({"ok":p.observed.meets(campaign.goal),"lost":p.observed.participants.lost.len(),"projected":p.projected.meets(campaign.goal),"absent":w.absent().len(),"extra":p.additional_bytes,"helper":w.helper().map(|a|a.participant()),"digest":w.fingerprint()});
                work = Some(w);
                v
            }
            "meet" => {
                let w = work.as_ref().unwrap();
                let mut rx = 0;
                let mut wire = 0;
                let mut sent = 0;
                if let Some(a) = w.assignment(&id(i)) {
                    for k in 0..5 {
                        if a.object_bytes(k) == Some(0) {
                            continue;
                        }
                        if site.assembly(k).is_none() {
                            site.attach(open(&home, &archive, k)).unwrap();
                        }
                        let report = w
                            .meet(
                                &relay(k, now),
                                medium,
                                site.assembly_mut(k).unwrap(),
                                Preservation {
                                    replicas: 1,
                                    storage_bytes: 250000,
                                    download_bytes: 250000,
                                    upload_bytes: 250000,
                                },
                                || false,
                            )
                            .unwrap();
                        rx += report.received;
                        for out in report.outgoing.values() {
                            wire += out.file_bytes;
                            sent += out.payload;
                        }
                    }
                }
                json!([rx, wire, sent])
            }
            "repair" => {
                let p = work
                    .as_ref()
                    .unwrap()
                    .rebuild(
                        &r,
                        medium,
                        &mut site,
                        Budget {
                            stripes: 10,
                            write_bytes: 250000,
                        },
                        |_, k| Ok(open(&home, &archive, k)),
                        || false,
                    )
                    .unwrap();
                json!([p.pending_inputs, p.rebuilt_bytes])
            }
            "verify" => {
                open(&home, &archive, 0).publish(|_, _| true).unwrap();
                json!(blake3::hash(&fs::read("out0").unwrap()).to_string())
            }
            _ => panic!("unknown action"),
        };
        println!("LAB {result}");
        std::io::stdout().flush().unwrap();
    }
}

struct Peer {
    child: Child,
    answers: mpsc::Receiver<Value>,
}
impl Peer {
    fn start(i: usize, d: &TempDir) -> Self {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                TEST,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KN_LAB_WORKER", i.to_string())
            .current_dir(d.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, answers) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some((_, reply)) = line.split_once("LAB ") {
                    if tx.send(serde_json::from_str(reply).unwrap()).is_err() {
                        break;
                    }
                }
            }
        });
        Self { child, answers }
    }
    fn ask(&mut self, cmd: &str, now: i64, dir: &TempDir) -> Value {
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}",
            json!([cmd, now, dir.path()])
        )
        .unwrap();
        self.answers
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{cmd} pid={} {e}", self.child.id()))
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn disk(path: &Path) -> (u64, u64) {
    let m = fs::metadata(path).unwrap();
    if m.is_dir() {
        return fs::read_dir(path)
            .unwrap()
            .map(|e| disk(&e.unwrap().path()))
            .fold((0, 0), |(a, b), (x, y)| (a + x, b + y));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (m.len(), m.blocks() * 512)
    }
    #[cfg(not(unix))]
    {
        (m.len(), 0)
    }
}

#[test]
#[ignore = "spawns 22 local processes, run explicitly with --release"]
fn swarm_processes() {
    if let Ok(index) = std::env::var("KN_LAB_WORKER") {
        return worker(index.parse().unwrap());
    }
    let seed_id = std::env::var("KN_LAB_SEED")
        .map(|v| v.parse::<u64>().expect("KN_LAB_SEED must be a u64"))
        .unwrap_or(73);
    let mut seed_value = seed_id;
    let mut random = || {
        seed_value = seed_value.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed_value >> 32
    };
    let sites: Vec<_> = (0..N).map(|_| tempdir().unwrap()).collect();
    let root = {
        let origin = tempdir().unwrap();
        let data: Vec<_> = (0..10 * GROUP).map(|_| random() as u8).collect();
        let src = origin.path().join("input");
        fs::write(&src, &data).unwrap();
        let mut e = Exporter::open(&src, 1024, |_, _| true).unwrap();
        let (root, size) = e.identity();
        let lanes = e
            .write_recovery(origin.path(), 100000, |_, _| true)
            .unwrap();
        let archive = Archive::new(root, size, &lanes).unwrap();
        let mut files = vec![file("data", &data)];
        for lane in &lanes {
            let name = format!("{}.kne1", lane.index);
            files.push(file(&name, &fs::read(origin.path().join(&name)).unwrap()));
        }
        let manifest = release(files, vec![]);
        for (i, d) in sites.iter().enumerate() {
            seed(d, &manifest, 1);
            fs::write(
                d.path().join("pins"),
                serde_json::to_vec(archive.objects()).unwrap(),
            )
            .unwrap();
            if i >= 13 {
                continue;
            }
            let pack = tempdir().unwrap();
            let dst = pack.path().join("piece.knt");
            let k = i.saturating_sub(9);
            if k == 0 {
                e.write(&dst, i as u64 * GROUP..(i as u64 + 1) * GROUP, |_, _| true)
                    .unwrap();
            } else {
                let mut lane = Exporter::open(
                    &origin.path().join(format!("{}.kne1", k - 1)),
                    1024,
                    |_, _| true,
                )
                .unwrap();
                lane.write(&dst, 0..lane.identity().1, |_, _| true).unwrap();
            }
            let mut a = open(d.path(), &archive, k);
            a.scan(pack.path(), |_| true).unwrap();
            a.checkpoint().unwrap();
        }
        drop(e);
        origin.close().unwrap();
        blake3::Hash::from(root).to_string()
    };
    let mut peers: Vec<_> = sites
        .iter()
        .enumerate()
        .map(|(i, d)| Some(Peer::start(i, d)))
        .collect();
    let media = [tempdir().unwrap(), tempdir().unwrap()];
    let data = tempdir().unwrap();
    let mut gossip = 0;
    macro_rules! ask {
        ($i:expr,$cmd:expr,$time:expr,$d:expr) => {
            peers[$i].as_mut().unwrap().ask($cmd, $time, $d)
        };
    }
    macro_rules! sync {
        ($i:expr,$m:expr,$time:expr) => {
            gossip += ask!($i, "sync", $time, &media[$m]).as_u64().unwrap()
        };
    }
    for i in 0..13 {
        ask!(i, "announce", 110, &data);
        sync!(i, 0, 110);
    }
    sync!(0, 0, 111);
    assert_eq!(ask!(0, "plan", 111, &data)["ok"], true);
    let mut choices: Vec<usize> = (0..10).collect();
    for i in (1..choices.len()).rev() {
        choices.swap(i, random() as usize % (i + 1));
    }
    let down = &choices[..2];
    let corrupt = choices[2];
    let restart = choices[3];
    for &i in &choices[..4] {
        drop(peers[i].take());
    }
    let path = fs::read_dir(sites[corrupt].path().join("pack0"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.extension().is_some_and(|x| x == "knj1") && fs::metadata(p).unwrap().len() > GROUP
        })
        .unwrap();
    let mut bad = fs::read(&path).unwrap();
    bad[128] ^= 0x80;
    fs::write(&path, bad).unwrap();
    let active: Vec<_> = (0..N).filter(|i| !down.contains(i)).collect();
    let started = Instant::now();
    for i in [corrupt, restart] {
        peers[i] = Some(Peer::start(i, &sites[i]));
    }
    println!("initial_reports_bytes={gossip}");
    gossip = 0;
    for &i in &active {
        ask!(i, "announce", 220, &data);
        sync!(i, i % 2, 220);
    }
    for i in [HELPER, HELPER + 1] {
        sync!(i, i % 2, 221);
        let p = ask!(i, "plan", 221, &data);
        assert_eq!(p["lost"], 0, "{p}");
    }
    let partition = started.elapsed();
    // Only the bridge visits both carriers. The runner never reads the reports.
    for side in [0, 1, 0] {
        sync!(restart, side, 222);
    }
    let mut digest = Value::Null;
    for &i in &active {
        sync!(i, i % 2, 223);
        let p = ask!(i, "plan", 223, &data);
        assert_eq!(p["lost"], 1, "{p}");
        assert_eq!(p["absent"], 2);
        assert_eq!(p["projected"], true);
        assert_eq!(p["helper"], id(HELPER));
        if digest.is_null() {
            digest = p["digest"].clone();
        }
        assert_eq!(digest, p["digest"]);
    }
    let agreed = started.elapsed();
    let mut wire = 0;
    let mut payload = 0;
    let mut received = 0;
    let mut delivered_to = [0u64; N];
    let mut timings = Vec::new();
    macro_rules! visit {
        ($i:expr,$now:expr) => {{
            let at = Instant::now();
            let reply = ask!($i, "meet", $now, &data);
            timings.push(at.elapsed().as_micros());
            delivered_to[$i] += reply[0].as_u64().unwrap();
            received += reply[0].as_u64().unwrap();
            wire += reply[1].as_u64().unwrap();
            payload += reply[2].as_u64().unwrap();
        }};
    }
    for t in [224, 226] {
        for &i in &active {
            if i < HELPER {
                visit!(i, t);
            }
        }
        visit!(HELPER, t + 1);
    }
    let inputs = 7 * GROUP + 3 * 17008;
    assert_eq!(received, inputs);
    drop(peers[HELPER].take());
    peers[HELPER] = Some(Peer::start(HELPER, &sites[HELPER]));
    assert_eq!(ask!(HELPER, "plan", 228, &data)["digest"], digest);
    assert_eq!(ask!(HELPER, "repair", 228, &data), json!([0, 3 * GROUP]));
    assert_eq!(ask!(HELPER, "repair", 228, &data), json!([0, 0]));
    let recovered = started.elapsed();
    visit!(HELPER, 229);
    for &i in &active {
        if i < HELPER {
            visit!(i, 230);
        }
    }
    visit!(HELPER, 231);
    for &i in &active {
        if i < HELPER {
            visit!(i, 232);
        }
    }
    assert_eq!(received, inputs + 3 * GROUP);
    assert_eq!(delivered_to[HELPER], inputs);
    let newcomers: Vec<_> = (13..HELPER).filter(|&i| delivered_to[i] == GROUP).collect();
    assert_eq!(newcomers.len(), 3);
    println!("new_holders={newcomers:?}");
    assert_eq!(payload, received);
    assert!(disk(data.path()).0 >= wire);
    let delivered = started.elapsed();
    assert_eq!(ask!(HELPER, "verify", 233, &data), root);
    drop(peers[HELPER].take());
    drop(peers[HELPER + 1].take());
    for &i in &active {
        if i >= HELPER {
            continue;
        }
        ask!(i, "announce", 340, &data);
        sync!(i, i % 2, 340);
    }
    for side in [0, 1, 0] {
        sync!(restart, side, 341);
    }
    let audit = ask!(restart, "plan", 341, &data);
    assert_eq!(audit["ok"], true, "{audit}");
    assert_eq!(audit["lost"], 4);
    assert_eq!(audit["extra"], 0);
    assert_eq!(audit["absent"], 4);
    let elapsed = started.elapsed();
    timings.sort_unstable();
    let stats = |dirs: &[TempDir]| {
        dirs.iter()
            .map(|d| disk(d.path()))
            .fold((0, 0), |(a, b), (x, y)| (a + x, b + y))
    };
    println!(
        "seed={seed_id} down={down:?} corrupt={corrupt} restart={restart} participants={N} active={} hash={root}",
        active.len()
    );
    println!(
        "elapsed_ms split={} agreed={} rebuilt={} delivered={} audit={} meetings={} p50_us={} p95_us={}",
        partition.as_millis(),
        agreed.as_millis(),
        recovered.as_millis(),
        delivered.as_millis(),
        elapsed.as_millis(),
        timings.len(),
        timings[timings.len() / 2],
        timings[(timings.len() * 95).div_ceil(100) - 1]
    );
    println!(
        "bytes payload={payload} knx={wire} gossip_writes={gossip} duplicate_payload={} disk(logical,allocated) keepers={:?} helpers={:?} data={:?} reports={:?}",
        payload - inputs - 3 * GROUP,
        stats(&sites[..HELPER]),
        stats(&sites[HELPER..]),
        disk(data.path()),
        stats(&media)
    );
}
