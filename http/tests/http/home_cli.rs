// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::portable::Exporter;
use std::{
    net::TcpListener,
    process::{Command, Output},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Client(tempfile::TempDir);
impl Client {
    fn exec(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kn-home"))
            .arg(self.0.path())
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Value {
        let r = self.exec(args);
        assert!(
            r.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&r.stderr)
        );
        serde_json::from_slice(&r.stdout).unwrap()
    }
    fn status(&self) -> Value {
        self.ok(&["status", "lab"])
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        if self.0.path().join("subscriptions/books/count").is_file() {
            let _ = self.exec(&["pause", "books"]);
        }
        let _ = Command::new(env!("CARGO_BIN_EXE_kn-home"))
            .arg(self.0.path())
            .args(["pause", "lab"])
            .output();
    }
}

#[test]
fn home_cli_three_process_repair_pause_and_leave() {
    run_home(false, false)
}
#[test]
fn home_cli_tls_repair_pause_and_leave() {
    run_home(true, false)
}
#[test]
#[ignore = "requires IPv4 multicast on loopback"]
fn home_lan_helper() {
    run_home(true, true)
}
fn run_home(tls: bool, discover: bool) {
    let ids = ["a", "b", "c"];
    let sites = ids.map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    assert_ne!(keys[0], keys[1]);
    assert!(!sites[0].exec(&["init"]).status.success());
    assert_eq!(sites[0].ok(&["identity"])["public_key"], keys[0]);
    let listeners = ids.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let group = discover.then(|| {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        format!("239.255.42.93:{}", udp.local_addr().unwrap().port())
    });
    let addr = listeners.each_ref().map(|l| l.local_addr().unwrap());
    let bundle = tempdir().unwrap();
    let dir = bundle.path();
    fixture(dir, &keys, 42);
    let input = dir.join("input");
    let data = vec![42u8; 731];
    let local = dir.join("local.json");
    for (i, site) in sites.iter().enumerate() {
        let peers = if i == 2 {
            json!({"a":addr[0],"b":addr[1]})
        } else {
            json!({"c":addr[2]})
        };
        let mut policy = json!({"id":ids[i],"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":1,"staging_bytes":8388608,"bytes_per_second":500000,"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64});
        if let Some(group) = &group {
            policy["lan_group"] = json!(group);
            policy["lan_peers"] = json!(peers.as_object().unwrap().keys().collect::<Vec<_>>());
            policy["peers"] = json!({});
            policy["listen"] = json!("127.0.0.1:0");
        }
        if tls {
            policy["tls_required"] = json!(true);
        }
        let args = [
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ];
        fs::write(&local, policy.to_string()).unwrap();
        assert!(!site.exec(&args).status.success());
        policy["storage_bytes"] = json!(20000);
        fs::write(&local, policy.to_string()).unwrap();
        assert_eq!(site.ok(&args)["state"], "paused");
        assert!(!site.exec(&args).status.success());
        assert!(
            !site
                .exec(&["subscribe", "alias", args[2], args[3]])
                .status
                .success()
        );
        assert_eq!(site.exec(&["list"]).stdout, b"lab\n");
    }
    let args = ["seed", "lab", "0", input.to_str().unwrap()];
    fs::write(&input, vec![41; 731]).unwrap();
    assert!(!sites[0].exec(&args).status.success());
    fs::write(&input, &data).unwrap();
    assert_eq!(sites[0].ok(&args)["seeded"], 731);
    assert_eq!(sites[0].ok(&args)["seeded"], 0);
    bundle.close().unwrap();
    drop(listeners);
    let start = Instant::now();
    for i in [2, 0, 1] {
        sites[i].ok(&["start", "lab"]);
    }
    assert!(!sites[0].exec(&["start", "lab"]).status.success());
    loop {
        let stats = sites.each_ref().map(Client::status);
        assert!(stats.iter().all(|v| v["state"] == "running"), "{stats:?}");
        if stats[0]["last"]["ready"] == true
            && stats[1]["last"]["totals"]["imported"] == 16432
            && stats[2]["last"]["totals"]["rebuilt"] == 16432
        {
            println!("home ready {} ms {stats:?}", start.elapsed().as_millis());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(40), "{stats:?}");
        std::thread::sleep(Duration::from_millis(250));
    }
    let paused = sites[1].ok(&["pause", "lab"]);
    assert_eq!(paused["state"], "paused");
    assert_eq!(sites[1].status(), paused);
    let updated = sites[1].0.path().join("updated.json");
    let mut settings: Value = serde_json::from_slice(
        &fs::read(sites[1].0.path().join("subscriptions/lab/local.json")).unwrap(),
    )
    .unwrap();
    let configure = ["configure", "lab", updated.to_str().unwrap()];
    assert_eq!(paused["tls_required"], tls);
    if tls {
        settings.as_object_mut().unwrap().remove("tls_required");
        fs::write(&updated, settings.to_string()).unwrap();
        assert!(!sites[1].exec(&configure).status.success());
        settings["tls_required"] = json!(true);
    }
    settings["active_percent"] = json!(0);
    fs::write(&updated, settings.to_string()).unwrap();
    assert!(!sites[1].exec(&configure).status.success());
    settings["active_percent"] = json!(60);
    fs::write(&updated, settings.to_string()).unwrap();
    assert!(sites[1].exec(&configure).status.success());
    let new = sites[1].ok(&["resume", "lab"]);
    assert_ne!(new["started"], paused["last"]["pid"]);
    assert_eq!(sites[1].status()["last"]["totals"]["imported"], 16432);
    sites[0].ok(&["pause", "lab"]);
    let revoke = sites[0].0.path().join("revoked.json");
    fs::write(&revoke, package(&pointer(2, None), "")).unwrap();
    let outcome = sites[0].exec(&["contacts", "lab", revoke.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&outcome.stderr).contains("withdrawn"));
    assert!(!sites[0].exec(&["start", "lab"]).status.success());
    for s in &sites {
        assert_eq!(s.ok(&["leave", "lab"])["state"], "left");
        assert!(!s.exec(&["resume", "lab"]).status.success());
    }
}

fn fixture(dir: &std::path::Path, keys: &[Value; 3], byte: u8) {
    sized_fixture(dir, keys, byte, 731)
}
fn sized_fixture(dir: &std::path::Path, keys: &[Value; 3], byte: u8, size: usize) {
    data_fixture(dir, keys, vec![byte; size]);
}
fn data_fixture(dir: &std::path::Path, keys: &[Value; 3], data: Vec<u8>) {
    let ids = ["a", "b", "c"];
    let size = data.len();
    let input = dir.join("input");
    fs::write(&input, &data).unwrap();
    let mut e = Exporter::open(&input, 64 * 1024 * 1024, |_, _| true).unwrap();
    let lanes = e
        .write_recovery(dir, 128 * 1024 * 1024, |_, _| true)
        .unwrap();
    drop(e);
    let mut files = vec![file("data", &data)];
    let mut objects = vec![json!([blake3::hash(&data).to_string(), size])];
    for lane in lanes {
        let name = format!("{}.kne1", lane.index);
        files.push(file(&name, &fs::read(dir.join(&name)).unwrap()));
        objects.push(json!([
            blake3::Hash::from(lane.root).to_string(),
            lane.size
        ]));
    }
    let manifest = release(files, vec![]);
    fs::create_dir(dir.join("objects")).unwrap();
    fs::write(
        dir.join("objects")
            .join(blake3::hash(manifest.as_bytes()).to_string()),
        &manifest,
    )
    .unwrap();
    fs::write(
        dir.join("contacts.json"),
        package(
            &pointer(1, Some(&manifest)),
            &contacts(1, &["https://example.org"]),
        ),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut members = json!({});
    for (i, id) in ids.iter().enumerate() {
        members[id] =
            json!({"key":keys[i],"domain":id,"bytes":if i==0{2048}else{20000},"helper":i==2});
    }
    fs::write(dir.join("campaign.json"),json!({"name":"demo","round":75,"opens":now-60,"closes":now-1,"expires":now+300,"ttl":60,"participants":1,"domains":1,"members":members,"objects":objects}).to_string()).unwrap();
}
#[test]
fn home_cli_invited_collection() {
    run_invite(false, false)
}
#[test]
fn home_cli_tls_invited_collection() {
    run_invite(true, false)
}
#[test]
fn home_cli_permissions_invite_and_seed() {
    run_invite(true, true)
}
fn run_invite(tls: bool, restricted: bool) {
    let sites = [0, 1, 2].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let [client, other, org] = &sites;
    let a = tempdir().unwrap();
    let b = tempdir().unwrap();
    fixture(a.path(), &keys, 21);
    fixture(b.path(), &keys, 22);
    if restricted {
        let mut acl = json!({});
        acl[keys[0].as_str().unwrap()] = json!(["store"]);
        acl[keys[1].as_str().unwrap()] = json!(["store", "relay"]);
        acl[keys[2].as_str().unwrap()] = json!(["relay", "repair", "manage"]);
        acl[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
        for source in [&a, &b] {
            let path = source.path().join("campaign.json");
            let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            cfg["permissions"] = acl.clone();
            fs::write(path, cfg.to_string()).unwrap();
        }
    }
    let local = a.path().join("policy");
    let invite = a.path().join("books.kninvite");
    let endpoint = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut policy = json!({"id":"a","issuer":issuer(),"listen":"127.0.0.1:0","peers":{"c":endpoint.local_addr().unwrap()},"storage_bytes":2048,"staging_bytes":8388608,"bytes_per_second":500000,"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64});
    if tls {
        policy["tls_required"] = json!(true);
    }
    fs::write(&local, policy.to_string()).unwrap();
    let path = invite.to_str().unwrap();
    let l = local.to_str().unwrap();
    let create = [
        "invite",
        "books",
        path,
        a.path().to_str().unwrap(),
        l,
        b.path().to_str().unwrap(),
        l,
    ];
    if restricted {
        assert!(!other.exec(&create).status.success());
        assert!(!invite.exists());
    }
    let report = org.ok(&create);
    assert_eq!(report["all_permissions"], restricted);
    assert_eq!(report["reserved"], 16781312);
    assert!(!org.exec(&create).status.success());
    let join = ["join", path, "--disk", "17MiB"];
    let strict = ["join", path, "--disk", "17MiB", "--require-tls"];
    assert!(!client.exec(&join).status.success());
    for site in [client, other] {
        assert!(
            site.exec(&["trust", keys[2].as_str().unwrap()])
                .status
                .success()
        );
    }
    assert!(!other.exec(&join).status.success());
    let protected = ["join", path, "--disk", "17MiB", "--require-permissions"];
    if !restricted {
        assert!(!client.exec(&protected).status.success());
        assert!(!client.0.path().join("disk").exists());
    }
    if !tls {
        let rejected = client.exec(&strict);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("must require TLS"));
        assert!(!client.0.path().join("disk").exists());
    }
    // A signed invitation with stale contacts in the second item must not publish the first.
    let bad = a.path().join("stale.kninvite");
    let mut stale = create;
    stale[2] = bad.to_str().unwrap();
    fs::write(
        b.path().join("contacts.json"),
        package(&pointer(2, None), ""),
    )
    .unwrap();
    org.ok(&stale);
    let refused = client.exec(&["join", stale[2], "--disk", "17MiB"]);
    assert!(!refused.status.success());
    assert_eq!(client.exec(&["list"]).stdout, b"");
    assert!(!client.0.path().join("disk").exists());
    let mut raw = fs::read(&invite).unwrap();
    raw[12] ^= 1;
    fs::write(&invite, &raw).unwrap();
    assert!(!client.exec(&join).status.success());
    raw[12] ^= 1;
    fs::write(&invite, raw).unwrap();
    assert!(
        !client
            .exec(&["join", path, "--disk", "16MiB"])
            .status
            .success()
    );
    assert_eq!(client.exec(&["list"]).stdout, b"");
    assert!(!client.0.path().join("disk").exists());
    let run = Command::new(env!("CARGO_BIN_EXE_kn-home"))
        .env("KN_HOME", client.0.path())
        .args(if restricted {
            protected.as_slice()
        } else if tls {
            strict.as_slice()
        } else {
            join.as_slice()
        })
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let ports: Vec<_> = serde_json::Deserializer::from_slice(&run.stdout)
        .into_iter::<Value>()
        .map(|v| {
            v.unwrap()["listen"]
                .as_str()
                .unwrap()
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .port()
        })
        .collect();
    assert_eq!(ports.len(), 2);
    assert!(!ports.contains(&0));
    assert_ne!(ports[0], ports[1]);
    assert_eq!(client.exec(&["list"]).stdout, b"books.1\nbooks.2\n");
    assert!(!client.exec(&join).status.success());
    assert_eq!(client.ok(&["status", "books.2"])["state"], "running");
    assert_eq!(client.ok(&["status", "books.1"])["tls_required"], tls);
    if restricted {
        let status = client.ok(&["status", "books.1"]);
        let head = status["policy_head"].as_str().unwrap();
        let rights = a.path().join("rights.json");
        let signed = a.path().join("signed.knrights");
        let cfg: Value =
            serde_json::from_slice(&fs::read(a.path().join("campaign.json")).unwrap()).unwrap();
        let mut next = cfg["permissions"].clone();
        next[keys[0].as_str().unwrap()] = json!(["store", "read"]);
        fs::write(&rights, next.to_string()).unwrap();
        let expected = org.ok(&[
            "sign-rights",
            head,
            rights.to_str().unwrap(),
            signed.to_str().unwrap(),
        ]);
        let apply = ["apply-rights", "books.1", signed.to_str().unwrap()];
        assert!(
            !client
                .exec(&["apply-rights", "books.2", apply[2]])
                .status
                .success()
        );
        assert_eq!(client.ok(&apply)["policy_head"], expected["policy_head"]);
        assert!(!client.exec(&apply).status.success());
        std::thread::sleep(std::time::Duration::from_millis(150));
        let status = client.ok(&["status", "books.1"]);
        assert_eq!(status["state"], "running");
        assert_eq!(status["revision"], 1);
    }
    assert!(client.exec(&["pause", "books"]).status.success());
    assert_eq!(client.ok(&["status", "books.1"])["state"], "paused");
    if restricted {
        assert_eq!(
            client.ok(&["status", "books.1"])["rights"],
            json!(["store", "read"])
        );
        let input = a.path().join("input");
        let denied = client.exec(&["seed", "books.1", "0", input.to_str().unwrap()]);
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("publish and store"));
    }
    assert!(!client.exec(&["quota", "16MiB"]).status.success());
    policy["staging_bytes"] = json!(16777216);
    fs::write(&local, policy.to_string()).unwrap();
    assert!(!client.exec(&["configure", "books.1", l]).status.success());
    let summary = client.exec(&["summary"]);
    assert!(String::from_utf8_lossy(&summary.stdout).contains("Reserved 16.00 MiB / 17.00 MiB"));
    assert!(client.exec(&["resume", "books"]).status.success());
    assert!(client.exec(&["leave", "books"]).status.success());
    assert!(!client.exec(&["resume", "books"]).status.success());
    assert!(!client.exec(&["quota", "1"]).status.success());
}

#[test]
fn home_live_membership_replaces_a_keeper_without_restart() {
    let clients = [0; 5].map(|_| Client(tempdir().unwrap()));
    let keys = clients
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].as_str().unwrap().to_string());
    let [a, b, c, d, manager] = &clients;
    let dir = tempdir().unwrap();
    let bundle = dir.path();
    fixture(
        bundle,
        &[json!(keys[0]), json!(keys[1]), json!(keys[2])],
        42,
    );
    let path = bundle.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[&keys[0]] = json!(["publish", "store", "relay"]);
    rights[&keys[1]] = json!(["store"]);
    rights[&keys[2]] = json!(["relay", "repair"]);
    rights[&keys[4]] = json!(["manage"]);
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = bundle.join("local.json");
    let config = |id: &str, listen: std::net::SocketAddr, peers: Value| {
        let p = json!({"id":id,"issuer":issuer(),"listen":listen,"peers":peers,"storage_bytes":20000,"staging_bytes":8388608,"bytes_per_second":500000,"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, p.to_string()).unwrap();
    };
    for (i, id) in ["a", "b", "c"].iter().enumerate() {
        config(
            id,
            addr[i],
            if i == 2 {
                json!({"a":addr[0],"b":addr[1]})
            } else {
                json!({"c":addr[2]})
            },
        );
        clients[i].ok(&[
            "subscribe",
            "lab",
            bundle.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
    }
    drop(sockets);
    a.ok(&["seed", "lab", "0", bundle.join("input").to_str().unwrap()]);
    for site in [c, a, b] {
        site.ok(&["start", "lab"]);
    }
    let wait = |keeper: &Client| {
        let start = Instant::now();
        loop {
            let state = [a.status(), c.status(), keeper.status()];
            assert!(state.iter().all(|s| s["state"] == "running"), "{state:?}");
            if state[0]["last"]["ready"] == true && state[2]["last"]["totals"]["imported"] == 16432
            {
                return state;
            }
            assert!(start.elapsed() < Duration::from_secs(40), "{state:?}");
            std::thread::sleep(Duration::from_millis(250));
        }
    };
    let initial = wait(b);
    b.ok(&["pause", "lab"]);
    rights.as_object_mut().unwrap().remove(&keys[1]);
    rights[&keys[3]] = json!(["store"]);
    let change = |parent: &Value, n: &str, delta: Value| {
        let (permissions, members, out) =
            (bundle.join("rights"), bundle.join("delta"), bundle.join(n));
        fs::write(&permissions, rights.to_string()).unwrap();
        fs::write(&members, delta.to_string()).unwrap();
        manager.ok(&[
            "sign-members",
            parent.as_str().unwrap(),
            permissions.to_str().unwrap(),
            members.to_str().unwrap(),
            out.to_str().unwrap(),
        ])
    };
    let head = &initial[0]["policy_head"];
    change(
        head,
        "bad",
        json!({"retire":["b"],"add":{"d":{"key":keys[1],"bytes":1,"domain":"d","helper":false,"via":["c"]}}}),
    );
    assert!(
        !a.exec(&["apply-rights", "lab", bundle.join("bad").to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(a.status()["policy_head"], *head);
    let first = change(
        head,
        "policy-1",
        json!({"retire":["b"],"add":{"d":{"key":keys[3],"bytes":1,"domain":"d","helper":false,"via":["c"]}}}),
    );
    let second = change(&first["policy_head"], "next", json!({"quotas":{"d":30000}}));
    let third = change(&second["policy_head"], "lower", json!({"quotas":{"d":1}}));
    // No manager process or key is needed after signing.
    a.ok(&[
        "apply-rights",
        "lab",
        bundle.join("policy-1").to_str().unwrap(),
    ]);
    config("d", "127.0.0.1:0".parse().unwrap(), json!({"c":addr[2]}));
    let export = bundle.join("public");
    let exported = a.ok(&["export-members", "lab", export.to_str().unwrap()]);
    assert_eq!(exported["policy_head"], first["policy_head"]);
    assert_eq!(fs::read_dir(&export).unwrap().count(), 4);
    let mut args = [
        "subscribe",
        "lab",
        export.to_str().unwrap(),
        local.to_str().unwrap(),
        head.as_str().unwrap(),
    ];
    assert!(!d.exec(&args[..4]).status.success());
    assert!(!d.exec(&args).status.success());
    args[4] = first["policy_head"].as_str().unwrap();
    assert_eq!(d.ok(&args)["storage_bytes"], 1);
    d.ok(&["start", "lab"]);
    let start = Instant::now();
    while c.status()["revision"] != 1
        || !d.status()["last"]["online"]
            .as_array()
            .is_some_and(|peers| peers.contains(&json!("c")))
    {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{:?}",
            [a.status(), c.status(), d.status()]
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(d.status()["last"]["totals"]["imported"], 0);
    a.ok(&["apply-rights", "lab", bundle.join("next").to_str().unwrap()]);
    let result = wait(d);
    for i in [0, 1] {
        assert_eq!(initial[i]["last"]["pid"], result[i]["last"]["pid"]);
    }
    assert_eq!(result[2]["storage_bytes"], 20000);
    assert_eq!(result[2]["members"], json!(["a", "c", "d"]));
    assert_eq!(result[2]["policy_head"], second["policy_head"]);
    a.ok(&[
        "apply-rights",
        "lab",
        bundle.join("lower").to_str().unwrap(),
    ]);
    let start = Instant::now();
    loop {
        let state = d.status();
        if state["policy_head"] == third["policy_head"] {
            assert_eq!(state["storage_bytes"], 1);
            assert_eq!(state["last"]["pid"], result[2]["last"]["pid"]);
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "{state:?}");
        std::thread::sleep(Duration::from_millis(250));
    }
    d.ok(&["pause", "lab"]);
    assert_eq!(d.status()["revision"], 3);
    d.ok(&["resume", "lab"]);
    let after = wait(d);
    assert_eq!(after[2]["last"]["totals"]["imported"], 16432);
    assert_eq!(after[2]["storage_bytes"], 1);
}

#[test]
fn home_drain_requires_readback_resilience_and_local_consent() {
    drain_case(false)
}

#[test]
fn home_drain_partial_compacts_the_source() {
    drain_case(true)
}

fn drain_case(partial: bool) {
    let clients = [0; 3].map(|_| Client(tempdir().unwrap()));
    let keys = clients
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].as_str().unwrap().to_string());
    let [a, b, c] = &clients;
    let dir = tempdir().unwrap();
    let bundle = dir.path();
    sized_fixture(
        bundle,
        &[json!(keys[0]), json!(keys[1]), json!(keys[2])],
        57,
        if partial { 32768 } else { 731 },
    );
    let path = bundle.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[&keys[0]] = json!(["publish", "manage", "store", "relay"]);
    rights[&keys[1]] = json!(["store", "relay"]);
    rights[&keys[2]] = json!(["publish", "store", "relay"]);
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    campaign["permissions"] = rights.clone();
    campaign["members"]["c"]["helper"] = json!(false);
    // No spare space for a repair lane. The off-line keeper has a second source copy.
    for id in ["a", "b", "c"] {
        campaign["members"][id]["bytes"] = json!(2048);
    }
    if partial {
        campaign["participants"] = json!(0);
        campaign["domains"] = json!(0);
        for id in ["a", "c"] {
            campaign["members"][id]["bytes"] = json!(40000);
        }
    }
    // Keep the receiver dormant until the handoff revision.
    campaign["members"]["b"]["bytes"] = json!(1);
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = bundle.join("local.json");
    for (i, id) in ["a", "b", "c"].iter().enumerate() {
        let peers = if i == 0 {
            json!({"b":addr[1],"c":addr[2]})
        } else {
            json!({"a":addr[0]})
        };
        let p = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":if partial{40000}else{2048},"staging_bytes":8388608,"bytes_per_second":500000,"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, p.to_string()).unwrap();
        clients[i].ok(&[
            "subscribe",
            "lab",
            bundle.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
    }
    drop(sockets);
    for site in [a, c] {
        site.ok(&["seed", "lab", "0", bundle.join("input").to_str().unwrap()]);
    }
    let bytes = |site: &Client| {
        fs::read_dir(site.0.path().join("subscriptions/lab/pack0"))
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum::<u64>()
    };
    let original = bytes(a);
    assert!(original >= 731);
    let acl = bundle.join("rights.json");
    let delta = bundle.join("change.json");
    let signed = bundle.join("record");
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"quotas":{"b":if partial {1}else{2048}},"handoff":{"from":"a","to":"b","bytes":if partial{20000}else{0}}}).to_string(),
    )
    .unwrap();
    let old = a.status();
    let prev = old["policy_head"].as_str().unwrap();
    let next = a.ok(&[
        "sign-members",
        prev,
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        signed.to_str().unwrap(),
    ]);
    let head = next["policy_head"].as_str().unwrap();
    a.ok(&["apply-rights", "lab", signed.to_str().unwrap()]);
    assert!(!a.exec(&["drain", "lab", prev]).status.success());
    assert!(!a.exec(&["leave-safe", "lab"]).status.success());
    b.ok(&["start", "lab"]);
    a.ok(&["start", "lab"]);
    let wait = |predicate: &dyn Fn(&Value, &Value) -> bool| {
        let start = Instant::now();
        loop {
            let x = a.status();
            let y = b.status();
            if predicate(&x, &y) {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(30), "{x} {y}");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    wait(&|_, y| y["revision"] == 1);
    assert_eq!(bytes(a), original);
    assert!(!b.exec(&["drain", "lab", head]).status.success());
    a.ok(&["drain", "lab", head]);
    if partial {
        wait(&|x, _| x["last"]["handoff_blocked"] == true);
        assert_eq!(bytes(a), original);
        assert_eq!(b.status()["last"]["totals"]["handoff_bytes"], 0);
        let larger = bundle.join("larger");
        fs::write(
            &delta,
            json!({"quotas":{"b":20000},"handoff":{"from":"a","to":"b","bytes":20000}}).to_string(),
        )
        .unwrap();
        let approved = a.ok(&[
            "sign-members",
            head,
            acl.to_str().unwrap(),
            delta.to_str().unwrap(),
            larger.to_str().unwrap(),
        ]);
        a.ok(&["apply-rights", "lab", larger.to_str().unwrap()]);
        assert_eq!(a.status()["draining"], false);
        a.ok(&["drain", "lab", approved["policy_head"].as_str().unwrap()]);
        wait(&|x, y| {
            x["last"]["totals"]["released_bytes"] == 16448 && y["last"]["packed_bytes"] == 16448
        });
        a.ok(&["pause", "lab"]);
        assert_eq!(bytes(a) + 16448, original);
        assert!(!a.exec(&["leave-safe", "lab"]).status.success());
        a.ok(&["resume", "lab"]);
        wait(&|x, _| x["last"]["ready"] == true && x["last"]["packed_bytes"] == 16448);
        assert_eq!(bytes(a) + 16448, original);
        return;
    }
    wait(&|x, y| x["last"]["handoff_blocked"] == true && y["last"]["packed_bytes"] == 1088);
    assert_eq!(bytes(a), original);
    a.ok(&["cancel-drain", "lab"]);
    a.ok(&["pause", "lab"]);
    assert!(!a.exec(&["leave-safe", "lab"]).status.success());
    b.ok(&["pause", "lab"]);
    b.ok(&["resume", "lab"]);
    c.ok(&["start", "lab"]);
    a.ok(&["resume", "lab"]);
    wait(&|x, _| x["last"]["ready"] == true);
    assert_eq!(bytes(a), original);
    a.ok(&["drain", "lab", head]);
    wait(&|x, _| x["last"]["totals"]["released_bytes"] == 1088 && x["last"]["packed_bytes"] == 0);
    a.ok(&["pause", "lab"]);
    assert_eq!(bytes(a) + 1088, original);
    assert_eq!(bytes(b), original);
    // Wait for the recipient to announce its durable new coverage.
    a.ok(&["resume", "lab"]);
    wait(&|x, _| x["last"]["ready"] == true && x["last"]["packed_bytes"] == 0);
    a.ok(&["pause", "lab"]);
    assert_eq!(a.ok(&["leave-safe", "lab"])["state"], "left");
}

#[test]
fn home_balance_across_two_partial_disks() {
    balance_case(false)
}

#[test]
fn home_rebalance_new_disk() {
    balance_case(true)
}

fn balance_case(dynamic: bool) {
    let mib = std::env::var("KN_BALANCE_MIB").map_or(1, |v| v.parse::<usize>().unwrap());
    assert!((1..=64).contains(&mib));
    let n = mib * 1024 * 1024 + 731;
    let sites = [0; 3].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let [a, b, c] = &sites;
    let temp = tempdir().unwrap();
    let dir = temp.path();
    sized_fixture(dir, &keys, 43, n);
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[keys[0].as_str().unwrap()] = json!(["publish", "manage", "store", "relay"]);
    for key in &keys[1..] {
        rights[key.as_str().unwrap()] = json!(["store", "relay"]);
    }
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    campaign["permissions"] = rights.clone();
    campaign["participants"] = json!(0);
    campaign["domains"] = json!(0);
    campaign["members"]["c"]["helper"] = json!(false);
    let cap = n * 2 / 3;
    for id in ["a", "b", "c"] {
        campaign["members"][id]["bytes"] = json!(if id == "a" { 2 * n } else { cap });
    }
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = dir.join("local.json");
    for (i, id) in ["a", "b", "c"].iter().enumerate() {
        let peers = if i == 0 {
            json!({"b":addr[1],"c":addr[2]})
        } else {
            json!({"a":addr[0]})
        };
        let p = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":2*n,"staging_bytes":16777216,"bytes_per_second":if i==1{8000000}else{32000000},"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, p.to_string()).unwrap();
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
    }
    drop(sockets);
    a.ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
    let acl = dir.join("rights");
    let delta = dir.join("members");
    let out = dir.join("record");
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"handoff":{"from":"a","to":"*","bytes":0}}).to_string(),
    )
    .unwrap();
    let plan = a.ok(&[
        "sign-members",
        a.status()["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        out.to_str().unwrap(),
    ]);
    let head = plan["policy_head"].as_str().unwrap();
    a.ok(&["apply-rights", "lab", out.to_str().unwrap()]);
    // Start without c, then let it join while the same policy remains in effect.
    b.ok(&["start", "lab"]);
    a.ok(&["start", "lab"]);
    let until = |check: &dyn Fn(&Value) -> bool| {
        let start = Instant::now();
        loop {
            let state = a.status();
            if check(&state) {
                return state;
            }
            assert!(
                state["state"] == "running" && start.elapsed() < Duration::from_secs(140),
                "{state} {} {}",
                b.status(),
                c.status()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    until(&|s| {
        s["last"]["online"]
            .as_array()
            .unwrap()
            .contains(&json!("b"))
    });
    let start = Instant::now();
    if dynamic {
        assert!(
            !a.exec(&["balance", "lab", &"00".repeat(32)])
                .status
                .success()
        );
        a.ok(&["balance", "lab", head]);
        let used = (mib * 64 * 16448 + 1088) as u64;
        let first = until(&|s| s["last"]["packed_bytes"].as_u64().unwrap() <= used / 2 + 16448);
        assert!(first["last"]["packed_bytes"].as_u64().unwrap() >= used / 2);
        assert_eq!(first["balancing"], true);
        a.ok(&["pause", "lab"]);
        assert_eq!(a.status()["balancing"], true);
        a.ok(&["resume", "lab"]);
        c.ok(&["start", "lab"]);
        let next = until(&|s| {
            s["last"]["packed_bytes"].as_u64().unwrap() <= used / 4 + 16448
                && s["last"]["ready"] == true
        });
        assert!(next["last"]["packed_bytes"].as_u64().unwrap() >= used / 4);
        assert!(next["last"]["released_by_peer"]["c"].as_u64().unwrap() > 0);
        a.ok(&["cancel-drain", "lab"]);
        assert_eq!(a.status()["balancing"], false);
        let totals = sites.each_ref().map(|s| {
            s.ok(&["pause", "lab"])["last"]["packed_bytes"]
                .as_u64()
                .unwrap()
        });
        println!("rebalance {totals:?}");
        assert_eq!(totals.iter().sum::<u64>(), used);
        return;
    }
    let keep = format!("{}KiB", mib * 768);
    a.ok(&["drain", "lab", head, &keep]);
    let first = until(&|s| s["last"]["packed_bytes"].as_u64().unwrap() <= mib as u64 * 768 * 1024);
    assert_eq!(first["retain_bytes"], mib * 768 * 1024);
    assert!(first["last"]["packed_bytes"].as_u64().unwrap() > cap as u64);
    c.ok(&["start", "lab"]);
    a.ok(&["drain", "lab", head, "0"]);
    let end = until(&|s| s["last"]["packed_bytes"] == 0 && s["last"]["ready"] == true);
    let ms = start.elapsed().as_millis();
    let last = &end["last"];
    for id in ["b", "c"] {
        assert!((1..=cap as u64).contains(&last["released_by_peer"][id].as_u64().unwrap()));
    }
    let used = mib * 64 * 16448 + 1088;
    assert_eq!(last["totals"]["released_bytes"], used);
    println!("balance n={n} ms={ms} last={last}");
    a.ok(&["pause", "lab"]);
    let dest = [b, c].map(|s| s.ok(&["pause", "lab"]));
    assert_eq!(
        dest.iter()
            .map(|s| s["last"]["packed_bytes"].as_u64().unwrap())
            .sum::<u64>(),
        used as u64
    );
    assert_eq!(a.ok(&["leave-safe", "lab"])["state"], "left");
}

#[test]
fn home_rebalance_expired_keeper_without_helper() {
    let sites = [0; 3].map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let [a, b, c] = &sites;
    let temp = tempdir().unwrap();
    let dir = temp.path();
    fixture(dir, &keys, 47);
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["ttl"] = json!(5);
    campaign["members"]["c"]["helper"] = json!(false);
    campaign["members"]["a"]["bytes"] = json!(20000);
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = [0; 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = dir.join("local.json");
    for (i, id) in ["a", "b", "c"].iter().enumerate() {
        let peers = if i == 0 {
            json!({"b":addr[1],"c":addr[2]})
        } else {
            json!({"a":addr[0]})
        };
        let cfg = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":20000,"staging_bytes":8388608,"bytes_per_second":500000,"active_percent":100,"interval_ms":40,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        if i != 2 {
            sites[i].ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
        }
    }
    drop(sockets);
    b.ok(&["start", "lab"]);
    a.ok(&["start", "lab"]);
    let wait = |ready: bool| {
        let start = Instant::now();
        loop {
            let state = a.status();
            if state["last"]["ready"] == ready {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(40),
                "{state} {}",
                c.status()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait(true);
    b.ok(&["pause", "lab"]);
    wait(false);
    // No target yet. Readiness is based on observed inventories alone.
    assert_eq!(a.status()["last"]["copies_only"], false);
    c.ok(&["start", "lab"]);
    wait(true);
    let stats = c.ok(&["pause", "lab"]);
    assert_eq!(stats["last"]["totals"]["imported"], 731);
    assert_eq!(stats["last"]["totals"]["rebuilt"], 0);
    assert_eq!(a.status()["last"]["packed_bytes"], 1088);
}

#[test]
fn home_shared_balance_two_sources_and_two_receivers() {
    shared_balance(false);
}

#[test]
fn home_shared_balance_all_volunteer() {
    shared_balance(true);
}

fn shared_balance(all: bool) {
    // One source dials its receiver, the other accepts the receiver's connection.
    let ids = ["a", "z", "c", "d"];
    let sites = ids.map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let [a, b, c, d] = &sites;
    let temp = tempdir().unwrap();
    let dir = temp.path();
    const N: usize = 40 * 16384;
    sized_fixture(dir, keys[..3].try_into().unwrap(), 51, N);
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    campaign["members"] = json!({});
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    for (i, id) in ids.iter().enumerate() {
        campaign["members"][id] = json!({"key":keys[i],"domain":id,"helper":false,"bytes":2*N});
        rights[keys[i].as_str().unwrap()] = match i {
            0 => json!(["publish", "manage", "store", "relay"]),
            1 => json!(["publish", "store", "relay"]),
            _ if all => json!(["store", "relay"]),
            _ => json!(["store"]),
        };
    }
    campaign["permissions"] = rights.clone();
    fs::write(&path, campaign.to_string()).unwrap();
    let listeners = ids.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = listeners.each_ref().map(|s| s.local_addr().unwrap());
    let local = dir.join("local.json");
    for (i, id) in ids.iter().enumerate() {
        let peers = match i {
            0 => json!({"z":addr[1],"c":addr[2]}),
            1 => json!({"a":addr[0],"d":addr[3]}),
            2 => json!({"a":addr[0]}),
            _ => json!({"z":addr[1]}),
        };
        let cfg = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":2*N,"staging_bytes":16777216,"bytes_per_second":8000000,"active_percent":100,"interval_ms":60,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        if i < 2 {
            sites[i].ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
        }
    }
    drop(listeners);
    let acl = dir.join("rights");
    let delta = dir.join("members");
    let out = dir.join("record");
    fs::write(&acl, rights.to_string()).unwrap();
    let initial = a.status();
    let sign = [
        "sign-members",
        initial["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        out.to_str().unwrap(),
    ];
    fs::write(
        &delta,
        json!({"handoff":{"from":"*","to":"c","bytes":0}}).to_string(),
    )
    .unwrap();
    assert!(!a.exec(&sign).status.success());
    fs::write(
        &delta,
        json!({"handoff":{"from":"*","to":"*","bytes":0}}).to_string(),
    )
    .unwrap();
    let plan = a.ok(&sign);
    let head = plan["policy_head"].as_str().unwrap();
    for site in &sites {
        site.ok(&["apply-rights", "lab", out.to_str().unwrap()]);
        assert!(!site.exec(&["drain", "lab", head]).status.success());
    }
    for site in [c, d] {
        assert_eq!(site.exec(&["balance", "lab", head]).status.success(), all);
    }
    for site in [a, b] {
        site.ok(&["start", "lab"]);
    }
    let wait = |check: &dyn Fn(&Value, &Value) -> bool| {
        let started = Instant::now();
        loop {
            let (x, y) = (a.status(), b.status());
            if check(&x["last"], &y["last"]) {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "{x} {y} {} {}",
                c.status(),
                d.status()
            );
            std::thread::sleep(Duration::from_millis(150));
        }
    };
    wait(&|x, y| x["ready"] == true && y["ready"] == true);
    for site in [c, d] {
        site.ok(&["start", "lab"]);
    }
    wait(&|x, y| {
        x["online"].as_array().unwrap().contains(&json!("c"))
            && y["online"].as_array().unwrap().contains(&json!("d"))
    });
    for site in [a, b] {
        assert_eq!(site.status()["last"]["totals"]["handoff_sent"], 0);
        site.ok(&["balance", "lab", head]);
    }
    let moved = if all { 10 } else { 20 };
    let remaining = (40 - moved) * 16448;
    wait(&|x, y| {
        [x, y]
            .iter()
            .all(|s| s["ready"] == true && s["packed_bytes"] == remaining)
    });
    for site in [a, b] {
        site.ok(&["pause", "lab"]);
    }
    for site in [b, a] {
        site.ok(&["resume", "lab"]);
    }
    wait(&|x, y| {
        [x, y]
            .iter()
            .all(|s| s["ready"] == true && s["online"].as_array().unwrap().len() == 2)
    });
    for (i, site) in sites.iter().enumerate() {
        let state = site.ok(&["pause", "lab"]);
        let last = &state["last"];
        assert_eq!(
            last["packed_bytes"],
            if i < 2 { remaining } else { moved * 16448 },
            "{state}"
        );
        assert_eq!(
            last["totals"]["handoff_sent"],
            if i < 2 { moved * 16384 } else { 0 }
        );
        assert_eq!(
            last["totals"]["handoff_bytes"],
            if i < 2 { 0 } else { moved * 16384 }
        );
    }
}

#[test]
fn home_quorum_elects_a_live_holder_after_losing_the_original() {
    let ids = ["a", "b", "c"];
    let sites = ids.map(|_| Client(tempdir().unwrap()));
    let keys = sites
        .each_ref()
        .map(|s| s.ok(&["init"])["public_key"].clone());
    let [a, b, c] = &sites;
    let temp = tempdir().unwrap();
    let dir = temp.path();
    const N: usize = 8 * 16384;
    sized_fixture(dir, &keys, 61, N);
    let path = dir.join("campaign.json");
    let mut campaign: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut rights = json!({});
    rights[issuer().strip_prefix("kitsulan:").unwrap()] = json!(["publish"]);
    for (i, id) in ids.iter().enumerate() {
        campaign["members"][id] = json!({"key":keys[i],"domain":id,"helper":false,"bytes":2*N});
        rights[keys[i].as_str().unwrap()] = match i {
            0 => json!(["publish", "manage", "store", "relay"]),
            1 => json!(["publish", "store", "relay"]),
            _ => json!(["store", "relay"]),
        };
    }
    campaign["permissions"] = rights.clone();
    campaign["ttl"] = json!(10);
    campaign["participants"] = json!(0);
    campaign["domains"] = json!(0);
    fs::write(&path, campaign.to_string()).unwrap();
    let sockets = ids.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let addr = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let local = dir.join("local.json");
    for (i, id) in ids.iter().enumerate() {
        let peers = match i {
            0 => json!({"b":addr[1]}),
            1 => json!({"a":addr[0],"c":addr[2]}),
            _ => json!({"b":addr[1]}),
        };
        let cfg = json!({"id":id,"issuer":issuer(),"listen":addr[i],"peers":peers,"storage_bytes":2*N,"staging_bytes":16777216,"bytes_per_second":8000000,"active_percent":100,"interval_ms":60,"repair_stripes":2,"minimum_release":1,"minimum_sources":1,"max_age":4000000000u64,"tls_required":true});
        fs::write(&local, cfg.to_string()).unwrap();
        sites[i].ok(&[
            "subscribe",
            "lab",
            dir.to_str().unwrap(),
            local.to_str().unwrap(),
        ]);
        if i < 2 {
            sites[i].ok(&["seed", "lab", "0", dir.join("input").to_str().unwrap()]);
        }
    }
    drop(sockets);
    let acl = dir.join("rights");
    let delta = dir.join("members");
    let out = dir.join("record");
    fs::write(&acl, rights.to_string()).unwrap();
    fs::write(
        &delta,
        json!({"handoff":{"from":"@quorum","to":"*","bytes":0}}).to_string(),
    )
    .unwrap();
    let plan = a.ok(&[
        "sign-members",
        a.status()["policy_head"].as_str().unwrap(),
        acl.to_str().unwrap(),
        delta.to_str().unwrap(),
        out.to_str().unwrap(),
    ]);
    let head = plan["policy_head"].as_str().unwrap();
    for site in &sites {
        site.ok(&["apply-rights", "lab", out.to_str().unwrap()]);
        assert!(!site.exec(&["drain", "lab", head]).status.success());
        site.ok(&["balance", "lab", head]);
    }
    let wait = |site: &Client, check: &dyn Fn(&Value) -> bool| {
        let start = Instant::now();
        loop {
            let state = site.status();
            if check(&state) {
                break state;
            }
            assert!(
                state["state"] == "running" && start.elapsed() < Duration::from_secs(52),
                "{state} {:?}",
                sites.each_ref().map(Client::status)
            );
            std::thread::sleep(Duration::from_millis(220));
        }
    };
    for site in [a, b] {
        site.ok(&["start", "lab"]);
    }
    let elected = wait(a, &|s| s["quorum"]["owned"] == 1);
    assert_eq!(elected["quorum"]["required"], 2);
    let end = elected["quorum"]["end"].as_i64().unwrap();
    a.ok(&["pause", "lab"]);
    // Alone in the next slot, b must not claim authority from the old majority.
    let alone = wait(b, &|s| {
        s["quorum"]["end"].as_i64().unwrap() > end && s["quorum"]["reports"] == 1
    });
    assert_eq!(alone["quorum"]["owned"], 0);
    b.ok(&["pause", "lab"]);
    b.ok(&["resume", "lab"]);
    c.ok(&["start", "lab"]);
    let moved = wait(b, &|s| {
        s["last"]["totals"]["released_bytes"] == 4 * 16448 && s["last"]["ready"] == true
    });
    assert_eq!(moved["last"]["totals"]["handoff_sent"], N / 2);
    assert_eq!(moved["policy_head"], head);
    let current = moved["quorum"]["end"].as_i64().unwrap();
    b.ok(&["pause", "lab"]);
    a.ok(&["resume", "lab"]);
    let returned = wait(a, &|s| {
        s["quorum"]["end"].as_i64().unwrap() > current && s["quorum"]["reports"] == 1
    });
    assert_eq!(returned["quorum"]["owned"], 0);
    assert_eq!(returned["last"]["totals"]["handoff_sent"], 0);
    assert_eq!(c.ok(&["pause", "lab"])["last"]["packed_bytes"], 4 * 16448);
}

#[path = "resilience.rs"]
mod resilience;
