// SPDX-License-Identifier: AGPL-3.0-or-later
//! Voluntary storage of pinned public objects. See HOME.md.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kitsunebi_core::release::Manifest;
use kitsunebi_http::{
    Error,
    catalog::{Catalog, Policy},
    portable::{
        Assembly,
        exchange::relay::{Preservation, Relay, Routing},
        recovery::{
            Lane,
            placement::{
                Archive, Goal,
                distributed::{
                    Campaign,
                    gossip::{
                        Gossip, Membership, Permissions, Right, SigningKey,
                        tcp::{Limits, Node, Stats},
                    },
                },
                maintenance::{Budget, Keeper},
            },
        },
    },
    selection::delivery::{Journal, Target},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

#[path = "home/invite.rs"]
mod invite;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const USAGE: &str = "kn-home HOME init | identity | list | summary
kn-home HOME trust ORGANIZER_PUBLIC_KEY
kn-home HOME sign-archive-permit NAME SEQ MANIFEST_HEX UNTIL
kn-home HOME archive-assemble OUT VOTE VOTE [VOTE ...]
kn-home HOME sign-rights HEAD RIGHTS.json OUT.knrights
kn-home HOME sign-archive-renewal HEAD RIGHTS.json OPENS EXPIRES OUT.vote
kn-home HOME sign-renewal HEAD RIGHTS.json OPENS EXPIRES OUT.knrights
kn-home HOME renew LABEL TRUSTED_HEAD RECORD [RECORD ...]
kn-home HOME balance LABEL HEAD
kn-home HOME drain LABEL HEAD [RETAIN]
kn-home HOME cancel-drain LABEL
kn-home HOME leave-safe LABEL
kn-home HOME export-members LABEL OUT_DIR
kn-home HOME sign-members HEAD RIGHTS.json MEMBERS.json OUT.knrights
kn-home HOME apply-rights LABEL FILE.knrights
kn-home HOME invite GROUP OUT.kninvite BUNDLE LOCAL.json [BUNDLE LOCAL.json ...]
kn-home [HOME] join FILE.kninvite --disk SIZE [--require-tls|--require-permissions]
kn-home HOME quota SIZE
kn-home HOME start|pause|resume|leave GROUP
kn-home HOME subscribe LABEL BUNDLE LOCAL.json [HEAD]
kn-home HOME seed LABEL SLOT FILE
kn-home HOME contacts LABEL CONTACTS.json
kn-home HOME configure LABEL LOCAL.json
kn-home HOME start|run|status|pause|resume|leave LABEL";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn hex(bytes: [u8; 32]) -> String {
    blake3::Hash::from(bytes).to_string()
}
fn bytes(s: &str) -> Result<[u8; 32]> {
    Ok(blake3::Hash::from_hex(s)?.into())
}
fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    if !path.symlink_metadata()?.is_file() {
        return Err("expected regular file".into());
    }
    let mut b = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err("file too large".into());
    }
    Ok(b)
}
fn save(dir: &Path, name: &str, b: &[u8]) -> io::Result<()> {
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(b)?;
    f.as_file().sync_all()?;
    f.persist(dir.join(name)).map_err(|e| e.error)?;
    Ok(())
}
fn identity(home: &Path) -> Result<(SigningKey, [u8; 32])> {
    let file = home.join("identity");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.symlink_metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("identity must be private (0600)".into());
        }
    }
    let b = read(&file, 64)?;
    if b.len() != 64 {
        return Err("invalid identity".into());
    }
    Ok((
        SigningKey::from_bytes(b[..32].try_into()?),
        b[32..].try_into()?,
    ))
}
fn init(home: &Path) -> Result<()> {
    fs::create_dir_all(home.join("subscriptions"))?;
    let mut f = NamedTempFile::new_in(home)?;
    let mut key = [0; 64];
    getrandom::fill(&mut key).map_err(|_| "random source unavailable")?;
    f.write_all(&key)?;
    f.as_file().sync_all()?;
    f.persist_noclobber(home.join("identity"))
        .map_err(|e| e.error)?;
    Ok(())
}

// The OS releases both locks on process exit, including a forced stop.
fn lock(base: &Path, name: &str) -> Result<Option<File>> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let f = match opts.open(base.join(name)) {
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(32) => return Ok(None),
        result => result?,
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: f owns a live descriptor for the whole call.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(e.into());
        }
    }
    #[cfg(not(any(unix, windows)))]
    return Err("unsupported lock platform".into());
    Ok(Some(f))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    key: String,
    domain: String,
    bytes: u64,
    helper: bool,
}
// Absence selects legacy campaigns. An explicit null is never a valid policy.
fn parse_permissions<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Permissions>, D::Error> {
    Permissions::deserialize(d).map(Some)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Collection {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    community_archive: bool,
    #[serde(
        default,
        deserialize_with = "parse_permissions",
        skip_serializing_if = "Option::is_none"
    )]
    permissions: Option<Permissions>,
    name: String,
    round: u64,
    opens: i64,
    closes: i64,
    expires: i64,
    ttl: u32,
    participants: u8,
    domains: u8,
    objects: [(String, u64); 5],
    members: BTreeMap<String, Member>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Local {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archive_permit: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    community_archive: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    tls_required: bool,
    id: String,
    issuer: String,
    minimum_release: u64,
    minimum_sources: u64,
    max_age: u64,
    listen: SocketAddr,
    peers: BTreeMap<String, SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_group: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    lan_peers: BTreeSet<String>,
    storage_bytes: u64,
    staging_bytes: u64,
    bytes_per_second: u64,
    active_percent: u8,
    interval_ms: u64,
    repair_stripes: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Totals {
    inventory_offers: u64,
    inventory_known: u64,
    inventory_bytes: u64,
    inventory_age_secs: u64,
    reports: u64,

    archive_scans: u64,
    archive_bad_bytes: u64,
    released_bytes: u64,
    handoff_bytes: u64,
    handoff_sent: u64,
    handoff_batches: u64,
    policy_pending: u64,
    policy_sent: u64,
    policy_received: u64,
    policy_conflicts: u64,
    sent: u64,
    received: u64,
    imported: u64,
    rebuilt: u64,
    failures: u64,
    seeded: u64,
}
#[derive(Serialize, Deserialize, Default)]
struct Status {
    #[serde(default)]
    archive_unproven_bytes: u64,
    #[serde(default)]
    packed_bytes: u64,
    #[serde(default)]
    handoff_blocked: bool,
    #[serde(default)]
    copies_only: bool,
    #[serde(default)]
    released_by_peer: BTreeMap<String, u64>,
    #[serde(default)]
    handoff_rates: BTreeMap<String, u64>,
    pid: u32,
    at: i64,
    ready: bool,
    online: Vec<String>,
    totals: Totals,
}
fn status(base: &Path) -> Result<Status> {
    let path = base.join("status.json");
    if !path.try_exists()? {
        return Ok(Status::default());
    }
    Ok(serde_json::from_slice(&read(&path, 65536)?)?)
}
fn report(base: &Path, s: &Status) -> io::Result<()> {
    save(base, "status.json", &serde_json::to_vec(s)?)
}
fn mode(base: &Path) -> Result<String> {
    Ok(String::from_utf8(read(&base.join("mode"), 32)?)?)
}
fn display(home: &Path, base: &Path) -> Result<()> {
    let s = status(base)?;
    let requested = mode(base)?;
    let state = if requested == "running" && lock(base, "worker.lock")?.is_some() {
        "stopped"
    } else {
        &requested
    };
    let settings = Settings::load(base)?;
    let tls_required = settings.local.tls_required;
    let mut report = json!({"state":state,"last":s,"tls_required":tls_required,"rights":null});
    if let Ok((pointer, sources)) = settings.catalog(base)?.inspect(&settings.policy()) {
        report["release_seq"] = json!(pointer.seq);
        report["sources_seq"] = json!(sources.seq);
    }
    if settings.collection.permissions.is_some()
        && state != "left"
        && execute_config(home, base, Action::Inspect(&mut report), settings).is_err()
    {
        report["policy_unavailable"] = json!(true);
    }
    println!("{report}");
    Ok(())
}

struct Settings {
    local: Local,
    collection: Collection,
}
impl Settings {
    fn load(base: &Path) -> Result<Self> {
        Ok(Self {
            local: serde_json::from_slice(&read(&base.join("local.json"), 65536)?)?,
            collection: serde_json::from_slice(&read(&base.join("campaign.json"), 65536)?)?,
        })
    }
    fn catalog(&self, base: &Path) -> Result<Catalog> {
        Ok(Catalog::new(
            base.join("catalog"),
            &self.local.issuer,
            "public",
            &self.collection.name,
        )?)
    }
    fn preservation(&self, cat: Catalog) -> Result<Catalog> {
        if let Some(raw) = &self.local.archive_permit {
            if !self.collection.community_archive
                || !self.local.community_archive
                || !self.local.tls_required
                || self.collection.permissions.is_none()
                || raw.len() != 144
            {
                return Err(Error::Invalid.into());
            }
            return Ok(cat.archive_view(&B64.decode(raw)?)?);
        }
        Ok(cat)
    }
    fn manifest(&self, cat: &Catalog) -> Result<[u8; 32]> {
        if self.local.archive_permit.is_some() {
            return Ok(cat.preserved_release(&self.policy())?.0);
        }
        Ok(cat
            .inspect(&self.policy())?
            .0
            .manifest
            .ok_or(Error::Stale)?)
    }
    fn policy(&self) -> Policy<'static> {
        Policy {
            now: now(),
            minimum_release: self.local.minimum_release,
            minimum_sources: self.local.minimum_sources,
            max_age: self.local.max_age,
            allowed: &[],
        }
    }
}

fn install(home: &Path, base: &Path, bundle: &Path, local: &Path) -> Result<()> {
    install_at(home, base, bundle, local, None)
}
fn install_at(
    home: &Path,
    base: &Path,
    bundle: &Path,
    local: &Path,
    head: Option<[u8; 32]>,
) -> Result<()> {
    if base.try_exists()? {
        return Err("subscription already exists".into());
    }
    let tmp = tempfile::tempdir_in(home.join("subscriptions"))?;
    let d = tmp.path();
    for dir in ["catalog", "objects", "state", "stage"] {
        fs::create_dir(d.join(dir))?;
    }
    save(
        d,
        "campaign.json",
        &read(&bundle.join("campaign.json"), 65536)?,
    )?;
    save(d, "local.json", &read(local, 65536)?)?;
    let cfg = Settings::load(d)?;
    if let Some(cap) = invite::cap(home)? {
        invite::check(home, cap, None, invite::cost(&cfg.local)?)?;
    }
    // One writer of signed inventories per identity and campaign, even under aliases.
    for (_, path) in invite::entries(home)? {
        let old = Settings::load(&path)?;
        if old.local.issuer == cfg.local.issuer
            && old.collection.name == cfg.collection.name
            && old.collection.round == cfg.collection.round
            && old.collection.objects[0] == cfg.collection.objects[0]
        {
            return Err("this profile already has the object and round".into());
        }
    }
    let cat = cfg.catalog(d)?;
    cat.import(&read(&bundle.join("contacts.json"), 16384)?)?;
    let cat = cfg.preservation(cat)?;
    copy_manifests(bundle, d, cfg.manifest(&cat)?)?;
    if head.is_none() && bundle.join("policy-1").try_exists()? {
        return Err("updated bundle requires a trusted HEAD".into());
    }
    if let Some(expected) = head {
        if cfg.collection.permissions.is_none() {
            return Err(Error::Invalid.into());
        }
        let mut last = None;
        for i in 1..=256 {
            let name = format!("policy-{i}");
            let path = bundle.join(&name);
            if !path.try_exists()? {
                break;
            }
            let raw = read(&path, 65536)?;
            last = Some(*blake3::hash(&raw).as_bytes());
            save(&d.join("state"), &name, &raw)?;
        }
        if last != Some(expected) {
            return Err(Error::Stale.into());
        }
    }
    save(d, "mode", b"paused")?;
    execute(home, d, Action::Validate)?;
    fs::rename(d, base)?;
    Ok(())
}

fn copy_manifests(bundle: &Path, d: &Path, root: [u8; 32]) -> Result<()> {
    let mut todo = vec![root];
    let mut seen = BTreeSet::new();
    let mut left = 16 * 1024 * 1024;
    while let Some(h) = todo.pop() {
        if !seen.insert(h) {
            continue;
        }
        if seen.len() > 257 {
            return Err(Error::Limit.into());
        }
        let b = read(&bundle.join("objects").join(hex(h)), left)?;
        if blake3::hash(&b).as_bytes() != &h {
            return Err(Error::Integrity.into());
        }
        left -= b.len() as u64;
        todo.extend(Manifest::parse(&b)?.includes);
        if todo.len() > 65536 {
            return Err(Error::Limit.into());
        }
        save(&d.join("objects"), &hex(h), &b)?;
    }
    Ok(())
}

enum Action<'a> {
    Balance([u8; 32]),
    Drain(Option<([u8; 32], Option<u64>)>),
    LeaveSafe,
    Export(&'a Path),
    Inspect(&'a mut serde_json::Value),
    Apply(&'a Path),
    Renew([u8; 32], &'a [String]),
    Validate,
    Seed(usize, &'a Path),
    Run,
}

fn execute(home: &Path, base: &Path, action: Action<'_>) -> Result<()> {
    execute_config(home, base, action, Settings::load(base)?)
}
fn execute_config(home: &Path, base: &Path, action: Action<'_>, cfg: Settings) -> Result<()> {
    let (secret, journal_key) = identity(home)?;
    let c = &cfg.collection;
    let l = &cfg.local;
    let cat = cfg.preservation(cfg.catalog(base)?)?;
    if c.community_archive != l.community_archive
        || (c.community_archive && c.permissions.is_none())
    {
        return Err("community archive requires local opt-in and permissions".into());
    }
    if l.storage_bytes == 0
        || (l.peers.is_empty() && l.lan_peers.is_empty())
        || (l.lan_group.is_none() && !l.lan_peers.is_empty())
        || (l.lan_group.is_some()
            && !matches!(l.listen.ip(), std::net::IpAddr::V4(ip) if ip.is_private()||ip.is_link_local()||ip.is_loopback()))
        || l.lan_peers
            .iter()
            .any(|id| id == &l.id || l.peers.contains_key(id))
        || l.peers.contains_key(&l.id)
        || (l.listen.port() == 0 && l.lan_group.is_none() && !l.listen.ip().is_loopback())
        || l.peers
            .values()
            .any(|p| p.port() == 0 || p.ip().is_unspecified() || p.ip().is_multicast())
    {
        return Err("invalid peer list, listen address or local storage quota".into());
    }
    let lanes = c.objects[1..]
        .iter()
        .enumerate()
        .map(|(i, (h, n))| {
            Ok(Lane {
                index: i as u8,
                root: bytes(h)?,
                size: *n,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let archive = Archive::new(bytes(&c.objects[0].0)?, c.objects[0].1, &lanes)?;
    let mut campaign = Campaign {
        round: c.round,
        opens: c.opens,
        closes: c.closes,
        expires: c.expires,
        goal: Goal {
            participants: c.participants,
            domains: c.domains,
        },
        keepers: vec![],
        helpers: vec![],
    };
    let mut keys = BTreeMap::new();
    for (id, m) in &c.members {
        keys.insert(id.clone(), bytes(&m.key)?);
        let v = archive.volunteer(id, &m.domain, m.bytes)?;
        if m.helper {
            campaign.helpers.push(v);
        } else {
            campaign.keepers.push(v);
        }
    }

    let objects = base.join("objects");
    let routes: [Routing; 5] = std::array::from_fn(|k| Routing {
        id: l.id.clone(),
        peers: l.peers.keys().chain(&l.lan_peers).cloned().collect(),
        spool: base.join(format!("spool{k}")),
        cache_bytes: 0,
        lifetime: c.ttl,
        hops: 1,
    });
    let relays = routes.each_ref().map(|routing| Relay {
        catalog: &cat,
        policy: cfg.policy(),
        objects: &objects,
        routing,
        quota: 1024 * 1024,
        wanted: &[],
        priority: &[],
    });
    let mut gossip = if let Some(acl) = &c.permissions {
        if !l.tls_required {
            return Err("permissions require TLS".into());
        }
        let open = if c.community_archive {
            Gossip::open_archive
        } else {
            Gossip::open_restricted
        };
        open(
            &campaign,
            &relays[0],
            &base.join("state"),
            &keys,
            c.ttl,
            acl.clone(),
        )?
    } else {
        Gossip::open(&campaign, &relays[0], &base.join("state"), &keys, c.ttl)?
    };
    match action {
        Action::Export(out) => {
            if gossip.revision() == 0 || gossip.member(&l.id).is_none() {
                return Err(Error::Invalid.into());
            }
            let root = cfg.manifest(&cat)?;
            fs::create_dir(out)?;
            fs::create_dir(out.join("objects"))?;
            save(out, "campaign.json", &serde_json::to_vec(c)?)?;
            save(out, "contacts.json", &cat.export()?)?;
            copy_manifests(base, out, root)?;
            for i in 1..=gossip.revision() {
                let name = format!("policy-{i}");
                let raw = read(&base.join("state").join(&name), 65536)?;
                gossip.require_checkpoint(i, *blake3::hash(&raw).as_bytes())?;
                save(out, &name, &raw)?;
            }
            println!(
                "{}",
                json!({"revision":gossip.revision(),"policy_head":hex(gossip.policy_head())})
            );
            return Ok(());
        }
        Action::Balance(head) => {
            gossip.allow_balance(head)?;
            println!("{}", json!({"balancing":true}));
            return Ok(());
        }
        Action::Drain(head) => {
            if let Some((head, retain)) = head {
                if let Some(bytes) = retain {
                    gossip.allow_handoff_to(head, bytes)?
                } else {
                    gossip.allow_handoff(head)?
                }
            } else {
                gossip.cancel_handoff()?
            }
            println!("{}", json!({"draining":gossip.handoff_allowed()?}));
            return Ok(());
        }
        Action::Inspect(report) => {
            if l.archive_permit.is_some() {
                let (root, seq, until) = cat.preserved_release(&cfg.policy())?;
                report["release_seq"] = json!(seq);
                report["preservation"] = json!({"manifest":hex(root),"until":until,"using_permit":matches!(cat.inspect(&cfg.policy()),Err(Error::Stale))});
            }
            if c.community_archive {
                let council = gossip
                    .permissions()
                    .ok_or(Error::Invalid)?
                    .0
                    .iter()
                    .filter(|(_, r)| r.contains(&Right::Manage))
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>();
                report["archive"] = json!({"required":council.len()/2+1,"council":council});
            }
            let [start, end] = gossip.term();
            report["term"] = json!([start, end]);
            report["term_active"] = json!((start..end).contains(&now()));
            report["balancing"] = json!(gossip.balancing()?);
            report["handoff"] = json!(gossip.handoff());
            if let Some(q) = gossip.quorum_status(now())? {
                report["quorum"] = json!(q);
            }
            report["retain_bytes"] = json!(gossip.handoff_target()?);
            report["draining"] = json!(gossip.handoff_allowed()?);
            report["policy_head"] = json!(hex(gossip.policy_head()));
            report["revision"] = json!(gossip.revision());
            let key = hex(secret.verifying_key().to_bytes());
            report["rights"] = json!(gossip.permissions().and_then(|acl| acl.0.get(&key)));
            report["members"] = json!(gossip.members().collect::<Vec<_>>());
            report["storage_bytes"] =
                json!(gossip.member(&l.id).map(|m| m.bytes.min(l.storage_bytes)));
            return Ok(());
        }
        Action::Renew(expected, paths) => {
            if !(1..=256).contains(&paths.len()) {
                return Err(Error::Limit.into());
            }
            let records = paths
                .iter()
                .map(|path| read(Path::new(path), 65536))
                .collect::<Result<Vec<_>>>()?;
            let slices = records.iter().map(Vec::as_slice).collect::<Vec<_>>();
            gossip.renew(&relays[0], &slices, expected)?;
            println!(
                "{}",
                json!({"revision":gossip.revision(),"policy_head":hex(gossip.policy_head()),"term":gossip.term()})
            );
            return Ok(());
        }
        Action::Apply(path) => {
            gossip.apply_update(&relays[0], &read(path, 65536)?)?;
            println!(
                "{}",
                json!({"policy_head":hex(gossip.policy_head()),"revision":gossip.revision()})
            );
            return Ok(());
        }
        _ => {}
    }
    let me = gossip.member(&l.id).ok_or("local ID retired or unknown")?;
    if me.key != hex(secret.verifying_key().to_bytes())
        || (me.bytes == 0 && c.permissions.is_none())
        || (c.permissions.is_none() && me.bytes > l.storage_bytes)
        || l.peers
            .keys()
            .chain(&l.lan_peers)
            .any(|id| !c.members.contains_key(id) && gossip.member(id).is_none())
        || (!me.via.is_empty()
            && !l
                .peers
                .keys()
                .chain(&l.lan_peers)
                .all(|id| me.via.contains(id)))
        || (me.via.is_empty() && l.listen.port() == 0 && l.peers.keys().any(|id| id <= &l.id))
    {
        return Err("invalid peer list, identity or quota".into());
    }
    let ceiling = if c.permissions.is_some() {
        l.storage_bytes
    } else {
        me.bytes
    };
    let budget = if matches!(action, Action::Seed(..)) {
        ceiling.min(me.bytes)
    } else {
        ceiling
    };
    let mut site = Keeper::new(archive.volunteer(&l.id, &me.domain, budget)?);
    if let Some(acl) = gossip.permissions() {
        let local = secret.verifying_key();
        if matches!(action, Action::Seed(..))
            && !(acl.allows(local.as_bytes(), Right::Publish)
                && acl.allows(local.as_bytes(), Right::Store))
        {
            return Err("seed requires publish and store".into());
        }
    }
    let limits = Limits {
        staging_bytes: l.staging_bytes,
        bytes_per_second: l.bytes_per_second,
        timeout: Duration::from_secs(30),
        interval: Duration::from_millis(l.interval_ms),
        active_percent: l.active_percent,
        preservation: Preservation {
            replicas: 1,
            storage_bytes: ceiling,
            upload_bytes: 512 * 1024,
            download_bytes: 512 * 1024,
        },
        repair: Budget {
            write_bytes: 512 * 1024,
            stripes: l.repair_stripes,
        },
    };
    let mut node = Node::new(
        &gossip,
        &secret,
        relays.clone(),
        &base.join("stage"),
        limits,
    )?;
    if me.helper {
        node = node.temporary_helper()?;
    }
    if l.tls_required && c.permissions.is_none() {
        node = node.require_tls()?;
    }
    if let Some(group) = l.lan_group {
        node.enable_lan_discovery(group)?;
    }
    if matches!(action, Action::Validate) {
        return Ok(());
    }
    let pack = |k| base.join(format!("pack{k}"));
    let open = |k: usize| -> std::result::Result<Assembly, Error> {
        let &(root, size) = archive.objects().get(k).ok_or(Error::Invalid)?;
        let j = Journal::open_packed(&pack(k), c.round, journal_key, size.div_ceil(16384))?;
        let t = Target {
            root,
            size,
            scope: *blake3::hash(c.name.as_bytes()).as_bytes(),
            representation: 0,
        };
        let mut a = Assembly::resume(&base.join(format!("output{k}")), t, j, |_, _| true)?;
        a.retain_proofs(64 * 1024 * 1024)?;
        Ok(a)
    };
    for k in 0..5 {
        if pack(k).try_exists()? {
            site.attach(open(k)?)?;
        }
    }
    if matches!(action, Action::LeaveSafe) {
        if !gossip.can_leave(&relays[0], &site)? {
            return Err("handoff incomplete: local fragments may still be needed".into());
        }
        return Ok(());
    }
    let mut previous = status(base)?;
    if let Action::Seed(k, path) = action {
        if me.helper {
            return Err("helpers use temporary journals only".into());
        }
        if site.assembly(k).is_none() {
            site.attach(open(k)?)?;
        }
        let n = site.seed_file(k, path, || false)?;
        previous.totals.seeded += n;
        previous.at = now();
        report(base, &previous)?;
        println!("{}", json!({"seeded":n}));
        return Ok(());
    }
    let listener = TcpListener::bind(l.listen)?;
    let old = &previous.totals;
    let snapshot = |s: &Stats, ready| Status {
        pid: std::process::id(),
        at: now(),
        ready,
        online: s.online.keys().cloned().collect(),
        archive_unproven_bytes: s.archive_unproven_bytes,
        packed_bytes: s.packed_bytes,
        handoff_blocked: s.handoff_blocked,
        copies_only: s.copies_only,
        released_by_peer: s.released_by_peer.clone(),
        handoff_rates: s.handoff_rates.clone(),
        totals: Totals {
            inventory_offers: old.inventory_offers + s.inventory_offers,
            inventory_known: old.inventory_known + s.inventory_known,
            inventory_bytes: old.inventory_bytes + s.inventory_bytes,
            inventory_age_secs: old.inventory_age_secs + s.inventory_age_secs,
            reports: old.reports + s.reports,

            archive_scans: old.archive_scans + s.archive_scans,
            archive_bad_bytes: old.archive_bad_bytes + s.archive_bad_bytes,
            released_bytes: old.released_bytes + s.released_bytes,
            handoff_bytes: old.handoff_bytes + s.handoff_bytes,
            handoff_sent: old.handoff_sent + s.handoff_sent,
            handoff_batches: old.handoff_batches + s.handoff_batches,
            policy_pending: old.policy_pending + s.policy_pending,
            policy_sent: old.policy_sent + s.policy_sent,
            policy_received: old.policy_received + s.policy_received,
            policy_conflicts: old.policy_conflicts + s.policy_conflicts,
            sent: old.sent + s.sent,
            received: old.received + s.received,
            imported: old.imported + s.imported,
            rebuilt: old.rebuilt + s.rebuilt,
            failures: old.failures + s.failures,
            seeded: old.seeded,
        },
    };
    let mut ready = false;
    node.stats.packed_bytes = site.packed_bytes()?;
    report(base, &snapshot(&node.stats, false))?;
    println!(
        "{}",
        json!({"started":std::process::id(),"listen":listener.local_addr()?,"tls_required":l.tls_required})
    );
    io::stdout().flush()?;
    let mut last = Instant::now();
    // A transfer can check cancellation many times per frame. Bound the
    // cost of reopening the CLI control file on busy shared filesystems.
    let mut checked = None::<Instant>;
    let mut stopping = false;
    let result = node.run_observed(
        &listener,
        &l.peers,
        &mut site,
        |_, k| open(k),
        now,
        || {
            if !stopping
                && (c.members.len() <= 33
                    || checked.is_none_or(|t| t.elapsed() >= Duration::from_millis(10)))
            {
                stopping = mode(base).as_deref().ok() != Some("running");
                checked = Some(Instant::now());
            }
            stopping
        },
        |s, healthy| {
            if healthy != ready || last.elapsed() >= Duration::from_secs(1) {
                report(base, &snapshot(s, healthy))?;
                last = Instant::now();
            }
            ready = healthy;
            Ok(())
        },
    );
    node.stats.packed_bytes = site.packed_bytes()?;
    report(base, &snapshot(&node.stats, ready))?;
    result?;
    Ok(())
}

fn run() -> Result<()> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg=="--help" || arg=="-h") {
        println!("{USAGE}");
        return Ok(());
    }
    if matches!(args.as_slice(), [cmd,_,flag,_,..] if cmd=="join" && flag=="--disk") {
        let profile = std::env::var("KN_HOME")
            .or_else(|_| std::env::var("HOME").map(|p| format!("{p}/.kitsunebi-home")))?;
        args.insert(0, profile);
    }
    let [profile, cmd, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let home = Path::new(profile);
    if cmd == "init" && rest.is_empty() {
        init(home)?;
    }
    let (secret, _) = identity(home)?;
    if matches!(cmd.as_str(), "init" | "identity") && rest.is_empty() {
        println!(
            "{}",
            json!({"public_key":hex(secret.verifying_key().to_bytes())})
        );
        return Ok(());
    }
    let subscriptions = home.join("subscriptions");
    match (cmd.as_str(), rest) {
        ("sign-archive-permit", [name, seq, manifest, until]) => {
            let permit = Catalog::sign_archive_permit(
                &secret,
                name,
                seq.parse()?,
                bytes(manifest)?,
                until.parse()?,
            )?;
            println!("{}", json!({"archive_permit":B64.encode(permit)}));
            return Ok(());
        }
        ("archive-assemble", [out, paths @ ..]) => {
            if !(2..=16).contains(&paths.len()) {
                return Err(Error::Invalid.into());
            }
            let votes = paths
                .iter()
                .map(|p| read(Path::new(p), 65536))
                .collect::<Result<Vec<_>>>()?;
            let signed = Permissions::archive_decision(
                &votes.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            )?;
            let mut f = OpenOptions::new().write(true).create_new(true).open(out)?;
            f.write_all(&signed)?;
            f.sync_all()?;
            println!(
                "{}",
                json!({"policy_head":blake3::hash(&signed).to_string(),"votes":votes.len()})
            );
            return Ok(());
        }
        ("sign-rights", [parent, path, out])
        | ("sign-members", [parent, path, _, out])
        | ("sign-archive-renewal", [parent, path, _, _, out])
        | ("sign-renewal", [parent, path, _, _, out]) => {
            let acl: Permissions = serde_json::from_slice(&read(Path::new(path), 65536)?)?;
            let change = if cmd == "sign-members" {
                Some(serde_json::from_slice::<Membership>(&read(
                    Path::new(&rest[2]),
                    65536,
                )?)?)
            } else {
                None
            };
            let signed = if cmd == "sign-archive-renewal" {
                acl.sign_archive_renewal(
                    bytes(parent)?,
                    &secret,
                    rest[2].parse()?,
                    rest[3].parse()?,
                )?
            } else if cmd == "sign-renewal" {
                acl.sign_renewal(bytes(parent)?, &secret, rest[2].parse()?, rest[3].parse()?)?
            } else {
                acl.sign_change(bytes(parent)?, &secret, change)?
            };
            let mut file = OpenOptions::new().write(true).create_new(true).open(out)?;
            file.write_all(&signed)?;
            file.sync_all()?;
            println!(
                "{}",
                json!({"policy_head":blake3::hash(&signed).to_string()})
            );
            return Ok(());
        }
        ("list", []) => {
            for (name, _) in invite::entries(home)? {
                println!("{name}");
            }
            return Ok(());
        }
        ("summary", []) => return invite::summary(home),
        ("trust", [key]) => return invite::trust(home, key),
        ("quota", [size]) => return invite::quota(home, size),
        ("invite", [name, out, pairs @ ..]) => {
            return invite::create(&secret, name, Path::new(out), pairs);
        }
        ("join", [file, flag, size]) if flag == "--disk" => {
            return invite::join(home, Path::new(file), size, false, false);
        }
        ("join", [file, flag, size, opt]) if flag == "--disk" && opt == "--require-tls" => {
            return invite::join(home, Path::new(file), size, true, false);
        }
        ("join", [file, flag, size, opt]) if flag == "--disk" && opt == "--require-permissions" => {
            return invite::join(home, Path::new(file), size, true, true);
        }
        _ => {}
    }
    let [label, extra @ ..] = rest else {
        return Err(USAGE.into());
    };
    let base = invite::resolve(&subscriptions, label)?;
    if extra.is_empty() && base.join("count").is_file() {
        return invite::control(home, &base, label, cmd);
    }
    if let ("subscribe", [bundle, local] | [bundle, local, _]) = (cmd.as_str(), extra) {
        let _guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
        invite::label(label)?;
        install_at(
            home,
            &base,
            Path::new(bundle),
            Path::new(local),
            extra.get(2).map(|s| bytes(s)).transpose()?,
        )?;
        return display(home, &base);
    }
    if !base.symlink_metadata()?.is_dir() {
        return Err("invalid subscription".into());
    }
    if cmd == "status" && extra.is_empty() {
        return display(home, &base);
    }
    if cmd == "_worker" && extra.is_empty() {
        let _held = lock(&base, "worker.lock")?.ok_or("already running")?;
        if mode(&base)? != "running" {
            return Err("start cancelled".into());
        }
        return execute(home, &base, Action::Run);
    }
    let guard = lock(&base, "control.lock")?.ok_or("control busy")?;
    if mode(&base)? == "left" {
        return Err("subscription was left".into());
    }
    if let ("balance", [head]) = (cmd.as_str(), extra) {
        return execute(home, &base, Action::Balance(bytes(head)?));
    }
    if let ("drain", [head] | [head, _]) = (cmd.as_str(), extra) {
        let retain = extra
            .get(1)
            .map(|s| if s == "0" { Ok(0) } else { invite::parse(s) })
            .transpose()?;
        return execute(home, &base, Action::Drain(Some((bytes(head)?, retain))));
    }
    if cmd == "cancel-drain" && extra.is_empty() {
        return execute(home, &base, Action::Drain(None));
    }
    if cmd == "leave-safe" && extra.is_empty() {
        let _held = lock(&base, "worker.lock")?.ok_or("pause after handoff before leaving")?;
        execute(home, &base, Action::LeaveSafe)?;
        save(&base, "mode", b"left")?;
        return display(home, &base);
    }
    if let ("export-members", [path]) = (cmd.as_str(), extra) {
        return execute(home, &base, Action::Export(Path::new(path)));
    }
    if let ("apply-rights", [path]) = (cmd.as_str(), extra) {
        return execute(home, &base, Action::Apply(Path::new(path)));
    }
    if matches!(cmd.as_str(), "pause" | "leave") && extra.is_empty() {
        save(&base, "mode", b"paused")?;
        let start = Instant::now();
        while lock(&base, "worker.lock")?.is_none() {
            if start.elapsed() > Duration::from_secs(35) {
                return Err("stop requested, worker still busy".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        if cmd == "leave" {
            save(&base, "mode", b"left")?;
        }
        return display(home, &base);
    }
    let held = lock(&base, "worker.lock")?.ok_or("already running, pause first")?;
    match (cmd.as_str(), extra) {
        ("renew", [head, paths @ ..]) => {
            if mode(&base)? != "paused" {
                return Err("pause before renewal".into());
            }
            execute(home, &base, Action::Renew(bytes(head)?, paths))
        }
        ("seed", [k, file]) => execute(home, &base, Action::Seed(k.parse()?, Path::new(file))),
        ("configure", [path]) => {
            let mut cfg = Settings::load(&base)?;
            let raw = read(Path::new(path), 65536)?;
            let next: Local = serde_json::from_slice(&raw)?;
            if cfg.local.tls_required && !next.tls_required {
                return Err("cannot downgrade a TLS subscription".into());
            }
            if cfg.local.id != next.id
                || cfg.local.issuer != next.issuer
                || next.minimum_release < cfg.local.minimum_release
                || next.minimum_sources < cfg.local.minimum_sources
            {
                return Err("cannot change identity or lower revision floors".into());
            }
            let _guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
            if let Some(cap) = invite::cap(home)? {
                invite::check(home, cap, Some(&base), invite::cost(&next)?)?;
            }
            cfg.local = next;
            execute_config(home, &base, Action::Validate, cfg)?;
            save(&base, "local.json", &raw)?;
            Ok(())
        }
        ("contacts", [path]) => {
            Settings::load(&base)?
                .catalog(&base)?
                .import(&read(Path::new(path), 16384)?)?;
            Ok(())
        }
        ("run", []) => {
            save(&base, "mode", b"running")?;
            drop(guard);
            execute(home, &base, Action::Run)
        }
        ("start" | "resume", []) => {
            let mut child = Command::new(std::env::current_exe()?);
            child
                .arg(home.canonicalize()?)
                .arg("_worker")
                .arg(label)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(File::create(base.join("worker.log"))?);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                child.process_group(0);
            }
            save(&base, "mode", b"running")?;
            drop(held);
            let mut worker = child.spawn()?;
            let mut line = String::new();
            if io::BufReader::new(worker.stdout.take().ok_or("no worker pipe")?)
                .read_line(&mut line)?
                == 0
            {
                worker.wait()?;
                save(&base, "mode", b"paused")?;
                return Err(
                    String::from_utf8_lossy(&read(&base.join("worker.log"), 65536)?)
                        .into_owned()
                        .into(),
                );
            }
            print!("{line}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("kn-home: {e}");
        std::process::exit(1);
    }
}
