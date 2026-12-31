// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use std::path::PathBuf;

const MAX: u64 = 32 * 1024 * 1024;
const ITEMS: usize = 32;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    group: String,
    items: Vec<Item>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    campaign: Collection,
    local: Local,
    contacts: String,
    objects: BTreeMap<String, String>,
}

pub(super) fn label(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("invalid subscription label".into());
    }
    Ok(())
}
fn count(dir: &Path) -> Result<usize> {
    let n = std::str::from_utf8(&read(&dir.join("count"), 8)?)?.parse()?;
    if !(1..=ITEMS).contains(&n) {
        return Err(Error::Limit.into());
    }
    Ok(n)
}
pub(super) fn resolve(root: &Path, name: &str) -> Result<PathBuf> {
    if let Some((group, index)) = name.split_once('.') {
        label(group)?;
        let n = index.parse::<usize>()?;
        let dir = root.join(group);
        if index != n.to_string() || n == 0 || n > count(&dir)? {
            return Err("invalid collection index".into());
        }
        return Ok(dir.join(index));
    }
    label(name)?;
    Ok(root.join(name))
}
pub(super) fn entries(home: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(home.join("subscriptions"))? {
        let e = entry?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| "invalid directory")?;
        if !e.file_type()?.is_dir() || name.starts_with('.') {
            continue;
        }
        label(&name)?;
        if e.path().join("count").try_exists()? {
            for i in 1..=count(&e.path())? {
                out.insert(format!("{name}.{i}"), e.path().join(i.to_string()));
            }
        } else {
            out.insert(name, e.path());
        }
    }
    Ok(out)
}

pub(super) fn parse(s: &str) -> Result<u64> {
    let (n, unit) = s.split_at(s.bytes().take_while(u8::is_ascii_digit).count());
    let scale = match unit {
        "" | "B" => 1,
        "KiB" => 1024,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => return Err("use bytes, KiB, MiB, GiB or TiB".into()),
    };
    n.parse::<u64>()?
        .checked_mul(scale)
        .filter(|n| *n > 0)
        .ok_or_else(|| Error::Limit.into())
}
pub(super) fn cap(home: &Path) -> Result<Option<u64>> {
    let path = home.join("disk");
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(parse(std::str::from_utf8(&read(&path, 32)?)?)?))
}
pub(super) fn cost(l: &Local) -> Result<u64> {
    l.storage_bytes
        .checked_add(l.staging_bytes)
        .ok_or_else(|| Error::Limit.into())
}
pub(super) fn check(home: &Path, limit: u64, exclude: Option<&Path>, mut n: u64) -> Result<u64> {
    for path in entries(home)?.values() {
        if Some(path.as_path()) != exclude {
            n = n
                .checked_add(cost(&Settings::load(path)?.local)?)
                .ok_or(Error::Limit)?;
        }
    }
    if n > limit {
        return Err(format!("profile needs {n} bytes, disk limit {limit}").into());
    }
    Ok(n)
}
pub(super) fn quota(home: &Path, size: &str) -> Result<()> {
    let _guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
    let limit = parse(size)?;
    check(home, limit, None, 0)?;
    save(home, "disk", limit.to_string().as_bytes())?;
    Ok(())
}
fn human(n: u128) -> String {
    let mut value = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] {
        if value < 1024.0 {
            return format!("{value:.2} {unit}");
        }
        value /= 1024.;
    }
    format!("{n} B")
}
pub(super) fn summary(home: &Path) -> Result<()> {
    let _guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
    let mut total = [0u128; 5];
    for (name, path) in entries(home)? {
        let s = status(&path)?;
        let t = s.totals;
        let running = lock(&path, "worker.lock")?.is_none();
        let state = if running {
            "running".to_string()
        } else if mode(&path)? == "running" {
            "stopped".into()
        } else {
            mode(&path)?
        };
        println!(
            "{name}  {state}  transport={}  ready={}  sent={}  received={}  failures={}",
            if Settings::load(&path)?.local.tls_required {
                "TLS1.3"
            } else {
                "plain"
            },
            running && s.ready,
            human(t.sent.into()),
            human(t.received.into()),
            t.failures
        );
        for (sum, v) in total
            .iter_mut()
            .zip([t.sent, t.received, t.seeded, t.imported, t.rebuilt])
        {
            *sum += u128::from(v);
        }
    }
    println!(
        "Total  sent={}  received={}  seeded={}  imported={}  rebuilt={}",
        human(total[0]),
        human(total[1]),
        human(total[2]),
        human(total[3]),
        human(total[4])
    );
    println!(
        "Reserved {} / {}",
        human(check(home, u64::MAX, None, 0)?.into()),
        cap(home)?
            .map(|v| human(v.into()))
            .unwrap_or("unlimited".into())
    );
    Ok(())
}

pub(super) fn trust(home: &Path, key: &str) -> Result<()> {
    let k = VerifyingKey::from_bytes(&bytes(key)?).map_err(|_| Error::Invalid)?;
    if k.is_weak() {
        return Err(Error::Invalid.into());
    }
    let _guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
    save(home, "organizer", k.as_bytes())?;
    Ok(())
}
fn validate(inv: &Invitation, signer: &VerifyingKey) -> Result<u64> {
    label(&inv.group)?;
    if !(1..=ITEMS).contains(&inv.items.len()) {
        return Err(Error::Limit.into());
    }
    let mut seen = BTreeSet::new();
    let mut recipient = None;
    let mut sum = 0u64;
    for item in &inv.items {
        let l = &item.local;
        let c = &item.campaign;
        if c.community_archive || l.community_archive {
            return Err("community archives require explicit local subscription".into());
        }
        if let Some(acl) = &c.permissions {
            acl.check_manager(signer)?;
            if !l.tls_required {
                return Err("permissions require TLS".into());
            }
        }
        let key = bytes(&c.members.get(&l.id).ok_or("unknown member")?.key)?;
        if recipient.replace(key).is_some_and(|old| old != key)
            || !seen.insert((&l.issuer, &c.name, c.round, &c.objects[0]))
        {
            return Err("mixed recipients or duplicate campaign".into());
        }
        if l.listen != SocketAddr::from(([127, 0, 0, 1], 0))
            || l.lan_group.is_some()
            || !l.lan_peers.is_empty()
            || l.peers.is_empty()
            || l.peers.keys().any(|id| id <= &l.id)
        {
            return Err("invited member must dial higher peer IDs".into());
        }
        sum = sum.checked_add(cost(l)?).ok_or(Error::Limit)?;
    }
    Ok(sum)
}
pub(super) fn create(secret: &SigningKey, name: &str, out: &Path, pairs: &[String]) -> Result<()> {
    if pairs.len() % 2 != 0 || pairs.len() > 2 * ITEMS {
        return Err(USAGE.into());
    }
    let mut inv = Invitation {
        group: name.to_owned(),
        items: vec![],
    };
    let mut left = MAX;
    for pair in pairs.chunks_exact(2) {
        let dir = Path::new(&pair[0]);
        let mut local: Local = serde_json::from_slice(&read(Path::new(&pair[1]), 65536)?)?;
        local.listen = SocketAddr::from(([127, 0, 0, 1], 0));
        let campaign = serde_json::from_slice(&read(&dir.join("campaign.json"), 65536)?)?;
        let contacts = String::from_utf8(read(&dir.join("contacts.json"), 16384)?)?;
        let mut objects = BTreeMap::new();
        for entry in fs::read_dir(dir.join("objects"))? {
            let path = entry?.path();
            if objects.len() >= 257 {
                return Err(Error::Limit.into());
            }
            let raw = read(&path, left.min(16 * 1024 * 1024))?;
            left -= raw.len() as u64;
            let hash = blake3::hash(&raw).to_string();
            if path.file_name() != Some(hash.as_ref()) {
                return Err(Error::Integrity.into());
            }
            Manifest::parse(&raw)?;
            objects.insert(hash, String::from_utf8(raw)?);
        }
        inv.items.push(Item {
            campaign,
            contacts,
            objects,
            local,
        });
    }
    let reserved = validate(&inv, &secret.verifying_key())?;
    let mut data = b"KNI1".to_vec();
    serde_json::to_writer(&mut data, &inv)?;
    if data.len() + 64 > MAX as usize {
        return Err(Error::Limit.into());
    }
    let sig = secret.sign(&data);
    let mut f = NamedTempFile::new_in(out.parent().unwrap_or(Path::new(".")))?;
    f.write_all(&data)?;
    f.write_all(&sig.to_bytes())?;
    f.as_file().sync_all()?;
    f.persist_noclobber(out)?;
    println!(
        "{}",
        json!({"organizer":hex(secret.verifying_key().to_bytes()),"files":inv.items.len(),"reserved":reserved,"all_permissions":inv.items.iter().all(|i|i.campaign.permissions.is_some()),"all_tls":inv.items.iter().all(|i|i.local.tls_required)})
    );
    Ok(())
}

pub(super) fn join(
    home: &Path,
    file: &Path,
    size: &str,
    require_tls: bool,
    require_permissions: bool,
) -> Result<()> {
    let limit = parse(size)?;
    let raw = read(file, MAX)?;
    if raw.len() < 68 || !raw.starts_with(b"KNI1") {
        return Err(Error::Invalid.into());
    }
    let (data, sig) = raw.split_at(raw.len() - 64);
    let guard = lock(home, "subscribe.lock")?.ok_or("profile busy")?;
    let pin = read(&home.join("organizer"), 32)
        .map_err(|_| "pin the organizer first with HOME trust PUBLIC_KEY")?;
    let key = VerifyingKey::from_bytes(pin.as_slice().try_into()?).map_err(|_| Error::Invalid)?;
    key.verify_strict(
        data,
        &Signature::from_slice(sig).map_err(|_| Error::Invalid)?,
    )
    .map_err(|_| Error::Integrity)?;
    let inv: Invitation = serde_json::from_slice(&data[4..])?;
    let extra = validate(&inv, &key)?;
    if require_permissions && inv.items.iter().any(|i| i.campaign.permissions.is_none()) {
        return Err("every invited subscription must include permissions".into());
    }
    if require_tls && inv.items.iter().any(|item| !item.local.tls_required) {
        return Err("every invited subscription must require TLS".into());
    }
    let root = home.join("subscriptions");
    let base = root.join(&inv.group);
    if base.try_exists()? {
        return Err("collection already exists".into());
    }
    if cap(home)?.is_some_and(|old| old != limit) {
        return Err("different disk limit, change it explicitly with quota".into());
    }
    check(home, limit, None, extra)?;
    let stage = tempfile::tempdir_in(&root)?;
    for (i, item) in inv.items.iter().enumerate() {
        let bundle = tempfile::tempdir_in(home)?;
        let d = bundle.path();
        fs::create_dir(d.join("objects"))?;
        save(d, "campaign.json", &serde_json::to_vec(&item.campaign)?)?;
        save(d, "contacts.json", item.contacts.as_bytes())?;
        save(d, "local.json", &serde_json::to_vec(&item.local)?)?;
        if item.objects.len() > 257 {
            return Err(Error::Limit.into());
        }
        for (h, m) in &item.objects {
            if h != &blake3::hash(m.as_bytes()).to_string() {
                return Err(Error::Integrity.into());
            }
            save(&d.join("objects"), h, m.as_bytes())?;
        }
        install(
            home,
            &stage.path().join((i + 1).to_string()),
            d,
            &d.join("local.json"),
        )?;
    }
    save(
        stage.path(),
        "count",
        inv.items.len().to_string().as_bytes(),
    )?;
    save(home, "disk", limit.to_string().as_bytes())?;
    fs::rename(stage.path(), &base)?;
    drop(guard);
    control(home, &base, &inv.group, "start")
}
pub(super) fn control(home: &Path, base: &Path, name: &str, cmd: &str) -> Result<()> {
    if !matches!(cmd, "start" | "resume" | "pause" | "leave") {
        return Err(USAGE.into());
    }
    let _guard = lock(base, "group.lock")?.ok_or("collection busy")?;
    let exe = std::env::current_exe()?;
    let mut started: Vec<String> = vec![];
    let mut failed = false;
    let mut eligible = false;
    for i in 1..=count(base)? {
        let id = format!("{name}.{i}");
        let path = base.join(i.to_string());
        if mode(&path)? == "left" {
            continue;
        }
        eligible = true;
        if matches!(cmd, "start" | "resume") && lock(&path, "worker.lock")?.is_none() {
            continue;
        }
        if Command::new(&exe)
            .arg(home)
            .args([cmd, &id])
            .status()
            .is_ok_and(|s| s.success())
        {
            started.push(id);
        } else {
            failed = true;
            if matches!(cmd, "start" | "resume") {
                for id in started {
                    let _ = Command::new(&exe).arg(home).args(["pause", &id]).status();
                }
                break;
            }
        }
    }
    if !eligible && matches!(cmd, "start" | "resume") {
        return Err("collection was left".into());
    }
    if failed {
        return Err(
            format!("collection {name} retained, check individual status before retry").into(),
        );
    }
    Ok(())
}
