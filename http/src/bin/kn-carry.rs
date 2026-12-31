// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::portable::{Assembly, Exporter};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn restore(args: &[&str], wait: Option<Duration>, peer: Option<(&str, &str, &str)>) -> Result<()> {
    let [hash, size, dest, dirs @ ..] = args else {
        return Err("expected ROOT SIZE DEST DIR...".into());
    };
    if dirs.is_empty() || dirs.len() > 16 {
        return Err("select 1..16 directories".into());
    }
    let root = blake3::Hash::from_hex(hash)?;
    let size = size.parse()?;
    let mut assembly = Assembly::new(dest.as_ref(), root.into(), size)?;
    let mut present = [None; 16];
    let start = Instant::now();
    loop {
        for (i, dir) in dirs.iter().enumerate() {
            let path = Path::new(dir);
            let metadata = match path.symlink_metadata() {
                Ok(m) => m,
                Err(e) if wait.is_some() && e.kind() == std::io::ErrorKind::NotFound => {
                    present[i] = None;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            #[cfg(unix)]
            let id = {
                use std::os::unix::fs::MetadataExt;
                (metadata.dev(), metadata.ino())
            };
            #[cfg(not(unix))]
            let id = metadata.created().ok();
            let stamp = Some((id, metadata.modified().ok()));
            if present[i] != stamp {
                eprintln!("{:?}", assembly.scan(path, |_| true)?);
                present[i] = stamp;
            }
            if assembly.report().missing_bytes == 0 {
                break;
            }
        }
        let Some(limit) = wait else {
            break;
        };
        if assembly.report().missing_bytes == 0 || start.elapsed() >= limit {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    if assembly.report().missing_bytes != 0 {
        #[cfg(feature = "lan-pair")]
        if let Some((trust, host, addr)) = peer {
            let addr: std::net::SocketAddr = addr.parse()?;
            let node = kitsunebi_http::lan::PairedNode::load(trust.as_ref(), host, addr.port())?;
            let session = node.direct_session(addr, root.into(), size)?;
            use kitsunebi_http::portable::delivery::{Plan, Priority, Route};
            let result = assembly.deliver(
                Plan {
                    media: &[],
                    routes: &[Route::Lan(&session)],
                    priority: Priority::Urgent,
                    remote_bytes: size,
                    remote_reads: size.div_ceil(16384),
                    relay: None,
                },
                |_| true,
            )?;
            if let Some(error) = result.last_error {
                return Err(error.into());
            }
            println!(
                "session_data={} response={}",
                session.stats().data_bytes,
                session.stats().response_bytes
            );
        }
        #[cfg(not(feature = "lan-pair"))]
        let _ = peer;
    }
    if assembly.report().missing_bytes != 0 {
        return Err(format!("missing {} bytes", assembly.report().missing_bytes).into());
    }
    println!("{:?}", assembly.publish(|_, _| true)?);
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    state: std::path::PathBuf,
    objects: std::path::PathBuf,
    issuer: String,
    namespace: String,
    name: String,
    #[serde(default)]
    side: String,
    routing: Option<kitsunebi_http::portable::exchange::relay::Routing>,
    #[serde(default)]
    wanted: Vec<String>,
    max_age: u64,
    minimum_release: u64,
    minimum_sources: u64,
    quota: u64,
    #[serde(default)]
    priority: Vec<String>,
}

fn exchange(config: &str, carrier: &str, command: &str, peer: Option<&str>) -> Result<()> {
    use kitsunebi_http::{
        catalog::{Catalog, Policy},
        portable::exchange::{Exchange, Side},
    };
    use std::{
        fs::File,
        io::Read,
        time::{SystemTime, UNIX_EPOCH},
    };
    let mut raw = Vec::new();
    File::open(config)?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > 1024 * 1024 {
        return Err("configuration too large".into());
    }
    let cfg: Settings = serde_json::from_slice(&raw)?;
    let catalog = Catalog::new(&cfg.state, &cfg.issuer, &cfg.namespace, &cfg.name)?;
    if command == "accept" {
        raw.clear();
        File::open(carrier)?.take(16385).read_to_end(&mut raw)?;
        match catalog.import(&raw) {
            Ok(()) => println!("catalog imported"),
            Err(kitsunebi_http::Error::Withdrawn(n)) => println!("withdrawn {n}"),
            Err(e) => return Err(e.into()),
        }
        return Ok(());
    }
    let priority = cfg
        .priority
        .iter()
        .map(|s| blake3::Hash::from_hex(s).map(|h| *h.as_bytes()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let policy = Policy {
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?,
        max_age: cfg.max_age,
        minimum_release: cfg.minimum_release,
        minimum_sources: cfg.minimum_sources,
        allowed: &[],
    };
    if command == "meet" || peer.is_some() {
        use kitsunebi_http::portable::exchange::relay::Relay;
        let wanted = cfg
            .wanted
            .iter()
            .map(|s| blake3::Hash::from_hex(s).map(|h| *h.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let relay = Relay {
            catalog: &catalog,
            policy,
            objects: &cfg.objects,
            quota: cfg.quota,
            routing: cfg.routing.as_ref().ok_or("routing settings required")?,
            wanted: &wanted,
            priority: &priority,
        };
        if command == "meet" {
            println!("{:?}", relay.meet(Path::new(carrier), || false)?);
            return Ok(());
        }
        let peer = peer.ok_or("missing peer")?;
        let result = if command == "send" {
            relay.send(peer, Path::new(carrier), || false)?
        } else {
            relay.receive(peer, Path::new(carrier), || false)?
        };
        println!("{result:?}");
        return Ok(());
    }
    let side = match cfg.side.as_str() {
        "A" => Side::A,
        "B" => Side::B,
        _ => return Err("side must be A or B".into()),
    };
    let trip = Exchange {
        catalog: &catalog,
        policy,
        objects: &cfg.objects,
        side,
        quota: cfg.quota,
        priority: &priority,
    };
    println!("{:?}", trip.sync(Path::new(carrier), || false)?);
    Ok(())
}

fn stage(dir: &str, source: &str) -> Result<()> {
    use std::io::{Read, Write};
    let mut file = std::fs::File::open(source)?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    let mut target = tempfile::NamedTempFile::new_in(dir)?;
    let mut hash = blake3::Hasher::new();
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        target.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
    }
    let root = hash.finalize();
    target.as_file().sync_all()?;
    target.persist(Path::new(dir).join(root.to_hex().as_str()))?;
    println!("{root}");
    Ok(())
}

const USAGE:&str="kn-carry stage OBJECTS FILE... | accept CONFIG CONTACTS | sync CONFIG TRIP.knx
    meet CONFIG DIRECTORY | send CONFIG PEER NEW.knx | receive CONFIG PEER FILE.knx
    pack SOURCE OUT.knt START END [OUT.knt START END ...] | restore ROOT SIZE DEST DIR...
    parity SOURCE DIR MAX_BYTES | recover ROOT SIZE DEST KNT_DIR LANE... (recovery)
    watch SECONDS ROOT SIZE DEST DIR... | hybrid TRUST HOST IP:PORT ROOT SIZE DEST DIR... (lan-pair)";

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["stage", dir, files @ ..] if !files.is_empty() => {
            for file in files {
                stage(dir, file)?;
            }
        }
        ["meet", config, dir] => exchange(config, dir, "meet", None)?,
        ["sync", config, path] => exchange(config, path, "sync", None)?,
        [command @ ("send" | "receive"), config, peer, path] => {
            exchange(config, path, command, Some(peer))?
        }
        ["accept", config, path] => exchange(config, path, "accept", None)?,
        ["pack", source, parts @ ..] if !parts.is_empty() && parts.len() % 3 == 0 => {
            let mut export = Exporter::open(source.as_ref(), 64 * 1024 * 1024, |_, _| true)?;
            let (root, size) = export.identity();
            println!("{} {size}", blake3::Hash::from(root));
            for part in parts.chunks_exact(3) {
                let end = if part[2] == "end" {
                    size
                } else {
                    part[2].parse()?
                };
                let n = export.write(part[0].as_ref(), part[1].parse()?..end, |_, _| true)?;
                println!("{} {n}", part[0]);
            }
        }
        #[cfg(feature = "recovery")]
        ["parity", source, dir, limit] => {
            let mut export = Exporter::open(source.as_ref(), 64 * 1024 * 1024, |_, _| true)?;
            let (root, size) = export.identity();
            let lanes = export.write_recovery(dir.as_ref(), limit.parse()?, |_, _| true)?;
            println!("{} {size}", blake3::Hash::from(root));
            for lane in lanes {
                println!(
                    "{}.kne1 {} {}",
                    lane.index,
                    blake3::Hash::from(lane.root),
                    lane.size
                );
            }
        }
        #[cfg(feature = "recovery")]
        ["recover", hash, size, dest, dir, files @ ..] if (1..=4).contains(&files.len()) => {
            use kitsunebi_http::portable::recovery::Source;
            let mut a = Assembly::new(
                dest.as_ref(),
                blake3::Hash::from_hex(hash)?.into(),
                size.parse()?,
            )?;
            a.scan(dir.as_ref(), |_| true)?;
            let sources: Vec<_> = files.iter().map(|p| Source::File(Path::new(p))).collect();
            let r = a.recover(&sources, |_| true)?;
            println!("{r:?}");
            if r.missing_bytes != 0 {
                return Err(format!("missing {} bytes", r.missing_bytes).into());
            }
            a.publish(|_, _| true)?;
        }
        ["restore", args @ ..] => restore(args, None, None)?,
        ["watch", seconds, args @ ..] => {
            restore(args, Some(Duration::from_secs(seconds.parse()?)), None)?
        }
        #[cfg(feature = "lan-pair")]
        ["hybrid", trust, host, addr, args @ ..] => restore(args, None, Some((trust, host, addr)))?,
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
