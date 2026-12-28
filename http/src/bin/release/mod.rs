// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline object directory. Manifest paths are keys, never local file names.
use kitsunebi_core::release::{MAX_FILES, Manifest};
use kitsunebi_http::delta;
use kitsunebi_http::update::{Cost, Object, Update};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
    io::Read,
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Digest = [u8; 32];

fn hex(root: Digest) -> String {
    blake3::Hash::from(root).to_string()
}
fn open(dir: &Path, root: Digest) -> Result<File> {
    let file = File::open(dir.join(hex(root)))?;
    if !file.metadata()?.is_file() {
        return Err("expected regular object".into());
    }
    Ok(file)
}

fn load(dir: &Path, root: Digest) -> Result<BTreeMap<String, Object>> {
    let mut files = BTreeMap::new();
    let mut checked = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(h) = todo.pop() {
        if !seen.insert(h) {
            continue;
        }
        if seen.len() > 4096 {
            return Err("manifest limit".into());
        }
        let mut buf = Vec::new();
        open(dir, h)?.take((32 << 20) + 1).read_to_end(&mut buf)?;
        if buf.len() > 32 << 20 || blake3::hash(&buf).as_bytes() != &h {
            return Err("invalid manifest object".into());
        }
        let doc = Manifest::parse(&buf)?;
        todo.extend(doc.includes);
        for f in doc.files {
            let obj = (f.blake3, f.size);
            if files.insert(f.path, obj).is_some_and(|v| v != obj) {
                return Err("conflicting included paths".into());
            }
            if files.len() > MAX_FILES {
                return Err("release file limit".into());
            }
            if let Some(size) = checked.get(&f.blake3) {
                if *size != f.size {
                    return Err("conflicting sizes".into());
                }
                continue;
            }
            let mut hash = blake3::Hasher::new();
            if std::io::copy(&mut open(dir, f.blake3)?, &mut hash)? != f.size
                || hash.finalize().as_bytes() != &f.blake3
            {
                return Err(format!("invalid blob {}", hex(f.blake3)).into());
            }
            checked.insert(f.blake3, f.size);
        }
    }
    Ok(files)
}

pub fn check(args: &[OsString]) -> Result<()> {
    if !(5..=6).contains(&args.len()) {
        return Err("kn-update release STORE OLD_ROOT NEW_ROOT [max_data_bytes]".into());
    }
    let dir = Path::new(&args[2]);
    let root = |i: usize| {
        blake3::Hash::from_hex(args[i].to_string_lossy().as_bytes()).map(|v| *v.as_bytes())
    };
    let limit = args
        .get(5)
        .map(|s| s.to_string_lossy().parse::<u64>())
        .transpose()?
        .unwrap_or(u64::MAX);
    let old = load(dir, root(3)?)?;
    let new = load(dir, root(4)?)?;
    let have: BTreeSet<_> = old.values().copied().collect();
    let mut unique = BTreeMap::new();
    for (path, obj) in &new {
        let prev = unique.entry(*obj).or_insert(None);
        if prev.is_none() {
            *prev = old.get(path).copied()
        }
    }
    let mut sum = Cost::default();
    let mut size = 0u64;
    let mut rows = Vec::new();
    for (target, prev) in unique {
        let (h, n) = target;
        size = size.checked_add(n).ok_or("release size overflow")?;
        if have.contains(&target) {
            rows.push(json!({"target":hex(h),"route":"local","size":n}));
            continue;
        }
        let full = Cost::full(n);
        let mut patch = None;
        let report = if let Some(source) = prev {
            let input = || open(dir, source.0);
            let output = || open(dir, h);
            let mut map = Update::build(input()?, output()?)?;
            if map.previous() != source || map.target() != target {
                return Err("object changed".into());
            }
            map.refine(input()?, output()?)?;
            if args[1] == "release-delta" {
                patch = Some(delta::build(&map, input()?, output()?, std::io::sink())?);
            }
            Some(map.analyze(input()?, output()?)?)
        } else {
            None
        };
        let (mut route, mut cost) = report.as_ref().map_or(("full", &full), |r| r.choose(0, 0));
        let delta = patch.as_ref().zip(prev).map(|(p, a)| p.cost(a.1));
        if let Some(d) = &delta {
            if d.score(0, 0) < cost.score(0, 0) {
                route = "delta";
                cost = d;
            }
        }
        sum.data_bytes += cost.data_bytes;
        sum.proof_bytes += cost.proof_bytes;
        sum.metadata_bytes += cost.metadata_bytes;
        sum.requests += cost.requests;
        sum.local_bytes += cost.local_bytes;
        let mut row = json!({"target":hex(h),"size":n,"previous":prev.map(|p|hex(p.0)),"route":route,"cost":cost});
        if route == "delta" {
            row["patch"] = json!(patch);
        }
        rows.push(row);
    }
    println!(
        "{}",
        json!({"old":hex(root(3)?),"new":hex(root(4)?),"files":new.len(),"unique_bytes":size,
        "objects":rows,"cost":sum,"within_budget":sum.data_bytes<=limit})
    );
    if sum.data_bytes > limit {
        return Err("release data budget exceeded".into());
    }
    Ok(())
}
