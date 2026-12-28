// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline comparison and certification of an immutable object transition.
use kitsunebi_http::delta::{self, Policy};
use kitsunebi_http::update::{MAX_BYTES, Update};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;

mod release;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().collect();
    if args
        .get(1)
        .is_some_and(|s| s == "release" || s == "release-delta")
    {
        return release::check(&args);
    }
    let delta = args
        .get(1)
        .is_some_and(|s| s == "delta" || s == "certify-delta");
    if !(5..=if delta { 9 } else { 8 }).contains(&args.len())
        || (!delta && args[1] != "analyze" && args[1] != "certify")
    {
        return Err("kn-update analyze|certify|delta|certify-delta OLD NEW OUTPUT [request_price [read_MiB_price [max_data_bytes [delta_max_temp]]]]".into());
    }
    let price = |i: usize, default: u64| {
        args.get(i)
            .map(|s| s.to_string_lossy().parse::<u64>())
            .unwrap_or(Ok(default))
    };
    let (request, read, limit) = (price(5, 0)?, price(6, 0)?, price(7, u64::MAX)?);
    let path = Path::new(&args[4]);
    let open = |i: usize| File::open(&args[i]);
    let mut generated = Update::build(open(2)?, open(3)?)?;
    let certify = args[1] == "certify";
    generated.refine(open(2)?, open(3)?)?;
    if delta {
        let policy = Policy {
            request_price: request,
            read_mib_price: read,
            max_data: limit,
            max_temp: price(8, u64::MAX)?,
        };
        let report = generated.analyze(open(2)?, open(3)?)?;
        let mut tmp = if args[1] == "delta" {
            Some(NamedTempFile::new_in(
                path.parent().unwrap_or(Path::new(".")),
            )?)
        } else {
            None
        };
        let patch = match tmp.as_mut() {
            Some(out) => delta::build(&generated, open(2)?, open(3)?, out)?,
            None => delta::build(&generated, open(2)?, open(3)?, std::io::sink())?,
        };
        let file = match &tmp {
            Some(t) => t.reopen()?,
            None => File::open(path)?,
        };
        let id = (*blake3::Hash::from_hex(&patch.root)?.as_bytes(), patch.size);
        delta::replay(
            generated.previous(),
            generated.target(),
            id,
            open(2)?,
            file,
            std::io::sink(),
            |_, _| true,
        )?;
        let cost = patch.cost(generated.previous().1);
        let (route, offer) = delta::compare(&report, &cost, policy)?;
        if let Some(t) = tmp {
            t.persist_noclobber(path)?;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "analysis":report,"patch":patch,"delta":cost,"route":route,"selected":offer,
                "score":offer.score(policy).to_string()
            }))?
        );
        return Ok(());
    }
    let bytes = if certify {
        let mut raw = Vec::new();
        File::open(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw != generated.encode() {
            return Err("map differs from reproducible build".into());
        }
        raw
    } else {
        generated.encode()
    };
    let map = Update::decode(&bytes, generated.previous(), generated.target())?;
    let report = map.analyze(open(2)?, open(3)?)?;
    let (route, cost) = report.choose(request, read);
    let pass = cost.data_bytes <= limit;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "analysis":report,"route":route,"score":cost.score(request,read).to_string(),
            "request_price":request,"read_mib_price":read,"within_budget":pass
        }))?
    );
    if !pass {
        return Err("data budget exceeded".into());
    }
    if !certify {
        let mut tmp = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        tmp.write_all(&bytes)?;
        tmp.persist_noclobber(path)?;
    }
    Ok(())
}
