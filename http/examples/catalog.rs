// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{
    Access, Client,
    catalog::{Catalog, Policy},
};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [cmd, state, issuer, ns, name, path, rest @ ..] = args.as_slice() else {
        return Err("export STATE ISSUER NS NAME FILE ORIGIN | inspect STATE ISSUER NS NAME FILE MAX_AGE_SECONDS | read STATE ISSUER NS NAME FILE MAX_AGE_SECONDS URL...".into());
    };
    let catalog = Catalog::new(state, issuer, ns, name)?;
    match (cmd.as_str(), rest) {
        ("export", [origin]) => {
            catalog.refresh(&Client::new(origin)?)?;
            let bytes = catalog.export()?;
            let mut file = File::create_new(path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            println!("{} bytes", bytes.len());
        }
        ("inspect" | "read", [age, endpoints @ ..]) => {
            let mut bytes = Vec::new();
            File::open(path)?.take(16385).read_to_end(&mut bytes)?;
            catalog.import(&bytes)?;
            let addresses: Vec<_> = endpoints.iter().map(String::as_str).collect();
            let policy = Policy {
                now: SystemTime::now()
                    .duration_since(UNIX_EPOCH)?
                    .as_secs()
                    .try_into()?,
                max_age: age.parse()?,
                minimum_release: 1,
                minimum_sources: 1,
                allowed: &addresses,
            };
            if cmd == "inspect" {
                let (pointer, contacts) = catalog.inspect(&policy)?;
                println!("release {} contacts {}", pointer.seq, contacts.seq);
                for url in contacts.sources {
                    println!("{url:?}");
                }
                return Ok(());
            }
            let first = addresses
                .first()
                .ok_or("supply at least one approved URL")?;
            let result = catalog.resolve(&Client::new(first)?, &policy)?;
            println!(
                "release {} contacts {} files {}",
                result.pointer.seq,
                result.sources_seq,
                result.manifest.files.len()
            );
            if let Some(file) = result.manifest.files.iter().find(|f| f.size != 0) {
                let blob = result.client.blob(file.blake3, file.size, Access::Public)?;
                let verified = blob.session(0)?.read(0..file.size.min(16384), None)?;
                println!("verified {} bytes", verified.len());
            }
        }
        _ => return Err("invalid command or missing arguments".into()),
    }
    Ok(())
}
