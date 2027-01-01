// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::FilePack;
use serde_json::json;
use std::io::{self, Write};
use std::path::Path;

const USAGE: &str = "kn-pack create DIR FILE | list FILE ROOT | cat FILE ROOT NAME | upload|mount|unpack FILE ROOT BASE NS | import FILE ROOT BASE NS BUDGET [--check]\nNetwork commands read the upload passport on stdin, then the read passport for --check.";
fn token() -> Result<String, io::Error> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim().is_empty() {
        return Err(io::Error::other("missing passport on stdin"));
    }
    Ok(line.trim().to_owned())
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    let open = |path: &str, root: &str| -> Result<FilePack, Box<dyn std::error::Error>> {
        Ok(FilePack::open(
            Path::new(path),
            *blake3::Hash::from_hex(root)?.as_bytes(),
        )?)
    };
    match a.as_slice() {
        ["--help"] => println!("{USAGE}"),
        ["create", dir, file] => println!(
            "{}",
            blake3::Hash::from(FilePack::create(Path::new(dir), Path::new(file))?)
        ),
        ["list", file, root] => {
            let p = open(file, root)?;
            let mut out = io::BufWriter::new(io::stdout().lock());
            for e in p.entries() {
                writeln!(
                    out,
                    "{}",
                    json!({"name":e.name,"offset":e.offset,"size":e.size,"blake3":blake3::Hash::from(e.hash).to_string()})
                )?;
            }
            out.flush()?;
        }
        ["cat", file, root, name] => {
            let mut p = open(file, root)?;
            let i = p
                .entries()
                .binary_search_by(|e| e.name.as_str().cmp(name))
                .map_err(|_| "entry not found")?;
            io::stdout().lock().write_all(&p.read(i)?)?;
        }
        [mode @ ("mount" | "unpack"), file, root, base, ns] => {
            let mut p = open(file, root)?;
            let client = shared::client(base)?;
            let write = token()?;
            let manifest = if *mode == "mount" {
                let h = blake3::Hash::from(p.upload(&client, ns, &write)?).to_string();
                let raw = serde_json::to_vec(
                    &json!({"files":[{"blake3":h,"path":"mount.knf","size":std::fs::metadata(file)?.len()}],"format":"kitsunebi-release/1","name":"knf-mount","version":h}),
                )?;
                client.upload(ns, &write, &raw)?
            } else {
                p.unpack(&client, ns, &write)?
            };
            println!("{}", blake3::Hash::from(manifest));
        }
        ["upload", file, root, base, ns] => {
            let mut p = open(file, root)?;
            println!(
                "{}",
                blake3::Hash::from(p.upload(&shared::client(base)?, ns, &token()?)?)
            );
        }
        ["import", file, root, base, ns, budget, options @ ..]
            if matches!(options, [] | ["--check"]) =>
        {
            let mut p = open(file, root)?;
            let write = token()?;
            let read = (!options.is_empty()).then(token).transpose()?;
            let r = p.import(
                &shared::client(base)?,
                ns,
                read.as_deref(),
                &write,
                budget.parse()?,
            )?;
            println!(
                "{}",
                json!({"files":p.entries().len(),"unique":r.unique,"present":r.present,"uploaded":r.uploaded,"uploaded_bytes":r.uploaded_bytes})
            );
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        shared::report(e.as_ref());
        std::process::exit(1);
    }
}

mod shared;
