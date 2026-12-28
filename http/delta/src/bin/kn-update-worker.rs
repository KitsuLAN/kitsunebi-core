// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private port protocol. The supervisor owns an isolated working directory.
use kitsunebi_delta::{
    delta,
    update::{Object, Update},
};
use std::{
    env,
    fs::File,
    io::{self, BufReader, Read, Write},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An Erlang port closes stdin on supervisor loss, cancellation or timeout.
    std::thread::spawn(|| {
        let _ = io::stdin().read_exact(&mut [0]);
        std::process::exit(2)
    });
    let args: Vec<_> = env::args().collect();
    let id = |i: usize| -> Result<Object, Box<dyn std::error::Error>> {
        Ok((
            *blake3::Hash::from_hex(&args[i])?.as_bytes(),
            args[i + 1].parse()?,
        ))
    };
    if args.len() == 8 && args[1] == "apply" {
        delta::replay(
            id(2)?,
            id(4)?,
            id(6)?,
            File::open("a")?,
            File::open("knd1")?,
            File::create_new("b")?,
            |_, _| true,
        )?;
        return Ok(());
    }
    if args.len() != 6 {
        return Err("expected mode and two object identities".into());
    }
    let (a, b) = (id(2)?, id(4)?);
    if args[1] == "rolling" {
        kitsunebi_delta::rolling::build(
            b,
            BufReader::new(File::open("b")?),
            io::BufWriter::new(File::create_new("krs1")?),
        )?;
        return Ok(());
    }
    if args[1] == "bootstrap" || args[1] == "range" {
        let old = || File::open("a");
        let new = || File::open("b");
        let mut out = File::create_new("knd1")?;
        let (source, target, stats) = if args[1] == "bootstrap" {
            let empty = (*blake3::hash(&[]).as_bytes(), 0);
            let stats = delta::build_with_spans(empty, b, [], old()?, new()?, &mut out)?;
            (empty, b, stats)
        } else {
            let mut local = Update::build(old()?, new()?)?;
            local.refine(old()?, new()?)?;
            (
                local.previous(),
                local.target(),
                delta::build(&local, old()?, new()?, &mut out)?,
            )
        };
        let hash = *blake3::Hash::from_hex(stats.root)?.as_bytes();
        delta::replay(
            source,
            target,
            (hash, stats.size),
            old()?,
            File::open("knd1")?,
            io::sink(),
            |_, _| true,
        )?;
        if args[1] == "bootstrap" {
            delta::bootstrap_index(
                b,
                (hash, stats.size),
                File::open("knd1")?,
                io::BufWriter::new(File::create_new("kbi1")?),
            )?;
        }
        return Ok(());
    }
    let mut map = Update::from_indexes(
        a,
        b,
        BufReader::new(File::open("a.idx")?),
        BufReader::new(File::open("b.idx")?),
    )?;
    if args[1] == "delta" || args[1] == "analyze" {
        let old = || File::open("a");
        let new = || File::open("b");
        map.refine(old()?, new()?)?;
        let mut patch = File::create_new("knd1")?;
        let mut stats = delta::build(&map, old()?, new()?, &mut patch)?;
        // Hints only affect encoding. Keep the generic patch if it is smaller.
        if args[1] == "analyze" {
            let mut hints = Vec::new();
            File::open("spans")?
                .take(24 * 65536 + 1)
                .read_to_end(&mut hints)?;
            if hints.len() % 24 != 0 {
                return Err("invalid spans".into());
            }
            let spans = hints.chunks_exact(24).map(|r| delta::Span {
                source: u64::from_le_bytes(r[..8].try_into().unwrap()),
                target: u64::from_le_bytes(r[8..16].try_into().unwrap()),
                len: u64::from_le_bytes(r[16..].try_into().unwrap()),
            });
            let candidate = delta::build_with_spans(
                a,
                b,
                spans,
                old()?,
                new()?,
                File::create_new("candidate")?,
            )?;
            if candidate.size < stats.size {
                drop(patch);
                std::fs::rename("candidate", "knd1")?;
                stats = candidate;
            }
        }
        let hash = *blake3::Hash::from_hex(stats.root)?.as_bytes();
        delta::replay(
            a,
            b,
            (hash, stats.size),
            old()?,
            File::open("knd1")?,
            io::sink(),
            |_, _| true,
        )?;
    } else if args[1] != "map" {
        return Err("unknown mode".into());
    }
    if map.run_count() > 0 {
        File::create_new("knm1")?.write_all(&map.encode())?;
    }
    Ok(())
}
