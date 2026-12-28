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
    let mut map = Update::from_indexes(
        a,
        b,
        BufReader::new(File::open("a.idx")?),
        BufReader::new(File::open("b.idx")?),
    )?;
    if args[1] == "delta" {
        let old = || File::open("a");
        let new = || File::open("b");
        map.refine(old()?, new()?)?;
        let mut patch = File::create_new("knd1")?;
        let stats = delta::build(&map, old()?, new()?, &mut patch)?;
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
