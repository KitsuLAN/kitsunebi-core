// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::lan::{Advertisement, Browser};
use std::{
    env,
    io::{self, Read, Write},
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        #[cfg(feature = "lan-pair")]
        ["fetch-any", dir, interface, hash, size, dest, entries @ ..] => {
            if entries.is_empty() || entries.len() > 32 || entries.len() % 2 != 0 {
                return Err("expected 1..16 HOST.local IP:PORT pairs".into());
            }
            let mut peers = Vec::new();
            for entry in entries.chunks_exact(2) {
                let addr: std::net::SocketAddr = entry[1].parse()?;
                let node =
                    kitsunebi_http::lan::PairedNode::load(dir.as_ref(), entry[0], addr.port())?;
                peers.push((node, addr));
            }
            let root = blake3::Hash::from_hex(hash)?;
            let index = Browser::start(&[interface])?.download_nearby(
                &peers,
                root.into(),
                size.parse()?,
                dest.as_ref(),
                |_, _| true,
            )?;
            println!("verified {size} peer {index}");
        }
        #[cfg(feature = "lan-pair")]
        ["pair", dir, host, port, card, pin] => {
            kitsunebi_http::lan::PairedNode::pair(
                dir.as_ref(),
                host,
                port.parse()?,
                card.as_ref(),
                pin,
            )?;
        }
        #[cfg(feature = "lan-pair")]
        ["fetch", dir, host, port, ip, hash, length, dest, interface] => {
            let port = port.parse()?;
            let address = std::net::SocketAddr::new(ip.parse()?, port);
            let root = blake3::Hash::from_hex(hash)?;
            let length = length.parse()?;
            let node = kitsunebi_http::lan::PairedNode::load(dir.as_ref(), host, port)?;
            if *interface == "--direct" {
                node.direct_session(address, root.into(), length)?
                    .download(dest.as_ref(), None, |_, _| true)?;
                println!("verified {length}");
                return Ok(());
            }
            let mut browser = Browser::start(&[interface])?;
            let start = std::time::Instant::now();
            loop {
                browser.poll(Duration::from_millis(250))?;
                if let Some(session) = browser.candidates().find_map(|candidate| {
                    node.session(candidate, address, root.into(), length).ok()
                }) {
                    session.download(dest.as_ref(), None, |_, _| true)?;
                    println!("verified {length}");
                    break;
                }
                if start.elapsed() >= Duration::from_secs(8) {
                    return Err("no matching LAN address".into());
                }
            }
        }
        ["announce-ip", host, port, ip, names @ ..] => {
            let _ad = Advertisement::bound(names, host, port.parse()?, ip.parse()?)?;
            let _ = io::stdin().read(&mut [0u8])?;
        }
        ["announce", host, port, names @ ..] => {
            let _ad = Advertisement::start(names, host, port.parse()?)?;
            let _ = io::stdin().read(&mut [0u8])?;
        }
        ["browse", names @ ..] => {
            let mut browser = Browser::start(names)?;
            loop {
                if browser.poll(Duration::from_secs(1))? {
                    let mut out = io::stdout().lock();
                    if writeln!(out, "{} candidates", browser.candidates().count()).is_err() {
                        break;
                    }
                    for item in browser.candidates() {
                        if writeln!(out, "{} {} {:?}", item.instance, item.url, item.addresses)
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
        _ => {
            return Err(
                "kn-lan announce HOST.local HTTPS_PORT INTERFACE... | browse INTERFACE...".into(),
            );
        }
    }
    Ok(())
}
