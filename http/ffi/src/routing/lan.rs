// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::lan::{Advertisement, Browser, PairedNode, ScopedIp};
use std::net::SocketAddr;

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_lan_advertise(
    names: *const *const c_char,
    n: usize,
    host: *const c_char,
    port: u16,
    ip: *const c_char,
    out: Out<'_, *mut Advertisement>,
) -> Status {
    handle(out, || unsafe {
        let names = urls(names, n)?;
        let host = string(host)?;
        if ip.is_null() {
            Advertisement::start(&names, host, port)
        } else {
            Advertisement::bound(
                &names,
                host,
                port,
                string(ip)?.parse().map_err(|_| Error::Invalid)?,
            )
        }
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_lan_browse(
    names: *const *const c_char,
    n: usize,
    out: Out<'_, *mut Browser>,
) -> Status {
    handle(out, || Browser::start(&unsafe { urls(names, n)? }))
}
#[unsafe(no_mangle)]
extern "C" fn kn_lan_attach(b: Option<&mut Browser>, d: Option<&Discovery>) -> Status {
    run(|| {
        let b = b.ok_or(Error::Invalid)?;
        if let Some(d) = d {
            b.attach(d)
        } else {
            b.detach();
            Ok(())
        }
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_lan_poll(b: Option<&mut Browser>, ms: u32, out: Out<'_, u32>) -> Status {
    output(out, || {
        Ok(b.ok_or(Error::Invalid)?.poll(millis(ms))?.into())
    })
}
type Visit = extern "C" fn(*mut c_void, Text, Text, Text) -> i32;
#[unsafe(no_mangle)]
extern "C" fn kn_lan_candidates(
    b: Option<&Browser>,
    cb: Option<Visit>,
    ctx: *mut c_void,
) -> Status {
    run(|| {
        let f = cb.ok_or(Error::Invalid)?;
        for c in b.ok_or(Error::Invalid)?.candidates() {
            // The LAN module accepts only a single DNS label followed by .local.
            let port = c
                .url
                .strip_prefix("https://")
                .ok_or(Error::Invalid)?
                .split_once(':')
                .map_or(Ok(443), |(_, port)| {
                    port.parse::<u16>().map_err(|_| Error::Invalid)
                })?;
            for ip in &c.addresses {
                let mut addr = SocketAddr::new(ip.to_ip_addr(), port);
                if let (ScopedIp::V6(v), SocketAddr::V6(a)) = (ip, &mut addr) {
                    if a.ip().is_unicast_link_local() {
                        a.set_scope_id(v.scope_id().index);
                    }
                }
                let socket = addr.to_string();
                if f(ctx, (&c.instance).into(), (&c.url).into(), (&socket).into()) == 0 {
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_lan_pair(
    dir: *const c_char,
    host: *const c_char,
    port: u16,
    card: *const c_char,
    pin: *const c_char,
    out: Out<'_, *mut PairedNode>,
) -> Status {
    handle(out, || unsafe {
        let dir = Path::new(string(dir)?);
        if dir.as_os_str().is_empty() {
            return Err(Error::Invalid);
        }
        let host = string(host)?;
        if card.is_null() && pin.is_null() {
            PairedNode::load(dir, host, port)
        } else {
            PairedNode::pair(dir, host, port, Path::new(string(card)?), string(pin)?)
        }
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_lan_url(node: Option<&PairedNode>, out: Out<'_, Url>) -> Status {
    output(out, || url(&node.ok_or(Error::Invalid)?.url()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_lan_session(
    node: Option<&PairedNode>,
    browser: Option<&Browser>,
    instance: *const c_char,
    address: *const c_char,
    b: Option<&Blob>,
    out: Out<'_, *mut Session>,
) -> Status {
    handle(out, || {
        let node = node.ok_or(Error::Invalid)?;
        let b = b.ok_or(Error::Invalid)?;
        let addr = unsafe { string(address)? }
            .parse()
            .map_err(|_| Error::Invalid)?;
        match browser {
            Some(browser) => {
                let name = unsafe { string(instance)? };
                let c = browser
                    .candidates()
                    .find(|c| c.instance == name)
                    .ok_or(Error::Stale)?;
                node.session(c, addr, b.root.bytes, b.size)
            }
            None if instance.is_null() => node.direct_session(addr, b.root.bytes, b.size),
            _ => Err(Error::Invalid),
        }
    })
}
#[repr(C)]
struct Peer {
    node: *const PairedNode,
    address: *const c_char,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn kn_lan_download(
    browser: Option<&mut Browser>,
    peers: *const Peer,
    n: usize,
    b: Option<&Blob>,
    dest: *const c_char,
    cb: Option<Progress>,
    ctx: *mut c_void,
    out: Out<'_, usize>,
) -> Status {
    output(out, || unsafe {
        if !(1..=16).contains(&n) {
            return Err(Error::Invalid);
        }
        let b = b.ok_or(Error::Invalid)?;
        let mut list = Vec::with_capacity(n);
        for p in install::array(peers, n)? {
            list.push((
                p.node.as_ref().ok_or(Error::Invalid)?.clone(),
                string(p.address)?.parse().map_err(|_| Error::Invalid)?,
            ));
        }
        let dest = string(dest)?;
        if dest.is_empty() {
            return Err(Error::Invalid);
        }
        browser.ok_or(Error::Invalid)?.download_nearby(
            &list,
            b.root.bytes,
            b.size,
            Path::new(dest),
            |done, total| cb.is_none_or(|f| f(ctx, done, total) != 0),
        )
    })
}
release!(kn_lan_node_free, PairedNode);
release!(kn_lan_browser_free, Browser);
release!(kn_lan_advertisement_free, Advertisement);
