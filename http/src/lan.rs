// SPDX-License-Identifier: AGPL-3.0-or-later
#![doc = include_str!("../LAN.md")]
//! Opt-in DNS-SD for HTTPS nodes. An announcement is never a trust anchor.
use crate::{
    Error, Result,
    discovery::{Discovery, Provider},
};
pub use mdns_sd::ScopedIp;
use mdns_sd::{
    IfKind, Receiver, RecvTimeoutError, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::{Duration, Instant},
};

pub const SERVICE: &str = "_kitsunebi._tcp.local.";
const LEASE: Duration = Duration::from_secs(10);
const STOP: Duration = Duration::from_secs(1);

fn transport(_: mdns_sd::Error) -> Error {
    Error::Transport
}

fn hostname(value: &str) -> Result<String> {
    let name = value.trim_end_matches('.').to_ascii_lowercase();
    let label = name.strip_suffix(".local").ok_or(Error::Invalid)?;
    if label.is_empty()
        || label.len() > 63
        || label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Error::Invalid);
    }
    Ok(name)
}

fn interfaces(names: &[&str]) -> Result<Vec<IfKind>> {
    if names.is_empty() || names.len() > 16 {
        return Err(Error::Invalid);
    }
    names
        .iter()
        .map(|name| {
            if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                return Err(Error::Invalid);
            }
            Ok(IfKind::Name(name.to_string()))
        })
        .collect()
}

struct Daemon(ServiceDaemon);
impl Daemon {
    fn open(kinds: &[IfKind], port: u16) -> Result<Self> {
        let d = Self(ServiceDaemon::new_with_port(port).map_err(transport)?);
        d.0.disable_interface(IfKind::All).map_err(transport)?;
        d.0.enable_interface(kinds.to_vec()).map_err(transport)?;
        let status =
            d.0.status()
                .map_err(transport)?
                .recv_timeout(STOP)
                .map_err(|_| Error::Transport)?;
        let mdns_sd::DaemonStatus::Running(state) = status else {
            return Err(Error::Transport);
        };
        if !state.enabled_intfs().iter().any(|i| {
            [i.ipv4(), i.ipv6()]
                .into_iter()
                .flatten()
                .any(|m| m.is_joined())
        }) {
            return Err(Error::Transport);
        }
        Ok(d)
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        if let Ok(rx) = self.0.shutdown() {
            let _ = rx.recv_timeout(STOP);
        }
    }
}

/// Keep alive while the local HTTPS listener is available.
pub struct Advertisement {
    daemon: Daemon,
    instance: String,
}
impl Advertisement {
    pub fn start(names: &[&str], host: &str, port: u16) -> Result<Self> {
        Self::open(interfaces(names)?, host, port, mdns_sd::MDNS_PORT)
    }
    fn open(kinds: Vec<IfKind>, host: &str, port: u16, mdns_port: u16) -> Result<Self> {
        Self::publish(kinds, host, port, mdns_port, None)
    }
    /// Announce only the IP bound by a dedicated listener.
    pub fn bound(names: &[&str], host: &str, port: u16, ip: std::net::IpAddr) -> Result<Self> {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(Error::Invalid);
        }
        Self::publish(interfaces(names)?, host, port, mdns_sd::MDNS_PORT, Some(ip))
    }
    fn publish(
        kinds: Vec<IfKind>,
        host: &str,
        port: u16,
        mdns_port: u16,
        ip: Option<std::net::IpAddr>,
    ) -> Result<Self> {
        if port == 0 {
            return Err(Error::Invalid);
        }
        let host = hostname(host)?;
        let boot = getrandom::u64().map_err(|_| Error::Transport)?;
        let mut info = ServiceInfo::new(
            SERVICE,
            &format!("kn-{boot:016x}"),
            &format!("{host}."),
            ip.map(|v| v.to_string()).unwrap_or_default().as_str(),
            port,
            &[("v", "1")][..],
        )
        .map_err(transport)?;
        if ip.is_none() {
            info = info.enable_addr_auto();
        }
        info.set_interfaces(kinds.clone());
        info.set_host_ttl(60).map_err(transport)?;
        info.set_other_ttl(60).map_err(transport)?;
        let instance = info.get_fullname().to_owned();
        let daemon = Daemon::open(&kinds, mdns_port)?;
        daemon.0.register(info).map_err(transport)?;
        Ok(Self { daemon, instance })
    }
}
impl Drop for Advertisement {
    fn drop(&mut self) {
        if let Ok(rx) = self.daemon.0.unregister(&self.instance) {
            let _ = rx.recv_timeout(STOP);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub instance: String,
    pub url: String,
    /// Untrusted addresses. Keep the approved TLS hostname when connecting.
    pub addresses: HashSet<ScopedIp>,
}

fn candidate(info: &ResolvedService) -> Option<Candidate> {
    if info.ty_domain != SERVICE
        || info.port == 0
        || info.get_property_val_str("v") != Some("1")
        || info.addresses.is_empty()
        || info.addresses.len() > 32
    {
        return None;
    }
    let host = hostname(&info.host).ok()?;
    let instance = info.fullname.to_ascii_lowercase();
    let id = instance
        .strip_suffix(SERVICE)?
        .strip_suffix('.')?
        .strip_prefix("kn-")?;
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let url = if info.port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{}", info.port)
    };
    Some(Candidate {
        instance,
        url,
        addresses: info.addresses.clone(),
    })
}

/// One browser for all selected interfaces. Drive poll from a worker thread.
/// Only this browser should manage the Local leases of its attached search.
pub struct Browser {
    daemon: Daemon,
    events: Receiver<ServiceEvent>,
    known: BTreeMap<String, Candidate>,
    bound: Option<Discovery>,
    active: BTreeSet<String>,
}
impl Browser {
    pub fn start(names: &[&str]) -> Result<Self> {
        Self::open(interfaces(names)?, mdns_sd::MDNS_PORT)
    }
    fn open(kinds: Vec<IfKind>, port: u16) -> Result<Self> {
        let daemon = Daemon::open(&kinds, port)?;
        let events = daemon.0.browse(SERVICE).map_err(transport)?;
        Ok(Self {
            daemon,
            events,
            known: Default::default(),
            bound: None,
            active: Default::default(),
        })
    }
    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.known.values()
    }

    /// Attach only after independently approving the manager's exact URLs.
    pub fn attach(&mut self, manager: &Discovery) -> Result<()> {
        self.detach();
        self.bound = Some(manager.clone());
        self.sync()
    }
    pub fn detach(&mut self) {
        if let Some(manager) = self.bound.take() {
            for url in &self.active {
                let _ = manager.offer(Provider::Local, url, Duration::ZERO);
            }
        }
        self.active.clear();
    }
    fn sync(&mut self) -> Result<()> {
        let Some(manager) = &self.bound else {
            return Ok(());
        };
        // Observe cancellation even when no neighbor has announced yet.
        manager.live_mask()?;
        let mut next = BTreeSet::new();
        for entry in self.known.values() {
            if !next.contains(&entry.url) {
                match manager.offer(Provider::Local, &entry.url, LEASE) {
                    Ok(()) => {
                        next.insert(entry.url.clone());
                    }
                    Err(Error::Invalid) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        for url in self.active.difference(&next) {
            manager.offer(Provider::Local, url, Duration::ZERO)?;
        }
        self.active = next;
        Ok(())
    }
    fn apply(&mut self, event: ServiceEvent) -> bool {
        match event {
            ServiceEvent::ServiceResolved(info) => {
                let Some(c) = candidate(&info) else {
                    return self
                        .known
                        .remove(&info.fullname.to_ascii_lowercase())
                        .is_some();
                };
                if self.known.len() >= 64 && !self.known.contains_key(&c.instance) {
                    return false;
                }
                if self.known.get(&c.instance) == Some(&c) {
                    return false;
                }
                self.known.insert(c.instance.clone(), c);
                true
            }
            ServiceEvent::ServiceRemoved(_, name) => {
                self.known.remove(&name.to_ascii_lowercase()).is_some()
            }
            _ => false,
        }
    }

    /// Wait at most one second per call. Returns true on a change of candidates.
    pub fn poll(&mut self, wait: Duration) -> Result<bool> {
        let end = Instant::now() + wait.min(Duration::from_secs(1));
        let mut changed = false;
        for _ in 0..64 {
            let timeout = if changed {
                Duration::ZERO
            } else {
                end.saturating_duration_since(Instant::now())
            };
            match self.events.recv_timeout(timeout) {
                Ok(event) => changed |= self.apply(event),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    self.detach();
                    self.known.clear();
                    return Err(Error::Transport);
                }
            }
        }
        self.sync()?;
        Ok(changed)
    }
}
impl Drop for Browser {
    fn drop(&mut self) {
        self.detach();
        let _ = self.daemon.0.stop_browse(SERVICE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    fn port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn wait(b: &mut Browser, ready: impl Fn(&Browser) -> bool) {
        let start = Instant::now();
        while !ready(b) {
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "timeout {:?}",
                b.known
            );
            b.poll(Duration::from_millis(100)).unwrap();
        }
        eprintln!("DNS-SD transition {:?}", start.elapsed());
    }

    #[test]
    fn restrict_hosts_and_interfaces() {
        for name in [
            "unsafe",
            "a.b.local",
            "a.local:8443",
            "a@b.local",
            "-x.local",
            "a/.local",
            "a .local",
        ] {
            assert!(hostname(name).is_err());
        }
        assert_eq!(hostname("Mirror.LOCAL.").unwrap(), "mirror.local");
        assert!(interfaces(&[]).is_err());
        assert!(interfaces(&[""]).is_err());
        assert_eq!(interfaces(&["lan0", "lan1"]).unwrap().len(), 2);
    }

    #[test]
    #[ignore = "requires multicast on the IPv6 loopback interface"]
    fn loopback_v6() {
        let port = port();
        let mut b = Browser::open(vec![IfKind::LoopbackV6], port).unwrap();
        let _ad = Advertisement::open(vec![IfKind::LoopbackV6], "v6.local", 443, port).unwrap();
        wait(&mut b, |b| {
            b.candidates().any(|e| {
                e.url == "https://v6.local"
                    && e.addresses
                        .iter()
                        .any(|ip| ip.is_ipv6() && ip.is_loopback())
            })
        });
        eprintln!("v6 records: {:?}", b.known);
    }

    #[test]
    fn cancelled_on_empty_network() {
        let mut browser = Browser::open(vec![IfKind::LoopbackV4], port()).unwrap();
        let d = Discovery::new(&["https://a.local"], STOP).unwrap();
        browser.attach(&d).unwrap();
        d.cancel();
        assert!(matches!(
            browser.poll(Duration::ZERO),
            Err(Error::Cancelled)
        ));
    }

    #[test]
    fn loopback_discovery() {
        let port = port();
        let kinds = vec![IfKind::LoopbackV4, IfKind::LoopbackV6];
        let mut b = Browser::open(kinds.clone(), port).unwrap();
        let ad = Advertisement::open(kinds.clone(), "test58.local", 8443, port).unwrap();
        let other = "https://other.local";
        let url = "https://test58.local:8443";
        let initial = Discovery::new(&[other], STOP).unwrap();
        b.attach(&initial).unwrap();
        wait(&mut b, |b| b.candidates().any(|e| e.url == url));
        let item = b.candidates().find(|e| e.url == url).unwrap().clone();
        eprintln!("addresses: {:?}", item.addresses);
        assert!(item.addresses.iter().all(ScopedIp::is_loopback));
        assert!(initial.snapshot().unwrap().is_empty());
        let approved = Discovery::new(&[url], STOP).unwrap();
        b.attach(&approved).unwrap();
        assert_eq!(approved.snapshot().unwrap(), [url]);
        drop(ad);
        wait(&mut b, |b| b.known.is_empty());
        assert!(approved.snapshot().unwrap().is_empty());
        let _restart = Advertisement::open(kinds, "test58.local", 8443, port).unwrap();
        wait(&mut b, |b| {
            b.candidates()
                .any(|e| e.url == url && e.instance != item.instance)
        });
        assert_eq!(approved.snapshot().unwrap(), [url]);
        approved.offer(Provider::Catalog, url, LEASE).unwrap();
        drop(b);
        assert_eq!(approved.snapshot().unwrap(), [url]);
        approved
            .offer(Provider::Catalog, url, Duration::ZERO)
            .unwrap();
        assert!(approved.snapshot().unwrap().is_empty());
    }
}

#[cfg(test)]
mod wire {
    use super::*;
    use std::net::{Ipv6Addr, UdpSocket};

    fn name(value: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for part in value.trim_end_matches('.').split('.') {
            bytes.push(part.len() as u8);
            bytes.extend_from_slice(part.as_bytes());
        }
        bytes.push(0);
        bytes
    }
    // Complete DNS-SD answer on ::1. Does not require a route to ff02::fb.
    fn reply(version: u8) -> Vec<u8> {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];
        let instance = format!("kn-0123456789abcdef.{SERVICE}");
        let mut target = vec![0, 0, 0, 0, 1, 187];
        target.extend(name("wire.local."));
        for (owner, ty, data) in [
            (SERVICE, 12, name(&instance)),
            (instance.as_str(), 33, target),
            (instance.as_str(), 16, vec![3, b'v', b'=', version]),
            ("wire.local.", 28, Ipv6Addr::LOCALHOST.octets().to_vec()),
        ] {
            packet.extend(name(owner));
            packet.extend([0, ty, 0, 1, 0, 0, 0, 60]);
            packet.extend((data.len() as u16).to_be_bytes());
            packet.extend(data);
        }
        packet
    }
    #[test]
    fn dns_sd_over_ipv6_loopback() {
        let port = UdpSocket::bind("[::1]:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut b = Browser::open(vec![IfKind::LoopbackV6], port).unwrap();
        assert!(matches!(
            b.events.recv_timeout(STOP),
            Ok(ServiceEvent::SearchStarted(_))
        ));
        let sender = UdpSocket::bind("[::1]:0").unwrap();
        sender
            .send_to(&reply(b'1'), (Ipv6Addr::LOCALHOST, port))
            .unwrap();
        for _ in 0..10 {
            if b.poll(Duration::from_millis(100)).unwrap() {
                break;
            }
        }
        let item = b.candidates().next().unwrap();
        assert_eq!(item.url, "https://wire.local");
        assert!(item.addresses.iter().any(|ip|matches!(ip,ScopedIp::V6(v) if v.addr()==&Ipv6Addr::LOCALHOST && v.scope_id().index!=0)));
    }
}

#[cfg(feature = "lan-pair")]
mod pairing;
#[cfg(feature = "lan-pair")]
pub use pairing::PairedNode;
