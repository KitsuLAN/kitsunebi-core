// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Candidate, ScopedIp, hostname};
use crate::{Access, Client, Error, Result, Session, http2::Transport};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    net::{SocketAddr, SocketAddrV6},
    path::Path,
    sync::Arc,
};

/// Public TLS identity. Keep the trust directory private to this application.
#[derive(Clone)]
pub struct PairedNode {
    host: String,
    port: u16,
    der: Arc<[u8]>,
}

fn read_cert(path: &Path) -> Result<Vec<u8>> {
    let mut der = Vec::new();
    File::open(path)?.take(16385).read_to_end(&mut der)?;
    if der.len() > 16384 {
        return Err(Error::Limit);
    }
    if der.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(der)
}

fn socket(ip: &ScopedIp, port: u16) -> Result<SocketAddr> {
    match ip {
        ScopedIp::V4(v) => Ok(SocketAddr::new((*v.addr()).into(), port)),
        ScopedIp::V6(v) => Ok(SocketAddrV6::new(
            *v.addr(),
            port,
            0,
            if v.addr().is_unicast_link_local() {
                v.scope_id().index
            } else {
                0
            },
        )
        .into()),
        _ => Err(Error::Invalid),
    }
}

impl PairedNode {
    /// Explicit enrollment. Supply the SHA-256 hex fingerprint independently.
    /// Existing pins cannot be replaced by enrollment.
    pub fn pair(dir: &Path, host: &str, port: u16, card: &Path, expected: &str) -> Result<Self> {
        let host = hostname(host)?;
        if port == 0 || expected.len() != 64 {
            return Err(Error::Invalid);
        }
        let der = read_cert(card)?;
        if !format!("{:x}", Sha256::digest(&der)).eq_ignore_ascii_case(expected) {
            return Err(Error::Integrity);
        }
        let node = Self {
            host,
            port,
            der: der.into(),
        };
        // Parse the trust anchor before committing the file.
        Transport::paired(
            &node.host,
            SocketAddr::from(([127, 0, 0, 1], port)),
            node.der.clone(),
        )?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&node.der)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(dir.join(format!("{}-{port}.der", node.host)))
            .map_err(|e| Error::Io(e.error))?;
        Ok(node)
    }

    pub fn load(dir: &Path, host: &str, port: u16) -> Result<Self> {
        let host = hostname(host)?;
        if port == 0 {
            return Err(Error::Invalid);
        }
        let der = read_cert(&dir.join(format!("{host}-{port}.der")))?.into();
        Ok(Self { host, port, der })
    }

    pub fn url(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }

    fn matches(&self, candidate: &Candidate, address: SocketAddr) -> bool {
        candidate.url == self.url()
            && candidate
                .addresses
                .iter()
                .any(|ip| socket(ip, self.port).ok() == Some(address))
    }

    /// The caller explicitly selects an allowed address from the current advertisement.
    /// Reopen after a move. Neither an advertisement nor a TLS pin supplies the object root.
    pub fn session(
        &self,
        candidate: &Candidate,
        address: SocketAddr,
        root: [u8; 32],
        size: u64,
    ) -> Result<Session> {
        if !self.matches(candidate, address) {
            return Err(Error::Invalid);
        }
        self.direct_session(address, root, size)
    }

    /// Explicit unicast when multicast is unavailable. The same TLS checks apply.
    pub fn direct_session(
        &self,
        address: SocketAddr,
        root: [u8; 32],
        size: u64,
    ) -> Result<Session> {
        if address.port() != self.port
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
        {
            return Err(Error::Invalid);
        }
        let mut client = Client::new(&self.url())?;
        client.h2 = Some(Transport::paired(&self.host, address, self.der.clone())?);
        client.blob(root, size, Access::Public)?.session(0)
    }
}

impl super::Browser {
    /// Download from the first available paired endpoint on the selected interfaces.
    /// Returns its index in the caller's allowlist. Each endpoint gets one attempt.
    /// The discovery budget excludes downloads. Progress restarts at zero on failover.
    pub fn download_nearby(
        &mut self,
        peers: &[(PairedNode, SocketAddr)],
        root: [u8; 32],
        size: u64,
        destination: &Path,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<usize> {
        self.try_nearby(peers, |attempt| {
            let Some((node, candidate, addr)) = attempt else {
                return if progress(0, size) {
                    Ok(())
                } else {
                    Err(Error::Cancelled)
                };
            };
            node.session(candidate, addr, root, size)?
                .download(destination, None, &mut progress)
        })
    }

    fn try_nearby(
        &mut self,
        peers: &[(PairedNode, SocketAddr)],
        mut attempt: impl FnMut(Option<(&PairedNode, &Candidate, SocketAddr)>) -> Result<()>,
    ) -> Result<usize> {
        use std::time::{Duration, Instant};
        if peers.is_empty()
            || peers.len() > 16
            || peers.iter().any(|(n, a)| {
                n.port != a.port() || a.ip().is_unspecified() || a.ip().is_multicast()
            })
        {
            return Err(Error::Invalid);
        }
        let mut tried = [false; 16];
        let mut wait = Duration::from_secs(8);
        let mut last = Error::Transport;
        loop {
            for (i, (node, addr)) in peers.iter().enumerate() {
                if tried[i] {
                    continue;
                }
                let Some(candidate) = self.candidates().find(|c| node.matches(c, *addr)) else {
                    continue;
                };
                tried[i] = true;
                match attempt(Some((node, candidate, *addr))) {
                    Ok(()) => return Ok(i),
                    Err(e @ (Error::Transport | Error::Status(_) | Error::Integrity)) => last = e,
                    Err(e) => return Err(e),
                }
            }
            if wait.is_zero() || tried[..peers.len()].iter().all(|v| *v) {
                return Err(last);
            }
            attempt(None)?;
            let start = Instant::now();
            self.poll(wait.min(Duration::from_millis(250)))?;
            wait = wait.saturating_sub(start.elapsed());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let card = dir.path().join("card");
        let host = "test.local";
        std::fs::write(&card, b"invalid").unwrap();
        let pair = |pin: &str| PairedNode::pair(dir.path(), host, 443, &card, pin);
        assert!(matches!(pair(&"0".repeat(64)), Err(Error::Integrity)));
        assert!(pair(&format!("{:x}", Sha256::digest(b"invalid"))).is_err());
        assert!(!dir.path().join("test.local-443.der").exists());
        std::fs::write(&card, vec![1; 16385]).unwrap();
        assert!(matches!(pair(&"0".repeat(64)), Err(Error::Limit)));
        assert!(matches!(
            PairedNode::load(dir.path(), "../test.local", 443),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn port_and_candidate_are_explicit() {
        let node = PairedNode {
            host: "test.local".into(),
            port: 8443,
            der: Arc::from([]),
        };
        let ip = SocketAddr::from(([127, 0, 0, 1], 443));
        assert!(matches!(
            node.direct_session(ip, [0; 32], 1),
            Err(Error::Invalid)
        ));
        let candidate = Candidate {
            instance: String::new(),
            url: node.url(),
            addresses: Default::default(),
        };
        assert!(matches!(
            node.session(
                &candidate,
                SocketAddr::from(([127, 0, 0, 1], 8443)),
                [0; 32],
                1
            ),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn failover_and_cancel() {
        let local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = local.local_addr().unwrap();
        drop(local);
        let mut browser =
            super::super::Browser::open(vec![mdns_sd::IfKind::LoopbackV4], addr.port()).unwrap();
        let peers = ["first.local", "second.local"].map(|host| {
            (
                PairedNode {
                    host: host.to_owned(),
                    port: addr.port(),
                    der: Arc::from([]),
                },
                addr,
            )
        });
        assert!(matches!(
            browser.download_nearby(&peers, [0; 32], 1, Path::new("unused"), |_, _| false),
            Err(Error::Cancelled)
        ));
        for (node, _) in &peers {
            browser.known.insert(
                node.host.clone(),
                Candidate {
                    instance: node.host.clone(),
                    url: node.url(),
                    addresses: [addr.ip().into()].into(),
                },
            );
        }
        let mut attempts = Vec::new();
        let index = browser
            .try_nearby(&peers, |attempt| {
                let (node, _, _) = attempt.unwrap();
                attempts.push(node.host.clone());
                if attempts.len() == 1 {
                    Err(Error::Status(404))
                } else {
                    Ok(())
                }
            })
            .unwrap();
        assert_eq!(index, 1);
        assert_eq!(attempts, ["first.local", "second.local"]);
        let mut count = 0;
        assert!(matches!(
            browser.try_nearby(&peers, |_| {
                count += 1;
                Err(Error::Cancelled)
            }),
            Err(Error::Cancelled)
        ));
        assert_eq!(count, 1);
    }
}
