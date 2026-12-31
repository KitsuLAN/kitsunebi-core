// SPDX-License-Identifier: AGPL-3.0-or-later
//! LAN hints only. Neither leases nor inventory come from UDP.
use super::*;
use socket2::{Domain, Socket, Type};
use std::net::{SocketAddrV4, UdpSocket};

const LIFE: i64 = 10;
const LEN: usize = 4 + 32 + 8 + 4 + 2 + 64;

fn token(scope: &[u8; 32], group: SocketAddrV4, key: &VerifyingKey) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"Kitsunebi/LAN/1\0")
        .update(scope)
        .update(&group.ip().octets())
        .update(&group.port().to_be_bytes())
        .update(key.as_bytes());
    *h.finalize().as_bytes()
}

fn announce(tag: [u8; 32], addr: SocketAddrV4, time: i64, key: &SigningKey) -> [u8; LEN] {
    let mut b = [0; LEN];
    b[..4].copy_from_slice(b"KNL1");
    b[4..36].copy_from_slice(&tag);
    b[36..44].copy_from_slice(&time.to_be_bytes());
    b[44..48].copy_from_slice(&addr.ip().octets());
    b[48..50].copy_from_slice(&addr.port().to_be_bytes());
    let sig = key.sign(&b[..50]);
    b[50..].copy_from_slice(&sig.to_bytes());
    b
}

fn verify(
    b: &[u8],
    src: SocketAddrV4,
    now: i64,
    last: i64,
    key: &VerifyingKey,
) -> Option<(i64, SocketAddr)> {
    if b.len() != LEN || &b[..4] != b"KNL1" || b[44..48] != src.ip().octets() {
        return None;
    }
    let time = i64::from_be_bytes(b[36..44].try_into().ok()?);
    let port = u16::from_be_bytes(b[48..50].try_into().ok()?);
    if port == 0 || time <= last || time > now.saturating_add(2) || time <= now.saturating_sub(LIFE)
    {
        return None;
    }
    key.verify_strict(&b[..50], &Signature::from_slice(&b[50..]).ok()?)
        .ok()?;
    Some((time, SocketAddr::V4(SocketAddrV4::new(*src.ip(), port))))
}

pub(super) struct Discovery {
    socket: UdpSocket,
    group: SocketAddrV4,
    local: SocketAddrV4,
    next: Instant,
    found: BTreeMap<String, (i64, SocketAddr)>,
}

impl Discovery {
    pub(super) fn open(group: SocketAddrV4, listener: &TcpListener) -> Result<Self> {
        let SocketAddr::V4(local) = listener.local_addr()? else {
            return Err(Error::Invalid);
        };
        let ip = local.ip();
        if !(ip.is_private() || ip.is_link_local() || ip.is_loopback()) {
            return Err(Error::Invalid);
        }
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        socket.set_reuse_address(true)?;
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        socket.set_reuse_port(true)?;
        socket.bind(&SocketAddr::from(([0, 0, 0, 0], group.port())).into())?;
        socket.set_multicast_if_v4(ip)?;
        socket.set_multicast_ttl_v4(1)?;
        socket.join_multicast_v4(group.ip(), ip)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: socket.into(),
            group,
            local,
            next: Instant::now(),
            found: BTreeMap::new(),
        })
    }

    pub(super) fn poll(
        &mut self,
        node: &Node<'_>,
        fixed: &BTreeMap<String, SocketAddr>,
        now: i64,
    ) -> bool {
        if Instant::now() < self.next {
            return false;
        }
        self.next = Instant::now() + Duration::from_secs(1);
        let g = &node.gossip;
        let own = token(&g.scope, self.group, &node.signing.verifying_key());
        let msg = announce(own, self.local, now, node.signing);
        let failed = self.socket.send_to(&msg, self.group).is_err();
        let allowed = node.neighbors();
        let candidates: BTreeMap<_, _> = g
            .peers
            .iter()
            .filter(|p| {
                let id = &p.member.id;
                allowed.contains(id)
                    && node.routes[0].routing.peers.contains(id)
                    && !fixed.contains_key(id)
                    && (g.stores(p) || g.allowed(p, Right::Relay))
            })
            .map(|p| (token(&g.scope, self.group, &p.key), p))
            .collect();
        self.found.retain(|id, (t, _)| {
            *t > now.saturating_sub(LIFE)
                && *t <= now.saturating_add(2)
                && candidates.values().any(|p| &p.member.id == id)
        });
        let mut buf = [0; LEN + 1];
        for _ in 0..64 {
            let Ok((n, SocketAddr::V4(src))) = self.socket.recv_from(&mut buf) else {
                break;
            };
            if n != LEN
                || src.port() != self.group.port()
                || src.ip().octets()[..3] != self.local.ip().octets()[..3]
            {
                continue;
            }
            let Some(p) = candidates.get(&buf[4..36]) else {
                continue;
            };
            let id = &p.member.id;
            let last = self.found.get(id).map_or(0, |v| v.0);
            if let Some(record) = verify(&buf[..n], src, now, last, &p.key) {
                self.found.insert(id.clone(), record);
            }
        }
        failed
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (&String, &SocketAddr)> {
        self.found.iter().map(|(id, (_, addr))| (id, addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_hint_is_scoped_fresh_and_bound_to_sender() {
        let sk = SigningKey::from_bytes(&[17; 32]);
        let pk = sk.verifying_key();
        let addr = "127.0.0.1:7654".parse().unwrap();
        let src = "127.0.0.1:8888".parse().unwrap();
        let group = "239.255.0.5:8888".parse().unwrap();
        let tag = token(&[1; 32], group, &pk);
        assert_ne!(tag, token(&[2; 32], group, &pk));
        assert_ne!(
            tag,
            token(&[1; 32], "239.255.0.5:8889".parse().unwrap(), &pk)
        );
        let mut b = announce(tag, addr, 100, &sk);
        assert_eq!(
            verify(&b, src, 101, 99, &pk),
            Some((100, SocketAddr::V4(addr)))
        );
        for (now, last) in [(110, 0), (97, 0), (101, 100)] {
            assert!(verify(&b, src, now, last, &pk).is_none());
        }
        assert!(verify(&b, "127.0.0.2:8888".parse().unwrap(), 101, 0, &pk).is_none());
        assert!(verify(&b[..LEN - 1], src, 101, 0, &pk).is_none());
        b[49] ^= 1;
        assert!(verify(&b, src, 101, 0, &pk).is_none());
    }
}
