// SPDX-License-Identifier: AGPL-3.0-or-later
//! BEP 15. Explicit announcements for independent public torrents only.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpAnnounce {
    pub downloaded: u64,
    pub left: u64,
    pub uploaded: u64,
    pub key: u32,
    /// 0 periodic, 1 completed, 2 started, 3 stopped.
    pub event: u32,
    /// Actual listening port of the application's torrent client.
    pub port: u16,
}
#[derive(Debug)]
pub struct UdpReply {
    pub interval: u32,
    pub leechers: u32,
    pub seeders: u32,
    pub peers: Vec<SocketAddr>,
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}

fn exchange(socket: &UdpSocket, packet: &mut [u8], end: Instant) -> Result<Vec<u8>> {
    let tx = &mut packet[12..16];
    getrandom::fill(tx).map_err(|_| Error::Transport)?;
    let remaining = || {
        end.checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or(Error::Transport)
    };
    socket.set_write_timeout(Some(remaining()?))?;
    socket.send(packet).map_err(|_| Error::Transport)?;
    let mut buf = [0; 4097];
    for _ in 0..16 {
        socket.set_read_timeout(Some(remaining()?))?;
        let n = socket.recv(&mut buf).map_err(|_| Error::Transport)?;
        if n < 8 || buf[4..8] != packet[12..16] {
            continue;
        }
        if number(&buf) == 3 {
            return Err(Error::Transport);
        }
        if buf[..4] != packet[8..12] {
            continue;
        }
        if n == buf.len() {
            return Err(Error::Limit);
        }
        return Ok(buf[..n].to_vec());
    }
    Err(Error::Transport)
}

impl Session {
    /// Publishes an address. Never invoked by prefetch, fallback or tracker discovery.
    pub fn announce_udp(
        &self,
        tracker: SocketAddr,
        o: PeerOptions,
        a: UdpAnnounce,
    ) -> Result<UdpReply> {
        if self.private
            || self.http()?.agent.config().proxy().is_some()
            || tracker.port() == 0
            || tracker.ip().is_unspecified()
            || tracker.ip().is_multicast()
            || a.port == 0
            || a.event > 3
            || a.left > self.size
            || (a.event == 1 && a.left != 0)
            || o.peer_id == [0; 20]
            || !(1..=30000).contains(&o.timeout_ms)
        {
            return Err(Error::Invalid);
        }
        let end = Instant::now() + Duration::from_millis(o.timeout_ms.into());
        let socket = UdpSocket::bind(if tracker.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .map_err(|_| Error::Transport)?;
        socket.connect(tracker).map_err(|_| Error::Transport)?;
        let mut connect = [0; 16];
        connect[..8].copy_from_slice(&0x41727101980u64.to_be_bytes());
        let id = exchange(&socket, &mut connect, end)?;
        if id.len() < 16 {
            return Err(Error::Integrity);
        }
        let mut q = [0; 98];
        q[..8].copy_from_slice(&id[8..16]);
        q[11] = 1;
        q[16..36].copy_from_slice(&o.info_hash);
        q[36..56].copy_from_slice(&o.peer_id);
        q[56..64].copy_from_slice(&a.downloaded.to_be_bytes());
        q[64..72].copy_from_slice(&a.left.to_be_bytes());
        q[72..80].copy_from_slice(&a.uploaded.to_be_bytes());
        q[80..84].copy_from_slice(&a.event.to_be_bytes());
        q[88..92].copy_from_slice(&a.key.to_be_bytes());
        q[95] = 32;
        q[96..98].copy_from_slice(&a.port.to_be_bytes());
        let b = exchange(&socket, &mut q, end)?;
        let stride = if tracker.is_ipv4() { 6 } else { 18 };
        if b.len() < 20 || (b.len() - 20) % stride != 0 {
            return Err(Error::Integrity);
        }
        let mut peers = Vec::new();
        for entry in b[20..].chunks_exact(stride) {
            let ip = if stride == 6 {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&entry[..4]).unwrap()))
            } else {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&entry[..16]).unwrap()))
            };
            let port = u16::from_be_bytes(entry[stride - 2..].try_into().unwrap());
            let addr = SocketAddr::new(ip, port);
            if port != 0 && !ip.is_multicast() && !ip.is_unspecified() && !peers.contains(&addr) {
                peers.push(addr);
                if peers.len() == 32 {
                    break;
                }
            }
        }
        Ok(UdpReply {
            interval: number(&b[8..]),
            leechers: number(&b[12..]),
            seeders: number(&b[16..]),
            peers,
        })
    }
}
