// SPDX-License-Identifier: AGPL-3.0-or-later
//! BEP 3, v1 handshake. One outstanding request per connection.
use super::{G, PeerOptions, PeerReport};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const HELLO: &[u8] = b"\x13BitTorrent protocol";

fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

pub(super) struct Link {
    stream: TcpStream,
    available: Option<Vec<u8>>,
    pieces: u64,
}

impl Link {
    fn read(&mut self, mut buf: &mut [u8], end: Instant, r: &mut PeerReport) -> io::Result<()> {
        while !buf.is_empty() {
            self.stream.set_read_timeout(Some(remaining(end)?))?;
            let n = self.stream.read(buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            r.received_bytes += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
    fn send(&mut self, mut buf: &[u8], end: Instant, r: &mut PeerReport) -> io::Result<()> {
        while !buf.is_empty() {
            self.stream.set_write_timeout(Some(remaining(end)?))?;
            let n = self.stream.write(buf)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            r.sent_bytes += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }
    pub(super) fn connect(
        addr: SocketAddr,
        o: &PeerOptions,
        size: u64,
        end: Instant,
        r: &mut PeerReport,
    ) -> io::Result<Self> {
        let start = Instant::now();
        let stream = TcpStream::connect_timeout(&addr, remaining(end)?)?;
        stream.set_nodelay(true)?;
        let mut link = Self {
            stream,
            available: None,
            pieces: size.div_ceil(o.piece_length as u64),
        };
        let mut hello = [0; 68];
        hello[..20].copy_from_slice(HELLO);
        hello[28..48].copy_from_slice(&o.info_hash);
        hello[48..].copy_from_slice(&o.peer_id);
        link.send(&hello, end, r)?;
        link.read(&mut hello, end, r)?;
        if &hello[..20] != HELLO || hello[28..48] != o.info_hash || hello[48..] == o.peer_id {
            return Err(io::ErrorKind::InvalidData.into());
        }
        link.send(&[0, 0, 0, 1, 2], end, r)?;
        link.until(None, end, r)?;
        r.handshake_us += start.elapsed().as_micros() as u64;
        r.connections += 1;
        Ok(link)
    }
    fn until(
        &mut self,
        want: Option<(u32, u32, usize)>,
        end: Instant,
        r: &mut PeerReport,
    ) -> io::Result<Vec<u8>> {
        let invalid = io::ErrorKind::InvalidData;
        let bits = self.pieces.div_ceil(8) as usize;
        for _ in 0..64 {
            let mut prefix = [0; 4];
            self.read(&mut prefix, end, r)?;
            let n = u32::from_be_bytes(prefix) as usize;
            if n == 0 {
                continue;
            }
            let mut id = [0];
            self.read(&mut id, end, r)?;
            match (id[0], n) {
                (1, 1) if want.is_none() => return Ok(Vec::new()),
                (1..=3, 1) => (),
                (4, 5) => {
                    self.read(&mut prefix, end, r)?;
                    let i = u32::from_be_bytes(prefix) as usize;
                    if i as u64 >= self.pieces {
                        return Err(invalid.into());
                    }
                    if let Some(b) = &mut self.available {
                        b[i / 8] |= 128 >> (i % 8);
                    }
                }
                (5, len) if len == bits + 1 && self.available.is_none() && want.is_none() => {
                    let mut b = vec![0; bits];
                    self.read(&mut b, end, r)?;
                    let padding = bits * 8 - self.pieces as usize;
                    if b[bits - 1] & ((1u8 << padding) - 1) != 0 {
                        return Err(invalid.into());
                    }
                    self.available = Some(b);
                }
                (7, _) => {
                    let (piece, offset, len) = want.ok_or(invalid)?;
                    if n != 9 + len {
                        return Err(invalid.into());
                    }
                    let mut key = [0; 8];
                    self.read(&mut key, end, r)?;
                    if key[..4] != piece.to_be_bytes() || key[4..] != offset.to_be_bytes() {
                        return Err(invalid.into());
                    }
                    let mut block = vec![0; len];
                    let before = r.received_bytes;
                    let result = self.read(&mut block, end, r);
                    r.payload_bytes += r.received_bytes - before;
                    result?;
                    return Ok(block);
                }
                _ => return Err(invalid.into()),
            }
        }
        Err(invalid.into())
    }
    pub(super) fn block(
        &mut self,
        at: u64,
        size: u64,
        o: &PeerOptions,
        end: Instant,
        r: &mut PeerReport,
    ) -> io::Result<Vec<u8>> {
        let piece = (at / o.piece_length as u64) as u32;
        let offset = (at % o.piece_length as u64) as u32;
        let len = G.min(size - at) as u32;
        let i = piece as usize;
        if self
            .available
            .as_ref()
            .is_some_and(|b| b[i / 8] & (128 >> (i % 8)) == 0)
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut frame = [0, 0, 0, 13, 6].to_vec();
        frame.extend(piece.to_be_bytes());
        frame.extend(offset.to_be_bytes());
        frame.extend(len.to_be_bytes());
        self.send(&frame, end, r)?;
        r.requests += 1;
        self.until(Some((piece, offset, len as usize)), end, r)
    }
}
