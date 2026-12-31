// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Client, Error, Result, bearer, segment};

const COUNT: usize = 128;
const OBJECT: usize = 64 * 1024;
const PAYLOAD: usize = 2 * 1024 * 1024;
const MIME: &str = "application/octet-stream";
type Hash = [u8; 32];

pub struct BatchItem {
    pub hash: Hash,
    pub status: u16,
    /// Only downloads with status 200 carry data. Empty objects are valid.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for BatchItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchItem")
            .field("status", &self.status)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl BatchItem {
    pub fn ok(&self) -> bool {
        matches!(self.status, 200 | 201)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct BatchError {
    pub source: Error,
    /// Verified prefix, including any per-object failures.
    pub completed: Vec<BatchItem>,
}

pub type BatchResult = std::result::Result<Vec<BatchItem>, BatchError>;

fn collect(f: impl FnOnce(&mut Vec<BatchItem>) -> Result<()>) -> BatchResult {
    let mut completed = Vec::new();
    match f(&mut completed) {
        Ok(()) => Ok(completed),
        Err(source) => Err(BatchError { source, completed }),
    }
}

struct Endpoint<'a> {
    client: &'a Client,
    url: String,
    auth: ureq::http::HeaderValue,
}

impl<'a> Endpoint<'a> {
    fn new(client: &'a Client, ns: &str, token: &str, action: &str) -> Result<Self> {
        Ok(Self {
            client,
            url: format!("{}/v1/ns/{}/batch/{action}", client.base, segment(ns)?),
            auth: bearer(token)?,
        })
    }

    fn send(&self, hashes: &[Hash], uploads: Option<&[&[u8]]>) -> Result<Vec<BatchItem>> {
        let mut body = b"KNB1".to_vec();
        body.extend_from_slice(&(hashes.len() as u16).to_be_bytes());
        for (i, hash) in hashes.iter().enumerate() {
            body.extend_from_slice(hash);
            if let Some(items) = uploads {
                body.extend_from_slice(&(items[i].len() as u32).to_be_bytes());
                body.extend_from_slice(items[i]);
            }
        }
        let request = self
            .client
            .agent
            .post(&self.url)
            .header("Authorization", self.auth.clone())
            .header("Content-Type", MIME);
        let request = if uploads.is_some() {
            request.header("Kitsunebi-Batch-Quota", "items")
        } else {
            request
        };
        let response = request
            .send(body.as_slice())
            .map_err(|_| Error::Transport)?;
        if response.status() != 200 {
            return Err(Error::Status(response.status().as_u16()));
        }
        if response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            != Some(MIME)
        {
            return Err(Error::Integrity);
        }
        let limit = 6 + 38 * hashes.len() + if uploads.is_some() { 0 } else { PAYLOAD };
        let raw = Client::body(response, limit as u64)?;
        decode(&raw, hashes, uploads.is_some())
    }
}

fn decode(raw: &[u8], hashes: &[Hash], upload: bool) -> Result<Vec<BatchItem>> {
    let [b'K', b'N', b'B', b'1', hi, lo, rows @ ..] = raw else {
        return Err(Error::Integrity);
    };
    if u16::from_be_bytes([*hi, *lo]) as usize != hashes.len() {
        return Err(Error::Integrity);
    }
    let mut rest = rows;
    let mut items = Vec::with_capacity(hashes.len());
    for hash in hashes {
        let (header, tail) = rest.split_at_checked(38).ok_or(Error::Integrity)?;
        let status = u16::from_be_bytes([header[32], header[33]]);
        let size = u32::from_be_bytes(header[34..].try_into().unwrap()) as usize;
        let allowed = if upload {
            matches!(status, 201 | 413 | 422 | 507)
        } else {
            matches!(status, 200 | 403 | 404 | 413 | 429 | 503)
        };
        if header[..32] != *hash || !allowed || size > OBJECT || (status != 200 && size != 0) {
            return Err(Error::Integrity);
        }
        let (bytes, next) = tail.split_at_checked(size).ok_or(Error::Integrity)?;
        if status == 200 && blake3::hash(bytes).as_bytes() != hash {
            return Err(Error::Integrity);
        }
        items.push(BatchItem {
            hash: *hash,
            status,
            data: bytes.to_vec(),
        });
        rest = next;
    }
    if !rest.is_empty() {
        return Err(Error::Integrity);
    }
    Ok(items)
}

impl Client {
    /// max_bytes is the upload passport budget per HTTP request. Oversize entries
    /// receive 413 locally. The returned hashes are BLAKE3 of the input bytes.
    pub fn upload_batch(
        &self,
        ns: &str,
        passport: &str,
        items: &[&[u8]],
        max_bytes: usize,
    ) -> BatchResult {
        collect(|out| {
            let endpoint = Endpoint::new(self, ns, passport, "upload")?;
            if max_bytes == 0 {
                return Err(Error::Invalid);
            }
            let limit = max_bytes.min(PAYLOAD);
            let mut start = 0;
            while start < items.len() {
                let mut left = limit;
                let mut hashes = Vec::new();
                for data in items[start..].iter().take(COUNT) {
                    if data.len() > OBJECT || data.len() > left {
                        break;
                    }
                    left -= data.len();
                    hashes.push(*blake3::hash(data).as_bytes());
                }
                if hashes.is_empty() {
                    out.push(BatchItem {
                        hash: *blake3::hash(items[start]).as_bytes(),
                        status: 413,
                        data: Vec::new(),
                    });
                    start += 1;
                } else {
                    let end = start + hashes.len();
                    out.extend(endpoint.send(&hashes, Some(&items[start..end]))?);
                    start = end;
                }
            }
            Ok(())
        })
    }

    /// Download whole objects. Retry only overflow positions once in groups that
    /// fit even at the maximum object size. Other failures remain caller-visible.
    pub fn download_batch(&self, ns: &str, passport: &str, hashes: &[Hash]) -> BatchResult {
        collect(|out| {
            let endpoint = Endpoint::new(self, ns, passport, "download")?;
            for chunk in hashes.chunks(COUNT) {
                let start = out.len();
                out.extend(endpoint.send(chunk, None)?);
                let overflow: Vec<_> = (start..out.len())
                    .filter(|&i| out[i].status == 429)
                    .collect();
                for positions in overflow.chunks(PAYLOAD / OBJECT) {
                    let retry: Vec<_> = positions.iter().map(|&i| out[i].hash).collect();
                    for (&i, item) in positions.iter().zip(endpoint.send(&retry, None)?) {
                        out[i] = item;
                    }
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(hash: Hash, status: u16, data: &[u8]) -> Vec<u8> {
        let mut body = b"KNB1\0\x01".to_vec();
        body.extend_from_slice(&hash);
        body.extend_from_slice(&status.to_be_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(data);
        body
    }

    #[test]
    fn rejects_invalid_framing_and_data() {
        let h = *blake3::hash(b"a").as_bytes();
        let reply = frame(h, 200, b"a");
        assert_eq!(decode(&reply, &[h], false).unwrap()[0].data, b"a");
        for end in 0..reply.len() {
            assert!(matches!(
                decode(&reply[..end], &[h], false),
                Err(Error::Integrity)
            ));
        }
        let mut extra = reply.clone();
        extra.push(0);
        let mut wrong_count = reply.clone();
        wrong_count[5] = 2;
        for bytes in [
            extra,
            wrong_count,
            frame(h, 200, b"b"),
            frame([0; 32], 200, b"a"),
            frame(h, 403, b"a"),
            frame(h, 201, b""),
            frame(h, 999, b""),
        ] {
            assert!(matches!(decode(&bytes, &[h], false), Err(Error::Integrity)));
        }
        for bytes in [frame(h, 201, b"a"), frame(h, 200, b"a"), frame(h, 404, b"")] {
            assert!(matches!(decode(&bytes, &[h], true), Err(Error::Integrity)));
        }
        let big = vec![0; OBJECT + 1];
        let h = *blake3::hash(&big).as_bytes();
        assert!(matches!(
            decode(&frame(h, 200, &big), &[h], false),
            Err(Error::Integrity)
        ));
    }

    #[test]
    fn invalid_budgets_and_large_entries_are_handled_locally() {
        let c = Client::new("http://127.0.0.1:1").unwrap();
        assert!(matches!(
            c.upload_batch("test", "p", &[b"a"], 0).unwrap_err().source,
            Error::Invalid
        ));
        let v = c.upload_batch("test", "p", &[b"abc", b"abcd"], 2).unwrap();
        assert!(v.iter().all(|i| i.status == 413));
        assert_eq!(v[1].hash, *blake3::hash(b"abcd").as_bytes());
        assert!(c.download_batch("test", "p", &[]).unwrap().is_empty());
    }
}

mod queue;
pub use queue::{UploadOutcome, UploadQueue};

impl Client {
    /// KNH1 membership hint for up to 4096 hashes. Both credentials must
    /// authorize the same namespace and issuer. No object data is transferred.
    pub fn present_batch(
        &self,
        ns: &str,
        read: &str,
        write: &str,
        hashes: &[Hash],
    ) -> Result<Vec<bool>> {
        if hashes.is_empty() || hashes.len() > 4096 || write.trim().is_empty() {
            return Err(Error::Invalid);
        }
        let ep = Endpoint::new(self, ns, read, "present")?;
        let mut upload = ureq::http::HeaderValue::from_str(write).map_err(|_| Error::Invalid)?;
        upload.set_sensitive(true);
        let mut body = b"KNH1".to_vec();
        body.extend_from_slice(&(hashes.len() as u16).to_be_bytes());
        for h in hashes {
            body.extend_from_slice(h);
        }
        let response = self
            .agent
            .post(&ep.url)
            .header("Authorization", ep.auth)
            .header("Kitsunebi-Passport", upload)
            .header("Content-Type", MIME)
            .send(body.as_slice())
            .map_err(|_| Error::Transport)?;
        if response.status() != 200 {
            return Err(Error::Status(response.status().as_u16()));
        }
        if response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            != Some(MIME)
        {
            return Err(Error::Integrity);
        }
        let size = 38 + hashes.len().div_ceil(8);
        let raw = Self::body(response, size as u64)?;
        let padding = (8 - hashes.len() % 8) % 8;
        if raw.len() != size
            || raw[..6] != body[..6]
            || raw[6..38] != *blake3::hash(&body).as_bytes()
            || raw[size - 1] & ((1u8 << padding) - 1) != 0
        {
            return Err(Error::Integrity);
        }
        Ok((0..hashes.len())
            .map(|i| raw[38 + i / 8] & (128 >> (i % 8)) != 0)
            .collect())
    }
}
