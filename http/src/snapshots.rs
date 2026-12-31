// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Client, Error, Result, bearer, segment};
use kitsunebi_core::release::Manifest;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};

pub(crate) const MAX: u64 = i64::MAX as u64;
const META: u64 = 256 * 1024;

#[derive(Debug, Deserialize)]
pub struct Branch {
    pub branch: String,
    pub revision: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub branch: String,
    pub revision: u64,
    #[serde(deserialize_with = "digest")]
    pub manifest: [u8; 32],
    pub author: String,
    pub created_at: u64,
    pub restored_from: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct Page<T, C> {
    pub items: Vec<T>,
    pub next: Option<C>,
}

#[derive(Debug)]
pub struct Publication {
    pub snapshot: Snapshot,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum Target {
    Manifest([u8; 32]),
    Restore(u64),
}

fn digest<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<[u8; 32], D::Error> {
    let hex = String::deserialize(d)?;
    let hash = blake3::Hash::from_hex(&hex).map_err(serde::de::Error::custom)?;
    Ok(*hash.as_bytes())
}

fn decode<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|_| Error::Integrity)
}

fn valid(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn path(ns: &str, branch: &str) -> Result<String> {
    if !valid(branch) {
        return Err(Error::Invalid);
    }
    Ok(format!("ns/{}/snapshots/{branch}", segment(ns)?))
}

impl Snapshot {
    pub(crate) fn check(&self, branch: &str) -> Result<()> {
        if self.branch != branch
            || !(1..=MAX).contains(&self.revision)
            || !(1..=128).contains(&self.author.len())
            || self.author.trim().is_empty()
            || self
                .restored_from
                .is_some_and(|n| n == 0 || n >= self.revision)
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

impl Client {
    /// Upload one in-memory object using a separate cas:upload passport.
    pub fn upload(&self, ns: &str, passport: &str, data: &[u8]) -> Result<[u8; 32]> {
        self.send_object(
            ns,
            passport,
            data,
            data.len() as u64,
            *blake3::hash(data).as_bytes(),
            None,
        )
    }

    pub(crate) fn send_object(
        &self,
        ns: &str,
        passport: &str,
        data: impl ureq::AsSendBody,
        size: u64,
        hash: [u8; 32],
        timeout: Option<std::time::Duration>,
    ) -> Result<[u8; 32]> {
        let mut request = self
            .agent
            .put(format!("{}/v1/ns/{}/blob", self.base, segment(ns)?))
            .header("Authorization", bearer(passport)?)
            .header("Content-Type", "application/octet-stream");
        if timeout.is_some() {
            request = request.config().timeout_global(timeout).build();
        }
        let response = request.send(data).map_err(|_| Error::Transport)?;
        if response.status() != 201 {
            return Err(Error::Status(response.status().as_u16()));
        }
        #[derive(Deserialize)]
        struct Uploaded {
            #[serde(deserialize_with = "digest")]
            blake3: [u8; 32],
            size: u64,
        }
        let item: Uploaded = decode(&Self::body(response, META)?)?;
        if item.size != size || item.blake3 != hash {
            return Err(Error::Integrity);
        }
        Ok(item.blake3)
    }

    pub fn private_manifest(&self, ns: &str, passport: &str, root: [u8; 32]) -> Result<Manifest> {
        let path = format!("ns/{}/blob/{}", segment(ns)?, blake3::Hash::from(root));
        let raw = self.get(&path, Some(passport), None, 32 * 1024 * 1024)?;
        Self::verify_manifest(root, &raw)
    }

    pub fn branches(
        &self,
        ns: &str,
        passport: &str,
        after: Option<&str>,
    ) -> Result<Page<Branch, String>> {
        let mut url = format!("ns/{}/snapshots", segment(ns)?);
        if let Some(cursor) = after {
            if !valid(cursor) {
                return Err(Error::Invalid);
            }
            url.push_str(&format!("?after={cursor}"));
        }
        let page: Page<Branch, String> = decode(&self.get(&url, Some(passport), None, META)?)?;
        let mut previous = after.unwrap_or_default();
        for b in &page.items {
            if !valid(&b.branch)
                || b.branch.as_str() <= previous
                || !(1..=MAX).contains(&b.revision)
            {
                return Err(Error::Integrity);
            }
            previous = &b.branch;
        }
        if page.items.len() > 100
            || page
                .next
                .as_ref()
                .is_some_and(|v| page.items.is_empty() || v != previous)
        {
            return Err(Error::Integrity);
        }
        Ok(page)
    }

    /// None selects the head. Explicit revision numbers start at one.
    pub fn snapshot(
        &self,
        ns: &str,
        passport: &str,
        branch: &str,
        revision: Option<u64>,
    ) -> Result<Snapshot> {
        let mut url = path(ns, branch)?;
        if let Some(n) = revision {
            if !(1..=MAX).contains(&n) {
                return Err(Error::Invalid);
            }
            url.push_str(&format!("/{n}"));
        }
        let item: Snapshot = decode(&self.get(&url, Some(passport), None, META)?)?;
        item.check(branch)?;
        if revision.is_some_and(|n| item.revision != n) {
            return Err(Error::Integrity);
        }
        Ok(item)
    }

    pub fn history(
        &self,
        ns: &str,
        passport: &str,
        branch: &str,
        before: Option<u64>,
    ) -> Result<Page<Snapshot, u64>> {
        let mut url = format!("{}/history", path(ns, branch)?);
        if let Some(n) = before {
            if !(1..=MAX).contains(&n) {
                return Err(Error::Invalid);
            }
            url.push_str(&format!("?before={n}"));
        }
        let page: Page<Snapshot, u64> = decode(&self.get(&url, Some(passport), None, META)?)?;
        let mut previous = before.unwrap_or(MAX + 1);
        for item in &page.items {
            item.check(branch)?;
            if item.revision >= previous {
                return Err(Error::Integrity);
            }
            previous = item.revision;
        }
        if page.items.len() > 100
            || page
                .next
                .is_some_and(|n| page.items.is_empty() || n != previous)
        {
            return Err(Error::Integrity);
        }
        Ok(page)
    }

    /// Repeat the identical operation after a lost response. Never rebase implicitly.
    pub fn publish(
        &self,
        ns: &str,
        passport: &str,
        branch: &str,
        expected: u64,
        operation: &str,
        target: Target,
    ) -> Result<Publication> {
        if expected >= MAX || !valid(operation) {
            return Err(Error::Invalid);
        }
        let mut doc = serde_json::json!({"expected":expected,"operation":operation});
        match target {
            Target::Manifest(hash) => doc["manifest"] = blake3::Hash::from(hash).to_string().into(),
            Target::Restore(n) if (1..=MAX).contains(&n) => doc["restore"] = n.into(),
            _ => return Err(Error::Invalid),
        }
        let response = self
            .agent
            .post(format!("{}/v1/{}", self.base, path(ns, branch)?))
            .header("Authorization", bearer(passport)?)
            .header("Content-Type", "application/json")
            .send(doc.to_string().as_bytes())
            .map_err(|_| Error::Transport)?;
        let status = response.status().as_u16();
        if status == 409 {
            #[derive(Deserialize)]
            struct Conflict {
                error: String,
                current: Option<u64>,
            }
            let conflict: Conflict = decode(&Self::body(response, META)?)?;
            return Err(match conflict.error.as_str() {
                "revision_conflict" => Error::Conflict(
                    conflict
                        .current
                        .filter(|n| *n <= MAX)
                        .ok_or(Error::Integrity)?,
                ),
                "operation_reused" => Error::OperationReused,
                "public_namespace" => Error::PublicNamespace,
                _ => Error::Status(409),
            });
        }
        if !matches!(status, 200 | 201) {
            return Err(Error::Status(status));
        }
        let item: Snapshot = decode(&Self::body(response, META)?)?;
        item.check(branch)?;
        let matches = match target {
            Target::Manifest(root) => item.manifest == root && item.restored_from.is_none(),
            Target::Restore(n) => item.restored_from == Some(n),
        };
        if !matches || item.revision != expected + 1 {
            return Err(Error::Integrity);
        }
        Ok(Publication {
            snapshot: item,
            replayed: status == 200,
        })
    }
}
