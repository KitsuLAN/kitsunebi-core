// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::update::Object;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Catalog {
    pub knm1: Option<Object>,
    pub knd1: Option<Object>,
}

#[derive(Clone, Copy, Debug)]
pub enum Artifact {
    Map,
    Delta,
}

#[derive(Deserialize)]
struct Descriptor {
    blake3: String,
    size: u64,
}
impl Descriptor {
    fn object(self) -> Result<Object> {
        Ok((
            *blake3::Hash::from_hex(self.blake3)
                .map_err(|_| Error::Integrity)?
                .as_bytes(),
            self.size,
        ))
    }
}
#[derive(Deserialize)]
struct Entries {
    knm1: Option<Descriptor>,
    knd1: Option<Descriptor>,
}
#[derive(Deserialize)]
struct Document {
    format: String,
    from: Descriptor,
    to: Descriptor,
    artifacts: Entries,
}

impl Blob<'_> {
    fn transition(&self, previous: [u8; 32]) -> Result<String> {
        let base = self.path.strip_suffix("/verified").ok_or(Error::Invalid)?;
        Ok(format!("{base}/updates/{}", blake3::Hash::from(previous)))
    }

    /// The catalogue GET doubles as capability discovery. Never downgrade a denial.
    pub fn updates(&self, previous: Object) -> Result<Catalog> {
        let raw = match self
            .client
            .get(&self.transition(previous.0)?, self.token, None, 4096)
        {
            Err(Error::Status(404 | 405)) => return Ok(Catalog::default()),
            result => result?,
        };
        parse(&raw, previous, (self.root, self.size))
    }
}
pub(super) fn parse(raw: &[u8], previous: Object, target: Object) -> Result<Catalog> {
    let doc: Document = serde_json::from_slice(raw).map_err(|_| Error::Integrity)?;
    if doc.format != "kitsunebi-update/1"
        || doc.from.object()? != previous
        || doc.to.object()? != target
    {
        return Err(Error::Stale);
    }
    let catalog = Catalog {
        knm1: doc.artifacts.knm1.map(Descriptor::object).transpose()?,
        knd1: doc.artifacts.knd1.map(Descriptor::object).transpose()?,
    };
    for (kind, obj) in [
        (Artifact::Map, catalog.knm1),
        (Artifact::Delta, catalog.knd1),
    ] {
        if let Some((_, n)) = obj {
            valid_size(target.1, kind, n)?
        }
    }
    Ok(catalog)
}
fn valid_size(size: u64, kind: Artifact, n: u64) -> Result<()> {
    if n < 84
        || n >= size
        || matches!(kind, Artifact::Map)
            && (n > crate::update::MAX_BYTES as u64 || (n - 84) % 24 != 0)
    {
        return Err(Error::Integrity);
    }
    Ok(())
}
impl Blob<'_> {
    /// Fetch the exact selected artifact. Only apply against the original pinned A/B.
    pub fn download_update(
        &self,
        previous: [u8; 32],
        kind: Artifact,
        artifact: Object,
        destination: &Path,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        valid_size(self.size, kind, artifact.1)?;
        let name = match kind {
            Artifact::Map => "knm1",
            Artifact::Delta => "knd1",
        };
        let mut blob = self.client.blob(artifact.0, artifact.1, self.access)?;
        blob.path = format!(
            "{}/{name}/{}/verified",
            self.transition(previous)?,
            blake3::Hash::from(artifact.0)
        );
        blob.cache_key.update(blob.path.as_bytes());
        blob.download(destination, progress)
    }
}

impl Blob<'_> {
    /// None as source selects a full bootstrap. A missing destination only probes cost.
    pub fn stage_variant(
        &self,
        previous: Option<Object>,
        range: std::ops::Range<u64>,
        destination: Option<(&Path, u64)>,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<Option<Object>> {
        let target = (self.root, self.size);
        let len = range.end.checked_sub(range.start).ok_or(Error::Invalid)?;
        let name = match previous {
            None if range == (0..self.size) => "bootstrap".to_owned(),
            Some((_, n))
                if (1..=2_097_152).contains(&len)
                    && range.end <= n.min(self.size)
                    && range.start % 16384 == 0
                    && (range.end == self.size || range.end % 16384 == 0) =>
            {
                format!("range-{}-{len}", range.start)
            }
            _ => return Err(Error::Invalid),
        };
        let source = previous.unwrap_or(target);
        let path = format!("{}/{name}", self.transition(source.0)?);
        let raw = match self.client.get(&path, self.token, None, 4096) {
            Err(Error::Status(404 | 405)) => return Ok(None),
            r => r?,
        };
        #[derive(Deserialize)]
        struct Variant {
            format: String,
            from: Descriptor,
            to: Descriptor,
            artifacts: std::collections::BTreeMap<String, Descriptor>,
        }
        let mut doc: Variant = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        if doc.format != "kitsunebi-update/1"
            || doc.from.object()? != source
            || doc.to.object()? != target
        {
            return Err(Error::Stale);
        }
        let id = doc
            .artifacts
            .remove(&name)
            .ok_or(Error::Integrity)?
            .object()?;
        if !(84..len).contains(&id.1) {
            return Err(Error::Integrity);
        }
        if let Some((dest, budget)) = destination {
            if id.1 > budget {
                return Err(Error::Limit);
            }
            let mut blob = self.client.blob(id.0, id.1, self.access)?;
            blob.path = format!("{path}/{}/verified", blake3::Hash::from(id.0));
            blob.cache_key.update(blob.path.as_bytes());
            blob.download(dest, progress)?;
        }
        Ok(Some(id))
    }
}
