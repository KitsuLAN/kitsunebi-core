// SPDX-License-Identifier: AGPL-3.0-or-later
//! Синхронный клиент Kitsunebi. Сетевые операции выполняйте в рабочем потоке.
use kitsunebi_core::release::{Manifest, Pointer};
use std::sync::{Arc, Mutex};
use std::{io::Read, path::PathBuf, time::Duration};
use ureq::{Agent, http::Uri};

mod batch;
mod download;
mod parallel;
pub mod source;
mod sources;
pub use parallel::{ParallelReport, SourceReport};
pub use sources::MirrorStats;
mod events;
pub use events::{SnapshotEvent, Subscription};
mod snapshots;
pub use batch::{BatchError, BatchItem, BatchResult};
pub use download::{
    Access, Blob, BootstrapReport, DownloadBlock, ImportReport, IndexOptions, IndexReport,
    InstallCoverage, InstallEstimate, InstallOptions, InstallPlan, LocalIndex, LocalSource,
    RangeStats, ReadaheadStats, ReuseReport, Seed, Session, SessionStats, ShiftOptions,
    ShiftReport, StartupProfile, StartupRange,
};
pub use snapshots::{Branch, Page, Publication, Snapshot, Target};

use kitsunebi_delta::Result;
pub use kitsunebi_delta::{Error, delta, update};

#[derive(Clone)]
pub struct Client {
    agent: Agent,
    pool: Option<Arc<sources::Pool>>,
    recovery: Option<sources::Recovery>,
    pub(crate) ranges_supported: Arc<Mutex<bool>>,
    pub(crate) pairs_supported: Arc<Mutex<bool>>,
    base: String,
    cache: Option<PathBuf>,
}

fn segment(s: &str) -> Result<String> {
    if matches!(s, "" | "." | "..") || s.contains(['/', '\\']) || s.chars().any(char::is_control) {
        return Err(Error::Invalid);
    }
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~:".contains(&b) {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            write!(out, "%{b:02X}").unwrap();
        }
    }
    Ok(out)
}

impl Client {
    /// Базовый URL без /v1. HTTP допускается только на loopback для локального узла.
    pub fn new(base: &str) -> Result<Self> {
        let uri: Uri = base.parse().map_err(|_| Error::Invalid)?;
        let host = uri.host().ok_or(Error::Invalid)?;
        let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        if !matches!(uri.scheme_str(), Some("https"))
            && !(local && uri.scheme_str() == Some("http"))
        {
            return Err(Error::Invalid);
        }
        if host.is_empty() || base.contains(['?', '#', '@', '\\']) {
            return Err(Error::Invalid);
        }
        let agent = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            agent,
            pool: None,
            recovery: None,
            ranges_supported: Default::default(),
            pairs_supported: Default::default(),
            base: base.trim_end_matches('/').into(),
            cache: None,
        })
    }

    /// Отдельный каталог приложения, доступный только владельцу.
    pub fn with_cache(mut self, directory: impl Into<PathBuf>) -> Self {
        self.cache = Some(directory.into());
        self
    }

    fn get(
        &self,
        path: &str,
        token: Option<&str>,
        range: Option<&str>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        Self::body(self.open_get(path, token, range)?, limit)
    }

    fn open_get(
        &self,
        path: &str,
        token: Option<&str>,
        range: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.open_get_timed(path, token, range, None)
    }

    fn open_get_timed(
        &self,
        path: &str,
        token: Option<&str>,
        range: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let mut req = self.agent.get(format!("{}/v1/{path}", self.base));
        if timeout.is_some() {
            req = req.config().timeout_global(timeout).build();
        }
        if let Some(t) = token {
            req = req.header("Authorization", bearer(t)?);
        }
        if let Some(r) = range {
            req = req.header("Range", r);
        }
        let response = req.call().map_err(|_| Error::Transport)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(Error::Status(status));
        }
        Ok(response)
    }

    fn body(mut response: ureq::http::Response<ureq::Body>, limit: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transport)?;
        if bytes.len() as u64 > limit {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }

    /// Выбор по доверенному ключу, пространству и имени. Передайте сохранённый
    /// номер последнего принятого указателя (включая отзыв) как нижнюю границу.
    pub fn release(
        &self,
        issuer: &str,
        namespace: &str,
        name: &str,
        minimum: u64,
    ) -> Result<(Pointer, Manifest)> {
        #[derive(serde::Deserialize)]
        struct List {
            pointers: Vec<String>,
        }
        let path = format!("public/releases/{}/{}", segment(namespace)?, segment(name)?);
        let raw = self.get(&path, None, None, 1024 * 1024)?;
        let list: List = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        let mut best: Option<Pointer> = None;
        for token in list.pointers {
            if token.len() > 4096 {
                continue;
            }
            let Ok(p) = Pointer::verify(&token) else {
                continue;
            };
            if p.issuer != issuer || p.namespace != namespace || p.name != name {
                continue;
            }
            if let Some(previous) = &best {
                if previous.seq == p.seq && previous != &p {
                    return Err(Error::Integrity);
                }
                if previous.seq >= p.seq {
                    continue;
                }
            }
            best = Some(p);
        }
        let pointer = best.ok_or(Error::NoRelease)?;
        if pointer.seq < minimum {
            return Err(Error::Stale);
        }
        let root = pointer.manifest.ok_or(Error::Withdrawn(pointer.seq))?;
        let manifest = self.manifest(root)?;
        if manifest.name != name {
            return Err(Error::Integrity);
        }
        Ok((pointer, manifest))
    }

    /// Для корневого и включённых манифестов. Обход зависимостей задаёт приложение.
    pub fn manifest(&self, root: [u8; 32]) -> Result<Manifest> {
        let path = format!("public/{}", blake3::Hash::from(root));
        let raw = self.get(&path, None, None, 32 * 1024 * 1024)?;
        Self::verify_manifest(root, &raw)
    }

    fn verify_manifest(root: [u8; 32], raw: &[u8]) -> Result<Manifest> {
        if blake3::hash(raw).as_bytes() != &root {
            return Err(Error::Integrity);
        }
        Manifest::parse(raw).map_err(|_| Error::Integrity)
    }
}

fn bearer(token: &str) -> Result<ureq::http::HeaderValue> {
    if token.trim().is_empty() {
        return Err(Error::Invalid);
    }
    let mut auth = ureq::http::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| Error::Invalid)?;
    auth.set_sensitive(true);
    Ok(auth)
}
pub use download::scan;

pub mod queue;
pub mod selection;
pub use download::{Artifact, Catalog};
