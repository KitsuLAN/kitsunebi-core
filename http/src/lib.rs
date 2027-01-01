// SPDX-License-Identifier: AGPL-3.0-or-later
//! Синхронный клиент Kitsunebi. Сетевые операции выполняйте в рабочем потоке.
use kitsunebi_core::release::{Manifest, Pointer};
use std::sync::{Arc, Mutex};
use std::{io::Read, path::PathBuf, time::Duration};
use ureq::{Agent, http::Uri};

mod batch;
mod pack;
pub use pack::{FilePack, PackEntry, PackReport};
mod get_window;
pub use get_window::{GetPermit, GetWindow};
pub mod catalog;
#[cfg(feature = "confidential")]
pub mod confidential;
pub mod discovery;
mod download;
#[cfg(feature = "http2")]
mod http2;
#[cfg(feature = "mdns")]
pub mod lan;
mod parallel;
pub mod portable;
mod proxy;
pub mod source;
mod sources;
#[cfg(feature = "wss")]
pub mod wss;
pub use parallel::{ParallelReport, SourceReport};
pub use sources::{MirrorClass, MirrorStats};
mod events;
pub use events::{SnapshotEvent, Subscription};
mod snapshots;
pub use batch::{BatchError, BatchItem, BatchResult, UploadOutcome, UploadQueue};
pub use download::{
    Access, Blob, BootstrapReport, DownloadBlock, ImportReport, IndexOptions, IndexReport,
    InstallCoverage, InstallEstimate, InstallOptions, InstallPlan, LocalIndex, LocalSource,
    RangeStats, ReadaheadStats, ReuseReport, Seed, Session, SessionStats, ShiftOptions,
    ShiftReport, StartupProfile, StartupRange,
};
#[cfg(feature = "bittorrent")]
pub use download::{
    AdaptiveReport, AdaptiveSources, AdaptiveStats, PeerOptions, PeerReport, PeerRoute, Peers,
    RouteStats, UdpAnnounce, UdpReply,
};
pub use snapshots::{Branch, Page, Publication, Snapshot, Target};

use kitsunebi_delta::Result;
pub use kitsunebi_delta::{Error, delta, update};

#[derive(Clone)]
pub struct Client {
    agent: Agent,
    get_window: Option<GetWindow>,
    #[cfg(feature = "http2")]
    h2: Option<http2::Transport>,
    discovery: Option<Arc<discovery::Routes>>,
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
        Self::build(base, None, Default::default())
    }
    /// Use a specific PEM trust store for the HTTPS agent. The optional HTTP/2
    /// transport has a separate trust configuration (with_http2).
    pub fn new_with_ca_file(base: &str, path: &std::path::Path) -> Result<Self> {
        use ureq::tls::{PemItem, TlsConfig, parse_pem};
        if !base.starts_with("https://") {
            return Err(Error::Invalid);
        }
        let f = std::fs::File::open(path)?;
        if !f.metadata()?.is_file() {
            return Err(Error::Invalid);
        }
        let mut bytes = Vec::new();
        const LIMIT: u64 = 8 << 20;
        f.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Limit);
        }
        let mut roots = Vec::new();
        for item in parse_pem(&bytes) {
            match item {
                Ok(PemItem::Certificate(cert)) => roots.push(cert),
                _ => return Err(Error::Invalid),
            }
        }
        if roots.is_empty() {
            return Err(Error::Invalid);
        }
        Self::build(
            base,
            None,
            TlsConfig::builder().root_certs(roots.into()).build(),
        )
    }
    fn build(base: &str, route: Option<ureq::Proxy>, tls: ureq::tls::TlsConfig) -> Result<Self> {
        let uri: Uri = base.parse().map_err(|_| Error::Invalid)?;
        let host = uri.host().ok_or(Error::Invalid)?;
        let local =
            proxy::loopback(host) && route.as_ref().is_none_or(|p| proxy::loopback(p.host()));
        if !matches!(uri.scheme_str(), Some("https"))
            && !(local && uri.scheme_str() == Some("http"))
        {
            return Err(Error::Invalid);
        }
        if host.is_empty() || base.contains(['?', '#', '@', '\\']) {
            return Err(Error::Invalid);
        }
        let agent = Agent::config_builder()
            .proxy(route)
            .tls_config(tls)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            agent,
            get_window: None,
            #[cfg(feature = "http2")]
            h2: None,
            discovery: None,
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

    fn negotiating(&self) -> bool {
        #[cfg(feature = "http2")]
        return self.h2.is_some();
        #[cfg(not(feature = "http2"))]
        false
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
        let (_permit, timeout) = match &self.get_window {
            Some(window) => {
                let (permit, left) = window.acquire(timeout.unwrap_or(Duration::from_secs(30)))?;
                (Some(permit), Some(left))
            }
            None => (None, timeout),
        };
        // Recheck the live route after waiting and before sending credentials.
        self.check_primary(token)?;
        let url = format!("{}/v1/{path}", self.base);
        #[cfg(feature = "http2")]
        if let Some(t) = &self.h2 {
            let r = t.send(&url, token, range, timeout, None)?;
            if r.status() != 200 {
                return Err(Error::Status(r.status().as_u16()));
            }
            return Ok(r);
        }
        let mut req = self.agent.get(url);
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

    fn post_ranges(
        &self,
        path: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.post_ranges_timed(path, token, body, None)
    }

    fn post_ranges_timed(
        &self,
        path: &str,
        token: Option<&str>,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.check_primary(token)?;
        let url = format!("{}/v1/{path}", self.base);
        #[cfg(feature = "http2")]
        if let Some(t) = &self.h2 {
            return t.send(&url, token, None, timeout, Some(body));
        }
        let mut req = self
            .agent
            .post(url)
            .header("Content-Type", "application/octet-stream");
        if let Some(t) = token {
            req = req.header("Authorization", bearer(t)?);
        }
        if timeout.is_some() {
            req = req.config().timeout_global(timeout).build();
        }
        req.send(body.as_slice()).map_err(|_| Error::Transport)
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
