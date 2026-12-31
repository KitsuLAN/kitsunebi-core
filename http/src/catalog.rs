// SPDX-License-Identifier: AGPL-3.0-or-later
//! Portable public release contacts. The application owns the trust anchors,
//! allowed endpoints, freshness policy and an exclusive local state directory.
use crate::{Client, Error, Manifest, Pointer, Result, segment};
use kitsunebi_core::release::Sources;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

#[cfg(feature = "recovery")]
mod archive;

const TOKEN: usize = 4096;
const LIST: u64 = 1024 * 1024;
static STATE: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    pointer: String,
    sources: String,
}

#[derive(Deserialize)]
struct Releases {
    pointers: Vec<String>,
}
#[derive(Deserialize)]
struct Contacts {
    sources: Vec<String>,
}

/// Scoped to a trusted publisher, namespace and release name. Use the same
/// private directory for all names. Only one process may write the directory.
pub struct Catalog {
    issuer: String,
    namespace: String,
    name: String,
    pointer: PathBuf,
    sources: PathBuf,
    #[cfg(feature = "recovery")]
    grant: Option<archive::Grant>,
}

/// Local policy, never deserialized from a contact file. Unix seconds.
#[derive(Clone)]
pub struct Policy<'a> {
    pub now: i64,
    pub max_age: u64,
    pub minimum_release: u64,
    pub minimum_sources: u64,
    pub allowed: &'a [&'a str],
}

/// A point-in-time selection. Reopen after accepting an update or withdrawal.
pub struct Resolved {
    pub pointer: Pointer,
    pub sources_seq: u64,
    pub endpoint: String,
    pub manifest: Manifest,
    pub client: Client,
}

fn load(path: &Path) -> Result<Option<String>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut token = String::new();
    file.take(TOKEN as u64 + 1).read_to_string(&mut token)?;
    if token.len() > TOKEN {
        return Err(Error::Integrity);
    }
    Ok(Some(token))
}

fn save(path: &Path, token: &str) -> Result<()> {
    let dir = path.parent().ok_or(Error::Invalid)?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(token.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

trait Signed: Sized + PartialEq {
    fn parse(token: &str, scope: &Catalog) -> Option<Self>;
    fn seq(&self) -> u64;
}

impl Signed for Pointer {
    fn parse(token: &str, scope: &Catalog) -> Option<Self> {
        let p = Self::verify(token).ok()?;
        (p.issuer == scope.issuer && p.namespace == scope.namespace && p.name == scope.name)
            .then_some(p)
    }
    fn seq(&self) -> u64 {
        self.seq
    }
}
impl Signed for Sources {
    fn parse(token: &str, scope: &Catalog) -> Option<Self> {
        let s = Self::verify(token).ok()?;
        (s.issuer == scope.issuer && s.namespace == scope.namespace).then_some(s)
    }
    fn seq(&self) -> u64 {
        self.seq
    }
}

impl Catalog {
    pub fn new(dir: impl AsRef<Path>, issuer: &str, namespace: &str, name: &str) -> Result<Self> {
        if issuer.is_empty() || namespace.is_empty() || name.is_empty() {
            return Err(Error::Invalid);
        }
        let key = |scope: &[&str]| {
            let bytes = serde_json::to_vec(scope).expect("strings");
            dir.as_ref().join(blake3::hash(&bytes).to_hex().as_str())
        };
        Ok(Self {
            issuer: issuer.into(),
            namespace: namespace.into(),
            name: name.into(),
            pointer: key(&[issuer, namespace, name]),
            sources: key(&[issuer, namespace]),
            #[cfg(feature = "recovery")]
            grant: None,
        })
    }

    fn stored<T: Signed>(&self, path: &Path) -> Result<(T, String)> {
        let token = load(path)?.ok_or(Error::NoRelease)?;
        let signed = T::parse(&token, self).ok_or(Error::Integrity)?;
        Ok((signed, token))
    }

    fn select<T: Signed>(&self, tokens: Vec<String>) -> Result<(T, String)> {
        let mut seen = std::collections::BTreeMap::<u64, (T, String)>::new();
        if tokens.len() > 256 {
            return Err(Error::Limit);
        }
        for token in tokens {
            if token.len() > TOKEN {
                continue;
            }
            let Some(item) = T::parse(&token, self) else {
                continue;
            };
            if let Some((old, _)) = seen.get(&item.seq()) {
                if old != &item {
                    return Err(Error::Conflict(item.seq()));
                }
            } else {
                seen.insert(item.seq(), (item, token));
            }
        }
        seen.pop_last()
            .map(|(_, entry)| entry)
            .ok_or(Error::NoRelease)
    }

    // Only called with STATE held. Validate both streams before writing either.
    fn advances<T: Signed>(&self, path: &Path, item: &T) -> Result<bool> {
        if let Some(previous) = load(path)? {
            let old = T::parse(&previous, self).ok_or(Error::Integrity)?;
            if old.seq() > item.seq() {
                return Err(Error::Stale);
            }
            if old.seq() == item.seq() {
                if &old != item {
                    return Err(Error::Conflict(item.seq()));
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn pointer_candidate(&self, tokens: Vec<String>) -> Result<(Pointer, String)> {
        let (p, token) = self.select::<Pointer>(tokens)?;
        if p.manifest.is_none() {
            // A valid withdrawal takes effect even without a source list.
            let _guard = STATE.lock().map_err(|_| Error::Integrity)?;
            if self.advances(&self.pointer, &p)? {
                save(&self.pointer, &token)?;
            }
            return Err(Error::Withdrawn(p.seq));
        }
        Ok((p, token))
    }

    fn install(&self, release: Option<(Pointer, String)>, tokens: Vec<String>) -> Result<()> {
        let (s, token) = self.select::<Sources>(tokens)?;
        let _guard = STATE.lock().map_err(|_| Error::Integrity)?;
        let write_pointer = match &release {
            Some((p, _)) => self.advances(&self.pointer, p)?,
            None => false,
        };
        if self.advances(&self.sources, &s)? {
            save(&self.sources, &token)?;
        }
        if let Some((_, token)) = release.filter(|_| write_pointer) {
            save(&self.pointer, &token)?;
        }
        Ok(())
    }

    fn contacts(&self, client: &Client) -> Result<Vec<String>> {
        let ns = segment(&self.namespace)?;
        let raw = client.get(&format!("public/sources/{ns}"), None, None, LIST)?;
        let c: Contacts = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        Ok(c.sources)
    }

    /// Update addresses without looking up or advancing the pinned release.
    pub fn refresh_sources(&self, client: &Client) -> Result<()> {
        self.install(None, self.contacts(client)?)
    }

    /// Download the signed documents from an explicitly configured client.
    /// The release high-water mark (including withdrawal) is independent of contacts.
    pub fn refresh(&self, client: &Client) -> Result<()> {
        let ns = segment(&self.namespace)?;
        let path = format!("public/releases/{ns}/{}", segment(&self.name)?);
        let raw = client.get(&path, None, None, LIST)?;
        let r: Releases = serde_json::from_slice(&raw).map_err(|_| Error::Integrity)?;
        let release = self.pointer_candidate(r.pointers)?;
        self.install(Some(release), self.contacts(client)?)
    }

    /// Encode original signed documents. No credentials or local policy.
    pub fn export(&self) -> Result<Vec<u8>> {
        let _guard = STATE.lock().map_err(|_| Error::Integrity)?;
        let (_, pointer) = self.stored::<Pointer>(&self.pointer)?;
        let (_, sources) = self.stored::<Sources>(&self.sources)?;
        serde_json::to_vec(&Envelope {
            format: "kitsunebi-contacts/1".into(),
            pointer,
            sources,
        })
        .map_err(|_| Error::Invalid)
    }

    /// Offline import. Neither document can lower its local high-water mark.
    pub fn import(&self, raw: &[u8]) -> Result<()> {
        if raw.len() > 16 * 1024 {
            return Err(Error::Limit);
        }
        let e: Envelope = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        if e.format != "kitsunebi-contacts/1" {
            return Err(Error::Invalid);
        }
        let release = self.pointer_candidate(vec![e.pointer])?;
        self.install(Some(release), vec![e.sources])
    }

    /// Check the current local snapshot, including the contacts' age.
    pub fn inspect(&self, policy: &Policy<'_>) -> Result<(Pointer, Sources)> {
        let _guard = STATE.lock().map_err(|_| Error::Integrity)?;
        let (p, _) = self.stored::<Pointer>(&self.pointer)?;
        if p.manifest.is_none() {
            return Err(Error::Withdrawn(p.seq));
        }
        let (s, _) = self.stored::<Sources>(&self.sources)?;
        if p.seq < policy.minimum_release
            || s.seq < policy.minimum_sources
            || s.issued_at < 0
            || s.issued_at > policy.now
            || p.issued_at > policy.now
            || policy.now.abs_diff(s.issued_at) > policy.max_age
        {
            return Err(Error::Stale);
        }
        Ok((p, s))
    }

    /// Try all approved endpoints in policy order. The template supplies proxy
    /// and HTTP/2 policy, never an implicit fallback address.
    pub fn resolve(&self, template: &Client, policy: &Policy<'_>) -> Result<Resolved> {
        let (pointer, sources) = self.inspect(policy)?;
        let root = pointer.manifest.ok_or(Error::Integrity)?;
        let mut urls = Vec::new();
        for &url in policy.allowed {
            if sources.sources.iter().any(|u| u == url) && !urls.contains(&url) {
                urls.push(url);
            }
        }
        let mut last = Error::NoRelease;
        for (index, &url) in urls.iter().enumerate() {
            let mut client = template.mirror_client(url)?;
            client.cache = template.cache.clone();
            match client.manifest(root) {
                Ok(manifest) => {
                    if manifest.name != pointer.name {
                        return Err(Error::Integrity);
                    }
                    let mirrors: Vec<_> = urls[index + 1..].iter().copied().take(7).collect();
                    let client = client.with_mirrors(&mirrors)?;
                    if self.inspect(policy)? != (pointer.clone(), sources.clone()) {
                        return Err(Error::Stale);
                    }
                    return Ok(Resolved {
                        pointer,
                        sources_seq: sources.seq,
                        endpoint: url.into(),
                        manifest,
                        client,
                    });
                }
                Err(
                    e @ (Error::Transport
                    | Error::Status(404 | 408 | 429 | 500..=599)
                    | Error::Integrity),
                ) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}

// Shuttle metadata is read from an untrusted file. Never let a peer choose the
// local scope. Pointer and source sequence numbers advance independently.
pub(crate) struct Offline {
    pub pointer: Pointer,
    pub token: String,
    pub sources: String,
    pub incoming: bool,
}

impl Catalog {
    pub(crate) fn scope_key(&self) -> String {
        // The catalog already derives this name from issuer, namespace and release name.
        self.pointer
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    #[cfg(feature = "recovery")]
    pub(crate) fn has_grant(&self) -> bool {
        self.grant.is_some()
    }

    pub(crate) fn relay_pointer(&self, policy: &Policy<'_>) -> Result<Pointer> {
        #[cfg(feature = "recovery")]
        if self.has_grant() {
            let p = self.offline(None, policy)?.pointer;
            p.manifest.ok_or(Error::Withdrawn(p.seq))?;
            return Ok(p);
        }
        Ok(self.inspect(policy)?.0)
    }

    pub(crate) fn offline(
        &self,
        remote: Option<(&str, &str)>,
        policy: &Policy<'_>,
    ) -> Result<Offline> {
        let _lock = STATE.lock().map_err(|_| Error::Integrity)?;
        let mut releases = Vec::new();
        if let Some(t) = load(&self.pointer)? {
            releases.push(t);
        }
        let mut received = None;
        if let Some((token, _)) = remote {
            received = Some(Pointer::parse(token, self).ok_or(Error::Integrity)?);
            releases.push(token.to_owned());
        }
        let (pointer, token) = self.select::<Pointer>(releases)?;
        let advance = self.advances(&self.pointer, &pointer)?;
        let incoming = received.as_ref() == Some(&pointer);
        if pointer.manifest.is_none() {
            if advance {
                save(&self.pointer, &token)?;
            }
            return Ok(Offline {
                pointer,
                token,
                sources: String::new(),
                incoming,
            });
        }
        let mut lists = Vec::new();
        if let Some(t) = load(&self.sources)? {
            lists.push(t);
        }
        if let Some((_, s)) = remote.filter(|(_, s)| !s.is_empty()) {
            Sources::parse(s, self).ok_or(Error::Integrity)?;
            lists.push(s.to_owned());
        }
        let (s, sources) = self.select::<Sources>(lists)?;
        self.advances(&self.sources, &s)?;
        #[cfg(feature = "recovery")]
        let autonomous = self
            .grant
            .as_ref()
            .map(|g| g.check(&pointer))
            .transpose()?
            .is_some_and(|until| policy.now < until);
        #[cfg(not(feature = "recovery"))]
        let autonomous = false;
        if pointer.seq < policy.minimum_release
            || s.seq < policy.minimum_sources
            || pointer.issued_at > policy.now
            || s.issued_at < 0
            || s.issued_at > policy.now
            || (!autonomous && policy.now.abs_diff(s.issued_at) > policy.max_age)
        {
            return Err(Error::Stale);
        }
        Ok(Offline {
            pointer,
            token,
            sources,
            incoming,
        })
    }

    // A neighbor may refresh the signed source list but cannot switch
    // this running campaign to another release. offline persists withdrawals.
    #[cfg(feature = "swarm-tcp")]
    pub(crate) fn reconcile(
        &self,
        raw: &[u8],
        policy: &Policy<'_>,
        seq: u64,
        root: [u8; 32],
    ) -> Result<()> {
        let e: Envelope = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        if e.format != "kitsunebi-contacts/1" || e.pointer.len() > TOKEN || e.sources.len() > TOKEN
        {
            return Err(Error::Invalid);
        }
        let doc = self.offline(Some((&e.pointer, &e.sources)), policy)?;
        if doc.pointer.manifest.is_none() {
            return Err(Error::Withdrawn(doc.pointer.seq));
        }
        if !doc.incoming || doc.pointer.seq != seq || doc.pointer.manifest != Some(root) {
            return Err(Error::Stale);
        }
        self.accept_offline(&doc)
    }

    pub(crate) fn accept_offline(&self, doc: &Offline) -> Result<()> {
        let release = self.pointer_candidate(vec![doc.token.clone()])?;
        self.install(Some(release), vec![doc.sources.clone()])
    }
}
