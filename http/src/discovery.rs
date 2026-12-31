// SPDX-License-Identifier: AGPL-3.0-or-later
#![doc = include_str!("../DISCOVERY.md")]
//! One opt-in search generation for public HTTP metadata. Providers feed
//! events concurrently. A new search uses a new handle, never a reset.
use crate::catalog::{Catalog, Policy};
use crate::{Client, Error, Result};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Provider {
    Catalog,
    Local,
    Application,
}

struct Entry {
    url: String,
    leases: Vec<(Provider, Instant)>,
}
impl Entry {
    fn live(&self, now: Instant) -> bool {
        self.leases.iter().any(|(_, end)| *end > now)
    }
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    cancelled: bool,
}

#[derive(Clone)]
pub struct Discovery {
    shared: Arc<(Mutex<State>, Condvar)>,
    budget: Duration,
}

impl Discovery {
    /// Exact trusted API bases, in preference order. Initially no live contacts.
    pub fn new(allowed: &[&str], budget: Duration) -> Result<Self> {
        if allowed.is_empty()
            || allowed.len() > 16
            || budget.is_zero()
            || budget > Duration::from_secs(120)
        {
            return Err(Error::Invalid);
        }
        let mut state = State::default();
        for &url in allowed {
            if url.len() > kitsunebi_core::release::MAX_SOURCE_URL
                || url.ends_with('/')
                || Client::new(url)?.base != url
            {
                return Err(Error::Invalid);
            }
            if !state.entries.iter().any(|e| e.url == url) {
                state.entries.push(Entry {
                    url: url.to_owned(),
                    leases: Vec::new(),
                });
            }
        }
        Ok(Self {
            shared: Arc::new((Mutex::new(state), Condvar::new())),
            budget,
        })
    }

    /// Populate a fresh generation from the verified signed catalog. Other
    /// providers can later announce independently approved endpoints.
    pub fn from_catalog(catalog: &Catalog, policy: &Policy<'_>, budget: Duration) -> Result<Self> {
        let (_, contacts) = catalog.inspect(policy)?;
        let manager = Self::new(policy.allowed, budget)?;
        let remaining = policy
            .max_age
            .saturating_sub(policy.now.abs_diff(contacts.issued_at));
        let ttl = Duration::from_secs(remaining.saturating_add(1).min(86400));
        for url in contacts.sources {
            if policy.allowed.contains(&url.as_str()) {
                manager.offer(Provider::Catalog, &url, ttl)?;
            }
        }
        Ok(manager)
    }

    /// The caller sets the local TTL. Zero withdraws just this provider.
    pub fn offer(&self, provider: Provider, url: &str, ttl: Duration) -> Result<()> {
        let until = Instant::now().checked_add(ttl).ok_or(Error::Invalid)?;
        let mut state = self.shared.0.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let entry = state
            .entries
            .iter_mut()
            .find(|e| e.url == url)
            .ok_or(Error::Invalid)?;
        entry.leases.retain(|(source, _)| *source != provider);
        if !ttl.is_zero() {
            entry.leases.push((provider, until));
        }
        self.shared.1.notify_all();
        Ok(())
    }

    pub fn cancel(&self) {
        let mut state = self.shared.0.lock().unwrap();
        state.cancelled = true;
        self.shared.1.notify_all();
    }

    /// Live contacts only. Never contacts a node.
    pub fn snapshot(&self) -> Result<Vec<String>> {
        let state = self.shared.0.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let now = Instant::now();
        Ok(state
            .entries
            .iter()
            .filter(|e| e.live(now))
            .map(|e| e.url.clone())
            .collect())
    }

    /// Return as soon as one provider succeeds.
    pub fn wait_first(&self) -> Result<String> {
        let index = self
            .next(0, Instant::now() + self.budget)?
            .ok_or(Error::NoRelease)?;
        let state = self.shared.0.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let entry = &state.entries[index];
        if !entry.live(Instant::now()) {
            return Err(Error::NoRelease);
        }
        Ok(entry.url.clone())
    }

    pub(crate) fn wait_retry(&self, until: Instant) -> Result<()> {
        let (lock, wake) = &*self.shared;
        let state = lock.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let (state, _) = wake
            .wait_timeout(state, until.saturating_duration_since(Instant::now()))
            .unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    pub(crate) fn budget(&self) -> Duration {
        self.budget
    }

    pub(crate) fn live_mask(&self) -> Result<u16> {
        let state = self.shared.0.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let now = Instant::now();
        Ok(state.entries.iter().enumerate().fold(0, |mask, (i, e)| {
            if e.live(now) { mask | (1 << i) } else { mask }
        }))
    }

    fn next(&self, tried: u16, deadline: Instant) -> Result<Option<usize>> {
        let (lock, wake) = &*self.shared;
        let mut state = lock.lock().unwrap();
        loop {
            if state.cancelled {
                return Err(Error::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return if tried == 0 {
                    Err(Error::NoRelease)
                } else {
                    Err(Error::Transport)
                };
            }
            let next = state
                .entries
                .iter()
                .enumerate()
                .position(|(i, e)| tried & (1 << i) == 0 && e.live(now));
            if next.is_some() || tried != 0 {
                return Ok(next);
            }
            state = wake.wait_timeout(state, deadline - now).unwrap().0;
        }
    }
}

pub(crate) struct Routes {
    manager: Discovery,
    nodes: Vec<Client>,
}

pub(crate) struct Attempt<'a> {
    pub client: &'a Client,
    lease: Option<(&'a Discovery, usize, Instant)>,
}
impl Attempt<'_> {
    pub fn is_discovered(&self) -> bool {
        self.lease.is_some()
    }
    pub fn timeout(&self) -> Result<Option<Duration>> {
        let Some((manager, i, deadline)) = self.lease else {
            return Ok(None);
        };
        let state = manager.shared.0.lock().unwrap();
        if state.cancelled {
            return Err(Error::Cancelled);
        }
        let now = Instant::now();
        if !state.entries[i].live(now) || now >= deadline {
            return Err(Error::Transport);
        }
        Ok(Some(deadline - now))
    }
}

impl Client {
    // Operations with no failover must not reuse a withdrawn primary.
    pub(crate) fn check_primary(&self, token: Option<&str>) -> Result<()> {
        if let Some(manager) = self.pool.as_ref().and_then(|pool| pool.live.as_ref()) {
            // Public discovery never authorizes forwarding a tracker grant.
            if token.is_some() {
                return Err(Error::Invalid);
            }
            if !manager.snapshot()?.contains(&self.base) {
                return Err(Error::NoRelease);
            }
        }
        Ok(())
    }

    /// Bind one pinned public object. Public verified and metadata requests
    /// follow live contacts. Never expose a discovered base for private calls.
    pub fn discovered_session(
        &self,
        manager: &Discovery,
        root: [u8; 32],
        size: u64,
        disk_bytes: u64,
    ) -> Result<crate::Session> {
        let first = manager.wait_first()?;
        let mut client = self.mirror_client(&first)?.with_discovery(manager)?;
        client.cache = self.cache.clone();
        client.recovery = self.recovery;
        let routes = client.discovery.as_ref().ok_or(Error::Invalid)?;
        client.pool = Some(Arc::new(crate::sources::Pool::discovered(
            routes.nodes.clone(),
            manager.clone(),
        )));
        client
            .blob(root, size, crate::Access::Public)?
            .session(disk_bytes)
    }

    /// Only public outboard and KNP1 requests use the live set. No implicit
    /// primary. Build transport settings before binding providers.
    pub fn with_discovery(&self, manager: &Discovery) -> Result<Self> {
        let urls: Vec<_> = manager
            .shared
            .0
            .lock()
            .unwrap()
            .entries
            .iter()
            .map(|e| e.url.clone())
            .collect();
        let nodes = urls
            .iter()
            .map(|url| self.mirror_client(url))
            .collect::<Result<_>>()?;
        let mut result = self.clone();
        result.discovery = Some(Arc::new(Routes {
            manager: manager.clone(),
            nodes,
        }));
        Ok(result)
    }

    pub(crate) fn metadata_route<T>(
        &self,
        public: bool,
        mut fetch: impl FnMut(Attempt<'_>) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let Some(routes) = self.discovery.as_ref().filter(|_| public) else {
            return fetch(Attempt {
                client: self,
                lease: None,
            });
        };
        let manager = &routes.manager;
        let deadline = Instant::now() + manager.budget;
        let mut tried = 0;
        let mut unsupported = false;
        let mut last = Error::NoRelease;
        while let Some(i) = manager.next(tried, deadline)? {
            tried |= 1 << i;
            let now = Instant::now();
            let until = if manager.live_mask()? & !tried != 0 {
                now + deadline.saturating_duration_since(now) / 2
            } else {
                deadline
            };
            let make = || Attempt {
                client: &routes.nodes[i],
                lease: Some((manager, i, until)),
            };
            let result = fetch(make());
            if matches!(result, Err(Error::Status(401 | 403))) {
                return result;
            }
            match make().timeout().and(result) {
                Ok(Some(item)) => return Ok(Some(item)),
                Ok(None) => unsupported = true,
                Err(
                    e @ (Error::Transport
                    | Error::Integrity
                    | Error::Status(404 | 405 | 408 | 429 | 500..=599)),
                ) => last = e,
                Err(e) => return Err(e),
            }
        }
        if unsupported { Ok(None) } else { Err(last) }
    }
}

impl Routes {
    pub(crate) fn manager(&self) -> &Discovery {
        &self.manager
    }
}
