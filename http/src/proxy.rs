// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result};
use ureq::{Proxy, ProxyProtocol, http::Uri};

pub(crate) fn loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

fn parse(endpoint: &str, credentials: Option<(&str, &str)>) -> Result<Proxy> {
    let uri: Uri = endpoint.parse().map_err(|_| Error::Invalid)?;
    let protocol = match uri.scheme_str() {
        Some("http") => ProxyProtocol::Http,
        Some("socks5" | "socks5h") => ProxyProtocol::Socks5h,
        _ => return Err(Error::Invalid),
    };
    let host = uri.host().filter(|h| !h.is_empty()).ok_or(Error::Invalid)?;
    let port = uri.port_u16().filter(|p| *p > 0).ok_or(Error::Invalid)?;
    if uri.path() != "/" || endpoint.contains(['@', '?', '#', '\\', '%']) {
        return Err(Error::Invalid);
    }
    let mut builder = Proxy::builder(protocol)
        .host(host)
        .port(port)
        .resolve_target(false);
    if let Some((user, pass)) = credentials {
        for field in [user, pass] {
            if !(1..=255).contains(&field.len())
                || !field.bytes().all(|b| b.is_ascii_graphic())
                || field.contains([':', '@', '/', '?', '#', '\\'])
            {
                return Err(Error::Invalid);
            }
        }
        builder = builder.username(user).password(pass);
    }
    let proxy = builder.build().map_err(|_| Error::Invalid)?;
    if proxy.host() != host
        || proxy.port() != port
        || proxy.resolve_target()
        || proxy.username().zip(proxy.password()) != credentials
    {
        return Err(Error::Invalid);
    }
    Ok(proxy)
}

impl Client {
    /// New mandatory route for all requests, including existing mirrors.
    /// Both SOCKS5 spellings delegate destination DNS to the proxy.
    pub fn with_proxy(&self, endpoint: &str, credentials: Option<(&str, &str)>) -> Result<Client> {
        let mut routed = Self::build(
            &self.base,
            Some(parse(endpoint, credentials)?),
            self.agent.config().tls_config().clone(),
        )?;
        #[cfg(feature = "http2")]
        if let Some(h) = &self.h2 {
            routed = h.reroute(&routed)?;
        }
        routed.get_window = self.get_window.clone();
        routed.cache = self.cache.clone();
        routed.recovery = self.recovery;
        if let Some(pool) = &self.pool {
            routed = routed.with_mirrors(&pool.endpoints().skip(1).collect::<Vec<_>>())?;
        }
        if let Some(routes) = &self.discovery {
            routed = routed.with_discovery(routes.manager())?;
        }
        Ok(routed)
    }
    pub(crate) fn mirror_client(&self, base: &str) -> Result<Self> {
        let mut mirror = Self::build(
            base,
            self.agent.config().proxy().cloned(),
            self.agent.config().tls_config().clone(),
        )?;
        mirror.get_window = self.get_window.clone();
        #[cfg(feature = "http2")]
        if let Some(h) = &self.h2 {
            if !mirror.base.starts_with("https://") {
                return Err(Error::Invalid);
            }
            return Ok(Self {
                h2: Some(h.clone()),
                ..mirror
            });
        }
        Ok(mirror)
    }
    pub(crate) fn proxy_scope(&self) -> Option<String> {
        let proxy = self.agent.config().proxy()?;
        Some(format!(
            "proxy/{:?}/{}/{}",
            proxy.protocol(),
            proxy.host(),
            proxy.port()
        ))
    }
}

#[cfg(any(feature = "http2", feature = "wss"))]
impl Client {
    pub(crate) fn reqwest_proxy(&self) -> Result<Option<reqwest::Proxy>> {
        if let Some(p) = self.agent.config().proxy() {
            let scheme = match p.protocol() {
                ureq::ProxyProtocol::Http => "http",
                ureq::ProxyProtocol::Socks5h => "socks5h",
                _ => return Err(Error::Invalid),
            };
            let mut proxy = reqwest::Proxy::all(format!("{scheme}://{}:{}", p.host(), p.port()))
                .map_err(|_| Error::Invalid)?;
            if let Some((u, pw)) = p.username().zip(p.password()) {
                proxy = proxy.basic_auth(u, pw);
            }
            return Ok(Some(proxy));
        }
        Ok(None)
    }
}
