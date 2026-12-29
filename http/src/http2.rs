// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result, bearer};
use reqwest::{Version, blocking};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

#[derive(Clone)]
pub(crate) struct Transport {
    client: blocking::Client,
    ca: Option<reqwest::Certificate>,
    counts: Arc<[AtomicU64; 2]>,
}

impl Client {
    /// Negotiate h2 or HTTP/1.1 over TLS for GET, KNR1 and KNP1.
    /// Optional PEM root is scoped to these requests including configured mirrors.
    pub fn with_http2(&self, pem: Option<&[u8]>) -> Result<Self> {
        let ca = pem
            .map(reqwest::Certificate::from_pem)
            .transpose()
            .map_err(|_| Error::Invalid)?;
        self.negotiate(ca)
    }
    pub(crate) fn negotiate(&self, ca: Option<reqwest::Certificate>) -> Result<Self> {
        if !self.base.starts_with("https://") {
            return Err(Error::Invalid);
        }
        let mut builder = blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(30));
        if let Some(cert) = ca.clone() {
            builder = builder.add_root_certificate(cert);
        }
        if let Some(proxy) = self.reqwest_proxy()? {
            builder = builder.proxy(proxy);
        }
        let mut next = self.clone();
        next.h2 = Some(Transport {
            client: builder.build().map_err(|_| Error::Transport)?,
            ca,
            counts: Default::default(),
        });
        next.ranges_supported = Default::default();
        next.pairs_supported = Default::default();
        if let Some(pool) = &self.pool {
            next = next.with_mirrors(&pool.endpoints().skip(1).collect::<Vec<_>>())?;
        }
        Ok(next)
    }
    /// Responses with HTTP/1.x and HTTP/2 headers, including mirrors and errors.
    pub fn protocol_counts(&self) -> [u64; 2] {
        self.h2.as_ref().map_or([0, 0], |t| {
            std::array::from_fn(|i| t.counts[i].load(Relaxed))
        })
    }
}
impl Transport {
    pub(crate) fn reroute(&self, c: &Client) -> Result<Client> {
        c.negotiate(self.ca.clone())
    }
    pub(crate) fn send(
        &self,
        url: &str,
        token: Option<&str>,
        range: Option<&str>,
        timeout: Option<Duration>,
        body: Option<Vec<u8>>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let mut request = match body {
            Some(data) => self
                .client
                .post(url)
                .header("Content-Type", "application/octet-stream")
                .body(data),
            None => self.client.get(url),
        };
        if let Some(t) = token {
            request = request.header("Authorization", bearer(t)?);
        }
        if let Some(r) = range {
            request = request.header("Range", r);
        }
        if let Some(t) = timeout {
            request = request.timeout(t);
        }
        let mut response = request.send().map_err(|_| Error::Transport)?;
        let version = response.version();
        self.counts[usize::from(version == Version::HTTP_2)].fetch_add(1, Relaxed);
        let mut result = ureq::http::Response::builder()
            .version(version)
            .status(response.status());
        *result.headers_mut().ok_or(Error::Transport)? = std::mem::take(response.headers_mut());
        result
            .body(ureq::Body::builder().reader(response))
            .map_err(|_| Error::Transport)
    }
}
