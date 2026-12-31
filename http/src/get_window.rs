// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Shared admission limit from the start of a GET to its response headers.
/// Clones share capacity. No background workers or implicit retries.
#[derive(Clone)]
pub struct GetWindow(Arc<(Mutex<usize>, Condvar)>);

/// Drop to admit another request. Do not retain while consuming the body.
#[must_use]
pub struct GetPermit(GetWindow);

impl Drop for GetPermit {
    fn drop(&mut self) {
        let GetWindow(state) = &self.0;
        let (slots, ready) = &**state;
        *slots.lock().unwrap() += 1;
        ready.notify_one();
    }
}

impl GetWindow {
    pub fn new(limit: usize) -> Result<Self> {
        if limit == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self(Arc::new((Mutex::new(limit), Condvar::new()))))
    }

    /// Wait at most budget, returning the remainder for the transport.
    pub fn acquire(&self, budget: Duration) -> Result<(GetPermit, Duration)> {
        let start = Instant::now();
        let (slots, ready) = &*self.0;
        let mut free = slots.lock().unwrap();
        loop {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                // A notification may race the deadline. Pass on an unused slot.
                if *free != 0 {
                    ready.notify_one();
                }
                return Err(Error::Transport);
            }
            if *free > 0 {
                *free -= 1;
                return Ok((GetPermit(self.clone()), left));
            }
            free = ready.wait_timeout(free, left).unwrap().0;
        }
    }
}

impl Client {
    /// Limit GET starts across independent clients and their clones.
    /// Configure before binding mirrors, recovery or discovery. POST and SSE are unaffected.
    pub fn with_get_window(mut self, window: GetWindow) -> Result<Self> {
        if self.pool.is_some() || self.discovery.is_some() {
            return Err(Error::Invalid);
        }
        self.get_window = Some(window);
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_shared() {
        assert!(GetWindow::new(0).is_err());
        let w = GetWindow::new(1).unwrap();
        let t = Duration::from_secs(1);
        let (permit, _) = w.acquire(t).unwrap();
        assert!(matches!(
            w.clone().acquire(Duration::from_millis(2)),
            Err(Error::Transport)
        ));
        drop(permit);
        let (_permit, left) = w.acquire(t).unwrap();
        assert!(!left.is_zero() && left <= t);
    }

    #[test]
    fn routes_keep_window() {
        let w = GetWindow::new(1).unwrap();
        let c = Client::new("http://127.0.0.1")
            .unwrap()
            .with_get_window(w.clone())
            .unwrap();
        let (_permit, _) = w.acquire(Duration::from_secs(1)).unwrap();
        for other in [
            c.clone(),
            c.mirror_client("http://127.0.0.1:8080").unwrap(),
            c.with_proxy("http://127.0.0.1:1234", None).unwrap(),
        ] {
            assert!(
                other
                    .get_window
                    .unwrap()
                    .acquire(Duration::from_millis(1))
                    .is_err()
            );
        }
        assert!(c.with_mirrors(&[]).unwrap().with_get_window(w).is_err());
    }

    #[test]
    fn headers_release_slot_before_body_and_on_status_error() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let w = GetWindow::new(1).unwrap();
        let c = Client::new(&base)
            .unwrap()
            .with_get_window(w.clone())
            .unwrap();
        let t = Duration::from_secs(3);
        let (held, _) = w.acquire(t).unwrap();
        assert!(matches!(
            c.open_get_timed("blocked", None, None, Some(Duration::from_millis(5))),
            Err(Error::Transport)
        ));
        drop(held);
        let server = std::thread::spawn(move || {
            let accept = |path: &str| {
                let (stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(t)).unwrap();
                let mut lines = BufReader::new(&stream).lines();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    format!("GET /v1/{path} HTTP/1.1")
                );
                while !lines.next().unwrap().unwrap().is_empty() {}
                stream
            };
            let mut first = accept("first");
            first
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .unwrap();
            let mut second = accept("second");
            second
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            first.write_all(b"x").unwrap();
        });
        let response = c.open_get_timed("first", None, None, Some(t)).unwrap();
        assert!(matches!(
            c.open_get_timed("second", None, None, Some(t)),
            Err(Error::Status(403))
        ));
        let (_guard, _) = w.acquire(t).unwrap();
        assert_eq!(Client::body(response, 1).unwrap(), b"x");
        server.join().unwrap();
    }
}
