// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Access, Client, Error};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
const DATA: &[u8] = b"proxy fixture";
const WAIT: Duration = Duration::from_secs(5);

fn exact(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    b
}
fn headers(s: &mut TcpStream) -> String {
    let mut h = Vec::new();
    while !h.ends_with(b"\r\n\r\n") {
        assert!(h.len() < 8192);
        h.push(exact(s, 1)[0]);
    }
    String::from_utf8(h).unwrap().to_ascii_lowercase()
}
fn proxy(
    socks: bool,
    count: usize,
    mut handler: impl FnMut(usize, &mut TcpStream) + Send + 'static,
) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!(
        "{}://{}",
        if socks { "socks5" } else { "http" },
        l.local_addr().unwrap()
    );
    let worker = thread::spawn(move || {
        for i in 0..count {
            let (mut socket, _) = l.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            handler(i, &mut socket);
        }
    });
    (route, worker)
}
fn handshake(s: &mut TcpStream, socks: bool, target: &str, auth: bool, deny: bool) {
    if socks {
        let greeting = exact(s, 2);
        assert_eq!(greeting[0], 5);
        let methods = exact(s, greeting[1] as usize);
        let method = if auth { 2 } else { 0 };
        assert!(methods.contains(&method));
        s.write_all(&[5, method]).unwrap();
        if auth {
            assert_eq!(exact(s, 5), [1, 1, b'u', 1, b'p']);
            s.write_all(&[1, deny as u8]).unwrap();
            if deny {
                return;
            }
        }
        let h = exact(s, 4);
        assert_eq!(h[..3], [5, 1, 0]);
        let name = match h[3] {
            3 => {
                let n = exact(s, 1)[0];
                String::from_utf8(exact(s, n as usize)).unwrap()
            }
            1 => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(exact(s, 4)).unwrap()).to_string(),
            _ => panic!("unexpected address"),
        };
        let port = u16::from_be_bytes(exact(s, 2).try_into().unwrap());
        assert_eq!(format!("{name}:{port}"), target);
        s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
    } else {
        let outer = headers(s);
        assert!(outer.starts_with(&format!("connect {target} http/1.1\r\n")));
        assert!(!outer.contains("bearer"));
        assert_eq!(outer.contains("proxy-authorization: basic dtpw"), auth);
        if deny {
            s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        } else {
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
        }
    }
}
fn reply(s: &mut TcpStream, status: u16, body: &[u8]) {
    write!(
        s,
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    s.write_all(body).unwrap();
}
fn payload() -> Vec<u8> {
    let mut b = (DATA.len() as u64).to_le_bytes().to_vec();
    b.extend(DATA);
    b
}
fn read(c: &Client) -> Result<Vec<u8>, Error> {
    c.blob(
        *blake3::hash(DATA).as_bytes(),
        DATA.len() as u64,
        Access::Public,
    )?
    .session(0)?
    .read(0..3, None)
}
#[test]
fn authenticated_tunnels_and_subscription() {
    for socks in [false, true] {
        let (url, job) = proxy(socks, 3, move |i, s| {
            handshake(s, socks, "localhost:3081", true, false);
            let request = headers(s);
            assert!(!request.contains("proxy-authorization"));
            assert!(request.contains("authorization: bearer ticket"));
            if i == 0 {
                assert!(request.contains("/verified"));
                reply(s, 200, &payload());
            } else {
                assert!(request.contains("/events "));
                reply(s, if i == 1 { 503 } else { 403 }, &[]);
            }
        });
        let c = Client::new("http://localhost:3081")
            .unwrap()
            .with_proxy(&url, Some(("u", "p")))
            .unwrap();
        let blob = c
            .blob(
                *blake3::hash(DATA).as_bytes(),
                DATA.len() as u64,
                Access::Private {
                    issuer: "issuer",
                    owner: "alice",
                    namespace: "test",
                    scope: "basic",
                    passport: "ticket",
                },
            )
            .unwrap();
        assert_eq!(blob.read(0..3).unwrap(), b"pro");
        let mut sub = c.subscribe("sdk:events", "ticket", "main", None).unwrap();
        assert!(matches!(sub.poll(WAIT), Err(Error::Status(403))));
        job.join().unwrap();
    }
}
#[test]
fn remote_dns_for_https_and_no_direct_fallback() {
    for socks in [false, true] {
        let (url, worker) = proxy(socks, 1, move |_, s| {
            handshake(s, socks, "origin.invalid:443", false, false);
            assert_eq!(exact(s, 1), [22]); // TLS handshake, not a plaintext GET.
        });
        let c = Client::new("https://origin.invalid")
            .unwrap()
            .with_proxy(&url, None)
            .unwrap();
        assert!(matches!(read(&c), Err(Error::Transport)));
        worker.join().unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = trap.local_addr().unwrap().to_string();
        let base = format!("http://{target}");
        let (url, worker) = proxy(socks, 1, move |_, s| {
            handshake(s, socks, &target, true, true)
        });
        let c = Client::new(&base)
            .unwrap()
            .with_proxy(&url, Some(("u", "p")))
            .unwrap();
        assert!(matches!(read(&c), Err(Error::Transport)));
        worker.join().unwrap();
        assert!(matches!(read(&c), Err(Error::Transport)));
        trap.set_nonblocking(true).unwrap();
        assert_eq!(
            trap.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
#[test]
fn mirrors_inherit_route_in_both_orders() {
    for before in [false, true] {
        let (route, worker) = proxy(false, 2, |i, s| {
            handshake(
                s,
                false,
                if i == 0 {
                    "localhost:3081"
                } else {
                    "localhost:3082"
                },
                false,
                false,
            );
            assert!(headers(s).contains("/verified"));
            if i == 0 {
                reply(s, 503, &[])
            } else {
                reply(s, 200, &payload())
            }
        });
        let a = Client::new("http://localhost:3081").unwrap();
        let m = ["http://localhost:3082"];
        let c = if before {
            a.with_proxy(&route, None)
                .unwrap()
                .with_mirrors(&m)
                .unwrap()
        } else {
            a.with_mirrors(&m)
                .unwrap()
                .with_proxy(&route, None)
                .unwrap()
        };
        assert_eq!(read(&c).unwrap(), b"pro");
        worker.join().unwrap();
    }
}
#[test]
fn reject_ambiguous_routes() {
    let c = Client::new("https://example.invalid").unwrap();
    for url in [
        "",
        "localhost:8080",
        "http://host",
        "http://host:0",
        "http://u:p@host:80",
        "socks4://host:1080",
        "http://host:90/path",
        "socks5://host:100?x",
        "http://host:99999",
    ] {
        assert!(
            matches!(c.with_proxy(url, None), Err(Error::Invalid)),
            "{url}"
        );
    }
    assert!(c.with_proxy("socks5h://localhost:1080", None).is_ok());
    assert!(c.with_proxy("http://host:80", Some(("u", ""))).is_err());
    assert!(
        Client::new("http://localhost:8080")
            .unwrap()
            .with_proxy("http://proxy.invalid:3128", None)
            .is_err()
    );
}

#[test]
fn parallel_failover_and_metadata_obey_route() {
    for socks in [false, true] {
        let data = vec![7u8; 16385];
        let mut builder = kitsunebi_core::tree::TreeBuilder::new();
        let mut pairs = builder.update(&data);
        pairs.extend(builder.finish().1);
        let (url, worker) = proxy(socks, 3, move |i, s| {
            handshake(
                s,
                socks,
                if i == 1 {
                    "localhost:3082"
                } else {
                    "localhost:3081"
                },
                false,
                false,
            );
            let request = headers(s);
            if i == 2 {
                assert!(request.contains("/outboard"));
                reply(s, 200, &pairs);
            } else {
                assert!(request.contains("/verified"));
                if i == 0 {
                    reply(s, 503, &[])
                } else {
                    reply(s, 200, &payload())
                }
            }
        });
        let c = Client::new("http://localhost:3081")
            .unwrap()
            .with_proxy(&url, None)
            .unwrap();
        let mirror = Client::new("http://localhost:3082").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("result");
        c.download_parallel(
            &[mirror],
            *blake3::hash(DATA).as_bytes(),
            DATA.len() as u64,
            &path,
            |_, _| true,
        )
        .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), DATA);
        let session = c
            .blob(
                *blake3::hash(&data).as_bytes(),
                data.len() as u64,
                Access::Public,
            )
            .unwrap()
            .session(0)
            .unwrap();
        assert_eq!(session.prepare_import(64, None).unwrap().outboard_bytes, 64);
        worker.join().unwrap();
    }
}

#[cfg(feature = "http2")]
#[test]
fn alpn_keeps_explicit_proxy_and_destination_dns() {
    assert!(matches!(
        Client::new("http://localhost:3081")
            .unwrap()
            .with_http2(None),
        Err(Error::Invalid)
    ));
    let origin = Client::new("https://origin.invalid").unwrap();
    let client = origin.with_http2(None).unwrap();
    assert!(client.with_mirrors(&["http://localhost:3081"]).is_err());
    for socks in [false, true] {
        let (url, worker) = proxy(socks, 2, move |_, s| {
            handshake(s, socks, "origin.invalid:443", true, false);
            assert_eq!(exact(s, 1), [22]);
        });
        for c in [
            client.with_proxy(&url, Some(("u", "p"))).unwrap(),
            origin
                .with_proxy(&url, Some(("u", "p")))
                .unwrap()
                .with_http2(None)
                .unwrap(),
        ] {
            assert!(matches!(read(&c), Err(Error::Transport)));
            assert_eq!(c.protocol_counts(), [0, 0]);
        }
        worker.join().unwrap();
    }
}

#[cfg(feature = "wss")]
#[test]
fn wss_requires_tls_and_keeps_mandatory_proxy() {
    use kitsunebi_http::Session;
    assert!(matches!(
        Client::new("http://localhost:3081").unwrap().wss(None),
        Err(Error::Invalid)
    ));
    for socks in [false, true] {
        let (url, worker) = proxy(socks, 1, move |_, s| {
            handshake(s, socks, "origin.invalid:443", true, true);
        });
        let source = Client::new("https://origin.invalid")
            .unwrap()
            .with_proxy(&url, Some(("u", "p")))
            .unwrap()
            .wss(None)
            .unwrap();
        let s = Session::from_source(
            *blake3::hash(DATA).as_bytes(),
            DATA.len() as u64,
            source,
            None,
        )
        .unwrap();
        assert!(matches!(s.read(0..3, None), Err(Error::Transport)));
        worker.join().unwrap();
    }
}
