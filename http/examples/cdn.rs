// SPDX-License-Identifier: AGPL-3.0-or-later
//! Loopback load generator for the node's bench/cdn.exs. One agent per independent client.
use kitsunebi_core::tree::{self, GROUP};
use kitsunebi_http::{Access, Client, GetWindow};
use serde_json::json;
use std::{
    env,
    io::{Read, Write},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};

const N: usize = 4 * 1024 * 1024;
fn fixture() -> Vec<u8> {
    let mut b = vec![0; N];
    blake3::Hasher::new()
        .update(b"kn-cdn-94")
        .finalize_xof()
        .fill(&mut b);
    b
}
fn url(s: &str) -> String {
    let port: u16 = s.parse().unwrap();
    assert_ne!(port, 0);
    format!("http://127.0.0.1:{port}")
}
fn pct(v: &mut [u128], p: usize) -> u128 {
    v.sort_unstable();
    v[(v.len() * p).div_ceil(100) - 1]
}
// Stage 96 assembled the complete response from independently owned pieces.
// Use the same verifier for both paths, including the final length check.
fn collect_pieces(root: [u8; 32], start: u64, end: u64, body: &[u8]) -> Vec<u8> {
    let mut decoder = tree::Decoder::new(root, N as u64, start, end);
    let pieces = decoder.push(body).unwrap();
    assert!(decoder.finished());
    pieces.into_iter().flat_map(|piece| piece.data).collect()
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let data = fixture();
    if args == ["fixture"] {
        std::io::stdout().write_all(&data).unwrap();
        return;
    }
    let base = url(&args[0]);
    let mode = &args[1];
    let hash = blake3::hash(&data);
    let root = *hash.as_bytes();
    if mode == "cache" || mode == "mirror" {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Client::new(&base).unwrap();
        if mode == "cache" {
            c = c.with_cache(dir.path());
        } else {
            c = c.with_mirrors(&[&url(&args[2])]).unwrap();
        }
        let blob = c.blob(root, N as u64, Access::Public).unwrap();
        let mut phases = vec![];
        let mut s = blob.session(N as u64).unwrap();
        for phase in if mode == "cache" {
            vec!["cold", "same", "reopen"]
        } else {
            vec!["route"]
        } {
            if phase == "reopen" {
                drop(s);
                s = blob.session(N as u64).unwrap();
            }
            let before = s.stats();
            let mut times = vec![];
            for i in 0..if mode == "cache" { 8 } else { 24 } {
                let offset = (i * 37 % 256) * GROUP;
                let start = Instant::now();
                let b = s
                    .read(offset as u64..(offset + GROUP) as u64, None)
                    .unwrap();
                times.push(start.elapsed().as_micros());
                assert_eq!(b.as_slice(), &data[offset..offset + GROUP]);
            }
            phases.push(json!({"phase":phase,"reads":times.len(),"p50_us":pct(&mut times,50),"p95_us":pct(&mut times,95),"body":s.stats().response_bytes-before.response_bytes,"hits":s.stats().hit_groups-before.hit_groups}));
        }
        let nodes: Vec<_> = c
            .source_stats()
            .iter()
            .map(|x| json!({"requests":x.requests,"ok":x.successes,"failed":x.failures}))
            .collect();
        if mode == "mirror" {
            assert_eq!(
                c.source_stats().iter().map(|s| s.successes).sum::<u64>(),
                24
            );
        }
        println!("{}", json!({"phases":phases,"nodes":nodes}));
        return;
    }
    let count: usize = args[2].parse().unwrap();
    let rounds: usize = args[3].parse().unwrap();
    assert!((1..=256).contains(&count) && (1..=256).contains(&rounds));
    let limit: usize = args.get(4).map_or(0, |v| v.parse().unwrap());
    let window = (limit > 0).then(|| GetWindow::new(limit).unwrap());
    let collect = args.get(5).is_some_and(|v| v == "pieces");
    let sdk = mode == "sdk";
    let spread = mode.starts_with("spread-");
    let full = mode.trim_start_matches("spread-").starts_with("full");
    let len = if full { N } else { GROUP };
    let proof = mode.ends_with("verified");
    let private = mode.starts_with("private");
    let path = if private {
        format!("{base}/v1/ns/bench:restricted/blob/{hash}")
    } else {
        format!("{base}/v1/public/{hash}")
    };
    let path = if proof {
        format!("{path}/verified")
    } else {
        path
    };
    let ticket = private.then(|| format!("Bearer {}", env::var("KN_CDN_TICKET").unwrap()));
    let gate = Barrier::new(count + 1);
    let ready = Barrier::new(count + 1);
    let (results, elapsed) = thread::scope(|scope| {
        let mut tasks = vec![];
        for id in 0..count {
            let (path, ticket, data, gate, ready) = (&path, &ticket, &data, &gate, &ready);
            let window = window.clone();
            let base = &base;
            tasks.push(scope.spawn(move || {
                let client: ureq::Agent = ureq::Agent::config_builder()
                    .proxy(None)
                    .timeout_global(Some(Duration::from_secs(60)))
                    .build()
                    .into();
                let api = sdk.then(|| {
                    let c = Client::new(base).unwrap();
                    match &window {
                        Some(w) => c.with_get_window(w.clone()).unwrap(),
                        None => c,
                    }
                });
                let mut out = Vec::new();
                ready.wait();
                gate.wait();
                if spread {
                    thread::sleep(Duration::from_micros((id * 100_000 / count) as u64));
                }
                for i in 0..rounds {
                    let at = if full {
                        0
                    } else {
                        ((id + i * count) * 73 % 256) * GROUP
                    };
                    let mut r = client.get(path);
                    if !full {
                        r = r.header("Range", format!("bytes={at}-{}", at + len - 1));
                    }
                    if let Some(t) = ticket {
                        r = r.header("Authorization", t.as_str());
                    }
                    let now = Instant::now();
                    if let Some(api) = &api {
                        let blob = api.blob(root, N as u64, Access::Public).unwrap();
                        match blob.read(at as u64..(at + len) as u64) {
                            Ok(b) => {
                                let us = now.elapsed().as_micros();
                                assert_eq!(b.as_slice(), &data[at..at + len]);
                                out.push(Ok((us, 0, 0)));
                            }
                            Err(kitsunebi_http::Error::Transport) => {
                                out.push(Err("sdk_transport".to_owned()))
                            }
                            Err(e) => panic!("unexpected SDK error: {e:?}"),
                        }
                        continue;
                    }
                    let permit = window
                        .as_ref()
                        .map(|w| w.acquire(Duration::from_secs(60)).unwrap());
                    if let Some((_, left)) = &permit {
                        r = r.config().timeout_global(Some(*left)).build();
                    }
                    let response = r.call();
                    drop(permit);
                    let mut resp = match response {
                        Ok(r) => r,
                        Err(ureq::Error::Io(e)) => {
                            out.push(Err(format!("{:?}", e.kind())));
                            continue;
                        }
                        Err(ureq::Error::StatusCode(n)) => {
                            out.push(Err(format!("http_{n}")));
                            continue;
                        }
                        Err(_) => {
                            out.push(Err("transport".to_owned()));
                            continue;
                        }
                    };
                    assert_eq!(
                        resp.status().as_u16(),
                        if full || proof { 200 } else { 206 }
                    );
                    let mut b = vec![];
                    if let Err(e) = resp
                        .body_mut()
                        .as_reader()
                        .take(2 * N as u64)
                        .read_to_end(&mut b)
                    {
                        out.push(Err(format!("body_{:?}", e.kind())));
                        continue;
                    }
                    let wire = b.len();
                    let read = now.elapsed().as_micros();
                    let verify = Instant::now();
                    let b = if proof && collect {
                        collect_pieces(root, at as u64, (at + len) as u64, &b)
                    } else if proof {
                        tree::decode(root, N as u64, at as u64, (at + len) as u64, &b).unwrap()
                    } else {
                        b
                    };
                    let decode = verify.elapsed().as_micros();
                    assert!(b == data[at..at + len], "content mismatch");
                    out.push(Ok((read, decode, wire)));
                }
                out
            }));
        }
        ready.wait();
        let start = Instant::now();
        gate.wait();
        let rows: Vec<_> = tasks.into_iter().flat_map(|t| t.join().unwrap()).collect();
        (rows, start.elapsed().as_secs_f64())
    });
    let mut errors = std::collections::BTreeMap::new();
    let mut samples: Vec<_> = results
        .into_iter()
        .filter_map(|row| match row {
            Ok(v) => Some(v),
            Err(k) => {
                *errors.entry(k).or_insert(0usize) += 1;
                None
            }
        })
        .collect();
    assert!(!samples.is_empty(), "no completed requests: {errors:?}");
    let wire = samples.iter().map(|v| v.2).sum::<usize>();
    let mut decode: Vec<_> = samples.iter().map(|v| v.1).collect();
    let mut times: Vec<_> = samples.drain(..).map(|v| v.0).collect();
    println!(
        "{}",
        json!({"window":limit,"clients":count,"requests":count*rounds,"ok":times.len(),"errors":errors,"useful":len*times.len(),"body":(!sdk).then_some(wire),"mib_s":len as f64*times.len() as f64/1048576./elapsed,"elapsed_ms":elapsed*1000.,"p50_us":pct(&mut times,50),"p95_us":pct(&mut times,95),"decode_p50_us":(!sdk).then(||pct(&mut decode,50))})
    );
}
