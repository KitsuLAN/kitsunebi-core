// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{self, Step, TreeBuilder};
use kitsunebi_http::{Access, Client, Error};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};
use tempfile::tempdir;
const M: usize = 1024 * 1024;

fn server(replies: Vec<(u16, Vec<u8>)>) -> (String, thread::JoinHandle<Vec<String>>) {
    server_with_hook(replies, |_| {})
}

fn server_with_hook(
    replies: Vec<(u16, Vec<u8>)>,
    mut before_body: impl FnMut(usize) + Send + 'static,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = vec![];
        for (status, body) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut headers).unwrap() > 0);
            }
            if headers == "STOP\r\n\r\n" {
                break;
            }
            if headers.starts_with("POST ") {
                use std::io::Read;
                let n = headers
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length: ")
                            .map(|v| v.parse::<usize>().unwrap())
                    })
                    .unwrap();
                reader.read_exact(&mut vec![0; n]).unwrap();
            }
            requests.push(headers.to_ascii_lowercase());
            let length = body.len() + usize::from(status == 0);
            let status = if status == 0 { 200 } else { status };
            let redirect = if status == 302 {
                "Location: /other\r\n"
            } else {
                ""
            };
            write!(
                socket,
                "HTTP/1.1 {status} Test\r\n{redirect}Content-Length: {length}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            before_body(requests.len());
            socket.write_all(&body).unwrap();
        }
        requests
    });
    (base, handle)
}

fn answer(data: &[u8], start: usize, end: usize) -> Vec<u8> {
    let mut builder = TreeBuilder::new();
    let mut out = builder.update(data);
    out.extend(builder.finish().1);
    answer_from_tree(data, start, end, &out)
}
fn answer_from_tree(data: &[u8], start: usize, end: usize, out: &[u8]) -> Vec<u8> {
    let size = data.len() as u64;
    let mut body = size.to_le_bytes().to_vec();
    for step in tree::plan(size, start as u64, end as u64).2 {
        match step {
            Step::Parent(at) => body.extend(&out[at as usize..at as usize + 64]),
            Step::Leaf(at, n) => body.extend(&data[at as usize..at as usize + n]),
        }
    }
    body
}

#[test]
fn signed_release() {
    // Публичная часть контрольного примера Kitsunebi docs/contracts/v1.json.
    let sample: serde_json::Value = serde_json::from_str(include_str!("release.json")).unwrap();
    let issuer = sample["issuer"].as_str().unwrap();
    let list = serde_json::json!({"pointers":["bad",sample["pointer"]]})
        .to_string()
        .into_bytes();
    let revoked = serde_json::json!({"pointers":[sample["withdrawal"],sample["pointer"]]})
        .to_string()
        .into_bytes();
    let (base, log) = server(
        vec![(200, list.clone()); 5]
            .into_iter()
            .chain([
                (200, b"bad".to_vec()),
                (200, list),
                (
                    200,
                    sample["manifest"].as_str().unwrap().as_bytes().to_vec(),
                ),
                (200, revoked),
            ])
            .collect(),
    );
    let client = Client::new(&base).unwrap();
    let release = |id, ns, name, min| client.release(id, ns, name, min);
    for (id, ns, name) in [
        ("wrong", "pagucha:demo", "demo"),
        (issuer, "other", "demo"),
        (issuer, "pagucha:demo", "other"),
    ] {
        assert!(matches!(release(id, ns, name, 0), Err(Error::NoRelease)));
    }
    let demo = |min| release(issuer, "pagucha:demo", "demo", min);
    assert!(matches!(demo(2), Err(Error::Stale)));
    assert!(matches!(demo(1), Err(Error::Integrity)));
    assert_eq!(demo(1).unwrap().1.files[0].path, "demo.txt");
    assert!(matches!(demo(1), Err(Error::Withdrawn(2))));
    assert!(log.join().unwrap()[0].starts_with("get /v1/public/releases/pagucha:demo/demo "));
}

#[test]
fn resume_and_repair() {
    let data = vec![42u8; M + 100];
    let first = answer(&data, 0, M);
    let tail = answer(&data, M, data.len());
    let (base, log) = server(vec![
        (200, first.clone()),
        (0, tail.clone()),
        (200, tail),
        (200, first),
    ]);
    let dir = tempdir().unwrap();
    let cache = dir.path().join("cache");
    let dest = dir.path().join("out");
    fs::write(&dest, "old").unwrap();
    let client = Client::new(&base).unwrap().with_cache(&cache);
    let blob = client
        .blob(
            *blake3::hash(&data).as_bytes(),
            data.len() as u64,
            Access::Public,
        )
        .unwrap();
    assert!(matches!(
        blob.download(&dest, |done, _| done == 0),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        blob.download(&dest, |_, _| true),
        Err(Error::Transport)
    ));
    assert_eq!(fs::read(&dest).unwrap(), b"old");
    let block = fs::read_dir(&cache)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    blob.download(&dest, |_, _| true).unwrap();
    fs::write(block, b"broken").unwrap();
    blob.download(&dest, |_, _| true).unwrap();
    assert_eq!(fs::read(dest).unwrap(), data);
    let requests = log.join().unwrap();
    for (i, start) in [0, M, M, 0].iter().enumerate() {
        assert!(requests[i].contains(&format!("range: bytes={start}-")));
    }
}

#[test]
fn private_access_and_unaligned_range() {
    let data: Vec<_> = (0..70000).map(|i| (i % 251) as u8).collect();
    let proof = answer(&data, 17000, 35000);
    let mut bad = proof.clone();
    *bad.last_mut().unwrap() ^= 1;
    let (base, log) = server(vec![(200, proof), (403, vec![]), (200, bad)]);
    let dir = tempdir().unwrap();
    let client = Client::new(&base).unwrap().with_cache(dir.path());
    let access = Access::Private {
        issuer: "a",
        namespace: "demo",
        owner: "b",
        scope: "c",
        passport: "secret",
    };
    let blob = client
        .blob(*blake3::hash(&data).as_bytes(), data.len() as u64, access)
        .unwrap();
    assert_eq!(blob.read(17000..35000).unwrap(), data[17000..35000]);
    assert!(matches!(blob.read(17000..35000), Err(Error::Status(403))));
    assert!(matches!(blob.read(17000..35000), Err(Error::Integrity)));
    assert!(matches!(blob.read(0..70001), Err(Error::Invalid)));
    for req in log.join().unwrap() {
        assert!(req.contains("authorization: bearer secret"));
        assert!(!req.lines().next().unwrap().contains("secret"));
    }
}

#[test]
fn isolated_private_cache() {
    let data = vec![23; M + 2];
    let first = answer(&data, 0, M);
    let tail = answer(&data, M, data.len());
    let (base, log) = server(vec![
        (200, first.clone()),
        (200, tail.clone()),
        (200, first.clone()),
        (200, first.clone()),
        (200, tail.clone()),
        (200, first),
        (200, tail),
        (401, vec![]),
    ]);
    let dir = tempdir().unwrap();
    let client = Client::new(&base)
        .unwrap()
        .with_cache(dir.path().join("cache"));
    let run = |owner, scope| {
        let blob = client
            .blob(
                *blake3::hash(&data).as_bytes(),
                data.len() as u64,
                Access::Private {
                    issuer: "a",
                    owner,
                    scope,
                    namespace: "demo",
                    passport: "test",
                },
            )
            .unwrap();
        blob.download(&dir.path().join("out"), |_, _| true)
    };
    run("a", "chat").unwrap();
    run("a", "chat").unwrap();
    run("b", "chat").unwrap();
    run("b", "guild").unwrap();
    assert!(matches!(run("a", "chat"), Err(Error::Status(401))));
    assert_eq!(log.join().unwrap().len(), 8);
}

#[test]
fn endpoint_and_empty_blob() {
    for url in [
        "http://example.org",
        "https://user@host",
        "https://host?q",
        "https://host/#x",
        "file:///tmp",
    ] {
        assert!(Client::new(url).is_err());
    }
    let (base, log) = server(vec![(200, vec![0; 8]), (200, vec![0; 8])]);
    let client = Client::new(&base).unwrap();
    assert!(client.release("a", "..", "x", 0).is_err());
    assert_eq!(
        client
            .blob(*blake3::hash(&[]).as_bytes(), 0, Access::Public)
            .unwrap()
            .read(0..0)
            .unwrap(),
        Vec::<u8>::new()
    );
    assert!(matches!(
        client.blob([0; 32], 0, Access::Public).unwrap().read(0..0),
        Err(Error::Integrity)
    ));
    log.join().unwrap();
}

#[test]
fn no_redirects_or_oversized_metadata() {
    let (base, log) = server(vec![(302, vec![]), (200, vec![0; M + 1])]);
    let client = Client::new(&base).unwrap();
    let blob = client
        .blob(
            [0; 32],
            32,
            Access::Private {
                issuer: "a",
                namespace: "demo",
                owner: "b",
                scope: "c",
                passport: "secret",
            },
        )
        .unwrap();
    assert!(matches!(blob.read(0..32), Err(Error::Status(302))));
    assert!(matches!(
        client.release("a", "ns", "n", 0),
        Err(Error::Limit)
    ));
    let requests = log.join().unwrap();
    assert!(!requests[1].contains("authorization"));
}

#[test]
fn private_metadata_is_checked_before_returning_to_the_caller() {
    let bad = serde_json::json!({
        "branch":"other", "revision":1, "author":"a", "created_at":1,
        "manifest": "00".repeat(32)
    });
    let (base, handle) = server(vec![
        (200, serde_json::to_vec(&bad).unwrap()),
        (
            200,
            br#"{"items":[{"branch":"main","revision":1}],"next":"other"}"#.to_vec(),
        ),
        (200, br#"{"items":[],"next":3}"#.to_vec()),
        (200, include_bytes!("release.json").to_vec()),
    ]);
    let client = Client::new(&base).unwrap();
    let token = "test-token";
    assert!(matches!(
        client.snapshot("ns", token, "main", None),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        client.branches("ns", token, None),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        client.history("ns", token, "main", None),
        Err(Error::Integrity)
    ));
    assert!(matches!(
        client.private_manifest("ns", token, [0; 32]),
        Err(Error::Integrity)
    ));
    for headers in handle.join().unwrap() {
        assert!(headers.contains("authorization: bearer test-token\r\n"));
        assert!(!headers.lines().next().unwrap().contains(token));
    }
}

#[test]
fn streamed_resume_after_disconnect() {
    use kitsunebi_http::DownloadBlock;
    let data: Vec<_> = (0..8 * M).map(|i| (i % 251) as u8).collect();
    let root = *blake3::hash(&data).as_bytes();
    for (mode, step) in [(DownloadBlock::MiB1, M), (DownloadBlock::MiB4, 4 * M)] {
        let resume = (5 * M + M / 2) / step * step;
        let mut replies = Vec::new();
        for start in (0..resume).step_by(step) {
            replies.push((200, answer(&data, start, start + step)));
        }
        let mut partial = answer(&data, resume, resume + step);
        // Deliver 5.5 MiB of payload total, including the corresponding proof bytes.
        let mut offset = 8;
        let mut delivered = resume;
        for item in tree::plan(data.len() as u64, resume as u64, (resume + step) as u64).2 {
            match item {
                Step::Parent(_) => offset += 64,
                Step::Leaf(_, n) => {
                    offset += n;
                    delivered += n;
                }
            }
            if delivered == 5 * M + M / 2 {
                break;
            }
        }
        partial.truncate(offset);
        replies.push((0, partial));
        let retry = replies.len();
        for start in (resume..data.len()).step_by(step) {
            replies.push((200, answer(&data, start, start + step)));
        }
        let (base, log) = server(replies);
        let dir = tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("out");
        fs::write(&target, b"previous").unwrap();
        let run = |last: &mut u64| {
            Client::new(&base)
                .unwrap()
                .with_cache(&cache)
                .blob(root, data.len() as u64, Access::Public)
                .unwrap()
                .download_streaming(&target, mode, |done, _| {
                    *last = done;
                    true
                })
        };
        let mut last = 0;
        assert!(matches!(run(&mut last), Err(Error::Transport)));
        assert_eq!(last as usize, 5 * M + M / 2);
        assert_eq!(fs::read(&target).unwrap(), b"previous");
        assert_eq!(fs::read_dir(&cache).unwrap().count(), resume / step);
        run(&mut last).unwrap();
        assert_eq!(fs::read(&target).unwrap(), data);
        let requests = log.join().unwrap();
        assert!(requests[retry].contains(&format!("range: bytes={resume}-")));
        println!(
            "{mode:?}: retry offset {resume}, repeated payload {}",
            delivered - resume
        );
    }
}

#[test]
fn streamed_cache_repair_and_cancellation() {
    use kitsunebi_http::DownloadBlock::MiB4;
    let data = vec![42; 4 * M + 193];
    let full = answer(&data, 0, 4 * M);
    let tail = answer(&data, 4 * M, data.len());
    let (base, log) = server(vec![(200, full.clone()), (200, tail), (200, full)]);
    let dir = tempdir().unwrap();
    let cache = dir.path().join("cache");
    let dest = dir.path().join("out");
    let client = Client::new(&base).unwrap().with_cache(&cache);
    let blob = client
        .blob(
            *blake3::hash(&data).as_bytes(),
            data.len() as u64,
            Access::Public,
        )
        .unwrap();
    blob.download_streaming(&dest, MiB4, |_, _| true).unwrap();
    fs::write(&dest, b"old").unwrap();
    assert!(matches!(
        blob.download_streaming(&dest, MiB4, |n, _| n == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&dest).unwrap(), b"old");
    let path = fs::read_dir(&cache)
        .unwrap()
        .flatten()
        .find(|f| f.metadata().unwrap().len() > 4 * M as u64)
        .unwrap()
        .path();
    let mut broken = fs::read(&path).unwrap();
    *broken.last_mut().unwrap() ^= 1;
    fs::write(path, broken).unwrap();
    let mut last = None;
    blob.download_streaming(&dest, MiB4, |n, _| {
        assert!(last.is_none_or(|old| n > old));
        last = Some(n);
        true
    })
    .unwrap();
    assert_eq!(fs::read(dest).unwrap(), data);
    assert_eq!(log.join().unwrap().len(), 3);
}

#[test]
fn streamed_rejects_bad_end_and_revoked_access() {
    use kitsunebi_http::DownloadBlock::MiB1;
    let data = vec![37; M + 1];
    let first = answer(&data, 0, M);
    let mut bad = first.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut extra = first.clone();
    extra.push(0);
    let (base, log) = server(vec![
        (200, bad),
        (200, extra),
        (200, first),
        (200, answer(&data, M, M + 1)),
        (403, vec![]),
    ]);
    let dir = tempdir().unwrap();
    let dest = dir.path().join("out");
    let client = Client::new(&base)
        .unwrap()
        .with_cache(dir.path().join("cache"));
    let blob = client
        .blob(
            *blake3::hash(&data).as_bytes(),
            data.len() as u64,
            Access::Private {
                issuer: "a",
                namespace: "demo",
                owner: "alice",
                scope: "chat",
                passport: "test",
            },
        )
        .unwrap();
    let get = || blob.download_streaming(&dest, MiB1, |_, _| true);
    for _ in 0..2 {
        assert!(matches!(get(), Err(Error::Integrity)));
        assert!(!dest.exists());
    }
    get().unwrap();
    fs::write(&dest, b"old").unwrap();
    assert!(matches!(get(), Err(Error::Status(403))));
    assert_eq!(fs::read(&dest).unwrap(), b"old");
    assert!(
        log.join()
            .unwrap()
            .iter()
            .all(|r| r.contains("authorization: bearer test"))
    );
}

#[test]
fn streamed_cancel_does_not_wait_for_end_of_response() {
    use std::{sync::mpsc, time::Duration};
    let data = vec![1; M];
    let proof = answer(&data, 0, M);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let (release, wait) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        for line in BufReader::new(&socket).lines() {
            if line.unwrap().is_empty() {
                break;
            }
        }
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            proof.len()
        )
        .unwrap();
        socket.write_all(&proof[..65536]).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let dir = tempdir().unwrap();
    let cache = dir.path().join("cache");
    let dest = dir.path().join("out");
    let client = client.with_cache(&cache);
    let blob = client
        .blob(*blake3::hash(&data).as_bytes(), M as u64, Access::Public)
        .unwrap();
    let mut seen = 0;
    let result = blob.download_streaming(&dest, kitsunebi_http::DownloadBlock::MiB1, |n, _| {
        seen = n;
        n == 0
    });
    release.send(()).unwrap();
    server.join().unwrap();
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_eq!(seen, tree::GROUP as u64);
    assert!(!dest.exists());
    assert_eq!(fs::read_dir(cache).unwrap().count(), 0);
}

#[test]
fn parallel_corrupt_source_hands_off_verified_prefix() {
    // Smaller than the scheduler's minimum steal size, so the second node
    // receives work only after the first response fails verification.
    let data = vec![19; 513 * 1024 + 17];
    let mut broken = answer(&data, 0, data.len());
    *broken.last_mut().unwrap() ^= 1;
    let (a, first) = server(vec![(200, broken)]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mirror = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let copy = data.clone();
    let second = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut headers).unwrap() > 0);
        }
        let headers = headers.to_ascii_lowercase();
        assert!(!headers.contains("authorization:"));
        let start: usize = headers
            .split_once("range: bytes=")
            .unwrap()
            .1
            .split_once('-')
            .unwrap()
            .0
            .parse()
            .unwrap();
        assert!(start > 0 && start < copy.len());
        let reply = answer(&copy, start, copy.len());
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reply.len()
        )
        .unwrap();
        socket.write_all(&reply).unwrap();
        start
    });
    let dir = tempdir().unwrap();
    let path = dir.path().join("result");
    let report = Client::new(&a)
        .unwrap()
        .download_parallel(
            &[mirror],
            *blake3::hash(&data).as_bytes(),
            data.len() as u64,
            &path,
            |_, _| true,
        )
        .unwrap();
    assert!(report.sources[0].failed);
    assert_eq!(report.sources[0].payload_bytes, data.len() as u64);
    assert_eq!(
        report.sources[1].payload_bytes,
        report.sources[1].unique_bytes
    );
    assert_eq!(
        report.sources[0].unique_bytes,
        second.join().unwrap() as u64
    );
    assert_eq!(report.duplicate_bytes, 0);
    assert_eq!(fs::read(path).unwrap(), data);
    assert!(first.join().unwrap()[0].starts_with("get /v1/public/"));
}

#[test]
fn parallel_total_failure_and_cancellation_keep_destination() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("result");
    fs::write(&path, b"old").unwrap();
    let data = vec![42; 32000];
    let root = *blake3::hash(&data).as_bytes();
    let size = data.len() as u64;
    let (a, ta) = server(vec![(404, vec![]), (200, answer(&data, 0, data.len()))]);
    let (b, tb) = server(vec![(403, vec![])]);
    let client = Client::new(&a).unwrap();
    assert!(matches!(
        client.download_parallel(&[Client::new(&b).unwrap()], root, size, &path, |_, _| true),
        Err(Error::Status(403))
    ));
    assert_eq!(fs::read(&path).unwrap(), b"old");
    assert!(matches!(
        client.download_parallel(&[], root, size, &path, |n, _| n == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"old");
    ta.join().unwrap();
    tb.join().unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn parallel_validates_before_connecting() {
    let client = Client::new("http://127.0.0.1:1").unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("result");
    let root = *blake3::hash(&[]).as_bytes();
    assert!(matches!(
        client.download_parallel(std::slice::from_ref(&client), root, 1, &path, |_, _| true),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        client.download_parallel(&[], root, u64::MAX, &path, |_, _| true),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        client.download_parallel(&[], [0; 32], 0, &path, |_, _| true),
        Err(Error::Integrity)
    ));
    assert!(!path.exists());
    client
        .download_parallel(&[], root, 0, &path, |_, _| true)
        .unwrap();
    assert_eq!(fs::metadata(path).unwrap().len(), 0);
}

const G: usize = tree::GROUP;
const SIZE: usize = 2 * M + 731;

fn sample_bytes() -> Vec<u8> {
    let mut data = vec![0; SIZE];
    blake3::Hasher::new()
        .update(b"session fixture")
        .finalize_xof()
        .fill(&mut data);
    data
}

fn public_session(base: &str, dir: &std::path::Path, data: &[u8]) -> kitsunebi_http::Session {
    Client::new(base)
        .unwrap()
        .with_cache(dir)
        .blob(
            *blake3::hash(data).as_bytes(),
            data.len() as u64,
            Access::Public,
        )
        .unwrap()
        .session(3 * M as u64)
        .unwrap()
}

fn requested(log: Vec<String>) -> Vec<(usize, usize)> {
    log.iter()
        .map(|headers| {
            let range = headers
                .lines()
                .find_map(|s| s.strip_prefix("range: bytes="))
                .unwrap();
            let (a, b) = range.split_once('-').unwrap();
            (a.parse().unwrap(), b.parse::<usize>().unwrap() + 1)
        })
        .collect()
}

#[test]
fn session_resume() {
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let ranges = [
        (0, 4 * G),
        (4 * G, 5 * G),
        (5 * G, M),
        (M, 2 * M),
        (2 * M, SIZE),
    ];
    let replies: Vec<_> = ranges
        .iter()
        .map(|&(a, b)| (200, answer(&data, a, b)))
        .collect();
    let wire = replies[2..]
        .iter()
        .map(|(_, b)| b.len() as u64)
        .sum::<u64>();
    let (base, log) = server(replies);
    let s = public_session(&base, cache.path(), &data);
    for (a, b) in [(0, 4 * G), (G, 2 * G), (3 * G, 5 * G), (G - 1, G + 3)] {
        assert_eq!(s.read(a as u64..b as u64, None).unwrap(), data[a..b]);
    }
    assert_eq!(s.stats().data_bytes, 5 * G as u64);
    assert_eq!(s.stats().hit_groups, 4);
    drop(s);
    let s = public_session(&base, cache.path(), &data);
    let dest = cache.path().join("file");
    s.download(&dest, None, |_, _| true).unwrap();
    assert_eq!(fs::read(dest).unwrap(), data);
    let stats = s.stats();
    assert_eq!(stats.response_bytes, wire);
    assert_eq!(stats.data_bytes, 2_015_963);
    assert_eq!(stats.repeated_bytes, 0);
    let actual = requested(log.join().unwrap());
    assert_eq!(actual, ranges);
    assert_eq!(
        actual[2..].iter().map(|&(a, b)| b - a).sum::<usize>(),
        2_015_963
    );
}

#[test]
fn session_corruption_and_cancel() {
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let mut bad = answer(&data, 0, G);
    bad[8] ^= 1;
    let (base, log) = server(vec![
        (200, answer(&data, 0, 2 * G)),
        (200, bad),
        (200, answer(&data, 0, G)),
    ]);
    let s = public_session(&base, cache.path(), &data);
    s.read(0..(2 * G) as u64, None).unwrap();
    drop(s);
    let path = fs::read_dir(cache.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&path).unwrap();
    bytes[1000] ^= 1;
    fs::write(path, bytes).unwrap();
    let s = public_session(&base, cache.path(), &data);
    let dest = cache.path().join("old");
    fs::write(&dest, b"old").unwrap();
    assert!(matches!(
        s.download(&dest, None, |_, _| true),
        Err(Error::Integrity)
    ));
    assert_eq!(fs::read(&dest).unwrap(), b"old");
    assert_eq!(s.read(0..(2 * G) as u64, None).unwrap(), data[..2 * G]);
    assert_eq!(requested(log.join().unwrap()), [(0, 2 * G), (0, G), (0, G)]);
    let (base, log) = server(vec![(200, answer(&data, 2 * G, M))]);
    let s = public_session(&base, cache.path(), &data);
    assert!(matches!(
        s.download(&dest, None, |done, _| done == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(dest).unwrap(), b"old");
    assert_eq!(requested(log.join().unwrap()), [(2 * G, M)]);
}

#[test]
fn session_urgent_before_next_background_range() {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let ranges = [(0, M), (2 * M, SIZE), (M, 2 * M)];
    let replies = ranges
        .iter()
        .map(|&(a, b)| (200, answer(&data, a, b)))
        .collect();
    let (started, wait) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let timeout = Duration::from_secs(5);
    let (base, log) = server_with_hook(replies, move |n| {
        if n == 1 {
            started.send(()).unwrap();
            gate.recv_timeout(timeout).unwrap();
        }
    });
    let s = public_session(&base, cache.path(), &data);
    let dest = cache.path().join("complete");
    thread::scope(|scope| {
        let bg = scope.spawn(|| s.download(&dest, None, |_, _| true));
        wait.recv_timeout(timeout).unwrap();
        let same = scope.spawn(|| s.read(G as u64..2 * G as u64, None));
        let tail = scope.spawn(|| s.read(2 * M as u64..SIZE as u64, None));
        let now = Instant::now();
        while s.stats().active_reads != 2 {
            assert!(now.elapsed() < timeout);
            thread::yield_now();
        }
        release.send(()).unwrap();
        assert_eq!(same.join().unwrap().unwrap(), data[G..2 * G]);
        assert_eq!(tail.join().unwrap().unwrap(), data[2 * M..]);
        bg.join().unwrap().unwrap();
    });
    assert_eq!(requested(log.join().unwrap()), ranges);
    assert_eq!(fs::read(dest).unwrap(), data);
    assert_eq!(s.stats().repeated_bytes, 0);
    assert!(s.stats().queue_ns > 0);
}

#[test]
fn session_pause_and_bounded_cache() {
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let (base, log) = server(vec![
        (200, answer(&data, 0, G)),
        (200, answer(&data, G, 2 * G)),
        (200, answer(&data, 0, G)),
    ]);
    let client = Client::new(&base).unwrap().with_cache(cache.path());
    let blob = client
        .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
        .unwrap();
    let s = blob.session(20_000).unwrap();
    s.pause(true);
    assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
    assert_eq!(
        s.read(G as u64..G as u64 + 1, None).unwrap(),
        data[G..G + 1]
    );
    drop(s);
    let s = blob.session(20_000).unwrap();
    assert_eq!(
        s.read(G as u64..G as u64 + 1, None).unwrap(),
        data[G..G + 1]
    );
    assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
    assert_eq!(requested(log.join().unwrap()), [(0, G), (G, 2 * G), (0, G)]);
    assert!(
        fs::read_dir(cache.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .metadata()
            .unwrap()
            .len()
            <= 20_000
    );
}

#[test]
fn session_keeps_verified_prefix_on_network_corruption() {
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let mut broken = answer(&data, 0, 2 * G);
    *broken.last_mut().unwrap() ^= 1;
    let (base, log) = server(vec![(200, broken), (200, answer(&data, G, 2 * G))]);
    let s = public_session(&base, cache.path(), &data);
    assert!(matches!(
        s.read(0..2 * G as u64, None),
        Err(Error::Integrity)
    ));
    assert_eq!(s.read(0..2 * G as u64, None).unwrap(), data[..2 * G]);
    assert_eq!(s.stats().repeated_bytes, G as u64);
    assert_eq!(requested(log.join().unwrap()), [(0, 2 * G), (G, 2 * G)]);
}

#[test]
fn session_read_while_download_paused() {
    let data = sample_bytes();
    let cache = tempdir().unwrap();
    let ranges = [(0, M), (2 * M, SIZE), (M, 2 * M)];
    let replies = ranges
        .iter()
        .map(|&(a, b)| (200, answer(&data, a, b)))
        .collect();
    let (base, log) = server(replies);
    let s = public_session(&base, cache.path(), &data);
    let dest = cache.path().join("assembled");
    let (paused, wait) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        let bg = scope.spawn(|| {
            s.download(&dest, None, |done, _| {
                if done == M as u64 {
                    s.pause(true);
                    paused.send(()).unwrap();
                }
                true
            })
        });
        wait.recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let tail = s.read(2 * M as u64..SIZE as u64, None);
        s.pause(false);
        assert_eq!(tail.unwrap(), data[2 * M..]);
        bg.join().unwrap().unwrap();
    });
    assert_eq!(requested(log.join().unwrap()), ranges);
    assert_eq!(fs::read(dest).unwrap(), data);
}

fn outboard(data: &[u8]) -> Vec<u8> {
    let mut builder = TreeBuilder::new();
    let mut pairs = builder.update(data);
    pairs.extend(builder.finish().1);
    pairs
}

#[test]
fn import_rechecks_new_root_and_persists_only_valid_groups() {
    let old = sample_bytes();
    let mut next = old.clone();
    next[G + 5] ^= 1;
    let cache = tempdir().unwrap();
    let budget = tree::outboard_len(SIZE as u64);
    let (base, log) = server(vec![
        (200, outboard(&old)),
        (200, outboard(&next)),
        (200, answer(&next, G, 2 * G)),
    ]);
    let v1 = public_session(&base, cache.path(), &old);
    assert_eq!(
        v1.import_range(0, &old[..3 * G], budget, None)
            .unwrap()
            .accepted_bytes,
        3 * G as u64
    );
    let v2 = public_session(&base, cache.path(), &next);
    let report = v2.import_range(0, &old[..3 * G], budget, None).unwrap();
    assert_eq!(
        (report.accepted_bytes, report.rejected_bytes),
        (2 * G as u64, G as u64)
    );
    assert_eq!(report.outboard_bytes, budget);
    let wrong = v2
        .import_range(3 * G as u64, &old[..G], budget, None)
        .unwrap();
    assert_eq!(wrong.rejected_bytes, G as u64);
    let tail = v2
        .import_range(2 * M as u64, &old[2 * M..], budget, None)
        .unwrap();
    assert_eq!((tail.accepted_bytes, tail.outboard_bytes), (731, 0));
    drop(v2);
    let restarted = public_session(&base, cache.path(), &next);
    assert_eq!(
        restarted.read(0..3 * G as u64, None).unwrap(),
        next[..3 * G]
    );
    assert_eq!(
        restarted.read(2 * M as u64..SIZE as u64, None).unwrap(),
        next[2 * M..]
    );
    assert_eq!(restarted.stats().data_bytes, G as u64);
    let requests = log.join().unwrap();
    assert!(requests[0].contains("/outboard "));
    assert!(requests[1].contains("/outboard "));
    assert_ne!(requests[0], requests[1]);
    assert_eq!(requested(requests[2..].to_vec()), [(G, 2 * G)]);
}

#[test]
fn repair_in_place_with_no_disk_cache_and_changed_length() {
    let mut data = sample_bytes();
    let old = data[..2 * M].to_vec();
    data[G + 1] ^= 1;
    data[M + 3 * G] ^= 1;
    let changes = [(G, 2 * G), (M + 3 * G, M + 4 * G), (2 * M, SIZE)];
    let mut replies = vec![(200, outboard(&data))];
    for (a, b) in changes {
        replies.push((200, answer(&data, a, b)));
    }
    let (base, log) = server(replies);
    let s = Client::new(&base)
        .unwrap()
        .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("old");
    fs::write(&path, &old).unwrap();
    let report = s
        .repair(&path, &path, s.outboard_len(), None, |_, _| true)
        .unwrap();
    assert_eq!(report.accepted_bytes, (2 * M - 2 * G) as u64);
    assert_eq!(report.rejected_bytes, 2 * G as u64);
    assert_eq!(s.stats().data_bytes, (2 * G + 731) as u64);
    assert_eq!(fs::read(path).unwrap(), data);
    assert_eq!(requested(log.join().unwrap()[1..].to_vec()), changes);
}

#[test]
fn import_fails_closed_then_retries_and_repair_can_cancel() {
    let data = sample_bytes();
    let mut broken = outboard(&data);
    broken[0] ^= 1;
    let (base, log) = server(vec![
        (200, broken),
        (200, vec![0; 64]),
        (200, outboard(&data)),
    ]);
    let dir = tempdir().unwrap();
    let s = public_session(&base, dir.path(), &data);
    let budget = s.outboard_len();
    let path = dir.path().join("old");
    fs::write(&path, &data).unwrap();
    assert!(matches!(
        s.prepare_import(budget - 1, None),
        Err(Error::Limit)
    ));
    for (at, bytes) in [
        (1, &data[..G]),
        (0, &data[..1]),
        (u64::MAX, &data[..G]),
        (SIZE as u64, &data[..G]),
    ] {
        assert!(matches!(
            s.import_range(at, bytes, budget, None),
            Err(Error::Invalid)
        ));
    }
    for _ in 0..2 {
        assert!(matches!(
            s.import_range(0, &data[..G], budget, None),
            Err(Error::Integrity)
        ));
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert!(matches!(
        s.repair(&path, &path, budget, None, |done, _| done == 0),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(path).unwrap(), data);
    assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
    assert!(log.join().unwrap().iter().all(|h| h.contains("/outboard ")));
}

#[test]
fn private_import_checks_access_even_with_warm_tree() {
    let data = sample_bytes();
    let root = *blake3::hash(&data).as_bytes();
    let proof =
        kitsunebi_core::size::proof_from_answer(root, SIZE as u64, &answer(&data, 2 * M, SIZE))
            .unwrap();
    let (base, log) = server(vec![
        (200, outboard(&data)),
        (200, proof),
        (403, vec![]),
        (403, vec![]),
    ]);
    let s = Client::new(&base)
        .unwrap()
        .blob(
            root,
            SIZE as u64,
            Access::Private {
                issuer: "a",
                owner: "b",
                namespace: "c",
                scope: "d",
                passport: "initial",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    let budget = s.outboard_len();
    s.prepare_import(budget, Some("first")).unwrap();
    assert_eq!(
        s.import_range(0, &data[..G], budget, Some("current"))
            .unwrap()
            .accepted_bytes,
        G as u64
    );
    assert!(matches!(
        s.import_range(0, &data[..G], budget, Some("expired")),
        Err(Error::Status(403))
    ));
    assert!(matches!(
        s.read(0..1, Some("expired")),
        Err(Error::Status(403))
    ));
    let requests = log.join().unwrap();
    assert!(requests[0].contains("/outboard ") && requests[0].contains("bearer first"));
    assert!(requests[1].contains("/size-proof ") && requests[1].contains("bearer current"));
    assert!(requests[2].contains("/size-proof ") && requests[2].contains("bearer expired"));
}

fn local_source(a: &[u8]) -> kitsunebi_http::LocalSource {
    kitsunebi_http::LocalSource {
        root: *blake3::hash(a).as_bytes(),
        size: a.len() as u64,
        disk_bytes: 3 * M as u64,
        tree_bytes: 1 << 20,
        radius: 0,
    }
}

#[test]
fn shared_reuse_cancel_and_resume() {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };
    let a = sample_bytes();
    let mut b = a.clone();
    b[7 * G] ^= 1;
    let replies = vec![
        (200, answer(&a, 0, M)),
        (200, outboard(&b)),
        (200, answer(&b, 7 * G, 8 * G)),
        (200, answer(&b, M, 2 * M)),
        (200, answer(&b, 2 * M, SIZE)),
    ];
    let (started, wait) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let timeout = Duration::from_secs(5);
    let (base, log) = server_with_hook(replies, move |n| {
        if n == 3 {
            started.send(()).unwrap();
            gate.recv_timeout(timeout).unwrap();
        }
    });
    let dir = tempdir().unwrap();
    let dst = dir.path().join("active");
    fs::write(&dst, b"old").unwrap();
    public_session(&base, dir.path(), &a)
        .read(0..M as u64, None)
        .unwrap();
    let old = local_source(&a);
    let open = || {
        Client::new(&base)
            .unwrap()
            .with_cache(dir.path())
            .blob(*blake3::hash(&b).as_bytes(), SIZE as u64, Access::Public)
            .unwrap()
            .session_from(old.disk_bytes, old)
            .unwrap()
    };
    let s = open();
    thread::scope(|scope| {
        let bg = scope.spawn(|| s.download(&dst, None, |done, _| done == 0));
        wait.recv_timeout(timeout).unwrap();
        let same = scope.spawn(|| s.read(7 * G as u64..8 * G as u64, None));
        let now = Instant::now();
        while s.stats().active_reads != 1 {
            assert!(now.elapsed() < timeout);
            thread::yield_now();
        }
        release.send(()).unwrap();
        assert_eq!(same.join().unwrap().unwrap(), b[7 * G..8 * G]);
        assert!(matches!(bg.join().unwrap(), Err(Error::Cancelled)));
    });
    assert_eq!(fs::read(&dst).unwrap(), b"old");
    assert_eq!(s.stats().data_bytes, G as u64);
    assert_eq!(s.stats().repeated_bytes, 0);
    drop(s);
    open().download(&dst, None, |_, _| true).unwrap();
    assert_eq!(fs::read(dst).unwrap(), b);
    assert_eq!(
        public_session(&base, dir.path(), &a)
            .read(0..M as u64, None)
            .unwrap(),
        a[..M]
    );
    let reqs = log.join().unwrap();
    assert_eq!(
        requested(reqs[2..].to_vec()),
        [(7 * G, 8 * G), (M, 2 * M), (2 * M, SIZE)]
    );
}

#[test]
fn reuse_checks_private_context_and_both_permissions() {
    let a = sample_bytes();
    let mut b = a.clone();
    b[G] ^= 1;
    let proof = |data: &[u8]| {
        kitsunebi_core::size::proof_from_answer(
            *blake3::hash(data).as_bytes(),
            SIZE as u64,
            &answer(data, 2 * M, SIZE),
        )
        .unwrap()
    };
    let (base, log) = server(vec![
        (200, answer(&a, 0, G)),
        (200, proof(&b)),
        (200, proof(&a)),
        (200, outboard(&b)),
        (403, vec![]),
        (200, proof(&b)),
        (401, vec![]),
    ]);
    let dir = tempdir().unwrap();
    let client = Client::new(&base).unwrap().with_cache(dir.path());
    let old = local_source(&a);
    let auth = |owner| Access::Private {
        issuer: "issuer",
        owner,
        namespace: "demo",
        scope: "scope",
        passport: "initial",
    };
    client
        .blob(old.root, old.size, auth("alice"))
        .unwrap()
        .session(old.disk_bytes)
        .unwrap()
        .read(0..1, Some("seed"))
        .unwrap();
    let open = |access| {
        client
            .blob(*blake3::hash(&b).as_bytes(), old.size, access)
            .unwrap()
            .session_from(old.disk_bytes, old)
            .unwrap()
    };
    assert_eq!(open(auth("bob")).reuse_stats().source_unavailable, 1);
    assert_eq!(open(Access::Public).reuse_stats().source_unavailable, 1);
    let s = open(auth("alice"));
    assert_eq!(s.read(0..1, Some("current")).unwrap(), b[..1]);
    assert_eq!(s.stats().data_bytes, 0);
    assert!(matches!(
        s.read(0..1, Some("denied")),
        Err(Error::Status(403))
    ));
    assert!(matches!(
        s.read(0..1, Some("old-denied")),
        Err(Error::Status(401))
    ));
    let reqs = log.join().unwrap();
    assert!(reqs[1..].iter().all(|q| !q.contains("/verified ")));
    assert!(reqs[1..4].iter().all(|q| q.contains("bearer current")));
    assert!(reqs[6].contains(&blake3::hash(&a).to_string()));
}

mod install {
    use super::*;
    use kitsunebi_http::scan::*;
    struct Source {
        data: Vec<u8>,
        short: bool,
        cancel: bool,
        defects: Vec<(u64, u64, u32)>,
    }
    impl ScanReader for Source {
        fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize, Error> {
            if self.cancel {
                return Err(Error::Cancelled);
            }
            let start = at as usize;
            buf.copy_from_slice(&self.data[start..start + buf.len()]);
            Ok(buf.len() - usize::from(self.short))
        }
        fn run(&mut self, e: Extent, needs: bool) -> Result<(), Error> {
            if needs {
                self.defects.push((e.offset, e.len, e.status));
            }
            Ok(())
        }
    }
    fn span(start: usize, end: usize, status: u32) -> Extent {
        Extent {
            offset: start as u64,
            len: (end - start) as u64,
            status,
        }
    }
    fn options() -> ScanOptions {
        ScanOptions {
            snapshot: [7; 32],
            buffer_bytes: M as u64,
            tree_bytes: M as u64,
            read_bytes: SIZE as u64,
        }
    }
    #[test]
    fn read_only_map_and_reprice_before_payload() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![(200, outboard(&data))]);
        let s = public_session(&base, dir.path(), &data);
        let mut r = Source {
            data,
            short: false,
            cancel: false,
            defects: vec![],
        };
        let opts = options();
        let ranges = [span(0, 2 * M, 0), span(2 * M, SIZE, MISSING)];
        for i in [1, 64] {
            r.data[i * G] ^= 1;
        }
        let plan = s.verify_ranges(&ranges, opts, None, &mut r).unwrap();
        assert_eq!(
            r.defects,
            [
                (G as u64, G as u64, MISMATCH),
                (M as u64, G as u64, MISMATCH),
                (2 * M as u64, 731, MISSING)
            ]
        );
        assert_eq!(
            (plan.data_bytes, plan.calls, plan.metadata_bytes),
            (33499, 2, 8192)
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let path = dir.path().join("old");
        fs::write(&path, b"old").unwrap();
        r.data[0] ^= 1;
        let new = s
            .execute_plan(&ranges, opts, None, &mut r, &plan, &path)
            .unwrap();
        assert_eq!((new.changed, new.published, new.data_bytes), (1, 0, 49883));
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(matches!(
            s.execute_plan(
                &ranges,
                ScanOptions {
                    snapshot: [8; 32],
                    ..opts
                },
                None,
                &mut r,
                &plan,
                &path
            ),
            Err(Error::Stale)
        ));
        r.short = true;
        let short = s
            .verify_ranges(&[span(0, G, 0), span(M, M + G, 0)], opts, None, &mut r)
            .unwrap();
        assert_eq!((short.unreadable, short.mismatch), (32768, 0));
        let limited = s
            .verify_ranges(
                &ranges,
                ScanOptions {
                    read_bytes: 0,
                    ..opts
                },
                None,
                &mut r,
            )
            .unwrap();
        assert_eq!(limited.unchecked, 2 * M as u64);
        r.cancel = true;
        assert!(matches!(
            s.verify_ranges(&ranges, opts, None, &mut r),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            s.verify_ranges(
                &ranges,
                ScanOptions {
                    tree_bytes: 0,
                    ..opts
                },
                None,
                &mut r
            ),
            Err(Error::Limit)
        ));
        assert_eq!(s.stats().data_bytes, 0);
        assert!(log.join().unwrap()[0].contains("/outboard "));
    }

    #[test]
    fn rescan_corrupt_cache_and_access_denied() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![(200, answer(&data, 0, G)), (403, vec![])]);
        let s = public_session(&base, dir.path(), &data);
        s.read(0..1, None).unwrap();
        let mut r = Source {
            data: data.clone(),
            short: false,
            cancel: false,
            defects: vec![],
        };
        let ranges = [span(0, SIZE, MISSING)];
        let old = s.verify_ranges(&ranges, options(), None, &mut r).unwrap();
        assert_eq!(old.cached, G as u64);
        let f = fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(f, b"corrupt").unwrap();
        let next = public_session(&base, dir.path(), &data);
        let report = next
            .execute_plan(
                &ranges,
                options(),
                None,
                &mut r,
                &old,
                &dir.path().join("out"),
            )
            .unwrap();
        assert_eq!((report.cached, report.changed), (0, 1));
        let client = Client::new(&base).unwrap();
        let private = client
            .blob(
                *blake3::hash(&data).as_bytes(),
                SIZE as u64,
                Access::Private {
                    issuer: "issuer",
                    owner: "owner",
                    namespace: "ns",
                    scope: "scope",
                    passport: "initial",
                },
            )
            .unwrap()
            .session(0)
            .unwrap();
        assert!(matches!(
            private.verify_ranges(&[span(0, G, 0)], options(), Some("revoked"), &mut r),
            Err(Error::Status(403))
        ));
        assert!(log.join().unwrap()[1].contains("/outboard "));
    }

    #[test]
    fn feature_absent_and_bad_item_digest() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![
            (404, vec![]),
            (200, answer(&data, G, 2 * G)),
            (200, answer(&data, M, M + G)),
            (200, answer(&data, 2 * M, SIZE)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        s.prefetch_ranges(
            &[
                span(M, M + G, 0),
                span(G, 2 * G, 0),
                span(G, G + 1, 0),
                span(2 * M, SIZE, 0),
            ],
            None,
            |_, _| true,
        )
        .unwrap();
        assert_eq!(s.stats().data_bytes, 33499);
        assert!(matches!(
            s.read_item(G as u64, 1, [0; 32], None),
            Err(Error::Integrity)
        ));
        let item = &data[G + 1..G + 15];
        assert_eq!(
            s.read_item((G + 1) as u64, 14, *blake3::hash(item).as_bytes(), None)
                .unwrap(),
            item
        );
        assert_eq!(
            requested(log.join().unwrap()[1..].to_vec()),
            [(G, 2 * G), (M, M + G), (2 * M, SIZE)]
        );
    }

    #[test]
    fn truncated_batch_retries_only_the_gap() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let frame = |count: u16, start: usize| {
            let end = start + G;
            let payload = answer(&data, start, end);
            let mut out = b"KNR1".to_vec();
            out.extend(blake3::hash(&data).as_bytes());
            out.extend(count.to_be_bytes());
            for n in [start, end, payload.len()] {
                out.extend((n as u64).to_be_bytes());
            }
            out.extend(payload);
            out
        };
        let (base, log) = server(vec![
            (200, b"KNR1".to_vec()),
            (0, frame(2, G)),
            (200, frame(1, M)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        let ranges = [span(G, 2 * G, 0), span(M, M + G, 0)];
        assert!(s.prefetch_ranges(&ranges, None, |_, _| true).is_err());
        assert_eq!(s.stats().data_bytes, G as u64);
        s.prefetch_ranges(&ranges, None, |_, total| total == G as u64)
            .unwrap();
        assert_eq!(s.stats().data_bytes, 2 * G as u64);
        assert_eq!(s.stats().repeated_bytes, 0);
        assert_eq!(log.join().unwrap().len(), 3);
    }

    fn local_data(data: &[u8]) -> Source {
        Source {
            data: data.to_vec(),
            short: false,
            cancel: false,
            defects: vec![],
        }
    }

    pub(super) fn indices(start: usize, end: usize) -> std::collections::BTreeSet<u64> {
        tree::plan(SIZE as u64, start as u64, end as u64)
            .2
            .into_iter()
            .filter_map(|s| match s {
                Step::Parent(p) => Some(p),
                _ => None,
            })
            .collect()
    }
    pub(super) fn pairs(data: &[u8], ids: &std::collections::BTreeSet<u64>) -> Vec<u8> {
        let mut b = b"KNP1".to_vec();
        b.extend(blake3::hash(data).as_bytes());
        b.extend((ids.len() as u16).to_be_bytes());
        let tree = outboard(data);
        for &p in ids {
            b.extend(&tree[p as usize..p as usize + 64]);
        }
        b
    }
    #[test]
    fn selective_authenticates_before_diagnosis_and_reuses_shared_paths() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let a = indices(0, 2 * G);
        let b = indices(M, M + G);
        let more = b.difference(&a).copied().collect();
        let mut bad = pairs(&data, &a);
        bad[40] ^= 1;
        let (base, log) = server(vec![
            (200, b"KNP1".to_vec()),
            (200, bad),
            (200, pairs(&data, &a)),
            (200, pairs(&data, &more)),
            (200, outboard(&data)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        let mut r = local_data(&data);
        r.data[G] ^= 1;
        let mut c = MetadataCost::default();
        let first = [span(0, 2 * G, 0), span(2 * M, SIZE, 0)];
        assert!(matches!(
            s.verify_local(&first, options(), None, &mut r, &mut c),
            Err(Error::Integrity)
        ));
        assert_eq!(c.unchecked, (2 * G + 731) as u64);
        assert!(r.defects.is_empty());
        let cold = s
            .verify_local(&first, options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!(
            (cold.verified, cold.mismatch, cold.data_bytes),
            ((G + 731) as u64, G as u64, G as u64)
        );
        assert_eq!(
            (c.requests, c.response_bytes),
            (1, 38 + a.len() as u64 * 64)
        );
        let map = [first[0], span(M, M + G, 0), first[1]];
        let extended = s
            .verify_local(&map, options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!(c.required_bytes, more.len() as u64 * 64);
        assert!(more.len() < b.len());
        s.verify_local(&map, options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!((c.requests, c.response_bytes), (0, 0));
        let full = s.verify_ranges(&map, options(), None, &mut r).unwrap();
        assert_eq!(
            (extended.verified, extended.data_bytes),
            (full.verified, full.data_bytes)
        );
        s.verify_local(&map, options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!(c.requests, 0);
        assert_eq!(s.stats().data_bytes, 0);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        assert_eq!(log.join().unwrap().len(), 5);
    }
    #[test]
    fn old_node_prices_before_tree_and_dense_skips_probe() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![
            (404, vec![]),
            (404, vec![]),
            (200, outboard(&data)),
            (200, outboard(&data)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        let mut r = local_data(&data);
        let mut c = MetadataCost::default();
        let ranges = [span(G, 2 * G, 0)];
        assert!(matches!(
            s.verify_local(
                &ranges,
                ScanOptions {
                    tree_bytes: 1024,
                    ..options()
                },
                None,
                &mut r,
                &mut c
            ),
            Err(Error::Limit)
        ));
        assert_eq!(
            (c.full_bytes, c.required_bytes, c.requests, c.response_bytes),
            (8192, 8192, 1, 0)
        );
        let plan = s
            .verify_local(&ranges, options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!((c.method, c.requests, plan.metadata_bytes), (1, 2, 8192));
        let dense = public_session(&base, dir.path(), &data);
        dense
            .verify_local(&[span(0, SIZE, 0)], options(), None, &mut r, &mut c)
            .unwrap();
        assert_eq!((c.method, c.requests), (1, 1));
        assert!(
            log.join().unwrap()[2..]
                .iter()
                .all(|h| h.contains("/outboard "))
        );
    }
    #[test]
    fn knr_downgrade_and_probe_again() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let (base, log) = server(vec![
            (200, b"KNR1".to_vec()),
            (405, vec![]),
            (200, answer(&data, 0, G)),
            (404, vec![]),
            (200, answer(&data, G, 2 * G)),
        ]);
        let s = public_session(&base, dir.path(), &data);
        for i in 0..2 {
            s.prefetch_ranges(&[span(i * G, (i + 1) * G, 0)], None, |_, _| true)
                .unwrap();
        }
        let log = log.join().unwrap();
        assert!(log[3].contains("features/ranges"));
        assert_eq!(s.stats().data_bytes, (2 * G) as u64);
    }

    #[test]
    fn missing_proof_reports_unchecked_and_does_not_read_the_source() {
        #[derive(Default)]
        struct Unread(Vec<(u64, u64, u32, bool)>);
        impl ScanReader for Unread {
            fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<usize, Error> {
                panic!("read before proof")
            }
            fn run(&mut self, e: Extent, needs: bool) -> Result<(), Error> {
                self.0.push((e.offset, e.len, e.status, needs));
                Ok(())
            }
        }
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let mut partial = pairs(&data, &indices(G, 2 * G));
        partial.pop();
        let (base, log) = server(vec![(200, b"KNP1".to_vec()), (200, partial)]);
        let s = public_session(&base, dir.path(), &data);
        let mut r = Unread::default();
        let mut c = MetadataCost::default();
        let ranges = [span(G, 2 * G, 0)];
        assert!(matches!(
            s.verify_local(
                &ranges,
                ScanOptions {
                    tree_bytes: 64,
                    ..options()
                },
                None,
                &mut r,
                &mut c
            ),
            Err(Error::Limit)
        ));
        assert_eq!((c.requests, c.working_bytes, c.response_bytes), (1, 512, 4));
        assert!(matches!(
            s.verify_local(&ranges, options(), None, &mut r, &mut c),
            Err(Error::Integrity)
        ));
        assert_eq!(
            (c.requests, c.unchecked, c.response_bytes),
            (1, G as u64, 549)
        );
        assert_eq!(r.0, vec![(G as u64, G as u64, UNCHECKED, false); 2]);
        assert_eq!(log.join().unwrap().len(), 2);
    }
}

#[test]
fn private_delta_rechecks_access_before_local_files() {
    let (base, log) = server(vec![(403, vec![])]);
    let s = Client::new(&base)
        .unwrap()
        .blob(
            [1; 32],
            32,
            Access::Private {
                issuer: "a",
                owner: "b",
                namespace: "c",
                scope: "d",
                passport: "initial",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    let path = std::path::Path::new("nonexistent");
    let paths = kitsunebi_http::delta::Paths {
        source: path,
        patch: path,
        destination: path,
    };
    let result = s.apply_delta(
        ([0; 32], 0),
        ([0; 32], 0),
        paths,
        Some("revoked"),
        |_, _| true,
    );
    assert!(matches!(result, Err(Error::Status(403))));
    let requests = log.join().unwrap();
    assert!(requests[0].starts_with("head "));
    assert!(requests[0].contains("bearer revoked"));
}

#[test]
fn delta_verified_download_and_apply() {
    use kitsunebi_http::{delta, update::Update};
    let mut a = vec![0; 16 * M];
    blake3::Hasher::new()
        .update(b"scatter-1")
        .finalize_xof()
        .fill(&mut a);
    let mut b = a.clone();
    for x in b.iter_mut().step_by(tree::GROUP) {
        *x ^= 1;
    }
    let mut map = Update::build(&a[..], &b[..]).unwrap();
    map.refine(std::io::Cursor::new(&a), std::io::Cursor::new(&b))
        .unwrap();
    let mut patch = vec![];
    let info = delta::build(&map, std::io::Cursor::new(&a), &b[..], &mut patch).unwrap();
    let expected = info.cost(a.len() as u64);
    assert_eq!(expected.requests, 1);
    let (base, log) = server(vec![(200, answer(&patch, 0, patch.len()))]);
    let dir = tempdir().unwrap();
    let source = dir.path().join("old");
    let destination = dir.path().join("installed");
    let staged = dir.path().join("delta");
    fs::write(&source, &a).unwrap();
    let client = Client::new(&base).unwrap();
    let hash = *blake3::Hash::from_hex(&info.root).unwrap().as_bytes();
    let download = client
        .blob(hash, info.size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    download.download(&staged, None, |_, _| true).unwrap();
    let stats = download.stats();
    let (root, size) = map.target();
    let target = client
        .blob(root, size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    target
        .apply_delta(
            map.previous(),
            (hash, info.size),
            delta::Paths {
                source: &source,
                patch: &staged,
                destination: &destination,
            },
            None,
            |_, _| true,
        )
        .unwrap();
    assert_eq!(fs::read(destination).unwrap(), b);
    assert_eq!(
        stats.response_bytes,
        expected.data_bytes + expected.proof_bytes
    );
    assert_eq!(stats.data_bytes, info.size);
    assert_eq!(target.stats().data_bytes, 0);
    let requests = log.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("get /v1/public/{}/verified ", info.root)));
    println!(
        "KND1 loopback: {} request, {} patch bytes, {} response bytes",
        requests.len(),
        stats.data_bytes,
        stats.response_bytes
    );
}

#[test]
fn catalog_fallback_identity_and_denial() {
    use kitsunebi_http::Artifact;
    let a = ([1; 32], 1024);
    let b = ([2; 32], 2048);
    let data = vec![42u8; 108];
    let descriptor = |root: [u8; 32], size: u64| serde_json::json!({"blake3":blake3::Hash::from(root).to_string(),"size":size});
    let doc = |size| {
        serde_json::to_vec(&serde_json::json!({
            "format":"kitsunebi-update/1", "from":descriptor(a.0,size),"to":descriptor(b.0,b.1),
            "artifacts":{"knm1":descriptor(*blake3::hash(&data).as_bytes(),108)}
        }))
        .unwrap()
    };
    let (url, log) = server(vec![
        (404, vec![]),
        (403, vec![]),
        (200, doc(42)),
        (200, doc(a.1)),
        (200, answer(&data, 0, 108)),
        (403, vec![]),
    ]);
    let dir = tempdir().unwrap();
    let client = Client::new(&url).unwrap().with_cache(dir.path());
    let blob = client
        .blob(
            b.0,
            b.1,
            Access::Private {
                issuer: "a",
                namespace: "ns",
                owner: "b",
                scope: "test",
                passport: "ticket",
            },
        )
        .unwrap();
    assert_eq!(blob.updates(a).unwrap(), Default::default());
    assert!(matches!(blob.updates(a), Err(Error::Status(403))));
    assert!(matches!(blob.updates(a), Err(Error::Stale)));
    let map = blob.updates(a).unwrap().knm1.unwrap();
    let path = dir.path().join("map");
    blob.download_update(a.0, Artifact::Map, map, &path, |_, _| true)
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), data);
    assert!(matches!(
        blob.download_update(a.0, Artifact::Map, map, &path, |_, _| true),
        Err(Error::Status(403))
    ));
    let requests = log.join().unwrap();
    assert_eq!(requests.len(), 6);
    assert!(
        requests
            .iter()
            .all(|r| r.contains("authorization: bearer ticket"))
    );
}

mod startup {
    use super::*;
    use kitsunebi_http::{Seed, StartupProfile};

    #[test]
    fn combine_cache_and_unaligned_file_ranges_with_verified_fallback() {
        let data = sample_bytes();
        let mut a = data.clone();
        a[G] ^= 1;
        let (base, log) = server(vec![
            (200, answer(&a, 0, G)),
            (404, vec![]),
            (200, outboard(&data)),
            (200, answer(&data, 2 * G, 3 * G)),
        ]);
        let dir = tempdir().unwrap();
        public_session(&base, dir.path(), &a)
            .read(0..1, None)
            .unwrap();
        let body = dir.path().join("fragment");
        let tail = dir.path().join("tail");
        let short = dir.path().join("short");
        fs::write(&short, b"short").unwrap();
        fs::write(&body, [b"prefix".as_slice(), &data[G..3 * G]].concat()).unwrap();
        fs::write(&tail, &data[2 * M..]).unwrap();
        let client = Client::new(&base).unwrap().with_cache(dir.path());
        let target = client
            .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
            .unwrap();
        let old = local_source(&a);
        let seeds = [
            Seed::Cache {
                object: (old.root, old.size),
                disk_bytes: old.disk_bytes,
                radius: 0,
            },
            Seed::File {
                path: &short,
                source: 0,
                target: G as u64,
                len: G as u64,
            },
            Seed::File {
                path: &body,
                source: 6,
                target: G as u64,
                len: (2 * G) as u64,
            },
            Seed::File {
                path: &tail,
                source: 0,
                target: (2 * M) as u64,
                len: 731,
            },
        ];
        let s = target.session_from_many(3 << 20, 1 << 20, &seeds).unwrap();
        fs::write(
            &body,
            [b"prefix".as_slice(), &data[G..2 * G], &vec![0; G]].concat(),
        )
        .unwrap();
        assert_eq!(s.read(0..(3 * G) as u64, None).unwrap(), data[..3 * G]);
        assert_eq!(
            s.read((2 * M) as u64..SIZE as u64, None).unwrap(),
            data[2 * M..]
        );
        let report = s.reuse_stats();
        assert_eq!(report.accepted_bytes, (2 * G + 731) as u64);
        assert_eq!(report.moved_bytes, (G + 731) as u64);
        assert_eq!(report.rejected_bytes, G as u64);
        assert_eq!(s.stats().data_bytes, G as u64);
        assert_eq!(
            target
                .session_from_many(0, 0, &seeds)
                .unwrap()
                .reuse_stats()
                .tree_limit,
            1
        );
        assert!(matches!(
            target.session_from_many(0, 0, &[seeds[0]; 65]),
            Err(Error::Limit)
        ));
        assert!(matches!(
            target.session_from_many(
                0,
                0,
                &[Seed::File {
                    path: &body,
                    source: u64::MAX,
                    target: 0,
                    len: 16384
                }]
            ),
            Err(Error::Invalid)
        ));
        drop(s);
        let reopened = target.session(3 << 20).unwrap();
        assert_eq!(
            reopened.read(0..(3 * G) as u64, None).unwrap(),
            data[..3 * G]
        );
        assert_eq!(reopened.stats().response_bytes, 0);
        let requests = log.join().unwrap();
        assert!(requests[2].contains("/outboard "));
        assert_eq!(requested(requests[3..].to_vec()), [(2 * G, 3 * G)]);
    }

    #[test]
    fn profile_aggregates_runs_and_replays_missing_only() {
        let data = sample_bytes();
        let b = b"other object";
        let (base, log) = server(vec![
            (200, answer(&data, 0, G)),
            (200, answer(b, 0, b.len())),
            (200, answer(&data, 2 * M, SIZE)),
            (200, answer(&data, G, 2 * G)),
            (404, vec![]),
            (200, answer(&data, 0, G)),
        ]);
        let client = Client::new(&base).unwrap();
        let blob = client
            .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
            .unwrap();
        let s = blob.session(0).unwrap();
        let t = client
            .blob(*blake3::hash(b).as_bytes(), b.len() as u64, Access::Public)
            .unwrap()
            .session(0)
            .unwrap();
        let dir = tempdir().unwrap();
        let file = dir.path().join("startup");
        let p = StartupProfile::new(4).unwrap();
        s.track(Some(&p));
        t.track(Some(&p));
        p.begin_run().unwrap();
        assert!(p.begin_run().is_err());
        assert!(p.save(&file).is_err());
        use kitsunebi_http::queue::{InstallQueue, Job};
        let q = InstallQueue::new(1, G as u64, 0).unwrap();
        let job = Job {
            class: 0,
            rank: 0,
            generation: 0,
            offset: 4,
            len: 4,
        };
        q.read(&s, job, None).unwrap();
        q.read(&s, Job { class: 2, ..job }, None).unwrap();
        assert!(matches!(
            s.read_item(4, 4, [0; 32], None),
            Err(Error::Integrity)
        ));

        t.read(0..3, None).unwrap();
        s.read((SIZE - 1) as u64..SIZE as u64, None).unwrap();
        s.read(6..8, None).unwrap();
        assert_eq!(p.end_run(), 0);
        s.read(G as u64..G as u64 + 1, None).unwrap();
        p.save(&file).unwrap();
        let p = StartupProfile::load(&file, 4).unwrap();
        s.track(Some(&p));
        p.begin_run().unwrap();
        s.read(0..4, None).unwrap();
        assert_eq!(p.end_run(), 0);
        let plan = p.plan(u64::MAX);
        assert_eq!(plan.len(), 3);
        assert_eq!((plan[0].runs, plan[0].hits, plan[0].first), (2, 3, 1));
        assert_eq!(plan[1].len, b.len() as u64);
        assert_eq!(plan[2].len, 731);
        assert_eq!(p.plan(G as u64), plan[..1]);
        let cold = blob.session(0).unwrap();
        cold.track(Some(&p));
        p.begin_run().unwrap();
        assert!(matches!(
            cold.prefetch_profile(&p, G as u64, None, |_, _| false),
            Err(Error::Cancelled)
        ));
        assert_eq!(
            cold.prefetch_profile(&p, G as u64, None, |_, _| true)
                .unwrap(),
            G as u64
        );
        cold.prefetch_profile(&p, G as u64, None, |_, _| true)
            .unwrap();
        p.end_run();
        assert_eq!(p.plan(u64::MAX), plan);
        assert_eq!(cold.read(0..5, None).unwrap(), data[..5]);
        assert_eq!(cold.stats().data_bytes, G as u64);
        let mut bytes = fs::read(&file).unwrap();
        bytes[30] ^= 1;
        fs::write(&file, bytes).unwrap();
        assert!(matches!(
            StartupProfile::load(&file, 4),
            Err(Error::Integrity)
        ));
        let reqs = log.join().unwrap();
        assert!(reqs[4].contains("features/ranges"));
        assert_eq!(requested(reqs[5..].to_vec()), [(0, G)]);
    }

    #[test]
    fn private_file_profile_never_bypasses_revocation() {
        let data = sample_bytes();
        let root = *blake3::hash(&data).as_bytes();
        let proof =
            kitsunebi_core::size::proof_from_answer(root, SIZE as u64, &answer(&data, 2 * M, SIZE))
                .unwrap();
        let (base, log) = server(vec![
            (200, proof),
            (404, vec![]),
            (200, outboard(&data)),
            (403, vec![]),
            (403, vec![]),
        ]);
        let dir = tempdir().unwrap();
        let file = dir.path().join("old");
        fs::write(&file, &data).unwrap();
        let client = Client::new(&base).unwrap();
        let session = client
            .blob(
                root,
                SIZE as u64,
                Access::Private {
                    issuer: "issuer",
                    owner: "alice",
                    namespace: "demo",
                    scope: "scope",
                    passport: "initial",
                },
            )
            .unwrap()
            .session_from_many(
                0,
                1 << 20,
                &[Seed::File {
                    path: &file,
                    source: 0,
                    target: 0,
                    len: SIZE as u64,
                }],
            )
            .unwrap();
        let profile = StartupProfile::new(1).unwrap();
        session.track(Some(&profile));
        profile.begin_run().unwrap();
        assert_eq!(
            session.read(0..(G + 1) as u64, Some("valid")).unwrap(),
            data[..G + 1]
        );
        assert!(matches!(
            session.read(0..1, Some("expired")),
            Err(Error::Status(403))
        ));
        assert_eq!(profile.dropped(), 1);
        assert_eq!(profile.plan(u64::MAX)[0].hits, 1);
        profile.end_run();
        assert!(matches!(
            session.prefetch_profile(&profile, G as u64, Some("expired"), |_, _| true),
            Err(Error::Status(403))
        ));
        assert_eq!(session.stats().data_bytes, 0);
        assert!(log.join().unwrap().iter().all(|q| !q.contains("initial")));
    }

    #[test]
    fn directory_budget_is_cumulative_and_excludes_links() {
        let data = sample_bytes();
        let dir = tempdir().unwrap();
        let seeds = dir.path().join("seeds");
        fs::create_dir(&seeds).unwrap();
        let actual = dir.path().join("elsewhere");
        fs::write(&actual, &data).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&actual, seeds.join("a")).unwrap();
        fs::write(seeds.join("b"), &data).unwrap();
        let (base, log) = server(vec![
            (404, vec![]),
            (200, outboard(&data)),
            (200, answer(&data, G, 2 * G)),
        ]);
        let c = Client::new(&base).unwrap();
        let target = c
            .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
            .unwrap();
        let session = target
            .session_from_directory(0, 1 << 20, &seeds, 1, G as u64)
            .unwrap();
        fs::write(&actual, b"changed").unwrap();
        assert_eq!(session.read(0..1, None).unwrap(), data[..1]);
        assert_eq!(
            session.read(G as u64..G as u64 + 1, None).unwrap(),
            data[G..G + 1]
        );
        assert_eq!(session.reuse_stats().accepted_bytes, G as u64);
        assert_eq!(session.stats().data_bytes, G as u64);
        let requests = log.join().unwrap();
        assert!(requests[0].contains("features/pairs"));
        assert!(requests[1].contains("/outboard"));
    }

    fn policy() -> kitsunebi_http::InstallOptions {
        kitsunebi_http::InstallOptions {
            network_budget: 8 << 20,
            disk_budget: 8 << 20,
            memory_budget: 32 << 20,
            tree_bytes: 1 << 20,
            bytes_per_second: 1 << 20,
            latency_us: 20000,
            decode_bytes_per_second: 0,
        }
    }

    #[test]
    fn install_old_node_estimate_and_atomic_tail() {
        let data = sample_bytes();
        let mut replies = vec![(404, vec![])];
        for at in (0..SIZE).step_by(M) {
            replies.push((200, answer(&data, at, SIZE.min(at + M))));
        }
        let wire = replies.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
        let (base, log) = server(replies);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &data);
        let mut o = policy();
        o.memory_budget = 1;
        assert!(matches!(
            s.plan_install(o, None, None, None, |_, _| true),
            Err(Error::Limit)
        ));
        assert!(matches!(
            s.plan_install(policy(), None, None, None, |_, _| false),
            Err(Error::Cancelled)
        ));
        let plan = s
            .plan_install(policy(), None, None, None, |_, _| true)
            .unwrap();
        let e = plan.estimate();
        assert_eq!(
            (e.transfer_bytes, e.transfer_requests, e.planning_requests),
            (wire, 3, 1)
        );
        assert_eq!(s.stats().data_bytes, 0);
        let dest = dir.path().join("ready");
        plan.execute(&s, Some(&dest), None, |_, _| true).unwrap();
        assert_eq!(fs::read(dest).unwrap(), data);
        assert_eq!(log.join().unwrap().len(), 4);
    }

    #[test]
    fn install_private_revoked_between_plan_and_execution() {
        let data = sample_bytes();
        let root = *blake3::hash(&data).as_bytes();
        let proof =
            kitsunebi_core::size::proof_from_answer(root, SIZE as u64, &answer(&data, 2 * M, SIZE))
                .unwrap();
        let (base, log) = server(vec![
            (200, proof.clone()),
            (200, proof.clone()),
            (200, proof),
            (403, vec![]),
        ]);
        let s = Client::new(&base)
            .unwrap()
            .blob(
                root,
                SIZE as u64,
                Access::Private {
                    issuer: "issuer",
                    owner: "alice",
                    namespace: "demo",
                    scope: "scope",
                    passport: "initial",
                },
            )
            .unwrap()
            .session(0)
            .unwrap();
        let mut o = policy();
        o.tree_bytes = 0;
        let plan = s
            .plan_install(o, None, None, Some("valid"), |_, _| true)
            .unwrap();
        let dir = tempdir().unwrap();
        let path = dir.path().join("ready");
        fs::write(&path, b"old").unwrap();
        assert!(matches!(
            plan.execute(&s, Some(&path), Some("expired"), |_, _| true),
            Err(Error::Status(403))
        ));
        assert_eq!(fs::read(path).unwrap(), b"old");
        assert!(log.join().unwrap()[3].contains("bearer expired"));
    }

    #[test]
    fn adaptive_sparse_batch_accounts_for_request_and_response() {
        let data = sample_bytes();
        let mut body = b"KNR1".to_vec();
        body.extend(blake3::hash(&data).as_bytes());
        body.extend(2u16.to_be_bytes());
        for at in [0, M] {
            let frame = answer(&data, at, at + G);
            for n in [at, at + G, frame.len()] {
                body.extend((n as u64).to_be_bytes());
            }
            body.extend(frame);
        }
        let wire = body.len() as u64 + 38;
        let (base, log) = server(vec![
            (200, answer(&data, 0, G)),
            (200, answer(&data, M, M + G)),
            (200, b"KNR1".to_vec()),
            (200, body),
        ]);
        let dir = tempdir().unwrap();
        let train = public_session(&base, &dir.path().join("train"), &data);
        let profile = StartupProfile::new(8).unwrap();
        train.track(Some(&profile));
        profile.begin_run().unwrap();
        for at in [0, M as u64] {
            train.read(at..at + 1, None).unwrap();
        }
        profile.end_run();
        let s = public_session(&base, dir.path(), &data);
        let plan = s
            .plan_install(
                policy(),
                Some((&profile, 2 * G as u64)),
                None,
                None,
                |_, _| true,
            )
            .unwrap();
        let e = plan.estimate();
        assert_eq!(
            (e.metadata_bytes, e.transfer_bytes, e.transfer_requests),
            (4, wire, 1)
        );
        plan.execute(&s, None, None, |_, _| true).unwrap();
        assert_eq!(s.stats().data_bytes, 2 * G as u64);
        assert!(log.join().unwrap()[3].starts_with("post "));
    }

    #[test]
    fn bootstrap_old_node_and_denial() {
        let data = sample_bytes();
        let (base, log) = server(vec![
            (404, vec![]),
            (404, vec![]),
            (200, answer(&data, 0, G)),
            (403, vec![]),
        ]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &data);
        let r = s
            .prefetch_bootstrap(1..10, 4096, None, |_, _| true)
            .unwrap();
        assert_eq!(r.fallback_bytes, G as u64);
        assert_eq!(s.read(1..10, None).unwrap(), data[1..10]);
        assert!(matches!(
            s.prefetch_bootstrap(G as u64..G as u64 + 1, 4096, None, |_, _| true),
            Err(Error::Status(403))
        ));
        let reqs = log.join().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].contains("bootstrap-index"));
    }

    #[test]
    fn bootstrap_checks_index_and_target_independently() {
        use kitsunebi_http::delta;
        let data = sample_bytes()[..M].to_vec();
        let other = vec![0; M];
        let b = (*blake3::hash(&data).as_bytes(), M as u64);
        let wrong = (*blake3::hash(&other).as_bytes(), M as u64);
        let mut patch = vec![];
        delta::build_with_spans(
            (*blake3::hash(&[]).as_bytes(), 0),
            wrong,
            [],
            std::io::Cursor::new([]),
            other.as_slice(),
            &mut patch,
        )
        .unwrap();
        let mut index = vec![];
        delta::bootstrap_index(
            wrong,
            (*blake3::hash(&patch).as_bytes(), patch.len() as u64),
            std::io::Cursor::new(&patch),
            &mut index,
        )
        .unwrap();
        index[4..36].copy_from_slice(&b.0);
        let desc = |data: &[u8]| serde_json::json!({"blake3":blake3::hash(data).to_string(),"size":data.len()});
        let catalog=serde_json::to_vec(&serde_json::json!({"format":"kitsunebi-update/1","from":desc(&data),"to":desc(&data),"artifacts":{"bootstrap":desc(&patch),"bootstrap-index":desc(&index)}})).unwrap();
        let good = answer(&index, 0, index.len());
        let mut corrupt = good.clone();
        corrupt[9] ^= 1;
        let (base, log) = server(vec![
            (200, catalog.clone()),
            (200, corrupt),
            (200, catalog),
            (200, good),
            (200, outboard(&data)),
            (200, answer(&patch, 0, patch.len())),
            (200, answer(&data, 0, G)),
        ]);
        let dir = tempdir().unwrap();
        let s = public_session(&base, dir.path(), &data);
        for _ in 0..2 {
            assert!(matches!(
                s.prefetch_bootstrap(0..M as u64, 4096, None, |_, _| true),
                Err(Error::Integrity)
            ));
        }
        assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
        assert_eq!(s.stats().data_bytes, G as u64);
        assert_eq!(log.join().unwrap().len(), 7);
    }
}

mod shifted {
    use super::*;
    use kitsunebi_http::ShiftOptions;
    fn options() -> ShiftOptions {
        ShiftOptions {
            disk_bytes: 0,
            tree_bytes: 4096,
            scan_bytes: 2 * G as u64,
            index_bytes: 1024,
        }
    }
    #[test]
    fn old_node_uses_aligned_data_but_never_downgrades_denial() {
        let data = &sample_bytes()[..2 * G];
        let (base, log) = server(vec![(403, vec![]), (404, vec![]), (200, outboard(data))]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("source");
        fs::write(&path, data).unwrap();
        let client = Client::new(&base).unwrap();
        let b = client
            .blob(
                *blake3::hash(data).as_bytes(),
                data.len() as u64,
                Access::Public,
            )
            .unwrap();
        let mut opts = options();
        opts.index_bytes = 75;
        assert!(matches!(
            b.session_from_shifted(&path, opts, |_, _| true),
            Err(Error::Limit)
        ));
        assert!(matches!(
            b.session_from_shifted(&path, options(), |_, _| false),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            b.session_from_shifted(&path, options(), |_, _| true),
            Err(Error::Status(403))
        ));
        let (s, r) = b
            .session_from_shifted(&path, options(), |_, _| true)
            .unwrap();
        assert_eq!((r.requests, r.scanned_bytes, r.index_bytes), (1, 0, 0));
        assert_eq!(s.read(0..3, None).unwrap(), data[..3]);
        assert_eq!(s.stats().data_bytes, 0);
        let req = log.join().unwrap();
        assert!(req[0].contains("/rolling"));
        assert!(req[2].contains("/outboard"));
    }
    #[test]
    fn valid_index_proof_does_not_authorize_wrong_target_bytes() {
        let data = &sample_bytes()[..2 * G];
        let wrong = vec![7u8; 2 * G];
        let mut index = Vec::new();
        kitsunebi_delta::rolling::build(
            (*blake3::hash(&wrong).as_bytes(), wrong.len() as u64),
            &wrong[..],
            &mut index,
        )
        .unwrap();
        let root = blake3::hash(data);
        index[4..36].copy_from_slice(root.as_bytes());
        let target = serde_json::json!({"blake3":root.to_hex().to_string(),"size":data.len()});
        let catalog=serde_json::json!({"format":"kitsunebi-update/1","from":target,"to":target,
            "artifacts":{"rolling":{"blake3":blake3::hash(&index).to_hex().to_string(),"size":index.len()}}}).to_string().into_bytes();
        let valid = answer(&index, 0, index.len());
        let mut bad = valid.clone();
        bad[9] ^= 1;
        let (base, log) = server(vec![
            (200, catalog.clone()),
            (200, bad),
            (200, catalog),
            (200, valid),
            (200, outboard(data)),
            (200, answer(data, 0, G)),
        ]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("wrong");
        fs::write(&path, &wrong).unwrap();
        let client = Client::new(&base).unwrap();
        let b = client
            .blob(*root.as_bytes(), data.len() as u64, Access::Public)
            .unwrap();
        assert!(matches!(
            b.session_from_shifted(&path, options(), |_, _| true),
            Err(Error::Integrity)
        ));
        let (s, r) = b
            .session_from_shifted(&path, options(), |_, _| true)
            .unwrap();
        assert_eq!(r.candidate_bytes, data.len() as u64);
        assert_eq!(s.read(0..3, None).unwrap(), data[..3]);
        assert_eq!(s.reuse_stats().accepted_bytes, 0);
        assert_eq!(s.reuse_stats().rejected_bytes, G as u64);
        assert_eq!(log.join().unwrap().len(), 6);
    }
}

mod inventory {
    use super::*;
    use kitsunebi_http::IndexOptions;
    fn options(scan_bytes: u64) -> IndexOptions {
        IndexOptions {
            scan_bytes,
            index_bytes: 1 << 20,
        }
    }
    fn private(owner: &str) -> Access<'_> {
        Access::Private {
            issuer: "issuer",
            owner,
            namespace: "test",
            scope: "basic",
            passport: "not-written-to-the-snapshot",
        }
    }
    fn rolling(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let root = blake3::hash(data);
        let mut bytes = Vec::new();
        kitsunebi_delta::rolling::build((*root.as_bytes(), data.len() as u64), data, &mut bytes)
            .unwrap();
        let blob = serde_json::json!({"blake3":root.to_hex().to_string(),"size":data.len()});
        let doc = serde_json::json!({"format":"kitsunebi-update/1","from":blob,"to":blob,
        "artifacts":{"rolling":{"blake3":blake3::hash(&bytes).to_hex().to_string(),"size":bytes.len()}}});
        vec![
            (200, doc.to_string().into_bytes()),
            (200, answer(&bytes, 0, bytes.len())),
        ]
    }

    #[test]
    fn refresh_is_atomic_bounded_and_scoped() {
        let dir = tempdir().unwrap();
        let cache = dir.path().join("cache");
        let file = dir.path().join("secret-source-name");
        let extra = dir.path().join("other");
        fs::write(&file, vec![4; G]).unwrap();
        fs::write(&extra, vec![5; M]).unwrap();
        let client = Client::new("http://localhost:9001")
            .unwrap()
            .with_cache(&cache);
        let build = |paths: &[&std::path::Path], budget| {
            client.local_index(paths, options(budget), private("alice"), |_, _| true)
        };
        let (index, r) = build(&[&file, &file], G as u64).unwrap();
        assert_eq!((r.files, r.groups, r.scanned_bytes), (1, 1, G as u64));
        let path = fs::read_dir(&cache)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let image = fs::read(&path).unwrap();
        for secret in ["secret-source-name", "not-written-to-the-snapshot", "alice"] {
            assert!(!image.windows(secret.len()).any(|x| x == secret.as_bytes()));
        }
        assert!(matches!(build(&[&file, &extra], 1), Err(Error::Limit)));
        assert!(matches!(
            client.local_index(
                &[&file, &extra],
                options(M as u64),
                private("alice"),
                |d, _| d == 0
            ),
            Err(Error::Cancelled)
        ));
        assert_eq!(fs::read(&path).unwrap(), image);
        assert_eq!(build(&[&file], 0).unwrap().1.reused_files, 1);
        for access in [Access::Public, private("bob")] {
            let target = client.blob([7; 32], 16, access).unwrap();
            assert!(matches!(
                target.session_from_index(&index, 0, 4096, 4096, 4096),
                Err(Error::Invalid)
            ));
            assert!(matches!(
                client.local_index(&[&file], options(0), access, |_, _| true),
                Err(Error::Limit)
            ));
        }
        let alternate = Client::new("http://localhost:9002")
            .unwrap()
            .with_cache(&cache);
        let other = alternate.blob([7; 32], 16, private("alice")).unwrap();
        assert!(matches!(
            other.session_from_index(&index, 0, 4096, 4096, 4096),
            Err(Error::Invalid)
        ));
        fs::write(&path, &image[..image.len() - 1]).unwrap();
        assert!(matches!(build(&[&file], 0), Err(Error::Limit)));
        assert_eq!(build(&[&file], G as u64).unwrap().1.scanned_bytes, G as u64);
        assert_eq!(build(&[], 0).unwrap().1.files, 0);
        assert!(matches!(build(&[&file], 0), Err(Error::Limit)));
    }

    #[test]
    fn shared_snapshot_serves_distinct_roots_and_honors_read_budget() {
        let input = sample_bytes();
        let first = &input[..G];
        let second = &input[G..2 * G];
        let a = [first, second].concat();
        let b = [second, first].concat();
        let mut replies = rolling(&a);
        replies.push((200, outboard(&a)));
        replies.extend(rolling(&b));
        replies.push((200, outboard(&b)));
        replies.push((200, answer(&b, G, 2 * G)));
        let (base, log) = server(replies);
        let dir = tempdir().unwrap();
        let mut paths = Vec::new();
        for i in 0..400 {
            let path = dir.path().join(i.to_string());
            fs::write(&path, if i == 399 { &a[..] } else { first }).unwrap();
            paths.push(path);
        }
        let paths = paths.iter().map(|p| p.as_path()).collect::<Vec<_>>();
        let client = Client::new(&base)
            .unwrap()
            .with_cache(dir.path().join("cache"));
        let (index, r) = client
            .local_index(&paths, options((401 * G) as u64), Access::Public, |_, _| {
                true
            })
            .unwrap();
        assert_eq!((r.files, r.unique_groups), (400, 2));
        let session = |data: &[u8], budget| {
            let blob = client
                .blob(
                    *blake3::hash(data).as_bytes(),
                    data.len() as u64,
                    Access::Public,
                )
                .unwrap();
            let (s, r) = blob
                .session_from_index(&index, 0, 4096, 4096, budget)
                .unwrap();
            assert_eq!(r.candidate_bytes, data.len() as u64);
            s
        };
        let one = session(&a, 2 * G as u64);
        assert_eq!(one.read(0..a.len() as u64, None).unwrap(), a);
        assert_eq!(one.stats().data_bytes, 0);
        let two = session(&b, G as u64);
        drop(index);
        assert_eq!(two.read(0..b.len() as u64, None).unwrap(), b);
        assert_eq!(
            (two.stats().data_bytes, two.reuse_stats().moved_bytes),
            (G as u64, G as u64)
        );
        assert_eq!(log.join().unwrap().len(), 7);
    }

    #[test]
    fn revocation_checked_even_for_indexed_hot_groups() {
        let data = &sample_bytes()[..2 * G];
        let root = *blake3::hash(data).as_bytes();
        let proof = kitsunebi_core::size::proof_from_answer(
            root,
            data.len() as u64,
            &answer(data, G, 2 * G),
        )
        .unwrap();
        let mut replies = rolling(data);
        replies.extend([(200, proof), (200, outboard(data)), (403, vec![])]);
        let (base, log) = server(replies);
        let dir = tempdir().unwrap();
        let path = dir.path().join("installed");
        fs::write(&path, data).unwrap();
        let client = Client::new(&base)
            .unwrap()
            .with_cache(dir.path().join("cache"));
        let (index, _) = client
            .local_index(
                &[&path],
                options(data.len() as u64),
                private("alice"),
                |_, _| true,
            )
            .unwrap();
        let blob = client
            .blob(root, data.len() as u64, private("alice"))
            .unwrap();
        let (s, _) = blob
            .session_from_index(&index, 0, 4096, 4096, data.len() as u64)
            .unwrap();
        assert_eq!(s.read(0..3, Some("valid")).unwrap(), data[..3]);
        assert!(matches!(
            s.read(0..3, Some("expired")),
            Err(Error::Status(403))
        ));
        assert!(
            log.join()
                .unwrap()
                .last()
                .unwrap()
                .contains("bearer expired")
        );
    }
}

mod ahead {
    use super::*;
    use kitsunebi_http::queue::{InstallQueue, Job};
    use std::{sync::mpsc, time::Duration};

    const GROUP: u64 = G as u64;
    fn read(s: &kitsunebi_http::Session, i: u64) {
        s.read(i * GROUP..(i + 1) * GROUP, None).unwrap();
    }
    fn sequence(data: &[u8], count: usize) -> Vec<(u16, Vec<u8>)> {
        (0..count)
            .map(|i| (200, answer(data, i * G, (i + 1) * G)))
            .collect()
    }
    #[test]
    fn disabled_then_growth_budget_and_seek_reset() {
        let data = sample_bytes();
        let mut replies = sequence(&data, 4);
        replies.push((200, answer(&data, 4 * G, 6 * G)));
        replies.push((200, answer(&data, 6 * G, 7 * G)));
        let (base, log) = server(replies);
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        for i in 0..3 {
            read(&s, i);
        }
        assert_eq!(s.readahead(0, None).unwrap(), 0);
        assert!(s.set_readahead(17, GROUP).is_err());
        s.set_readahead(4 * GROUP, 4 * GROUP).unwrap();
        for i in 0..2 {
            read(&s, i);
            assert_eq!(s.readahead(0, None).unwrap(), 0);
        }
        read(&s, 2);
        assert_eq!(s.readahead(0, None).unwrap(), GROUP);
        assert_eq!(s.readahead(0, None).unwrap(), 0);
        read(&s, 3);
        assert_eq!(s.readahead(0, None).unwrap(), 2 * GROUP);
        read(&s, 4);
        assert_eq!(s.readahead(0, None).unwrap(), GROUP);
        read(&s, 5);
        assert_eq!(s.readahead_stats().window_bytes, 4 * GROUP);
        assert_eq!(s.readahead(0, None).unwrap(), 0);
        read(&s, 1);
        let stats = s.readahead_stats();
        assert_eq!(
            (stats.window_bytes, stats.resets, stats.remaining_bytes),
            (0, 1, 0)
        );
        assert_eq!(
            (stats.requests, stats.verified_bytes, stats.used_bytes),
            (3, 4 * GROUP, 3 * GROUP)
        );
        assert_eq!(s.stats().repeated_bytes, 0);
        assert_eq!(log.join().unwrap().len(), 6);
    }

    #[test]
    fn tail_local_hits_pause_and_queue_admission() {
        let data = sample_bytes();
        let first = 2 * M - 3 * G;
        let (base, log) = server(vec![
            (200, answer(&data, first, 2 * M)),
            (200, answer(&data, 2 * M, SIZE)),
        ]);
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        s.read(first as u64..2 * M as u64, None).unwrap();
        s.set_readahead(4 * GROUP, 731).unwrap();
        let q = InstallQueue::new(1, GROUP, 0).unwrap();
        let run = |class| {
            for i in 0..3 {
                q.read(
                    &s,
                    Job {
                        offset: (first + i * G) as u64,
                        len: GROUP,
                        class,
                        generation: 0,
                        rank: 0,
                    },
                    None,
                )
                .unwrap();
            }
        };
        run(2);
        run(1);
        assert_eq!(q.readahead(&s, None).unwrap(), 0);
        s.pause(true);
        run(0);
        assert_eq!(q.readahead(&s, None).unwrap(), 0);
        s.pause(false);
        run(0);
        q.pause(true);
        assert_eq!(q.readahead(&s, None).unwrap(), 0);
        q.pause(false);
        q.set_balance(1, 5000, 1000).unwrap();
        run(0);
        q.read(
            &s,
            Job {
                offset: first as u64,
                len: GROUP,
                class: 2,
                generation: 0,
                rank: 0,
            },
            None,
        )
        .unwrap();
        assert_eq!(q.readahead(&s, None).unwrap(), 0);
        assert_eq!(q.balance_stats().limited_bytes, GROUP);
        q.set_balance(0, 0, 0).unwrap();
        assert_eq!(q.readahead(&s, None).unwrap(), 731);
        assert_eq!(
            s.read(2 * M as u64..SIZE as u64, None).unwrap(),
            data[2 * M..]
        );
        assert_eq!(s.readahead_stats().used_bytes, 731);
        q.cancel();
        assert!(matches!(q.readahead(&s, None), Err(Error::Cancelled)));
        assert_eq!(log.join().unwrap().len(), 2);
    }

    #[test]
    fn speculative_failure_preserves_demand_and_allows_retry() {
        let data = sample_bytes();
        let mut replies = sequence(&data, 3);
        let mut bad = answer(&data, 3 * G, 4 * G);
        *bad.last_mut().unwrap() ^= 1;
        replies.push((200, bad));
        replies.push((200, answer(&data, 3 * G, 4 * G)));
        let (base, log) = server(replies);
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        s.set_readahead(GROUP, GROUP).unwrap();
        for i in 0..3 {
            read(&s, i);
        }
        assert!(matches!(s.readahead(0, None), Err(Error::Integrity)));
        let r = s.readahead_stats();
        assert_eq!((r.errors, r.verified_bytes, r.remaining_bytes), (1, 0, 0));
        assert_eq!(
            s.read(3 * GROUP..4 * GROUP, None).unwrap(),
            data[3 * G..4 * G]
        );
        assert_eq!(log.join().unwrap().len(), 5);
    }

    #[test]
    fn waiter_wakes_and_urgent_read_joins_active_step() {
        let data = sample_bytes();
        let (sent, rx) = mpsc::channel();
        let (open, gate) = mpsc::channel();
        let (base, log) = server_with_hook(sequence(&data, 4), move |i| {
            if i == 4 {
                sent.send(()).unwrap();
                gate.recv_timeout(Duration::from_secs(3)).unwrap();
            }
        });
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        s.set_readahead(GROUP, 4 * GROUP).unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| s.readahead(3000, None));
            for i in 0..3 {
                read(&s, i);
            }
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(s.readahead(0, None).unwrap(), 0);
            let urgent = scope.spawn(|| read(&s, 3));
            let start = std::time::Instant::now();
            while s.stats().active_reads == 0 {
                assert!(start.elapsed() < Duration::from_secs(2));
                thread::yield_now();
            }
            open.send(()).unwrap();
            assert_eq!(worker.join().unwrap().unwrap(), GROUP);
            urgent.join().unwrap();
        });
        assert_eq!(s.readahead_stats().used_bytes, GROUP);
        assert_eq!(s.stats().repeated_bytes, 0);
        assert_eq!(log.join().unwrap().len(), 4);
    }

    #[test]
    fn truncated_window_preserves_only_verified_prefix() {
        let data = sample_bytes();
        let mut replies = sequence(&data, 4);
        let mut cut = answer(&data, 4 * G, 6 * G);
        cut.truncate(cut.len() - G / 2);
        replies.push((0, cut));
        replies.push((200, answer(&data, 5 * G, 6 * G)));
        let (base, log) = server(replies);
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        s.set_readahead(4 * GROUP, 3 * GROUP).unwrap();
        for i in 0..3 {
            read(&s, i);
        }
        s.readahead(0, None).unwrap();
        read(&s, 3);
        assert!(s.readahead(0, None).is_err());
        let stats = s.readahead_stats();
        assert_eq!(
            (stats.verified_bytes, stats.requested_bytes, stats.errors),
            (2 * GROUP, 3 * GROUP, 1)
        );
        assert_eq!(
            s.read(4 * GROUP..6 * GROUP, None).unwrap(),
            data[4 * G..6 * G]
        );
        assert_eq!(requested(log.join().unwrap()).last(), Some(&(5 * G, 6 * G)));
    }

    #[test]
    fn cached_group_and_failed_item_do_not_trigger_network() {
        let data = sample_bytes();
        let (base, log) = server(vec![(200, answer(&data, 0, 4 * G))]);
        let tmp = tempdir().unwrap();
        let s = public_session(&base, tmp.path(), &data);
        s.read(0..4 * GROUP, None).unwrap();
        s.set_readahead(4 * GROUP, 4 * GROUP).unwrap();
        read(&s, 0);
        read(&s, 1);
        assert!(matches!(
            s.read_item(2 * GROUP, GROUP, [0; 32], None),
            Err(Error::Integrity)
        ));
        assert_eq!(s.readahead(0, None).unwrap(), 0);
        for i in 0..3 {
            read(&s, i);
        }
        assert_eq!(s.readahead(0, None).unwrap(), GROUP);
        assert_eq!(s.readahead_stats().requests, 0);
        read(&s, 3);
        read(&s, 0);
        assert_eq!(s.readahead(0, None).unwrap(), 0);
        s.set_readahead(0, 0).unwrap();
        assert_eq!(s.readahead(1000, None).unwrap(), 0);
        assert_eq!(log.join().unwrap().len(), 1);
    }

    #[test]
    fn private_revocation_prevents_delivery_of_prefetched_group() {
        let data = sample_bytes();
        let root = *blake3::hash(&data).as_bytes();
        let proof =
            kitsunebi_core::size::proof_from_answer(root, SIZE as u64, &answer(&data, 2 * M, SIZE))
                .unwrap();
        let mut replies = sequence(&data, 3);
        replies.extend([
            (200, proof.clone()),
            (200, answer(&data, 3 * G, 4 * G)),
            (403, vec![]),
            (200, proof),
        ]);
        let (base, log) = server(replies);
        let client = Client::new(&base).unwrap();
        let s = client
            .blob(
                root,
                SIZE as u64,
                Access::Private {
                    issuer: "issuer",
                    owner: "alice",
                    namespace: "test",
                    scope: "basic",
                    passport: "initial",
                },
            )
            .unwrap()
            .session(0)
            .unwrap();
        s.set_readahead(GROUP, GROUP).unwrap();
        for i in 0..3 {
            s.read(i * GROUP..(i + 1) * GROUP, Some("user")).unwrap();
        }
        assert_eq!(s.readahead(0, Some("worker")).unwrap(), GROUP);
        assert!(matches!(
            s.read(3 * GROUP..4 * GROUP, Some("expired")),
            Err(Error::Status(403))
        ));
        assert_eq!(s.readahead_stats().used_bytes, 0);
        assert_eq!(
            s.read(3 * GROUP..4 * GROUP, Some("user")).unwrap(),
            data[3 * G..4 * G]
        );
        let log = log.join().unwrap();
        assert!(log[3].contains("bearer worker") && log[5].contains("bearer expired"));
    }
}

#[test]
fn mirror_resume_and_isolation() {
    let data = sample_bytes();
    let root = *blake3::hash(&data).as_bytes();
    let mut broken = answer(&data, 0, 2 * G);
    *broken.last_mut().unwrap() ^= 1;
    let (base, log) = server(vec![(200, broken), (403, vec![])]);
    let (other, mirror) = server(vec![
        (200, answer(&data, G, 2 * G)),
        (200, answer(&data, SIZE - 731, SIZE)),
    ]);
    let plain = Client::new(&base).unwrap();
    assert!(plain.with_mirrors(&[&format!("{base}/")]).is_err());
    assert!(plain.with_mirrors(&[other.as_str(); 8]).is_err());
    let client = plain
        .with_mirrors(&[&other])
        .unwrap()
        .with_recovery(4, 5000)
        .unwrap();
    let s = client
        .blob(root, SIZE as u64, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    assert_eq!(s.read(0..(2 * G) as u64, None).unwrap(), data[..2 * G]);
    assert_eq!(
        s.read((SIZE - 731) as u64..SIZE as u64, None).unwrap(),
        data[SIZE - 731..]
    );
    let private = client
        .blob(
            root,
            SIZE as u64,
            Access::Private {
                issuer: "issuer",
                owner: "alice",
                namespace: "test",
                scope: "basic",
                passport: "initial",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    assert!(matches!(
        private.read(0..1, Some("user")),
        Err(Error::Status(403))
    ));
    let stats = client.source_stats();
    assert_eq!(
        (
            stats[0].failures,
            stats[0].verified_bytes,
            stats[1].successes
        ),
        (1, G as u64, 2)
    );
    assert!(plain.source_stats().is_empty());
    assert_eq!(log.join().unwrap().len(), 2);
    let requests = mirror.join().unwrap();
    assert!(requests.iter().all(|r| !r.contains("authorization")));
    assert_eq!(requested(requests), [(G, 2 * G), (SIZE - 731, SIZE)]);
}

#[test]
fn mirror_latency() {
    use std::time::{Duration, Instant};
    let data = sample_bytes();
    let root = *blake3::hash(&data).as_bytes();
    let body = answer(&data, 0, G);
    let slow = || {
        server_with_hook(vec![(200, body.clone()); 12], |_| {
            thread::sleep(Duration::from_millis(20))
        })
    };
    let run = |client: &Client| {
        let start = Instant::now();
        for _ in 0..12 {
            let session = client
                .blob(root, SIZE as u64, Access::Public)
                .unwrap()
                .session(0)
                .unwrap();
            assert_eq!(session.read(0..G as u64, None).unwrap(), data[..G]);
        }
        start.elapsed()
    };
    let (base, log) = slow();
    let single = run(&Client::new(&base).unwrap());
    assert_eq!(log.join().unwrap().len(), 12);
    let (primary, first) = slow();
    let (other, second) = server(vec![(200, body); 12]);
    let client = Client::new(&primary)
        .unwrap()
        .with_mirrors(&[&other])
        .unwrap();
    let routed = run(&client);
    let stats = client.source_stats();
    for (url, handle) in [(primary, first), (other, second)] {
        let mut stop = std::net::TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
        stop.write_all(b"STOP\r\n\r\n").unwrap();
        handle.join().unwrap();
    }
    eprintln!("single {single:?} adaptive {routed:?} {stats:?}");
    assert_eq!(stats[0].requests + stats[1].requests, 12);
    assert!(stats[1].successes > stats[0].successes);
}

#[test]
fn mirror_missing_is_object_specific() {
    let data = sample_bytes();
    let (base, first) = server(vec![(404, vec![]), (403, vec![])]);
    let (other, second) = server(vec![
        (200, answer(&data, 0, G)),
        (200, answer(&data, G, 2 * G)),
    ]);
    let client = Client::new(&base).unwrap().with_mirrors(&[&other]).unwrap();
    let s = client
        .blob(*blake3::hash(&data).as_bytes(), SIZE as u64, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
    assert_eq!(
        s.read(G as u64..G as u64 + 1, None).unwrap(),
        data[G..G + 1]
    );
    let other_object = client
        .blob([7; 32], G as u64, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    assert!(matches!(
        other_object.read(0..1, None),
        Err(Error::Status(403))
    ));
    assert_eq!(requested(first.join().unwrap()), [(0, G), (0, G)]);
    assert_eq!(requested(second.join().unwrap()), [(0, G), (G, 2 * G)]);
    assert_eq!(client.source_stats()[1].requests, 2);
}

fn recovery_session(client: &Client, data: &[u8]) -> kitsunebi_http::Session {
    client
        .blob(
            *blake3::hash(data).as_bytes(),
            data.len() as u64,
            Access::Public,
        )
        .unwrap()
        .session(0)
        .unwrap()
}

#[test]
fn recovery_resumes_after_eof() {
    let data = &sample_bytes()[..2 * G + 731];
    let mut partial = answer(data, 0, data.len());
    partial.truncate(partial.len() - G);
    let (base, log) = server(vec![(200, partial), (200, answer(data, G, data.len()))]);
    let client = Client::new(&base).unwrap().with_recovery(2, 5000).unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("target");
    let start = std::time::Instant::now();
    recovery_session(&client, data)
        .download(&out, None, |_, _| true)
        .unwrap();
    eprintln!("resume {:?} {:?}", start.elapsed(), client.source_stats());
    assert_eq!(fs::read(out).unwrap(), data);
    assert_eq!(
        requested(log.join().unwrap()),
        [(0, data.len()), (G, data.len())]
    );
    assert_eq!(client.source_stats()[0].verified_bytes, data.len() as u64);
}

#[test]
fn recovery_limits_and_permanent_failures() {
    let data = &sample_bytes()[..G];
    let mut broken = answer(data, 0, G);
    *broken.last_mut().unwrap() ^= 1;
    let (base, log) = server(vec![
        (503, vec![]),
        (429, vec![]),
        (403, vec![]),
        (404, vec![]),
        (200, broken),
    ]);
    let plain = Client::new(&base).unwrap();
    for (n, ms) in [(0, 1), (17, 1), (1, 0), (1, 120001)] {
        assert!(matches!(plain.with_recovery(n, ms), Err(Error::Invalid)));
    }
    let dir = tempdir().unwrap();
    let out = dir.path().join("target");
    fs::write(&out, b"old").unwrap();
    for (n, ms, status) in [
        (1, 5000, 503),
        (3, 500, 429),
        (3, 5000, 403),
        (3, 5000, 404),
        (3, 5000, 0),
    ] {
        let client = plain.with_recovery(n, ms).unwrap();
        let err = recovery_session(&client, data)
            .download(&out, None, |_, _| true)
            .unwrap_err();
        match err {
            Error::Status(s) => assert_eq!(s, status),
            Error::Integrity => assert_eq!(status, 0),
            other => panic!("{other:?}"),
        }
        assert_eq!(client.source_stats()[0].requests, 1);
        assert_eq!(fs::read(&out).unwrap(), b"old");
    }
    assert_eq!(log.join().unwrap().len(), 5);
}

#[test]
fn recovery_stalled_source_switches_to_mirror() {
    use std::time::Duration;
    let data = &sample_bytes()[..G];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let body = answer(data, 0, G);
    let slow = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut headers).unwrap() > 0);
        }
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        thread::sleep(Duration::from_millis(900));
        // A valid but late response. The client should have closed this socket.
        let _ = socket.write_all(&body);
    });
    let (other, fast) = server(vec![(200, answer(data, 0, G))]);
    let client = Client::new(&base)
        .unwrap()
        .with_mirrors(&[&other])
        .unwrap()
        .with_recovery(2, 1200)
        .unwrap();
    let start = std::time::Instant::now();
    assert_eq!(
        recovery_session(&client, data).read(0..1, None).unwrap(),
        data[..1]
    );
    eprintln!("failover {:?} {:?}", start.elapsed(), client.source_stats());
    assert_eq!(client.source_stats()[0].failures, 1);
    slow.join().unwrap();
    assert_eq!(fast.join().unwrap().len(), 1);
}

#[test]
fn adaptive_queue_load() {
    use kitsunebi_http::queue::{InstallQueue, Job};
    use std::time::{Duration, Instant};
    let data = &sample_bytes()[..G];
    let body = answer(data, 0, G);
    let background = Job {
        class: 2,
        offset: 0,
        len: G as u64,
        rank: 0,
        generation: 0,
    };
    for (max, min) in [(1, 0), (4, 0), (4, 1)] {
        let q = InstallQueue::new_adaptive(max, 4 * G as u64, 0, min).unwrap();
        let workers: Vec<_> = (0..6)
            .map(|_| {
                server_with_hook(vec![(200, body.clone()); 6], |_| {
                    thread::sleep(Duration::from_millis(15))
                })
            })
            .collect();
        let start = Instant::now();
        thread::scope(|scope| {
            for (url, _) in &workers {
                scope.spawn(|| {
                    let client = Client::new(url).unwrap();
                    for _ in 0..6 {
                        let session = recovery_session(&client, data);
                        assert_eq!(q.read(&session, background, None).unwrap(), data);
                    }
                });
            }
        });
        let elapsed = start.elapsed();
        for (_, handle) in workers {
            assert_eq!(handle.join().unwrap().len(), 6);
        }
        let report = q.adaptive_stats();
        eprintln!(
            "queue {max}/{min} {elapsed:?} peak {} {report:?}",
            q.stats().peak_jobs
        );
        assert_eq!(q.stats().bytes[2], 36 * G as u64);
        assert!(q.stats().peak_jobs <= max && q.stats().peak_bytes <= 4 * G as u64);
        assert_eq!(report.active_background, 0);
        if min > 0 {
            assert!(report.increases > 0 && q.stats().peak_jobs > 1);
            let (url, handle) = server(vec![(503, vec![]), (200, body.clone())]);
            let session = recovery_session(&Client::new(&url).unwrap(), data);
            assert!(matches!(
                q.read(&session, background, None),
                Err(Error::Status(503))
            ));
            assert_eq!(q.adaptive_stats().errors, 1);
            assert_eq!(q.adaptive_stats().limit, (report.limit / 2).max(1));
            let dir = tempdir().unwrap();
            let path = dir.path().join("stage");
            q.stage(&session, background, None, &path).unwrap();
            assert_eq!(fs::read(path).unwrap(), data);
            let samples = q.adaptive_stats().samples;
            assert_eq!(q.read(&session, background, None).unwrap(), data);
            assert_eq!(q.adaptive_stats().samples, samples);
            q.pause(true);
            assert_eq!(
                q.read(
                    &session,
                    Job {
                        class: 0,
                        ..background
                    },
                    None
                )
                .unwrap(),
                data
            );
            assert_eq!(q.adaptive_stats().limit, 1);
            assert_eq!(handle.join().unwrap().len(), 2);
        } else {
            assert_eq!(report.samples, 0);
        }
    }
}

#[test]
fn balance_interactive_and_background() {
    use kitsunebi_http::queue::{InstallQueue, Job};
    use std::time::{Duration, Instant};
    let data = &sample_bytes()[..G];
    let (url, log) = server(vec![(200, answer(data, 0, G)); 17]);
    let client = Client::new(&url).unwrap();
    let hot = recovery_session(&client, data);
    hot.read(0..1, None).unwrap();
    let q = InstallQueue::new_adaptive(4, 4 * G as u64, 4 << 20, 1).unwrap();
    q.set_balance(256 << 10, 5000, 1000).unwrap();
    let bg = Job {
        class: 2,
        offset: 0,
        len: G as u64,
        generation: 0,
        rank: 0,
    };
    let run = || {
        let start = Instant::now();
        for _ in 0..8 {
            assert_eq!(
                q.read(&recovery_session(&client, data), bg, None).unwrap(),
                data
            );
        }
        start.elapsed()
    };
    let idle = run();
    q.pause(true);
    let mut times = Vec::new();
    for _ in 0..1502 {
        let start = Instant::now();
        assert_eq!(
            q.read(
                &hot,
                Job {
                    class: 0,
                    len: 1,
                    ..bg
                },
                None
            )
            .unwrap(),
            data[..1]
        );
        times.push(start.elapsed());
    }
    times.sort();
    assert_eq!(q.stats().calls, [1502, 0, 8]);
    q.pause(false);
    let active = run();
    let report = q.balance_stats();
    assert_eq!(
        (report.limited_jobs, report.limited_bytes),
        (8, 8 * G as u64)
    );
    assert!(active >= Duration::from_micros(437500));
    assert_eq!(log.join().unwrap().len(), 17);
    eprintln!(
        "balance idle {idle:?} active {active:?} urgent p50 {:?} p95 {:?}",
        times[751], times[1426]
    );
}

#[test]
fn sizing_integrity_budget_and_sparse_access() {
    let data = sample_bytes();
    let mut broken = answer(&data, 6 * G, 7 * G);
    *broken.last_mut().unwrap() ^= 1;
    let (url, log) = server(vec![
        (200, answer(&data, 0, G)),
        (200, answer(&data, G, 2 * G)),
        (200, answer(&data, 2 * G, 3 * G)),
        (200, answer(&data, 3 * G, 4 * G)),
        (200, broken),
        (200, answer(&data, SIZE - 731, SIZE)),
    ]);
    let s = recovery_session(&Client::new(&url).unwrap(), &data);
    for (max, ms) in [(0, 1), (1, 1), (G, 0), (2 * M, 1)] {
        assert!(matches!(
            s.set_adaptive_ranges(max as u64, ms),
            Err(Error::Invalid)
        ));
    }
    s.set_adaptive_ranges(G as u64, 50).unwrap();
    s.set_readahead(8 * G as u64, G as u64).unwrap();
    for i in 0..3 {
        assert_eq!(
            s.read((i * G) as u64..((i + 1) * G) as u64, None).unwrap(),
            data[i * G..(i + 1) * G]
        );
    }
    assert_eq!(s.readahead(0, None).unwrap(), G as u64);
    assert_eq!(s.readahead(0, None).unwrap(), 0);
    assert_eq!(
        s.read((3 * G) as u64..(3 * G + 1) as u64, None).unwrap(),
        data[3 * G..3 * G + 1]
    );
    assert!(matches!(
        s.read((6 * G) as u64..(6 * G + 1) as u64, None),
        Err(Error::Integrity)
    ));
    assert_eq!(
        s.read((SIZE - 1) as u64..SIZE as u64, None).unwrap(),
        data[SIZE - 1..]
    );
    assert_eq!(s.range_stats().samples, 4);
    assert_eq!(s.readahead_stats().remaining_bytes, 0);
    assert_eq!(
        requested(log.join().unwrap()),
        [
            (0, G),
            (G, 2 * G),
            (2 * G, 3 * G),
            (3 * G, 4 * G),
            (6 * G, 7 * G),
            (SIZE - 731, SIZE)
        ]
    );
}

#[test]
fn sizing_dense_loopback() {
    use std::time::{Duration, Instant};
    let data = sample_bytes();
    let mut builder = TreeBuilder::new();
    let mut out = builder.update(&data);
    out.extend(builder.finish().1);
    for maximum in [0, 4 * G, 32 * G] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client = Client::new(&base).unwrap();
        let s = recovery_session(&client, &data);
        if maximum > 0 {
            s.set_adaptive_ranges(maximum as u64, 80).unwrap();
        }
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("out");
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut at = 0;
                let mut sizes = Vec::new();
                while at < SIZE {
                    let (mut socket, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(&socket);
                    let mut headers = String::new();
                    while !headers.ends_with("\r\n\r\n") {
                        assert!(reader.read_line(&mut headers).unwrap() > 0);
                    }
                    let (a, b) = requested(vec![headers.to_ascii_lowercase()])[0];
                    assert_eq!(a, at);
                    assert!(b > a && b <= SIZE && (b == SIZE || b % G == 0));
                    assert!(maximum == 0 || b - a <= maximum);
                    let body = answer_from_tree(&data, a, b, &out);
                    thread::sleep(Duration::from_millis(10));
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    socket.write_all(&body[..8]).unwrap();
                    thread::sleep(Duration::from_secs_f64((b - a) as f64 / (8 * M) as f64));
                    socket.write_all(&body[8..]).unwrap();
                    sizes.push(b - a);
                    at = b;
                }
                sizes
            });
            let start = Instant::now();
            s.download(&path, None, |_, _| true).unwrap();
            let elapsed = start.elapsed();
            let sizes = worker.join().unwrap();
            assert_eq!(fs::read(&path).unwrap(), data);
            assert_eq!(s.stats().repeated_bytes, 0);
            eprintln!(
                "sizing max {maximum} elapsed {elapsed:?} requests {} body {} sizes {sizes:?} {:?}",
                sizes.len(),
                s.stats().response_bytes,
                s.range_stats()
            );
            if maximum > 0 {
                assert_eq!(sizes[0], 4 * G);
            }
        });
    }
}

#[test]
fn sizing_old_node_and_pinned_cache() {
    use kitsunebi_http::scan::Extent;
    let data = sample_bytes();
    for enabled in [false, true] {
        let spans = if enabled {
            vec![(0, G), (G, 2 * G), (2 * G, 3 * G)]
        } else {
            vec![(0, M + G)]
        };
        let mut replies = vec![(404, vec![])];
        for &(a, b) in &spans {
            replies.push((200, answer(&data, a, b)));
        }
        let (url, log) = server(replies);
        let s = recovery_session(&Client::new(&url).unwrap(), &data);
        if enabled {
            s.set_adaptive_ranges(G as u64, 50).unwrap();
        }
        let len = spans.last().unwrap().1 as u64;
        s.prefetch_ranges(
            &[Extent {
                offset: 0,
                len,
                status: 0,
            }],
            None,
            |_, _| true,
        )
        .unwrap();
        assert_eq!(
            s.read(13..(2 * G + 75) as u64, None).unwrap(),
            data[13..2 * G + 75]
        );
        let mut requests = log.join().unwrap();
        requests.remove(0);
        assert_eq!(requested(requests), spans);
        assert_eq!(s.stats().repeated_bytes, 0);
    }
}

#[test]
fn sizing_urgent_during_download() {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };
    let data = &sample_bytes()[..M + 731];
    for adaptive in [false, true] {
        let first = if adaptive { 4 * G } else { M };
        let mut spans = vec![(0, first), (M, M + 731)];
        spans.extend((first..M).step_by(first).map(|a| (a, a + first)));
        let replies = spans
            .iter()
            .map(|&(a, b)| (200, answer(data, a, b)))
            .collect();
        let (ready, rx) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let timeout = Duration::from_secs(5);
        let (url, log) = server_with_hook(replies, move |i| {
            if i == 1 {
                ready.send(()).unwrap();
                gate.recv_timeout(timeout).unwrap();
                thread::sleep(Duration::from_secs_f64(first as f64 / (8 * M) as f64));
            }
        });
        let s = recovery_session(&Client::new(&url).unwrap(), data);
        if adaptive {
            s.set_adaptive_ranges(first as u64, 80).unwrap();
        }
        let dir = tempdir().unwrap();
        let dest = dir.path().join("complete");
        thread::scope(|scope| {
            let bg = scope.spawn(|| s.download(&dest, None, |_, _| true));
            rx.recv_timeout(timeout).unwrap();
            let urgent = scope.spawn(|| s.read(M as u64..data.len() as u64, None));
            let start = Instant::now();
            while s.stats().active_reads != 1 {
                assert!(start.elapsed() < timeout);
                thread::yield_now();
            }
            let start = Instant::now();
            release.send(()).unwrap();
            assert_eq!(urgent.join().unwrap().unwrap(), data[M..]);
            eprintln!("sizing first {first} urgent tail {:?}", start.elapsed());
            bg.join().unwrap().unwrap();
        });
        assert_eq!(fs::read(dest).unwrap(), data);
        assert_eq!(requested(log.join().unwrap()), spans);
        assert_eq!(s.stats().repeated_bytes, 0);
    }
}

#[test]
fn tuning_restart_and_isolation() {
    use kitsunebi_http::queue::{InstallQueue, Job};
    use std::time::Duration;
    let data = sample_bytes();
    let (a, slow) = server_with_hook(vec![(200, answer(&data, 0, G))], |_| {
        thread::sleep(Duration::from_millis(60))
    });
    let (b, fast) = server(vec![
        (200, answer(&data, G, 2 * G)),
        (200, answer(&data, 2 * G, 3 * G)),
    ]);
    let dir = tempdir().unwrap();
    let path = dir.path();
    let base = format!("{a}/synthetic-marker");
    let new_client = || Client::new(&base).unwrap().with_mirrors(&[&b]).unwrap();
    {
        let c = new_client();
        let s = recovery_session(&c, &data);
        let q = InstallQueue::new_adaptive(3, 3 * G as u64, 0, 3).unwrap();
        s.set_adaptive_ranges(G as u64, 80).unwrap();
        assert_eq!(s.restore_tuning(&q, path, 600).unwrap(), 0);
        for at in [0, G] {
            let j = Job {
                class: 2,
                offset: at as u64,
                len: G as u64,
                generation: 0,
                rank: 0,
            };
            assert_eq!(q.read(&s, j, None).unwrap(), data[at..at + G]);
        }
        assert_eq!(s.save_tuning(&q, path).unwrap(), 7);
    }
    assert_eq!(slow.join().unwrap().len(), 1);
    let file = fs::read_dir(path).unwrap().next().unwrap().unwrap().path();
    let raw = fs::read(&file).unwrap();
    let text = String::from_utf8_lossy(&raw);
    for marker in ["synthetic-marker", "127.0.0.1", "passport", "http://"] {
        assert!(!text.contains(marker));
    }
    let q = InstallQueue::new_adaptive(2, 2 * G as u64, 0, 1).unwrap();
    let c = new_client();
    let s = recovery_session(&c, &data);
    s.set_adaptive_ranges(8 * G as u64, 80).unwrap();
    let other = Client::new(&b).unwrap().with_mirrors(&[&base]).unwrap();
    assert_eq!(
        recovery_session(&other, &data)
            .restore_tuning(&q, path, 600)
            .unwrap(),
        0
    );
    assert!(matches!(
        s.restore_tuning(&q, path, 86401),
        Err(Error::Invalid)
    ));
    let start = std::time::Instant::now();
    assert_eq!(s.restore_tuning(&q, path, 600).unwrap(), 7);
    eprintln!(
        "tuning {} bytes restored in {:?}",
        raw.len(),
        start.elapsed()
    );
    assert_eq!(s.range_stats().limit_bytes, G as u64);
    assert_eq!(s.range_stats().samples, 0);
    assert_eq!(q.adaptive_stats().limit, 2);
    assert_eq!(s.save_tuning(&q, path).unwrap(), 0);
    assert_eq!(fs::read(&file).unwrap(), raw);
    assert_eq!(
        s.read(2 * G as u64..3 * G as u64, None).unwrap(),
        data[2 * G..3 * G]
    );
    assert_eq!(c.source_stats()[0].requests, 0);
    assert_eq!(c.source_stats()[1].successes, 1);
    assert_eq!(fast.join().unwrap().len(), 2);
    let private = c
        .blob(
            *blake3::hash(&data).as_bytes(),
            SIZE as u64,
            Access::Private {
                issuer: "issuer",
                owner: "alice",
                namespace: "test",
                scope: "basic",
                passport: "ticket",
            },
        )
        .unwrap()
        .session(0)
        .unwrap();
    assert!(matches!(private.save_tuning(&q, path), Err(Error::Invalid)));
    assert!(matches!(
        private.restore_tuning(&q, path, 600),
        Err(Error::Invalid)
    ));
    let mut broken = raw;
    broken[0] ^= 1;
    for bytes in [broken, vec![0; 4097], vec![0; 3]] {
        fs::write(&file, bytes).unwrap();
        let fresh = recovery_session(&new_client(), &data);
        fresh.set_adaptive_ranges(8 * G as u64, 80).unwrap();
        assert_eq!(fresh.restore_tuning(&q, path, 600).unwrap(), 0);
        assert_eq!(fresh.range_stats().limit_bytes, 4 * G as u64);
    }
}

#[test]
fn offline_prefix_then_http_resume_and_private_denial() {
    use kitsunebi_http::Session;
    let data = sample_bytes();
    let mut builder = TreeBuilder::new();
    let mut tree = builder.update(&data);
    tree.extend(builder.finish().1);
    let root = *blake3::hash(&data).as_bytes();
    let dir = tempdir().unwrap();
    let cache = dir.path().join("cache");
    let file = dir.path().join("data");
    let proof = dir.path().join("tree");
    let mut bad = data.clone();
    bad[G] ^= 1;
    fs::write(&file, bad).unwrap();
    fs::write(&proof, tree).unwrap();
    let s = Session::from_files(
        root,
        SIZE as u64,
        &file,
        Some(&proof),
        Some((&cache, 3 * M as u64)),
    )
    .unwrap();
    assert!(matches!(
        s.read(0..(2 * G) as u64, None),
        Err(Error::Integrity)
    ));
    drop(s);
    let (url, log) = server(vec![(200, answer(&data, G, 2 * G)), (403, vec![])]);
    let c = Client::new(&url).unwrap().with_cache(&cache);
    let s = c
        .blob(root, SIZE as u64, Access::Public)
        .unwrap()
        .session(3 * M as u64)
        .unwrap();
    assert_eq!(s.read(0..(2 * G) as u64, None).unwrap(), data[..2 * G]);
    assert_eq!(s.stats().data_bytes, G as u64);
    let private = c
        .blob(
            root,
            SIZE as u64,
            Access::Private {
                issuer: "issuer",
                owner: "alice",
                namespace: "test",
                scope: "basic",
                passport: "initial",
            },
        )
        .unwrap()
        .session(3 * M as u64)
        .unwrap();
    assert!(matches!(
        private.read(0..1, Some("expired")),
        Err(Error::Status(403))
    ));
    assert_eq!(requested(log.join().unwrap()), [(G, 2 * G), (0, G)]);
}

#[cfg(feature = "bittorrent")]
#[path = "http/bittorrent.rs"]
mod bittorrent;

#[path = "http/routing.rs"]
mod routing;

#[path = "http/chain.rs"]
mod chain;

#[path = "http/catalog.rs"]
mod catalog;

#[path = "http/discovery.rs"]
mod discovery;

#[path = "http/portable.rs"]
mod portable;

// A diagnostic, not a requirement that future caches keep plaintext.
#[test]
fn private_cache_boundary_after_denial() {
    let dir = tempdir().unwrap();
    let data = b"synthetic attachment marker for the local cache audit";
    let token = "synthetic-only-bearer-77";
    let (base, log) = server(vec![(200, answer(data, 0, data.len())), (403, vec![])]);
    let client = Client::new(&base).unwrap().with_cache(dir.path());
    let open = || {
        client
            .blob(
                *blake3::hash(data).as_bytes(),
                data.len() as u64,
                Access::Private {
                    issuer: "fixture",
                    owner: "alice",
                    scope: "attachment",
                    namespace: "demo",
                    passport: token,
                },
            )
            .unwrap()
            .session(M as u64)
            .unwrap()
    };
    let range = 0..data.len() as u64;
    assert_eq!(open().read(range.clone(), Some(token)).unwrap(), data);
    assert!(matches!(
        open().read(range, Some(token)),
        Err(Error::Status(403))
    ));
    let requests = log.join().unwrap();
    assert_eq!(requests.len(), 2);
    for req in requests {
        assert!(req.contains(&format!("authorization: bearer {token}")));
        assert!(!req.lines().next().unwrap().contains(token));
    }
    let mut files = 0;
    let mut visible = false;
    for entry in fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        assert!(!path.to_string_lossy().contains(token));
        let raw = fs::read(path).unwrap();
        assert!(!raw.windows(token.len()).any(|w| w == token.as_bytes()));
        visible |= raw.windows(data.len()).any(|w| w == data);
        files += 1;
    }
    assert!(files > 0);
    println!("after 403: cache files={files}, attachment marker visible={visible}");
}

#[cfg(feature = "confidential")]
#[path = "http/confidential.rs"]
mod confidential;
