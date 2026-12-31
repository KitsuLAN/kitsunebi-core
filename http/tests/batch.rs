// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Client, Error};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;

fn reply(entries: &[(&[u8], u16)]) -> Vec<u8> {
    let mut body = b"KNB1".to_vec();
    body.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (bytes, status) in entries {
        body.extend_from_slice(blake3::hash(bytes).as_bytes());
        body.extend_from_slice(&status.to_be_bytes());
        let data = if *status == 200 { *bytes } else { &[] };
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(data);
    }
    body
}

fn fixture(responses: Vec<Vec<u8>>) -> (Client, thread::JoinHandle<Vec<Vec<u8>>>) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", socket.local_addr().unwrap())).unwrap();
    let task = thread::spawn(move || {
        let mut requests = vec![];
        for body in responses {
            let (mut conn, _) = socket.accept().unwrap();
            let mut reader = BufReader::new(&conn);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut head).unwrap() > 0)
            }
            let head = head.to_ascii_lowercase();
            assert!(head.starts_with("post /v1/ns/demo/batch/"));
            assert!(head.contains("\r\nauthorization: bearer test-only\r\n"));
            assert_eq!(
                head.contains("\r\nkitsunebi-batch-quota: items\r\n"),
                head.starts_with("post /v1/ns/demo/batch/upload ")
            );
            let len = head
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let mut raw = vec![0; len];
            reader.read_exact(&mut raw).unwrap();
            requests.push(raw);
            write!(conn,"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();
            conn.write_all(&body).unwrap();
        }
        requests
    });
    (client, task)
}

#[test]
fn retry_only_overflow_and_preserve_order() {
    let (client, task) = fixture(vec![
        reply(&[(b"a", 200), (b"b", 429), (b"c", 403), (b"a", 200)]),
        reply(&[(b"b", 200)]),
    ]);
    let hashes = [b"a", b"b", b"c", b"a"].map(|v| *blake3::hash(v).as_bytes());
    let items = client.download_batch("demo", "test-only", &hashes).unwrap();
    assert_eq!(
        items.iter().map(|r| r.status).collect::<Vec<_>>(),
        [200, 200, 403, 200]
    );
    assert_eq!(items[1].data, b"b");
    let requests = task.join().unwrap();
    assert_eq!(&requests[1][..6], b"KNB1\0\x01");
    assert_eq!(requests[1][6..], hashes[1]);
}

#[test]
fn split_at_byte_limit_and_reject_wrong_order() {
    let block = vec![5; 65536];
    let (client, task) = fixture(vec![
        reply(&vec![(block.as_slice(), 201); 32]),
        reply(&[(b"bad", 201), (b"order", 201)]),
    ]);
    let mut data = vec![block.as_slice(); 32];
    data.push(b"order");
    data.push(b"bad");
    let error = client
        .upload_batch("demo", "test-only", &data, usize::MAX)
        .unwrap_err();
    assert!(matches!(error.source, Error::Integrity));
    assert_eq!(error.completed.len(), 32);
    let requests = task.join().unwrap();
    assert_eq!(requests[0].len(), 6 + 32 * (65536 + 36));
    assert_eq!(&requests[1][..6], b"KNB1\0\x02");
}

#[test]
fn quota_is_an_item_status_only_on_upload() {
    let (client, task) = fixture(vec![
        reply(&[(b"a", 201), (b"b", 507)]),
        reply(&[(b"b", 507)]),
    ]);
    let items = client
        .upload_batch("demo", "test-only", &[b"a", b"b"], 10)
        .unwrap();
    assert_eq!(items[0].status, 201);
    assert_eq!(items[1].status, 507);
    let error = client
        .download_batch("demo", "test-only", &[items[1].hash])
        .unwrap_err();
    assert!(matches!(error.source, Error::Integrity));
    task.join().unwrap();
}

#[test]
fn queued_upload_preserves_results_and_budget() {
    let (client, server) = fixture(vec![
        reply(&[(b"ab", 201)]),
        reply(&[(b"cd", 507), (b"", 201)]),
        reply(&[(b"x", 201)]),
    ]);
    let mut q = client
        .upload_queue("demo", "test-only", 3, 1000, 1)
        .unwrap();
    drop(client);
    assert!(matches!(q.push(b"long"), Err(Error::Limit)));
    assert_eq!(q.push(b"ab").unwrap(), 0);
    assert_eq!(q.push(b"cd").unwrap(), 1);
    assert_eq!(q.push(b"").unwrap(), 2);
    let status: Vec<_> = q.flush().into_iter().map(|r| r.unwrap().status).collect();
    assert_eq!(status, [201, 507, 201]);
    assert!(q.flush().is_empty());
    assert_eq!(q.push(b"x").unwrap(), 0);
    assert!(q.flush()[0].as_ref().unwrap().ok());
    assert_eq!(server.join().unwrap().len(), 3);
}

#[test]
fn queue_sends_on_deadline_before_flush() {
    let (client, server) = fixture(vec![reply(&[(b"timer", 201)])]);
    let mut q = client.upload_queue("demo", "test-only", 100, 5, 4).unwrap();
    q.push(b"timer").unwrap();
    for _ in 0..300 {
        if server.is_finished() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(server.is_finished());
    assert!(q.flush()[0].as_ref().unwrap().ok());
    server.join().unwrap();
}

#[test]
fn queue_never_replays_success_on_bad_packet() {
    let (client, server) = fixture(vec![
        reply(&[(b"a", 201)]),
        reply(&[(b"x", 201)]),
        reply(&[(b"c", 201)]),
    ]);
    let mut q = client.upload_queue("demo", "test-only", 1, 100, 1).unwrap();
    for b in [b"a", b"b", b"c"] {
        q.push(b).unwrap();
    }
    let items = q.flush();
    assert!(items[0].as_ref().unwrap().ok());
    assert!(matches!(
        items[1].as_ref().unwrap_err().as_ref(),
        Error::Integrity
    ));
    assert!(items[2].as_ref().unwrap().ok());
    assert_eq!(server.join().unwrap().len(), 3);
}

#[test]
fn queue_limits_count_and_pending_receipts() {
    let row = reply(&[(b"".as_slice(), 201); 128]);
    let (client, server) = fixture(vec![row; 32]);
    for (cap, ms, threads) in [(0, 1, 1), (1, 0, 1), (1, 1, 0), (1, 1, 17), (1, 1001, 1)] {
        assert!(matches!(
            client.upload_queue("demo", "test-only", cap, ms, threads),
            Err(Error::Invalid)
        ));
    }
    let mut q = client
        .upload_queue("demo", "test-only", usize::MAX, 1000, 4)
        .unwrap();
    assert!(matches!(q.push(&[0; 65537]), Err(Error::Limit)));
    for i in 0..4096 {
        assert_eq!(q.push(b"").unwrap(), i);
    }
    assert!(matches!(q.push(b""), Err(Error::Limit)));
    let rows = q.flush();
    assert_eq!(rows.len(), 4096);
    assert!(rows.into_iter().all(|r| r.unwrap().ok()));
    assert_eq!(server.join().unwrap().len(), 32);
}

#[test]
fn parallel_queue_retains_order_and_retries_only_the_selected_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = thread::spawn(move || {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        listener.set_nonblocking(true).unwrap();
        let receive = || {
            loop {
                assert!(
                    std::time::Instant::now() < until,
                    "expected parallel requests"
                );
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(false).unwrap();
                        socket
                            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                            .unwrap();
                        let mut reader = BufReader::new(&socket);
                        let mut header = String::new();
                        while !header.ends_with("\r\n\r\n") {
                            assert!(reader.read_line(&mut header).unwrap() > 0);
                        }
                        assert!(
                            header
                                .to_ascii_lowercase()
                                .contains("authorization: bearer scoped")
                        );
                        let mut packet = [0u8; 43];
                        reader.read_exact(&mut packet).unwrap();
                        return (socket, packet[42]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        };
        let success = |mut socket: std::net::TcpStream, b| {
            let body = reply(&[(&[b], 201)]);
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();
            socket.write_all(&body).unwrap();
        };
        let mut both = [receive(), receive()];
        both.sort_by_key(|(_, b)| *b);
        let [(mut failed, a), (passed, b)] = both;
        assert_eq!([a, b], *b"ab");
        success(passed, b);
        failed
            .write_all(b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let (retry, b) = receive();
        assert_eq!(b, a);
        success(retry, b);
    });
    let mut q = client.upload_queue("demo", "scoped", 1, 1000, 2).unwrap();
    q.push(b"a").unwrap();
    q.push(b"b").unwrap();
    let rows = q.flush();
    assert!(matches!(
        rows[0].as_ref().unwrap_err().as_ref(),
        Error::Status(503)
    ));
    assert!(rows[1].as_ref().unwrap().ok());
    q.push(b"a").unwrap();
    assert!(q.flush()[0].as_ref().unwrap().ok());
    server.join().unwrap();
}

#[test]
fn queue_caps_packets_at_two_mib_and_drains_on_drop() {
    let block = vec![42; 65536];
    let row = (block.as_slice(), 201);
    let (client, server) = fixture(vec![reply(&[row; 32]), reply(&[row])]);
    {
        let mut queue = client
            .upload_queue("demo", "test-only", usize::MAX, 1000, 1)
            .unwrap();
        for _ in 0..33 {
            queue.push(&block).unwrap();
        }
    }
    let packets = server.join().unwrap();
    assert_eq!(packets[0].len(), 6 + 32 * (36 + 65536));
    assert_eq!(packets[1].len(), 6 + 36 + 65536);
}
