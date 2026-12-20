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
