// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Client, Error};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(4);
fn event(n: u64) -> String {
    let data = serde_json::json!({"branch":"main","revision":n,"author":"автор","manifest":"ab".repeat(32),"created_at":1});
    format!(": heartbeat\r\n\r\nid: {n}\r\nevent: snapshot\r\ndata: {data}\r\n\r\n")
}
fn server(steps: Vec<(u64, &'static str, u16, String)>) -> (Client, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let job = thread::spawn(move || {
        for (cursor, token, status, body) in steps {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            let lines = BufReader::new(&socket)
                .lines()
                .map(|l| l.unwrap().to_lowercase())
                .take_while(|s| !s.is_empty())
                .collect::<Vec<_>>();
            assert_eq!(
                lines[0],
                "get /v1/ns/sdk:events/snapshots/main/events http/1.1"
            );
            assert!(lines.contains(&format!("authorization: bearer {token}")));
            assert!(lines.contains(&format!("last-event-id: {cursor}")));
            assert!(lines.contains(&"accept: text/event-stream".to_string()));
            write!(socket,"HTTP/1.1 {status} Test\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n{body}").unwrap();
        }
    });
    (client, job)
}

#[test]
fn reconnects_after_truncation_and_service_failure_from_ack_only() {
    let (c, job) = server(vec![
        (
            0,
            "old",
            200,
            format!("{}id: 2\nevent: snapshot\ndata: {{", event(1)),
        ),
        (1, "old", 503, String::new()),
        (1, "old", 200, event(2)),
        (2, "old", 401, String::new()),
        (2, "new", 200, event(3)),
    ]);
    let mut s = c.subscribe("sdk:events", "old", "main", Some(0)).unwrap();
    let first = s.poll(WAIT).unwrap().unwrap();
    assert_eq!(first.revision(), 1);
    assert!(matches!(s.ack(2), Err(Error::Invalid)));
    assert_eq!(s.poll(Duration::ZERO).unwrap().unwrap(), first);
    assert_eq!(s.cursor(), Some(0));
    s.ack(1).unwrap();
    assert!(s.poll(Duration::from_millis(10)).unwrap().is_none());
    assert_eq!(s.poll(WAIT).unwrap().unwrap().revision(), 2);
    s.ack(2).unwrap();
    assert!(matches!(s.poll(WAIT), Err(Error::Status(401))));
    assert!(matches!(s.poll(WAIT), Err(Error::Cancelled)));
    s.renew("new").unwrap();
    assert_eq!(s.poll(WAIT).unwrap().unwrap().revision(), 3);
    job.join().unwrap();
}

#[test]
fn empty_reset_rewinds_only_on_ack() {
    let empty =
        "id: 0\nevent: reset\ndata: {\"branch\":\"main\",\"revision\":0,\"manifest\":null}\n\n";
    let (c, job) = server(vec![(7, "read", 200, format!("{empty}{}", event(1)))]);
    let mut s = c.subscribe("sdk:events", "read", "main", Some(7)).unwrap();
    let e = s.poll(WAIT).unwrap().unwrap();
    assert!(e.reset && e.snapshot.is_none());
    assert_eq!(s.cursor(), Some(7));
    s.ack(0).unwrap();
    assert_eq!(s.poll(WAIT).unwrap().unwrap().revision(), 1);
    job.join().unwrap();
}

#[test]
fn rejects_bad_frames_and_out_of_scope_events() {
    for body in [
        event(1),
        event(3),
        event(2).replace("main", "draft"),
        event(2).replace("id: 2", "id: 4"),
        event(2).replace("snapshot", "update"),
        event(2).replace("id: 2", "id: 2\nid: 2"),
    ] {
        let (c, job) = server(vec![(1, "read", 200, body)]);
        let mut s = c.subscribe("sdk:events", "read", "main", Some(1)).unwrap();
        assert!(matches!(s.poll(WAIT), Err(Error::Integrity)));
        assert_eq!(s.cursor(), Some(1));
        job.join().unwrap();
    }
    let (c, job) = server(vec![(1, "read", 200, "a".repeat(16385))]);
    let mut s = c.subscribe("sdk:events", "read", "main", Some(1)).unwrap();
    assert!(matches!(s.poll(WAIT), Err(Error::Limit)));
    job.join().unwrap();
}
