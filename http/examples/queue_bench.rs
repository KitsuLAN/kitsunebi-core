// SPDX-License-Identifier: AGPL-3.0-or-later
//! Driven by bench/upload_queue.exs on an isolated test node.
use kitsunebi_http::{Client, Error};
use std::time::Instant;

fn main() {
    let mut args = std::env::args().skip(1);
    let client = Client::new(&format!(
        "http://127.0.0.1:{}",
        args.next().unwrap().parse::<u16>().unwrap()
    ))
    .unwrap();
    let n: u64 = args.next().unwrap().parse().unwrap();
    let mode = args.next().unwrap();
    let mut token = String::new();
    std::io::stdin().read_line(&mut token).unwrap();
    let token = token.trim();
    let ns = "bench:queue";
    let make = |i: u64| {
        let mut b = [0x51u8; 256];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b[8..16].copy_from_slice(&i.to_le_bytes());
        b
    };
    let start = Instant::now();
    if mode == "queue" {
        let mut q = client.upload_queue(ns, token, 2097152, 10, 16).unwrap();
        for first in (0..n).step_by(4096) {
            let count = (n - first).min(4096);
            // Synthetic entries are safe to replay. Never retry confirmed writes.
            let mut pending: Vec<_> = (first..first + count).collect();
            for attempt in 0..=3 {
                for &i in &pending {
                    q.push(&make(i)).unwrap();
                }
                let rows = q.flush();
                assert_eq!(rows.len(), pending.len());
                let mut failed = Vec::new();
                for (i, row) in pending.into_iter().zip(rows) {
                    match row {
                        Ok(item) => {
                            assert_eq!(item.status, 201);
                            assert_eq!(item.hash, *blake3::hash(&make(i)).as_bytes());
                        }
                        Err(e) if matches!(&*e, Error::Transport | Error::Status(429 | 503)) => {
                            failed.push(i)
                        }
                        Err(e) => panic!("upload {i} failed: {e}"),
                    }
                }
                pending = failed;
                if pending.is_empty() {
                    break;
                }
                assert!(attempt < 3, "retry budget exhausted at {first}");
                eprintln!(
                    "retry={} items={} window={first}",
                    attempt + 1,
                    pending.len()
                );
                std::thread::sleep(std::time::Duration::from_millis(250 << attempt));
            }
        }
    } else {
        assert_eq!(mode, "single");
        std::thread::scope(|s| {
            for lane in 0..16 {
                let client = &client;
                s.spawn(move || {
                    for i in (lane..n).step_by(16) {
                        client.upload(ns, token, &make(i)).unwrap();
                    }
                });
            }
        });
    }
    println!("{}", start.elapsed().as_millis());
}
