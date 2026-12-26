// SPDX-License-Identifier: AGPL-3.0-or-later
//! cargo run --release --locked --example outboard_cost
use kitsunebi_core::tree::{TreeBuilder, outboard_len};
use kitsunebi_http::{Access, Client};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
    time::Instant,
};

const M: u64 = 1 << 20;
const RUNS: usize = 5;

fn median(mut times: Vec<u64>) -> f64 {
    times.sort_unstable();
    times[RUNS / 2] as f64 / 1e6
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut sample = vec![0; 64 * M as usize];
    blake3::Hasher::new()
        .update(b"outboard fixture")
        .finalize_xof()
        .fill(&mut sample);
    println!("object_bytes,outboard_bytes,http_ms,verify_tree_ms,import_64_MiB_ms");
    for size in [256 * M, 1024 * M, 4096 * M, 17_150_305_273] {
        let mut builder = TreeBuilder::new();
        let mut pairs = Vec::with_capacity(outboard_len(size) as usize);
        let mut left = size;
        while left != 0 {
            let n = left.min(M);
            let start = ((size - left) % sample.len() as u64) as usize;
            pairs.extend(builder.update(&sample[start..start + n as usize]));
            left -= n;
        }
        let (root, end) = builder.finish();
        pairs.extend(end);
        let len = pairs.len() as u64;
        assert_eq!(len, outboard_len(size));
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = Client::new(&format!("http://{}", listener.local_addr()?))?;
        let server = thread::spawn(move || {
            for _ in 0..RUNS {
                let (mut socket, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&socket).lines();
                assert!(lines.next().unwrap().unwrap().contains("/outboard "));
                for line in lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n"
                )
                .unwrap();
                socket.write_all(&pairs).unwrap();
            }
        });
        let (mut fetch, mut verify, mut local) = (vec![], vec![], vec![]);
        for _ in 0..RUNS {
            let session = client.blob(root, size, Access::Public)?.session(0)?;
            let info = session.prepare_import(len, None)?;
            assert_eq!(info.outboard_bytes, len);
            fetch.push(info.fetch_ns);
            verify.push(info.verify_ns);
            let start = Instant::now();
            let report = session.import_range(0, &sample, len, None)?;
            local.push(start.elapsed().as_nanos() as u64);
            assert_eq!(report.accepted_bytes, sample.len() as u64);
            assert_eq!(report.outboard_bytes, 0);
        }
        server.join().unwrap();
        println!(
            "{size},{len},{:.2},{:.2},{:.2}",
            median(fetch),
            median(verify),
            median(local)
        );
    }
    Ok(())
}
