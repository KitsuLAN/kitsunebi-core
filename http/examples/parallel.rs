// SPDX-License-Identifier: AGPL-3.0-or-later
//! Used by Kitsunebi examples/download_bench/parallel.py.
use kitsunebi_http::Client;
use serde_json::json;
use std::time::Instant;

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let hash = blake3::Hash::from_hex(&args[1]).unwrap();
    let size = args[2].parse().unwrap();
    let clients: Vec<_> = args[3..]
        .iter()
        .map(|base| Client::new(base).unwrap())
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("result");
    let start = Instant::now();
    let mut last = None;
    let report = clients[0]
        .download_parallel(
            &clients[1..],
            *hash.as_bytes(),
            size,
            &dest,
            |done, total| {
                assert!(last.is_none_or(|old| old < done));
                assert_eq!(total, size);
                last = Some(done);
                true
            },
        )
        .unwrap();
    let us = start.elapsed().as_micros();
    assert_eq!(last, Some(size));
    assert_eq!(blake3::hash(&std::fs::read(dest).unwrap()), hash);
    assert_eq!(
        report.sources.iter().map(|s| s.unique_bytes).sum::<u64>(),
        size
    );
    let sources: Vec<_> = report
        .sources
        .iter()
        .map(|s| {
            json!({"requests":s.requests,"bytes":s.body_bytes,"payload":s.payload_bytes,
        "unique":s.unique_bytes,"cuts":s.shortened,"failed":s.failed})
        })
        .collect();
    println!(
        "{}",
        json!({"us":us,"sources":sources,"duplicates":report.duplicate_bytes})
    );
}
