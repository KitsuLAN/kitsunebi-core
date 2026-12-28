// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent HTTP fixture, separate SDK process for every cache generation.
use kitsunebi_core::tree::{self, Step, TreeBuilder};
use kitsunebi_http::{Access, Client, LocalSource};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::Command,
    thread,
    time::Instant,
};
use tempfile::tempdir;
const G: usize = tree::GROUP;
const N: usize = 128 * G + 731;
const DISK: u64 = 3 << 20;

fn bytes(size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    blake3::Hasher::new()
        .update(b"Kitsunebi local cache v1")
        .finalize_xof()
        .fill(&mut data);
    data
}

fn root(data: &[u8]) -> String {
    blake3::hash(data).to_string()
}

// Only the requested object exists on this node. A request to the old root fails.
fn serve(
    listener: TcpListener,
    data: &[u8],
    ready: std::sync::mpsc::Sender<()>,
) -> (Vec<(usize, usize)>, usize, usize) {
    let mut builder = TreeBuilder::new();
    let mut pairs = builder.update(data);
    let (hash, end) = builder.finish();
    pairs.extend(end);
    let prefix = format!("get /v1/public/{}/", blake3::Hash::from(hash));
    let mut ranges = vec![];
    let mut metadata = 0;
    let mut wire = 0;
    let size = data.len() as u64;
    ready.send(()).unwrap();
    for stream in listener.incoming() {
        let mut conn = stream.unwrap();
        let mut r = BufReader::new(&conn);
        let mut h = String::new();
        if r.read_line(&mut h).unwrap() == 0 {
            break;
        }
        while !h.ends_with("\r\n\r\n") {
            assert!(r.read_line(&mut h).unwrap() > 0);
        }
        let h = h.to_ascii_lowercase();
        let path = h.strip_prefix(&prefix).unwrap();
        let body = if path.starts_with("outboard ") {
            metadata += pairs.len();
            pairs.clone()
        } else {
            assert!(path.starts_with("verified "));
            let (a, b) = h
                .lines()
                .find_map(|s| s.strip_prefix("range: bytes="))
                .unwrap()
                .split_once('-')
                .unwrap();
            let (a, b) = (a.parse::<u64>().unwrap(), b.parse::<u64>().unwrap() + 1);
            let (start, end, steps) = tree::plan(size, a, b);
            ranges.push((start as usize, end as usize));
            let mut answer = size.to_le_bytes().to_vec();
            for step in steps {
                match step {
                    Step::Parent(pos) => {
                        answer.extend_from_slice(&pairs[pos as usize..pos as usize + 64])
                    }
                    Step::Leaf(pos, n) => {
                        answer.extend_from_slice(&data[pos as usize..pos as usize + n])
                    }
                }
            }
            answer
        };
        wire += body.len();
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        conn.write_all(&body).unwrap();
    }
    (ranges, metadata, wire)
}

#[test]
fn worker() {
    let Ok(mode) = env::var("KN_REUSE_MODE") else {
        return;
    };
    let get = |key| env::var(key).unwrap();
    let cache = get("KN_DIR");
    let parse = |key| *blake3::Hash::from_hex(get(key)).unwrap().as_bytes();
    let client = Client::new(&get("KN_URL")).unwrap().with_cache(&cache);
    let size = get("KN_SIZE").parse::<u64>().unwrap();
    let blob = client.blob(parse("KN_ROOT"), size, Access::Public).unwrap();
    let local = LocalSource {
        root: parse("KN_OLD"),
        size: N as u64,
        disk_bytes: DISK,
        tree_bytes: if mode == "limit" { 1 } else { 1 << 20 },
        radius: u32::from(mode == "move"),
    };
    let s = if matches!(
        mode.as_str(),
        "plain" | "manual" | "repair" | "plain-small" | "seed"
    ) {
        blob.session(DISK)
    } else {
        blob.session_from(DISK, local)
    }
    .unwrap();
    let dest = Path::new(&cache).join("result");
    let mut accepted = 0;
    let mut rejected = 0;
    let mut first = 0;
    let start = Instant::now();
    if mode == "repair" {
        let r = s
            .repair(
                &Path::new(&cache).join("old"),
                &dest,
                1 << 20,
                None,
                |_, _| true,
            )
            .unwrap();
        accepted = r.accepted_bytes;
        rejected = r.rejected_bytes;
    } else {
        if mode == "manual" {
            let old = fs::read(Path::new(&cache).join("old")).unwrap();
            let r = s.import_range(0, &old, 1 << 20, None).unwrap();
            accepted = r.accepted_bytes;
            rejected = r.rejected_bytes;
        }
        let ranges = get("KN_READ");
        for (i, range) in ranges.split(',').filter(|v| !v.is_empty()).enumerate() {
            let (a, b) = range.split_once('-').unwrap();
            let t = Instant::now();
            let got = s
                .read(a.parse().unwrap()..b.parse().unwrap(), None)
                .unwrap();
            if first == 0 {
                first = t.elapsed().as_micros();
            }
            if mode != "seed" {
                fs::write(dest.with_extension(i.to_string()), got).unwrap();
            }
        }
        if ranges.is_empty() {
            s.download(&dest, None, |_, _| true).unwrap();
        }
    }
    let elapsed = start.elapsed().as_micros();
    let r = s.reuse_stats();
    let stats = s.stats();
    assert_eq!(r.tree_limit, u32::from(mode == "limit"));
    assert_eq!(stats.repeated_bytes, 0);
    println!(
        "RESULT {} {} {} {} {} {} {} {} {} {} {}",
        accepted + r.accepted_bytes,
        rejected + r.rejected_bytes,
        stats.data_bytes,
        stats.response_bytes,
        r.outboard_bytes,
        stats.repeated_bytes,
        first,
        elapsed,
        r.moved_bytes,
        r.fetch_ns,
        r.verify_ns
    );
}

fn run(
    dir: &Path,
    a: &[u8],
    b: &[u8],
    mode: &str,
    reads: &[(usize, usize)],
    expected: &[(usize, usize)],
) -> Vec<u64> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let exe = env::current_exe().unwrap();
    let mut command = if cfg!(target_os = "macos") && env::var_os("KN_RSS").is_some() {
        let mut time = Command::new("/usr/bin/time");
        time.arg("-l").arg(&exe);
        time
    } else {
        Command::new(exe)
    };
    let (output, (ranges, tree, wire)) = thread::scope(|scope| {
        let (ready, wait) = std::sync::mpsc::channel();
        let server = scope.spawn(|| serve(listener, b, ready));
        wait.recv().unwrap();
        let out = command
            .args(["--exact", "worker", "--nocapture"])
            .env("KN_REUSE_MODE", mode)
            .env("KN_URL", format!("http://{addr}"))
            .env("KN_DIR", dir)
            .env("KN_ROOT", root(b))
            .env("KN_OLD", root(a))
            .env("KN_SIZE", b.len().to_string())
            .env(
                "KN_READ",
                reads
                    .iter()
                    .map(|(a, b)| format!("{a}-{b}"))
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .output()
            .unwrap();
        drop(TcpStream::connect(addr).unwrap());
        (out, server.join().unwrap())
    });
    let log = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{mode}: {log} {err}");
    let result = log.lines().find_map(|l| l.strip_prefix("RESULT ")).unwrap();
    let row = result
        .split_whitespace()
        .map(|v| v.parse::<u64>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ranges, expected, "{mode}");
    assert_eq!(
        row[2],
        ranges.iter().map(|(a, b)| (b - a) as u64).sum::<u64>()
    );
    assert_eq!(row[3], wire as u64);
    assert_eq!(row[4], tree as u64);
    if mode != "seed" {
        if reads.is_empty() {
            assert!(
                fs::read(dir.join("result")).unwrap() == b,
                "output mismatch in {mode}"
            );
        }
        for (i, &(a, z)) in reads.iter().enumerate() {
            assert!(
                fs::read(dir.join(format!("result.{i}"))).unwrap() == b[a..z],
                "read mismatch in {mode}"
            );
        }
        let rss = err
            .lines()
            .find(|line| line.contains("maximum resident set size"))
            .and_then(|line| line.split_whitespace().next())
            .unwrap_or("-");
        println!("\n{mode} N={} {result} rss={rss}", b.len());
    }
    row
}

fn seed(dir: &Path, data: &[u8], ranges: &[(usize, usize)]) {
    run(dir, data, data, "seed", ranges, ranges);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

#[test]
fn partial_restart() {
    let a = bytes(N);
    let mut b = a.clone();
    b[100 * G] ^= 1;
    let d = tempdir().unwrap();
    let read = [(0, 32 * G)];
    seed(d.path(), &a, &read);
    let baseline = tempdir().unwrap();
    run(baseline.path(), &a, &b, "plain", &read, &read);
    let same = run(d.path(), &a, &a, "same", &read, &[]);
    assert_eq!(same[3], 0);
    let row = run(d.path(), &a, &b, "partial", &read, &[]);
    assert_eq!(row[0], 524288);
    assert_eq!(row[4], 8192);
    assert_eq!(run(d.path(), &a, &b, "warm", &read, &[])[3], 0);
}

#[test]
fn holes_corruption_limit_and_tail() {
    let a = bytes(N);
    let mut b = a.clone();
    b[G] ^= 1;
    for mode in ["holes", "corrupt", "limit", "tail", "changed-tail"] {
        let d = tempdir().unwrap();
        let dir = d.path();
        match mode {
            "holes" => {
                seed(dir, &a, &[(0, 2 * G), (3 * G, 4 * G)]);
                let row = run(dir, &a, &b, mode, &[(0, 4 * G)], &[(G, 3 * G)]);
                assert_eq!(&row[..3], &[32768, 16384, 32768]);
            }
            "corrupt" => {
                seed(dir, &a, &[(0, 4 * G)]);
                let p = fs::read_dir(dir).unwrap().next().unwrap().unwrap().path();
                let mut file = fs::read(&p).unwrap();
                file[1000] ^= 1;
                fs::write(&p, &file).unwrap();
                let mut other = a.clone();
                other[100 * G] ^= 1;
                let row = run(dir, &a, &other, mode, &[(0, 4 * G)], &[(0, G)]);
                assert_eq!(&row[..2], &[49152, 16384]);
                assert_eq!(fs::read(p).unwrap(), file);
            }
            "limit" => {
                seed(dir, &a, &[(0, G)]);
                assert_eq!(run(dir, &a, &b, mode, &[(0, G)], &[(0, G)])[4], 0);
            }
            _ => {
                let tail = [(128 * G, N)];
                seed(dir, &a, &tail);
                if mode == "changed-tail" {
                    b[N - 1] ^= 1;
                    run(dir, &a, &b, mode, &tail, &tail);
                } else {
                    assert_eq!(run(dir, &a, &b, mode, &tail, &[])[0], 731);
                }
            }
        }
    }
}

#[test]
fn compare() {
    let a = bytes(N);
    let mut b = a.clone();
    b[7 * G] ^= 1;
    let mut rotated = a.clone();
    rotated[..128 * G].rotate_left(G);
    let mut shifted = a.clone();
    shifted[..128 * G].rotate_left(1);
    let full = [(0, 64 * G), (64 * G, 128 * G), (128 * G, N)];
    for (mode, data, expected) in [
        ("plain", &b, &full[..]),
        ("repair", &b, &[(7 * G, 8 * G)][..]),
        ("manual", &b, &[(7 * G, 8 * G)][..]),
        ("auto", &b, &[(7 * G, 8 * G)][..]),
        ("fixed", &rotated, &full[..2]),
        ("move", &rotated, &[][..]),
        ("move", &shifted, &full[..2]),
    ] {
        let d = tempdir().unwrap();
        if matches!(mode, "repair" | "manual") {
            fs::write(d.path().join("old"), &a).unwrap();
        } else if mode != "plain" {
            seed(d.path(), &a, &full);
        }
        let row = run(d.path(), &a, data, mode, &[], expected);
        if matches!(mode, "repair" | "manual" | "auto") {
            assert_eq!(row[0], (N - G) as u64);
        }
        if mode == "move" && expected.is_empty() {
            assert_eq!(row[8], (128 * G) as u64);
        }
    }
    let big = bytes(32 * 1024 * 1024 + 731);
    for mode in ["plain-small", "small"] {
        let d = tempdir().unwrap();
        let read = [(0, G), (3 * G, 4 * G)];
        seed(d.path(), &a, &read);
        let expected = if mode == "small" { &[][..] } else { &read[..] };
        run(d.path(), &a, &big, mode, &read, expected);
    }
}

#[test]
fn insert_one_group() {
    let a = bytes(N);
    let mut b = vec![42; G];
    b.extend_from_slice(&a);
    let dir = tempdir().unwrap();
    seed(
        dir.path(),
        &a,
        &[(0, 64 * G), (64 * G, 128 * G), (128 * G, N)],
    );
    let row = run(dir.path(), &a, &b, "move", &[], &[(0, G)]);
    assert_eq!(row[8], N as u64);
}

#[test]
fn shifted_update() {
    use kitsunebi_http::{
        Error,
        scan::{Extent, ScanOptions, ScanReader},
        update::Update,
    };
    struct Input {
        data: Vec<u8>,
        cancel: bool,
    }
    impl ScanReader for Input {
        fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize, Error> {
            buf.copy_from_slice(&self.data[at as usize..][..buf.len()]);
            Ok(buf.len())
        }
        fn run(&mut self, _: Extent, _: bool) -> Result<(), Error> {
            Ok(())
        }
        fn progress(&mut self, done: u64, total: u64) -> Result<(), Error> {
            if self.cancel && done > 0 && total < N as u64 {
                Err(Error::Cancelled)
            } else {
                Ok(())
            }
        }
    }
    let a = bytes(N);
    let mut b = a.clone();
    b[..N - 731].rotate_right(1);
    let mut map = Update::build(&a[..], &b[..]).unwrap();
    map.refine(std::io::Cursor::new(&a), std::io::Cursor::new(&b))
        .unwrap();
    let raw = map.encode();
    let report = map.analyze(std::io::Cursor::new(&a), &b[..]).unwrap();
    println!("{report:?}");
    assert_eq!(report.choose(0, 0).0, "mapped");
    assert_eq!(report.aligned.data_bytes, N as u64 - 731);
    assert_eq!(report.mapped.data_bytes, G as u64);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready, wait) = std::sync::mpsc::channel();
    let data = b.clone();
    let server = thread::spawn(move || serve(listener, &data, ready));
    wait.recv().unwrap();
    let dir = tempdir().unwrap();
    let dest = dir.path().join("out");
    fs::write(&dest, b"keep").unwrap();
    let client = Client::new(&format!("http://{addr}"))
        .unwrap()
        .with_cache(dir.path());
    let session = client
        .blob(*blake3::hash(&b).as_bytes(), N as u64, Access::Public)
        .unwrap()
        .session(DISK)
        .unwrap();
    let opts = ScanOptions {
        tree_bytes: 1 << 20,
        read_bytes: N as u64,
        buffer_bytes: 1 << 20,
        ..Default::default()
    };
    let map = session.decode_update(&raw, map.previous()).unwrap();
    let mut input = Input {
        data: a,
        cancel: false,
    };
    let plan = session
        .scan_update(&map, opts, None, &mut input, None)
        .unwrap();
    assert_eq!(plan.data_bytes, report.mapped.data_bytes);
    assert_eq!(
        plan.metadata_bytes + raw.len() as u64,
        report.mapped.metadata_bytes
    );
    assert_eq!(plan.proof_bytes, report.mapped.proof_bytes);
    assert_eq!(session.stats().data_bytes, 0);
    // A changed source must be repriced before requesting even the first hole.
    input.data[N / 2] ^= 1;
    let revised = session
        .scan_update(&map, opts, None, &mut input, Some((&plan, &dest)))
        .unwrap();
    assert_eq!(revised.changed, 1);
    assert_eq!(session.stats().data_bytes, 0);
    assert_eq!(fs::read(&dest).unwrap(), b"keep");
    input.data[N / 2] ^= 1;
    input.cancel = true;
    assert!(matches!(
        session.scan_update(&map, opts, None, &mut input, Some((&plan, &dest))),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&dest).unwrap(), b"keep");
    input.cancel = false;
    let done = session
        .scan_update(&map, opts, None, &mut input, Some((&plan, &dest)))
        .unwrap();
    assert_eq!(done.published, 1);
    assert_eq!(done.cached, G as u64);
    assert_eq!(fs::read(&dest).unwrap(), b);
    drop(TcpStream::connect(addr).unwrap());
    let (ranges, meta, wire) = server.join().unwrap();
    assert_eq!(
        ranges.iter().map(|(a, b)| b - a).sum::<usize>() as u64,
        plan.data_bytes
    );
    assert_eq!(
        wire as u64,
        plan.data_bytes + plan.proof_bytes + meta as u64
    );
    println!(
        "{} requests, {wire} response bytes, {} map bytes",
        ranges.len() + 1,
        raw.len()
    );
}
