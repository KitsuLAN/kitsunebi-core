// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{GROUP as G, TreeBuilder};
use kitsunebi_http::{
    Error, Session,
    scan::Extent,
    source::{Part, RangeRequest, RangeSource, ReadAt},
};
use std::{
    fs,
    io::{Cursor, Read},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tempfile::tempdir;
const SIZE: usize = 2 * 1024 * 1024 + 731;

fn fixture(n: usize) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let mut data = vec![0; n];
    blake3::Hasher::new()
        .update(b"offset adapter v1")
        .finalize_xof()
        .fill(&mut data);
    let mut b = TreeBuilder::new();
    let mut tree = b.update(&data);
    tree.extend(b.finish().1);
    let root = *blake3::hash(&data).as_bytes();
    (data, tree, root)
}

struct Memory {
    data: Vec<u8>,
    tree: Vec<u8>,
    reads: Mutex<Vec<(u64, usize)>>,
    cancel: AtomicBool,
}
impl ReadAt for Memory {
    fn read_at(&self, part: Part, offset: u64, dst: &mut [u8]) -> Result<usize, Error> {
        let src = match part {
            Part::Data => {
                if offset >= G as u64 && self.cancel.swap(false, Ordering::SeqCst) {
                    return Err(Error::Cancelled);
                }
                &self.data
            }
            Part::Outboard => &self.tree,
        };
        let src = src.get(offset as usize..).ok_or(Error::Invalid)?;
        let n = dst.len().min(src.len()).min(511);
        if part == Part::Data {
            self.reads.lock().unwrap().push((offset, n));
        }
        dst[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
}
fn memory(data: Vec<u8>, tree: Vec<u8>) -> Arc<Memory> {
    Arc::new(Memory {
        data,
        tree,
        reads: Mutex::default(),
        cancel: AtomicBool::new(false),
    })
}
#[test]
fn sparse_files_callback_and_cache() {
    let (data, tree, root) = fixture(SIZE);
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("object");
    let out = tmp.path().join("tree");
    let cache = tmp.path().join("cache");
    fs::write(&path, &data).unwrap();
    fs::write(&out, &tree).unwrap();
    let mem = memory(data.clone(), tree.clone());
    let session =
        Session::from_source(root, SIZE as u64, mem.clone(), Some((&cache, 4 << 20))).unwrap();
    let spans = [G, 64 * G, G, 128 * G].map(|n| Extent {
        offset: n as u64,
        len: 1,
        status: 0,
    });
    let start = Instant::now();
    session.prefetch_ranges(&spans, None, |_, _| true).unwrap();
    let elapsed = start.elapsed();
    let log = mem.reads.lock().unwrap();
    assert_eq!(log.iter().map(|(_, n)| n).sum::<usize>(), 33499);
    assert_eq!(session.stats().repeated_bytes, 0);
    eprintln!(
        "callback {:?}, {} data calls, {} encoded bytes",
        elapsed,
        log.len(),
        session.stats().response_bytes
    );
    drop(log);
    drop(session);
    let s = Session::from_files(
        root,
        SIZE as u64,
        &path,
        Some(&out),
        Some((&cache, 4 << 20)),
    )
    .unwrap();
    assert_eq!(
        s.read(G as u64 + 1..G as u64 + 9, None).unwrap(),
        data[G + 1..G + 9]
    );
    assert_eq!(s.stats().response_bytes, 0);
    assert!(matches!(s.read(0..1, Some("private")), Err(Error::Invalid)));
    assert!(matches!(s.prepare_import(1, None), Err(Error::Limit)));
    assert_eq!(
        s.prepare_import(1 << 20, None).unwrap().outboard_bytes,
        tree.len() as u64
    );
    let dest = tmp.path().join("result");
    let start = Instant::now();
    s.download(&dest, None, |_, _| true).unwrap();
    eprintln!(
        "file resume {:?}, {} data bytes",
        start.elapsed(),
        s.stats().data_bytes
    );
    assert_eq!(s.stats().data_bytes, SIZE as u64 - 33499);
    assert_eq!(fs::read(dest).unwrap(), data);
}
#[test]
fn cancel_then_resume_without_duplicate_prefix() {
    let (data, tree, root) = fixture(SIZE);
    let mem = memory(data.clone(), tree);
    mem.cancel.store(true, Ordering::SeqCst);
    let s = Session::from_source(root, SIZE as u64, mem.clone(), None).unwrap();
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("dest");
    fs::write(&path, b"old").unwrap();
    assert!(matches!(
        s.download(&path, None, |_, _| true),
        Err(Error::Cancelled)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"old");
    assert_eq!(s.stats().data_bytes, G as u64);
    s.download(&path, None, |_, _| true).unwrap();
    assert_eq!(fs::read(path).unwrap(), data);
    assert_eq!(
        mem.reads
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n)| n)
            .sum::<usize>(),
        SIZE
    );
}
#[test]
fn damaged_inputs_and_tail() {
    let (data, tree, root) = fixture(SIZE);
    let mut wrong = data.clone();
    wrong[G + 10] ^= 1;
    let s = Session::from_source(root, SIZE as u64, memory(wrong, tree.clone()), None).unwrap();
    assert!(matches!(
        s.read(0..(2 * G) as u64, None),
        Err(Error::Integrity)
    ));
    assert_eq!(s.read(0..1, None).unwrap(), data[..1]);
    let mut damaged = tree.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let s = Session::from_source(root, SIZE as u64, memory(data.clone(), damaged), None).unwrap();
    assert!(matches!(s.read(0..1, None), Err(Error::Integrity)));
    assert_eq!(s.stats().data_bytes, 0);
    let s = Session::from_source(
        root,
        SIZE as u64,
        memory(data[..SIZE - 1].to_vec(), tree),
        None,
    )
    .unwrap();
    assert!(matches!(
        s.read(SIZE as u64 - 1..SIZE as u64, None),
        Err(Error::Io(_))
    ));
    for n in [0, 1, G, G + 1] {
        let (data, tree, root) = fixture(n);
        let s = Session::from_source(root, n as u64, memory(data.clone(), tree), None).unwrap();
        assert_eq!(s.read(0..n as u64, None).unwrap(), data);
    }
}
struct Wire(Vec<u8>);
impl RangeSource for Wire {
    fn open(&self, r: RangeRequest) -> Result<Box<dyn Read + '_>, Error> {
        r.control.check()?;
        Ok(Box::new(Cursor::new(&self.0)))
    }
}
#[test]
fn source_wire_must_be_exact() {
    let (data, _, root) = fixture(G);
    let mut wire = (G as u64).to_le_bytes().to_vec();
    wire.extend(&data);
    let session =
        |bytes| Session::from_source(root, G as u64, Arc::new(Wire(bytes)), None).unwrap();
    assert_eq!(
        session(wire.clone()).read(7..12, None).unwrap(),
        data[7..12]
    );
    let mut wrong = wire.clone();
    wrong[0] ^= 1;
    wire.push(0);
    for bytes in [wrong, wire, vec![0; 7]] {
        assert!(matches!(
            session(bytes).read(0..1, None),
            Err(Error::Integrity)
        ));
    }
}

#[test]
fn cooperative_control_and_retry() {
    use std::{sync::Barrier, thread, time::Duration};
    struct Slow(Arc<Barrier>, AtomicBool);
    impl ReadAt for Slow {
        fn read_at(&self, _part: Part, _offset: u64, dst: &mut [u8]) -> Result<usize, Error> {
            if self.1.swap(false, Ordering::SeqCst) {
                self.0.wait();
                self.0.wait();
            }
            thread::sleep(Duration::from_millis(5));
            dst.fill(42);
            Ok(dst.len())
        }
    }
    let barrier = Arc::new(Barrier::new(2));
    let s = Session::from_source(
        *blake3::hash(&[42; 16]).as_bytes(),
        16,
        Arc::new(Slow(barrier.clone(), AtomicBool::new(true))),
        None,
    )
    .unwrap();
    thread::scope(|scope| {
        let worker = scope.spawn(|| s.read(0..1, None));
        barrier.wait();
        assert_eq!(s.stats().active_reads, 1);
        s.cancel_source().unwrap();
        barrier.wait();
        assert!(matches!(worker.join().unwrap(), Err(Error::Cancelled)));
    });
    s.set_source_timeout(1).unwrap();
    assert!(matches!(s.read(0..1, None), Err(Error::Transport)));
    s.set_source_timeout(0).unwrap();
    assert_eq!(s.read(0..1, None).unwrap(), [42]);
    assert_eq!(s.stats().data_bytes, 16);
}
