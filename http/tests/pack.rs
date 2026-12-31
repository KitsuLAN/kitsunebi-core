// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Error, FilePack};
use std::{
    fs,
    io::{Seek, SeekFrom, Write},
};
#[test]
fn deterministic_sorted_pack_deduplicates_and_checks_local_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tree");
    fs::create_dir_all(dir.join("nested")).unwrap();
    let data = vec![42; 65536];
    fs::write(dir.join("nested/é"), &data).unwrap();
    fs::write(dir.join("a"), &data).unwrap();
    fs::write(dir.join("empty"), []).unwrap();
    let path = tmp.path().join("files.knf");
    let root = FilePack::create(&dir, &path).unwrap();
    assert_eq!(
        FilePack::create(&dir, &tmp.path().join("second")).unwrap(),
        root
    );
    assert!(FilePack::create(&dir, &path).is_err());
    assert!(FilePack::open(&path, [0; 32]).is_err());
    let mut p = FilePack::open(&path, root).unwrap();
    assert_eq!(p.entries().len(), 3);
    assert_eq!(p.entries()[2].name, "nested/é");
    assert_eq!(p.entries()[0].offset, p.entries()[2].offset);
    assert_eq!(p.read(0).unwrap(), data);
    assert_eq!(p.read(1).unwrap(), b"");
    assert_eq!(p.read(2).unwrap(), data);
    assert!(matches!(p.read(3), Err(Error::Invalid)));
    let mut out = fs::OpenOptions::new().write(true).open(&path).unwrap();
    out.seek(SeekFrom::End(-1)).unwrap();
    out.write_all(&[0]).unwrap();
    assert!(matches!(p.read(0), Err(Error::Integrity)));
    assert!(FilePack::open(&path, root).is_err());
}

#[test]
fn reject_invalid_indices_even_with_matching_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tree");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("abc"), b"z").unwrap();
    let path = tmp.path().join("pack");
    FilePack::create(&dir, &path).unwrap();
    let good = fs::read(&path).unwrap();
    for n in [0, 4, 8, 10, 13, 20, 24, good.len() - 1] {
        let bytes = &good[..n];
        fs::write(&path, bytes).unwrap();
        assert!(FilePack::open(&path, *blake3::hash(bytes).as_bytes()).is_err());
    }
    for i in [0, 7, 9, 13, 17, 18, 21, 32, good.len()] {
        let mut bytes = good.clone();
        if i == 18 {
            bytes[18..21].copy_from_slice(b"../");
        } else if i == bytes.len() {
            bytes.push(1);
        } else {
            bytes[i] ^= 1;
        }
        fs::write(&path, &bytes).unwrap();
        assert!(FilePack::open(&path, *blake3::hash(&bytes).as_bytes()).is_err());
    }
}

#[test]
fn empty_and_oversize() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tree");
    fs::create_dir(&dir).unwrap();
    let path = tmp.path().join("pack");
    let hash = FilePack::create(&dir, &path).unwrap();
    assert!(FilePack::open(&path, hash).unwrap().entries().is_empty());
    let dst = tmp.path().join("bad");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
        assert!(FilePack::create(&dir, &dst).is_err());
        fs::remove_file(dir.join("link")).unwrap();
    }
    fs::write(dir.join("big"), vec![0; 65537]).unwrap();
    assert!(matches!(FilePack::create(&dir, &dst), Err(Error::Limit)));
    assert!(!dst.exists());
}

#[test]
fn knh1_rejects_bad_binding_padding_and_denial_and_only_falls_back_on_unsupported() {
    use kitsunebi_http::Client;
    use std::{
        io::{BufRead, BufReader, Read},
        net::TcpListener,
        thread,
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("tree");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("a"), b"abc").unwrap();
    let file = temp.path().join("pack");
    let root = FilePack::create(&dir, &file).unwrap();
    let mut pack = FilePack::open(&file, root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let task = thread::spawn(move || {
        for (i, status) in [200, 200, 403, 404, 200].into_iter().enumerate() {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&socket);
            let mut header = String::new();
            while !header.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut header).unwrap() > 0);
            }
            let header = header.to_lowercase();
            let mut body = vec![
                0;
                header
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap()
                    .parse()
                    .unwrap()
            ];
            reader.read_exact(&mut body).unwrap();
            let mut reply = body[..6].to_vec();
            if i == 4 {
                assert!(header.starts_with("post /v1/ns/demo/batch/upload "));
                assert!(header.contains("authorization: bearer writer"));
                assert_eq!(&body[42..], b"abc");
                reply.extend_from_slice(blake3::hash(b"abc").as_bytes());
                reply.extend_from_slice(&[0, 201, 0, 0, 0, 0]);
            } else {
                assert!(header.starts_with("post /v1/ns/demo/batch/present "));
                assert!(header.contains("authorization: bearer reader"));
                assert!(header.contains("kitsunebi-passport: writer"));
                assert_eq!(body.len(), 38);
                reply.extend_from_slice(blake3::hash(&body).as_bytes());
                if i == 0 {
                    reply[6] ^= 1;
                }
                reply.push(if i == 1 { 129 } else { 128 });
            }
            write!(socket,"HTTP/1.1 {status} Response\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",reply.len()).unwrap();
            socket.write_all(&reply).unwrap();
        }
    });
    let mut import = || pack.import(&client, "demo", Some("reader"), "writer", 65536);
    assert!(matches!(import(), Err(Error::Integrity)));
    assert!(matches!(import(), Err(Error::Integrity)));
    assert!(matches!(import(), Err(Error::Status(403))));
    assert_eq!(import().unwrap().uploaded_bytes, 3);
    task.join().unwrap();
}
