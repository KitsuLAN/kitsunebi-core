// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::confidential::{
    Attachment, Backup, Context, Failure,
    Method::{self, *},
    Provider, RECORD, VaultKey,
};
use std::cell::{Cell, RefCell};

// In-memory stand-in for an authenticated service or an independent device.
struct Store {
    method: Method,
    secret: VaultKey,
    envelope: RefCell<Option<Vec<u8>>>,
    denied: Cell<bool>,
    damaged: Cell<bool>,
}
impl Store {
    fn new(method: Method) -> Self {
        Self {
            method,
            secret: VaultKey::generate().unwrap(),
            envelope: RefCell::default(),
            denied: Cell::default(),
            damaged: Cell::default(),
        }
    }
}
impl Provider for Store {
    fn unlock(&self, method: Method) -> Result<VaultKey, Failure> {
        assert_eq!(method, self.method);
        if self.denied.get() {
            return Err(Failure::Denied);
        }
        Ok(VaultKey::from_secret(*self.secret.for_storage()))
    }
}
impl Backup for Store {
    fn save_new(&self, method: Method, _: &Context, envelope: &[u8]) -> Result<(), Failure> {
        assert_eq!(method, self.method);
        let mut slot = self.envelope.borrow_mut();
        if slot.is_some() {
            return Err(Failure::Denied);
        }
        *slot = Some(envelope.to_vec());
        Ok(())
    }
    fn load(&self, method: Method, _: &Context) -> Result<Vec<u8>, Failure> {
        assert_eq!(method, self.method);
        let mut data = self.envelope.borrow().clone().ok_or(Failure::Unavailable)?;
        if self.damaged.get() {
            data[45] ^= 1;
        }
        Ok(data)
    }
}

fn access() -> Access<'static> {
    Access::Private {
        issuer: "test",
        namespace: "closed",
        owner: "alice",
        scope: "message",
        passport: "test-only-credential",
    }
}

#[test]
fn replacement_phone_and_private_cache() {
    let id = [91; 32];
    let marker = b"synthetic confidential message, plaintext fixture";
    let mut plain = vec![13; RECORD * 3 + 731];
    plain[RECORD..RECORD + marker.len()].copy_from_slice(marker);
    let mut body = Vec::new();
    let stores = [DeviceOrPersonalVault, AccountServer, ExternalService].map(Store::new);
    {
        let original = Attachment::seal(plain.as_slice(), plain.len() as u64, &mut body).unwrap();
        assert_eq!(body.len(), plain.len() + 64);
        assert_eq!(original.root(), *blake3::hash(&body).as_bytes());
        assert!(!body.windows(marker.len()).any(|x| x == marker));
        for store in &stores {
            original.backup(store, store.method, &id).unwrap();
        }
    }
    // Original Attachment is gone. Each method restores independently.
    for store in &stores {
        let file = Attachment::restore(store, store.method, &id).unwrap();
        assert_eq!(file.root(), *blake3::hash(&body).as_bytes());
        let next = Store::new(DeviceOrPersonalVault);
        file.backup(&next, next.method, &id).unwrap();
        drop(file);
        let file = Attachment::restore(&next, next.method, &id).unwrap();
        let first = 16384;
        let (base, log) = server(vec![
            // Private reads authorize on the first group before reading the rest.
            (200, answer(&body, first, first * 2)),
            (200, answer(&body, first * 2, first * 3)),
            (200, answer(&body, first * 3, body.len())),
            (403, vec![]),
        ]);
        let dir = tempdir().unwrap();
        let c = Client::new(&base).unwrap().with_cache(dir.path());
        assert!(file.session(&c, Access::Public, 0).is_err());
        let reader = file.session(&c, access(), M as u64).unwrap();
        let lo = RECORD + 1;
        let hi = RECORD * 2 + 9;
        let read = reader
            .read(lo as u64..hi as u64, "test-only-credential")
            .unwrap();
        assert_eq!(read.as_slice(), &plain[lo..hi]);
        assert_eq!(
            reader
                .read((3 * RECORD) as u64..file.size(), "test-only-credential")
                .unwrap()
                .as_slice(),
            &plain[3 * RECORD..]
        );
        assert!(matches!(
            reader.read(lo as u64..hi as u64, "expired"),
            Err(Failure::Sdk(Error::Status(403)))
        ));
        let requests = log.join().unwrap();
        assert!(requests[0].contains("bytes=16384-32767"));
        assert!(requests[1].contains("bytes=32768-49151"));
        assert!(requests.iter().all(|r| r.contains("/ns/closed/")));
        let mut checked = false;
        for entry in fs::read_dir(dir.path()).unwrap() {
            let raw = fs::read(entry.unwrap().path()).unwrap();
            assert!(!raw.windows(marker.len()).any(|w| w == marker));
            checked |= raw.windows(64).any(|w| w == &body[first..first + 64]);
        }
        assert!(checked);
    }
}
#[test]
fn explicit_recovery_failure_and_empty_file() {
    let id = [22; 32];
    let mut body = vec![];
    let file = Attachment::seal(&[][..], 0, &mut body).unwrap();
    assert_eq!(body.len(), 16);
    let store = Store::new(ExternalService);
    assert!(matches!(
        Attachment::restore(&store, store.method, &id),
        Err(Failure::Unavailable)
    ));
    store.damaged.set(true);
    assert!(matches!(
        file.backup(&store, store.method, &id),
        Err(Failure::Sdk(Error::Integrity))
    ));
    store.damaged.set(false);
    store.denied.set(true);
    assert!(matches!(
        Attachment::restore(&store, store.method, &id),
        Err(Failure::Denied)
    ));
    let (base, log) = server(vec![(200, answer(&body, 0, 16)), (403, vec![])]);
    let c = Client::new(&base).unwrap();
    let r = file.session(&c, access(), 0).unwrap();
    assert!(r.read(0..1, "token").is_err());
    assert!(r.read(0..0, "token").unwrap().is_empty());
    assert!(matches!(
        r.read(0..0, "expired"),
        Err(Failure::Sdk(Error::Status(403)))
    ));
    assert_eq!(log.join().unwrap().len(), 2);
}

#[test]
fn verified_backup_uploads_only_its_ciphertext() {
    use std::io::Read;
    let store = Store::new(AccountServer);
    let mut body = vec![];
    let input = b"synthetic upload only";
    let file = Attachment::seal(&input[..], input.len() as u64, &mut body).unwrap();
    let receipt = file.backup(&store, store.method, &[5; 32]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let expected = body.clone();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut headers).unwrap() > 0);
        }
        assert!(headers.starts_with("PUT /v1/ns/closed/blob "));
        let mut sent = vec![0; expected.len()];
        reader.read_exact(&mut sent).unwrap();
        assert_eq!(sent, expected);
        let response =
            serde_json::json!({"blake3":blake3::hash(&sent).to_string(),"size":sent.len()})
                .to_string();
        write!(
            socket,
            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response.len(),
            response
        )
        .unwrap();
    });
    assert!(matches!(
        receipt.upload(&client, "closed", "test", input),
        Err(Failure::Sdk(Error::Integrity))
    ));
    assert_eq!(
        receipt.upload(&client, "closed", "test", &body).unwrap(),
        file.root()
    );
    server.join().unwrap();
}

#[cfg(feature = "vault")]
#[test]
fn vault_reinstall_rotated_login_and_transfer() {
    use kitsunebi_http::confidential::vault::Vault;
    let account = [9; 32];
    let id = [21; 32];
    let original = tempdir().unwrap();
    let remote = tempdir().unwrap();
    let mut body = vec![];
    let input = b"history survives a device reinstall";
    let service = Store::new(AccountServer);
    let primary = Vault::open(
        original.path(),
        account,
        DeviceOrPersonalVault,
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    let receipt = primary
        .seal(&id, &input[..], input.len() as u64, &mut body)
        .unwrap();
    let root = receipt.root();
    assert!(primary.seal(&id, &b"x"[..], 1, Vec::new()).is_err());
    primary.verify(&[(id, root)]).unwrap();
    assert!(primary.verify(&[]).is_err());
    assert!(primary.verify(&[(id, root), ([3; 32], root)]).is_err());
    assert!(primary.verify(&[(id, [0; 32])]).is_err());
    let replica = Vault::connect(remote.path(), account, AccountServer, &service).unwrap();
    primary.transfer(&id, root, &replica).unwrap();
    primary.transfer(&id, root, &replica).unwrap();
    assert!(replica.export(b"cannot-export").is_err());
    drop(primary);
    drop(replica);
    original.close().unwrap();
    service.denied.set(true);
    assert!(matches!(
        Vault::connect(remote.path(), account, AccountServer, &service),
        Err(Failure::Denied)
    ));
    service.denied.set(false);
    assert!(
        Vault::connect(
            remote.path(),
            account,
            AccountServer,
            &Store::new(AccountServer)
        )
        .is_err()
    );
    let restored = Vault::connect(remote.path(), account, AccountServer, &service).unwrap();
    let next = tempdir().unwrap();
    let phone = Vault::open(
        next.path(),
        account,
        DeviceOrPersonalVault,
        VaultKey::generate().unwrap(),
    )
    .unwrap();
    restored.transfer(&id, root, &phone).unwrap();
    drop(restored);
    remote.close().unwrap();
    let file = phone.restore(&id, root).unwrap();
    let (base, log) = server(vec![(200, answer(&body, 0, body.len()))]);
    let c = Client::new(&base).unwrap();
    assert_eq!(
        file.session(&c, access(), 0)
            .unwrap()
            .read(0..file.size(), "renewed")
            .unwrap()
            .as_slice(),
        input
    );
    assert_eq!(log.join().unwrap().len(), 1);
    let record = fs::read_dir(next.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join(blake3::Hash::from(id).to_string());
    let mut bytes = fs::read(&record).unwrap();
    assert_eq!(bytes.len(), 124);
    bytes[70] ^= 1;
    fs::write(&record, bytes).unwrap();
    assert!(phone.verify(&[(id, root)]).is_err());
    let marker = record.with_file_name(blake3::Hash::from([0; 32]).to_string());
    fs::remove_file(&marker).unwrap();
    assert!(matches!(
        Vault::open(
            next.path(),
            account,
            DeviceOrPersonalVault,
            VaultKey::generate().unwrap()
        ),
        Err(Failure::Unavailable)
    ));
    assert!(!marker.exists());
}
