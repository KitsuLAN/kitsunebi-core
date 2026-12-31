// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{answer, server};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use kitsunebi_http::{
    Access, Client, Error,
    catalog::{Catalog, Policy},
};
use serde_json::{Value, json};
use std::net::TcpListener;
use tempfile::tempdir;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[56; 32])
}
fn issuer() -> String {
    format!(
        "kitsulan:{}",
        blake3::Hash::from(key().verifying_key().to_bytes())
    )
}
fn sign(typ: &str, claims: Value) -> String {
    let header = json!({"alg":"EdDSA","typ":typ});
    let body = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let sig = key().sign(body.as_bytes());
    format!("{body}.{}", B64.encode(sig.to_bytes()))
}
fn pointer(seq: u64, manifest: Option<&str>) -> String {
    sign(
        "kitsunebi-release",
        json!({"iss":issuer(),"namespace":"public","name":"demo","seq":seq,"iat":90,
    "withdrawn":manifest.is_none(),"manifest":manifest.map(|m|blake3::hash(m.as_bytes()).to_string())}),
    )
}
fn contacts(seq: u64, urls: &[&str]) -> String {
    sign(
        "kitsunebi-sources",
        json!({"iss":issuer(),"namespace":"public","seq":seq,"iat":100,"sources":urls}),
    )
}
fn package(p: &str, s: &str) -> Vec<u8> {
    json!({"format":"kitsunebi-contacts/1","pointer":p,"sources":s})
        .to_string()
        .into_bytes()
}
fn catalog(d: &tempfile::TempDir) -> Catalog {
    Catalog::new(d.path(), &issuer(), "public", "demo").unwrap()
}
fn policy<'a>(allowed: &'a [&'a str]) -> Policy<'a> {
    Policy {
        now: 110,
        max_age: 10,
        minimum_release: 1,
        minimum_sources: 1,
        allowed,
    }
}
fn bind() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
#[test]
fn export_then_recover_from_ninth_endpoint() {
    let data = vec![56; 16384 + 731];
    let manifest = json!({"format":"kitsunebi-release/1","name":"demo","version":"1",
        "files":[{"path":"data.bin","size":data.len(),"blake3":blake3::hash(&data).to_string()}]})
    .to_string();
    let (mirror, log) = server(vec![
        (200, manifest.as_bytes().to_vec()),
        (200, answer(&data, 0, data.len())),
    ]);
    let mut urls = Vec::new();
    let mut logs = Vec::new();
    for _ in 0..8 {
        let (url, log) = server(vec![(503, vec![])]);
        urls.push(url);
        logs.push(log);
    }
    urls.push(mirror.clone());
    let allowed: Vec<_> = urls.iter().map(String::as_str).collect();
    let p = pointer(4, Some(&manifest));
    let s = contacts(2, &allowed);
    let (origin, requests) = server(vec![
        (200, json!({"pointers":["bad",p]}).to_string().into_bytes()),
        (200, json!({"sources":[s]}).to_string().into_bytes()),
    ]);
    let source = tempdir().unwrap();
    let old = catalog(&source);
    old.refresh(&Client::new(&origin).unwrap()).unwrap();
    let requests = requests.join().unwrap(); // origin socket closed
    assert!(requests[0].starts_with("get /v1/public/releases/public/demo "));
    assert!(requests[1].starts_with("get /v1/public/sources/public "));
    let portable = old.export().unwrap();
    let dest = tempdir().unwrap();
    catalog(&dest).import(&portable).unwrap();
    let restored = catalog(&dest)
        .resolve(&Client::new(&origin).unwrap(), &policy(&allowed))
        .unwrap();
    assert_eq!(restored.endpoint, mirror);
    assert_eq!((restored.pointer.seq, restored.sources_seq), (4, 2));
    let f = &restored.manifest.files[0];
    let session = restored
        .client
        .blob(f.blake3, f.size, Access::Public)
        .unwrap()
        .session(0)
        .unwrap();
    assert_eq!(session.read(0..f.size, None).unwrap(), data);
    for l in logs {
        assert_eq!(l.join().unwrap().len(), 1);
    }
    let requests = log.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| !r.contains("authorization:")));
    println!(
        "contacts={} manifest={} verified={} data={}",
        portable.len(),
        manifest.len(),
        answer(&data, 0, data.len()).len(),
        data.len()
    );
}
#[test]
fn persisted_independent_sequences_and_withdrawal() {
    let d = tempdir().unwrap();
    let c = catalog(&d);
    let p = pointer(2, Some("a"));
    let s = contacts(5, &["https://one.example"]);
    let raw = package(&p, &s);
    c.import(&raw).unwrap();
    c.import(&raw).unwrap();
    assert!(matches!(
        catalog(&d).import(&package(&pointer(1, Some("a")), &s)),
        Err(Error::Stale)
    ));
    assert!(matches!(
        c.import(&package(&pointer(2, Some("b")), &s)),
        Err(Error::Conflict(2))
    ));
    assert!(matches!(
        c.import(&package(&p, &contacts(5, &[]))),
        Err(Error::Conflict(5))
    ));
    c.import(&package(&p, &contacts(6, &[]))).unwrap();
    assert!(matches!(catalog(&d).import(&raw), Err(Error::Stale)));
    assert_eq!(c.inspect(&policy(&[])).unwrap().1.seq, 6);
    assert!(matches!(
        c.import(&package(&pointer(3, None), "bad")),
        Err(Error::Withdrawn(3))
    ));
    assert!(matches!(
        catalog(&d).inspect(&policy(&[])),
        Err(Error::Withdrawn(3))
    ));
    assert!(matches!(c.import(&raw), Err(Error::Stale)));
}
#[test]
fn scope_age_integrity_and_limits() {
    let d = tempdir().unwrap();
    let p = pointer(1, Some("a"));
    let s = contacts(2, &[]);
    let raw = package(&p, &s);
    for (who, ns, name) in [
        ("wrong", "public", "demo"),
        (&*issuer(), "other", "demo"),
        (&*issuer(), "public", "other"),
    ] {
        assert!(
            Catalog::new(d.path(), who, ns, name)
                .unwrap()
                .import(&raw)
                .is_err()
        );
    }
    let c = catalog(&d);
    assert!(matches!(c.import(&vec![0; 16385]), Err(Error::Limit)));
    assert!(c.import(&package(&p, "bad")).is_err());
    c.import(&raw).unwrap();
    for now in [99, 111] {
        assert!(matches!(
            c.inspect(&Policy { now, ..policy(&[]) }),
            Err(Error::Stale)
        ));
    }
    assert!(matches!(
        c.inspect(&Policy {
            minimum_sources: 3,
            ..policy(&[])
        }),
        Err(Error::Stale)
    ));
    assert!(matches!(
        c.inspect(&Policy {
            minimum_release: 2,
            ..policy(&[])
        }),
        Err(Error::Stale)
    ));
    for file in std::fs::read_dir(d.path()).unwrap() {
        std::fs::write(file.unwrap().path(), "corrupt").unwrap();
    }
    assert!(matches!(
        catalog(&d).inspect(&policy(&[])),
        Err(Error::Integrity)
    ));
}
#[test]
fn deny_and_unapproved_never_contact_fallback() {
    let (blocked, url) = bind();
    let (deny, log) = server(vec![(403, vec![])]);
    let d = tempdir().unwrap();
    let c = catalog(&d);
    c.import(&package(
        &pointer(1, Some("a")),
        &contacts(1, &[&deny, &url]),
    ))
    .unwrap();
    let template = Client::new(&url).unwrap();
    assert!(matches!(
        c.resolve(&template, &policy(&[])),
        Err(Error::NoRelease)
    ));
    assert!(matches!(
        c.resolve(&template, &policy(&[&deny, &url])),
        Err(Error::Status(403))
    ));
    log.join().unwrap();
    blocked.set_nonblocking(true).unwrap();
    assert_eq!(
        blocked.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn refresh_contacts_without_retargeting_release() {
    let d = tempdir().unwrap();
    let c = catalog(&d);
    let p = pointer(1, Some("a"));
    c.import(&package(&p, &contacts(1, &[]))).unwrap();
    let (url, log) = server(vec![(
        200,
        json!({"sources":[contacts(2,&["https://a.example"])]})
            .to_string()
            .into_bytes(),
    )]);
    c.refresh_sources(&Client::new(&url).unwrap()).unwrap();
    assert!(log.join().unwrap()[0].starts_with("get /v1/public/sources/public "));
    let previous = c.export().unwrap();
    for invalid in [contacts(1, &[]), contacts(2, &[]), "broken".into()] {
        assert!(
            c.import(&package(&pointer(2, Some("b")), &invalid))
                .is_err()
        );
        assert_eq!(previous, c.export().unwrap());
    }
    let (release, sources) = catalog(&d).inspect(&policy(&[])).unwrap();
    assert_eq!((release.seq, sources.seq), (1, 2));
    assert_eq!(sources.sources, ["https://a.example"]);
}

#[test]
fn discovery_catalog_intersects_policy_and_accepts_explicit_local_event() {
    use kitsunebi_http::discovery::{Discovery, Provider};
    use std::time::Duration;
    let d = tempdir().unwrap();
    let c = catalog(&d);
    let a = "https://a.example";
    let b = "https://b.example";
    c.import(&package(
        &pointer(1, Some("demo")),
        &contacts(1, &[a, "https://other.example"]),
    ))
    .unwrap();
    let manager = Discovery::from_catalog(&c, &policy(&[a, b]), Duration::from_secs(2)).unwrap();
    assert_eq!(manager.snapshot().unwrap(), [a]);
    manager
        .offer(Provider::Local, b, Duration::from_secs(5))
        .unwrap();
    assert_eq!(manager.snapshot().unwrap(), [a, b]);
}

#[path = "exchange.rs"]
mod exchange;

#[cfg(feature = "recovery")]
#[test]
fn archive_permit_is_scoped_and_offline_only() {
    let dir = tempdir().unwrap();
    let cat = catalog(&dir);
    let root = *blake3::hash(b"one").as_bytes();
    let grant = Catalog::sign_archive_permit(&key(), "demo", 1, root, 300).unwrap();
    let list = contacts(1, &["https://example.org"]);
    let old = package(&pointer(1, Some("one")), &list);
    cat.import(&old).unwrap();
    let view = cat.archive_view(&grant).unwrap();
    let mut rules = policy(&[]);
    rules.now = 299;
    assert_eq!(view.preserved_release(&rules).unwrap(), (root, 1, 300));
    assert!(matches!(view.inspect(&rules), Err(Error::Stale)));
    assert!(matches!(cat.inspect(&rules), Err(Error::Stale)));
    for (name, seq, hash) in [("other", 1, root), ("demo", 2, root), ("demo", 1, [0; 32])] {
        let bad = Catalog::sign_archive_permit(&key(), name, seq, hash, 300).unwrap();
        assert!(matches!(cat.archive_view(&bad), Err(Error::Stale)));
    }
    let wrong =
        Catalog::sign_archive_permit(&SigningKey::from_bytes(&[1; 32]), "demo", 1, root, 300)
            .unwrap();
    assert!(matches!(cat.archive_view(&wrong), Err(Error::Integrity)));
    assert!(matches!(
        cat.archive_view(&grant[..107]),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        Catalog::new(dir.path(), &issuer(), "private", "demo")
            .unwrap()
            .archive_view(&grant),
        Err(Error::Invalid)
    ));
    for (now, release, sources) in [(99, 1, 1), (300, 1, 1), (150, 2, 1), (150, 1, 2)] {
        let p = Policy {
            now,
            minimum_release: release,
            minimum_sources: sources,
            ..rules.clone()
        };
        assert!(matches!(view.preserved_release(&p), Err(Error::Stale)));
    }
    cat.import(&package(&pointer(2, Some("one")), &list))
        .unwrap();
    assert!(matches!(view.preserved_release(&rules), Err(Error::Stale)));
    assert!(matches!(cat.import(&old), Err(Error::Stale)));
    assert!(matches!(
        cat.import(&package(&pointer(3, None), "")),
        Err(Error::Withdrawn(3))
    ));
    assert!(matches!(
        view.preserved_release(&rules),
        Err(Error::Withdrawn(3))
    ));
}
