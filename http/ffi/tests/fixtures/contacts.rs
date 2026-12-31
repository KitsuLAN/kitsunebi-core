// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic local test issuer. Never use these bytes outside the fixture.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
fn main() {
    let base = std::env::args().nth(1).unwrap();
    assert!(base.starts_with("http://127.0.0.1:"));
    let key = SigningKey::from_bytes(&[56; 32]);
    let issuer = format!(
        "kitsulan:{}",
        blake3::Hash::from(key.verifying_key().to_bytes())
    );
    let sign = |typ: &str, v: Value| {
        let message = format!(
            "{}.{}",
            B64.encode(json!({"alg":"EdDSA","typ":typ}).to_string()),
            B64.encode(v.to_string())
        );
        format!(
            "{message}.{}",
            B64.encode(key.sign(message.as_bytes()).to_bytes())
        )
    };
    let sample: Value = serde_json::from_str(include_str!("../../../tests/release.json")).unwrap();
    let root = blake3::hash(sample["manifest"].as_str().unwrap().as_bytes()).to_string();
    let pointer = sign(
        "kitsunebi-release",
        json!({"iss":issuer,"namespace":"public","name":"demo","seq":7,"iat":90,"withdrawn":false,"manifest":root}),
    );
    let sources = sign(
        "kitsunebi-sources",
        json!({"iss":issuer,"namespace":"public","seq":3,"iat":100,"sources":[base]}),
    );
    // Optional offline fixture with a pinned original and all four KNE1 lanes.
    if let Some(dir) = std::env::args_os().nth(2) {
        use std::{fs, path::PathBuf};
        let dir = PathBuf::from(dir);
        let files = ["0.kne1", "1.kne1", "2.kne1", "3.kne1", "original"].map(|path| {
            let bytes = fs::read(dir.join(path)).unwrap();
            json!({"size":bytes.len(),"path":path,"blake3":blake3::hash(&bytes).to_string()})
        });
        let manifest =
            json!({"name":"demo","version":"1","format":"kitsunebi-release/1","files":files})
                .to_string();
        let root = blake3::hash(manifest.as_bytes()).to_string();
        let pointer = sign(
            "kitsunebi-release",
            json!({"iss":issuer,"namespace":"public","name":"demo","seq":7,"iat":90,"withdrawn":false,"manifest":root}),
        );
        fs::create_dir(dir.join("objects")).unwrap();
        fs::write(dir.join("objects").join(root), manifest).unwrap();
        fs::write(dir.join("issuer"), issuer).unwrap();
        fs::write(
            dir.join("contacts"),
            json!({"format":"kitsunebi-contacts/1","pointer":pointer,"sources":sources})
                .to_string(),
        )
        .unwrap();
        return;
    }
    println!(
        "{}",
        json!({"issuer":issuer,"pointer":pointer,"sources":sources})
    );
}
