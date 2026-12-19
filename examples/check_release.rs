// SPDX-License-Identifier: AGPL-3.0-or-later
//! Проверка публичной части примера v1. Файл передаётся явно, без зависимости
//! сборки от репозитория узла. Ожидаемый издатель приходит отдельно от пакета.
use kitsunebi_core::release::{Manifest, Pointer, Sources};
use serde::Deserialize;

#[derive(Deserialize)]
struct Bundle {
    pointer: String,
    sources: String,
    withdrawal: String,
    manifest: String,
    file: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or("нужен путь к JSON примера")?;
    let expected = args.next().ok_or("нужен ожидаемый издатель")?;
    verify(&std::fs::read(path)?, &expected)?;
    println!("OK: demo.txt, seq 1 -> 2");
    Ok(())
}

pub fn verify(input: &[u8], expected: &str) -> Result<(), Box<dyn std::error::Error>> {
    let sample: Bundle = serde_json::from_slice(input)?;
    let pointer = Pointer::verify(&sample.pointer)?;
    let sources = Sources::verify(&sample.sources)?;
    let withdrawal = Pointer::verify(&sample.withdrawal)?;
    for p in [&pointer, &withdrawal] {
        if p.issuer != expected || p.namespace != "pagucha:demo" || p.name != "demo" {
            return Err("неожиданный издатель или релиз".into());
        }
    }
    if sources.issuer != expected
        || sources.namespace != pointer.namespace
        || sources.seq != 1
        || sources.sources.len() != 1
    {
        return Err("неожиданный список источников".into());
    }
    if pointer.seq != 1 || withdrawal.seq != 2 || withdrawal.manifest.is_some() {
        return Err("неверная последовательность публикации и отзыва".into());
    }
    let bytes = sample.manifest.as_bytes();
    if pointer.manifest != Some(*blake3::hash(bytes).as_bytes()) {
        return Err("адрес манифеста не совпал".into());
    }
    let manifest = Manifest::parse(bytes)?;
    if manifest.name != pointer.name || manifest.version != "1" || !manifest.includes.is_empty() {
        return Err("неожиданный манифест".into());
    }
    let [file] = manifest.files.as_slice() else {
        return Err("ожидался один файл".into());
    };
    if file.path != "demo.txt"
        || file.size != sample.file.len() as u64
        || file.blake3 != *blake3::hash(sample.file.as_bytes()).as_bytes()
    {
        return Err("файл не соответствует манифесту".into());
    }
    Ok(())
}
