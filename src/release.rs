// SPDX-License-Identifier: AGPL-3.0-or-later
//! Релиз публичного неймспейса (Р307 KitsuLAN): манифест и подписанный указатель.
//!
//! - **Манифест** — обычный файл в публичном неймспейсе, JSON формата [`MANIFEST_FORMAT`]: название,
//!   версия, заметки, файлы (путь, BLAKE3, размер) и манифесты, которые он включает (сборка из других
//!   релизов). Адрес манифеста — BLAKE3 его байтов: он не меняется и проверяется, как любой файл.
//!   Хотфикс — новый манифест, где сменился хеш одного файла: докачивается только он.
//! - **Указатель** — единственное изменяемое: «последний манифест такого-то названия в неймспейсе»,
//!   с номером. JWS с подписью Ed25519 (`alg: EdDSA`, `typ:` [`POINTER_TYPE`]): издатель
//!   `kitsulan:<hex>` сам содержит открытый ключ, поэтому указатель проверяет кто угодно и без
//!   сервера, а из нескольких верных берут больший номер. Отозванный релиз — указатель без манифеста.
//!   Доверять ли издателю, решает проверяющий: издатель приходит в ссылке на релиз.
//!
//! - **Источники** (Р307, В3) — подписанный издателем список адресов, откуда ещё можно взять
//!   публичное неймспейса: узел инстанса и зеркала (`typ:` [`SOURCES_TYPE`]). Меняется без перевыпуска
//!   релизов; из нескольких верных берут больший номер.
//!
//! Подписывает ядро KitsuLAN (Elixir), проверяют узел Kitsunebi и клиенты; совпадение форматов
//! держат общие векторы (`docs/contracts/` в KitsuLAN).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

/// Формат манифеста.
pub const MANIFEST_FORMAT: &str = "kitsunebi-release/1";
/// `typ` заголовка указателя: подпись указателя не спутать с паспортом (`typ: JWT`).
pub const POINTER_TYPE: &str = "kitsunebi-release";
/// `typ` заголовка списка источников неймспейса.
pub const SOURCES_TYPE: &str = "kitsunebi-sources";
/// Сколько источников в списке.
pub const MAX_SOURCES: usize = 16;
/// Длина адреса источника.
pub const MAX_SOURCE_URL: usize = 512;

/// Сколько файлов в манифесте: игровой клиент — десятки тысяч.
pub const MAX_FILES: usize = 200_000;
/// Длина пути файла в байтах.
pub const MAX_PATH: usize = 1024;
/// Длина названия релиза в символах.
pub const MAX_NAME: usize = 64;
/// Длина версии в символах.
pub const MAX_VERSION: usize = 64;
/// Заметки к релизу в байтах.
pub const MAX_NOTES: usize = 16 * 1024;
/// Сколько манифестов включает сборка.
pub const MAX_INCLUDES: usize = 256;

/// Файл релиза.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Путь внутри релиза: части через `/`, без `.`, `..` и пустых частей.
    pub path: String,
    pub blake3: [u8; 32],
    pub size: u64,
}

/// Разобранный и проверенный манифест.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub notes: String,
    pub files: Vec<File>,
    /// Адреса включённых манифестов.
    pub includes: Vec<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    format: String,
    name: String,
    version: String,
    #[serde(default)]
    notes: String,
    files: Vec<RawFile>,
    #[serde(default)]
    includes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    path: String,
    blake3: String,
    size: u64,
}

impl Manifest {
    /// Разобрать и проверить манифест: формат, пределы, пути (никуда за пределы релиза) и что пути не
    /// повторяются.
    pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
        let raw: RawManifest =
            serde_json::from_slice(bytes).map_err(|e| format!("манифест — не JSON релиза: {e}"))?;
        if raw.format != MANIFEST_FORMAT {
            return Err(format!(
                "формат манифеста {:?}, ждём {MANIFEST_FORMAT}",
                raw.format
            ));
        }
        check_name(&raw.name)?;
        check_text("версия", &raw.version, MAX_VERSION)?;
        if raw.notes.len() > MAX_NOTES {
            return Err(format!("заметки длиннее {MAX_NOTES} байт"));
        }
        if raw.files.len() > MAX_FILES {
            return Err(format!("файлов больше {MAX_FILES}"));
        }
        if raw.includes.len() > MAX_INCLUDES {
            return Err(format!("включённых манифестов больше {MAX_INCLUDES}"));
        }
        let mut files = Vec::with_capacity(raw.files.len());
        for file in raw.files {
            check_path(&file.path)?;
            files.push(File {
                blake3: hash(&file.blake3)
                    .ok_or_else(|| format!("{}: не адрес BLAKE3", file.path))?,
                path: file.path,
                size: file.size,
            });
        }
        let mut paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        paths.sort_unstable();
        if let Some(pair) = paths.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(format!("путь {} повторяется", pair[0]));
        }
        let includes = raw
            .includes
            .iter()
            .map(|hex| hash(hex).ok_or_else(|| format!("включённый манифест {hex:?} — не адрес")))
            .collect::<Result<_, _>>()?;
        Ok(Manifest {
            name: raw.name,
            version: raw.version,
            notes: raw.notes,
            files,
            includes,
        })
    }
}

/// Проверенный указатель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    /// `kitsulan:<hex открытого ключа>`.
    pub issuer: String,
    pub namespace: String,
    pub name: String,
    /// Номер: у следующего указателя того же названия — больше.
    pub seq: u64,
    /// Адрес манифеста; `None` — релиз отозван.
    pub manifest: Option<[u8; 32]>,
    /// Когда подписан, секунды Unix.
    pub issued_at: i64,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    namespace: String,
    name: String,
    seq: u64,
    manifest: Option<String>,
    withdrawn: bool,
    iat: i64,
}

impl Pointer {
    /// Проверить подпись указателя ключом из его `iss` и разобрать его. Доверие издателю — на
    /// вызывающем: сравнить [`Pointer::issuer`] с ожидаемым.
    pub fn verify(token: &str) -> Result<Pointer, String> {
        let claims: Claims = signed(token, POINTER_TYPE)?;
        check_name(&claims.name)?;
        if claims.namespace.is_empty() || claims.seq == 0 {
            return Err("у указателя нет неймспейса или номера".into());
        }
        let manifest = match (&claims.manifest, claims.withdrawn) {
            (Some(hex), false) => Some(hash(hex).ok_or("манифест указателя — не адрес")?),
            (None, true) => None,
            _ => {
                return Err(
                    "указатель: манифест есть тогда и только тогда, когда релиз не отозван".into(),
                );
            }
        };
        Ok(Pointer {
            issuer: claims.iss,
            namespace: claims.namespace,
            name: claims.name,
            seq: claims.seq,
            manifest,
            issued_at: claims.iat,
        })
    }
}

/// Проверенный список источников неймспейса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    pub issuer: String,
    pub namespace: String,
    /// Адреса API узлов без `/` в конце: к ним добавляют `/v1/public/…`.
    pub sources: Vec<String>,
    pub seq: u64,
    pub issued_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesClaims {
    iss: String,
    namespace: String,
    sources: Vec<String>,
    seq: u64,
    iat: i64,
}

impl Sources {
    /// Проверить подпись списка ключом из его `iss` и адреса в нём. Доверие издателю — на вызывающем.
    pub fn verify(token: &str) -> Result<Sources, String> {
        let claims: SourcesClaims = signed(token, SOURCES_TYPE)?;
        if claims.namespace.is_empty() || claims.seq == 0 {
            return Err("у списка источников нет неймспейса или номера".into());
        }
        if claims.sources.len() > MAX_SOURCES {
            return Err(format!("источников больше {MAX_SOURCES}"));
        }
        for source in &claims.sources {
            check_source(source)?;
        }
        Ok(Sources {
            issuer: claims.iss,
            namespace: claims.namespace,
            sources: claims.sources,
            seq: claims.seq,
            issued_at: claims.iat,
        })
    }
}

/// Адрес источника: `http://` или `https://` и хост, без запроса, фрагмента, пробелов, управляющих
/// символов и `/` в конце — к нему добавляют пути API.
fn check_source(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    let ok = url.len() <= MAX_SOURCE_URL
        && rest.is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        && !url.ends_with('/')
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#');
    if ok {
        Ok(())
    } else {
        Err(format!("источник {url:?} — не адрес узла"))
    }
}

/// JWS `typ` доверенного по `iss` формата: заголовок, подпись ключом из `iss`, затем поля целиком.
fn signed<T: for<'de> Deserialize<'de>>(token: &str, typ: &str) -> Result<T, String> {
    #[derive(Deserialize)]
    struct Issuer {
        iss: String,
    }
    let mut parts = token.split('.');
    let (Some(header64), Some(claims64), Some(signature64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("{typ}: не JWS из трёх частей"));
    };
    let header: Header = json(header64)?;
    if header.alg != "EdDSA" || header.typ != typ {
        return Err(format!(
            "заголовок {}/{}, ждём EdDSA/{typ}",
            header.alg, header.typ
        ));
    }
    let issuer: Issuer = json(claims64)?;
    let key = issuer_key(&issuer.iss)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature64)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .ok_or_else(|| format!("{typ}: подпись — не Ed25519"))?;
    let signed = &token[..header64.len() + 1 + claims64.len()];
    key.verify_strict(signed.as_bytes(), &signature)
        .map_err(|_| format!("{typ}: подпись не сходится с ключом издателя"))?;
    json(claims64)
}

fn json<T: for<'de> Deserialize<'de>>(part: &str) -> Result<T, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| "часть указателя — не base64url")?;
    serde_json::from_slice(&bytes).map_err(|e| format!("часть указателя — не тот JSON: {e}"))
}

fn issuer_key(issuer: &str) -> Result<VerifyingKey, String> {
    issuer
        .strip_prefix("kitsulan:")
        .and_then(hash)
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| format!("издатель {issuer:?} — не kitsulan:<ключ Ed25519>"))
}

/// Название: непустое, до [`MAX_NAME`] символов, без `/` и управляющих символов, без пробелов по
/// краям — оно стоит в адресе страницы релиза.
fn check_name(name: &str) -> Result<(), String> {
    check_text("название", name, MAX_NAME)?;
    if name.contains('/') {
        return Err("в названии релиза — «/»".into());
    }
    Ok(())
}

fn check_text(what: &str, text: &str, max: usize) -> Result<(), String> {
    if text.is_empty() || text.chars().count() > max {
        return Err(format!("{what}: от 1 до {max} символов"));
    }
    if text.trim() != text || text.chars().any(char::is_control) {
        return Err(format!("{what}: пробелы по краям или управляющие символы"));
    }
    Ok(())
}

/// Путь файла не выводит за пределы релиза ни на одной системе: части через `/`, без пустых, `.` и
/// `..`, без `\`, `:` (диск Windows, потоки NTFS) и управляющих символов.
fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_PATH {
        return Err(format!("путь {path:?}: от 1 до {MAX_PATH} байт"));
    }
    let bad = path.split('/').any(|part| {
        part.is_empty()
            || part == "."
            || part == ".."
            || part
                .chars()
                .any(|c| c == '\\' || c == ':' || c.is_control())
    });
    if bad {
        return Err(format!("путь {path:?} выходит за релиз или не переносим"));
    }
    Ok(())
}

/// Адрес BLAKE3 из 64 строчных шестнадцатеричных знаков.
fn hash(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sign(key: &SigningKey, header: &str, claims: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    fn issuer(key: &SigningKey) -> String {
        format!("kitsulan:{}", hex(key.verifying_key().as_bytes()))
    }

    const HEADER: &str = r#"{"alg":"EdDSA","typ":"kitsunebi-release"}"#;

    #[test]
    fn a_pointer_is_checked_by_the_key_in_its_issuer() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let manifest = blake3::hash(b"manifest");
        let claims = format!(
            r#"{{"iss":"{}","namespace":"kitsulan:public:1","name":"Сборка WoW","seq":3,"manifest":"{}","withdrawn":false,"iat":1796083200}}"#,
            issuer(&key),
            manifest.to_hex()
        );
        let token = sign(&key, HEADER, &claims);
        let pointer = Pointer::verify(&token).unwrap();
        assert_eq!(pointer.issuer, issuer(&key));
        assert_eq!(pointer.name, "Сборка WoW");
        assert_eq!(pointer.seq, 3);
        assert_eq!(pointer.manifest, Some(*manifest.as_bytes()));

        // Чужой ключ под тем же издателем, подменённое поле, паспорт вместо указателя — нет.
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(Pointer::verify(&sign(&other, HEADER, &claims)).is_err());
        let forged = claims.replace(r#""seq":3"#, r#""seq":4"#);
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(&forged),
            parts[2]
        );
        assert!(Pointer::verify(&tampered).is_err());
        assert!(Pointer::verify(&sign(&key, r#"{"alg":"EdDSA","typ":"JWT"}"#, &claims)).is_err());
    }

    #[test]
    fn a_withdrawn_release_has_no_manifest_and_only_then() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let claims = |manifest: &str, withdrawn: bool| {
            format!(
                r#"{{"iss":"{}","namespace":"kitsulan:public:1","name":"mods","seq":5,"manifest":{manifest},"withdrawn":{withdrawn},"iat":1}}"#,
                issuer(&key)
            )
        };
        let address = format!("\"{}\"", blake3::hash(b"m").to_hex());
        assert_eq!(
            Pointer::verify(&sign(&key, HEADER, &claims("null", true)))
                .unwrap()
                .manifest,
            None
        );
        assert!(Pointer::verify(&sign(&key, HEADER, &claims(&address, true))).is_err());
        assert!(Pointer::verify(&sign(&key, HEADER, &claims("null", false))).is_err());
    }

    /// Общий вектор (`docs/contracts/kitsunebi_release.md` в KitsuLAN): ключ из 32 байтов 7, поля в
    /// порядке, в каком их пишет ядро (Jason: по возрастанию ключа). Подпись Ed25519 детерминирована —
    /// ядро обязано получить ту же строку.
    pub(crate) const VECTOR_CLAIMS: &str = r#"{"iat":1796083200,"iss":"kitsulan:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c","manifest":"5a8be2ec56f9f24c7c1a4cd55a5a8e3a8a1c3a2be1e53e1bd3a0b6dbe7e58c22","name":"Сборка WoW","namespace":"kitsulan:public:1","seq":3,"withdrawn":false}"#;

    pub(crate) const VECTOR_TOKEN: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImtpdHN1bmViaS1yZWxlYXNlIn0.eyJpYXQiOjE3OTYwODMyMDAsImlzcyI6ImtpdHN1bGFuOmVhNGE2YzYzZTI5YzUyMGFiZWY1NTA3YjEzMmVjNWY5OTU0Nzc2YWViZWJlN2I5MjQyMWVlYTY5MTQ0NmQyMmMiLCJtYW5pZmVzdCI6IjVhOGJlMmVjNTZmOWYyNGM3YzFhNGNkNTVhNWE4ZTNhOGExYzNhMmJlMWU1M2UxYmQzYTBiNmRiZTdlNThjMjIiLCJuYW1lIjoi0KHQsdC-0YDQutCwIFdvVyIsIm5hbWVzcGFjZSI6ImtpdHN1bGFuOnB1YmxpYzoxIiwic2VxIjozLCJ3aXRoZHJhd24iOmZhbHNlfQ.eo8wXDXQj__LRJq3JlILHAOLwbDOl10T2x7sh5CRt9OYjtKbi03-G-w-uQg7Qwdi5GjA25n3zSrEVcpTwFxHAg";

    #[test]
    fn the_shared_vector_is_signed_and_read_the_same_way() {
        let key = SigningKey::from_bytes(&[7; 32]);
        assert_eq!(sign(&key, HEADER, VECTOR_CLAIMS), VECTOR_TOKEN);
        let pointer = Pointer::verify(VECTOR_TOKEN).unwrap();
        assert_eq!(pointer.issuer, issuer(&key));
        assert_eq!(
            (pointer.namespace.as_str(), pointer.name.as_str()),
            ("kitsulan:public:1", "Сборка WoW")
        );
        assert_eq!((pointer.seq, pointer.issued_at), (3, 1_796_083_200));
        assert_eq!(
            pointer.manifest.map(|m| hex(&m)).as_deref(),
            Some("5a8be2ec56f9f24c7c1a4cd55a5a8e3a8a1c3a2be1e53e1bd3a0b6dbe7e58c22")
        );
    }

    pub(crate) const SOURCES_CLAIMS: &str = r#"{"iat":1796083200,"iss":"kitsulan:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c","namespace":"kitsulan:public:1","seq":2,"sources":["https://chat.example/files","https://mirror.example"]}"#;

    pub(crate) const SOURCES_TOKEN: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImtpdHN1bmViaS1zb3VyY2VzIn0.eyJpYXQiOjE3OTYwODMyMDAsImlzcyI6ImtpdHN1bGFuOmVhNGE2YzYzZTI5YzUyMGFiZWY1NTA3YjEzMmVjNWY5OTU0Nzc2YWViZWJlN2I5MjQyMWVlYTY5MTQ0NmQyMmMiLCJuYW1lc3BhY2UiOiJraXRzdWxhbjpwdWJsaWM6MSIsInNlcSI6Miwic291cmNlcyI6WyJodHRwczovL2NoYXQuZXhhbXBsZS9maWxlcyIsImh0dHBzOi8vbWlycm9yLmV4YW1wbGUiXX0.OB37PKng5KgQPv4fOHG1HGV8M5DcJiOXBQpTYU3auQXzbZJDMGPfpxgCf5EO_IkElRc61a3QSu-kQPv1x5XKBw";
    const SOURCES_HEADER: &str = r#"{"alg":"EdDSA","typ":"kitsunebi-sources"}"#;

    #[test]
    fn the_sources_vector_is_signed_and_read_the_same_way() {
        let key = SigningKey::from_bytes(&[7; 32]);
        assert_eq!(sign(&key, SOURCES_HEADER, SOURCES_CLAIMS), SOURCES_TOKEN);
        let sources = Sources::verify(SOURCES_TOKEN).unwrap();
        assert_eq!(sources.issuer, issuer(&key));
        assert_eq!(
            (sources.namespace.as_str(), sources.seq),
            ("kitsulan:public:1", 2)
        );
        assert_eq!(
            sources.sources,
            ["https://chat.example/files", "https://mirror.example"]
        );
        // Указатель не выдать за список источников и наоборот.
        assert!(Sources::verify(VECTOR_TOKEN).is_err());
        assert!(Pointer::verify(SOURCES_TOKEN).is_err());
    }

    #[test]
    fn a_source_is_the_address_of_a_node() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let claims = |source: &str| {
            format!(
                r#"{{"iss":"{}","namespace":"kitsulan:public:1","sources":["{source}"],"seq":1,"iat":1}}"#,
                issuer(&key)
            )
        };
        for good in [
            "https://mirror.example",
            "http://10.0.0.5:4200",
            "https://chat.example/files",
        ] {
            assert!(
                Sources::verify(&sign(&key, SOURCES_HEADER, &claims(good))).is_ok(),
                "{good}"
            );
        }
        for bad in [
            "ftp://x",
            "https://",
            "https:///x",
            "https://x/",
            "https://x?y",
            "https://x#y",
            "https://a b",
            "x",
        ] {
            assert!(
                Sources::verify(&sign(&key, SOURCES_HEADER, &claims(bad))).is_err(),
                "{bad}"
            );
        }
    }

    fn manifest(files: &str) -> String {
        format!(
            r#"{{"format":"kitsunebi-release/1","name":"Клиент 3.3.5","version":"1.2","notes":"хотфикс","files":[{files}],"includes":[]}}"#
        )
    }

    fn file(path: &str) -> String {
        format!(
            r#"{{"path":"{path}","blake3":"{}","size":5}}"#,
            blake3::hash(path.as_bytes()).to_hex()
        )
    }

    #[test]
    fn a_manifest_keeps_its_files_inside_the_release() {
        let good = manifest(&[file("Data/patch-ruRU.MPQ"), file("Wow.exe")].join(","));
        let parsed = Manifest::parse(good.as_bytes()).unwrap();
        assert_eq!(parsed.files.len(), 2);
        assert_eq!(parsed.files[0].path, "Data/patch-ruRU.MPQ");
        assert_eq!(parsed.version, "1.2");

        for bad in [
            "../evil",
            "/etc/passwd",
            "a//b",
            "a/./b",
            "C:/x",
            "a\\\\b",
            "a/",
            "",
            "file:stream",
        ] {
            assert!(
                Manifest::parse(manifest(&file(bad)).as_bytes()).is_err(),
                "{bad}"
            );
        }
        let twice = manifest(&[file("a"), file("a")].join(","));
        assert!(
            Manifest::parse(twice.as_bytes())
                .unwrap_err()
                .contains("повторяется")
        );
        let other_format = good.replace("kitsunebi-release/1", "kitsunebi-release/2");
        assert!(Manifest::parse(other_format.as_bytes()).is_err());
        let unknown = good.replace(r#""notes""#, r#""extra":1,"notes""#);
        assert!(Manifest::parse(unknown.as_bytes()).is_err());
        let upper = good.replace(
            &blake3::hash(b"Wow.exe").to_hex().to_string(),
            &blake3::hash(b"Wow.exe").to_hex().to_uppercase(),
        );
        assert!(Manifest::parse(upper.as_bytes()).is_err());
    }
}
