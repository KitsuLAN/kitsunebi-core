// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signed, offline-first catalogues over unmodified KNF1 packs.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use kitsunebi_http::{Access, Client, FilePack, Target};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PACK: &str = "originals.knf";
const CATALOG: &str = "catalog.kac";
const MAX: u64 = 4 << 20;
const MAX_PACK: u64 = (128 << 20) + 1_000_000 * 65536u64;
const DOMAIN: &[u8] = b"kitsunebi/collection/KAC1\0";
const HELP: &str = "kn-archive keygen SECRET
kn-archive create [--incremental] DIR OUT META.json SECRET [PREVIOUS]
kn-archive verify COLLECTION PUBLIC_HEX [PREVIOUS]
kn-archive inspect COLLECTION PUBLIC_HEX
kn-archive restore COLLECTION PUBLIC_HEX OUT
kn-archive publish COLLECTION PUBLIC_HEX BASE NS BRANCH EXPECTED OPERATION [--check]
kn-archive fetch OUT PUBLIC_HEX BASE NS BRANCH REVISION MANIFEST_HEX [PREVIOUS]
publish reads cas:upload and snapshot:write on separate stdin lines.
KAC2 --check additionally reads cas:download on a third line.
fetch reads snapshot:read on stdin. All output destinations must be new.";

#[derive(Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Provenance {
    original_name: Option<String>,
    created: Option<i64>,
    modified: Option<i64>,
    acquired: Option<i64>,
    author: Option<String>,
    source: Option<String>,
    license: Option<String>,
    comment: Option<String>,
    sha256: Option<String>,
    previous_path: Option<String>,
}
// A repeated JSON path must not silently overwrite an earlier attribution.
fn unique_files<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, Provenance>, D::Error> {
    struct Files;
    impl<'de> serde::de::Visitor<'de> for Files {
        type Value = BTreeMap<String, Provenance>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("unique original paths")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut entries: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut files = BTreeMap::new();
            while let Some((path, meta)) = entries.next_entry()? {
                if files.insert(path, meta).is_some() {
                    return Err(serde::de::Error::custom("duplicate provenance path"));
                }
            }
            Ok(files)
        }
    }
    d.deserialize_map(Files)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default, deserialize_with = "unique_files")]
    files: BTreeMap<String, Provenance>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    signer: String,
    pack: String,
    bytes: u64,
    previous: Option<String>,
    metadata: Metadata,
}
struct Collection {
    doc: Catalog,
    raw: Vec<u8>,
    pack: FilePack,
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode(s: &str) -> Result<[u8; 32]> {
    let bytes = *blake3::Hash::from_hex(s)?.as_bytes();
    if hex(&bytes) != s {
        return Err("expected 64 lowercase hex characters".into());
    }
    Ok(bytes)
}
fn limited(path: &Path) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("expected regular file".into());
    }
    let mut v = vec![];
    File::open(path)?.take(MAX + 1).read_to_end(&mut v)?;
    if v.len() as u64 > MAX {
        return Err("catalog exceeds 4 MiB".into());
    }
    Ok(v)
}
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::create_new(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}
fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|v| !v.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn stage(dst: &Path) -> Result<tempfile::TempDir> {
    if dst.try_exists()? {
        return Err("destination exists".into());
    }
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(builder.tempdir_in(parent(dst))?)
}

// No replacing an existing directory, even if a concurrent restore wins.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn commit(tmp: tempfile::TempDir, dst: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let a = CString::new(tmp.path().as_os_str().as_bytes())?;
    let b = CString::new(dst.as_os_str().as_bytes())?;
    // SAFETY: both C strings stay alive during this single no-replace rename.
    #[cfg(target_os = "macos")]
    let status = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let _ = tmp.keep();
    Ok(())
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn commit(tmp: tempfile::TempDir, dst: &Path) -> Result<()> {
    if dst.try_exists()? {
        return Err("destination exists".into());
    }
    fs::rename(tmp.path(), dst)?;
    let _ = tmp.keep();
    Ok(())
}

fn keygen(path: &Path) -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| "random source unavailable")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent(path))?;
    tmp.write_all(&*seed)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    println!(
        "{}",
        hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes())
    );
    Ok(())
}
fn secret(path: &Path) -> Result<SigningKey> {
    let attr = fs::symlink_metadata(path)?;
    if !attr.is_file() || attr.len() != 32 {
        return Err("expected a 32-byte signing seed".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if attr.mode() & 0o077 != 0 || attr.nlink() != 1 {
            return Err("secret must be private and have no hard links".into());
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    File::open(path)?.read_exact(&mut *seed)?;
    Ok(SigningKey::from_bytes(&seed))
}
fn message(json: &[u8]) -> Vec<u8> {
    [DOMAIN, json].concat()
}

impl Collection {
    fn signed(dir: &Path, public: &str) -> Result<(Catalog, Vec<u8>)> {
        let key = VerifyingKey::from_bytes(&decode(public)?).map_err(|_| "invalid public key")?;
        let raw = limited(&dir.join(CATALOG))?;
        if raw.len() < 68 || &raw[..4] != b"KAC1" {
            return Err("bad KAC1 header".into());
        }
        let body = &raw[68..];
        key.verify_strict(
            &message(body),
            &Signature::from_slice(&raw[4..68]).map_err(|_| "invalid signature")?,
        )
        .map_err(|_| "signature verification failed")?;
        let doc: Catalog = serde_json::from_slice(body)?;
        if doc.signer != public
            || serde_json::to_vec(&doc)? != body
            || doc.metadata.title.trim().is_empty()
        {
            return Err("invalid signed catalog".into());
        }
        if let Some(h) = &doc.previous {
            decode(h)?;
        }
        Ok((doc, raw))
    }
    fn open(dir: &Path, public: &str) -> Result<Self> {
        let (doc, raw) = Self::signed(dir, public)?;
        let p = dir.join(PACK);
        let attr = fs::symlink_metadata(&p)?;
        if !attr.is_file() || attr.len() != doc.bytes || doc.bytes > MAX_PACK {
            return Err("invalid pack size".into());
        }
        let mut pack = FilePack::open(&p, decode(&doc.pack)?)?;
        for (name, meta) in &doc.metadata.files {
            if pack
                .entries()
                .binary_search_by(|e| e.name.cmp(name))
                .is_err()
            {
                return Err("metadata for unknown path".into());
            }
            if meta.previous_path.is_some() && doc.previous.is_none() {
                return Err("previous_path requires predecessor".into());
            }
        }
        for i in 0..pack.entries().len() {
            let data = pack.read(i)?;
            if let Some(hash) = doc
                .metadata
                .files
                .get(&pack.entries()[i].name)
                .and_then(|m| m.sha256.as_ref())
            {
                if hex(&Sha256::digest(&data)) != *hash {
                    return Err("source SHA-256 mismatch".into());
                }
            }
        }
        Ok(Self { doc, raw, pack })
    }
    fn id(&self) -> String {
        blake3::hash(&self.raw).to_string()
    }
    fn check_previous(&self, old: &Self) -> Result<()> {
        if self.doc.previous != Some(old.id()) {
            return Err("wrong predecessor".into());
        }
        for path in self
            .doc
            .metadata
            .files
            .values()
            .filter_map(|m| m.previous_path.as_ref())
        {
            if old
                .pack
                .entries()
                .binary_search_by(|e| e.name.cmp(path))
                .is_err()
            {
                return Err("previous_path not found".into());
            }
        }
        Ok(())
    }
    fn manifest(&self) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"format":"kitsunebi-release/1","name":"kn-archive","version":self.id(),
 "files":[{"path":CATALOG,"blake3":self.id(),"size":self.raw.len()},
 {"path":PACK,"blake3":self.doc.pack,"size":self.doc.bytes}]}),
        )
        .expect("serializable manifest")
    }
    fn report(&self) {
        println!(
            "{}",
            json!({"catalog":self.id(),"manifest":blake3::hash(&self.manifest()).to_string(),"files":self.pack.entries().len(),"previous":self.doc.previous,"signer":self.doc.signer})
        )
    }
    fn restore(&mut self, out: &Path) -> Result<()> {
        let tmp = stage(out)?;
        for i in 0..self.pack.entries().len() {
            let name = &self.pack.entries()[i].name;
            let path = tmp.path().join(name);
            fs::create_dir_all(parent(&path))?;
            write_new(&path, &self.pack.read(i)?)?;
        }
        commit(tmp, out)
    }
}
fn create(
    dir: &Path,
    out: &Path,
    meta: &Path,
    key: &Path,
    previous: Option<&str>,
    blocks: bool,
) -> Result<()> {
    let base = dir.canonicalize()?;
    for p in [key, meta, parent(out)] {
        if p.canonicalize()?.starts_with(&base) {
            return Err("keep secret, metadata and output outside source".into());
        }
    }
    let key = secret(key)?;
    let metadata: Metadata = serde_json::from_slice(&limited(meta)?)?;
    if blocks {
        return archive::create(dir, out, metadata, &key, previous);
    }
    let signer = hex(key.verifying_key().as_bytes());
    let prev = previous
        .map(|p| Collection::open(Path::new(p), &signer))
        .transpose()?;
    let tmp = stage(out)?;
    let path = tmp.path().join(PACK);
    let pack = hex(&FilePack::create(dir, &path)?);
    let doc = Catalog {
        signer: signer.clone(),
        pack,
        bytes: path.metadata()?.len(),
        previous: prev.as_ref().map(Collection::id),
        metadata,
    };
    let body = serde_json::to_vec(&doc)?;
    if body.len() + 68 > MAX as usize {
        return Err("catalog exceeds 4 MiB".into());
    }
    let sig = key.sign(&message(&body));
    write_new(
        &tmp.path().join(CATALOG),
        &[b"KAC1".as_slice(), &sig.to_bytes(), &body].concat(),
    )?;
    let checked = Collection::open(tmp.path(), &signer)?;
    if let Some(old) = prev {
        checked.check_previous(&old)?
    }
    commit(tmp, out)?;
    checked.report();
    Ok(())
}
fn token() -> Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    io::stdin().read_line(&mut value)?;
    if value.trim().is_empty() {
        return Err("missing passport on stdin".into());
    }
    Ok(value)
}
fn fetch(
    dst: &Path,
    public: &str,
    client: Client,
    ns: &str,
    branch: &str,
    rev: u64,
    pin: ([u8; 32], Option<&str>),
) -> Result<()> {
    let tmp = stage(dst)?;
    let (root, previous) = pin;
    let passport = token()?;
    let pass = passport.trim();
    let snapshot = client.snapshot(ns, pass, branch, Some(rev))?;
    if snapshot.manifest != root {
        return Err("snapshot root mismatch".into());
    }
    let manifest = client.private_manifest(ns, pass, root)?;
    let access = Access::Private {
        issuer: public,
        owner: "kn-archive",
        namespace: ns,
        scope: branch,
        passport: pass,
    };
    if manifest.name == "kn-archive-2" {
        let c = archive::fetch(
            tmp.path(),
            public,
            &client,
            access,
            root,
            &manifest,
            previous,
        )?;
        commit(tmp, dst)?;
        return c.verify(None);
    }
    if previous.is_some() {
        return Err("local fetch reuse requires KAC2".into());
    }
    if manifest.name != "kn-archive" || !manifest.includes.is_empty() || manifest.files.len() != 2 {
        return Err("not an archive".into());
    }
    for (file, (name, limit)) in manifest
        .files
        .iter()
        .zip([(CATALOG, MAX), (PACK, MAX_PACK)])
    {
        if file.path != name || file.size > limit {
            return Err("unexpected file or size".into());
        }
        client
            .blob(file.blake3, file.size, access)?
            .download(&tmp.path().join(name), |_, _| true)?;
        if name == CATALOG {
            // Authenticate metadata before fetching the potentially large payload.
            let (catalog, _) = Collection::signed(tmp.path(), public)?;
            let pack = &manifest.files[1];
            if manifest.version != hex(&file.blake3)
                || catalog.bytes != pack.size
                || catalog.pack != hex(&pack.blake3)
            {
                return Err("signed index disagrees with snapshot".into());
            }
        }
    }
    let collection = Collection::open(tmp.path(), public)?;
    if *blake3::hash(&collection.manifest()).as_bytes() != root {
        return Err("manifest mismatch".into());
    }
    commit(tmp, dst)?;
    collection.report();
    Ok(())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["--help"] => println!("{HELP}"),
        ["keygen", path] => keygen(Path::new(path))?,
        ["create", args @ ..] => {
            let blocks = args.first() == Some(&"--incremental");
            let [dir, out, meta, key, tail @ ..] = &args[usize::from(blocks)..] else {
                return Err(HELP.into());
            };
            if tail.len() > 1 {
                return Err(HELP.into());
            }
            create(
                Path::new(dir),
                Path::new(out),
                Path::new(meta),
                Path::new(key),
                tail.first().copied(),
                blocks,
            )?
        }
        ["verify", dir, public, tail @ ..] if tail.len() <= 1 => {
            if incremental(Path::new(dir))? {
                return Snapshot::open(Path::new(dir), public)?.verify(tail.first().copied());
            }
            let c = Collection::open(Path::new(dir), public)?;
            if let Some(prev) = tail.first() {
                c.check_previous(&Collection::open(Path::new(prev), public)?)?
            }
            c.report();
        }
        ["inspect", dir, public] => {
            if incremental(Path::new(dir))? {
                return Snapshot::open(Path::new(dir), public)?.inspect();
            }
            let c = Collection::open(Path::new(dir), public)?;
            println!("{}", serde_json::to_string_pretty(&c.doc)?);
        }
        ["restore", dir, public, dst] => {
            if incremental(Path::new(dir))? {
                return Snapshot::restore(Path::new(dir), public, Path::new(dst));
            }
            Collection::open(Path::new(dir), public)?.restore(Path::new(dst))?
        }
        [
            "publish",
            dir,
            public,
            base,
            ns,
            branch,
            expected,
            op,
            options @ ..,
        ] if matches!(options, [] | ["--check"]) => {
            let client = shared::client(base)?;
            let expected = expected.parse()?;
            let (manifest, sent, skipped, write) = if incremental(Path::new(dir))? {
                let c = Snapshot::open(Path::new(dir), public)?;
                let upload = token()?;
                let write = token()?;
                let read = (!options.is_empty()).then(token).transpose()?;
                let (manifest, sent, skipped) =
                    c.upload(&client, ns, upload.trim(), read.as_ref().map(|t| t.trim()))?;
                let hash = client.upload(ns, upload.trim(), &manifest)?;
                (hash, sent, skipped, write)
            } else {
                if !options.is_empty() {
                    return Err("--check requires KAC2".into());
                }
                let mut c = Collection::open(Path::new(dir), public)?;
                let upload = token()?;
                let write = token()?;
                c.pack.upload(&client, ns, upload.trim())?;
                client.upload(ns, upload.trim(), &c.raw)?;
                (
                    client.upload(ns, upload.trim(), &c.manifest())?,
                    c.doc.bytes,
                    0,
                    write,
                )
            };
            let hash = manifest;
            let result = client.publish(
                ns,
                write.trim(),
                branch,
                expected,
                op,
                Target::Manifest(hash),
            )?;
            println!(
                "{}",
                json!({"revision":result.snapshot.revision,"manifest":hex(&hash),"replayed":result.replayed,"uploaded_bytes":sent,"present_bytes":skipped})
            );
        }
        ["fetch", dst, public, base, ns, branch, rev, root, tail @ ..] if tail.len() <= 1 => fetch(
            Path::new(dst),
            public,
            shared::client(base)?,
            ns,
            branch,
            rev.parse()?,
            (decode(root)?, tail.first().copied()),
        )?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        shared::report(e.as_ref());
        std::process::exit(1)
    }
}

mod archive;
mod shared;
use archive::{Snapshot, incremental};
