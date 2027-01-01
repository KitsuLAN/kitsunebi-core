// SPDX-License-Identifier: AGPL-3.0-or-later
//! KAC2. The signed index commits to every file and ordered fixed-size blocks.
//! Object names derive only from checked hashes. Source paths are never used
//! in the object directory.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
const CHUNK: u64 = 4 << 20;
const LIMIT: usize = 100_000;
const PREFIX: &[u8] = b"kitsunebi/collection/KAC2\0";
const OBJECTS: &str = "objects";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    size: u64,
    blake3: String,
    blocks: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    signer: String,
    previous: Option<String>,
    metadata: Metadata,
    files: BTreeMap<String, Entry>,
}
pub(super) struct Snapshot {
    doc: Index,
    raw: Vec<u8>,
    objects: BTreeMap<String, u64>,
    dir: PathBuf,
}
struct Prior {
    id: String,
    paths: BTreeSet<String>,
    objects: BTreeMap<String, u64>,
    dir: PathBuf,
}

pub(super) fn incremental(dir: &Path) -> Result<bool> {
    let p = dir.join(CATALOG);
    if !fs::symlink_metadata(&p)?.is_file() {
        return Err("invalid catalog".into());
    }
    let mut magic = [0; 4];
    File::open(p)?.read_exact(&mut magic)?;
    Ok(&magic == b"KAC2")
}
impl Prior {
    fn load(dir: &Path, public: &str) -> Result<Self> {
        let (id, paths, objects) = if incremental(dir)? {
            let old = Snapshot::open(dir, public)?;
            (old.id(), old.doc.files.into_keys().collect(), old.objects)
        } else {
            let old = Collection::open(dir, public)?;
            (
                old.id(),
                old.pack.entries().iter().map(|e| e.name.clone()).collect(),
                BTreeMap::new(),
            )
        };
        Ok(Self {
            id,
            paths,
            objects,
            dir: dir.to_owned(),
        })
    }
}

fn valid(name: &str) -> bool {
    name.len() <= 4096
        && name.split('/').count() <= 64
        && name.split('/').all(|c| !matches!(c, "" | "." | ".."))
        && !name.contains([':', '\\'])
        && !name.chars().any(char::is_control)
}
fn walk(base: &Path, dir: &Path, names: &mut BTreeSet<String>, budget: &mut usize) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let name = path
            .strip_prefix(base)?
            .to_str()
            .ok_or("non-UTF8 path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        if !valid(&name) {
            return Err("invalid archive path".into());
        }
        let kind = item.file_type()?;
        if kind.is_dir() {
            walk(base, &path, names, budget)?
        } else if kind.is_file() {
            *budget = budget
                .checked_sub(name.len() + 100)
                .ok_or("catalog size limit")?;
            if names.len() >= LIMIT || !names.insert(name) {
                return Err("too many or duplicate files".into());
            }
        } else {
            return Err("symlinks and special files not supported".into());
        }
    }
    Ok(())
}

fn block(dir: &Path, h: &str, len: u64) -> Result<Vec<u8>> {
    let path = dir.join(OBJECTS).join(h);
    let attr = fs::symlink_metadata(&path)?;
    if !attr.is_file() || attr.len() != len || len > CHUNK {
        return Err("invalid object size".into());
    }
    let mut bytes = Vec::with_capacity(len as usize);
    File::open(path)?.take(len + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len || blake3::hash(&bytes).to_string() != h {
        return Err("corrupt archive object".into());
    }
    Ok(bytes)
}
fn prior_link(prev: Option<&Prior>, dir: &Path, h: &str, len: u64) -> bool {
    prev.is_some_and(|p| {
        p.objects.get(h) == Some(&len)
            && fs::hard_link(p.dir.join(OBJECTS).join(h), dir.join(OBJECTS).join(h)).is_ok()
    })
}
fn index_file(
    source: &Path,
    dir: &Path,
    prev: Option<&Prior>,
    seen: &mut BTreeSet<String>,
    linked: &mut u64,
    budget: &mut usize,
) -> Result<Entry> {
    let attr = fs::symlink_metadata(source)?;
    if !attr.is_file() {
        return Err("not a regular file".into());
    }
    let mut f = File::open(source)?;
    let mut hash = blake3::Hasher::new();
    let mut blocks = vec![];
    let mut left = attr.len();
    while left > 0 {
        *budget = budget.checked_sub(66).ok_or("catalog size limit")?;
        let n = left.min(CHUNK);
        let mut bytes = vec![0; n as usize];
        f.read_exact(&mut bytes)?;
        hash.update(&bytes);
        let h = blake3::hash(&bytes).to_string();
        if seen.insert(h.clone()) {
            if prior_link(prev, dir, &h, n) {
                *linked += n
            } else {
                write_new(&dir.join(OBJECTS).join(&h), &bytes)?
            }
        }
        blocks.push(h);
        left -= n;
    }
    if f.read(&mut [0])? != 0 {
        return Err("source changed".into());
    }
    Ok(Entry {
        size: attr.len(),
        blake3: hash.finalize().to_string(),
        blocks,
    })
}
fn msg(body: &[u8]) -> Vec<u8> {
    [PREFIX, body].concat()
}
pub(super) fn create(
    src: &Path,
    out: &Path,
    metadata: Metadata,
    key: &SigningKey,
    prev: Option<&str>,
) -> Result<()> {
    if !fs::symlink_metadata(src)?.is_dir() {
        return Err("invalid directory".into());
    }
    let signer = hex(key.verifying_key().as_bytes());
    let prev = prev
        .map(|p| Prior::load(Path::new(p), &signer))
        .transpose()?;
    let tmp = stage(out)?;
    let dir = tmp.path();
    fs::create_dir(dir.join(OBJECTS))?;
    let mut names = BTreeSet::new();
    let mut budget = MAX as usize;
    walk(src, src, &mut names, &mut budget)?;
    let mut seen = BTreeSet::new();
    let mut linked = 0;
    let mut files = BTreeMap::new();
    for name in names {
        let file = index_file(
            &src.join(&name),
            dir,
            prev.as_ref(),
            &mut seen,
            &mut linked,
            &mut budget,
        )?;
        files.insert(name, file);
    }
    let doc = Index {
        signer: signer.clone(),
        previous: prev.as_ref().map(|p| p.id.clone()),
        metadata,
        files,
    };
    let body = serde_json::to_vec(&doc)?;
    if body.len() + 68 > MAX as usize {
        return Err("catalog exceeds 4 MiB".into());
    }
    let sig = key.sign(&msg(&body));
    write_new(
        &dir.join(CATALOG),
        &[b"KAC2".as_slice(), &sig.to_bytes(), &body].concat(),
    )?;
    let checked = Snapshot::open(dir, &signer)?;
    if let Some(old) = prev {
        checked.check(&old)?
    }
    commit(tmp, out)?;
    checked.report(linked);
    Ok(())
}
impl Snapshot {
    fn signed(dir: &Path, public: &str) -> Result<Self> {
        let raw = limited(&dir.join(CATALOG))?;
        if raw.len() < 68 || &raw[..4] != b"KAC2" {
            return Err("invalid KAC2".into());
        }
        let key = VerifyingKey::from_bytes(&decode(public)?).map_err(|_| "invalid key")?;
        let sig = Signature::from_slice(&raw[4..68]).map_err(|_| "invalid signature")?;
        key.verify_strict(&msg(&raw[68..]), &sig)
            .map_err(|_| "signature verification failed")?;
        let doc: Index = serde_json::from_slice(&raw[68..])?;
        if doc.signer != public
            || serde_json::to_vec(&doc)? != raw[68..]
            || doc.metadata.title.trim().is_empty()
        {
            return Err("invalid index".into());
        }
        if let Some(h) = &doc.previous {
            decode(h)?;
        }
        for (path, meta) in &doc.metadata.files {
            if !doc.files.contains_key(path)
                || (meta.previous_path.is_some() && doc.previous.is_none())
            {
                return Err("invalid provenance".into());
            }
        }
        let mut objects = BTreeMap::new();
        for (path, file) in &doc.files {
            if !valid(path) || file.blocks.len() as u64 != file.size.div_ceil(CHUNK) {
                return Err("bad file entry".into());
            }
            decode(&file.blake3)?;
            let mut left = file.size;
            for hash in &file.blocks {
                decode(hash)?;
                let n = left.min(CHUNK);
                if objects.insert(hash.clone(), n).is_some_and(|v| v != n) {
                    return Err("conflicting sizes".into());
                }
                left -= n;
            }
        }
        Ok(Self {
            doc,
            raw,
            objects,
            dir: dir.into(),
        })
    }
    pub(super) fn open(dir: &Path, public: &str) -> Result<Self> {
        let c = Self::signed(dir, public)?;
        c.process(None)?;
        Ok(c)
    }
    fn process(&self, out: Option<&Path>) -> Result<()> {
        if !fs::symlink_metadata(self.dir.join(OBJECTS))?.is_dir() {
            return Err("invalid objects directory".into());
        }
        for (name, file) in &self.doc.files {
            let mut dest = if let Some(dir) = out {
                let p = dir.join(name);
                fs::create_dir_all(parent(&p))?;
                Some(File::create_new(p)?)
            } else {
                None
            };
            let mut hash = blake3::Hasher::new();
            let expected = self
                .doc
                .metadata
                .files
                .get(name)
                .and_then(|m| m.sha256.as_ref());
            let mut sha = Sha256::new();
            for h in &file.blocks {
                let bytes = block(&self.dir, h, self.objects[h])?;
                hash.update(&bytes);
                if expected.is_some() {
                    sha.update(&bytes)
                }
                if let Some(f) = &mut dest {
                    f.write_all(&bytes)?
                }
            }
            if hash.finalize().to_string() != file.blake3
                || expected.is_some_and(|s| *s != hex(&sha.finalize()))
            {
                return Err("file hash mismatch".into());
            }
            if let Some(f) = dest {
                f.sync_all()?
            }
        }
        Ok(())
    }
    fn check(&self, old: &Prior) -> Result<()> {
        if self.doc.previous.as_ref() != Some(&old.id)
            || self
                .doc
                .metadata
                .files
                .values()
                .filter_map(|m| m.previous_path.as_ref())
                .any(|p| !old.paths.contains(p))
        {
            return Err("wrong predecessor or path".into());
        }
        Ok(())
    }
    pub(super) fn verify(&self, prev: Option<&str>) -> Result<()> {
        if let Some(p) = prev {
            self.check(&Prior::load(Path::new(p), &self.doc.signer)?)?
        }
        self.report(0);
        Ok(())
    }
    pub(super) fn inspect(&self) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(&self.doc)?);
        Ok(())
    }
    pub(super) fn restore(dir: &Path, public: &str, dst: &Path) -> Result<()> {
        let c = Self::signed(dir, public)?;
        let tmp = stage(dst)?;
        c.process(Some(tmp.path()))?;
        commit(tmp, dst)
    }
    fn id(&self) -> String {
        blake3::hash(&self.raw).to_string()
    }
    fn manifest(&self) -> Vec<u8> {
        let mut files = vec![json!({"path":CATALOG,"blake3":self.id(),"size":self.raw.len()})];
        files.extend(
            self.objects
                .iter()
                .map(|(h, n)| json!({"path":format!("{OBJECTS}/{h}"),"blake3":h,"size":n})),
        );
        serde_json::to_vec(&json!({"format":"kitsunebi-release/1","name":"kn-archive-2","version":self.id(),"files":files})).expect("manifest")
    }
    fn report(&self, linked: u64) {
        println!(
            "{}",
            json!({"catalog":self.id(),"manifest":blake3::hash(&self.manifest()).to_string(),"files":self.doc.files.len(),"objects":self.objects.len(),"unique_bytes":self.objects.values().sum::<u64>(),"linked_bytes":linked,"previous":self.doc.previous,"signer":self.doc.signer})
        )
    }
    pub(super) fn upload(
        &self,
        client: &Client,
        ns: &str,
        write: &str,
        read: Option<&str>,
    ) -> Result<(Vec<u8>, u64, u64)> {
        let mut sent = 0;
        let mut skipped = 0;
        let mut queue = client.upload_queue(ns, write, 2097152, 10, 4)?;
        let entries = self.objects.iter().collect::<Vec<_>>();
        for batch in entries.chunks(4096) {
            let present = if let Some(token) = read {
                let hashes = batch
                    .iter()
                    .map(|(h, _)| decode(h))
                    .collect::<Result<Vec<_>>>()?;
                client.present_batch(ns, token, write, &hashes)?
            } else {
                vec![false; batch.len()]
            };
            for (&(h, &n), exists) in batch.iter().zip(present) {
                if exists {
                    skipped += n;
                    continue;
                }
                let bytes = block(&self.dir, h, n)?;
                if n <= 65536 {
                    queue.push(&bytes)?;
                } else {
                    client.upload(ns, write, &bytes)?;
                }
                sent += n;
            }
            for item in queue.flush() {
                let status = item.map_err(|e| e.to_string())?.status;
                if status != 201 {
                    return Err(kitsunebi_http::Error::Status(status).into());
                }
            }
        }
        client.upload(ns, write, &self.raw)?;
        Ok((self.manifest(), sent, skipped))
    }
}

pub(super) fn fetch(
    dir: &Path,
    public: &str,
    client: &Client,
    access: Access<'_>,
    root: [u8; 32],
    manifest: &kitsunebi_core::release::Manifest,
    previous: Option<&str>,
) -> Result<Snapshot> {
    let catalog = manifest.files.first().ok_or("missing catalog")?;
    if catalog.path != CATALOG || catalog.size > MAX {
        return Err("invalid catalog size or path".into());
    }
    client
        .blob(catalog.blake3, catalog.size, access)?
        .download(&dir.join(CATALOG), |_, _| true)?;
    let c = Snapshot::signed(dir, public)?;
    if *blake3::hash(&c.manifest()).as_bytes() != root {
        return Err("unexpected snapshot".into());
    }
    let prev = previous
        .map(|p| Prior::load(Path::new(p), public))
        .transpose()?;
    if let Some(old) = prev.as_ref() {
        c.check(old)?
    }
    fs::create_dir(dir.join(OBJECTS))?;
    for (h, &n) in &c.objects {
        if !prior_link(prev.as_ref(), dir, h, n) {
            client
                .blob(decode(h)?, n, access)?
                .download(&dir.join(OBJECTS).join(h), |_, _| true)?;
        }
    }
    c.process(None)?;
    Ok(c)
}
