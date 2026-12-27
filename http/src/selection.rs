// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Client, Error, Result, Session};
use std::collections::{HashMap, HashSet};
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Component {
    pub root: [u8; 32],
    pub required: u32,
}
#[repr(C)]
#[derive(Default, Debug)]
pub struct SetPlan {
    pub bytes: u64,
    pub delta: u64,
    pub required_bytes: u64,
    pub required_delta: u64,
    pub objects: u64,
    pub missing: u64,
    pub playable: u32,
    pub complete: u32,
}
impl Client {
    /// One pinned root. Its files are mandatory. Direct includes are selectable leaves.
    pub fn plan_set(
        &self,
        snapshot: [u8; 32],
        build: &str,
        selected: &[Component],
        have: &[[u8; 32]],
    ) -> Result<SetPlan> {
        let top = self.manifest(snapshot)?;
        if top.version != build {
            return Err(Error::Stale);
        }
        let mut allowed: HashSet<_> = top.includes.iter().copied().collect();
        if allowed.len() != top.includes.len() {
            return Err(Error::Integrity);
        }
        let mut paths = HashMap::new();
        let mut objects = HashMap::new();
        let mut add = |files: Vec<kitsunebi_core::release::File>, required: bool| -> Result<()> {
            for f in files {
                if paths
                    .insert(f.path, f.blake3)
                    .is_some_and(|old| old != f.blake3)
                {
                    return Err(Error::Integrity);
                }
                if paths.len() > kitsunebi_core::release::MAX_FILES {
                    return Err(Error::Limit);
                }
                let (size, must) = objects.entry(f.blake3).or_insert((f.size, false));
                if *size != f.size {
                    return Err(Error::Integrity);
                }
                *must |= required;
            }
            Ok(())
        };
        add(top.files, true)?;
        for c in selected {
            if !allowed.remove(&c.root) || c.required > 1 {
                return Err(Error::Invalid);
            }
            let part = self.manifest(c.root)?;
            if !part.includes.is_empty() {
                return Err(Error::Invalid);
            }
            add(part.files, c.required == 1)?;
        }
        let have: HashSet<_> = have.iter().collect();
        let mut p = SetPlan {
            objects: objects.len() as u64,
            playable: 1,
            complete: 1,
            ..Default::default()
        };
        for (root, (size, must)) in objects {
            p.bytes = p.bytes.checked_add(size).ok_or(Error::Limit)?;
            if must {
                p.required_bytes += size;
            }
            if !have.contains(&root) {
                p.delta += size;
                p.missing += 1;
                p.complete = 0;
                if must {
                    p.required_delta += size;
                    p.playable = 0;
                }
            }
        }
        Ok(p)
    }
}
impl Session {
    pub fn read_item(
        &self,
        offset: u64,
        len: u64,
        expected: [u8; 32],
        passport: Option<&str>,
    ) -> Result<Vec<u8>> {
        let bytes = self.read(
            offset..offset.checked_add(len).ok_or(Error::Invalid)?,
            passport,
        )?;
        if blake3::hash(&bytes).as_bytes() != &expected {
            return Err(Error::Integrity);
        }
        Ok(bytes)
    }
}
