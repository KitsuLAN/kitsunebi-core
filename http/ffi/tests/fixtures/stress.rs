// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::{self, Step, TreeBuilder};
use std::{fs, path::PathBuf};

fn main() -> std::io::Result<()> {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect("fixture directory"));
    fs::create_dir(&dir)?;
    let data: Vec<_> = (0..(2 * 1024 * 1024 + 731))
        .map(|i| (i % 251) as u8)
        .collect();
    let mut builder = TreeBuilder::new();
    let mut tree = builder.update(&data);
    let (root, tail) = builder.finish();
    tree.extend(tail);
    // A real two-group response and its independently verifiable suffix.
    let size = data.len() as u64;
    for start in [0, 16384] {
        let mut body = size.to_le_bytes().to_vec();
        for step in tree::plan(size, start, 32768).2 {
            match step {
                Step::Parent(at) => body.extend_from_slice(&tree[at as usize..at as usize + 64]),
                Step::Leaf(at, n) => body.extend_from_slice(&data[at as usize..at as usize + n]),
            }
        }
        fs::write(dir.join(format!("verified-{start}")), body)?;
    }
    fs::write(dir.join("data"), data)?;
    fs::write(dir.join("tree"), tree)?;
    println!("{}", blake3::Hash::from(root));
    Ok(())
}
