// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::Client;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [base, issuer, ns, name, path, destination, cache] = args.as_slice() else {
        return Err("fetch BASE ISSUER NAMESPACE NAME FILE DESTINATION CACHE".into());
    };
    let client = Client::new(base)?.with_cache(cache);
    let (pointer, manifest) = client.release(issuer, ns, name, 0)?;
    let file = manifest
        .files
        .iter()
        .find(|f| f.path == *path)
        .ok_or("file missing")?;
    client
        .file(file)?
        .download(Path::new(destination), |_, _| true)?;
    println!("OK seq={} bytes={}", pointer.seq, file.size);
    Ok(())
}
