// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::Client;

pub fn client(base: &str) -> Result<Client, Box<dyn std::error::Error>> {
    if base.starts_with("https://") {
        if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
            return Client::new_with_ca_file(base, std::path::Path::new(&path)).map_err(|e| {
                format!("HTTPS client with SSL_CERT_FILE: {e} (expected readable PEM certificate bundle)").into()
            });
        }
    }
    Ok(Client::new(base)?)
}
pub fn report(err: &(dyn std::error::Error + 'static)) {
    eprintln!("{err}");
    if matches!(
        err.downcast_ref::<kitsunebi_http::Error>(),
        Some(kitsunebi_http::Error::Transport)
    ) {
        eprintln!(
            "Check connectivity and, for HTTPS, the server name and chain. Set SSL_CERT_FILE to a trusted PEM CA bundle for private servers."
        );
    }
}
