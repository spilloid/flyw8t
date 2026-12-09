//! Stable installation identifiers shared by Windows Setup and deployment tooling.

use ring::digest::{digest, SHA256};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error)]
#[error("expected an HTTPS console URL with a hostname and no credentials, query, or fragment")]
pub struct ConsoleUrlError;

/// The first 128 bits of SHA-256 over the canonical ASCII hostname, as lowercase hex.
pub fn console_id(server_url: &str) -> Result<String, ConsoleUrlError> {
    let url = canonical_url(server_url)?;
    let hostname = url.host_str().ok_or(ConsoleUrlError)?;
    let hash = digest(&SHA256, hostname.as_bytes());
    Ok(hex::encode(&hash.as_ref()[..16]))
}

/// A hostname identifies the installed instance. Setup also compares the full
/// target before reusing enrollment, including any non-default port and base path.
pub fn same_console(first: &str, second: &str) -> Result<bool, ConsoleUrlError> {
    let first = canonical_url(first)?;
    let second = canonical_url(second)?;
    Ok(first.as_str().trim_end_matches('/') == second.as_str().trim_end_matches('/'))
}

fn canonical_url(server_url: &str) -> Result<Url, ConsoleUrlError> {
    let raw = server_url.trim();
    if !raw.contains("://") || raw.contains('\\') {
        return Err(ConsoleUrlError);
    }
    let mut url = Url::parse(raw).map_err(|_| ConsoleUrlError)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConsoleUrlError);
    }
    if let Some(hostname) = url.host_str().and_then(|host| host.strip_suffix('.')) {
        let hostname = hostname.to_owned();
        if hostname.ends_with('.') {
            return Err(ConsoleUrlError);
        }
        url.set_host(Some(&hostname)).map_err(|_| ConsoleUrlError)?;
    }
    let host = url.host().ok_or(ConsoleUrlError)?;
    let loopback = match host {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(ConsoleUrlError);
    }
    Ok(url)
}
