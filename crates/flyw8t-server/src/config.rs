//! Server configuration, read from the environment and validated at startup.

use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

pub use flyw8t_web::model::FamilyLink;

#[derive(Clone)]
pub struct Config {
    /// Service credential for the registry on a dedicated hosted instance.
    pub hosted_provisioning: Option<crate::hosted::ProvisioningCredential>,
    /// Optional OIDC identity provider; local break-glass sign-in stays available.
    pub oidc: Option<crate::oidc::OidcConfig>,
    /// Optional explicit metadata location for a hosted issuer shared by several applications.
    pub oidc_discovery_url: Option<String>,
    pub database_url: String,
    pub bind: SocketAddr,
    /// The URL technicians and agents use to reach this server.
    pub public_url: String,
    /// Visually identify an alpha deployment in the browser.
    pub is_alpha: bool,
    pub mobile_support: bool,
    /// HTTPS base URL of the operator-managed Guacamole gateway.
    pub guacamole_url: Option<String>,
    /// Native TLS (PEM chain, PEM key). Omit when a reverse proxy terminates TLS.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Dedicated to native desktop authorization. Never a TLS or update key.
    pub desktop_signer: Option<DesktopSigner>,
    pub bootstrap_admin: Option<(String, String)>,
    pub heartbeat_secs: u32,
    /// How often the sweeper resolves deadlines and retries queued work.
    pub sweep_interval: Duration,
    /// Extra time beyond a job's own limit before silence makes its outcome unknown.
    pub silence_grace: Duration,
    /// How long a job may wait for its device to connect before it expires unsent.
    pub delivery_window: Duration,
    /// How long an offer may go unacknowledged on one connection before it is offered again.
    pub redelivery_after: Duration,
    /// How long an attended-support invitation (code and link) stays valid.
    pub support_invite_ttl: Duration,
    /// WebRTC ICE servers for attended support, as a JSON array of RTCIceServer objects.
    /// Empty by default: LAN only, and no third party is contacted.
    pub ice_servers: String,
    /// Optional, startup-validated relay provider. Disabled by default.
    pub turn: crate::support::turn::TurnConfig,
    pub mobile_ice_servers: Option<String>,
    pub session_ttl: Duration,
    /// Every console user must set up a second factor before reaching the console.
    pub require_mfa: bool,
    /// The signed `flyw8t-helper.exe` offered to participants of control sessions. Without it,
    /// the server says remote control is not available.
    pub helper_path: Option<PathBuf>,
    /// Reverse proxies (Cloudflare Tunnel, nginx) whose forwarded client address is believed.
    /// Empty by default: the socket address is used and forwarding headers are ignored.
    pub trusted_proxies: Vec<crate::client_ip::Cidr>,
    /// The header a trusted proxy puts the client address in.
    pub client_ip_header: String,
    /// Encrypts secret custom-field values at rest (AES-256-GCM). 32 bytes, base64. Without it, secret fields can be
    /// defined but no secret value can be stored.
    pub field_key: Option<[u8; 32]>,
    /// Check script syntax on save with the languages' own parsers, when installed (ADR-0014). `FLYW8T_SCRIPT_CHECKS=off`
    /// turns it off; every revision then says it was not checked.
    pub script_checks: bool,
    /// Links to the operator's other products, shown in the console frame (`FLYW8T_FAMILY_LINKS`). Links only:
    /// nothing is fetched from them and no sign-in is shared.
    pub family_links: Vec<FamilyLink>,
    /// Optional immutable release selected by the deployment operator for agent delivery.
    pub approved_agent_release: Option<crate::agent_update_release::ApprovedRelease>,
}

// Configuration can contain provider keys, ICE credentials and database URLs.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("is_alpha", &self.is_alpha)
            .finish_non_exhaustive()
    }
}

/// `host`, `host:port` or `[v6]:port`, with no user name: what may follow `https://` in a family link.
pub(crate) fn authority_ok(authority: &str) -> bool {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after.strip_prefix(':') {
            Some(port) => (None, Some(port)),
            None if after.is_empty() => (None, None),
            None => return false,
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(authority), None),
        }
    };
    let host_ok = host.is_none_or(|h| {
        !h.is_empty()
            && h.len() <= 253
            && h.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
            // Browsers read a host whose last label is a number as an IPv4 address, and refuse it if it is not one.
            && (!h
                .rsplit('.')
                .next()
                .is_some_and(|last| last.chars().all(|c| c.is_ascii_digit()))
                || h.parse::<std::net::Ipv4Addr>().is_ok())
    });
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    });
    host_ok && port_ok
}

/// `Label=https://url, Label=https://url`: at most 8 links, each an absolute http(s) URL.
pub fn parse_family_links(raw: &str) -> Result<Vec<FamilyLink>> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (label, url) = entry
            .split_once('=')
            .with_context(|| format!("FLYW8T_FAMILY_LINKS: {entry:?} is not Label=URL"))?;
        let (label, url) = (label.trim(), url.trim());
        let count = label.chars().count();
        if count == 0 || count > 40 || label.chars().any(char::is_control) {
            bail!("FLYW8T_FAMILY_LINKS: the label in {entry:?} must be 1 to 40 characters");
        }
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .with_context(|| {
                format!("FLYW8T_FAMILY_LINKS: {url:?} must start with https:// or http://")
            })?;
        if !authority_ok(rest.split(['/', '?', '#']).next().unwrap_or(""))
            || url.len() > 500
            || url.chars().any(|c| {
                c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\')
            })
        {
            bail!("FLYW8T_FAMILY_LINKS: {url:?} is not a usable URL");
        }
        out.push(FamilyLink {
            label: label.to_string(),
            url: url.to_string(),
        });
    }
    if out.len() > 8 {
        bail!("FLYW8T_FAMILY_LINKS: at most 8 links");
    }
    Ok(out)
}

impl Config {
    pub fn mobile_enabled(&self) -> bool {
        self.is_alpha || self.mobile_support
    }

    pub fn from_env() -> Result<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let database_url = var("FLYW8T_DATABASE_URL")
            .or_else(|| var("DATABASE_URL"))
            .context("FLYW8T_DATABASE_URL is required")?;
        let bind = var("FLYW8T_BIND")
            .unwrap_or_else(|| "127.0.0.1:8080".into())
            .parse()
            .context("FLYW8T_BIND must be host:port")?;
        let public_url = var("FLYW8T_PUBLIC_URL")
            .context("FLYW8T_PUBLIC_URL is required (e.g. https://rmm.example.com)")?;
        let tls = match (var("FLYW8T_TLS_CERT"), var("FLYW8T_TLS_KEY")) {
            (Some(c), Some(k)) => Some((c.into(), k.into())),
            (None, None) => None,
            _ => bail!("set both FLYW8T_TLS_CERT and FLYW8T_TLS_KEY, or neither"),
        };
        let bootstrap_admin = match (var("FLYW8T_BOOTSTRAP_ADMIN_EMAIL"), var("FLYW8T_BOOTSTRAP_ADMIN_PASSWORD")) {
            (Some(e), Some(p)) => Some((e, p)),
            (None, None) => None,
            _ => bail!("set both FLYW8T_BOOTSTRAP_ADMIN_EMAIL and FLYW8T_BOOTSTRAP_ADMIN_PASSWORD, or neither"),
        };
        let oidc = match (var("FLYW8T_OIDC_ISSUER"),var("FLYW8T_OIDC_CLIENT_ID"),var("FLYW8T_OIDC_CLIENT_SECRET")) {
            (None,None,None) => None,
            (Some(issuer),Some(client_id),Some(client_secret)) => Some(crate::oidc::OidcConfig { issuer,client_id,client_secret }),
            _ => bail!("set all FLYW8T_OIDC_ISSUER, FLYW8T_OIDC_CLIENT_ID and FLYW8T_OIDC_CLIENT_SECRET, or none"),
        };
        let approved_agent_release = match (
            var("FLYW8T_AGENT_UPDATE_RELEASE_DIRECTORY"),
            var("FLYW8T_AGENT_UPDATE_RELEASE_VERSION"),
            var("FLYW8T_AGENT_UPDATE_RELEASE_SHA256"),
            var("FLYW8T_AGENT_UPDATE_RELEASE_PUBLIC_KEY"),
        ) {
            (None, None, None, None) => None,
            (Some(directory), Some(version), Some(sha256), Some(key)) => Some(
                crate::agent_update_release::ApprovedRelease::load(
                    &PathBuf::from(directory),
                    &version,
                    &sha256,
                    &key,
                )
                .context("loading the approved Windows agent release")?,
            ),
            _ => bail!("set all four FLYW8T_AGENT_UPDATE_RELEASE_* variables, or none"),
        };
        let cfg = Self {
            approved_agent_release,
            oidc,
            oidc_discovery_url: var("FLYW8T_OIDC_DISCOVERY_URL"),
            hosted_provisioning: var("FLYW8T_HOSTED_PROVISIONING_TOKEN")
                .map(|token| crate::hosted::ProvisioningCredential::parse(&token))
                .transpose()?,
            database_url,
            bind,
            public_url: public_url.trim_end_matches('/').to_string(),
            mobile_support: match var("FLYW8T_MOBILE_SUPPORT").as_deref() {
                None | Some("false") => false,
                Some("true") => true,
                _ => bail!("FLYW8T_MOBILE_SUPPORT must be true or false"),
            },
            is_alpha: var("FLYW8T_ENVIRONMENT").as_deref() == Some("alpha"),
            tls,
            desktop_signer: DesktopSigner::configured(
                std::env::var_os("FLYW8T_DESKTOP_GRANT_KEY").map(PathBuf::from),
                std::env::var_os("FLYW8T_DESKTOP_GRANT_DEVICE"),
                std::env::var_os("FLYW8T_DESKTOP_GRANT_KEYPAIR"),
            )?,
            bootstrap_admin,
            turn: crate::support::turn::TurnConfig::from_settings(var)?,
            mobile_ice_servers: var("FLYW8T_MOBILE_ICE_SERVERS"),
            ice_servers: var("FLYW8T_ICE_SERVERS").unwrap_or_else(|| "[]".into()),
            helper_path: var("FLYW8T_HELPER_PATH").map(PathBuf::from),
            field_key: match var("FLYW8T_FIELD_KEY") {
                None => None,
                Some(k) => {
                    use base64::Engine;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(k.trim())
                        .or_else(|_| {
                            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(k.trim())
                        })
                        .context("FLYW8T_FIELD_KEY must be base64")?;
                    Some(
                        bytes
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("FLYW8T_FIELD_KEY must be 32 bytes"))?,
                    )
                }
            },
            script_checks: match var("FLYW8T_SCRIPT_CHECKS").as_deref() {
                None | Some("on") => true,
                Some("off") => false,
                Some(_) => anyhow::bail!("FLYW8T_SCRIPT_CHECKS must be on or off"),
            },
            trusted_proxies: match var("FLYW8T_TRUSTED_PROXIES") {
                None => Vec::new(),
                Some(v) => v
                    .split(',')
                    .map(|s| {
                        crate::client_ip::Cidr::parse(s).with_context(|| {
                            format!(
                                "FLYW8T_TRUSTED_PROXIES: {s:?} is not an address or address/prefix"
                            )
                        })
                    })
                    .collect::<Result<_>>()?,
            },
            client_ip_header: var("FLYW8T_CLIENT_IP_HEADER")
                .unwrap_or_else(|| "cf-connecting-ip".into())
                .to_ascii_lowercase(),
            require_mfa: match var("FLYW8T_REQUIRE_MFA").as_deref() {
                None | Some("true") => true,
                Some("false") => false,
                Some(other) => bail!("FLYW8T_REQUIRE_MFA must be true or false, not {other:?}"),
            },
            guacamole_url: var("FLYW8T_GUACAMOLE_URL"),
            family_links: match var("FLYW8T_FAMILY_LINKS") {
                None => Vec::new(),
                Some(v) => parse_family_links(&v)?,
            },
            ..Self::defaults()
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Defaults for everything but the required fields; used by tests.
    pub fn defaults() -> Self {
        Self {
            oidc: None,
            oidc_discovery_url: None,
            hosted_provisioning: None,
            database_url: String::new(),
            bind: "127.0.0.1:0".parse().unwrap(),
            public_url: "http://127.0.0.1".into(),
            is_alpha: false,
            mobile_support: false,
            guacamole_url: None,
            tls: None,
            desktop_signer: None,
            bootstrap_admin: None,
            heartbeat_secs: 30,
            sweep_interval: Duration::from_secs(5),
            silence_grace: Duration::from_secs(60),
            delivery_window: Duration::from_secs(15 * 60),
            redelivery_after: Duration::from_secs(60),
            support_invite_ttl: Duration::from_secs(10 * 60),
            ice_servers: "[]".into(),
            mobile_ice_servers: None,
            turn: Default::default(),
            session_ttl: Duration::from_secs(12 * 60 * 60),
            require_mfa: true,
            helper_path: None,
            trusted_proxies: Vec::new(),
            client_ip_header: "cf-connecting-ip".into(),
            field_key: None,
            script_checks: true,
            family_links: Vec::new(),
            approved_agent_release: None,
        }
    }

    /// Plaintext is allowed only when the public URL is loopback. A deployment reachable
    /// from anywhere else must present HTTPS, natively or through a proxy.
    pub fn validate(&self) -> Result<()> {
        if self.hosted_provisioning.is_some() && self.oidc.is_none() {
            bail!("hosted workspace provisioning requires OIDC sign-in");
        }
        if let Some(url) = &self.oidc_discovery_url {
            anyhow::ensure!(
                self.hosted_provisioning.is_some(),
                "FLYW8T_OIDC_DISCOVERY_URL is available on hosted instances"
            );
            let issuer = &self
                .oidc
                .as_ref()
                .context("configure the OIDC issuer")?
                .issuer;
            crate::oidc::validate_discovery_url(issuer, url)?;
        }
        if let Some(url) = self.guacamole_url.as_deref() {
            crate::browser_rdp::gateway_url(url)?;
        }
        if let Some(oidc) = &self.oidc {
            oidc.validate()?;
        }
        let ice: serde_json::Value =
            serde_json::from_str(&self.ice_servers).context("FLYW8T_ICE_SERVERS must be JSON")?;
        anyhow::ensure!(
            ice.is_array(),
            "FLYW8T_ICE_SERVERS must be a JSON array of RTCIceServer objects"
        );
        self.turn.validate(self.is_alpha, &self.ice_servers)?;
        if let Some(mobile) = self.mobile_ice_servers.as_deref() {
            self.turn.validate(self.is_alpha, mobile)?;
        }
        let (scheme, rest) = self
            .public_url
            .split_once("://")
            .context("FLYW8T_PUBLIC_URL must include a scheme")?;
        let authority = rest.split('/').next().unwrap_or("");
        let host = if let Some(h) = authority.strip_prefix('[') {
            h.split(']').next().unwrap_or("")
        } else {
            authority.rsplit_once(':').map_or(authority, |(h, _)| h)
        };
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        match scheme {
            "https" => Ok(()),
            "http" if loopback => Ok(()),
            "http" => bail!("FLYW8T_PUBLIC_URL is plaintext http:// to non-loopback host {host:?}; use https://"),
            other => bail!("unsupported scheme {other:?} in FLYW8T_PUBLIC_URL"),
        }
    }

    /// Session cookies are `Secure` whenever the public URL is HTTPS.
    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[derive(Clone)]
pub struct DesktopSigner {
    device: Option<uuid::Uuid>,
    // Missing scoped secret is a hard desktop denial, never an unsigned fallback.
    key: Option<std::sync::Arc<ring::signature::Ed25519KeyPair>>,
}

impl std::fmt::Debug for DesktopSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopSigner(redacted)")
    }
}

impl DesktopSigner {
    fn configured(
        path: Option<PathBuf>,
        device: Option<std::ffi::OsString>,
        pair: Option<std::ffi::OsString>,
    ) -> Result<Option<Self>> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let Some(device) = device else {
            anyhow::ensure!(pair.is_none(), "a desktop keypair requires a device scope");
            return path.as_deref().map(Self::load).transpose();
        };
        anyhow::ensure!(path.is_none(), "conflicting desktop key sources");
        let device = device
            .to_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .filter(|id| !id.is_nil())
            .context("invalid desktop signing device")?;
        let key = pair.as_deref().and_then(|value| {
            let bytes: [u8; 64] = STANDARD.decode(value.to_str()?).ok()?.try_into().ok()?;
            ring::signature::Ed25519KeyPair::from_seed_and_public_key(&bytes[..32], &bytes[32..])
                .ok()
        });
        if key.is_none() {
            tracing::error!("scoped desktop key missing or invalid, denying desktop requests");
        }
        Ok(Some(Self {
            device: Some(device),
            key: key.map(std::sync::Arc::new),
        }))
    }

    pub(crate) fn applies_to(&self, device: uuid::Uuid) -> bool {
        self.device.is_none_or(|id| id == device)
    }

    /// A local service secret in PKCS#8 v2 DER, including the public key.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        use std::io::Read;
        let file = std::fs::File::open(path).context("opening desktop grant key")?;
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.is_file() && meta.len() <= 512,
            "invalid desktop grant key file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            anyhow::ensure!(
                meta.mode() & 0o077 == 0,
                "desktop grant key must be private"
            );
        }
        let mut bytes = Vec::new();
        file.take(513).read_to_end(&mut bytes)?;
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid desktop grant key"))?;
        Ok(Self {
            device: None,
            key: Some(std::sync::Arc::new(key)),
        })
    }

    pub(crate) fn capability(&self) -> Option<String> {
        use ring::signature::KeyPair;
        Some(flyw8t_protocol::desktop::signer_capability(
            self.key.as_ref()?.public_key().as_ref(),
        ))
    }

    pub(crate) fn sign(
        &self,
        grant: &flyw8t_protocol::desktop::ConsentGrant,
        technician: &str,
    ) -> Result<String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        anyhow::ensure!(self.applies_to(grant.device_id), "wrong signing device");
        let key = self.key.as_ref().context("missing desktop signing key")?;
        let message = flyw8t_protocol::desktop::grant_message(grant, technician)?;
        Ok(STANDARD.encode(key.sign(&message).as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn desktop_signer_refuses_malformed_or_shared_private_keys() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        assert!(DesktopSigner::load(file.path()).is_err());
        let key = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        file.write_all(key.as_ref()).unwrap();
        let signer = DesktopSigner::load(file.path()).unwrap();
        assert_eq!(format!("{signer:?}"), "DesktopSigner(redacted)");
        assert!(signer.capability().unwrap().len() <= 64);
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .unwrap();
        assert!(DesktopSigner::load(file.path()).is_err());
    }

    #[test]
    fn scoped_signer_denies_unavailable_or_substituted_keys() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let device = uuid::Uuid::new_v4();
        let scope = Some(device.to_string().into());
        let seed = [19u8; 32];
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let public = key.public_key().as_ref();
        let pair = STANDARD.encode([&seed[..], public].concat());
        let configured = |value| {
            DesktopSigner::configured(None, scope.clone(), value)
                .unwrap()
                .unwrap()
        };
        let signer = configured(Some(pair.clone().into()));
        assert!(signer.applies_to(device));
        assert!(!signer.applies_to(uuid::Uuid::new_v4()));
        assert_eq!(
            signer.capability(),
            Some(flyw8t_protocol::desktop::signer_capability(public))
        );
        assert_eq!(format!("{signer:?}"), "DesktopSigner(redacted)");
        for value in [None, Some("".into()), Some(STANDARD.encode([0; 64]).into())] {
            let deny = configured(value);
            assert!(deny.applies_to(device));
            assert!(deny.capability().is_none());
        }
        assert!(DesktopSigner::configured(None, None, Some(pair.into())).is_err());
        assert!(DesktopSigner::configured(Some("key".into()), scope, None).is_err());
    }

    fn with_url(u: &str) -> Config {
        Config {
            public_url: u.into(),
            ..Config::defaults()
        }
    }

    #[test]
    fn plaintext_only_on_loopback() {
        assert!(with_url("https://rmm.example.com").validate().is_ok());
        assert!(with_url("http://localhost:8080").validate().is_ok());
        assert!(with_url("http://127.0.0.1:8080").validate().is_ok());
        assert!(with_url("http://rmm.example.com").validate().is_err());
        assert!(with_url("http://192.168.1.10:8080").validate().is_err());
        assert!(with_url("http://localhost.example.com").validate().is_err());
        assert!(!with_url("http://localhost:8080").secure_cookies());
        assert!(with_url("https://x").secure_cookies());
    }

    #[test]
    fn family_links_are_labelled_absolute_web_addresses() {
        let links = parse_family_links(
            " AnchorDesk = https://desk.example.com/ , PortGlass=http://localhost:7443/a?b=c ",
        )
        .unwrap();
        assert_eq!(
            links,
            vec![
                FamilyLink {
                    label: "AnchorDesk".into(),
                    url: "https://desk.example.com/".into()
                },
                FamilyLink {
                    label: "PortGlass".into(),
                    url: "http://localhost:7443/a?b=c".into()
                },
            ]
        );
        assert!(parse_family_links("").unwrap().is_empty());
        for good in [
            "A=https://desk.example.com",
            "A=https://desk.example.com:8443/path?q=1#top",
            "A=http://[::1]:7443/",
            "A=https://[2001:db8::1]",
            "A=http://192.168.1.10:8080",
            "A=https://desk",
        ] {
            assert!(parse_family_links(good).is_ok(), "{good:?} was refused");
        }
        for bad in [
            "AnchorDesk",
            "=https://desk.example.com",
            "Desk=javascript:alert(1)",
            "Desk=//desk.example.com",
            "Desk=https://",
            "Desk=https:///path",
            "Desk=https://desk.example.com/\"onmouseover=x",
            "Desk=https://desk.example.com/ two",
            "Desk=data:text/html,x",
            "Desk=desk.example.com:8080",
            "Desk=mailto:8080",
            "Desk=https://[",
            "Desk=https://[::1",
            "Desk=https://[zz]/",
            "Desk=https://desk.example:banana",
            "Desk=https://desk.example:0",
            "Desk=https://desk.example:65536",
            "Desk=https://desk.example:",
            "Desk=https://user@desk.example/",
            "Desk=https://desk..example/",
            "Desk=https://-desk.example/",
            "Desk=https://desk_one.example/",
            "Desk=https://999.999.999.999/",
            "Desk=https://desk.123/",
            "Desk=https://1.2.3/",
        ] {
            assert!(parse_family_links(bad).is_err(), "{bad:?} was accepted");
        }
        let nine = (0..9)
            .map(|i| format!("P{i}=https://p{i}.example.com"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_family_links(&nine).is_err());
    }
}
