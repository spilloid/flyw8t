//! Optional short-lived TURN credentials. Only the owning support viewer and
//! explicitly bound participants reach this code. No public mint endpoint.
mod budget;

use super::{mobile, Side, AUTHORIZING_TIMEOUT_SECS, CONNECTING_TIMEOUT_SECS, SESSION_CAP_SECS};
use crate::Shared;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_web::model::SupportSessionView;
use ring::hmac;
use serde_json::{json, Value};
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct TurnConfig {
    provider: Option<Provider>,
    force_relay: bool,
}

#[derive(Clone)]
enum Provider {
    Coturn {
        urls: Vec<String>,
        participant_urls: Vec<String>,
        key: hmac::Key,
    },
    Cloudflare {
        id: String,
        token: String,
        budget: Option<budget::Budget>,
    },
}

impl std::fmt::Debug for TurnConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TurnConfig(redacted)")
    }
}

impl TurnConfig {
    pub fn from_settings(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let force_relay = match var("FLYW8T_TURN_FORCE_RELAY").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => anyhow::bail!("FLYW8T_TURN_FORCE_RELAY must be true or false"),
        };
        let urls = var("FLYW8T_TURN_URLS");
        let participant_urls = var("FLYW8T_TURN_PARTICIPANT_URLS");
        let secret = var("FLYW8T_TURN_SECRET");
        let id = var("FLYW8T_TURN_KEY_ID");
        let token = var("FLYW8T_TURN_API_TOKEN");
        let selected = var("FLYW8T_TURN_PROVIDER");
        let permit = var("FLYW8T_TURN_PERMIT_FILE");
        if let Some(path) = &permit {
            ensure!(
                selected.as_deref() == Some("cloudflare")
                    && std::path::Path::new(path).is_absolute(),
                "FLYW8T_TURN_PERMIT_FILE requires Cloudflare and an absolute path"
            );
        }
        let provider = match selected.as_deref() {
            None | Some("none") => {
                ensure!(
                    !force_relay
                        && urls.is_none()
                        && participant_urls.is_none()
                        && secret.is_none()
                        && id.is_none()
                        && token.is_none(),
                    "explicitly set FLYW8T_TURN_PROVIDER before configuring a relay"
                );
                None
            }
            Some("coturn") => {
                ensure!(
                    id.is_none() && token.is_none(),
                    "unexpected Cloudflare TURN settings"
                );
                let urls = parse_urls(
                    "FLYW8T_TURN_URLS",
                    &urls.context("coturn requires FLYW8T_TURN_URLS")?,
                )?;
                let participant_urls = match participant_urls {
                    Some(raw) => parse_urls("FLYW8T_TURN_PARTICIPANT_URLS", &raw)?,
                    None => urls.clone(),
                };
                let secret = secret.context("coturn requires FLYW8T_TURN_SECRET")?;
                ensure!(
                    (32..=4096).contains(&secret.len())
                        && secret.bytes().all(|b| b.is_ascii_graphic()),
                    "FLYW8T_TURN_SECRET must contain 32 to 4096 printable non-space ASCII characters"
                );
                // coturn's TURN REST protocol specifies HMAC-SHA1.
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
                Some(Provider::Coturn {
                    urls,
                    participant_urls,
                    key,
                })
            }
            Some("cloudflare") => {
                ensure!(
                    urls.is_none() && participant_urls.is_none() && secret.is_none(),
                    "unexpected coturn settings"
                );
                let id = id.context("Cloudflare TURN requires FLYW8T_TURN_KEY_ID")?;
                let token = token.context("Cloudflare TURN requires FLYW8T_TURN_API_TOKEN")?;
                ensure!(
                    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid FLYW8T_TURN_KEY_ID"
                );
                // Only a Realtime TURN key secret. Never a general account API token.
                ensure!(
                    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
                        || (token.starts_with("k1")
                            && (32..=4096).contains(&token.len())
                            && token
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))),
                    "FLYW8T_TURN_API_TOKEN must be a Cloudflare Realtime TURN key secret"
                );
                Some(Provider::Cloudflare {
                    id,
                    token,
                    budget: permit.map(|path| budget::Budget::new(path.into())),
                })
            }
            _ => anyhow::bail!("FLYW8T_TURN_PROVIDER must be none, coturn or cloudflare"),
        };
        Ok(Self {
            provider,
            force_relay,
        })
    }

    pub(crate) fn validate(&self, alpha: bool, servers: &str) -> Result<()> {
        ensure!(
            !self.force_relay || alpha,
            "forced TURN validation requires alpha"
        );
        if self.provider.is_some() {
            let servers: Vec<Value> = serde_json::from_str(servers)
                .map_err(|_| anyhow::anyhow!("invalid ICE server list"))?;
            ensure!(
                servers.iter().all(stun_only),
                "use only STUN entries without credentials in static ICE lists when a TURN provider is enabled"
            );
        }
        Ok(())
    }
}

fn parse_urls(name: &str, raw: &str) -> Result<Vec<String>> {
    let urls: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| anyhow::anyhow!("{name} must be a JSON string array"))?;
    ensure!(
        (1..=10).contains(&urls.len()) && urls.iter().all(|url| turn_url(url).is_some()),
        "{name} requires 1 to 10 valid turn: or turns: URLs without credentials"
    );
    Ok(urls)
}

// RFC 7065 syntax. Reject URL userinfo, arbitrary queries and embedded credentials.
fn turn_url(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("turn:")
        .or_else(|| url.strip_prefix("turns:"))?;
    let authority = match rest.split_once('?') {
        Some((host, "transport=tcp")) => host,
        Some((host, "transport=udp")) if url.starts_with("turn:") => host,
        Some(_) => return None,
        None => rest,
    };
    crate::config::authority_ok(authority).then_some(authority)
}

fn stun_only(entry: &Value) -> bool {
    let valid = |v: &Value| {
        v.as_str()
            .and_then(|s| s.strip_prefix("stun:"))
            .is_some_and(crate::config::authority_ok)
    };
    entry.as_object().is_some_and(|obj| obj.len() == 1)
        && (valid(&entry["urls"])
            || entry["urls"]
                .as_array()
                .is_some_and(|urls| !urls.is_empty() && urls.iter().all(valid)))
}

fn coturn(urls: &[String], key: &hmac::Key, expires: i64, nonce: Uuid) -> Value {
    let username = format!("{expires}:{}", nonce.simple());
    let password = STANDARD.encode(hmac::sign(key, username.as_bytes()).as_ref());
    json!({"urls":urls, "username":username, "credential":password})
}

// Project only the documented fields, never a raw provider response. Avoid
// port 53 (blocked by some WebRTC stacks) and third-party ICE destinations.
fn cloudflare_servers(data: &[u8], token: &str) -> Option<Vec<Value>> {
    let response: Value = serde_json::from_slice(data).ok()?;
    let entries = response.get("iceServers")?.as_array()?;
    let mut servers = Vec::new();
    let mut relay = false;
    for entry in entries {
        let urls = entry.get("urls")?;
        let urls: Vec<_> = match urls {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => continue,
        };
        let stun: Vec<_> = urls
            .iter()
            .filter(|&&url| {
                matches!(
                    url,
                    "stun:stun.cloudflare.com:3478" | "stun:stun.cloudflare.com:443"
                )
            })
            .collect();
        if !stun.is_empty() {
            servers.push(json!({"urls":stun}));
        }
        let turn: Vec<_> = urls
            .iter()
            .filter(|url| {
                matches!(
                    turn_url(url),
                    Some(
                        "turn.cloudflare.com:3478"
                            | "turn.cloudflare.com:5349"
                            | "turn.cloudflare.com:80"
                            | "turn.cloudflare.com:443"
                    )
                )
            })
            .collect();
        if turn.is_empty() {
            continue;
        }
        let username = entry.get("username")?.as_str()?;
        let credential = entry.get("credential")?.as_str()?;
        for field in [username, credential] {
            if field.is_empty()
                || field.len() > 1024
                || field.contains(token)
                || !field.bytes().all(|b| b.is_ascii_graphic())
            {
                return None;
            }
        }
        servers.push(json!({"urls":turn, "username":username, "credential":credential}));
        relay = true;
    }
    relay.then_some(servers)
}

async fn cloudflare(id: &str, token: &str, ttl: u64) -> Option<Vec<Value>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let endpoint = format!(
        "https://rtc.live.cloudflare.com/v1/turn/keys/{id}/credentials/generate-ice-servers"
    );
    let mut response = client
        .post(endpoint)
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(
            json!({"ttl":ttl, "customIdentifier":Uuid::new_v4().simple().to_string()}).to_string(),
        )
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > 16 * 1024 {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    cloudflare_servers(&body, token)
}

fn lifetime(mobile: bool, invite: u64) -> u64 {
    let sharing = if mobile {
        mobile::LIMIT
    } else {
        SESSION_CAP_SECS as u64 + CONNECTING_TIMEOUT_SECS as u64
    };
    // Cover the entire approved session, including one minute of clock skew.
    sharing + invite + AUTHORIZING_TIMEOUT_SECS as u64 + 60
}

async fn eligible(state: &Shared, id: Uuid, side: Side) -> bool {
    // Fresh read before issuing credentials. A terminal session, an expired
    // invitation or a refreshed live page cannot replenish the relay grant.
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM support_sessions WHERE id=$1 AND ended_at IS NULL AND
         (($2 AND state='waiting' AND invite_expires_at > clock_timestamp()) OR
          (state='authorizing' AND bound_at + interval '5 minutes' > clock_timestamp())))",
    )
    .bind(id)
    .bind(side == Side::Technician)
    .fetch_one(&state.db)
    .await
    .unwrap_or(false)
}

async fn servers(state: &Shared, id: Uuid, side: Side, unified: bool) -> Vec<Value> {
    let config = &state.config;
    let servers = if unified {
        mobile::ice(state)
    } else {
        config.ice_servers.clone()
    };
    let mut base: Vec<Value> = serde_json::from_str(&servers).unwrap_or_default();
    let Some(provider) = &config.turn.provider else {
        return base;
    };
    base.retain(stun_only);
    if !eligible(state, id, side).await
        || !state.limiter.allow(
            &format!("turn:{id}:{}", side.as_str()),
            3,
            Duration::from_secs(3600),
        )
        || !state
            .limiter
            .allow("turn:global", 60, Duration::from_secs(60))
    {
        return base;
    }

    let wait = if side == Side::Technician {
        config.support_invite_ttl.as_secs()
    } else {
        0
    };
    let ttl = lifetime(unified, wait);
    match provider {
        Provider::Coturn {
            urls,
            participant_urls,
            key,
        } => {
            let urls = if side == Side::Participant {
                participant_urls
            } else {
                urls
            };
            let expires = time::OffsetDateTime::now_utc().unix_timestamp() + ttl as i64;
            base.push(coturn(urls, key, expires, Uuid::new_v4()));
        }
        Provider::Cloudflare {
            id: key,
            token,
            budget,
        } => {
            if let Some(guard) = budget {
                if !guard.permitted().await {
                    return base;
                }
            }
            // Never log upstream errors, URLs, headers or response bodies.
            let Some(extra) = cloudflare(key, token, ttl).await else {
                tracing::warn!("attended TURN credentials unavailable");
                return base;
            };
            // The permit or the invitation can expire while the issuer responds.
            // Track issued credentials even if the session has just ended.
            if let Some(guard) = budget {
                if !guard.register(key, token, ttl, &extra).await {
                    return base;
                }
            }
            if eligible(state, id, side).await {
                base.extend(extra);
            }
        }
    }
    base
}

fn browser(config: &TurnConfig, servers: Vec<Value>) -> String {
    if config.force_relay {
        json!({"iceServers":servers, "iceTransportPolicy":"relay"}).to_string()
    } else {
        Value::Array(servers).to_string()
    }
}

pub(super) async fn viewer(state: &Shared, view: &SupportSessionView) -> String {
    if view.observer || view.terminal {
        return "[]".into();
    }
    let ice = servers(state, view.id, Side::Technician, view.mobile).await;
    browser(&state.config.turn, ice)
}

pub(super) async fn participant(state: &Shared, id: Uuid, unified: bool) -> String {
    let ice = servers(state, id, Side::Participant, unified).await;
    browser(&state.config.turn, ice)
}

pub(super) async fn native(state: &Shared, id: Uuid) -> Vec<Value> {
    servers(state, id, Side::Participant, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const URLS: &str =
        r#"["turn:relay.example:3478?transport=udp","turns:relay.example:443?transport=tcp"]"#;

    fn configured(urls: &str, force: bool) -> Result<TurnConfig> {
        TurnConfig::from_settings(|name| match name {
            "FLYW8T_TURN_PROVIDER" => Some("coturn".into()),
            "FLYW8T_TURN_URLS" => Some(urls.into()),
            "FLYW8T_TURN_SECRET" => Some(SECRET.into()),
            "FLYW8T_TURN_FORCE_RELAY" => Some(force.to_string()),
            _ => None,
        })
    }

    #[test]
    fn requires_explicit_provider_and_protects_secrets() {
        let off = TurnConfig::from_settings(|_| None).unwrap();
        assert!(off.provider.is_none());
        assert_eq!(browser(&off, vec![]), "[]");
        assert!(TurnConfig::from_settings(
            |k| (k == "FLYW8T_TURN_API_TOKEN").then(|| SECRET.into())
        )
        .is_err());
        for invalid in [
            r#"["turn:login:secret@relay.example:3478"]"#,
            r#"["turn:relay.example?transport=tcp&unexpected=true"]"#,
            r#"["turns:relay.example?transport=udp"]"#,
            r#"["https://relay.example"]"#,
            r#"["stun:relay.example"]"#,
            r#"[]"#,
        ] {
            assert!(configured(invalid, false).is_err());
        }
        let config = configured(URLS, false).unwrap();
        assert!(!format!("{config:?}").contains(SECRET));
        assert!(config
            .validate(false, r#"[{"urls":"stun:relay.example:3478"}]"#)
            .is_ok());
        assert!(config
            .validate(
                false,
                r#"[{"urls":"turn:relay.example","credential":"static"}]"#
            )
            .is_err());
    }

    #[test]
    fn participant_urls_are_coturn_only_and_validated_like_viewer_urls() {
        let config = configured(URLS, false).unwrap();
        let Some(Provider::Coturn {
            urls,
            participant_urls,
            ..
        }) = config.provider
        else {
            panic!()
        };
        assert_eq!(participant_urls, urls);
        let split = |provider: &str, raw: &str| {
            TurnConfig::from_settings(|name| match name {
                "FLYW8T_TURN_PROVIDER" => Some(provider.into()),
                "FLYW8T_TURN_PARTICIPANT_URLS" => Some(raw.into()),
                "FLYW8T_TURN_URLS" if provider == "coturn" => Some(URLS.into()),
                "FLYW8T_TURN_SECRET" if provider == "coturn" => Some(SECRET.into()),
                "FLYW8T_TURN_KEY_ID" if provider == "cloudflare" => Some("a".repeat(32)),
                "FLYW8T_TURN_API_TOKEN" if provider == "cloudflare" => Some("a".repeat(64)),
                _ => None,
            })
        };
        assert!(split("none", URLS).is_err());
        assert!(split("cloudflare", URLS).is_err());
        for raw in [
            "[]",
            "malformed",
            r#"["turn:login:secret@relay.example:3478"]"#,
        ] {
            assert!(split("coturn", raw).is_err());
        }
        assert!(split("coturn", r#"["turn:outside.example:3478"]"#).is_ok());
    }

    #[test]
    fn coturn_rest_signature_binds_expiry_and_one_opaque_identity() {
        let config = configured(URLS, false).unwrap();
        let Some(Provider::Coturn { urls, key, .. }) = &config.provider else {
            panic!()
        };
        let value = coturn(urls, key, 2_000_000_000, Uuid::nil());
        let username = "2000000000:00000000000000000000000000000000";
        assert_eq!(value["username"], username);
        assert!(!value.to_string().contains(SECRET));
        let tag = STANDARD
            .decode(value["credential"].as_str().unwrap())
            .unwrap();
        hmac::verify(key, username.as_bytes(), &tag).unwrap();
        assert!(hmac::verify(key, b"2000000001:00000000000000000000000000000000", &tag).is_err());
        assert_eq!(lifetime(true, 600), 8_160);
        assert_eq!(lifetime(true, 0), 7_560);
        assert_eq!(lifetime(false, 600), 15_420);
        assert_eq!(lifetime(false, 0), 14_820);
    }

    #[test]
    fn cloudflare_only_admits_known_server_fields_and_short_lived_credentials() {
        let response = json!({"iceServers":[
            {"urls":["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:53"]},
            {"urls":["turn:turn.cloudflare.com:3478?transport=udp","turns:turn.cloudflare.com:443?transport=tcp",
                      "turn:turn.cloudflare.com:53","turn:unrelated.example:3478"],
             "username":"temporary", "credential":"temporary-password", "secret":SECRET}
        ]});
        let result = cloudflare_servers(response.to_string().as_bytes(), SECRET).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[1]["urls"].as_array().unwrap().len(), 2);
        let encoded = browser(&TurnConfig::default(), result);
        assert!(!encoded.contains(SECRET));
        assert!(!encoded.contains("unrelated"));
        assert!(!encoded.contains(":53"));
        let mut echo = response;
        echo["iceServers"][1]["credential"] = json!(SECRET);
        assert!(cloudflare_servers(echo.to_string().as_bytes(), SECRET).is_none());
        assert!(cloudflare_servers(br#"{"iceServers":[]}"#, SECRET).is_none());
        assert!(cloudflare_servers(b"provider error", SECRET).is_none());
    }

    #[test]
    fn forced_validation_is_alpha_only_and_never_falls_back_to_direct() {
        let config = configured(URLS, true).unwrap();
        assert!(config.validate(false, "[]").is_err());
        config.validate(true, "[]").unwrap();
        let empty: Value = serde_json::from_str(&browser(&config, vec![])).unwrap();
        assert_eq!(
            empty,
            json!({"iceServers":[], "iceTransportPolicy":"relay"})
        );
    }
}
