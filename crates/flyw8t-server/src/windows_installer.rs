use crate::{error::AppError, Shared};
use anyhow::{anyhow, ensure, Context, Result};
use flyw8t_protocol::agent_update::{Release, MAX_WINDOWS_AGENT_BYTES};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

mod intune;
pub(crate) use intune::deployment_bundle as intune_deployment_bundle;

pub fn intune_detection_script(
    server_url: &str,
    organization_id: Uuid,
    site_id: Option<Uuid>,
) -> String {
    use crate::web::powershell_literal;

    let site = site_id.map_or("$null".to_owned(), |id| powershell_literal(&id.to_string()));
    let console_id = flyw8t_protocol::console_instance::console_id(server_url).unwrap_or_default();
    let script = include_str!("intune-detection.ps1")
        .replace(
            "__VERSION__",
            &powershell_literal(env!("CARGO_PKG_VERSION")),
        )
        .replace(
            "__ORGANIZATION_ID__",
            &powershell_literal(&organization_id.to_string()),
        )
        .replace("__SITE_ID__", &site)
        .replace("__CONSOLE_ID__", &powershell_literal(&console_id))
        .replace("__SERVER_URL__", &powershell_literal(server_url));
    // Windows PowerShell 5.1 recognizes UTF-8 scripts with a BOM.
    format!("\u{feff}{script}")
}

pub async fn template(state: &Shared) -> Result<&[u8], AppError> {
    state
        .windows_agent_template
        .get_or_try_init(fetch_template)
        .await
        .map(Vec::as_slice)
        .map_err(|error| {
            tracing::warn!(%error, "Windows installer download unavailable");
            AppError::BadRequest("The Windows installer is unavailable for this server release. Return to the enrollment page and choose Create manual token to use the signed agent and setup commands.".into())
        })
}

async fn fetch_template() -> Result<Vec<u8>> {
    let version = env!("CARGO_PKG_VERSION");
    if let Some(pilot) = PilotTemplate::from_settings(
        std::env::var_os("FLYW8T_PILOT_WINDOWS_AGENT_FILE"),
        std::env::var_os("FLYW8T_PILOT_WINDOWS_AGENT_SHA256"),
    )? {
        return pilot.load(version).await;
    }
    let release = format!("https://github.com/spilloid/flyw8t/releases/download/v{version}");
    let filename = format!("flyw8t-agent-v{version}-x86_64-pc-windows-msvc.exe");
    let _ =
        rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider());
    let client = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() < 4
                && matches!(
                    attempt.url().host_str(),
                    Some("github.com" | "release-assets.githubusercontent.com")
                )
            {
                attempt.follow()
            } else {
                attempt.error("unexpected release redirect")
            }
        }))
        .build()?;
    let sums = download(&client, &format!("{release}/SHA256SUMS"), 16 * 1024).await?;
    let expected = std::str::from_utf8(&sums)?
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find_map(|(digest, name)| (name == filename).then_some(digest))
        .ok_or_else(|| anyhow!("release checksums do not include the Windows agent"))?;
    let agent = download(
        &client,
        &format!("{release}/{filename}"),
        MAX_WINDOWS_AGENT_BYTES,
    )
    .await?;
    verify_template(version, &agent, parse_digest(expected)?)?;
    Ok(agent)
}

struct PilotTemplate {
    path: PathBuf,
    digest: [u8; 32],
}

impl PilotTemplate {
    fn from_settings(path: Option<OsString>, digest: Option<OsString>) -> Result<Option<Self>> {
        match (path, digest) {
            (None, None) => Ok(None),
            (Some(path), Some(digest)) => {
                let digest = digest
                    .to_str()
                    .context("pilot Windows agent digest is not valid UTF-8")?;
                ensure!(!path.is_empty(), "pilot Windows agent path is empty");
                Ok(Some(Self {
                    path: path.into(),
                    digest: parse_digest(digest)?,
                }))
            }
            _ => anyhow::bail!("pilot Windows agent file and SHA-256 must be configured together"),
        }
    }

    async fn load(&self, version: &str) -> Result<Vec<u8>> {
        let metadata = tokio::fs::metadata(&self.path)
            .await
            .context("checking the local pilot Windows agent")?;
        ensure!(metadata.is_file(), "pilot Windows agent must be a file");
        ensure!(
            metadata.len() <= MAX_WINDOWS_AGENT_BYTES as u64,
            "pilot Windows agent is too large"
        );
        let mut bytes = Vec::new();
        tokio::fs::File::open(&self.path)
            .await
            .context("opening the local pilot Windows agent")?
            .take(MAX_WINDOWS_AGENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .context("reading the local pilot Windows agent")?;
        verify_template(version, &bytes, self.digest)?;
        Ok(bytes)
    }
}

fn parse_digest(expected: &str) -> Result<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(expected, &mut digest).context("invalid Windows agent SHA-256")?;
    Ok(digest)
}

fn verify_template(version: &str, bytes: &[u8], expected: [u8; 32]) -> Result<()> {
    let candidate = Release::from_artifact(version.into(), bytes)?;
    ensure!(
        candidate.sha256.0 == expected,
        "Windows agent checksum mismatch"
    );
    candidate.check_update_image(bytes)?;
    Ok(())
}

async fn download(client: &reqwest::Client, url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut reply = client.get(url).send().await?.error_for_status()?;
    ensure!(
        reply.content_length().unwrap_or(0) <= limit as u64,
        "release asset is too large"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = reply.chunk().await.context("reading release asset")? {
        ensure!(
            chunk.len() <= limit - bytes.len(),
            "release asset is too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intune_detector_selects_the_canonical_console_hostname() {
        let stable = intune_detection_script("https://flyw8t.spillerstech.us", Uuid::nil(), None);
        let alpha = intune_detection_script(
            "https://Flywat.spillerstech.us.:8443/control/",
            Uuid::nil(),
            None,
        );
        assert!(stable.contains("$consoleId = 'a2758aa97bdde8195b30204c578c26b6'"));
        assert!(alpha.contains("$consoleId = 'f6c34231203a8d1349f830a55f0728a3'"));
        assert!(alpha.contains("$expectedServer = 'https://Flywat.spillerstech.us.:8443/control/'"));
        assert!(alpha.contains("Name = 'flyw8t-agent'"));
    }

    #[test]
    fn pilot_template_requires_a_file_and_an_exact_digest() {
        assert!(PilotTemplate::from_settings(None, None).unwrap().is_none());
        assert!(PilotTemplate::from_settings(Some("agent.exe".into()), None).is_err());
        assert!(PilotTemplate::from_settings(None, Some("00".repeat(32).into())).is_err());
        assert!(PilotTemplate::from_settings(
            Some("agent.exe".into()),
            Some("zz".repeat(32).into())
        )
        .is_err());
        let pilot =
            PilotTemplate::from_settings(Some("agent.exe".into()), Some("AB".repeat(32).into()))
                .unwrap()
                .unwrap();
        assert_eq!(pilot.path, PathBuf::from("agent.exe"));
        assert_eq!(pilot.digest, [0xAB; 32]);
    }

    #[tokio::test]
    async fn pilot_template_checks_file_bytes_before_serving_enrollment() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"not a Windows agent").unwrap();
        let mut pilot = PilotTemplate {
            path: file.path().to_owned(),
            digest: [0; 32],
        };
        assert_eq!(
            pilot.load("0.3.0").await.unwrap_err().to_string(),
            "Windows agent checksum mismatch"
        );
        pilot.digest = Release::from_artifact("0.3.0".into(), b"not a Windows agent")
            .unwrap()
            .sha256
            .0;
        assert!(pilot.load("0.3.0").await.is_err());
    }
}
