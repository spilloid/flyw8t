//! A managed Windows agent installation, bound to one console hostname.

use anyhow::{ensure, Result};
use flyw8t_protocol::console_instance::console_id;

pub use flyw8t_protocol::console_instance::same_console;

#[cfg(windows)]
use anyhow::Context;
#[cfg(windows)]
use std::path::{Path, PathBuf};

const SERVICE: &str = "flyw8t-agent";

#[cfg(windows)]
const DIRECTORY_PREFIX: &str = "flyw8t-console-";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstance(Option<String>);

impl ServiceInstance {
    pub fn legacy() -> Self {
        Self(None)
    }

    /// The hostname is the installation key. A port or base-path change on
    /// that hostname cannot silently allocate or take over another service.
    pub fn for_console(server_url: &str) -> Result<Self> {
        Ok(Self(Some(console_id(server_url)?)))
    }

    pub fn name(&self) -> String {
        match &self.0 {
            Some(id) => format!("{SERVICE}-{id}"),
            None => SERVICE.into(),
        }
    }

    pub fn is_legacy(&self) -> bool {
        self.0.is_none()
    }

    pub fn verify_console(&self, server_url: &str) -> Result<()> {
        if !self.is_legacy() {
            ensure!(
                *self == Self::for_console(server_url)?,
                "the enrolled console hostname does not match this service instance"
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn from_state_dir(path: &Path) -> Result<Self> {
        if crate::config::is_default_state_dir(path)? {
            return Ok(Self::legacy());
        }
        let root = normalized_path(&crate::winsec::program_data()?);
        let prefix = format!("{root}\\{DIRECTORY_PREFIX}");
        let normalized = normalized_path(path);
        let id = normalized
            .strip_prefix(&prefix)
            .and_then(|tail| tail.strip_suffix("\\agent"))
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .context("expected a managed agent state folder under ProgramData")?;
        Ok(Self(Some(id.into())))
    }

    #[cfg(windows)]
    pub fn state_dir(&self) -> Result<PathBuf> {
        match &self.0 {
            Some(id) => Ok(crate::winsec::program_data()?
                .join(format!("{DIRECTORY_PREFIX}{id}"))
                .join("agent")),
            None => crate::config::default_state_dir(),
        }
    }

    #[cfg(windows)]
    pub fn install_path(&self) -> Result<PathBuf> {
        let folder = self
            .0
            .as_ref()
            .map_or_else(|| "flyw8t".into(), |id| format!("{DIRECTORY_PREFIX}{id}"));
        Ok(crate::winsec::program_files()?
            .join(folder)
            .join("flyw8t-agent.exe"))
    }

    #[cfg(windows)]
    pub fn update_root(&self) -> Result<PathBuf> {
        let folder = self.0.as_ref().map_or_else(
            || "flyw8t-agent-update".into(),
            |id| format!("{DIRECTORY_PREFIX}{id}-update"),
        );
        Ok(crate::winsec::program_files()?.join(folder))
    }

    #[cfg(windows)]
    pub fn prepare_state_dir(&self) -> Result<()> {
        use crate::winsec::{ensure_dir, PRIVATE};
        let state = self.state_dir()?;
        for path in [
            state.parent().context("state folder has no parent")?,
            &state,
        ] {
            ensure!(
                ensure_dir(path, PRIVATE)?,
                "run as Administrator: {} must be created owned by Administrators",
                path.display()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn check_state_dirs(&self) -> Result<()> {
        let state = self.state_dir()?;
        crate::winsec::check_private_dir(state.parent().context("state folder has no parent")?)?;
        crate::winsec::check_private_dir(&state)
    }

    #[cfg(windows)]
    pub fn check_state_tree(&self) -> Result<()> {
        let state = self.state_dir()?;
        crate::winsec::check_tree(state.parent().context("state folder has no parent")?, false)
    }

    #[cfg(windows)]
    pub fn load_enrollment(&self) -> Result<crate::AgentConfig> {
        self.check_state_dirs()?;
        let state = self.state_dir()?;
        crate::winsec::check_private_file(&state.join("agent.json"))?;
        let config = crate::AgentConfig::load(&state)?;
        self.verify_console(&config.server_url)?;
        Ok(config)
    }
}

#[cfg(windows)]
fn normalized_path(path: &Path) -> String {
    let path = path.to_string_lossy().replace('/', "\\");
    path.strip_prefix(r"\\?\")
        .unwrap_or(&path)
        .trim_end_matches('\\')
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_installation_per_canonical_hostname() {
        let stable = ServiceInstance::for_console("https://Desk.Example.com").unwrap();
        assert_eq!(
            stable,
            ServiceInstance::for_console("https://desk.example.com.:8443/base").unwrap()
        );
        assert_ne!(
            stable,
            ServiceInstance::for_console("https://alpha.desk.example.com").unwrap()
        );
        assert_ne!(stable.name(), ServiceInstance::legacy().name());
        assert!(stable
            .verify_console("https://alpha.desk.example.com")
            .is_err());
        assert!(
            same_console("https://Desk.Example.com.:443/", "https://desk.example.com").unwrap()
        );
        assert!(
            !same_console("https://desk.example.com:8443", "https://desk.example.com").unwrap()
        );
        assert!(
            !same_console("https://desk.example.com/base", "https://desk.example.com").unwrap()
        );
    }

    #[test]
    fn console_identity_rejects_url_credentials_and_non_loopback_plaintext() {
        for input in [
            "https://user:pass@desk.example.com",
            "https://desk.example.com/?k=v",
            "http://desk.example.com",
        ] {
            assert!(ServiceInstance::for_console(input).is_err(), "{input}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn named_installation_never_uses_legacy_paths() {
        let legacy = ServiceInstance::legacy();
        let named = ServiceInstance::for_console("https://desk.example.com").unwrap();
        assert_eq!(
            ServiceInstance::from_state_dir(&legacy.state_dir().unwrap()).unwrap(),
            legacy
        );
        assert_eq!(
            ServiceInstance::from_state_dir(&named.state_dir().unwrap()).unwrap(),
            named
        );
        assert!(
            ServiceInstance::from_state_dir(&named.state_dir().unwrap().join("..\\agent")).is_err()
        );
        assert_ne!(
            legacy.install_path().unwrap(),
            named.install_path().unwrap()
        );
        assert_ne!(legacy.update_root().unwrap(), named.update_root().unwrap());
    }
}
