//! Shared work permits and exclusive replacement reservations for the installed service.

use anyhow::{Context, Result};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::PathBuf;

#[derive(Clone)]
pub(crate) struct WorkGate {
    path: PathBuf,
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) struct WorkPermit {
    _lock: Option<Lock>,
}

#[cfg(any(all(windows, target_arch = "x86_64"), test))]
pub(crate) struct ReplacePermit {
    _lock: Lock,
}

impl WorkGate {
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn protected_path(state_dir: &std::path::Path) -> Result<PathBuf> {
        anyhow::ensure!(
            crate::config::is_default_state_dir(state_dir)?,
            "the Windows service work lock uses the default state directory",
        );
        let state = crate::config::default_state_dir()?;
        crate::winsec::check_private_dir(state.parent().context("missing agent state root")?)?;
        crate::winsec::check_private_dir(&state)?;
        Ok(state.join("service-work.lock"))
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn initialize(state_dir: &std::path::Path) -> Result<Self> {
        let path = Self::protected_path(state_dir)?;
        if !path.try_exists()? {
            crate::winsec::publish_private_file_once(&path, b"")?;
        }
        crate::winsec::check_private_file(&path)?;
        Ok(Self { path })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn existing(state_dir: &std::path::Path) -> Result<Self> {
        let path = Self::protected_path(state_dir)?;
        crate::winsec::check_private_file(&path)?;
        Ok(Self { path })
    }

    /// Manual replacement and recovery also support states made by agents before this lock.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn reserve_if_present(state_dir: &std::path::Path) -> Result<Option<ReplacePermit>> {
        let path = Self::protected_path(state_dir)?;
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            result => {
                result.context("checking the Windows service work lock")?;
            }
        }
        crate::winsec::check_private_file(&path)?;
        Self { path }.try_replace()?.map(Some).context(
            "the Windows service has active work or another reservation. Wait for it to finish before replacing or recovering the service",
        )
    }

    /// Other run modes have no installed-service controller.
    pub(crate) fn admit(gate: Option<&Self>) -> Result<Option<WorkPermit>> {
        let Some(gate) = gate else {
            return Ok(Some(WorkPermit { _lock: None }));
        };
        let file = gate.open()?;
        Ok(complete(file.try_lock_shared(), file)?.map(|lock| WorkPermit { _lock: Some(lock) }))
    }

    #[cfg(any(all(windows, target_arch = "x86_64"), test))]
    pub(crate) fn try_replace(&self) -> Result<Option<ReplacePermit>> {
        let file = self.open()?;
        Ok(complete(file.try_lock(), file)?.map(|lock| ReplacePermit { _lock: lock }))
    }

    fn open(&self) -> Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            // The marker's identity must stay stable while any permit is held.
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        options
            .open(&self.path)
            .context("opening the Windows service work lock")
    }
}

fn complete(result: Result<(), TryLockError>, file: File) -> Result<Option<Lock>> {
    match result {
        Ok(()) => Ok(Some(Lock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error).context("locking Windows service work"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn setup(dir: &tempfile::TempDir) -> WorkGate {
        let path = dir.path().join("service-work.lock");
        File::create(&path).unwrap();
        WorkGate { path }
    }

    #[test]
    fn every_held_work_permit_defers_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let gate = setup(&dir);
        let first = WorkGate::admit(Some(&gate)).unwrap().unwrap();
        let second = WorkGate::admit(Some(&gate)).unwrap().unwrap();
        assert!(gate.try_replace().unwrap().is_none());
        drop(first);
        assert!(gate.try_replace().unwrap().is_none());
        drop(second);

        let replacement = gate.try_replace().unwrap().unwrap();
        assert!(WorkGate::admit(Some(&gate)).unwrap().is_none());
        assert!(gate.try_replace().unwrap().is_none());
        drop(replacement);
        assert!(gate.try_replace().unwrap().is_some());
    }

    #[test]
    fn installed_service_and_controller_share_the_os_lock() {
        const PATH_VAR: &str = "FLYW8T_TEST_QUIESCENCE_PATH";
        const PROBE_VAR: &str = "FLYW8T_TEST_QUIESCENCE_PROBE";
        if let Some(path) = std::env::var_os(PATH_VAR) {
            let gate = WorkGate { path: path.into() };
            match std::env::var(PROBE_VAR).unwrap().as_str() {
                "service-busy" => assert!(WorkGate::admit(Some(&gate)).unwrap().is_none()),
                "controller-busy" => assert!(gate.try_replace().unwrap().is_none()),
                "controller-idle" => assert!(gate.try_replace().unwrap().is_some()),
                other => panic!("unknown quiescence probe: {other}"),
            }
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let gate = setup(&dir);
        let child = |probe| {
            let result = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "service_work::tests::installed_service_and_controller_share_the_os_lock",
                ])
                .env(PATH_VAR, &gate.path)
                .env(PROBE_VAR, probe)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
        };

        // The launched controller cannot assume the service's reservation transferred.
        let launch = gate.try_replace().unwrap().unwrap();
        child("service-busy");
        child("controller-busy");
        drop(launch);

        // If a job wins the handoff, the controller cannot stop the service.
        let new_work = WorkGate::admit(Some(&gate)).unwrap().unwrap();
        child("controller-busy");
        drop(new_work);
        child("controller-idle");
    }
}
