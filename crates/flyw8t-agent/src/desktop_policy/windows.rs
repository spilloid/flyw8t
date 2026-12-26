use super::LocalOptIn;
use crate::service_instance::ServiceInstance;
use crate::winsec::{check_private_file, publish_private_file_once};
use anyhow::{ensure, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Enrollment {
    organization_id: Uuid,
    device_id: Uuid,
}

impl Enrollment {
    fn path(self, state: &Path) -> PathBuf {
        state.join(format!(
            "desktop-unattended-v1.{}.{}.enabled",
            self.organization_id, self.device_id
        ))
    }

    fn encode(self, generation: Uuid) -> [u8; 48] {
        let mut record = [0; 48];
        record[..16].copy_from_slice(self.organization_id.as_bytes());
        record[16..32].copy_from_slice(self.device_id.as_bytes());
        record[32..].copy_from_slice(generation.as_bytes());
        record
    }

    fn decode(self, record: [u8; 48]) -> Result<Uuid> {
        let generation = Uuid::from_slice(&record[32..])?;
        ensure!(
            !generation.is_nil() && record == self.encode(generation),
            "the desktop opt-in does not match this enrollment"
        );
        Ok(generation)
    }
}

fn protected_enrollment(state_dir: &Path) -> Result<(PathBuf, Enrollment)> {
    let instance = ServiceInstance::from_state_dir(state_dir)?;
    let cfg = instance.load_enrollment()?;
    let state = instance.state_dir()?;
    let enrollment = Enrollment {
        organization_id: cfg
            .enrollment_scope
            .context("the agent's organization is unavailable")?
            .organization_id,
        device_id: cfg.device_id.context("the agent is not enrolled")?,
    };
    Ok((state, enrollment))
}

/// A separate, locally provisioned record. Never learn a pin from a session
/// request or a policy message. An unreadable or mismatched pin disables desktop.
pub(crate) fn desktop_authority(state: &Path, org: Uuid, device: Uuid) -> super::DesktopAuthority {
    use super::DesktopAuthority;
    let read = || -> Result<DesktopAuthority> {
        let (dir, enrollment) = protected_enrollment(state)?;
        ensure!(
            enrollment.organization_id == org && enrollment.device_id == device,
            "enrollment changed"
        );
        read_pin_at(&dir, org, device)
    };
    read().unwrap_or(DesktopAuthority::Unavailable)
}

fn read_pin_at(dir: &Path, org: Uuid, device: Uuid) -> Result<super::DesktopAuthority> {
    use super::DesktopAuthority;
    let path = dir.join("desktop-grant-v1.json");
    if !checked_marker(&path)? {
        return Ok(DesktopAuthority::LegacySignedIn);
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let mut bytes = Vec::new();
    file.take(1025).read_to_end(&mut bytes)?;
    DesktopAuthority::from_record(&bytes, org, device)
}

pub fn desktop_signing_status(state: &Path) -> Result<Option<String>> {
    let (_, enrollment) = protected_enrollment(state)?;
    match desktop_authority(state, enrollment.organization_id, enrollment.device_id) {
        super::DesktopAuthority::Pinned(key) => {
            Ok(Some(flyw8t_protocol::desktop::signer_capability(&key)))
        }
        super::DesktopAuthority::LegacySignedIn => Ok(None),
        super::DesktopAuthority::Unavailable => anyhow::bail!("desktop signing key unavailable"),
    }
}

fn checked_marker(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            check_private_file(path)?;
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("checking the local desktop opt-in"),
    }
}

fn read_at(state: &Path, enrollment: Enrollment) -> Result<LocalOptIn> {
    let path = enrollment.path(state);
    if !checked_marker(&path)? {
        return Ok(LocalOptIn::Disabled);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .context("opening the local desktop opt-in")?;
    let mut record = [0; 48];
    file.read_exact(&mut record)
        .context("reading the local desktop opt-in")?;
    ensure!(
        file.read(&mut [0; 1])? == 0,
        "invalid desktop opt-in record"
    );
    Ok(LocalOptIn::Enabled(enrollment.decode(record)?))
}

pub(super) fn read(state_dir: &Path, organization_id: Uuid, device_id: Uuid) -> Result<LocalOptIn> {
    let (state, enrollment) = protected_enrollment(state_dir)?;
    ensure!(
        enrollment
            == Enrollment {
                organization_id,
                device_id
            },
        "the local desktop opt-in belongs to another enrollment"
    );
    read_at(&state, enrollment)
}

pub fn local_opt_in_status(state_dir: &Path) -> Result<bool> {
    let (state, enrollment) = protected_enrollment(state_dir)?;
    Ok(read_at(&state, enrollment)?.is_enabled())
}

pub fn configure_local_opt_in(state_dir: &Path, allow: bool) -> Result<()> {
    let (state, enrollment) = protected_enrollment(state_dir)?;
    configure_at(&state, enrollment, allow)
}

fn configure_at(state: &Path, enrollment: Enrollment, allow: bool) -> Result<()> {
    let path = enrollment.path(state);
    if allow {
        if !read_at(state, enrollment)?.is_enabled() {
            publish_private_file_once(&path, &enrollment.encode(Uuid::new_v4()))?;
        }
        ensure!(
            read_at(state, enrollment)?.is_enabled(),
            "the local desktop opt-in was removed while enabling it"
        );
    } else if checked_marker(&path)? {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("removing the local desktop opt-in"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrollment() -> Enrollment {
        Enrollment {
            organization_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
        }
    }

    #[test]
    fn rejects_custom_state_without_writing() {
        let temp = tempfile::tempdir().unwrap();
        assert!(configure_local_opt_in(temp.path(), true).is_err());
        assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
    }

    #[test]
    #[ignore = "requires an elevated Windows x64 test account and NTFS"]
    fn private_pin_is_enrollment_bound_and_never_enables_consent() {
        use crate::winsec::{create_dir, Created, PRIVATE};
        use base64::{engine::general_purpose::STANDARD, Engine};
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("private");
        assert_eq!(create_dir(&state, PRIVATE).unwrap(), Created::New);
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes();
        let path = state.join("desktop-grant-v1.json");
        let e = enrollment();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "organization_id": e.organization_id,
            "device_id": e.device_id,
            "public_key": STANDARD.encode(key),
        }))
        .unwrap();
        assert!(publish_private_file_once(&path, &bytes).unwrap());
        check_private_file(&path).unwrap();
        assert!(
            read_pin_at(&state, e.organization_id, e.device_id).unwrap()
                == super::super::DesktopAuthority::Pinned(key)
        );
        assert!(read_pin_at(&state, e.organization_id, Uuid::new_v4()).is_err());
        assert!(read_pin_at(&state, Uuid::new_v4(), e.device_id).is_err());
        fs::write(&path, b"invalid").unwrap();
        assert!(read_pin_at(&state, e.organization_id, e.device_id).is_err());
        assert_eq!(read_at(&state, e).unwrap(), LocalOptIn::Disabled);
    }

    #[test]
    fn enrollment_and_generation_are_validated_in_the_record() {
        let enrolled = enrollment();
        let generation = Uuid::from_u128(3);
        let record = enrolled.encode(generation);
        assert_eq!(enrolled.decode(record).unwrap(), generation);
        for other in [
            Enrollment {
                device_id: Uuid::from_u128(4),
                ..enrolled
            },
            Enrollment {
                organization_id: Uuid::from_u128(4),
                ..enrolled
            },
        ] {
            assert!(other.decode(record).is_err());
        }
        assert!(enrolled.decode(enrolled.encode(Uuid::nil())).is_err());
    }

    #[test]
    #[ignore = "requires an elevated Windows x64 test account and NTFS"]
    fn opt_in_is_private_enrollment_scoped_persistent_and_revocable() {
        use crate::winsec::{check_private_dir, create_dir, Created, PRIVATE};

        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("private");
        assert_eq!(create_dir(&state, PRIVATE).unwrap(), Created::New);
        check_private_dir(&state).unwrap();
        let enrolled = enrollment();
        assert_eq!(read_at(&state, enrolled).unwrap(), LocalOptIn::Disabled);
        configure_at(&state, enrolled, true).unwrap();
        let original = read_at(&state, enrolled).unwrap();
        assert!(original.is_enabled());
        check_private_file(&enrolled.path(&state)).unwrap();
        configure_at(&state, enrolled, true).unwrap();
        assert_eq!(read_at(&state, enrolled).unwrap(), original);

        let other = Enrollment {
            device_id: Uuid::from_u128(4),
            ..enrolled
        };
        assert_eq!(read_at(&state, other).unwrap(), LocalOptIn::Disabled);
        configure_at(&state, other, true).unwrap();
        let other_opt_in = read_at(&state, other).unwrap();
        assert!(other_opt_in.is_enabled());
        configure_at(&state, enrolled, false).unwrap();
        assert_eq!(read_at(&state, enrolled).unwrap(), LocalOptIn::Disabled);
        assert_eq!(read_at(&state, other).unwrap(), other_opt_in);
        configure_at(&state, enrolled, true).unwrap();
        assert_ne!(read_at(&state, enrolled).unwrap(), original);

        let path = enrolled.path(&state);
        fs::write(path, b"invalid").unwrap();
        assert!(read_at(&state, enrolled).is_err());
        assert!(configure_at(&state, enrolled, true).is_err());
        configure_at(&state, enrolled, false).unwrap();
        assert_eq!(read_at(&state, enrolled).unwrap(), LocalOptIn::Disabled);
    }
}
