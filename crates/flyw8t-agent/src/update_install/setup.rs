//! An elevated enrollment package can replace the agent for its existing enrollment.
use super::*;
use flyw8t_protocol::agent_update::{release_version, windows_build_version};
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::process::Command;
use windows_sys::Win32::{
    Storage::FileSystem::FILE_SHARE_READ, System::Threading::CREATE_NO_WINDOW,
};

const DIRECTORY: &str = "setup-replacement";
const PLAN: &str = "plan.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupPlan {
    device: Uuid,
    previous: Release,
    candidate: Release,
    enable_terminal: bool,
}

pub(super) fn pending(root: &Path) -> Result<bool> {
    Ok(root.join(DIRECTORY).join(PLAN).try_exists()?)
}

/// A stale package must not overwrite a newer retained binary during service repair.
pub fn check_setup_repair() -> Result<()> {
    let exe = service::install_path()?;
    if exe.try_exists()? {
        winsec::check_tree(
            exe.parent()
                .context("the agent has no installation folder")?,
            true,
        )?;
        if let Some(version) = windows_build_version(&installed_bytes(&exe)?) {
            ensure!(
                release_version(version)? <= release_version(AGENT_VERSION)?,
                "download a Setup package at least as new as the installed agent ({version}) to repair the service"
            );
        }
    }
    Ok(())
}

/// Upgrade a registered installation from an explicitly opened Setup package.
/// Returns the previous and installed versions when a replacement is verified.
pub fn upgrade_from_setup(
    cfg: &AgentConfig,
    source: impl Read,
    background_terminal: bool,
) -> Result<Option<(String, String)>> {
    let root = staging_root()?;
    let _lock = lock_replacement(&root)?;
    ensure!(
        !root.join(PENDING).try_exists()? && !root.join(queue::QUEUED).try_exists()?,
        "an agent update is already staged. Finish or recover it before running Setup"
    );
    let device = cfg
        .device_id
        .context("the installed agent is not enrolled")?;
    let exe = service::install_path()?;
    let service = service::open_standard_service(&exe, &cfg.state_dir, ServiceAccess::STOP)?;
    let staging = root.join(DIRECTORY);
    if staging.try_exists()? {
        winsec::check_tree(&staging, true)?;
        if let Some(plan) = read_optional_json::<SetupPlan>(&staging.join(PLAN))? {
            let _reservation = WorkGate::reserve_if_present(&cfg.state_dir)?;
            ensure!(
                plan.device == device,
                "the pending Setup upgrade belongs to a different enrollment"
            );
            let attempt = read_optional_json::<Attempt>(&staging.join(ATTEMPT))?;
            let status = service.query_status()?;
            let verified = match (attempt, status.current_state, status.process_id) {
                (Some(attempt), ServiceState::Running, Some(pid)) => {
                    read_optional_json::<Receipt>(&receipt_path(&staging, attempt.id))?
                        .is_some_and(|receipt| receipt.matches(&attempt, device, pid))
                }
                _ => false,
            };
            if verified && matches_release(&installed_bytes(&exe)?, &plan.candidate)? {
                finish(cfg, &staging, &plan)?;
                if plan.candidate.version == AGENT_VERSION {
                    return Ok(Some((plan.previous.version, plan.candidate.version)));
                }
            } else {
                restore(&service, &exe, &staging, &plan)?;
            }
        }
        if staging.try_exists()? {
            clear_staging(&staging)?;
        }
    }

    let mut candidate = Vec::new();
    source
        .take(MAX_WINDOWS_AGENT_BYTES as u64 + 1)
        .read_to_end(&mut candidate)?;
    let installed = installed_bytes(&exe)?;
    if candidate == installed {
        return Ok(None);
    }

    let previous = installed_release(&exe, &installed)?;
    let candidate_release = Release::from_artifact(AGENT_VERSION.into(), &candidate)?;
    candidate_release.check_update_image(&candidate)?;
    let previous_version = release_version(&previous.version)?;
    if previous_version >= release_version(AGENT_VERSION)? {
        return Ok(None);
    }

    let _reservation = WorkGate::reserve_if_present(&cfg.state_dir)?;
    ensure!(
        winsec::ensure_dir(&staging, winsec::READABLE)?,
        "Setup needs administrator privileges to stage an upgrade"
    );
    let candidate_path = staging.join(NEXT);
    write_new(&candidate_path, &candidate)?;
    verify_image(&candidate_path).context("verifying the publisher of the Setup agent")?;
    write_new(&staging.join(PREVIOUS), &installed)?;
    let plan = SetupPlan {
        device,
        previous,
        candidate: candidate_release,
        // Releases before 0.3.0 had no terminal policy to preserve.
        enable_terminal: background_terminal && previous_version < release_version("0.3.0")?,
    };
    let attempt = Attempt {
        id: Uuid::new_v4(),
        version: AGENT_VERSION.into(),
    };
    winsec::publish_private_file_once(&staging.join(ATTEMPT), &serde_json::to_vec(&attempt)?)?;
    winsec::publish_private_file_once(&staging.join(PLAN), &serde_json::to_vec(&plan)?)?;

    let replacement = (|| {
        stop(&service)?;
        replace(&candidate_path, &exe)?;
        start_and_confirm(&service, &staging, device, &attempt)
    })();
    if let Err(error) = replacement {
        restore(&service, &exe, &staging, &plan).with_context(|| {
            format!(
                "Setup upgrade failed ({error:#}). Recovery files are in {}",
                staging.display()
            )
        })?;
        clear_staging(&staging)?;
        return Err(error).context(
            "Setup restored the previous agent and confirmed the Windows service is running",
        );
    }

    finish(cfg, &staging, &plan)?;
    Ok(Some((plan.previous.version, plan.candidate.version)))
}

fn installed_release(exe: &Path, bytes: &[u8]) -> Result<Release> {
    verify_image(exe).context("verifying the publisher of the installed agent")?;
    let version = match windows_build_version(bytes) {
        Some(version) => version.to_owned(),
        None => {
            // Older released agents predate the embedded build version. Run only the
            // publisher-verified executable from the protected installation folder.
            let output = Command::new(exe)
                .current_dir(
                    exe.parent()
                        .context("the agent has no installation folder")?,
                )
                .arg("--version")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .context("checking the installed agent version")?;
            ensure!(
                output.status.success(),
                "the installed agent did not report its version"
            );
            String::from_utf8(output.stdout)?
                .trim()
                .strip_prefix("flyw8t-agent ")
                .context("the installed file is not a Flyw8t agent")?
                .to_owned()
        }
    };
    Release::from_artifact(version, bytes).map_err(Into::into)
}

fn verify_image(path: &Path) -> Result<()> {
    let image = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    update_verify::verify_publisher(&image)
}

fn restore(service: &Service, exe: &Path, staging: &Path, plan: &SetupPlan) -> Result<()> {
    let installed = installed_bytes(exe)?;
    if !matches_release(&installed, &plan.previous)? {
        ensure!(
            matches_release(&installed, &plan.candidate)?,
            "the installed agent changed outside Setup"
        );
        let fallback = installed_bytes(&staging.join(PREVIOUS))?;
        ensure!(
            matches_release(&fallback, &plan.previous)?,
            "the stored fallback differs from the verified agent"
        );
        let path = staging.join(format!("restore-{}.exe", Uuid::new_v4()));
        write_new(&path, &fallback)?;
        stop(service)?;
        replace(&path, exe)?;
    }
    service::start_registered_service(service)?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    while service.query_status()?.current_state != ServiceState::Running {
        ensure!(
            Instant::now() < deadline,
            "the fallback service did not start"
        );
        std::thread::sleep(POLL);
    }
    Ok(())
}

fn finish(cfg: &AgentConfig, staging: &Path, plan: &SetupPlan) -> Result<()> {
    if plan.enable_terminal {
        crate::terminal::configure_background_policy(&cfg.state_dir, true)?;
    }
    clear_staging(staging)
}

fn clear_staging(staging: &Path) -> Result<()> {
    let completed = staging.with_file_name(format!("setup-finished-{}", Uuid::new_v4()));
    move_file(staging, &completed, false).context("clearing the Setup upgrade record")?;
    if let Err(error) = fs::remove_dir_all(&completed) {
        tracing::warn!(%error, "could not remove completed Setup upgrade files");
    }
    Ok(())
}

pub(super) fn record_reconnect(root: &Path, device: Uuid) -> Result<()> {
    if !pending(root)? {
        return Ok(());
    }
    let staging = root.join(DIRECTORY);
    winsec::check_tree(&staging, true)?;
    if let Some(plan) = read_optional_json::<SetupPlan>(&staging.join(PLAN))? {
        if plan.device == device {
            record_attempt(&staging, device)?;
        }
    }
    Ok(())
}
