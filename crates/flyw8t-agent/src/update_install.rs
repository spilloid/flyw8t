//! Locally administered replacement of the registered Windows agent service.

mod baseline;
mod queue;
mod queue_poll;
mod receipt;
mod setup;
pub(crate) use queue::consider_update;
pub use queue::{apply_queued, stage};
pub use setup::{check_setup_repair, upgrade_from_setup};

use crate::service_work::WorkGate;
use crate::{connection, service, update_verify, winsec, AgentConfig, AGENT_VERSION};
use anyhow::{bail, ensure, Context, Result};
use flyw8t_protocol::agent_update::{
    Release, SignedRelease, MAX_MANIFEST_BYTES, MAX_WINDOWS_AGENT_BYTES,
};
use flyw8t_protocol::messages::AgentUpdatePolicy;
use receipt::{Attempt, CandidateProgress, Receipt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

const PENDING: &str = "pending.json";
const ATTEMPT: &str = "attempt.json";
const CANDIDATE_MOVE: &str = "candidate-move.json";
const NEXT: &str = "candidate.exe";
const NEXT_MANIFEST: &str = "candidate.json";
const PREVIOUS: &str = "fallback.exe";
const PREVIOUS_MANIFEST: &str = "fallback.json";
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(250);

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    id: Uuid,
    device: Uuid,
    previous: Release,
    candidate: Release,
}

struct Installation {
    root: PathBuf,
    executable: PathBuf,
    service: Service,
    config: AgentConfig,
    key: [u8; 32],
    _lock: File,
}

enum InstallationUse {
    Replacement,
    BaselineImport,
    ServiceStaging,
}

impl Installation {
    fn open(state_dir: &Path) -> Result<Self> {
        Self::open_for(state_dir, InstallationUse::Replacement)
    }

    fn open_for(state_dir: &Path, purpose: InstallationUse) -> Result<Self> {
        ensure!(
            crate::config::is_default_state_dir(state_dir)?,
            "Windows agent replacement uses only the default state directory"
        );
        let state_dir = crate::config::default_state_dir()?;
        winsec::check_private_dir(state_dir.parent().context("missing state root")?)?;
        winsec::check_private_dir(&state_dir)?;
        let executable = service::install_path()?;
        let running_installed_image = std::env::current_exe()?
            .canonicalize()?
            .as_os_str()
            .eq_ignore_ascii_case(executable.canonicalize()?.as_os_str());
        let staging_service = match purpose {
            InstallationUse::Replacement => {
                ensure!(
                    !running_installed_image,
                    "run the updater from a separate verified agent copy outside the installation folder"
                );
                None
            }
            InstallationUse::BaselineImport => None,
            InstallationUse::ServiceStaging => {
                ensure!(
                    running_installed_image
                        && service::in_dispatcher()
                        && crate::runner::current_windows_execution_account()
                            == Some(flyw8t_protocol::script::WindowsExecutionAccount::LocalSystem),
                    "download staging requires the installed LocalSystem service"
                );
                let registered = service::open_standard_service(
                    &executable,
                    &state_dir,
                    ServiceAccess::empty(),
                )?;
                Self::require_current_service(&registered)?;
                Some(registered)
            }
        };
        let root = staging_root()?;
        let lock = lock_replacement(&root)?;
        ensure!(
            !setup::pending(&root)?,
            "a Setup upgrade is unfinished; reopen Windows Setup to finish or recover it"
        );
        let service = match staging_service {
            Some(service) => service,
            None => {
                let access = match purpose {
                    InstallationUse::Replacement => ServiceAccess::STOP,
                    _ => ServiceAccess::empty(),
                };
                service::open_standard_service(&executable, &state_dir, access)?
            }
        };
        let key = update_verify::key_pin::load(&state_dir)?
            .context("pin the release public key before replacing the installed agent")?;
        let config = AgentConfig::load(&state_dir)?;
        Ok(Self {
            root,
            executable,
            service,
            config,
            key,
            _lock: lock,
        })
    }

    fn device(&self) -> Result<Uuid> {
        self.config
            .device_id
            .context("the installed agent is not enrolled")
    }

    fn require_current_service(service: &Service) -> Result<()> {
        let status = service.query_status()?;
        ensure!(
            status.current_state == ServiceState::Running
                && status.process_id == Some(std::process::id()),
            "only the running registered Flyw8t service may stage a downloaded release"
        );
        Ok(())
    }

    fn pending(&self) -> Result<Option<Plan>> {
        read_optional_json(&self.root.join(PENDING))
    }

    fn finish(&self, staging: &Path, manifest_name: &str, release: &Release) -> Result<()> {
        let manifest = read_bounded(&staging.join(manifest_name), MAX_MANIFEST_BYTES)?;
        self.retain_baseline(&manifest, release)?;
        // The exact-image record is durable before the recovery record is consumed. If the
        // updater stops here, recovery can still restore the previous image and retain its own record.
        move_file(
            &self.root.join(PENDING),
            &staging.join("finished.json"),
            false,
        )?;
        if let Err(error) = fs::remove_dir_all(staging) {
            tracing::warn!(%error, "could not remove completed agent update staging files");
        }
        Ok(())
    }

    fn finish_rollback(&self, plan: &Plan, staging: &Path) -> Result<()> {
        if candidate_progress(plan, staging)? == CandidateProgress::Moved {
            plan.candidate.validate_metadata()?;
            let rejected = baseline::rejected_path(&self.root, &plan.candidate);
            if !winsec::publish_private_file_once(&rejected, &serde_json::to_vec(&plan.candidate)?)?
            {
                winsec::check_private_file(&rejected)?;
            }
        }
        self.finish(staging, PREVIOUS_MANIFEST, &plan.previous)
    }

    fn finalize_interrupted_reconnect(&self, device: Uuid) -> Result<()> {
        let Some(plan) = self.pending()? else {
            return Ok(());
        };
        ensure!(
            device == self.device()? && device == plan.device,
            "the enrolled device changed during the interrupted replacement"
        );
        let staging = self.root.join(plan.id.to_string());
        winsec::check_tree(&staging, true)?;
        let (manifest, release) = if AGENT_VERSION == plan.candidate.version {
            (NEXT_MANIFEST, &plan.candidate)
        } else if AGENT_VERSION == plan.previous.version {
            (PREVIOUS_MANIFEST, &plan.previous)
        } else {
            bail!("this service version is outside the interrupted update plan");
        };
        // The service reached its authenticated poll and is the registered running
        // SCM process. The signed manifest verifies the exact installed bytes again.
        let installed =
            update_verify::check_rollback(&staging.join(manifest), &self.executable, &self.key)?;
        ensure!(
            &installed == release,
            "the installed release differs from the update plan"
        );
        if manifest == NEXT_MANIFEST {
            self.finish(&staging, manifest, release)?;
        } else {
            match candidate_progress(&plan, &staging)? {
                CandidateProgress::Staged => {
                    let verified = self.verify_bundle(&staging, plan.id, device)?;
                    ensure!(verified == plan, "the interrupted bundle differs from the update plan");
                    ensure!(
                        queue::requeue_interrupted(self, &plan, &staging)?,
                        "the interrupted replacement has no queued origin; use update-recover"
                    );
                    tracing::info!(device_id = %device, version = %plan.candidate.version, "requeued an interrupted update before candidate replacement");
                    return Ok(());
                }
                CandidateProgress::Moved => self.finish_rollback(&plan, &staging)?,
                CandidateProgress::Unknown => bail!("the interrupted candidate's installation progress is unknown; use update-recover"),
            }
        }
        tracing::info!(device_id = %device, version = %release.version, "finalized an interrupted update after authenticated reconnect");
        Ok(())
    }

    fn retain_baseline(&self, manifest: &[u8], release: &Release) -> Result<()> {
        let image = installed_bytes(&self.executable)?;
        baseline::verify(manifest, release, &self.key, &image)?;
        let path = baseline::path(&self.root, release);
        if !winsec::publish_private_file_once(&path, manifest)? {
            winsec::check_private_file(&path)?;
            let recorded = read_bounded(&path, MAX_MANIFEST_BYTES)?;
            baseline::verify(&recorded, release, &self.key, &image)?;
        }
        Ok(())
    }

    fn restart_and_confirm(&self, staging: &Path, version: &str) -> Result<u32> {
        let device = self.device()?;
        let attempt = Attempt {
            id: Uuid::new_v4(),
            version: version.to_owned(),
        };
        let prepared = staging.join(format!("attempt-{}.json", attempt.id));
        ensure!(
            winsec::publish_private_file_once(&prepared, &serde_json::to_vec(&attempt)?)?,
            "a reconnect attempt is already staged"
        );
        move_file(&prepared, &staging.join(ATTEMPT), true)?;
        start_and_confirm(&self.service, staging, device, &attempt)
    }

    fn restore(&self, plan: &Plan, staging: &Path) -> Result<u32> {
        ensure!(
            plan.device == self.device()?,
            "the enrolled device changed during the replacement"
        );
        // The durable plan was published only after Authenticode checked these bytes.
        // Recheck the signed digest so recovery can proceed if connectivity was lost.
        let fallback = SignedRelease::parse(&read_bounded(
            &staging.join(PREVIOUS_MANIFEST),
            MAX_MANIFEST_BYTES,
        )?)?;
        let verified_bytes = installed_bytes(&staging.join(PREVIOUS))?;
        fallback.verify_release(&self.key, &plan.previous.version, &verified_bytes)?;
        ensure!(
            fallback.release == plan.previous,
            "the staged fallback does not match this update"
        );
        let installed = installed_bytes(&self.executable)?;
        let restore = if matches_release(&installed, &plan.previous)? {
            None
        } else {
            ensure!(
                matches_release(&installed, &plan.candidate)?,
                "the installed agent changed outside this update"
            );
            let path = staging.join(format!("restore-{}.exe", Uuid::new_v4()));
            write_new(&path, &verified_bytes)?;
            winsec::check_tree(staging, true)?;
            Some(path)
        };
        stop(&self.service)?;
        if let Some(path) = restore {
            replace(&path, &self.executable)?;
        }
        ensure!(
            matches_release(&installed_bytes(&self.executable)?, &plan.previous)?,
            "the installed fallback did not match the verified digest"
        );
        self.restart_and_confirm(staging, &plan.previous.version)
    }
}

/// Import a signed manifest for the exact registered Windows agent after a managed install.
pub fn import_baseline(state: &Path, manifest: &Path) -> Result<Release> {
    let installation = Installation::open_for(state, InstallationUse::BaselineImport)?;
    installation.require_idle()?;
    installation.device()?;
    let release =
        update_verify::check_rollback(manifest, &installation.executable, &installation.key)?;
    let manifest = read_bounded(manifest, MAX_MANIFEST_BYTES)?;
    installation.retain_baseline(&manifest, &release)?;
    Ok(release)
}

/// Replace the installed service image with a signed candidate after a fresh policy decision.
pub async fn apply(
    state: &Path,
    manifest: &Path,
    artifact: &Path,
    rollback_manifest: &Path,
    rollback_artifact: &Path,
) -> Result<()> {
    let installation = Installation::open(state)?;
    installation.require_idle()?;
    installation.require_running()?;
    let (plan, staging) = prepare(
        &installation,
        manifest,
        artifact,
        rollback_manifest,
        rollback_artifact,
    )?;
    let prepared = async {
        match installation.policy(&plan).await? {
            AgentUpdatePolicy::Enabled => {}
            AgentUpdatePolicy::OrganizationPaused => {
                bail!("the organization has paused automatic agent updates")
            }
            AgentUpdatePolicy::DeviceOptedOut => {
                bail!("this device has opted out of automatic agent updates")
            }
        }
        let reservation = WorkGate::reserve_if_present(state)?;
        installation.require_running()?;
        ensure!(
            winsec::publish_private_file_once(
                &installation.root.join(PENDING),
                &serde_json::to_vec(&plan)?
            )?,
            "an agent replacement is already pending"
        );
        Ok::<_, anyhow::Error>(reservation)
    }
    .await;
    let _reservation = match prepared {
        Ok(reservation) => reservation,
        Err(error) => {
            cleanup_preparation(&staging);
            return Err(error);
        }
    };
    installation.apply_pending(&plan, &staging)
}

fn prepare(
    installation: &Installation,
    manifest: &Path,
    artifact: &Path,
    rollback_manifest: &Path,
    rollback_artifact: &Path,
) -> Result<(Plan, PathBuf)> {
    prepare_bundle(installation, |staging| {
        copy_bounded(manifest, &staging.join(NEXT_MANIFEST), MAX_MANIFEST_BYTES)?;
        copy_bounded(artifact, &staging.join(NEXT), MAX_WINDOWS_AGENT_BYTES)?;
        copy_bounded(
            rollback_manifest,
            &staging.join(PREVIOUS_MANIFEST),
            MAX_MANIFEST_BYTES,
        )?;
        copy_bounded(
            rollback_artifact,
            &staging.join(PREVIOUS),
            MAX_WINDOWS_AGENT_BYTES,
        )
    })
}

fn prepare_bundle(
    installation: &Installation,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<(Plan, PathBuf)> {
    let device = installation.device()?;
    let id = Uuid::new_v4();
    let staging = installation.root.join(id.to_string());
    ensure!(
        winsec::create_dir(&staging, winsec::READABLE)? == winsec::Created::New,
        "cannot create a fresh staging directory"
    );
    let result = (|| {
        populate(&staging)?;
        let plan = installation.verify_bundle(&staging, id, device)?;
        Ok::<_, anyhow::Error>((plan, staging.clone()))
    })();
    if result.is_err() {
        cleanup_preparation(&staging);
    }
    result
}

fn cleanup_preparation(staging: &Path) {
    if let Err(error) = fs::remove_dir_all(staging) {
        tracing::warn!(%error, "could not remove unused agent update staging files");
    }
}

impl Installation {
    fn require_idle(&self) -> Result<()> {
        ensure!(
            self.pending()?.is_none(),
            "an unfinished change is staged; run update-recover from the original release copy"
        );
        Ok(())
    }

    fn require_running(&self) -> Result<()> {
        ensure!(
            self.service.query_status()?.current_state == ServiceState::Running,
            "start the current registered service before replacing it"
        );
        Ok(())
    }

    async fn policy(&self, plan: &Plan) -> Result<AgentUpdatePolicy> {
        connection::observe_update_policy(&self.config, plan.candidate.clone())
            .await
            .context("cannot confirm fleet eligibility for the verified candidate")
    }

    fn verify_bundle(&self, staging: &Path, id: Uuid, device: Uuid) -> Result<Plan> {
        winsec::check_tree(staging, true)?;
        let previous = update_verify::check_rollback(
            &staging.join(PREVIOUS_MANIFEST),
            &staging.join(PREVIOUS),
            &self.key,
        )?;
        ensure!(
            matches_release(&installed_bytes(&self.executable)?, &previous)?,
            "the fallback must match the currently installed signed agent exactly"
        );
        let candidate =
            update_verify::check(&staging.join(NEXT_MANIFEST), &staging.join(NEXT), &self.key)?;
        Ok(Plan {
            id,
            device,
            previous,
            candidate,
        })
    }

    fn apply_pending(&self, plan: &Plan, staging: &Path) -> Result<()> {
        let upgrade = (|| {
            stop(&self.service)?;
            ensure!(
                matches_release(&installed_bytes(&self.executable)?, &plan.previous)?,
                "the installed image changed while the update was prepared"
            );
            let move_record = staging.join(CANDIDATE_MOVE);
            if !winsec::publish_private_file_once(
                &move_record,
                &serde_json::to_vec(&plan.candidate)?,
            )? {
                ensure!(
                    read_optional_json::<Release>(&move_record)?.as_ref() == Some(&plan.candidate),
                    "the captured candidate move differs from the update plan"
                );
            }
            replace(&staging.join(NEXT), &self.executable)?;
            ensure!(
                matches_release(&installed_bytes(&self.executable)?, &plan.candidate)?,
                "the installed candidate did not match the verified digest"
            );
            self.restart_and_confirm(staging, &plan.candidate.version)
        })();
        match upgrade {
        Ok(pid) => {
            self.finish(staging, NEXT_MANIFEST, &plan.candidate).context(
                "the candidate authenticated but the recovery record could not be finalized",
            )?;
            println!("Installed {} (SHA-256 {}) and verified an authenticated reconnect from service process {pid} for {}.", plan.candidate.version, hex::encode(plan.candidate.sha256.0), plan.device);
            Ok(())
        }
        Err(upgrade) => match self.restore(plan, staging) {
            Ok(pid) => {
                self.finish_rollback(plan, staging).context(
                    "the signed fallback authenticated but the recovery record could not be finalized",
                )?;
                bail!(
                    "update failed: {upgrade:#}. Restored signed {} (SHA-256 {}) and verified an authenticated reconnect from service process {pid} for {}",
                    plan.previous.version, hex::encode(plan.previous.sha256.0), plan.device
                );
            }
            Err(fallback) => bail!(
                "update failed: {upgrade:#}. Fallback is unconfirmed: {fallback:#}. Evidence and signed fallback remain staged at {}",
                staging.display()
            ),
        },
    }
    }
}

/// Complete recovery of a pending or interrupted replacement from its signed fallback.
pub fn recover(state: &Path) -> Result<()> {
    let installation = Installation::open(state)?;
    let plan = installation
        .pending()?
        .context("no pending agent replacement to recover")?;
    let staging = installation.root.join(plan.id.to_string());
    winsec::check_tree(&staging, true)?;
    let _reservation = WorkGate::reserve_if_present(state)?;
    let pid = installation.restore(&plan, &staging)?;
    installation.finish_rollback(&plan, &staging)?;
    println!("Restored signed {} (SHA-256 {}) and verified an authenticated reconnect from service process {pid} for {}.", plan.previous.version, hex::encode(plan.previous.sha256.0), plan.device);
    Ok(())
}

/// Record reconnect evidence only after the installed service completes its normal handshake.
pub(crate) fn record_reconnect(device: Uuid) -> Result<()> {
    let root = staging_root()?;
    setup::record_reconnect(&root, device)?;

    let pending = root.join(PENDING);
    if !pending.try_exists()? {
        return Ok(());
    }
    winsec::check_tree(&root, true)?;
    let Some(plan): Option<Plan> = read_optional_json(&pending)? else {
        return Ok(());
    };
    if plan.device != device {
        return Ok(());
    }
    record_attempt(&root.join(plan.id.to_string()), device)
}

fn record_attempt(staging: &Path, device: Uuid) -> Result<()> {
    let Some(attempt): Option<Attempt> = read_optional_json(&staging.join(ATTEMPT))? else {
        return Ok(());
    };
    if attempt.version != AGENT_VERSION {
        return Ok(());
    }
    let evidence = Receipt {
        attempt: attempt.id,
        device,
        version: AGENT_VERSION.into(),
        pid: std::process::id(),
    };
    // A reconnect after an SCM restart with a new process must supersede an older process's receipt.
    crate::config::write_atomic(
        &receipt_path(staging, attempt.id),
        &serde_json::to_vec(&evidence)?,
    )
}

fn lock_replacement(root: &Path) -> Result<File> {
    ensure!(
        winsec::ensure_dir(root, winsec::READABLE)?,
        "agent replacement requires an elevated Administrator session"
    );
    let lock_path = root.join("replacement.lock");
    winsec::publish_private_file_once(&lock_path, b"")?;
    winsec::check_private_file(&lock_path)?;
    let lock = OpenOptions::new().write(true).open(lock_path)?;
    lock.try_lock()
        .context("another Windows agent replacement holds the update lock")?;
    Ok(lock)
}

fn start_and_confirm(
    service: &Service,
    staging: &Path,
    device: Uuid,
    attempt: &Attempt,
) -> Result<u32> {
    service::start_registered_service(service)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        let status = service.query_status()?;
        if status.current_state == ServiceState::Running {
            if let Some(pid) = status.process_id {
                let receipt: Option<Receipt> =
                    read_optional_json(&receipt_path(staging, attempt.id))?;
                if receipt.is_some_and(|receipt| receipt.matches(attempt, device, pid)) {
                    return Ok(pid);
                }
            }
        }
        ensure!(
            !matches!(
                status.current_state,
                ServiceState::Stopped | ServiceState::StopPending
            ),
            "the replacement service stopped before its authenticated reconnect"
        );
        ensure!(
            Instant::now() < deadline,
            "no authenticated service reconnect within 90 seconds"
        );
        std::thread::sleep(POLL);
    }
}

fn staging_root() -> Result<PathBuf> {
    // Same protected volume as the standard installed executable, without adding state
    // to a program folder that the enrollment installer expects to contain only the agent.
    Ok(winsec::program_files()?.join("flyw8t-agent-update"))
}

fn candidate_progress(plan: &Plan, staging: &Path) -> Result<CandidateProgress> {
    let recorded: Option<Release> = read_optional_json(&staging.join(CANDIDATE_MOVE))?;
    ensure!(
        recorded
            .as_ref()
            .is_none_or(|release| release == &plan.candidate),
        "the captured candidate move differs from the update plan"
    );
    Ok(CandidateProgress::inspect(
        staging.join(NEXT).try_exists()?,
        recorded.is_some(),
    ))
}

fn receipt_path(staging: &Path, attempt: Uuid) -> PathBuf {
    staging.join(format!("connected-{attempt}.json"))
}

fn read_optional_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match read_bounded(path, MAX_MANIFEST_BYTES) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected a regular input file");
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        (1..=limit).contains(&bytes.len()),
        "update file size is outside its limit"
    );
    Ok(bytes)
}

fn copy_bounded(from: &Path, to: &Path, limit: usize) -> Result<()> {
    let bytes = read_bounded(from, limit)?;
    write_new(to, &bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(
        winsec::publish_readable_file_once(path, bytes)?,
        "an update staging file already exists"
    );
    Ok(())
}

fn installed_bytes(path: &Path) -> Result<Vec<u8>> {
    read_bounded(path, MAX_WINDOWS_AGENT_BYTES)
}

fn matches_release(bytes: &[u8], expected: &Release) -> Result<bool> {
    Ok(Release::from_artifact(expected.version.clone(), bytes)? == *expected)
}

fn stop(service: &Service) -> Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    let mut requested = false;
    loop {
        match service.query_status()?.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::Running | ServiceState::Paused if !requested => {
                service
                    .stop()
                    .context("stopping the registered Windows agent service")?;
                requested = true;
            }
            _ => {}
        }
        ensure!(
            Instant::now() < deadline,
            "the Windows agent service did not stop within 30 seconds"
        );
        std::thread::sleep(POLL);
    }
}

fn move_file(from: &Path, to: &Path, replace: bool) -> std::io::Result<()> {
    let from = from
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let to = to.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: Both paths are live, terminated UTF-16 strings.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn replace(from: &Path, to: &Path) -> Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        match move_file(from, to, true) {
            Ok(()) => return Ok(()),
            Err(error)
                if Instant::now() < deadline
                    && matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_LOCK_VIOLATION | ERROR_SHARING_VIOLATION)
                    ) =>
            {
                // The SCM can report Stopped before process teardown releases the executable.
                std::thread::sleep(POLL);
            }
            Err(error) => return Err(error).context("replacing the stopped Windows service image"),
        }
    }
}
