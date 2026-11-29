use super::queue_poll::Poll;
use super::*;
use crate::service_work::WorkGate;
use flyw8t_protocol::script::WindowsExecutionAccount;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const QUEUED: &str = "queued.json";
const CONTROLLER: &str = "controller.exe";
static POLL: Mutex<Poll> = Mutex::new(Poll::new());

/// Persist an explicitly staged signed bundle until the service can authenticate and apply it.
pub fn stage(
    state: &Path,
    manifest: &Path,
    artifact: &Path,
    rollback_manifest: &Path,
    rollback_artifact: &Path,
) -> Result<()> {
    let installation = Installation::open(state)?;
    installation.require_idle()?;
    let queued = installation.root.join(QUEUED);
    let previous: Option<Plan> = read_optional_json(&queued)?;
    let (plan, staging) = prepare(
        &installation,
        manifest,
        artifact,
        rollback_manifest,
        rollback_artifact,
    )?;
    let staged = (|| {
        prepare_controller(&installation, &plan, &staging)?;
        let prepared = staging.join(QUEUED);
        ensure!(
            winsec::publish_private_file_once(&prepared, &serde_json::to_vec(&plan)?)?,
            "the queued release receipt already exists"
        );
        move_file(&prepared, &queued, true).context("publishing the staged agent update receipt")
    })();
    if let Err(error) = staged {
        cleanup_preparation(&staging);
        return Err(error);
    }
    if let Some(previous) = previous {
        cleanup_preparation(&installation.root.join(previous.id.to_string()));
    }
    println!(
        "Staged signed update {} (SHA-256 {}) for {}. The installed service will check fleet eligibility after it connects.",
        plan.candidate.version,
        hex::encode(plan.candidate.sha256.0),
        plan.device
    );
    Ok(())
}

fn prepare_controller(installation: &Installation, plan: &Plan, staging: &Path) -> Result<()> {
    // The service's installed image stays mapped during a normal restart. A second
    // process must execute from a separate protected copy of the signed baseline.
    let target = installation.root.join(CONTROLLER);
    if target.try_exists()? && matches_release(&installed_bytes(&target)?, &plan.previous)? {
        return Ok(());
    }
    let bytes = installed_bytes(&staging.join(PREVIOUS))?;
    ensure!(
        matches_release(&bytes, &plan.previous)?,
        "the controller bytes differ from the verified fallback"
    );
    let replacement = staging.join(CONTROLLER);
    write_new(&replacement, &bytes)?;
    replace(&replacement, &target).context("preparing the protected update controller")
}

/// Entry point for the protected copy launched by the authenticated Windows service.
pub async fn apply_queued(state: &Path) -> Result<()> {
    ensure!(
        crate::runner::current_windows_execution_account()
            == Some(WindowsExecutionAccount::LocalSystem)
            && std::env::current_exe()?
                .canonicalize()?
                .as_os_str()
                .eq_ignore_ascii_case(staging_root()?.join(CONTROLLER).canonicalize()?.as_os_str()),
        "queued update installation runs only from the protected LocalSystem controller"
    );
    let result = apply_verified_queue(state).await;
    if let Err(error) = &result {
        winsec::event_log_warning(&format!("flyw8t agent update: {error:#}"));
    }
    result
}

async fn apply_verified_queue(state: &Path) -> Result<()> {
    let installation = Installation::open(state)?;
    installation.require_idle()?;
    installation.require_running()?;
    let queued = installation.root.join(QUEUED);
    let Some(plan): Option<Plan> = read_optional_json(&queued)? else {
        return Ok(());
    };
    let staging = installation.root.join(plan.id.to_string());
    let verified = installation.verify_bundle(&staging, plan.id, installation.device()?)?;
    ensure!(verified == plan, "the queued bundle changed after staging");

    // Eligibility failures keep the protected bundle queued. Once a genuine
    // attempt begins, moving its record consumes the queue before the service stops.
    if installation.policy(&plan).await? != AgentUpdatePolicy::Enabled {
        return Ok(());
    }
    // This is the controller's own reservation. If work started after the launch
    // reservation was released, leave the queue intact and try a later check-in.
    // Keep the lock through SCM stop, replacement, and confirmed reconnect.
    let Some(_reservation) = WorkGate::existing(state)?.try_replace()? else {
        return Ok(());
    };
    if installation.service.query_status()?.current_state != ServiceState::Running {
        return Ok(());
    }
    move_file(&queued, &installation.root.join(PENDING), false)
        .context("committing the queued update and its recovery record")?;
    installation.apply_pending(&plan, &staging)
}

/// Schedule a small, bounded check only from an authenticated service session.
pub(crate) fn consider_queued(device: Uuid, work_gate: WorkGate) {
    if !POLL.lock().unwrap().start(Instant::now()) {
        return;
    }
    if let Err(error) = std::thread::Builder::new()
        .name("flyw8t-update-queue".into())
        .spawn(move || {
            if let Err(error) = launch_controller(device, &work_gate) {
                tracing::warn!(%error, "queued agent update check failed");
            }
            POLL.lock().unwrap().finish();
        })
    {
        tracing::warn!(%error, "could not start a queued agent update check");
        POLL.lock().unwrap().finish();
    }
}

fn launch_controller(device: Uuid, work_gate: &WorkGate) -> Result<()> {
    let root = staging_root()?;
    let queued = root.join(QUEUED);
    if root.join(PENDING).try_exists()? || !queued.try_exists()? {
        return Ok(());
    }
    winsec::check_tree(&root, true)?;
    let Some(plan): Option<Plan> = read_optional_json(&queued)? else {
        return Ok(());
    };
    if plan.device != device || plan.previous.version != AGENT_VERSION {
        return Ok(());
    }
    let state = crate::config::default_state_dir()?;
    let key = update_verify::key_pin::load(&state)?.context("the local release key is unpinned")?;
    let path = root.join(CONTROLLER);
    let manifest = root.join(plan.id.to_string()).join(PREVIOUS_MANIFEST);
    let controller = update_verify::check_rollback(&manifest, &path, &key)?;
    ensure!(
        controller == plan.previous,
        "the controller does not match the verified release"
    );

    let Some(launch_reservation) = work_gate.try_replace()? else {
        return Ok(());
    };
    let mut child = Command::new(&path)
        .arg("update-apply-queued")
        .current_dir(&root)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("starting the protected Windows update controller")?;
    // Do not carry the service's reservation across the child's SCM stop.
    // The controller acquires its own lock before changing the durable queue.
    drop(launch_reservation);
    let status = child
        .wait()
        .context("waiting for the protected Windows update controller")?;
    ensure!(
        status.success(),
        "the protected Windows update controller exited with {status}"
    );
    Ok(())
}
