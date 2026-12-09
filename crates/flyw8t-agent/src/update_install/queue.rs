use super::queue_poll::Poll;
use super::*;
use crate::service_work::WorkGate;
use flyw8t_protocol::script::WindowsExecutionAccount;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const QUEUED: &str = "queued.json";
const QUEUE_ORIGIN: &str = "queue-origin.json";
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
    publish_queue(&installation, &plan, &staging, true, || Ok(()))?;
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

/// Stage an approved download for the current service. An operator's queued update takes precedence.
fn stage_downloaded(
    state: &Path,
    device: Uuid,
    update: &connection::DownloadedUpdate,
    shutdown: &CancellationToken,
) -> Result<()> {
    let installation = Installation::open_for(state, InstallationUse::ServiceStaging)?;
    ensure!(
        installation.device()? == device,
        "the service enrollment changed after download"
    );
    if shutdown.is_cancelled()
        || installation.pending()?.is_some()
        || installation.root.join(QUEUED).try_exists()?
    {
        return Ok(());
    }

    // Verify the download before creating staging files. The queue's existing verifier then runs
    // native publisher checks on these exact protected copies before a plan can be published.
    update
        .manifest
        .verify(&installation.key, AGENT_VERSION, &update.artifact)?;
    let candidate_manifest = serde_json::to_vec(&update.manifest)?;
    ensure!(
        candidate_manifest.len() <= MAX_MANIFEST_BYTES,
        "the downloaded manifest exceeds its size limit"
    );
    let installed = installed_bytes(&installation.executable)?;
    let previous = Release::from_artifact(AGENT_VERSION.into(), &installed)?;
    let path = baseline::path(&installation.root, &previous);
    winsec::check_private_file(&path)
        .context("the exact installed release needs its protected signed baseline")?;
    let previous_manifest = read_bounded(&path, MAX_MANIFEST_BYTES)?;
    baseline::verify(&previous_manifest, &previous, &installation.key, &installed)?;

    let (plan, staging) = prepare_bundle(&installation, |staging| {
        write_new(&staging.join(NEXT_MANIFEST), &candidate_manifest)?;
        write_new(&staging.join(NEXT), &update.artifact)?;
        write_new(&staging.join(PREVIOUS_MANIFEST), &previous_manifest)?;
        write_new(&staging.join(PREVIOUS), &installed)
    })?;
    publish_queue(&installation, &plan, &staging, false, || {
        ensure!(
            !shutdown.is_cancelled(),
            "the installed service is stopping"
        );
        Installation::require_current_service(&installation.service)
    })
}

fn publish_queue(
    installation: &Installation,
    plan: &Plan,
    staging: &Path,
    replace: bool,
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let staged = (|| {
        prepare_controller(installation, plan, staging)?;
        let prepared = staging.join(QUEUED);
        let receipt = serde_json::to_vec(plan)?;
        ensure!(
            winsec::publish_private_file_once(&staging.join(QUEUE_ORIGIN), &receipt)?
                && winsec::publish_private_file_once(&prepared, &receipt)?,
            "the queued release receipt already exists"
        );
        before_publish()?;
        move_file(&prepared, &installation.root.join(QUEUED), replace)
            .context("publishing the staged agent update receipt")
    })();
    if staged.is_err() {
        cleanup_preparation(staging);
    }
    staged
}

pub(super) fn requeue_interrupted(
    installation: &Installation,
    plan: &Plan,
    staging: &Path,
) -> Result<bool> {
    let Some(origin): Option<Plan> = read_optional_json(&staging.join(QUEUE_ORIGIN))? else {
        return Ok(false);
    };
    ensure!(
        &origin == plan,
        "the interrupted update does not match its queued receipt"
    );
    move_file(
        &installation.root.join(PENDING),
        &installation.root.join(QUEUED),
        false,
    )
    .context("returning the interrupted update to the signed queue")?;
    Ok(true)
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
    let instance = ServiceInstance::from_state_dir(state)?;
    let controller = instance.update_root()?.join(CONTROLLER);
    ensure!(
        crate::runner::current_windows_execution_account()
            == Some(WindowsExecutionAccount::LocalSystem)
            && std::env::current_exe()?
                .canonicalize()?
                .as_os_str()
                .eq_ignore_ascii_case(controller.canonicalize()?.as_os_str()),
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

    // Require SCM to accept this controller's stop. A separate stop which reached
    // SCM first must leave the service alone and preserve the signed queue.
    if let Err(error) = installation.service.stop() {
        move_file(&installation.root.join(PENDING), &queued, false)
            .context("restoring the signed queue after SCM refused the update stop")?;
        return Err(error).context("SCM refused the queued update controller's stop");
    }
    installation.apply_pending(&plan, &staging)
}

/// Schedule a small, bounded check only from an authenticated service session.
pub(crate) fn consider_update(
    config: &AgentConfig,
    device: Uuid,
    work_gate: WorkGate,
    shutdown: CancellationToken,
) {
    if !POLL.lock().unwrap().start(Instant::now()) {
        return;
    }
    let config = config.clone();
    let runtime = tokio::runtime::Handle::current();
    if let Err(error) = std::thread::Builder::new()
        .name("flyw8t-update-poll".into())
        .spawn(move || {
            if let Err(error) = poll(&config, device, &work_gate, &shutdown, &runtime) {
                tracing::warn!(error = %format!("{error:#}"), "agent update check failed");
            }
            POLL.lock().unwrap().finish();
        })
    {
        tracing::warn!(%error, "could not start an agent update check");
        POLL.lock().unwrap().finish();
    }
}

fn poll(
    config: &AgentConfig,
    device: Uuid,
    work_gate: &WorkGate,
    shutdown: &CancellationToken,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    let instance = ServiceInstance::from_state_dir(&config.state_dir)?;
    instance.verify_console(&config.server_url)?;
    let root = instance.update_root()?;
    if shutdown.is_cancelled() || !root.try_exists()? {
        return Ok(());
    }
    winsec::check_tree(&root, true)?;
    if root.join(PENDING).try_exists()? {
        return Installation::open_for(&config.state_dir, InstallationUse::ServiceStaging)?
            .finalize_interrupted_reconnect(device);
    }
    if !root.join(QUEUED).try_exists()? {
        // An endpoint busy with a job or terminal can check again later. Do not keep
        // its work reservation through a network fetch or native signature checks.
        if work_gate.try_replace()?.is_none() {
            return Ok(());
        }
        let Some(key) = download_key(&instance, &root, &config.state_dir)? else {
            return Ok(());
        };
        let update = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => Ok(None),
                result = connection::fetch_approved_windows_update_when(config, AGENT_VERSION, &key, |release| {
                    let rejected = baseline::rejected_path(&root, release);
                    if rejected.try_exists()? {
                        winsec::check_private_file(&rejected)?;
                        return Ok(false);
                    }
                    Ok(true)
                }) => result,
            }
        })?;
        if let Some(update) = update {
            stage_downloaded(&config.state_dir, device, &update, shutdown)?;
        }
    }
    launch_controller(&instance, &root, device, work_gate, shutdown)
}

fn download_key(instance: &ServiceInstance, root: &Path, state: &Path) -> Result<Option<[u8; 32]>> {
    let Some(key) = update_verify::key_pin::load(state)? else {
        return Ok(None);
    };
    let image = installed_bytes(&instance.install_path()?)?;
    let release = Release::from_artifact(AGENT_VERSION.into(), &image)?;
    let path = baseline::path(root, &release);
    if !path.try_exists()? {
        return Ok(None);
    }
    winsec::check_private_file(&path)?;
    baseline::verify(
        &read_bounded(&path, MAX_MANIFEST_BYTES)?,
        &release,
        &key,
        &image,
    )?;
    Ok(Some(key))
}

fn launch_controller(
    instance: &ServiceInstance,
    root: &Path,
    device: Uuid,
    work_gate: &WorkGate,
    shutdown: &CancellationToken,
) -> Result<()> {
    let state = instance.state_dir()?;
    let queued = root.join(QUEUED);
    if shutdown.is_cancelled() || root.join(PENDING).try_exists()? || !queued.try_exists()? {
        return Ok(());
    }
    winsec::check_tree(root, true)?;
    let Some(plan): Option<Plan> = read_optional_json(&queued)? else {
        return Ok(());
    };
    if plan.device != device || plan.previous.version != AGENT_VERSION {
        return Ok(());
    }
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
    let service = service::open_instance_service(instance, ServiceAccess::empty())?;
    if shutdown.is_cancelled() {
        return Ok(());
    }
    Installation::require_current_service(&service)?;
    let mut controller = Command::new(&path);
    controller.arg("update-apply-queued");
    if !instance.is_legacy() {
        controller.arg("--state-dir").arg(&state);
    }
    let mut child = controller
        .current_dir(root)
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
