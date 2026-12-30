//! Explicit, one-shot lab check for a future physical-console worker.
//! This module is compiled only into the Windows agent test binary.

use crate::console_worker::winerror;
use crate::pilot_grant::Authority;
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_protocol::desktop::{PilotFrame, PilotGrant};
use flyw8t_protocol::{script::WindowsExecutionAccount, PhysicalConsoleState};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use windows_service::service::ServiceState;
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::{FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_READ},
    System::{
        RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId},
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
};

#[path = "../../../scripts/windows-secure-desktop-probe/src/frame_result.rs"]
mod frame_result;

const LAB_FOLDER: &str = "flyw8t-winlogon-lab";
const WORKER_NAME: &str = "flyw8t-windows-secure-desktop-probe.exe";
const GRANT_NAME: &str = "winlogon-frame-probe.json";
const LOCK_NAME: &str = "winlogon-frame-probe.lock";
const VIEW_NAME: &str = "vm-preview.json";
const GRANT_SECONDS: u64 = 300;
const MAX_GRANT_BYTES: u64 = 1024;
const MAX_WORKER_BYTES: u64 = 16 * 1024 * 1024;
const WORKER_WAIT_MS: u32 = 8000;
const CLEANUP_WAIT_MS: u32 = 2000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    request: Uuid,
    allow_escape: bool,
    device: Uuid,
    expires_at: u64,
    worker_sha256: [u8; 32],
}

fn installed_lab() -> Result<Uuid> {
    let mut session = u32::MAX;
    // SAFETY: Windows writes one session ID to our owned slot.
    let known = unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0;
    ensure!(
        known
            && session == 0
            && crate::runner::current_windows_execution_account()
                == Some(WindowsExecutionAccount::LocalSystem),
        "the Winlogon lab harness requires LocalSystem in Session 0"
    );
    ensure!(
        crate::service::status()? == Some(ServiceState::Running),
        "the enrolled Flyw8t service must be running"
    );
    let state = crate::config::default_state_dir()?;
    crate::winsec::check_private_dir(state.parent().context("missing Flyw8t state root")?)?;
    crate::winsec::check_private_dir(&state)?;
    crate::winsec::check_private_file(&state.join("agent.json"))?;
    crate::winsec::check_private_file(&state.join("device.key"))?;
    crate::AgentConfig::load(&state)?
        .device_id
        .context("the local Windows service is not enrolled")
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn lab_state_dir() -> Result<PathBuf> {
    Ok(crate::winsec::program_data()?.join(LAB_FOLDER))
}

fn lab_program_dir() -> Result<PathBuf> {
    Ok(crate::winsec::program_files()?.join(LAB_FOLDER))
}

fn lock_lab(state: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(state.join(LOCK_NAME))
        .context("locking the protected Winlogon lab state")
}

#[test]
#[ignore = "arms a single first-party probe on an explicitly designated enrolled Windows lab"]
fn arm_winlogon_frame_probe() -> Result<()> {
    arm(GRANT_NAME, false)
}

#[test]
#[ignore = "authorizes a single short, view-only session on signed-out VM 104"]
fn arm_vm_preview() -> Result<()> {
    ensure!(
        sysinfo::System::host_name().as_deref() == Some("FLYW8T-LAB"),
        "wrong VM"
    );
    arm(VIEW_NAME, false)
}

#[test]
#[ignore = "VM 104 only. Explicitly permit one Escape during this signed-out preview"]
fn arm_vm_escape() -> Result<()> {
    ensure!(
        sysinfo::System::host_name().as_deref() == Some("FLYW8T-LAB"),
        "wrong VM"
    );
    arm(VIEW_NAME, true)
}

fn arm(name: &str, allow_escape: bool) -> Result<()> {
    let device = installed_lab()?;
    let intended = Uuid::parse_str(&std::env::var("FLYW8T_LAB_WINLOGON_DEVICE_ID")?)?;
    ensure!(
        device == intended,
        "the enrolled device does not match the named lab"
    );
    let mut worker_sha256 = [0u8; 32];
    hex::decode_to_slice(
        std::env::var("FLYW8T_LAB_WINLOGON_WORKER_SHA256")?,
        &mut worker_sha256,
    )?;
    let program = lab_program_dir()?;
    ensure!(
        crate::winsec::ensure_dir(&program, crate::winsec::PRIVATE)?,
        "could not create or verify the protected lab program folder"
    );
    crate::winsec::check_private_dir(&program)?;
    let state = lab_state_dir()?;
    ensure!(
        crate::winsec::ensure_dir(&state, crate::winsec::PRIVATE)?,
        "could not create or verify the protected lab state folder"
    );
    crate::winsec::check_private_dir(&state)?;
    let _lock = lock_lab(&state)?;
    let grant = Grant {
        request: Uuid::new_v4(),
        allow_escape,
        device,
        expires_at: unix_now()? + GRANT_SECONDS,
        worker_sha256,
    };
    ensure!(
        crate::winsec::publish_private_file_once(&state.join(name), &serde_json::to_vec(&grant)?)?,
        "there is already a pending grant in the protected lab state"
    );
    println!(
        "Armed request {} for enrolled device {} until Unix time {}.",
        grant.request, grant.device, grant.expires_at
    );
    Ok(())
}

fn grant_from(path: &Path, device: Uuid) -> Result<Grant> {
    crate::winsec::check_private_file(path)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_GRANT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_GRANT_BYTES as usize,
        "invalid grant size"
    );
    let grant: Grant = serde_json::from_slice(&bytes)?;
    ensure!(
        grant.device == device,
        "the grant belongs to a different enrolled device"
    );
    let remaining = grant.expires_at.saturating_sub(unix_now()?);
    ensure!(
        (1..=GRANT_SECONDS).contains(&remaining),
        "the local Winlogon lab grant expired or the system clock changed"
    );
    Ok(grant)
}

fn pinned_worker(path: &Path, expected: &[u8; 32]) -> Result<std::fs::File> {
    crate::winsec::check_private_file(path)?;
    // Deny replacement, writes and deletion from hash verification through child exit.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let mut contents = Vec::new();
    (&file)
        .take(MAX_WORKER_BYTES + 1)
        .read_to_end(&mut contents)?;
    ensure!(
        (1..=MAX_WORKER_BYTES as usize).contains(&contents.len()),
        "invalid lab worker size"
    );
    let actual = ring::digest::digest(&ring::digest::SHA256, &contents);
    ensure!(
        actual.as_ref() == expected,
        "the Winlogon worker does not match the local grant's SHA-256"
    );
    Ok(file)
}

async fn signed_out_console() -> Result<u32> {
    // SAFETY: WTSGetActiveConsoleSessionId takes no arguments.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    ensure!(
        console != 0 && console != u32::MAX,
        "no active physical console"
    );
    ensure!(
        crate::physical_console::check().await == PhysicalConsoleState::NoInteractiveUser
            && unsafe { WTSGetActiveConsoleSessionId() } == console,
        "Windows did not verify this physical console was signed out"
    );
    Ok(console)
}

#[tokio::test]
#[ignore = "needs the signed-out physical console of the designated enrolled Windows lab"]
async fn observe_winlogon_frame() -> Result<()> {
    let state = lab_state_dir()?;
    crate::winsec::check_private_dir(&state)?;
    let _lock = lock_lab(&state)?;
    let path = state.join(GRANT_NAME);
    let grant = grant_from(&path, installed_lab()?)?;
    std::fs::remove_file(&path)?;
    observe(&grant, None).await
}

async fn observe(grant: &Grant, recipient: Option<(Uuid, &str, u32, u8, bool)>) -> Result<()> {
    ensure!(installed_lab()? == grant.device, "installation changed");
    let program = lab_program_dir()?;
    crate::winsec::check_private_dir(&program)?;
    let image = program.join(WORKER_NAME);
    let _pin = pinned_worker(&image, &grant.worker_sha256)?;
    let session = signed_out_console().await?;
    if let Some((_, _, expected, _, _)) = recipient {
        ensure!(session == expected, "changed session since arming");
    }
    ensure!(
        unix_now()? < grant.expires_at,
        "the local grant expired before launch"
    );
    let (job, worker, pid) = crate::console_worker::probe(
        &image,
        session,
        recipient.map(|(id, key, _, sequence, escape)| (id, key, sequence, escape)),
    )?;
    println!("Winlogon request {} started worker {pid}.", grant.request);
    // SAFETY: the process handle is owned and stays live while waiting.
    match unsafe { WaitForSingleObject(worker.as_raw_handle(), WORKER_WAIT_MS) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            drop(job);
            // SAFETY: the process handle remains live after closing the job.
            if unsafe { WaitForSingleObject(worker.as_raw_handle(), CLEANUP_WAIT_MS) }
                == WAIT_OBJECT_0
            {
                bail!("worker exceeded its deadline; Windows confirmed its termination");
            }
            bail!("worker exceeded its deadline; termination outcome is unknown");
        }
        _ => return Err(winerror("observing the Winlogon worker's exit")),
    }
    let mut code = 0;
    // SAFETY: the same process handle is live after observing its exit.
    if unsafe { GetExitCodeProcess(worker.as_raw_handle(), &mut code) } == 0 {
        return Err(winerror("reading the confirmed worker exit"));
    }
    println!(
        "Winlogon request {} observed worker {pid} exit with {code:#010x}.",
        grant.request
    );
    let (width, height) =
        frame_result::decode(code).context("worker exited without frame evidence")?;
    ensure!(
        signed_out_console().await? == session,
        "the signed-out physical console changed during the probe"
    );
    println!(
        "Winlogon request {} observed {width}x{height} frame dimensions from the same signed-out physical console.",
        grant.request
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lab {
    url: String,
    ca_cert_pem: String,
    token: String,
    signer: String,
    incarnation: Uuid,
}

struct Armed {
    authority: Authority,
    approval: Uuid,
    session: u32,
    deadline: std::time::Instant,
}

static ARMED: std::sync::Mutex<Option<Armed>> = std::sync::Mutex::new(None);

/// The installed service and its enrollment remain untouched. A temporary
/// identity in a different protected directory joins only this test server.
#[tokio::test]
#[ignore = "private VM 104 only, requires fresh local arming and ephemeral enrollment"]
async fn enrolled_vm_viewer() -> Result<()> {
    ensure!(
        sysinfo::System::host_name().as_deref() == Some("FLYW8T-LAB"),
        "wrong VM"
    );
    let session = signed_out_console().await?;
    let state = lab_state_dir()?;
    crate::winsec::check_private_dir(&state)?;
    let approval = grant_from(&state.join(VIEW_NAME), installed_lab()?)?;
    let config = state.join("enroll.json");
    crate::winsec::check_private_file(&config)?;
    let lab: Lab = serde_json::from_slice(&std::fs::read(&config)?)?;
    std::fs::remove_file(config)?;
    ensure!(
        lab.url == "https://10.0.2.100:19445" && !lab.incarnation.is_nil(),
        "unexpected destination"
    );
    let signer = STANDARD
        .decode(lab.signer)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid signer"))?;
    let dir = state.join("pilot");
    ensure!(
        !dir.exists() && crate::winsec::ensure_dir(&dir, crate::winsec::PRIVATE)?,
        "pilot state exists"
    );
    crate::winsec::check_private_dir(&dir)?;
    let cfg = crate::config::AgentConfig {
        server_url: lab.url,
        ca_cert_pem: Some(lab.ca_cert_pem),
        device_id: None,
        enrollment_scope: None,
        state_dir: dir.clone(),
    };
    let (device, _, _) = crate::connection::enroll(cfg, &lab.token, None).await?;
    let agent = crate::connection::Agent::new(crate::config::AgentConfig::load(&dir)?)?;
    let authority = Authority {
        allow_escape: approval.allow_escape,
        signer,
        device,
        incarnation: lab.incarnation,
    };
    let started = std::time::Instant::now();
    *ARMED.lock().unwrap() = Some(Armed {
        approval: approval.request,
        authority,
        session,
        deadline: started + std::time::Duration::from_secs(90),
    });
    let (tx, _rx) = tokio::sync::oneshot::channel();
    let stop = tokio_util::sync::CancellationToken::new();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(100),
        agent.run_session_with_receipts(&stop, Some(tx)),
    )
    .await;
    ARMED.lock().unwrap().take();
    result??;
    Ok(())
}

/// Only the socket that consumed the arm can request further presentations.
/// Every pull spends its sequence before opening a new worker.
pub(crate) struct Preview {
    _lock: std::fs::File,
    local: Grant,
    remote: PilotGrant,
    session: u32,
    deadline: std::time::Instant,
    sequence: u8,
    escape_available: bool,
}

impl Preview {
    pub(crate) fn begin(device: Uuid, remote: PilotGrant, signature: &str) -> Result<Self> {
        let armed = ARMED.lock().unwrap().take().context("no local approval")?;
        ensure!(
            device == armed.authority.device && std::time::Instant::now() < armed.deadline,
            "arm expired"
        );
        let escape_available = armed.authority.allow_escape;
        armed
            .authority
            .verify(&remote, signature, unix_now()? as i64)?;
        let state = lab_state_dir()?;
        crate::winsec::check_private_dir(&state)?;
        let lock = lock_lab(&state)?;
        let path = state.join(VIEW_NAME);
        let local = grant_from(&path, installed_lab()?)?;
        ensure!(
            local.request == armed.approval && local.allow_escape == escape_available,
            "approval replaced"
        );
        std::fs::remove_file(path)?;
        Ok(Self {
            _lock: lock,
            escape_available,
            local,
            remote,
            session: armed.session,
            deadline: armed
                .deadline
                .min(std::time::Instant::now() + std::time::Duration::from_secs(25)),
            sequence: 0,
        })
    }

    pub(crate) fn matches(&self, binding: flyw8t_protocol::desktop::Binding) -> bool {
        self.remote.binding == binding
    }

    async fn current(&self) -> Result<()> {
        ensure!(
            signed_out_console().await? == self.session
                && (unix_now()? as i64) < self.remote.expires_at
                && unix_now()? < self.local.expires_at
                && std::time::Instant::now() < self.deadline,
            "stale preview"
        );
        Ok(())
    }

    pub(crate) async fn capture(
        &mut self,
        binding: flyw8t_protocol::desktop::Binding,
        sequence: u8,
        escape: bool,
    ) -> Result<PilotFrame> {
        ensure!(
            binding == self.remote.binding && sequence == self.sequence && sequence < 8,
            "invalid preview pull"
        );
        if escape {
            ensure!(
                sequence > 0 && std::mem::take(&mut self.escape_available),
                "gesture refused"
            );
        }
        self.sequence += 1;
        if sequence > 0 && !escape {
            tokio::time::sleep(std::time::Duration::from_millis(750)).await;
        }
        self.current().await?;
        let id = Uuid::new_v4();
        let file = lab_program_dir()?.join(format!("{}.sealed", id.simple()));
        let result = observe(
            &self.local,
            Some((id, &self.remote.peer, self.session, sequence, escape)),
        )
        .await;
        let bytes = std::fs::read(&file);
        if file.exists() {
            std::fs::remove_file(&file)?;
        }
        result?;
        let bytes = bytes?;
        ensure!(
            bytes.len() == 65 + 12 + 8 + 640 * 400 + 1 + 16 && bytes[0] == 4,
            "invalid sealed frame"
        );
        self.current().await?;
        if escape {
            println!("VM worker confirmed one Escape pair at sequence {sequence}");
        }
        Ok(PilotFrame {
            sender: STANDARD.encode(&bytes[..65]),
            nonce: STANDARD.encode(&bytes[65..77]),
            ciphertext: STANDARD.encode(&bytes[77..]),
        })
    }
}
