//! Windows service integration: install, uninstall, and the service control loop.

use crate::service_instance::ServiceInstance;
use crate::AgentConfig;
use anyhow::{Context, Result};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};

pub const SERVICE_NAME: &str = "flyw8t-agent";
const DISPLAY_NAME: &str = "flyw8t Agent";
const DESCRIPTION: &str =
    "flyw8t remote monitoring and management agent (https://github.com/spilloid/flyw8t)";

static INSTANCE: OnceLock<ServiceInstance> = OnceLock::new();

/// Where the service's program lives: `flyw8t\flyw8t-agent.exe` under Windows' Program Files folder.
pub fn install_path() -> Result<PathBuf> {
    ServiceInstance::legacy().install_path()
}

/// Register the service to start automatically as LocalSystem, restarting on failure.
///
/// The service runs a copy of this program in Program Files, never the file `install` was run from: that is often a
/// download folder other accounts can write to, and whatever is there would run as SYSTEM. The copy is made from
/// `source`, a handle to this program opened when it started, so the file cannot be swapped by name in between. The
/// program folder is created owned by Administrators (Users may read and run it); an existing one must already be
/// exactly that and hold nothing but the agent. The state folder (which holds the device key) is never repaired:
/// it must be as `enroll` made it. Only the legacy or a console's managed state folder can host a service.
pub fn install(state_dir: &Path, source: impl std::io::Read) -> Result<()> {
    use crate::winsec::{check_tree, ensure_dir, READABLE};
    let instance = ServiceInstance::from_state_dir(state_dir)?;
    let state_dir = instance.state_dir()?;
    let service_name = instance.name();
    instance.check_state_tree()?;
    load_instance_config(&instance)?;
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
            .context("opening the service manager (run as Administrator)")?;
    match manager.open_service(&service_name, ServiceAccess::QUERY_STATUS) {
        Ok(_) => anyhow::bail!(
            "the {service_name} service is already installed; uninstall this instance first"
        ),
        // Only "no such service" means it is absent; anything else (access denied, say) stops here.
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {}
        Err(e) => return Err(e).context("checking whether the service is already installed"),
    }
    let exe = instance.install_path()?;
    let program_dir = exe.parent().context("install path has no folder")?;
    anyhow::ensure!(
        ensure_dir(program_dir, READABLE)?,
        "run as Administrator: {} must be created owned by Administrators",
        program_dir.display()
    );
    for entry in std::fs::read_dir(program_dir)? {
        let name = entry?.file_name();
        anyhow::ensure!(
            name == "flyw8t-agent.exe",
            "{} holds {:?}, which flyw8t did not put there. Check it, delete the folder, and install again",
            program_dir.display(),
            name
        );
    }
    {
        let mut src = source;
        let mut dst =
            std::fs::File::create(&exe).with_context(|| format!("writing {}", exe.display()))?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
    }
    check_tree(program_dir, true)?;

    let display_name = if instance.is_legacy() {
        DISPLAY_NAME.to_owned()
    } else {
        format!("{DISPLAY_NAME} ({service_name})")
    };
    let info = ServiceInfo {
        name: service_name.into(),
        display_name: display_name.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: launch_arguments(&state_dir)
            .into_iter()
            .map(OsStr::to_os_string)
            .collect(),
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .context("creating the service")?;
    configure_and_start(&service)
}

/// Resume only the service registration created by this installer.
pub fn resume_installation() -> Result<()> {
    resume_installation_for(&ServiceInstance::legacy().state_dir()?)
}

/// Resume the selected service registration after setup stopped partway through.
pub fn resume_installation_for(state_dir: &Path) -> Result<()> {
    let instance = ServiceInstance::from_state_dir(state_dir)?;
    let service = open_instance_service(
        &instance,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    )?;
    match service.query_status()?.current_state {
        ServiceState::Stopped => configure_and_start(&service),
        ServiceState::StartPending | ServiceState::Running => Ok(()),
        _ => anyhow::bail!(
            "the {} service is busy or paused; check Windows Services",
            instance.name()
        ),
    }
}

fn launch_arguments(state_dir: &Path) -> [&OsStr; 4] {
    [
        OsStr::new("service"),
        OsStr::new("run"),
        OsStr::new("--state-dir"),
        state_dir.as_os_str(),
    ]
}

/// Check the protected config and its console binding without walking live job files.
pub(crate) fn load_instance_config(instance: &ServiceInstance) -> Result<AgentConfig> {
    let config = instance.load_enrollment()?;
    anyhow::ensure!(
        config.device_id.is_some(),
        "the agent service must be enrolled"
    );
    Ok(config)
}

pub(crate) fn open_instance_service(
    instance: &ServiceInstance,
    extra: ServiceAccess,
) -> Result<Service> {
    find_instance_service(instance, extra)?
        .with_context(|| format!("the {} service is not installed", instance.name()))
}

fn find_instance_service(
    instance: &ServiceInstance,
    extra: ServiceAccess,
) -> Result<Option<Service>> {
    let name = instance.name();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        &name,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS | extra,
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1060) => {
            return Ok(None)
        }
        Err(error) => return Err(error).with_context(|| format!("opening the {name} service")),
    };
    let exe = instance.install_path()?;
    let state_dir = instance.state_dir()?;
    let config = service.query_config()?;
    let args = launch_arguments(&state_dir);
    let expected = [exe.as_os_str(), args[0], args[1], args[2], args[3]];
    anyhow::ensure!(
        config.service_type == ServiceType::OWN_PROCESS
            && config.start_type == ServiceStartType::AutoStart
            && config.account_name.as_deref().is_some_and(|account| {
                account.eq_ignore_ascii_case("LocalSystem")
                    || account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
            })
            && matches_command_line(config.executable_path.as_os_str(), &expected)?,
        "the existing {name} registration differs from this Flyw8t installation"
    );
    crate::winsec::check_tree(exe.parent().context("install path has no folder")?, true)?;
    anyhow::ensure!(exe.is_file(), "the installed agent executable is missing");
    if !instance.is_legacy() {
        load_instance_config(instance)?;
    }
    Ok(Some(service))
}

fn matches_command_line(command: &OsStr, expected: &[&OsStr]) -> Result<bool> {
    let command = command.encode_wide().chain([0]).collect::<Vec<_>>();
    let mut count = 0;
    // Windows allocates a single block of pointers and terminated strings.
    let argv = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err(std::io::Error::last_os_error()).context("reading the service command line");
    }
    let matches = count as usize == expected.len()
        && expected.iter().enumerate().all(|(index, expected)| {
            let expected = expected.encode_wide().chain([0]);
            // Stop at the first mismatch or terminator, so reads stay within the Windows string.
            let arg = unsafe { *argv.add(index) };
            expected
                .enumerate()
                .all(|(offset, unit)| unsafe { *arg.add(offset) == unit })
        });
    unsafe { LocalFree(argv.cast()) };
    Ok(matches)
}

fn configure_and_start(service: &Service) -> Result<()> {
    service.set_description(DESCRIPTION)?;
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(60),
            },
        ]),
    })?;
    // Also when the service stops itself with an error (exit code 1), not only when it crashes.
    service.set_failure_actions_on_non_crash_failures(true)?;
    start_registered_service(service)
}

pub(crate) fn start_registered_service(service: &Service) -> Result<()> {
    match service.start::<OsString>(&[]) {
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(1056) => Ok(()),
        result => result.context("starting the service"),
    }
}

pub fn status() -> Result<Option<ServiceState>> {
    status_for(&ServiceInstance::legacy().state_dir()?)
}

/// Check the selected managed Windows service, if it exists.
pub fn status_for(state_dir: &Path) -> Result<Option<ServiceState>> {
    let instance = ServiceInstance::from_state_dir(state_dir)?;
    let Some(service) = find_instance_service(&instance, ServiceAccess::empty())? else {
        return Ok(None);
    };
    Ok(Some(service.query_status()?.current_state))
}

/// Stop the service, wait until it has stopped, and remove it. The program and state folders are left in place.
pub fn uninstall() -> Result<()> {
    uninstall_for(&ServiceInstance::legacy().state_dir()?)
}

/// Unregister only the selected instance. Its state and program are left in place.
pub fn uninstall_for(state_dir: &Path) -> Result<()> {
    let instance = ServiceInstance::from_state_dir(state_dir)?;
    let service = open_instance_service(&instance, ServiceAccess::STOP | ServiceAccess::DELETE)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while service.query_status()?.current_state != ServiceState::Stopped {
            anyhow::ensure!(
                std::time::Instant::now() < deadline,
                "the service did not stop within 30 seconds"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    service.delete()?;
    Ok(())
}

/// Hand control to the Service Control Manager. Blocks until the service stops.
pub fn run_dispatcher(state_dir: PathBuf) -> Result<()> {
    let instance = ServiceInstance::from_state_dir(&state_dir)?;
    let name = instance.name();
    INSTANCE
        .set(instance)
        .map_err(|_| anyhow::anyhow!("the service dispatcher already has an instance"))?;
    service_dispatcher::start(name, ffi_service_main).context("starting service dispatcher")?;
    Ok(())
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn in_dispatcher() -> bool {
    INSTANCE.get().is_some()
}

pub(crate) fn dispatcher_instance() -> Result<&'static ServiceInstance> {
    INSTANCE
        .get()
        .context("the agent is not running as a managed service")
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(args: Vec<OsString>) {
    if let Err(e) = run_service(&args) {
        tracing::error!(error = %format!("{e:#}"), "service failed");
    }
}

fn run_service(args: &[OsString]) -> Result<()> {
    let instance = INSTANCE.get().context("missing service instance")?;
    let name = instance.name();
    anyhow::ensure!(
        args.first()
            .is_some_and(|supplied| supplied.eq_ignore_ascii_case(OsStr::new(&name))),
        "SCM started a different service than {name}"
    );
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let status_handle = Arc::new(OnceLock::<ServiceStatusHandle>::new());
    let stop_status = Arc::clone(&status_handle);
    let handle = service_control_handler::register(&name, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(handle) = stop_status.get() {
                if let Err(error) = handle.set_service_status(service_status(
                    ServiceState::StopPending,
                    ServiceControlAccept::empty(),
                    0,
                )) {
                    tracing::warn!(%error, "could not report that the Windows agent is stopping");
                }
            }
            stop.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::SessionChange(change) => {
            #[cfg(target_arch = "x86_64")]
            crate::desktop_policy::note_session_change(change.notification.session_id);
            if matches!(
                change.reason,
                SessionChangeReason::SessionLogoff | SessionChangeReason::SessionTerminate
            ) {
                crate::terminal::note_windows_logoff(change.notification.session_id);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    status_handle.set(handle).expect("new status handle slot");
    handle.set_service_status(service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
    ))?;

    let result = tokio::runtime::Runtime::new()
        .context("starting the service runtime")
        .and_then(|runtime| {
            runtime.block_on(async {
                open_instance_service(instance, ServiceAccess::empty())?;
                let expected = instance.install_path()?.canonicalize()?;
                let actual = std::env::current_exe()?.canonicalize()?;
                anyhow::ensure!(
                    actual
                        .as_os_str()
                        .eq_ignore_ascii_case(expected.as_os_str()),
                    "SCM is running a different Flyw8t executable"
                );
                let cfg = load_instance_config(instance)?;
                let agent = crate::Agent::new(cfg)?;
                handle.set_service_status(service_status(
                    ServiceState::Running,
                    ServiceControlAccept::STOP
                        | ServiceControlAccept::SHUTDOWN
                        | ServiceControlAccept::SESSION_CHANGE,
                    0,
                ))?;
                agent.run(shutdown).await.map_err(anyhow::Error::from)
            })
        });
    // A nonzero exit makes the SCM apply the restart actions; a revoked credential is
    // reported the same way and will fail again on restart, visibly, in the agent's log
    // (`logs\agent.log` in the state directory). A crash shows in the System event log (7031).
    let code = if result.is_ok() { 0 } else { 1 };
    handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
    ))?;
    result
}

fn service_status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_command_must_name_the_selected_executable_and_state_dir() {
        let executable = Path::new(r"C:\Program Files\flyw8t\flyw8t-agent.exe");
        let state = Path::new(r"C:\ProgramData\flyw8t\agent");
        let args = launch_arguments(state);
        let expected = [executable.as_os_str(), args[0], args[1], args[2], args[3]];
        let command = format!(
            "\"{}\" service run --state-dir \"{}\"",
            executable.display(),
            state.display()
        );
        assert!(matches_command_line(OsStr::new(&command), &expected).unwrap());
        for unexpected in [
            command.replace("flyw8t\\agent", "other-console\\agent"),
            command.replace("flyw8t-agent.exe", "other-agent.exe"),
            format!("{command} --extra"),
        ] {
            assert!(!matches_command_line(OsStr::new(&unexpected), &expected).unwrap());
        }
    }
}
