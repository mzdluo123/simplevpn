//! Registration with the service manager and the service's main loop.

use std::{
    ffi::OsString,
    fmt,
    os::windows::io::AsRawHandle,
    path::PathBuf,
    process::ExitCode,
    sync::mpsc::{Sender, channel},
    thread,
    time::{Duration, Instant},
};

use tokio::{runtime::Builder, sync::mpsc, task::spawn_blocking};
use tunnel_core::logbuf;
use windows_service::{
    define_windows_service,
    service::{
        DisplayState, PowerBroadcastSetting, PowerEventParam, PowerSource, Service, ServiceAccess, ServiceAction,
        ServiceActionType, ServiceControl, ServiceControlAccept, ServiceDependency, ServiceErrorControl,
        ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS},
    System::{
        Power::RegisterPowerSettingNotification,
        SystemServices::{GUID_ACDC_POWER_SOURCE, GUID_CONSOLE_DISPLAY_STATE},
    },
    UI::WindowsAndMessaging::DEVICE_NOTIFY_SERVICE_HANDLE,
};

use crate::{
    device,
    host::Host,
    pipe::{PIPE_NAME, PIPE_SDDL, Server},
    storage::{DIRECTORY_SDDL, Storage, protect_directory},
    tunnel::Power,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

const NAME: &str = "SimpleVPN";
const DISPLAY_NAME: &str = "SimpleVPN Tunnel";
const USAGE: &str = "usage: tunnel-service install | stop | uninstall";
/// Creating or removing the interface can take a while.
const PENDING: Duration = Duration::from_secs(30);
/// Windows allows about two seconds to react to a suspend.
const SUSPEND_PATIENCE: Duration = Duration::from_secs(1);

pub fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        // How the service manager starts us.
        Some("run") => service_dispatcher::start(NAME, ffi_service_main).map_err(Error::from),
        Some("install") => install(),
        Some("stop") => stop(ServiceAccess::empty()).map(|_| ()),
        Some("uninstall") => uninstall(),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", Causes(&*err));
            ExitCode::FAILURE
        }
    }
}

/// `windows_service` errors only name the system error as their source.
struct Causes<'a>(&'a (dyn std::error::Error + 'static));

impl fmt::Display for Causes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut cause = self.0.source();
        while let Some(err) = cause {
            write!(f, ": {err}")?;
            cause = err.source();
        }
        Ok(())
    }
}

fn is_code(err: &windows_service::Error, code: u32) -> bool {
    matches!(err, windows_service::Error::Winapi(err) if err.raw_os_error() == Some(code as i32))
}

/// Creates or updates the registration and starts the service.
fn install() -> Result<(), Error> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec!["run".into()],
        dependencies: ["nsi", "Tcpip", "BFE"].map(|name| ServiceDependency::Service(name.into())).into(),
        // LocalSystem
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = match manager.create_service(&info, access) {
        Err(err) if is_code(&err, ERROR_SERVICE_EXISTS) => {
            let service = manager.open_service(NAME, access)?;
            service.change_config(&info)?;
            service
        }
        result => result?,
    };
    service.set_description("Carries the traffic of this computer through the SimpleVPN tunnel.")?;
    let restart = |delay| ServiceAction { action_type: ServiceActionType::Restart, delay };
    // The last action repeats; restarting forever would keep the computer awake for nothing.
    let give_up = ServiceAction { action_type: ServiceActionType::None, delay: Duration::ZERO };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(Duration::from_secs(5)), restart(Duration::from_secs(60)), give_up]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    if service.query_status()?.current_state == ServiceState::Stopped {
        service.start::<OsString>(&[])?;
    }
    Ok(())
}

/// Stops the service and waits until its process is done. Returns `None` if it is not installed.
fn stop(access: ServiceAccess) -> Result<Option<Service>, Error> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | access) {
        Err(err) if is_code(&err, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(None),
        result => result?,
    };
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        let deadline = Instant::now() + PENDING;
        while service.query_status()?.current_state != ServiceState::Stopped {
            if Instant::now() > deadline {
                return Err("the service does not stop".into());
            }
            thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(Some(service))
}

fn uninstall() -> Result<(), Error> {
    if let Some(service) = stop(ServiceAccess::DELETE)? {
        service.delete()?;
    }
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

enum Event {
    Stop,
    Power(fn(&mut Power)),
    /// Answered when all outer connections are told to close.
    Suspend(Sender<()>),
}

fn service_main(_: Vec<OsString>) {
    logbuf::install();
    let (events, receiver) = mpsc::unbounded_channel();
    let handler = move |control| on_control(control, &events);
    let Ok(handle) = service_control_handler::register(NAME, handler) else { return };
    let report = |state, exit_code| {
        let accepted = match state {
            ServiceState::Running => {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::POWER_EVENT
            }
            _ => ServiceControlAccept::empty(),
        };
        let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: if pending { PENDING } else { Duration::ZERO },
            process_id: None,
        };
        // Nobody is left to tell if this fails.
        let _ = handle.set_service_status(status);
    };
    report(ServiceState::StartPending, 0);
    let result = run(handle, receiver, |state| report(state, 0));
    // Any code but 0 lets the service manager apply the failure actions.
    report(ServiceState::Stopped, u32::from(result.is_err()));
}

fn on_control(control: ServiceControl, events: &mpsc::UnboundedSender<Event>) -> ServiceControlHandlerResult {
    let event = match control {
        ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => Event::Stop,
        ServiceControl::PowerEvent(event) => match event {
            PowerEventParam::Suspend => {
                let (done, wait) = channel();
                if events.send(Event::Suspend(done)).is_ok() {
                    let _ = wait.recv_timeout(SUSPEND_PATIENCE);
                }
                return ServiceControlHandlerResult::NoError;
            }
            PowerEventParam::ResumeAutomatic | PowerEventParam::ResumeSuspend => {
                Event::Power(|power| power.suspended = false)
            }
            PowerEventParam::PowerSettingChange(PowerBroadcastSetting::ConsoleDisplayState(state)) => match state {
                DisplayState::Off => Event::Power(|power| power.display_off = true),
                DisplayState::On | DisplayState::Dimmed => Event::Power(|power| power.display_off = false),
            },
            PowerEventParam::PowerSettingChange(PowerBroadcastSetting::AcdcPowerSource(source)) => match source {
                PowerSource::Ac => Event::Power(|power| power.on_battery = false),
                PowerSource::Dc | PowerSource::Hot => Event::Power(|power| power.on_battery = true),
            },
            _ => return ServiceControlHandlerResult::NoError,
        },
        _ => return ServiceControlHandlerResult::NotImplemented,
    };
    // Fails only after the main loop ended.
    let _ = events.send(event);
    ServiceControlHandlerResult::NoError
}

fn data_directory() -> Result<PathBuf, Error> {
    Ok(PathBuf::from(std::env::var_os("ProgramData").ok_or("ProgramData is not set")?).join("SimpleVPN"))
}

/// Windows reports the current state at once and then every change.
fn watch_power(handle: ServiceStatusHandle) {
    for setting in [GUID_CONSOLE_DISPLAY_STATE, GUID_ACDC_POWER_SOURCE] {
        // SAFETY: the handle is valid, and the registration lasts as long as the process.
        let registration =
            unsafe { RegisterPowerSettingNotification(handle.as_raw_handle(), &setting, DEVICE_NOTIFY_SERVICE_HANDLE) };
        if registration == 0 {
            log::warn!("power notifications: {}", std::io::Error::last_os_error());
        }
    }
}

fn run(
    handle: ServiceStatusHandle,
    mut events: mpsc::UnboundedReceiver<Event>,
    report: impl Fn(ServiceState),
) -> Result<(), Error> {
    // More threads would only wake more cores.
    let runtime = Builder::new_multi_thread().worker_threads(2).thread_name("tunnel").enable_all().build()?;
    runtime.block_on(async {
        let dir = data_directory()?;
        protect_directory(&dir, DIRECTORY_SDDL)?;
        let host = Host::new(Storage::new(dir));
        let mut server = tokio::spawn(Server::bind(PIPE_NAME, PIPE_SDDL)?.run(host.clone()));
        report(ServiceState::Running);
        watch_power(handle);

        let booting = host.clone();
        tokio::spawn(async move {
            if let Ok(Err(err)) = spawn_blocking(device::remove_stale).await {
                log::error!("loading Wintun: {err}");
            }
            booting.connect_at_boot().await;
        });

        let result = loop {
            tokio::select! {
                ended = &mut server => break ended?.map_err(Error::from),
                event = events.recv() => match event {
                    Some(Event::Power(update)) => host.update_power(update),
                    Some(Event::Suspend(done)) => {
                        host.update_power(|power| power.suspended = true);
                        let _ = done.send(());
                    }
                    Some(Event::Stop) | None => break Ok(()),
                }
            }
        };
        report(ServiceState::StopPending);
        server.abort();
        host.stop().await;
        result
    })
}
