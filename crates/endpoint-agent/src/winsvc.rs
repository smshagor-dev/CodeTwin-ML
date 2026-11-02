//! Native Windows service registration and control through the Service
//! Control Manager. Installing, removing, starting and stopping need an
//! elevated (administrator) prompt and are refused otherwise; the agent
//! never elevates itself. Querying status works without elevation.
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "CodeTwinEndpointAgent";
const DISPLAY_NAME: &str = "CodeTwin Endpoint Agent";
const DESCRIPTION: &str = "CodeTwin local endpoint monitoring (file integrity, inventory, posture, detections). Opens no network listener.";

/// Database used by the service; outside any user profile.
pub fn default_service_db() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("CodeTwin")
        .join("endpoint")
        .join("codetwin.sqlite3")
}

fn err(e: windows_service::Error) -> String {
    match &e {
        windows_service::Error::Winapi(io) if io.raw_os_error() == Some(5) => {
            "access denied: run this from an elevated (Administrator) prompt".into()
        }
        windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1060) => {
            format!("service {SERVICE_NAME} is not installed")
        }
        windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1073) => {
            format!("service {SERVICE_NAME} is already installed")
        }
        _ => e.to_string(),
    }
}

fn state_name(s: ServiceState) -> &'static str {
    match s {
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Running => "running",
        ServiceState::ContinuePending => "continue_pending",
        ServiceState::PausePending => "pause_pending",
        ServiceState::Paused => "paused",
    }
}

/// Installed state, start type, account and binary as the SCM reports them.
pub fn status() -> Result<Value, String> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    ) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(io)) if io.raw_os_error() == Some(1060) => {
            return Ok(json!({"installed": false, "name": SERVICE_NAME}))
        }
        Err(e) => return Err(err(e)),
    };
    let st = service.query_status().map_err(err)?;
    let cfg = service.query_config().map_err(err)?;
    Ok(json!({
        "installed": true,
        "name": SERVICE_NAME,
        "state": state_name(st.current_state),
        "pid": st.process_id,
        "start_type": format!("{:?}", cfg.start_type),
        "account": cfg.account_name.map(|a| a.to_string_lossy().to_string()),
        "binary": cfg.executable_path.to_string_lossy(),
    }))
}

/// What `install` will do, for the administrator to review.
pub fn install_plan(exe: &Path, db: &Path) -> Value {
    json!({
        "service": SERVICE_NAME,
        "display_name": DISPLAY_NAME,
        "binary": exe,
        "arguments": ["service-host", "--db", db],
        "account": "LocalSystem",
        "start": "automatic",
        "on_failure": "restart after 30 s (3 times per day)",
        "database": db,
        "network_listener": false,
    })
}

pub fn install(exe: &Path, db: &Path) -> Result<Value, String> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(err)?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec![
            OsString::from("service-host"),
            OsString::from("--db"),
            db.as_os_str().to_os_string(),
        ],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START,
        )
        .map_err(err)?;
    service.set_description(DESCRIPTION).map_err(err)?;
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(30),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })
        .map_err(err)?;
    status()
}

fn open(access: ServiceAccess) -> Result<windows_service::service::Service, String> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    manager.open_service(SERVICE_NAME, access).map_err(err)
}

fn wait_for(
    service: &windows_service::service::Service,
    want: ServiceState,
    timeout: Duration,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let st = service.query_status().map_err(err)?;
        if st.current_state == want {
            return Ok(());
        }
        if started.elapsed() > timeout {
            return Err(format!(
                "service did not reach {} within {}s (now {})",
                state_name(want),
                timeout.as_secs(),
                state_name(st.current_state)
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn start() -> Result<Value, String> {
    let service = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    if service.query_status().map_err(err)?.current_state != ServiceState::Running {
        service.start(&[] as &[&OsStr]).map_err(err)?;
        wait_for(&service, ServiceState::Running, Duration::from_secs(30))?;
    }
    status()
}

pub fn stop() -> Result<Value, String> {
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status().map_err(err)?.current_state != ServiceState::Stopped {
        service.stop().map_err(err)?;
        wait_for(&service, ServiceState::Stopped, Duration::from_secs(60))?;
    }
    status()
}

pub fn restart() -> Result<Value, String> {
    stop()?;
    start()
}

pub fn uninstall() -> Result<Value, String> {
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)?;
    if service.query_status().map_err(err)?.current_state != ServiceState::Stopped {
        service.stop().map_err(err)?;
        wait_for(&service, ServiceState::Stopped, Duration::from_secs(60))?;
    }
    service.delete().map_err(err)?;
    Ok(json!({"installed": false, "name": SERVICE_NAME}))
}

// ------------------------------------------------------- service host side

pub type Body = Box<dyn Fn(&dyn Fn() -> bool) -> Result<(), String> + Send + Sync>;
static BODY: OnceLock<Body> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            flag.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };
    let report = |state, exit: u32| {
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    report(ServiceState::Running, 0);
    let result = BODY
        .get()
        .map(|body| body(&|| stop.load(Ordering::SeqCst)))
        .unwrap_or_else(|| Err("service body not set".into()));
    // A non-zero exit lets the SCM apply the restart-on-failure policy.
    report(ServiceState::Stopped, if result.is_ok() { 0 } else { 1 });
}

/// Called by the SCM-launched process: hand control to the dispatcher,
/// which runs `body` until a stop or shutdown control arrives.
pub fn run_as_service(body: Body) -> Result<(), String> {
    BODY.set(body)
        .map_err(|_| "service already running".to_string())?;
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        format!("{e} (service-host is started by the Service Control Manager, not interactively)")
    })
}
