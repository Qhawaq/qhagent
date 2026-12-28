//! Windows service: `qhagent service install|uninstall|start|stop|status`, and the entry point the
//! service manager uses (`service run`).

use super::log::RotatingLog;
use anyhow::Context;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const NAME: &str = "qhagent";
const DISPLAY: &str = "qhagent endpoint agent";
const DESCRIPTION: &str = "Inventory, updates and packages of this computer, driven by signed jobs. https://github.com/Qhawaq/qhagent";

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

static CONFIG: OnceLock<PathBuf> = OnceLock::new();

windows_service::define_windows_service!(ffi_main, service_main);

fn raw(e: &windows_service::Error) -> Option<i32> {
    match e {
        windows_service::Error::Winapi(e) => e.raw_os_error(),
        _ => None,
    }
}

fn explain(e: windows_service::Error, what: &str) -> anyhow::Error {
    match raw(&e) {
        Some(ERROR_ACCESS_DENIED) => anyhow::anyhow!("{what}: access denied, run this from an administrator prompt"),
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => anyhow::anyhow!("{what}: the service is not installed"),
        Some(c) => anyhow::anyhow!("{what}: {} (error {c})", std::io::Error::from_raw_os_error(c)),
        None => anyhow::anyhow!("{what}: {e}"),
    }
}

fn open(access: ServiceAccess, what: &str) -> anyhow::Result<Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(NAME, access))
        .map_err(|e| explain(e, what))
}

/// Called by the service manager.
pub fn run(config: PathBuf) -> anyhow::Result<()> {
    CONFIG.set(config).ok();
    windows_service::service_dispatcher::start(NAME, ffi_main).map_err(|e| match raw(&e) {
        Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) => {
            anyhow::anyhow!("'service run' is for the service manager only: use 'qhagent service start', or 'qhagent run' for a console")
        }
        _ => explain(e, "service"),
    })
}

fn status(state: ServiceState, exit: ServiceExitCode, wait: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: exit,
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

fn service_main(_args: Vec<OsString>) {
    let config = CONFIG.get().cloned().unwrap_or_else(crate::config::default_config_path);
    let stop = Arc::new(tokio::sync::Notify::new());
    let s = stop.clone();
    let handle = match service_control_handler::register(NAME, move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            s.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        Ok(h) => h,
        Err(_) => return, // nobody to tell: the service manager reports a start timeout
    };
    // running at once: enrollment can wait for days, and a start must be confirmed within 30 s
    let _ = handle.set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0), Duration::ZERO));
    let logged = init_log(&config);
    let stopping = || {
        let _ = handle.set_service_status(status(ServiceState::StopPending, ServiceExitCode::Win32(0), Duration::from_secs(20)));
    };
    let r = crate::run_until(&config, async {
        stop.notified().await;
        stopping();
    });
    let exit = match r {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            tracing::error!("the agent stops: {e:#}");
            if let (Err(why), Some(d)) = (&logged, config.parent()) {
                let _ = std::fs::write(d.join("qhagent-error.txt"), format!("log file: {why:#}\r\n{e:#}\r\n"));
            }
            // an error exit makes the service manager apply the recovery actions
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    let _ = handle.set_service_status(status(ServiceState::Stopped, exit, Duration::ZERO));
}

pub fn log_path(config: &Path) -> PathBuf {
    config.parent().unwrap_or(Path::new(".")).join("logs").join("qhagent.log")
}

fn init_log(config: &Path) -> anyhow::Result<()> {
    let p = log_path(config);
    std::fs::create_dir_all(p.parent().context("log directory")?)?;
    let log: &'static RotatingLog = Box::leak(Box::new(RotatingLog::open(&p).with_context(|| p.display().to_string())?));
    let level = crate::config::Config::load(config).ok().and_then(|c| c.log_level);
    crate::init_tracing(level.as_deref(), Some(log));
    // a panic would otherwise leave no trace
    std::panic::set_hook(Box::new(|i| tracing::error!("panic: {i}")));
    Ok(())
}

pub fn install(config: &Path, start: bool) -> anyhow::Result<()> {
    anyhow::ensure!(qh_winsec::is_elevated(), "installing the service needs an administrator prompt");
    let exe = std::env::current_exe()?;
    // SYSTEM will run this file: nobody else may be able to replace it
    for p in [exe.parent().context("program directory")?, &exe] {
        qh_winsec::check_secure(p, false)
            .map_err(|e| anyhow::anyhow!("{e}\nThe service runs as SYSTEM: install the program in a directory only administrators can change, such as C:\\Program Files\\qhagent"))?;
    }
    let config = std::path::absolute(config)?;
    let dir = config.parent().filter(|d| d.parent().is_some()).context("the configuration must be in a directory of its own")?;
    prepare_config_dir(dir)?;

    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["-c".into(), config.clone().into(), "service".into(), "run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| explain(e, "service manager"))?;
    let access = ServiceAccess::ALL_ACCESS;
    let svc = match m.open_service(NAME, access) {
        Ok(s) => {
            s.change_config(&info).map_err(|e| explain(e, "updating the service"))?;
            s
        }
        Err(e) if raw(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => m.create_service(&info, access).map_err(|e| explain(e, "creating the service"))?,
        Err(e) => return Err(explain(e, "opening the service")),
    };
    let restart = |secs| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(secs) };
    (|| {
        svc.set_description(DESCRIPTION)?;
        svc.set_delayed_auto_start(true)?;
        svc.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(10), restart(60), restart(300)]),
        })?;
        svc.set_failure_actions_on_non_crash_failures(true)
    })()
    .map_err(|e| explain(e, "configuring the service"))?;
    println!("service '{NAME}' installed (configuration: {})", config.display());
    if start { self::start() } else { Ok(()) }
}

/// The directory holds the private key: closed to everyone but SYSTEM and Administrators. Only a
/// directory of the agent is changed, never an existing one shared with something else.
pub fn prepare_config_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    if dir.file_name().and_then(OsStr::to_str).is_some_and(|n| n.to_ascii_lowercase().starts_with("qhagent")) {
        qh_winsec::protect_dir(dir, "").with_context(|| format!("protecting {}", dir.display()))?;
        // configuration, key and token have a list of their own, which does not follow the directory
        for f in std::fs::read_dir(dir)?.flatten().filter(|f| f.file_type().is_ok_and(|t| t.is_file())) {
            match qh_winsec::protect_file(&f.path()) {
                Err(e) if f.path().exists() => return Err(e).with_context(|| format!("protecting {}", f.path().display())),
                _ => {} // a temporary file may be gone meanwhile
            }
        }
        Ok(())
    } else {
        qh_winsec::check_secure(dir, false).map_err(|e| {
            anyhow::anyhow!("{e}\nThis directory will hold the private key: use C:\\ProgramData\\qhagent, or a directory whose name starts with qhagent")
        })
    }
}

/// True if the service exists and does not run. Any user may ask.
pub fn is_stopped() -> bool {
    open(ServiceAccess::QUERY_STATUS, "status").and_then(|s| Ok(s.query_status()?)).is_ok_and(|s| s.current_state == ServiceState::Stopped)
}

pub fn uninstall(config: &Path, purge: bool, keep_logs: bool) -> anyhow::Result<()> {
    match open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE, "uninstalling the service") {
        Ok(svc) => {
            stop_and_wait(&svc)?;
            svc.delete().map_err(|e| explain(e, "deleting the service"))?;
            println!("service '{NAME}' removed");
        }
        Err(e) if purge => println!("{e:#}"), // files are removed even if the service is already gone
        Err(e) => return Err(e),
    }
    if !purge {
        println!("configuration, key and logs are still there");
        return Ok(());
    }
    self::purge(&std::path::absolute(config)?, keep_logs)
}

/// Delete what the agent wrote. By name: anything else in the directory stays.
fn purge(config: &Path, keep_logs: bool) -> anyhow::Result<()> {
    let dir = config.parent().filter(|d| d.parent().is_some()).context("configuration directory")?;
    anyhow::ensure!(
        dir.file_name().and_then(OsStr::to_str).is_some_and(|n| n.to_ascii_lowercase().starts_with("qhagent")),
        "{} is not a directory of the agent: remove its files by hand",
        dir.display()
    );
    let mut dirs: Vec<PathBuf> = ["state", "public", "pkg-cache"].iter().map(|n| dir.join(n)).collect();
    if let Ok(c) = crate::config::Config::load(config)
        && c.state_dir.join("audit.jsonl").exists()
    {
        dirs.push(c.state_dir);
    }
    let mut files = crate::activate::identity_files(dir);
    files.extend(["agent.toml", "pkg-policy.toml", "qhagent-error.txt"].iter().map(|n| dir.join(n)));
    if !keep_logs {
        dirs.push(dir.join("logs"));
    }
    let mut left = Vec::new();
    for f in files {
        if std::fs::remove_file(&f).is_err() && f.exists() {
            left.push(f);
        }
    }
    for d in dirs {
        if std::fs::remove_dir_all(&d).is_err() && d.exists() {
            left.push(d);
        }
    }
    let _ = std::fs::remove_dir(dir); // only if empty
    anyhow::ensure!(left.is_empty(), "could not delete: {}", left.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
    println!("configuration, key and state deleted{}", if keep_logs { "; logs kept" } else { "" });
    Ok(())
}

pub fn start() -> anyhow::Result<()> {
    let svc = open(ServiceAccess::QUERY_STATUS | ServiceAccess::START, "starting the service")?;
    match svc.start(&[] as &[&OsStr]) {
        Ok(()) => {}
        Err(e) if raw(&e) == Some(ERROR_SERVICE_ALREADY_RUNNING) => {
            println!("service '{NAME}' is already running");
            return Ok(());
        }
        Err(e) => return Err(explain(e, "starting the service")),
    }
    // long enough to notice a configuration error, which stops the agent at once
    std::thread::sleep(Duration::from_secs(2));
    let st = svc.query_status().map_err(|e| explain(e, "service status"))?;
    anyhow::ensure!(st.current_state == ServiceState::Running, "the service stopped right after the start: see the log ('qhagent service status' shows where)");
    println!("service '{NAME}' started");
    Ok(())
}

fn stop_and_wait(svc: &Service) -> anyhow::Result<()> {
    match svc.stop() {
        Ok(_) => {}
        Err(e) if raw(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
        Err(e) => return Err(explain(e, "stopping the service")),
    }
    let t = Instant::now();
    while svc.query_status().map_err(|e| explain(e, "service status"))?.current_state != ServiceState::Stopped {
        anyhow::ensure!(t.elapsed() < Duration::from_secs(40), "the service did not stop within 40 s");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

pub fn stop() -> anyhow::Result<()> {
    stop_and_wait(&open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP, "stopping the service")?)?;
    println!("service '{NAME}' stopped");
    Ok(())
}

pub fn print_status(config: &Path) -> anyhow::Result<()> {
    let svc = open(ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG, "service status")?;
    let st = svc.query_status().map_err(|e| explain(e, "service status"))?;
    let c = svc.query_config().map_err(|e| explain(e, "service configuration"))?;
    println!("service:  {NAME} ({:?}{})", st.current_state, st.process_id.map(|p| format!(", pid {p}")).unwrap_or_default());
    println!("account:  {}", c.account_name.map(|a| a.to_string_lossy().into_owned()).unwrap_or_default());
    println!("command:  {}", c.executable_path.display());
    println!("log:      {}", log_path(config).display());
    Ok(())
}
