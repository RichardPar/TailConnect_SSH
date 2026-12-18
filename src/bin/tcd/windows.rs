//! tcd on Windows: the TailConnectSSH service, and installing it.
//!
//! `tcd install` (elevated; it asks for elevation if needed) copies tcd.exe,
//! tcs.exe, TailConnectSSH.exe and wintun.dll from its own folder to
//! Program Files\TailConnect-SSH and sets up:
//! * the TailConnectSSH service (automatic, restarted if it fails), running
//!   `tcd.exe FLAGS service`;
//! * that folder on the system PATH (for `tcs`);
//! * firewall rules: inbound to tcd.exe (direct paths from peers) and to the
//!   tunnel's addresses (peers reaching this PC's services; tcd's packet
//!   filter applies the network's rules);
//! * the app in the Start menu, at every user's sign-in, and in Settings →
//!   Apps (whose Uninstall runs `tcd uninstall`).
//!
//! Upgrading is installing again: the service keeps its flags unless new
//! ones are given. Keys and settings live in ProgramData\TailConnect-SSH,
//! readable only by SYSTEM and Administrators.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tailconnect::client::win::{FW_TUNNEL, is_elevated, run_elevated};
use tailconnect::client::winsys;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use super::Flags;

pub const SERVICE: &str = "TailConnectSSH";
const DISPLAY: &str = "TailConnect-SSH";
const APP_EXE: &str = "TailConnectSSH.exe";
/// What the installer copies (those present in its folder).
const FILES: &[&str] = &[
    "tcd.exe",
    "tcs.exe",
    APP_EXE,
    "wintun.dll",
    "TailConnectSSH.ico",
    "README.txt",
    "LICENSE-wintun.txt",
];
/// Registry keys, under HKEY_LOCAL_MACHINE.
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\TailConnect-SSH";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const FW_DIRECT: &str = "TailConnect-SSH (direct paths)";

fn install_dir() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| OsString::from(r"C:\Program Files"));
    PathBuf::from(pf).join("TailConnect-SSH")
}

/// The app's Start menu shortcut, for every user.
fn start_menu_link() -> PathBuf {
    let pd = std::env::var_os("ProgramData").unwrap_or_else(|| OsString::from(r"C:\ProgramData"));
    PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\TailConnect-SSH.lnk")
}

fn state_dir() -> PathBuf {
    let pd = std::env::var_os("ProgramData").unwrap_or_else(|| OsString::from(r"C:\ProgramData"));
    PathBuf::from(pd).join("TailConnect-SSH")
}

// ---- the service ----

static FLAGS: OnceLock<Flags> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Run under the Service Control Manager.
pub fn run_service(mut flags: Flags) -> Result<()> {
    // The default state folder follows %ProgramData%.
    if flags.state_dir == Path::new(super::DEFAULT_STATE_DIR) {
        flags.state_dir = state_dir();
    }
    let _ = FLAGS.set(flags);
    service_dispatcher::start(SERVICE, ffi_service_main).context("starting as a service (only the Service Control Manager can do this; run `tcd` without `service` in a console)")?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    let flags = FLAGS.get().cloned().expect("flags");
    log_to_file(&flags.state_dir);
    if let Err(e) = serve(flags) {
        tracing::error!("service: {e:#}");
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn serve(flags: Flags) -> Result<()> {
    let handle = service_control_handler::register(SERVICE, |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            tailconnect::client::request_shutdown();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ))?;
    let r = (|| -> Result<()> {
        let d = tailconnect::client::Daemon::new(super::options(flags))?;
        tokio::runtime::Runtime::new()?.block_on(d.run())
    })();
    // MagicDNS rules must not outlive the tunnel.
    tailconnect::client::win::clear_dns();
    if let Err(e) = &r {
        tracing::error!("{e:#}");
    }
    tracing::info!("service stopped");
    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if r.is_ok() { 0 } else { 1 },
    ))?;
    r
}

/// Log to tcd.log in the state folder (a service has no console); the
/// previous run's log is kept as tcd.log.1.
fn log_to_file(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join("tcd.log");
    let _ = std::fs::rename(&path, dir.join("tcd.log.1"));
    let file = match std::fs::File::create(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,russh=warn".into()),
        )
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(file))
        .init();
}

// ---- install ----

/// Re-run this command elevated, waiting for it, if we aren't.
fn elevate(args: &str) -> Result<bool> {
    if is_elevated() {
        return Ok(false);
    }
    println!("Asking Windows for administrator rights...");
    let exe = std::env::current_exe()?;
    let code = run_elevated(&exe, args, true)?;
    if code != 0 {
        bail!("{args} failed (exit code {code})");
    }
    Ok(true)
}

fn quote_arg(a: &str) -> String {
    if a.is_empty() || a.contains([' ', '\t', '"']) {
        format!("\"{}\"", a.replace('"', "\\\""))
    } else {
        a.to_string()
    }
}

/// Split a command line as [`quote_arg`] joins it.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut any) = (false, false);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            ' ' | '\t' if !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn manager(create: bool) -> Result<ServiceManager> {
    let access = if create {
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE
    } else {
        ServiceManagerAccess::CONNECT
    };
    ServiceManager::local_computer(None::<&str>, access).context("opening the Service Control Manager")
}

fn open_service(access: ServiceAccess) -> Option<Service> {
    manager(false).ok()?.open_service(SERVICE, access).ok()
}

/// The flags the installed service runs with now, if it's installed.
fn current_flags() -> Option<String> {
    let config = open_service(ServiceAccess::QUERY_CONFIG)?.query_config().ok()?;
    let path = config.executable_path.to_string_lossy().into_owned();
    // "C:\...\tcd.exe" FLAGS service
    let rest = path.strip_prefix('"').and_then(|p| p.split_once('"')).map(|(_, r)| r)?;
    let rest = rest.trim().strip_suffix("service").unwrap_or(rest.trim()).trim();
    Some(rest.to_string())
}

fn service_exists() -> bool {
    open_service(ServiceAccess::QUERY_STATUS).is_some()
}

/// Stop the service and wait until it has.
fn stop_service() {
    let Some(s) = open_service(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) else {
        return;
    };
    if s.stop().is_err() {
        return;
    }
    for _ in 0..60 {
        match s.query_status() {
            Ok(st) if st.current_state != ServiceState::Stopped => std::thread::sleep(Duration::from_millis(500)),
            _ => return,
        }
    }
}

/// Stop the app (tray) in every session, so its files can be replaced.
fn stop_app() {
    winsys::kill_processes(APP_EXE);
}

pub fn install(args: Vec<String>) -> Result<()> {
    let joined: String = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
    if elevate(format!("install {joined}").trim())? {
        println!("Installed. `tcs` is on the PATH of new command prompts.");
        return Ok(());
    }
    let src = std::env::current_exe()?
        .parent()
        .map(Path::to_path_buf)
        .context("this program's folder")?;
    let dst = install_dir();
    for f in ["tcd.exe", "tcs.exe", "wintun.dll"] {
        if !src.join(f).exists() {
            bail!(
                "{} not found: install from the unzipped TailConnect-SSH folder",
                src.join(f).display()
            );
        }
    }
    let flags = if args.is_empty() {
        current_flags().unwrap_or_default()
    } else {
        joined
    };
    let upgrade = service_exists();
    if upgrade {
        println!("Stopping the {SERVICE} service...");
        stop_service();
    }
    stop_app();

    // Files.
    let same = std::fs::canonicalize(&src).ok() == std::fs::canonicalize(&dst).ok();
    if !same {
        std::fs::create_dir_all(&dst).with_context(|| format!("creating {}", dst.display()))?;
        // Files set aside by an earlier upgrade.
        if let Ok(entries) = std::fs::read_dir(&dst) {
            for e in entries.flatten() {
                if e.path().extension().is_some_and(|x| x == "old") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        for f in FILES {
            let from = src.join(f);
            if from.exists() {
                // A file Windows still holds can't be replaced, but can be renamed.
                let to = dst.join(f);
                if to.exists() && std::fs::remove_file(&to).is_err() {
                    let _ = std::fs::rename(&to, dst.join(format!("{f}.old")));
                }
                std::fs::copy(&from, &to).with_context(|| format!("copying {f} to {}", dst.display()))?;
            }
        }
        println!("Copied the programs to {}", dst.display());
    }
    let tcd = dst.join("tcd.exe");
    let app = dst.join(APP_EXE);

    // The service.
    let mut launch: Vec<OsString> = split_args(&flags).into_iter().map(OsString::from).collect();
    launch.push("service".into());
    let info = ServiceInfo {
        name: SERVICE.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: tcd.clone(),
        launch_arguments: launch,
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let svc = if upgrade {
        let s = manager(false)?
            .open_service(SERVICE, access)
            .context("opening the service")?;
        s.change_config(&info).context("updating the service")?;
        s
    } else {
        manager(true)?
            .create_service(&info, access)
            .context("creating the service")?
    };
    let _ = svc.set_description("Connects this PC to its TailConnect-SSH network (SSH over TLS).");
    let restart = |ms| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_millis(ms),
    };
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5000), restart(5000), restart(30000)]),
    });

    // PATH, firewall, Start menu, sign-in, Settings → Apps.
    let version = env!("CARGO_PKG_VERSION");
    let ico = dst.join("TailConnectSSH.ico");
    let dir = dst.to_string_lossy().into_owned();
    winsys::system_path(&dir, true).context("adding the folder to PATH")?;
    winsys::firewall_remove(FW_DIRECT)?;
    winsys::firewall_remove(FW_TUNNEL)?;
    winsys::firewall_allow_inbound(FW_DIRECT, Some(&tcd), None).context("the firewall rule for direct paths")?;
    // The tunnel's addresses: tcd sets the network's own when it connects.
    winsys::firewall_allow_inbound(FW_TUNNEL, None, Some("100.64.0.0/10,fd74:6373:7368::/48"))
        .context("the firewall rule for the tunnel")?;
    if app.exists() {
        let icon = ico.exists().then_some(ico.as_path());
        if let Err(e) = winsys::shortcut(&start_menu_link(), &app, &dst, "TailConnect-SSH", icon) {
            println!("note: no Start menu shortcut ({e:#})");
        }
        winsys::Key::create(RUN_KEY)?.set_str("TailConnect-SSH", &format!("\"{}\" --tray", app.display()))?;
    }
    let u = winsys::Key::create(UNINSTALL_KEY)?;
    u.set_str("DisplayName", "TailConnect-SSH")?;
    u.set_str("DisplayVersion", version)?;
    u.set_str("Publisher", "TailConnect-SSH")?;
    u.set_str("InstallLocation", &dir)?;
    u.set_str(
        "DisplayIcon",
        &if ico.exists() { ico.clone() } else { tcd.clone() }.to_string_lossy(),
    )?;
    u.set_str("UninstallString", &format!("\"{}\" uninstall", tcd.display()))?;
    u.set_dword("NoModify", 1)?;
    u.set_dword("NoRepair", 1)?;
    drop(u);

    svc.start::<&str>(&[]).context("starting the service")?;
    println!(
        "{} the {SERVICE} service ({}).",
        if upgrade {
            "Upgraded and restarted"
        } else {
            "Installed and started"
        },
        if flags.is_empty() {
            "default settings".to_string()
        } else {
            format!("tcd {flags}")
        }
    );
    // The app, in the signed-in user's session and unelevated: explorer.exe
    // starts it as the desktop's user.
    // (setup.exe opens it itself from its Finish page: TCS_NO_APP=1.)
    if app.exists() && std::env::var_os("TCS_NO_APP").is_none() {
        let _ = std::process::Command::new("explorer.exe").arg(&app).spawn();
    }
    // Logged in already (kept from an earlier install)?
    let joined = std::fs::read_to_string(state_dir().join("state.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .is_some_and(|v| v.get("server").is_some_and(|s| s.is_string()));
    if !upgrade && !joined {
        println!("Next: log in from the TailConnect-SSH app, or in an Administrator prompt:");
        println!("  tcs up --server HUB --authkey KEY [--tls-fingerprint sha256:...]");
    }
    Ok(())
}

pub fn uninstall(purge: bool) -> Result<()> {
    if elevate(if purge { "uninstall --purge" } else { "uninstall" })? {
        println!("Removed TailConnect-SSH.");
        return Ok(());
    }
    if service_exists() {
        println!("Stopping and removing the {SERVICE} service...");
        stop_service();
        open_service(ServiceAccess::DELETE)
            .context("opening the service")?
            .delete()
            .context("removing the service")?;
    }
    stop_app();
    tailconnect::client::win::clear_dns();
    let dst = install_dir();
    winsys::system_path(&dst.to_string_lossy(), false).context("removing the folder from PATH")?;
    winsys::firewall_remove(FW_DIRECT)?;
    winsys::firewall_remove(FW_TUNNEL)?;
    let _ = std::fs::remove_file(start_menu_link());
    if let Ok(k) = winsys::Key::create(RUN_KEY) {
        k.delete_value("TailConnect-SSH")?;
    }
    winsys::delete_tree(UNINSTALL_KEY)?;
    if purge {
        let _ = std::fs::remove_dir_all(state_dir());
    }
    // The installed folder: everything but this running tcd.exe now, and
    // the folder itself once this process has exited.
    let me = std::env::current_exe().ok().and_then(|p| std::fs::canonicalize(p).ok());
    if let Ok(entries) = std::fs::read_dir(&dst) {
        for e in entries.flatten() {
            if std::fs::canonicalize(e.path()).ok() != me {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    if dst.exists() {
        // This running tcd.exe, and then the folder, go when Windows next
        // starts.
        if let Some(me) = &me {
            winsys::delete_at_restart(me);
        }
        winsys::delete_at_restart(&dst);
    }
    if purge {
        println!("Removed TailConnect-SSH, with its keys and settings.");
    } else {
        println!(
            "Removed TailConnect-SSH. Keys and settings are kept in {} (`tcd uninstall --purge` deletes them).",
            state_dir().display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_flags_round_trip() {
        let args = ["--hostname", "my pc", "--exit-dns", "1.1.1.1,9.9.9.9", "a\"b", ""];
        let joined = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
        assert_eq!(split_args(&joined), args);
        assert!(split_args("").is_empty());
    }
}
