//! Windows system plumbing for tcd: the Wintun adapter's settings, MagicDNS
//! through NRPT rules, and the state folder's permissions.
//!
//! MagicDNS: one NRPT rule, tagged with a comment, sends the zones
//! (`.richard.tc.internal`, …) to MagicDNS, which tcd answers inside the
//! tunnel; other names resolve as before. With an exit node in use it
//! also lists `.`, every name. The rule is written where
//! `Add-DnsClientNrptRule` keeps local rules (see [`super::winsys`]). The
//! adapter's connection-specific suffix is this machine's zone, so short
//! names (`laptop`) work. The rule is removed when the tunnel goes down
//! and when tcd starts.

use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use tracing::{info, warn};

use super::winsys;

/// The comment on tcd's NRPT rules.
const NRPT_TAG: &str = "TailConnect-SSH";

/// The Wintun adapter's GUID: the same every time, so Windows keeps one
/// network for it rather than adding "TailConnect-SSH 2", "… 3".
pub const ADAPTER_GUID: u128 = 0x5c1e_7a20_9d3b_4c8e_a6f1_7463_7373_6801;

/// wintun.dll, beside tcd.exe.
pub fn wintun_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("wintun.dll")))
        .unwrap_or_else(|| PathBuf::from("wintun.dll"))
}

/// Limit `dir` (tcd's state: keys, settings) to SYSTEM and Administrators.
/// ProgramData's own permissions would let every user read it.
pub fn restrict_dir(dir: &Path) {
    if let Err(e) = winsys::restrict_dir(dir) {
        warn!("restricting {}: {e:#}", dir.display());
    }
}

/// Settings for a new adapter: its IPv6 address (and so the route for the
/// tailnet's /48), and a low metric so its routes and DNS come first.
/// Returns whether IPv6 is set up.
/// The firewall rule (made by `tcd install`) that lets the tunnel's
/// addresses in.
pub const FW_TUNNEL: &str = "TailConnect-SSH (tunnel)";

pub fn configure_adapter(name: &str, ip6: Ipv6Addr, prefix: u8) -> bool {
    // The rule names the tailnet's addresses, which the hub chooses.
    let addrs = format!("{},{}/{}", crate::tailnet(), crate::TAILNET6, crate::TAILNET6_PREFIX);
    if let Err(e) = winsys::firewall_set_local_addresses(FW_TUNNEL, &addrs) {
        warn!("firewall: the tunnel's rule: {e:#}");
    }
    let luid = match winsys::luid(name) {
        Ok(l) => l,
        Err(e) => {
            warn!("{e:#}");
            return false;
        }
    };
    for v6 in [false, true] {
        if let Err(e) = winsys::set_metric(luid, v6, 5) {
            warn!("{name}: the {} metric: {e:#}", if v6 { "IPv6" } else { "IPv4" });
        }
    }
    match winsys::add_address(luid, ip6.into(), prefix) {
        Ok(()) => true,
        Err(e) => {
            warn!("no IPv6 in the tunnel: {e:#}");
            false
        }
    }
}

/// Point Windows at MagicDNS for `zones` (all names with `all`), with
/// `search` as the adapter's DNS suffix and MagicDNS as its DNS server.
pub fn apply_dns(_adapter: String, search: String, zones: Vec<String>, all: bool) {
    tokio::task::spawn_blocking(move || {
        let mut namespaces: Vec<String> = std::iter::once(&search)
            .chain(zones.iter())
            .map(|z| format!(".{z}"))
            .collect();
        if all {
            namespaces.push(".".into());
        }
        namespaces.dedup();
        let dns = crate::magic_dns_ip();
        let r = winsys::set_nrpt(NRPT_TAG, &namespaces, &dns.to_string())
            .and_then(|()| winsys::set_adapter_dns(ADAPTER_GUID, &search, &dns.to_string()));
        match r {
            Ok(()) => info!("MagicDNS: {} via {dns} (suffix {search})", namespaces.join(", ")),
            Err(e) => warn!("MagicDNS not configured ({e:#}); names still resolve with `nslookup NAME {dns}`"),
        }
    });
}

/// Remove tcd's NRPT rules and the adapter's DNS server (the tunnel is
/// down, or tcd is starting).
pub fn clear_dns() {
    if let Err(e) = winsys::clear_nrpt(NRPT_TAG) {
        warn!("removing MagicDNS rules: {e:#}");
    }
    // The adapter may not exist yet (tcd is starting).
    let _ = winsys::set_adapter_dns(ADAPTER_GUID, "", "");
}

/// Is this process running elevated (an administrator past UAC, or SYSTEM)?
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: the token handle is checked and closed; the buffer is sized
    // for TOKEN_ELEVATION.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut e as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// Run `exe ARGS` elevated (Windows asks the user to confirm, or for an
/// administrator's password) and wait for it: its exit code, or an error if
/// the user said no.
pub fn run_elevated(exe: &Path, args: &str, show: bool) -> Result<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(args));
    // SAFETY: the strings outlive the call; the process handle is closed.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = if show { SW_SHOWNORMAL } else { SW_HIDE };
        if ShellExecuteExW(&mut info) == 0 {
            let e = std::io::Error::last_os_error();
            // ERROR_CANCELLED: the user said no.
            if e.raw_os_error() == Some(1223) {
                bail!("cancelled");
            }
            bail!("running {} as administrator: {e}", exe.display());
        }
        if info.hProcess.is_null() {
            return Ok(0);
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        Ok(code)
    }
}
