//! Windows APIs tcd uses instead of running programs (netsh, PowerShell,
//! sc.exe, icacls, taskkill): IP Helper for addresses, metrics and routes;
//! the DNS client's settings and NRPT rules (in the registry, where
//! `Add-DnsClientNrptRule` keeps them); the registry; file permissions;
//! processes; and, through COM, Windows Firewall rules and shortcuts.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_DOMAIN, DNS_SETTING_NAMESERVER, DNS_SETTING_REGISTRATION_ENABLED,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetBestRoute2, GetIpInterfaceEntry,
    GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW,
    RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::core::GUID;

/// A NUL-terminated UTF-16 string.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(e: WIN32_ERROR, what: impl FnOnce() -> String) -> Result<()> {
    if e == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(e as i32)).with_context(what)
    }
}

// ---- IP Helper ----

fn af(ip: IpAddr) -> ADDRESS_FAMILY {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET is plain data; zero is a valid value.
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(a) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
        }
        IpAddr::V6(a) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = a.octets();
        }
    }
    sa
}

fn ip_of(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member is valid.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// The interface called `alias` (its name in Network Connections).
pub fn luid(alias: &str) -> Result<NET_LUID_LH> {
    let mut l = NET_LUID_LH { Value: 0 };
    let a = wide(alias);
    check(unsafe { ConvertInterfaceAliasToLuid(a.as_ptr(), &mut l) }, || {
        format!("no network interface called {alias}")
    })?;
    Ok(l)
}

/// Give the interface a fixed metric for one family (`netsh interface
/// ipv4 set interface … metric=N`).
pub fn set_metric(l: NET_LUID_LH, v6: bool, metric: u32) -> Result<()> {
    // SAFETY: the row is initialised, then filled by GetIpInterfaceEntry.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = if v6 { AF_INET6 } else { AF_INET };
        row.InterfaceLuid = l;
        check(GetIpInterfaceEntry(&mut row), || "reading the interface".into())?;
        row.UseAutomaticMetric = false;
        row.Metric = metric;
        // Must be zero when setting (it's only reported).
        row.SitePrefixLength = 0;
        check(SetIpInterfaceEntry(&mut row), || {
            format!("setting the metric to {metric}")
        })
    }
}

/// Add `ip`/`prefix` to the interface (until it goes away or Windows
/// restarts). Already there: fine.
pub fn add_address(l: NET_LUID_LH, ip: IpAddr, prefix: u8) -> Result<()> {
    // SAFETY: the row is initialised by InitializeUnicastIpAddressEntry.
    let e = unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = l;
        row.Address = sockaddr(ip);
        row.OnLinkPrefixLength = prefix;
        row.DadState = IpDadStatePreferred;
        CreateUnicastIpAddressEntry(&row)
    };
    if e == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check(e, || format!("adding {ip}/{prefix}"))
}

/// The interface's addresses of one family (`None`: both).
fn addresses(l: NET_LUID_LH, family: ADDRESS_FAMILY) -> Result<Vec<MIB_UNICASTIPADDRESS_ROW>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    check(unsafe { GetUnicastIpAddressTable(family, &mut table) }, || {
        "listing addresses".into()
    })?;
    // SAFETY: the table holds NumEntries rows; it's freed after copying.
    let rows = unsafe {
        let n = (*table).NumEntries as usize;
        let first = (*table).Table.as_ptr();
        let rows: Vec<MIB_UNICASTIPADDRESS_ROW> = (0..n)
            .map(|i| std::ptr::read(first.add(i)))
            .filter(|r| r.InterfaceLuid.Value == l.Value)
            .collect();
        FreeMibTable(table as *const c_void);
        rows
    };
    Ok(rows)
}

/// Remove `ip` from the interface (no error if it isn't there).
pub fn delete_address(l: NET_LUID_LH, ip: IpAddr) -> Result<()> {
    for r in addresses(l, af(ip))? {
        if ip_of(&r.Address) == Some(ip) {
            let e = unsafe { DeleteUnicastIpAddressEntry(&r) };
            if e != ERROR_NOT_FOUND {
                check(e, || format!("removing {ip}"))?;
            }
        }
    }
    Ok(())
}

/// Remove every IPv4 address of the interface.
pub fn delete_v4_addresses(l: NET_LUID_LH) -> Result<()> {
    for r in addresses(l, AF_INET)? {
        let e = unsafe { DeleteUnicastIpAddressEntry(&r) };
        if e != ERROR_NOT_FOUND {
            check(e, || "removing an IPv4 address".into())?;
        }
    }
    Ok(())
}

/// A route: destination prefix, interface, next hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub dst: IpAddr,
    pub prefix: u8,
    pub if_index: u32,
    pub next_hop: IpAddr,
}

fn route_row(r: &Route) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: the row is initialised by InitializeIpForwardEntry.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceIndex = r.if_index;
        row.DestinationPrefix.Prefix = sockaddr(r.dst);
        row.DestinationPrefix.PrefixLength = r.prefix;
        row.NextHop = sockaddr(r.next_hop);
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }
}

/// Add a route (until the interface goes away or Windows restarts).
pub fn add_route(r: &Route) -> Result<()> {
    let e = unsafe { CreateIpForwardEntry2(&route_row(r)) };
    if e == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check(e, || format!("adding a route to {}/{}", r.dst, r.prefix))
}

/// Remove a route (no error if it's gone).
pub fn delete_route(r: &Route) -> Result<()> {
    let e = unsafe { DeleteIpForwardEntry2(&route_row(r)) };
    if e == ERROR_NOT_FOUND || e == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(e, || format!("removing the route to {}/{}", r.dst, r.prefix))
}

/// The route Windows would use to reach `dst`.
pub fn best_route(dst: IpAddr) -> Result<Route> {
    // SAFETY: plain out-parameters.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut src: SOCKADDR_INET = std::mem::zeroed();
        let d = sockaddr(dst);
        check(
            GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &d, 0, &mut row, &mut src),
            || format!("finding the route to {dst}"),
        )?;
        let unspecified = if dst.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        Ok(Route {
            dst: ip_of(&row.DestinationPrefix.Prefix).unwrap_or(unspecified),
            prefix: row.DestinationPrefix.PrefixLength,
            if_index: row.InterfaceIndex,
            next_hop: ip_of(&row.NextHop).unwrap_or(unspecified),
        })
    }
}

/// The interface index of `l`.
pub fn if_index(l: NET_LUID_LH) -> Result<u32> {
    let mut i = 0u32;
    check(
        unsafe { windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex(&l, &mut i) },
        || "finding the interface's index".into(),
    )?;
    Ok(i)
}

// ---- DNS ----

/// Set the adapter's DNS suffix and DNS server (`server` empty for none).
/// The server is what makes Windows builds that ignore local NRPT rules
/// ask MagicDNS; it refuses names outside the tailnet, so Windows moves on
/// to the other adapters' servers for those.
pub fn set_adapter_dns(adapter: u128, suffix: &str, server: &str) -> Result<()> {
    let mut domain = wide(suffix);
    let mut servers = wide(server);
    // SAFETY: the strings outlive the call.
    unsafe {
        let mut s: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        s.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        s.Flags = u64::from(DNS_SETTING_DOMAIN | DNS_SETTING_NAMESERVER | DNS_SETTING_REGISTRATION_ENABLED);
        s.Domain = domain.as_mut_ptr();
        s.NameServer = servers.as_mut_ptr();
        s.RegistrationEnabled = 0;
        check(SetInterfaceDnsSettings(GUID::from_u128(adapter), &s), || {
            "setting the adapter's DNS settings".into()
        })
    }
}

/// Empty the DNS client's cache (`ipconfig /flushdns`). dnsapi.dll exports
/// it without declaring it, so it's looked up at run time.
pub fn flush_dns_cache() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    let lib = wide("dnsapi.dll");
    // SAFETY: the function, if found, takes nothing and returns a BOOL.
    unsafe {
        let h = LoadLibraryW(lib.as_ptr());
        if h.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(h, c"DnsFlushResolverCache".as_ptr() as *const u8) {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(f);
            f();
        }
    }
}

/// Where the DNS client keeps local NRPT rules: a subkey per rule.
const NRPT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// ConfigOptions: the rule names DNS servers to use.
const NRPT_GENERIC_DNS: u32 = 0x8;

/// Replace the NRPT rules tagged `tag` with one sending `namespaces`
/// (".zone", or "." for every name) to `server`.
pub fn set_nrpt(tag: &str, namespaces: &[String], server: &str) -> Result<()> {
    clear_nrpt(tag)?;
    let key = Key::create(&format!(r"{NRPT}\{{{}}}", guid_string(rand::random())))?;
    key.set_dword("Version", 2)?;
    key.set_multi("Name", namespaces)?;
    key.set_str("GenericDNSServers", server)?;
    key.set_dword("ConfigOptions", NRPT_GENERIC_DNS)?;
    key.set_str("Comment", tag)?;
    key.set_str("DisplayName", "")?;
    key.set_str("IPSECCARestriction", "")?;
    drop(key);
    flush_dns_cache();
    Ok(())
}

/// Remove the NRPT rules tagged `tag` (made by tcd, or by earlier versions
/// with PowerShell).
pub fn clear_nrpt(tag: &str) -> Result<()> {
    let Ok(parent) = Key::open(NRPT) else { return Ok(()) };
    for sub in parent.subkeys() {
        let path = format!(r"{NRPT}\{sub}");
        let mine = Key::open(&path).ok().and_then(|k| k.get_str("Comment")).as_deref() == Some(tag);
        if mine {
            delete_tree(&path)?;
        }
    }
    flush_dns_cache();
    Ok(())
}

fn guid_string(v: u128) -> String {
    let h = format!("{v:032X}");
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---- registry (HKEY_LOCAL_MACHINE) ----

/// An open registry key under HKEY_LOCAL_MACHINE.
pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Open or create `path` for writing.
    pub fn create(path: &str) -> Result<Key> {
        let p = wide(path);
        let mut h: HKEY = std::ptr::null_mut();
        check(
            unsafe {
                RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    p.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_ALL_ACCESS,
                    std::ptr::null(),
                    &mut h,
                    std::ptr::null_mut(),
                )
            },
            || format!(r"opening HKLM\{path}"),
        )?;
        Ok(Key(h))
    }

    /// Open `path` for reading.
    pub fn open(path: &str) -> Result<Key> {
        let p = wide(path);
        let mut h: HKEY = std::ptr::null_mut();
        check(
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), 0, KEY_READ, &mut h) },
            || format!(r"opening HKLM\{path}"),
        )?;
        Ok(Key(h))
    }

    fn set(&self, name: &str, ty: REG_VALUE_TYPE, data: &[u8]) -> Result<()> {
        let n = wide(name);
        check(
            unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, ty, data.as_ptr(), data.len() as u32) },
            || format!("setting {name}"),
        )
    }

    fn utf16_bytes(v: &[u16]) -> Vec<u8> {
        v.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    pub fn set_str(&self, name: &str, value: &str) -> Result<()> {
        self.set(name, REG_SZ, &Self::utf16_bytes(&wide(value)))
    }

    pub fn set_expand_str(&self, name: &str, value: &str) -> Result<()> {
        self.set(name, REG_EXPAND_SZ, &Self::utf16_bytes(&wide(value)))
    }

    pub fn set_multi(&self, name: &str, values: &[String]) -> Result<()> {
        let mut v: Vec<u16> = Vec::new();
        for s in values {
            v.extend(s.encode_utf16());
            v.push(0);
        }
        v.push(0);
        self.set(name, REG_MULTI_SZ, &Self::utf16_bytes(&v))
    }

    pub fn set_dword(&self, name: &str, value: u32) -> Result<()> {
        self.set(name, REG_DWORD, &value.to_le_bytes())
    }

    /// A string value (REG_SZ or REG_EXPAND_SZ, unexpanded).
    pub fn get_str(&self, name: &str) -> Option<String> {
        let n = wide(name);
        let mut len = 0u32;
        let mut ty: REG_VALUE_TYPE = 0;
        // SAFETY: the first call sizes the buffer for the second.
        unsafe {
            if RegQueryValueExW(
                self.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            ) != ERROR_SUCCESS
                || (ty != REG_SZ && ty != REG_EXPAND_SZ)
            {
                return None;
            }
            let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
            let mut bytes = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                self.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut bytes,
            ) != ERROR_SUCCESS
            {
                return None;
            }
            let s = &buf[..(bytes as usize / 2).min(buf.len())];
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            Some(String::from_utf16_lossy(&s[..end]))
        }
    }

    /// Remove a value (no error if it isn't there).
    pub fn delete_value(&self, name: &str) -> Result<()> {
        let n = wide(name);
        let e = unsafe { RegDeleteValueW(self.0, n.as_ptr()) };
        if e == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(e, || format!("removing {name}"))
    }

    /// The names of the key's subkeys.
    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0.. {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let e = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if e != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }
}

/// Delete `path` and everything under it (no error if it isn't there).
pub fn delete_tree(path: &str) -> Result<()> {
    let p = wide(path);
    let e = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, p.as_ptr()) };
    if e == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(e, || format!(r"removing HKLM\{path}"))
}

const ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Add `dir` to the system PATH, or remove it, and tell running programs.
pub fn system_path(dir: &str, add: bool) -> Result<()> {
    let key = Key::create(ENVIRONMENT)?;
    let path = key.get_str("Path").unwrap_or_default();
    let mut parts: Vec<&str> = path.split(';').filter(|p| !p.is_empty()).collect();
    let present = parts.iter().any(|p| p.eq_ignore_ascii_case(dir));
    if add == present {
        return Ok(());
    }
    if add {
        parts.push(dir);
    } else {
        parts.retain(|p| !p.eq_ignore_ascii_case(dir));
    }
    key.set_expand_str("Path", &parts.join(";"))?;
    settings_changed();
    Ok(())
}

/// Tell running programs (Explorer, new prompts) the environment changed.
fn settings_changed() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };
    let env = wide("Environment");
    let mut r = 0usize;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5000,
            &mut r,
        )
    };
}

// ---- files ----

/// Limit `dir` and what it holds to SYSTEM and Administrators, inherited
/// by everything in it, ignoring the parent's permissions.
pub fn restrict_dir(dir: &Path) -> Result<()> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    // Full control for SYSTEM (SY) and Administrators (BA), for the folder,
    // its subfolders and files (OICI); P: not inherited from above.
    let sddl = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let path = wide(&dir.to_string_lossy());
    // SAFETY: the descriptor is freed; the DACL points into it.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            bail!("building the permissions: {}", std::io::Error::last_os_error());
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let e = SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        LocalFree(sd);
        check(e, || format!("setting the permissions of {}", dir.display()))
    }
}

/// Delete `path` when Windows next starts (a file in use, or a folder
/// that will then be empty).
pub fn delete_at_restart(path: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    let p = wide(&path.to_string_lossy());
    unsafe { MoveFileExW(p.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

// ---- processes ----

/// End every process running `exe` (a file name, like `TailConnectSSH.exe`),
/// in every session, and wait (a few seconds at most) for them to exit.
/// Returns how many there were.
pub fn kill_processes(exe: &str) -> usize {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };
    let mut handles: Vec<HANDLE> = Vec::new();
    // SAFETY: the snapshot and process handles are closed.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e);
        while ok != 0 {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            let name = String::from_utf16_lossy(&e.szExeFile[..len]);
            if name.eq_ignore_ascii_case(exe) {
                let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, e.th32ProcessID);
                if !h.is_null() {
                    TerminateProcess(h, 1);
                    handles.push(h);
                }
            }
            ok = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
        for &h in &handles {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
    handles.len()
}

// ---- COM: firewall rules, shortcuts ----

/// Start COM on this thread (no harm if it's started already).
fn com() {
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
}

fn fw_rules() -> Result<windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    com();
    unsafe {
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).context("opening Windows Firewall")?;
        Ok(policy.Rules()?)
    }
}

/// Remove every firewall rule called `name`.
pub fn firewall_remove(name: &str) -> Result<()> {
    let rules = fw_rules()?;
    let n = windows::core::BSTR::from(name);
    unsafe {
        for _ in 0..32 {
            if rules.Item(&n).is_err() {
                break;
            }
            rules.Remove(&n)?;
        }
    }
    Ok(())
}

/// Add an inbound "allow" rule called `name`, for every profile: for
/// `program`, or to `local_addresses` (comma-separated).
pub fn firewall_allow_inbound(name: &str, program: Option<&Path>, local_addresses: Option<&str>) -> Result<()> {
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwRule,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::core::BSTR;
    let rules = fw_rules()?;
    unsafe {
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
        rule.SetName(&BSTR::from(name))?;
        rule.SetDirection(NET_FW_RULE_DIR_IN)?;
        rule.SetAction(NET_FW_ACTION_ALLOW)?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        if let Some(p) = program {
            rule.SetApplicationName(&BSTR::from(p.to_string_lossy().as_ref()))?;
        }
        if let Some(a) = local_addresses {
            rule.SetLocalAddresses(&BSTR::from(a))?;
        }
        rule.SetEnabled(VARIANT_TRUE)?;
        rules.Add(&rule)?;
    }
    Ok(())
}

/// Set the local addresses of the firewall rule called `name`, if there is one.
pub fn firewall_set_local_addresses(name: &str, addresses: &str) -> Result<()> {
    use windows::core::BSTR;
    let rules = fw_rules()?;
    unsafe {
        let Ok(rule) = rules.Item(&BSTR::from(name)) else {
            return Ok(());
        };
        rule.SetLocalAddresses(&BSTR::from(addresses))?;
    }
    Ok(())
}

/// Make the shortcut `lnk` to `target`.
pub fn shortcut(lnk: &Path, target: &Path, dir: &Path, description: &str, icon: Option<&Path>) -> Result<()> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{HSTRING, Interface};
    com();
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(target.as_os_str()))?;
        link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
        link.SetDescription(&HSTRING::from(description))?;
        if let Some(i) = icon {
            link.SetIconLocation(&HSTRING::from(i.as_os_str()), 0)?;
        }
        let file: IPersistFile = link.cast()?;
        file.Save(&HSTRING::from(lnk.as_os_str()), true)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_formatted() {
        assert_eq!(
            guid_string(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
            "01234567-89AB-CDEF-0123-456789ABCDEF"
        );
    }

    #[test]
    fn socket_addresses_round_trip() {
        for ip in ["172.31.0.5", "fd74:6373:7368::ac1f:5"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(ip_of(&sockaddr(ip)), Some(ip));
        }
    }
}
