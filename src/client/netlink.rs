//! rtnetlink (Linux): addresses, routes, policy rules and link state, asked
//! of the kernel directly rather than through `ip`. Only what tcd needs.
//!
//! Requests are synchronous: one socket per call, a request, then the
//! kernel's acknowledgement or dump.

use std::io;
use std::net::IpAddr;

use anyhow::{Context, Result};

// Message types.
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

// Flags.
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

// Attributes.
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;

const RTN_UNICAST: u8 = 1;
const RTN_UNREACHABLE: u8 = 7;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 0x2;
const IFF_UP: u32 = 0x1;
const IFF_LOWER_UP: u32 = 0x1_0000;
/// The main routing table.
pub const MAIN: u32 = 254;

/// IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const BOTH: [Family; 2] = [Family::V4, Family::V6];

    fn af(self) -> u8 {
        match self {
            Family::V4 => libc::AF_INET as u8,
            Family::V6 => libc::AF_INET6 as u8,
        }
    }
}

fn family_of(ip: IpAddr) -> Family {
    if ip.is_ipv4() { Family::V4 } else { Family::V6 }
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

// ---- messages ----

pub(super) fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// A request: the netlink header, a fixed body, then attributes.
struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(ty: u16, flags: u16, body: &[u8]) -> Msg {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        buf.extend_from_slice(body);
        buf.resize(align(buf.len()), 0);
        Msg { buf }
    }

    fn attr(mut self, ty: u16, data: &[u8]) -> Msg {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align(self.buf.len()), 0);
        self
    }

    fn u32(self, ty: u16, v: u32) -> Msg {
        self.attr(ty, &v.to_ne_bytes())
    }

    fn finish(mut self, seq: u32) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.buf
    }
}

/// A message received: its type and payload (after the netlink header).
pub(super) struct Reply {
    pub ty: u16,
    /// The sequence number of the request it answers.
    pub seq: u32,
    pub data: Vec<u8>,
}

/// The attributes after a fixed body of `skip` bytes: (type, data).
pub(super) fn attrs(data: &[u8], skip: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut i = align(skip);
    while i + 4 <= data.len() {
        let len = u16::from_ne_bytes([data[i], data[i + 1]]) as usize;
        let ty = u16::from_ne_bytes([data[i + 2], data[i + 3]]) & 0x3fff;
        if len < 4 || i + len > data.len() {
            break;
        }
        out.push((ty, &data[i + 4..i + len]));
        i += align(len);
    }
    out
}

fn attr_u32(a: &[(u16, &[u8])], ty: u16) -> Option<u32> {
    a.iter()
        .find(|(t, d)| *t == ty && d.len() >= 4)
        .map(|(_, d)| u32::from_ne_bytes([d[0], d[1], d[2], d[3]]))
}

fn attr_ip(a: &[(u16, &[u8])], ty: u16) -> Option<IpAddr> {
    let d = a.iter().find(|(t, _)| *t == ty)?.1;
    match d.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(d).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(d).ok()?)),
        _ => None,
    }
}

// ---- the socket ----

pub(super) struct Socket(libc::c_int);

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

impl Socket {
    fn open() -> io::Result<Socket> {
        Socket::open_proto(libc::NETLINK_ROUTE)
    }

    /// A netlink socket of `proto` (NETLINK_ROUTE, NETLINK_NETFILTER).
    pub(super) fn open_proto(proto: libc::c_int) -> io::Result<Socket> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = Socket(fd);
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let r = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        // A kernel that doesn't answer shouldn't hang tcd.
        let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        Ok(s)
    }

    pub(super) fn send(&self, buf: &[u8]) -> io::Result<()> {
        let n = unsafe { libc::send(self.0, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The messages of one datagram.
    pub(super) fn recv(&self) -> io::Result<Vec<Reply>> {
        let mut buf = vec![0u8; 64 * 1024];
        let n = loop {
            let n = unsafe { libc::recv(self.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i + 16 <= n {
            let len = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes([buf[i + 4], buf[i + 5]]);
            if len < 16 || i + len > n {
                break;
            }
            out.push(Reply {
                ty,
                seq: u32::from_ne_bytes(buf[i + 8..i + 12].try_into().unwrap()),
                data: buf[i + 16..i + len].to_vec(),
            });
            i += align(len);
        }
        Ok(out)
    }
}

/// The error in an NLMSG_ERROR payload (0: an acknowledgement).
pub(super) fn nl_error(data: &[u8]) -> io::Result<()> {
    let code = data.get(..4).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()));
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-code))
    }
}

/// Send a request and wait for its acknowledgement.
fn request(m: Msg) -> io::Result<()> {
    let s = Socket::open()?;
    s.send(&m.finish(1))?;
    loop {
        for r in s.recv()? {
            if r.ty == NLMSG_ERROR {
                return nl_error(&r.data);
            }
        }
    }
}

/// Send a dump request; every message of the answer, of type `ty`.
fn dump(m: Msg, ty: u16) -> io::Result<Vec<Vec<u8>>> {
    let s = Socket::open()?;
    s.send(&m.finish(1))?;
    let mut out = Vec::new();
    loop {
        for r in s.recv()? {
            match r.ty {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    nl_error(&r.data)?;
                    return Ok(out);
                }
                t if t == ty => out.push(r.data),
                _ => {}
            }
        }
    }
}

/// Describe an operation's failure as `ip` would be described.
fn ctx<T>(r: io::Result<T>, what: impl FnOnce() -> String) -> Result<T> {
    r.with_context(what)
}

// ---- links ----

/// The interface's index, if it exists.
pub fn index(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

fn index_of(dev: &str) -> Result<u32> {
    index(dev).with_context(|| format!("{dev}: no such device"))
}

/// Is the interface present, up and with a link (UP and LOWER_UP)?
pub fn link_up(dev: &str) -> bool {
    let Some(i) = index(dev) else { return false };
    // struct ifinfomsg: family, pad, type, index, flags, change.
    let mut body = [0u8; 16];
    body[4..8].copy_from_slice(&(i as i32).to_ne_bytes());
    let Ok(s) = Socket::open() else { return false };
    if s.send(&Msg::new(RTM_GETLINK, 0, &body).finish(1)).is_err() {
        return false;
    }
    let Ok(rs) = s.recv() else { return false };
    rs.iter()
        .find(|r| r.ty != NLMSG_ERROR && r.data.len() >= 12)
        .is_some_and(|r| {
            let flags = u32::from_ne_bytes(r.data[8..12].try_into().unwrap());
            flags & IFF_UP != 0 && flags & IFF_LOWER_UP != 0
        })
}

// ---- addresses ----

/// struct ifaddrmsg: family, prefixlen, flags, scope, index.
fn ifaddr(f: Family, prefix: u8, index: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = f.af();
    b[1] = prefix;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b
}

fn addr_msg(ty: u16, flags: u16, ip: IpAddr, prefix: u8, index: u32) -> Msg {
    let b = ip_bytes(ip);
    let m = Msg::new(ty, flags, &ifaddr(family_of(ip), prefix, index));
    // IPv4 takes both (the local address and the peer, the same here).
    let m = if ip.is_ipv4() { m.attr(IFA_LOCAL, &b) } else { m };
    m.attr(IFA_ADDRESS, &b)
}

/// `ip addr add IP/PREFIX dev DEV` (`replace`: no error if it's there).
pub fn addr_add(dev: &str, ip: IpAddr, prefix: u8, replace: bool) -> Result<()> {
    let i = index_of(dev)?;
    let flags = NLM_F_ACK | NLM_F_CREATE | if replace { NLM_F_REPLACE } else { NLM_F_EXCL };
    ctx(request(addr_msg(RTM_NEWADDR, flags, ip, prefix, i)), || {
        format!("adding {ip}/{prefix} to {dev}")
    })
}

/// `ip addr del IP/PREFIX dev DEV`.
pub fn addr_del(dev: &str, ip: IpAddr, prefix: u8) -> Result<()> {
    let i = index_of(dev)?;
    ctx(request(addr_msg(RTM_DELADDR, NLM_F_ACK, ip, prefix, i)), || {
        format!("removing {ip}/{prefix} from {dev}")
    })
}

/// The device's addresses of family `f`: (address, prefix, scope).
pub fn addrs(dev: &str, f: Family) -> Result<Vec<(IpAddr, u8, u8)>> {
    let i = index_of(dev)?;
    let msgs = ctx(
        dump(Msg::new(RTM_GETADDR, NLM_F_DUMP, &ifaddr(f, 0, 0)), RTM_NEWADDR),
        || format!("listing {dev}'s addresses"),
    )?;
    Ok(msgs
        .iter()
        .filter(|d| d.len() >= 8 && d[0] == f.af() && u32::from_ne_bytes(d[4..8].try_into().unwrap()) == i)
        .filter_map(|d| {
            let a = attrs(d, 8);
            let ip = attr_ip(&a, IFA_LOCAL).or_else(|| attr_ip(&a, IFA_ADDRESS))?;
            Some((ip, d[1], d[3]))
        })
        .collect())
}

/// `ip -4 addr flush dev DEV` (or -6).
pub fn addr_flush(dev: &str, f: Family) -> Result<()> {
    for (ip, prefix, _) in addrs(dev, f)? {
        addr_del(dev, ip, prefix)?;
    }
    Ok(())
}

/// Has the device a global IPv6 address?
pub fn has_global_v6(dev: &str) -> bool {
    addrs(dev, Family::V6).is_ok_and(|a| a.iter().any(|(_, _, scope)| *scope == RT_SCOPE_UNIVERSE))
}

// ---- routes ----

/// A route to add: `ip route replace DST/LEN [via GW] [dev DEV] [metric M] table T`,
/// or `unreachable DST/LEN`.
pub struct Route<'a> {
    pub family: Family,
    pub dst: Option<(IpAddr, u8)>,
    pub gateway: Option<IpAddr>,
    pub dev: Option<&'a str>,
    pub metric: Option<u32>,
    pub table: u32,
    pub unreachable: bool,
}

impl<'a> Route<'a> {
    /// The default route of family `f` in `table`.
    pub fn default(f: Family, table: u32) -> Route<'a> {
        Route {
            family: f,
            dst: None,
            gateway: None,
            dev: None,
            metric: None,
            table,
            unreachable: false,
        }
    }

    fn describe(&self) -> String {
        let dst = self.dst.map_or("default".into(), |(ip, l)| format!("{ip}/{l}"));
        let kind = if self.unreachable { "unreachable " } else { "" };
        let via = self.gateway.map_or(String::new(), |g| format!(" via {g}"));
        let dev = self.dev.map_or(String::new(), |d| format!(" dev {d}"));
        format!("route {kind}{dst}{via}{dev} table {}", self.table)
    }
}

/// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
fn rtmsg(f: Family, dst_len: u8, table: u32, scope: u8, ty: u8) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = f.af();
    b[1] = dst_len;
    b[4] = if table < 256 { table as u8 } else { 0 };
    b[5] = RTPROT_BOOT;
    b[6] = scope;
    b[7] = ty;
    b
}

/// `ip route replace …`.
pub fn route_replace(r: &Route) -> Result<()> {
    let ty = if r.unreachable { RTN_UNREACHABLE } else { RTN_UNICAST };
    // As `ip` does: a device route without a gateway is link-scoped (IPv4).
    let scope = if r.family == Family::V4 && !r.unreachable && r.gateway.is_none() {
        RT_SCOPE_LINK
    } else {
        RT_SCOPE_UNIVERSE
    };
    let len = r.dst.map_or(0, |(_, l)| l);
    let mut m = Msg::new(
        RTM_NEWROUTE,
        NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &rtmsg(r.family, len, r.table, scope, ty),
    )
    .u32(RTA_TABLE, r.table);
    if let Some((ip, _)) = r.dst {
        m = m.attr(RTA_DST, &ip_bytes(ip));
    }
    if let Some(g) = r.gateway {
        m = m.attr(RTA_GATEWAY, &ip_bytes(g));
    }
    if let Some(d) = r.dev {
        m = m.u32(RTA_OIF, index_of(d)?);
    }
    if let Some(p) = r.metric {
        m = m.u32(RTA_PRIORITY, p);
    }
    ctx(request(m), || r.describe())
}

/// A route in a table, as listed.
pub struct Listed {
    pub dst_len: u8,
    pub gateway: Option<IpAddr>,
    pub oif: Option<u32>,
    /// The message, to delete it with.
    raw: Vec<u8>,
}

/// The routes of family `f` in `table`.
pub fn routes(f: Family, table: u32) -> Result<Vec<Listed>> {
    let msgs = ctx(
        dump(Msg::new(RTM_GETROUTE, NLM_F_DUMP, &rtmsg(f, 0, 0, 0, 0)), RTM_NEWROUTE),
        || format!("listing table {table}"),
    )?;
    Ok(msgs
        .into_iter()
        .filter(|d| d.len() >= 12 && d[0] == f.af())
        .filter_map(|d| {
            let a = attrs(&d, 12);
            let t = attr_u32(&a, RTA_TABLE).unwrap_or(u32::from(d[4]));
            (t == table).then(|| Listed {
                dst_len: d[1],
                gateway: attr_ip(&a, RTA_GATEWAY),
                oif: attr_u32(&a, RTA_OIF),
                raw: d.clone(),
            })
        })
        .collect())
}

/// `ip route flush table T` (family `f`).
pub fn route_flush(f: Family, table: u32) -> Result<()> {
    for r in routes(f, table)? {
        let mut m = Msg::new(RTM_DELROUTE, NLM_F_ACK, &[]);
        m.buf.extend_from_slice(&r.raw);
        m.buf.resize(align(m.buf.len()), 0);
        match request(m) {
            // Gone already (a route removed with its interface).
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
            r => ctx(r, || format!("flushing table {table}"))?,
        }
    }
    Ok(())
}

/// `ip route del default dev DEV table T`.
pub fn route_del_default(f: Family, dev: &str, table: u32) -> Result<()> {
    let Some(i) = index(dev) else { return Ok(()) };
    for r in routes(f, table)? {
        if r.dst_len == 0 && r.oif == Some(i) {
            let mut m = Msg::new(RTM_DELROUTE, NLM_F_ACK, &[]);
            m.buf.extend_from_slice(&r.raw);
            m.buf.resize(align(m.buf.len()), 0);
            ctx(request(m), || {
                format!("removing the default via {dev} from table {table}")
            })?;
        }
    }
    Ok(())
}

/// The gateway of the device's widest route with one in the main table:
/// `default via G dev DEV`, or OpenVPN's `0.0.0.0/1 via G dev DEV`.
pub fn gateway_of(f: Family, dev: &str) -> Option<IpAddr> {
    let i = index(dev)?;
    routes(f, MAIN)
        .ok()?
        .into_iter()
        .filter(|r| r.oif == Some(i) && r.gateway.is_some())
        .min_by_key(|r| r.dst_len)
        .and_then(|r| r.gateway)
}

// ---- policy rules ----

/// A rule: `ip rule add [not] [iif DEV] [fwmark M] lookup T [suppress_prefixlength N] pref P`.
pub struct Rule<'a> {
    pub family: Family,
    pub pref: u32,
    pub table: u32,
    pub iif: Option<&'a str>,
    pub fwmark: Option<u32>,
    pub invert: bool,
    pub suppress_prefixlength: Option<u32>,
}

impl<'a> Rule<'a> {
    pub fn new(family: Family, pref: u32, table: u32) -> Rule<'a> {
        Rule {
            family,
            pref,
            table,
            iif: None,
            fwmark: None,
            invert: false,
            suppress_prefixlength: None,
        }
    }
}

/// struct fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action, flags.
fn rulehdr(f: Family, table: u32, action: u8, flags: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = f.af();
    b[4] = if table < 256 { table as u8 } else { 0 };
    b[7] = action;
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b
}

/// `ip rule add …`.
pub fn rule_add(r: &Rule) -> Result<()> {
    let flags = if r.invert { FIB_RULE_INVERT } else { 0 };
    let mut m = Msg::new(
        RTM_NEWRULE,
        NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        &rulehdr(r.family, r.table, FR_ACT_TO_TBL, flags),
    )
    .u32(FRA_PRIORITY, r.pref)
    .u32(FRA_TABLE, r.table);
    if let Some(d) = r.iif {
        let mut name = d.as_bytes().to_vec();
        name.push(0);
        m = m.attr(FRA_IIFNAME, &name);
    }
    if let Some(mark) = r.fwmark {
        m = m.u32(FRA_FWMARK, mark);
    }
    if let Some(n) = r.suppress_prefixlength {
        m = m.u32(FRA_SUPPRESS_PREFIXLEN, n);
    }
    ctx(request(m), || format!("adding rule {} (table {})", r.pref, r.table))
}

/// `ip rule del pref P`: one rule with that priority. False if there's none.
pub fn rule_del(f: Family, pref: u32) -> bool {
    let m = Msg::new(RTM_DELRULE, NLM_F_ACK, &rulehdr(f, 0, 0, 0)).u32(FRA_PRIORITY, pref);
    request(m).is_ok()
}

/// Remove every rule with priority `pref` (it may have been added twice).
pub fn rule_del_all(f: Family, pref: u32) {
    for _ in 0..16 {
        if !rule_del(f, pref) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_padded_and_sized() {
        let m = Msg::new(RTM_NEWRULE, NLM_F_ACK, &[1, 2, 3])
            .u32(FRA_PRIORITY, 5270)
            .attr(FRA_IIFNAME, b"tcs0\0")
            .finish(7);
        // header 16 + body 3 (padded to 4) + attr 8 + attr 4+5 (padded to 12)
        assert_eq!(m.len(), 16 + 4 + 8 + 12);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()) as usize, m.len());
        assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 7);
        let a = attrs(&m[16..], 3);
        assert_eq!(attr_u32(&a, FRA_PRIORITY), Some(5270));
        assert_eq!(a[1], (FRA_IIFNAME, &b"tcs0\0"[..]));
    }

    #[test]
    fn errors_from_acknowledgements() {
        assert!(nl_error(&0i32.to_ne_bytes()).is_ok());
        let e = nl_error(&(-libc::EEXIST).to_ne_bytes()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EEXIST));
    }

    #[test]
    fn loopback_is_up() {
        assert!(index("lo").is_some());
        assert!(link_up("lo"));
        assert!(!link_up("no-such-device0"));
        let a = addrs("lo", Family::V4).unwrap();
        assert!(
            a.iter()
                .any(|(ip, l, _)| *ip == IpAddr::from([127, 0, 0, 1]) && *l == 8)
        );
    }

    #[test]
    fn main_table_lists() {
        // Whatever the machine's routes are, listing them works.
        routes(Family::V4, MAIN).unwrap();
    }
}
