//! TailConnect-SSH: a self-hosted mesh network that tunnels IP packets over
//! SSH, wrapped in TLS on port 443 so it passes through firewalls and proxies
//! that only allow HTTPS.
//!
//! * `tc-control` is the hub: it registers machines, hands out addresses,
//!   pushes the network map and relays packets between machines that have no
//!   direct path.
//! * `tcd` is the machine daemon: it keeps one SSH-over-TLS session to the hub,
//!   runs a TUN device, opens direct SSH sessions to peers it can reach, and
//!   answers MagicDNS queries.
//! * `tc` is the command-line front end to `tcd`.

pub mod acl;
pub mod client;
pub mod dns;
pub mod e2e;
pub mod filter;
pub mod frame;
pub mod keys;
pub mod knock;
pub mod packet;
pub mod proto;
pub mod server;
pub mod tls;
pub mod transport;

/// Protocol version spoken between `tcd` and `tc-control`.
/// Version 2: relayed packets are end-to-end encrypted (`SEALED` frames);
/// the hub no longer relays plaintext.
/// Version 3: accounts, sharing and access rules; peers carry `inbound`,
/// which the receiving machine's packet filter enforces.
/// Version 4: the hub may choose the tailnet's address range (`Welcome`
/// carries `tailnet`).
pub const PROTOCOL_VERSION: u32 = 4;

/// The oldest protocol version the hub accepts (on the default range; a hub
/// with another range needs version 4).
pub const MIN_PROTOCOL_VERSION: u32 = 3;

/// The tailnet's IPv4 range. Every machine routes all of it into its tunnel.
/// The hub chooses it (`tc-control serve --tailnet`) and tells machines when
/// they connect; the default is 100.64.0.0/10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tailnet {
    pub net: std::net::Ipv4Addr,
    pub prefix: u8,
}

impl Tailnet {
    /// 100.64.0.0/10 (carrier-grade NAT space), what every hub used before
    /// the range could be chosen. Tailscale uses it too.
    pub const DEFAULT: Tailnet = Tailnet {
        net: std::net::Ipv4Addr::new(100, 64, 0, 0),
        prefix: 10,
    };

    /// Parse `ADDRESS/PREFIX`, such as `172.31.0.0/16`. It must be a /8 to
    /// /24 inside a range that isn't the internet's: 10.0.0.0/8,
    /// 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 or 198.18.0.0/15.
    pub fn parse(s: &str) -> anyhow::Result<Tailnet> {
        use anyhow::Context;
        let (a, len) = s
            .trim()
            .split_once('/')
            .context("write the range as ADDRESS/PREFIX, like 172.31.0.0/16")?;
        let a: std::net::Ipv4Addr = a.trim().parse().context("bad range address")?;
        let prefix: u8 = len.trim().parse().context("bad range prefix length")?;
        if !(8..=24).contains(&prefix) {
            anyhow::bail!("the range's prefix length must be 8 to 24");
        }
        let t = Tailnet {
            net: std::net::Ipv4Addr::from(u32::from(a) & mask(prefix)),
            prefix,
        };
        if t.net != a {
            anyhow::bail!("{a} isn't the start of a /{prefix}: did you mean {t}?");
        }
        const ALLOWED: [(std::net::Ipv4Addr, u8); 5] = [
            (std::net::Ipv4Addr::new(10, 0, 0, 0), 8),
            (std::net::Ipv4Addr::new(172, 16, 0, 0), 12),
            (std::net::Ipv4Addr::new(192, 168, 0, 0), 16),
            (std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
            (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
        ];
        if !ALLOWED
            .iter()
            .any(|&(n, l)| prefix >= l && u32::from(t.net) & mask(l) == u32::from(n))
        {
            anyhow::bail!(
                "{t} isn't a private range: use part of 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 or 198.18.0.0/15"
            );
        }
        Ok(t)
    }

    pub fn contains(&self, ip: std::net::Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.net)
    }

    /// The first and last address, as numbers.
    pub fn bounds(&self) -> (u32, u32) {
        let start = u32::from(self.net);
        (start, start | !mask(self.prefix))
    }

    /// The netmask (for example 255.255.0.0).
    pub fn netmask(&self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(mask(self.prefix))
    }

    /// The in-tunnel MagicDNS resolver: 100.100.100.100 in the default
    /// range (as always), else the third-last address, such as
    /// 172.31.255.253. No machine is given it.
    pub fn dns_ip(&self) -> std::net::Ipv4Addr {
        if *self == Tailnet::DEFAULT {
            std::net::Ipv4Addr::new(100, 100, 100, 100)
        } else {
            std::net::Ipv4Addr::from(self.bounds().1 - 2)
        }
    }

    /// The same machine's address in another range: the same offset from
    /// the start, if `self` is that big.
    pub fn moved(&self, ip: std::net::Ipv4Addr, to: &Tailnet) -> Option<std::net::Ipv4Addr> {
        if !self.contains(ip) {
            return None;
        }
        let offset = u32::from(ip) - u32::from(self.net);
        (offset <= to.bounds().1 - to.bounds().0).then(|| std::net::Ipv4Addr::from(u32::from(to.net) + offset))
    }
}

impl std::fmt::Display for Tailnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// This process's tailnet (address and prefix, packed). The hub sets it
/// once at start; a machine sets it from the hub's welcome.
static TAILNET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(pack(Tailnet::DEFAULT));

const fn pack(t: Tailnet) -> u64 {
    ((t.net.to_bits() as u64) << 8) | t.prefix as u64
}

/// The tailnet this process uses.
pub fn tailnet() -> Tailnet {
    let v = TAILNET.load(std::sync::atomic::Ordering::Relaxed);
    Tailnet {
        net: std::net::Ipv4Addr::from((v >> 8) as u32),
        prefix: v as u8,
    }
}

/// Use `t` from now on. Returns whether it changed.
pub fn set_tailnet(t: Tailnet) -> bool {
    TAILNET.swap(pack(t), std::sync::atomic::Ordering::Relaxed) != pack(t)
}

/// The in-tunnel MagicDNS resolver address.
pub fn magic_dns_ip() -> std::net::Ipv4Addr {
    tailnet().dns_ip()
}

/// ALPN protocol id that older `tcd` offered on every TLS connection. Still
/// accepted, and offered again when a server from before SSH sniffing turns
/// down the browser ALPN that `tcd` now offers ([`tls::ALPN_CLIENT`]).
pub const ALPN: &[u8] = b"tc-ssh/1";

/// Default MTU of the TUN device. Packets travel inside SSH inside TLS inside
/// TCP, so there is no fragmentation concern on the wire; 1400 keeps inner
/// TCP segments a sensible size.
pub const DEFAULT_MTU: u16 = 1400;

/// Is `ip` inside the tailnet's range?
pub fn in_tailnet(ip: std::net::Ipv4Addr) -> bool {
    tailnet().contains(ip)
}

/// Is `ip` in 100.64.0.0/10, carrier-grade NAT space (also Tailscale's)?
pub fn is_cgnat(ip: std::net::Ipv4Addr) -> bool {
    Tailnet::DEFAULT.contains(ip)
}

/// The tunnel's IPv6 range, a ULA /48. Each machine's IPv6 address is its
/// IPv4 address in the last 32 bits, so only IPv4 needs allocating. (A
/// different prefix from the WireGuard TailConnect's, so both can run on one
/// machine.)
pub const TAILNET6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfd74, 0x6373, 0x7368, 0, 0, 0, 0, 0);
pub const TAILNET6_PREFIX: u8 = 48;

/// The IPv6 address that goes with a tailnet IPv4 address.
pub fn ip6_of(v4: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
    let p = TAILNET6.segments();
    let o = v4.octets();
    std::net::Ipv6Addr::new(
        p[0],
        p[1],
        p[2],
        0,
        0,
        0,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

/// Is `ip` in Tailscale's IPv6 range, fd7a:115c:a1e0::/48?
pub fn is_tailscale6(ip: std::net::Ipv6Addr) -> bool {
    ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
}

/// Is `ip` inside the tunnel's IPv6 range?
pub fn in_tailnet6(ip: std::net::Ipv6Addr) -> bool {
    ip.segments()[..3] == TAILNET6.segments()[..3]
}

/// The machine (by its IPv4 address) a tunnel address belongs to: itself for
/// IPv4, the embedded IPv4 address for IPv6.
pub fn machine_of(ip: std::net::IpAddr) -> Option<std::net::Ipv4Addr> {
    match ip {
        std::net::IpAddr::V4(v4) if in_tailnet(v4) => Some(v4),
        std::net::IpAddr::V6(v6) if in_tailnet6(v6) => {
            let s = v6.segments();
            if s[3..6] != [0, 0, 0] {
                return None;
            }
            let v4 = std::net::Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32);
            in_tailnet(v4).then_some(v4)
        }
        _ => None,
    }
}

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Options for a file only its owner may read: mode 0600 on Unix. (On
/// Windows, tcd's state folder is limited to SYSTEM and Administrators.)
pub fn private_file(o: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Standard base64 (for PowerShell's -EncodedCommand on Windows).
pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn tailnet_ranges() {
        let t = Tailnet::parse("172.31.0.0/16").unwrap();
        assert_eq!(t.to_string(), "172.31.0.0/16");
        assert!(t.contains(Ipv4Addr::new(172, 31, 9, 1)));
        assert!(!t.contains(Ipv4Addr::new(172, 30, 9, 1)));
        assert_eq!(t.dns_ip(), Ipv4Addr::new(172, 31, 255, 253));
        assert_eq!(t.netmask(), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(Tailnet::DEFAULT.dns_ip(), Ipv4Addr::new(100, 100, 100, 100));
        assert_eq!(Tailnet::parse(" 100.64.0.0/10 ").unwrap(), Tailnet::DEFAULT);
        assert_eq!(
            Tailnet::DEFAULT.moved(Ipv4Addr::new(100, 64, 0, 4), &t),
            Some(Ipv4Addr::new(172, 31, 0, 4))
        );
        assert_eq!(
            t.moved(Ipv4Addr::new(172, 31, 0, 4), &Tailnet::DEFAULT),
            Some(Ipv4Addr::new(100, 64, 0, 4))
        );
        // Too far in for a /16, and not in the range at all.
        assert_eq!(Tailnet::DEFAULT.moved(Ipv4Addr::new(100, 96, 0, 4), &t), None);
        assert_eq!(t.moved(Ipv4Addr::new(10, 0, 0, 4), &Tailnet::DEFAULT), None);
        for bad in [
            "8.8.0.0/16",
            "172.31.0.1/16",
            "172.31.0.0/25",
            "172.31.0.0/7",
            "172.31.0.0",
            "x/16",
        ] {
            assert!(Tailnet::parse(bad).is_err(), "{bad}");
        }
        assert!(Tailnet::parse("198.18.0.0/16").is_ok());
        assert!(Tailnet::parse("192.168.250.0/24").is_ok());
        assert!(Tailnet::parse("10.77.0.0/16").is_ok());
        assert_eq!(tailnet(), Tailnet::DEFAULT, "tests run on the default range");
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xff, 0xfe, 0x00]), "//4A");
    }

    #[test]
    fn ipv6_addresses_follow_ipv4() {
        let v4 = Ipv4Addr::new(100, 96, 0, 2);
        let v6 = ip6_of(v4);
        assert_eq!(v6.to_string(), "fd74:6373:7368::6460:2");
        assert_eq!(machine_of(IpAddr::V6(v6)), Some(v4));
        assert_eq!(machine_of(IpAddr::V4(v4)), Some(v4));
        assert_eq!(machine_of("fd74:6373:7368:1::6460:2".parse().unwrap()), None);
        assert_eq!(machine_of("2001:db8::1".parse().unwrap()), None);
        assert_eq!(machine_of("8.8.8.8".parse().unwrap()), None);
    }
}
