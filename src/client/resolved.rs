//! MagicDNS on Linux: systemd-resolved's D-Bus API (what `resolvectl`
//! uses), on the system bus.

use std::net::IpAddr;

use anyhow::{Context, Result};

const DEST: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const IFACE: &str = "org.freedesktop.resolve1.Manager";

/// Give the link `dev` the DNS server `dns`, and `domains` (name, whether
/// it's only for routing: `~name`), and make it the default route for DNS
/// or not.
pub async fn configure(dev: &str, dns: IpAddr, domains: &[(String, bool)], default_route: bool) -> Result<()> {
    let index = super::netlink::index(dev).with_context(|| format!("{dev}: no such device"))? as i32;
    let bus = zbus::Connection::system()
        .await
        .context("connecting to the system bus")?;
    let (family, addr) = match dns {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    let servers: Vec<(i32, Vec<u8>)> = vec![(family, addr)];
    bus.call_method(Some(DEST), PATH, Some(IFACE), "SetLinkDNS", &(index, servers))
        .await
        .context("systemd-resolved SetLinkDNS")?;
    bus.call_method(
        Some(DEST),
        PATH,
        Some(IFACE),
        "SetLinkDomains",
        &(index, domains.to_vec()),
    )
    .await
    .context("systemd-resolved SetLinkDomains")?;
    bus.call_method(
        Some(DEST),
        PATH,
        Some(IFACE),
        "SetLinkDefaultRoute",
        &(index, default_route),
    )
    .await
    .context("systemd-resolved SetLinkDefaultRoute")?;
    Ok(())
}
