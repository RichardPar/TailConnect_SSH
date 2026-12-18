//! Exit nodes (Windows): using one. (Being one isn't supported on Windows
//! yet; `serve` says so.)
//!
//! Internet traffic goes into the tunnel through `0.0.0.0/1` and
//! `128.0.0.0/1` routes on the adapter (`::/1` and `8000::/1` for IPv6),
//! which win over the default route without replacing it. Each hub address
//! that was reached through the default route gets a host route through
//! that same interface and gateway first, so tcd's connection to the hub
//! stays on the real network. Peers on the LAN keep their more specific
//! routes. Everything is undone when the exit node is no longer used; the
//! adapter's routes also go with the adapter.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::winsys::{self, Route};

/// (Linux's socket marks have no Windows equivalent; see the module docs.)
pub const MARK: u32 = 0;
pub const EXIT_MARK: u32 = 0;

pub use super::exitdns::{DNS_PORT, Pending, dns_forwarder, system_resolvers};

/// This machine's exit node role (never on, on Windows).
pub struct Serving {
    pub dns: CancellationToken,
    pub iface: Option<String>,
    pub iface_problem: Arc<std::sync::RwLock<Option<String>>>,
}

pub fn serve(_tun: &str, _iface: Option<&str>) -> Result<Serving> {
    bail!("this machine can't be an exit node: that isn't supported on Windows yet")
}

pub fn unserve(_s: Serving) {}

/// The routes added: the hub's host routes, then the tunnel's defaults.
static ROUTES: Mutex<Vec<Route>> = Mutex::new(Vec::new());

/// Send everything without a more specific route into the adapter `tun`,
/// keeping `keep` (the hub's addresses) on the real network.
pub fn route_via(tun: &str, v6: bool, keep: &[IpAddr]) -> Result<()> {
    unroute();
    let tun_index = winsys::if_index(winsys::luid(tun)?)?;
    let mut added = Vec::new();
    let r = (|| -> Result<()> {
        // Hub routes first, while the default route still decides.
        for &h in keep {
            let best = winsys::best_route(h)?;
            if best.if_index == tun_index || best.prefix != 0 {
                continue;
            }
            let host = Route {
                dst: h,
                prefix: if h.is_ipv4() { 32 } else { 128 },
                ..best
            };
            winsys::add_route(&host)?;
            info!("exit node: the hub ({h}) stays on interface {}", best.if_index);
            added.push(host);
        }
        let v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6_none = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let mut defaults = vec![(v4, IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), v4)];
        if v6 {
            defaults.push((v6_none, IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), v6_none));
        }
        for (low, high, next_hop) in defaults {
            for dst in [low, high] {
                let d = Route {
                    dst,
                    prefix: 1,
                    if_index: tun_index,
                    next_hop,
                };
                winsys::add_route(&d)?;
                added.push(d);
            }
        }
        Ok(())
    })();
    *ROUTES.lock().unwrap() = added;
    if r.is_err() {
        unroute();
    }
    r
}

/// Undo [`route_via`].
pub fn unroute() {
    let routes: Vec<Route> = std::mem::take(&mut *ROUTES.lock().unwrap());
    for r in routes.iter().rev() {
        if let Err(e) = winsys::delete_route(r) {
            warn!("exit node: {e:#}");
        }
    }
}

/// Leftovers of a previous run: tcd's DNS rules (routes go with the adapter).
pub fn cleanup() {
    super::win::clear_dns();
}
