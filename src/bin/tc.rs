//! tc: command-line front end to tcd.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use tailconnect::client::api::{self, DEFAULT_SOCKET, Request, Status};
use tailconnect::client::view::{bytes, path, relation};

#[derive(Parser)]
#[command(name = "tc", version, about = "Control the TailConnect daemon")]
struct Cli {
    #[arg(long, global = true, env = "TC_SOCKET", default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Connect to the network (joining it, given an auth key).
    Up {
        /// Hub address: host, host:port or https://host (port 443 by default).
        #[arg(long)]
        server: Option<String>,
        /// Pre-auth key from `tc-control authkey create`.
        #[arg(long)]
        authkey: Option<String>,
        /// SHA-256 fingerprint of the hub's self-signed TLS certificate.
        #[arg(long)]
        tls_fingerprint: Option<String>,
        /// Send internet traffic through this exit node (name, name.account
        /// or address); "" to stop. Remembered across restarts.
        #[arg(long)]
        exit_node: Option<String>,
    },
    /// Disconnect, keeping this machine's registration.
    Down,
    /// Disconnect and forget the server.
    Logout,
    /// Show this machine and its peers.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print the tailnet address of this machine, or of a peer.
    Ip { name: Option<String> },
}

fn span(s: i64) -> String {
    match s {
        ..3600 => format!("{} minutes", s / 60),
        3600..172_800 => format!("{} hours", s / 3600),
        _ => format!("{} days", s / 86400),
    }
}

fn print_status(s: &Status) {
    match &s.me {
        Some(me) => println!(
            "{} {}.{} ({})  via {}  [{}]",
            me.ip,
            me.name,
            if me.zone.is_empty() {
                format!("{}.{}", me.account, s.domain)
            } else {
                me.zone.clone()
            },
            s.tun.as_deref().unwrap_or("no tun"),
            s.server.as_deref().unwrap_or("?"),
            s.phase
        ),
        None => println!(
            "{}{}",
            s.phase,
            s.server.as_ref().map(|x| format!(" (server {x})")).unwrap_or_default()
        ),
    }
    if let Some(n) = &s.notice {
        println!("notice: {n}");
    }
    if let Some(me) = &s.me
        && let Some(e) = me.expires
    {
        let left = e - tailconnect::now_unix();
        match left {
            ..=0 => println!("key: expired; renew with `sudo tcs up --authkey KEY`"),
            1..=1_209_600 => println!(
                "key: expires in {} (renew with `sudo tcs up --authkey KEY`)",
                span(left)
            ),
            _ => {}
        }
    }
    if s.exit_serving {
        match &s.exit_interface {
            Some(i) => println!("exit node: this machine forwards internet traffic for its account, through {i}"),
            None => println!("exit node: this machine forwards internet traffic for its account"),
        }
        if let Some(p) = &s.exit_interface_problem {
            println!("exit node: {p}");
        }
    }
    match (&s.exit_in_use, &s.exit_problem) {
        (Some(e), _) => println!("exit node: internet traffic and DNS go through {e}"),
        (None, Some(p)) => println!("exit node: {p}; internet traffic goes direct"),
        _ => {}
    }
    if let Some(e) = &s.last_error {
        println!("last error: {e}");
    }
    let me_account = s.me.as_ref().map(|m| m.account.as_str()).unwrap_or("");
    for p in &s.peers {
        let path = path(s, p);
        let name = format!("{}.{}", p.name, p.account);
        // On an exit node: which peers may send their internet traffic here.
        let path = if p.exit_client && s.exit_serving {
            format!("{path}; may use this exit node")
        } else {
            path
        };
        let counts = if p.rx > 0 || p.tx > 0 {
            format!("; rx {} tx {}", bytes(p.rx), bytes(p.tx))
        } else {
            String::new()
        };
        match relation(me_account, p) {
            Some(r) => println!("{:<15} {:<28} {path}; {r}{counts}", p.ip, name),
            None => println!("{:<15} {:<28} {path}{counts}", p.ip, name),
        }
    }
    if s.filter_dropped > 0 {
        println!("filter: {} packets dropped", s.filter_dropped);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Quit quietly when the output is closed (`tcs status | head`), as
    // command-line tools do, instead of panicking on the broken pipe.
    #[cfg(unix)]
    // SAFETY: restores the default action for SIGPIPE before any threads
    // write output; no handler is installed.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let req = match &cli.cmd {
        Cmd::Up {
            server,
            authkey,
            tls_fingerprint,
            exit_node,
        } => Request::Up {
            server: server.clone(),
            auth_key: authkey.clone(),
            tls_fingerprint: tls_fingerprint.clone(),
            exit_node: exit_node.clone(),
        },
        Cmd::Down => Request::Down,
        Cmd::Logout => Request::Logout,
        Cmd::Status { .. } | Cmd::Ip { .. } => Request::Status,
    };
    let resp = api::call(&cli.socket, &req).await?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "failed".into()));
    }
    let status = resp.status.unwrap_or_default();
    match cli.cmd {
        Cmd::Status { json: true } => println!("{}", serde_json::to_string_pretty(&status)?),
        Cmd::Status { json: false } | Cmd::Up { .. } => print_status(&status),
        Cmd::Down | Cmd::Logout => println!("{}", status.phase),
        Cmd::Ip { name } => {
            let ip = match name {
                None => status.me.map(|m| m.ip),
                Some(n) => {
                    // NAME (own account), NAME.ACCOUNT, or a full name.
                    let n = n.to_ascii_lowercase();
                    let n = n.trim_end_matches('.');
                    let mine = status.me.as_ref().map(|m| m.account.clone()).unwrap_or_default();
                    let (name, account) = n.split_once('.').unwrap_or((n, mine.as_str()));
                    status
                        .peers
                        .iter()
                        .find(|p| p.fqdn == n || (p.name == name && p.account == account))
                        .map(|p| p.ip)
                }
            };
            match ip {
                Some(ip) => println!("{ip}"),
                None => bail!("not found"),
            }
        }
    }
    Ok(())
}
