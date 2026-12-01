//! PocketDNS: a tiny DNS server that answers locally mapped hostnames and
//! forwards everything else. `main.rs` is a thin wrapper around
//! [`Server::start`], which tests call too.

pub mod config;
pub mod dns;
pub mod names;
pub mod state;
pub mod store;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::config::Config;
use crate::dns::server::{udp_loop, MAX_INFLIGHT};
use crate::state::AppState;

/// How long shutdown waits for in-flight requests.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

pub struct Server;

/// A started server. Listen addresses are the ones actually bound, so tests
/// can listen on port 0 and read the real ports back.
pub struct RunningServer {
    pub dns_udp: Vec<SocketAddr>,
    pub dns_tcp: Vec<SocketAddr>,
    pub state: Arc<AppState>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    inflight: Arc<Semaphore>,
}

impl Server {
    /// Validate the config, bind every socket, and start serving.
    pub async fn start(config: Config, config_path: PathBuf) -> anyhow::Result<RunningServer> {
        if let Err(e) = config.validate() {
            bail!("Invalid config: {e}");
        }
        let mut udp = Vec::new();
        for &addr in &config.dns.listen {
            match bind_udp(addr) {
                Ok(s) => udp.push(s),
                Err(e) if addr.is_ipv6() => {
                    warn!(
                        "IPv6 DNS listener not started. {}",
                        bind_error("DNS", addr, &e)
                    );
                }
                Err(e) => bail!(bind_error("DNS", addr, &e)),
            }
        }
        if udp.is_empty() {
            bail!("No DNS listen address could be used; check [dns] listen in the config");
        }

        let mut dns_udp = Vec::new();
        let mut udp_socks = Vec::new();
        for s in udp {
            let s = tokio::net::UdpSocket::from_std(s)?;
            dns_udp.push(s.local_addr()?);
            udp_socks.push(Arc::new(s));
        }

        let state = AppState::new(config, config_path, dns_udp.clone(), "127.0.0.1:0".parse()?);
        let (shutdown, rx) = watch::channel(false);
        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
        let mut tasks = Vec::new();
        for s in udp_socks {
            tasks.push(tokio::spawn(udp_loop(
                s,
                state.clone(),
                inflight.clone(),
                rx.clone(),
            )));
        }
        Ok(RunningServer {
            dns_udp,
            dns_tcp: Vec::new(),
            state,
            shutdown,
            tasks,
            inflight,
        })
    }
}

impl RunningServer {
    /// Stop accepting, then give in-flight requests up to
    /// [`SHUTDOWN_GRACE`] to finish.
    pub async fn shutdown(self) {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
        let _ = self.shutdown.send(true);
        for t in self.tasks {
            let abort = t.abort_handle();
            if tokio::time::timeout_at(deadline, t).await.is_err() {
                abort.abort();
            }
        }
        // Every request task holds a permit; getting them all back means
        // nothing is in flight.
        let all = MAX_INFLIGHT as u32;
        let _ = tokio::time::timeout_at(deadline, self.inflight.acquire_many(all)).await;
    }
}

fn new_socket(addr: SocketAddr, ty: Type, proto: Protocol) -> io::Result<Socket> {
    let sock = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
    if addr.is_ipv6() {
        // Keep IPv4 and IPv6 listeners separate on every OS.
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = new_socket(addr, Type::DGRAM, Protocol::UDP)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

#[allow(dead_code)]
fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let sock = new_socket(addr, Type::STREAM, Protocol::TCP)?;
    // On Windows SO_REUSEADDR would let another program steal the port, so
    // only set it elsewhere (where it just skips TIME_WAIT after a restart).
    #[cfg(not(windows))]
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

/// Turn a bind error into plain English with a hint.
pub fn bind_error(what: &str, addr: SocketAddr, e: &io::Error) -> String {
    let port = addr.port();
    // On Windows, WSAEACCES (10013) means another program holds the port
    // exclusively; it is "in use" as far as the user is concerned.
    let in_use = e.kind() == io::ErrorKind::AddrInUse
        || (cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied);
    if in_use {
        let (proto, find) = if what == "DNS" {
            ("udp", "UDP")
        } else {
            ("tcp", "TCP")
        };
        let hint = if cfg!(windows) {
            let mut h = format!(
                "Find the program using it with:\n  netstat -ano -p {proto} | findstr :{port}\n  \
                 tasklist /fi \"pid eq <PID>\""
            );
            if what == "DNS" {
                h.push_str(
                    "\nCommon culprits: Internet Connection Sharing (the SharedAccess service), \
                     Hyper-V's Default Switch, Docker Desktop, or another DNS tool.",
                );
            }
            h
        } else {
            format!("Find the program using it with: sudo ss -lpn '( sport = :{port} )'  ({find})")
        };
        format!("Port {port} is already in use by another program ({what} on {addr}).\n{hint}")
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "Permission denied listening on {addr} ({what}). Ports below 1024 need root on \
             Linux and macOS; use a high port such as 5353 for development."
        )
    } else if e.kind() == io::ErrorKind::AddrNotAvailable {
        format!("Cannot listen on {addr} ({what}): that address does not belong to this machine.")
    } else {
        format!("Cannot listen on {addr} ({what}): {e}")
    }
}
