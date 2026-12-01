//! PocketDNS: a tiny DNS server that answers locally mapped hostnames and
//! forwards everything else. `main.rs` is a thin wrapper around
//! [`Server::start`], which tests call too.

pub mod config;
pub mod dns;
pub mod names;
pub mod state;
pub mod store;
pub mod web;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::config::Config;
use crate::dns::server::{tcp_loop, udp_loop, MAX_INFLIGHT};
use crate::state::AppState;

/// How long shutdown waits for in-flight requests.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

pub struct Server;

/// A started server. Listen addresses are the ones actually bound, so tests
/// can listen on port 0 and read the real ports back.
pub struct RunningServer {
    pub dns_udp: Vec<SocketAddr>,
    pub dns_tcp: Vec<SocketAddr>,
    pub web: SocketAddr,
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
        // Bind everything before serving anything, so a port clash stops
        // startup cleanly.
        let mut pairs = Vec::new();
        for &addr in &config.dns.listen {
            let pair = bind_udp(addr)
                .map_err(|e| bind_error("DNS", "udp", addr, &e))
                .and_then(|u| {
                    bind_tcp(addr)
                        .map(|t| (u, t))
                        .map_err(|e| bind_error("DNS", "tcp", addr, &e))
                });
            match pair {
                Ok(p) => pairs.push(p),
                // IPv6 may simply be disabled on this machine.
                Err(msg) if addr.is_ipv6() => warn!("IPv6 DNS listener not started. {msg}"),
                Err(msg) => bail!(msg),
            }
        }
        if pairs.is_empty() {
            bail!("No DNS listen address could be used; check [dns] listen in the config");
        }

        let (mut dns_udp, mut dns_tcp, mut socks) = (Vec::new(), Vec::new(), Vec::new());
        for (u, t) in pairs {
            let u = tokio::net::UdpSocket::from_std(u)?;
            let t = tokio::net::TcpListener::from_std(t)?;
            dns_udp.push(u.local_addr()?);
            dns_tcp.push(t.local_addr()?);
            socks.push((Arc::new(u), t));
        }

        let web_addr = config.web.listen;
        let web =
            bind_tcp(web_addr).map_err(|e| anyhow!(bind_error("web UI", "tcp", web_addr, &e)))?;
        let web = tokio::net::TcpListener::from_std(web)?;
        let web_addr = web.local_addr()?;

        let state = AppState::new(config, config_path, dns_udp.clone(), web_addr);
        let (shutdown, rx) = watch::channel(false);
        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
        let mut tasks = Vec::new();
        for (u, t) in socks {
            let (st, inf) = (state.clone(), inflight.clone());
            tasks.push(tokio::spawn(udp_loop(u, st, inf, rx.clone())));
            let (st, inf) = (state.clone(), inflight.clone());
            tasks.push(tokio::spawn(tcp_loop(t, st, inf, rx.clone())));
        }
        let app = web::api::router(state.clone());
        let mut web_rx = rx.clone();
        tasks.push(tokio::spawn(async move {
            let stop = async move {
                let _ = web_rx.wait_for(|stop| *stop).await;
            };
            if let Err(e) = axum::serve(web, app).with_graceful_shutdown(stop).await {
                warn!(error = %e, "web server stopped");
            }
        }));
        Ok(RunningServer {
            dns_udp,
            dns_tcp,
            web: web_addr,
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

/// The URL to print for the web UI. A wildcard listen address is shown as
/// loopback, since that is what works from this PC.
pub fn web_url(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    format!("http://{}", SocketAddr::new(ip, addr.port()))
}

/// Turn a bind error into plain English with a hint.
/// `what` is "DNS" or "web UI"; `proto` is "udp" or "tcp".
pub fn bind_error(what: &str, proto: &str, addr: SocketAddr, e: &io::Error) -> String {
    let port = addr.port();
    let up = proto.to_uppercase();
    // On Windows, WSAEACCES (10013) means another program holds the port
    // exclusively; it is "in use" as far as the user is concerned.
    let in_use = e.kind() == io::ErrorKind::AddrInUse
        || (cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied);
    if in_use {
        let mut msg = format!(
            "Port {port} is already in use by another program ({what} over {up} on {addr}).\n"
        );
        if cfg!(windows) {
            msg.push_str(&format!(
                "Find the program using it with:\n  netstat -ano -p {proto} | findstr :{port}\n  \
                 tasklist /fi \"pid eq <PID>\""
            ));
            if what == "DNS" {
                msg.push_str(
                    "\nCommon culprits: Internet Connection Sharing (the SharedAccess service), \
                     Hyper-V's Default Switch, Docker Desktop, or another DNS tool.",
                );
            }
        } else {
            msg.push_str(&format!(
                "Find the program using it with: sudo ss -lpn 'sport = :{port}'"
            ));
        }
        msg
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "Permission denied listening on {addr} ({what} over {up}). Ports below 1024 need \
             root on Linux and macOS; use a high port such as 5353 for development."
        )
    } else if e.kind() == io::ErrorKind::AddrNotAvailable {
        format!("Cannot listen on {addr} ({what}): that address does not belong to this machine.")
    } else {
        format!("Cannot listen on {addr} ({what} over {up}): {e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_errors_are_plain_english() {
        let addr: SocketAddr = "0.0.0.0:53".parse().unwrap();
        let e = io::Error::from(io::ErrorKind::AddrInUse);
        let msg = bind_error("DNS", "udp", addr, &e);
        assert!(
            msg.starts_with("Port 53 is already in use by another program"),
            "{msg}"
        );
        if cfg!(windows) {
            assert!(msg.contains("netstat -ano -p udp | findstr :53"), "{msg}");
        }
        let e = io::Error::from(io::ErrorKind::PermissionDenied);
        let msg = bind_error("DNS", "udp", addr, &e);
        if cfg!(windows) {
            assert!(msg.starts_with("Port 53 is already in use"), "{msg}");
        } else {
            assert!(msg.contains("Permission denied"), "{msg}");
        }
    }

    #[test]
    fn web_urls() {
        assert_eq!(
            web_url("127.0.0.1:8053".parse().unwrap()),
            "http://127.0.0.1:8053"
        );
        assert_eq!(
            web_url("0.0.0.0:8053".parse().unwrap()),
            "http://127.0.0.1:8053"
        );
        assert_eq!(web_url("[::]:8053".parse().unwrap()), "http://[::1]:8053");
        assert_eq!(
            web_url("192.168.1.5:80".parse().unwrap()),
            "http://192.168.1.5:80"
        );
    }

    #[tokio::test]
    async fn second_bind_is_a_clear_error() {
        let first = bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        let mut config = Config::default();
        config.dns.listen = vec![addr];
        config.web.listen = "127.0.0.1:0".parse().unwrap();
        let err = Server::start(config, PathBuf::from("unused.toml"))
            .await
            .err()
            .expect("second bind must fail")
            .to_string();
        assert!(
            err.contains(&format!("Port {} is already in use", addr.port())),
            "{err}"
        );
    }
}
