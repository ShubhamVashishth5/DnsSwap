//! DNS listeners, per-packet tasks, in-flight limit, and the shared
//! `process` path that both the listeners and the web test-lookup use.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, warn};

use super::forward::{forward, Transport};
use super::handler::{decide, fit_udp, rcode_name, rcode_of, servfail, summary, Decision};
use crate::state::{unix_millis, AppState, LogEntry, Source, Stats};

/// Most request tasks (UDP packets plus TCP connections) alive at once.
pub const MAX_INFLIGHT: usize = 512;

/// A TCP connection with no complete query for this long is closed.
pub const TCP_IDLE: Duration = Duration::from_secs(10);

/// The result of handling one query.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// Bytes to send back; `None` means drop silently.
    pub reply: Option<Vec<u8>>,
    pub source: Source,
    pub upstream: Option<SocketAddr>,
    pub ms: f64,
}

/// Handle one query end to end: decide, forward if needed, count, and log.
pub async fn process(
    state: &AppState,
    query: &[u8],
    transport: Transport,
    client: String,
) -> Outcome {
    let start = Instant::now();
    Stats::bump(&state.stats.queries);
    let snap = state.snapshot.load_full();
    let (reply, source, upstream) = match decide(query, &snap) {
        Decision::Drop => {
            Stats::bump(&state.stats.dropped);
            debug!(%client, len = query.len(), "dropped unusable packet");
            return Outcome {
                reply: None,
                source: Source::Local,
                upstream: None,
                ms: 0.0,
            };
        }
        Decision::Reply(bytes) => {
            Stats::bump(&state.stats.local);
            let bytes = match transport {
                Transport::Udp => fit_udp(query, bytes),
                Transport::Tcp => bytes,
            };
            (bytes, Source::Local, None)
        }
        Decision::Forward => match forward(query, &snap.upstreams, snap.timeout, transport).await {
            Some(f) => {
                Stats::bump(&state.stats.forwarded);
                (f.bytes, Source::Upstream, Some(f.upstream))
            }
            None => {
                Stats::bump(&state.stats.failed);
                (servfail(query), Source::Error, None)
            }
        },
    };
    let ms = (start.elapsed().as_secs_f64() * 10_000.0).round() / 10.0;
    let (name, qtype) = summary(query).unwrap_or_else(|| ("-".into(), "-".into()));
    let rcode = rcode_name(rcode_of(&reply).unwrap_or(0));
    debug!(%client, %name, %qtype, ?source, %rcode, ms, "query");
    state.log_query(LogEntry {
        time: unix_millis(),
        client,
        name,
        qtype,
        source,
        upstream: upstream.map(crate::config::format_upstream),
        rcode,
        ms,
    });
    Outcome {
        reply: Some(reply),
        source,
        upstream,
        ms,
    }
}

/// Receive loop for one UDP listener. It never exits on a per-packet error:
/// on Windows `recv_from` reports `WSAECONNRESET` when an earlier reply hit
/// a closed client port, and that must not kill the server.
pub async fn udp_loop(
    sock: Arc<UdpSocket>,
    state: Arc<AppState>,
    inflight: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, peer) = tokio::select! {
            _ = shutdown.changed() => break,
            r = sock.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(e) if is_transient(&e) => {
                    debug!(error = %e, "UDP receive error (ignored)");
                    continue;
                }
                Err(e) => {
                    warn!(error = %e, "UDP receive error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            Stats::bump(&state.stats.queries);
            Stats::bump(&state.stats.dropped);
            debug!(%peer, "too many queries in flight; dropped");
            continue;
        };
        let packet = buf[..n].to_vec();
        let sock = sock.clone();
        let state = state.clone();
        // A panic in here ends only this task; the loop keeps running.
        tokio::spawn(async move {
            let _permit = permit;
            let out = process(&state, &packet, Transport::Udp, peer.ip().to_string()).await;
            if let Some(reply) = out.reply {
                if let Err(e) = sock.send_to(&reply, peer).await {
                    debug!(%peer, error = %e, "UDP send failed");
                }
            }
        });
    }
}

/// Accept loop for one TCP listener. Each connection is one task holding
/// one in-flight permit.
pub async fn tcp_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    inflight: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.changed() => break,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    debug!(error = %e, "TCP accept error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            Stats::bump(&state.stats.dropped);
            debug!(%peer, "too many requests in flight; TCP connection closed");
            continue;
        };
        let (state, shutdown) = (state.clone(), shutdown.clone());
        tokio::spawn(async move {
            let _permit = permit;
            tcp_conn(stream, peer, state, shutdown).await;
        });
    }
}

/// Serve length-prefixed queries on one connection, in order, until the
/// client closes it, it idles for [`TCP_IDLE`], or the server shuts down.
async fn tcp_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        let len = tokio::select! {
            _ = shutdown.changed() => return,
            r = tokio::time::timeout(TCP_IDLE, stream.read_u16()) => match r {
                Ok(Ok(n)) => n as usize,
                _ => return,
            },
        };
        let mut query = vec![0u8; len];
        match tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let out = process(&state, &query, Transport::Tcp, peer.ip().to_string()).await;
        let Some(reply) = out.reply else { return };
        let Ok(rlen) = u16::try_from(reply.len()) else {
            return;
        };
        let mut msg = Vec::with_capacity(reply.len() + 2);
        msg.extend_from_slice(&rlen.to_be_bytes());
        msg.extend_from_slice(&reply);
        match tokio::time::timeout(TCP_IDLE, stream.write_all(&msg)).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
}

fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}
