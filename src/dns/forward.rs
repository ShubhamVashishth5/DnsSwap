//! Relay a query to the upstreams in order, with per-attempt timeout and
//! failover (plan section 4.4). Bytes go out and come back unchanged.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tracing::debug;

use super::handler::{id_of, rcode_of, RCODE_REFUSED, RCODE_SERVFAIL};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// A relayed answer and the upstream that gave it.
#[derive(Debug, Clone)]
pub struct Forwarded {
    pub bytes: Vec<u8>,
    pub upstream: SocketAddr,
}

/// Try each upstream in order. Move on after a timeout, a network error or
/// a SERVFAIL/REFUSED reply; the last upstream's reply is relayed whatever
/// its code. `None` means every upstream failed.
pub async fn forward(
    query: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    transport: Transport,
) -> Option<Forwarded> {
    for (i, &up) in upstreams.iter().enumerate() {
        let last = i + 1 == upstreams.len();
        let attempt = async {
            match transport {
                Transport::Udp => udp(query, up).await,
                Transport::Tcp => tcp(query, up).await,
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Ok(Ok(bytes)) => {
                let rc = rcode_of(&bytes).unwrap_or(RCODE_SERVFAIL);
                if last || (rc != RCODE_SERVFAIL && rc != RCODE_REFUSED) {
                    return Some(Forwarded {
                        bytes,
                        upstream: up,
                    });
                }
                debug!(%up, rcode = rc, "upstream refused or failed; trying the next one");
            }
            Ok(Err(e)) => debug!(%up, error = %e, "upstream error"),
            Err(_) => debug!(%up, "upstream timed out"),
        }
    }
    None
}

fn bind_addr_for(up: SocketAddr) -> SocketAddr {
    match up {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// One UDP attempt on a fresh ephemeral socket: random source port, no ID
/// remapping. Replies with a different ID are ignored.
async fn udp(query: &[u8], up: SocketAddr) -> io::Result<Vec<u8>> {
    let sock = UdpSocket::bind(bind_addr_for(up)).await?;
    sock.connect(up).await?;
    sock.send(query).await?;
    let want = id_of(query);
    let mut buf = vec![0u8; 65_535];
    loop {
        let n = sock.recv(&mut buf).await?;
        let reply = &buf[..n];
        if n >= 12 && id_of(reply) == want && reply[2] & 0x80 != 0 {
            return Ok(reply.to_vec());
        }
    }
}

/// One TCP attempt: 2-byte length prefix each way.
async fn tcp(_query: &[u8], _up: SocketAddr) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP forwarding not implemented yet",
    ))
}
