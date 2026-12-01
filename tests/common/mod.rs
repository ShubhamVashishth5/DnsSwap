//! Shared helpers for integration tests: a fake upstream DNS server, DNS
//! client helpers, a temp dir, a server builder and a tiny HTTP client.
//! Everything runs on 127.0.0.1 with ephemeral ports.

#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use pocketdns::config::{Config, Record as ConfigRecord};
use pocketdns::{RunningServer, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// The address the fake upstream returns for every A query.
pub const FAKE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

#[derive(Clone, Copy, Default)]
pub struct FakeOpts {
    /// Answer REFUSED to everything, not just `refuse.*` names.
    pub refuse_all: bool,
    /// Wait this long before answering.
    pub delay: Duration,
}

/// A fake upstream on 127.0.0.1 (UDP and TCP on the same port). Replies
/// 198.51.100.7 to every A query and REFUSED for names starting with
/// `refuse.`.
pub struct FakeUpstream {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    /// The last response bytes it sent.
    pub last_sent: Arc<Mutex<Vec<u8>>>,
}

pub fn fake_answer(query: &[u8], opts: FakeOpts) -> Option<Vec<u8>> {
    let q = Message::from_vec(query).ok()?;
    let mut r = Message::response(q.metadata.id, q.metadata.op_code);
    r.metadata.recursion_desired = q.metadata.recursion_desired;
    r.metadata.recursion_available = true;
    let question = q.queries.first()?.clone();
    let refuse = opts.refuse_all
        || question
            .name()
            .to_ascii()
            .to_lowercase()
            .starts_with("refuse.");
    if refuse {
        r.metadata.response_code = ResponseCode::Refused;
    } else if question.query_type() == RecordType::A {
        r.answers.push(Record::from_rdata(
            question.name().clone(),
            300,
            RData::A(A(FAKE_IP)),
        ));
    }
    r.queries.push(question);
    // Include an EDNS record when the query had one, like a real resolver,
    // so tests can see it is relayed untouched.
    if q.edns.is_some() {
        r.edns = q.edns.clone();
    }
    r.to_vec().ok()
}

impl FakeUpstream {
    pub async fn start(opts: FakeOpts) -> FakeUpstream {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        // TCP on the same port if possible (it nearly always is).
        let tcp = TcpListener::bind(addr).await.ok();
        let hits = Arc::new(AtomicUsize::new(0));
        let last_sent = Arc::new(Mutex::new(Vec::new()));
        let udp = Arc::new(udp);
        {
            let (hits, last_sent, udp) = (hits.clone(), last_sent.clone(), udp.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                loop {
                    let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                        continue;
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let query = buf[..n].to_vec();
                    let (last_sent, udp) = (last_sent.clone(), udp.clone());
                    tokio::spawn(async move {
                        tokio::time::sleep(opts.delay).await;
                        if let Some(resp) = fake_answer(&query, opts) {
                            *last_sent.lock().unwrap() = resp.clone();
                            let _ = udp.send_to(&resp, peer).await;
                        }
                    });
                }
            });
        }
        if let Some(tcp) = tcp {
            let (hits, last_sent) = (hits.clone(), last_sent.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = tcp.accept().await else {
                        continue;
                    };
                    let (hits, last_sent) = (hits.clone(), last_sent.clone());
                    tokio::spawn(async move {
                        while let Ok(len) = s.read_u16().await {
                            let mut q = vec![0u8; len as usize];
                            if s.read_exact(&mut q).await.is_err() {
                                return;
                            }
                            hits.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(opts.delay).await;
                            let Some(resp) = fake_answer(&q, opts) else {
                                return;
                            };
                            *last_sent.lock().unwrap() = resp.clone();
                            let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                            out.extend_from_slice(&resp);
                            if s.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });
        }
        FakeUpstream {
            addr,
            hits,
            last_sent,
        }
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn last_sent(&self) -> Vec<u8> {
        self.last_sent.lock().unwrap().clone()
    }
}

/// A UDP socket that receives and never answers. Keep it alive for the test.
pub async fn black_hole() -> (UdpSocket, SocketAddr) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    (s, a)
}

/// An address where nothing listens (UDP or TCP).
pub async fn closed_port() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    drop(s);
    a
}

/// Build a name keeping its letter case (`Name::from_str` lowercases).
pub fn dns_name(s: &str) -> Name {
    let labels: Vec<&[u8]> = s
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::as_bytes)
        .collect();
    let mut n = Name::from_labels(labels).unwrap();
    n.set_fqdn(true);
    n
}

pub fn query_bytes(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut m = Message::query();
    m.metadata.id = id;
    m.metadata.recursion_desired = true;
    m.queries
        .push(hickory_proto::op::Query::query(dns_name(name), qtype));
    m.to_vec().unwrap()
}

pub async fn udp_exchange(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(query, server).await.unwrap();
    let mut buf = vec![0u8; 65_535];
    let n = tokio::time::timeout(Duration::from_secs(10), s.recv(&mut buf))
        .await
        .expect("no UDP reply within 10 s")
        .unwrap();
    buf[..n].to_vec()
}

pub async fn udp_query(server: SocketAddr, name: &str, qtype: RecordType) -> Message {
    let id = next_id();
    let r = udp_exchange(server, &query_bytes(id, name, qtype)).await;
    let m = Message::from_vec(&r).unwrap();
    assert_eq!(m.metadata.id, id);
    m
}

pub async fn tcp_exchange(stream: &mut TcpStream, query: &[u8]) -> Vec<u8> {
    let mut out = (query.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(query);
    stream.write_all(&out).await.unwrap();
    let fut = async {
        let len = stream.read_u16().await.unwrap();
        let mut buf = vec![0u8; len as usize];
        stream.read_exact(&mut buf).await.unwrap();
        buf
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .expect("no TCP reply within 10 s")
}

pub fn next_id() -> u16 {
    static N: AtomicU32 = AtomicU32::new(0x1000);
    N.fetch_add(1, Ordering::Relaxed) as u16
}

pub fn a_answers(m: &Message) -> Vec<Ipv4Addr> {
    m.answers
        .iter()
        .filter_map(|r| match r.data {
            RData::A(A(ip)) => Some(ip),
            _ => None,
        })
        .collect()
}

pub fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pocketdns-it-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn record(id: u32, name: &str, ip: &str) -> ConfigRecord {
    ConfigRecord {
        id,
        name: name.into(),
        ip: ip.parse().unwrap(),
        enabled: true,
        comment: String::new(),
    }
}

/// A config listening on 127.0.0.1:0 everywhere.
pub fn test_config(upstreams: &[SocketAddr], records: Vec<ConfigRecord>) -> Config {
    let mut c = Config::default();
    c.dns.listen = vec!["127.0.0.1:0".parse().unwrap()];
    c.dns.upstreams = upstreams.iter().map(|u| u.to_string()).collect();
    c.dns.timeout_ms = 500;
    c.web.listen = "127.0.0.1:0".parse().unwrap();
    c.records = records;
    c
}

/// Start a server with its config saved in a fresh temp dir.
pub async fn start(config: Config) -> (RunningServer, PathBuf) {
    let dir = temp_dir("srv");
    let path = dir.join("pocketdns.toml");
    config.save(&path).unwrap();
    let server = Server::start(config, path.clone()).await.unwrap();
    (server, path)
}

/// A response from [`http`].
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Minimal HTTP/1.1 client for tests. Sends `Host: <addr>` unless a Host
/// header is given in `headers`.
pub async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    let body = body.unwrap_or("");
    if !body.is_empty() || method != "GET" {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
        .await
        .expect("HTTP response within 10 s")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").expect("HTTP head");
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    let body = if chunked {
        dechunk(rest)
    } else {
        rest.to_string()
    };
    HttpResponse {
        status,
        headers,
        body,
    }
}

fn dechunk(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = s.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&rest[..n]);
        s = &rest[n + 2..];
    }
    out
}

/// POST/PUT/DELETE with the CSRF header set.
pub async fn api(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> HttpResponse {
    http(addr, method, path, &[("X-PocketDNS", "1")], body).await
}
