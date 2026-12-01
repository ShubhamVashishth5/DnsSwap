//! Request guard for the admin UI (plan section 6.2): Host check against DNS
//! rebinding, Origin and custom-header checks against CSRF, and optional
//! HTTP Basic auth.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;

use crate::state::AppState;

/// Header every non-GET API request must carry. Browsers cannot add a custom
/// header cross-origin without a CORS preflight, which we never approve.
pub const CSRF_HEADER: &str = "x-pocketdns";

pub async fn guard(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return forbidden("Missing Host header");
    };
    if !host_ok(host) {
        return forbidden("Host not allowed; open the UI via 127.0.0.1 or localhost");
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let same = origin
            .to_str()
            .ok()
            .is_some_and(|o| origin_matches(o, host));
        if !same {
            return forbidden("Cross-origin request refused");
        }
    }
    if !state.web_password.is_empty() && !auth_ok(headers, &state.web_password) {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                "Basic realm=\"PocketDNS\", charset=\"UTF-8\"",
            )],
            "Password required",
        )
            .into_response();
    }
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    if !safe && req.uri().path().starts_with("/api/") {
        let ok = headers
            .get(CSRF_HEADER)
            .is_some_and(|v| v.as_bytes() == b"1");
        if !ok {
            return forbidden("Missing X-PocketDNS header");
        }
    }
    next.run(req).await
}

fn forbidden(msg: &'static str) -> Response {
    (StatusCode::FORBIDDEN, msg).into_response()
}

/// True if `host` (a Host header value) is an IP literal or `localhost`,
/// with or without a port. A DNS-rebinding attack needs a domain name here.
pub fn host_ok(host: &str) -> bool {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !port_ok(after) {
            return false;
        }
        return inside.parse::<Ipv6Addr>().is_ok();
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) => {
                if !port_ok(&format!(":{port}")) {
                    return false;
                }
                name
            }
            None => host,
        }
    };
    name.eq_ignore_ascii_case("localhost") || name.parse::<Ipv4Addr>().is_ok()
}

/// Empty, or `:` followed by 1-5 digits.
fn port_ok(s: &str) -> bool {
    match s.strip_prefix(':') {
        None => s.is_empty(),
        Some(p) => !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// True if an `Origin` header names the same host and port as `Host`.
pub fn origin_matches(origin: &str, host: &str) -> bool {
    let authority = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    authority.is_some_and(|a| a.trim_end_matches('/').eq_ignore_ascii_case(host.trim()))
}

/// Basic auth with any username; the password is compared in constant time.
fn auth_ok(headers: &HeaderMap, password: &str) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(b64) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Some(colon) = decoded.iter().position(|&b| b == b':') else {
        return false;
    };
    constant_time_eq(&decoded[colon + 1..], password.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8053",
            "localhost",
            "LOCALHOST:8053",
            "[::1]",
            "[::1]:8053",
            "192.168.1.10:8053",
        ] {
            assert!(host_ok(ok), "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:8053",
            "localhost.evil.example",
            "127.0.0.1.nip.io",
            "[::1",
            "[evil]:80",
            "127.0.0.1:",
            "127.0.0.1:80x",
            "",
            "::1",
        ] {
            assert!(!host_ok(bad), "{bad}");
        }
    }

    #[test]
    fn origins() {
        assert!(origin_matches("http://127.0.0.1:8053", "127.0.0.1:8053"));
        assert!(origin_matches("http://localhost:8053", "LocalHost:8053"));
        assert!(!origin_matches("http://evil.example", "127.0.0.1:8053"));
        assert!(!origin_matches("http://127.0.0.1:9999", "127.0.0.1:8053"));
        assert!(!origin_matches("null", "127.0.0.1:8053"));
    }

    #[test]
    fn basic_auth() {
        let mut h = HeaderMap::new();
        assert!(!auth_ok(&h, "pw"));
        let enc = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        h.insert(header::AUTHORIZATION, enc("anyone:pw").parse().unwrap());
        assert!(auth_ok(&h, "pw"));
        h.insert(header::AUTHORIZATION, enc(":pw").parse().unwrap());
        assert!(auth_ok(&h, "pw"));
        h.insert(header::AUTHORIZATION, enc("user:pw2").parse().unwrap());
        assert!(!auth_ok(&h, "pw"));
        h.insert(header::AUTHORIZATION, enc("user:p").parse().unwrap());
        assert!(!auth_ok(&h, "pw"));
        h.insert(header::AUTHORIZATION, "Basic !!!".parse().unwrap());
        assert!(!auth_ok(&h, "pw"));
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
