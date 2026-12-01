//! The admin web server: one embedded HTML page and a small JSON API
//! (plan section 6.1).

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{middleware, Json, Router};
use hickory_proto::op::{Message, Query as DnsQuery};
use hickory_proto::rr::{Name, RecordType};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::info;

use super::guard::guard;
use crate::config::{
    format_upstream, normalize_upstreams, validate_comment, validate_timeout, validate_ttl, Config,
    FieldError, Record,
};
use crate::dns::forward::Transport;
use crate::dns::handler::rcode_name;
use crate::dns::server::process;
use crate::names;
use crate::state::{AppState, Source};
use crate::store::Snapshot;

const INDEX_HTML: &str = include_str!("../../web/index.html");

/// Content-Security-Policy for the page: inline script and style only, no
/// external requests, no framing.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                   connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; \
                   frame-ancestors 'none'";

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/records", get(list_records).post(create_record))
        .route(
            "/api/records/{id}",
            axum::routing::put(update_record).delete(delete_record),
        )
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/status", get(status))
        .route("/api/resolve", get(resolve))
        .route("/api/log", get(query_log))
        .layer(middleware::from_fn(no_store))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

async fn no_store(req: axum::extract::Request, next: middleware::Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

async fn index() -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        Html(INDEX_HTML),
    )
        .into_response()
}

/// A JSON error: `{"error": "...", "field": "name"}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    error: String,
    field: Option<String>,
}

impl ApiError {
    fn bad(field: &str, error: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::BAD_REQUEST,
            error: error.into(),
            field: Some(field.into()),
        }
    }

    fn not_found() -> Self {
        ApiError {
            status: StatusCode::NOT_FOUND,
            error: "No record with that id".into(),
            field: None,
        }
    }
}

impl From<FieldError> for ApiError {
    fn from(e: FieldError) -> Self {
        // "records[3].ip" -> "ip": the API deals in one record at a time.
        let field = match e.field.strip_prefix("records[") {
            Some(rest) => rest
                .split_once("].")
                .map_or(e.field.clone(), |(_, f)| f.into()),
            None => e.field.clone(),
        };
        ApiError::bad(&field, e.message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.error, "field": self.field });
        (self.status, Json(body)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn parse_body<T: DeserializeOwned>(body: &Bytes) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|e| ApiError {
        status: StatusCode::BAD_REQUEST,
        error: format!("Invalid JSON: {e}"),
        field: None,
    })
}

/// The single write path: validate the new config, save it atomically, swap
/// in the new snapshot, then replace the in-memory config. If the save
/// fails nothing changes, so memory and disk never disagree.
async fn commit(state: &AppState, current: &mut Config, new: Config) -> ApiResult<()> {
    new.validate()?;
    new.save(&state.config_path).map_err(|e| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        error: format!("Could not save {}: {e}", state.config_path.display()),
        field: None,
    })?;
    state.snapshot.store(Arc::new(Snapshot::from_config(&new)));
    *current = new;
    Ok(())
}

// ---- records ------------------------------------------------------------

#[derive(Deserialize)]
struct RecordInput {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ip: String,
    enabled: Option<bool>,
    comment: Option<String>,
}

/// Validate user input for one record into (name, ip, comment).
fn check_record(input: &RecordInput) -> ApiResult<(String, IpAddr, Option<String>)> {
    let name = names::normalize(&input.name).map_err(|e| ApiError::bad("name", e))?;
    let ip_text = input.ip.trim();
    if ip_text.is_empty() {
        return Err(ApiError::bad("ip", "Enter an IP address"));
    }
    let ip = IpAddr::from_str(ip_text)
        .map_err(|_| ApiError::bad("ip", "Enter a valid IPv4 or IPv6 address"))?;
    let comment = input.comment.as_ref().map(|c| c.trim().to_string());
    if let Some(c) = &comment {
        validate_comment(c).map_err(|e| ApiError::bad("comment", e))?;
    }
    Ok((name, ip, comment))
}

fn sorted(records: &[Record]) -> Vec<Record> {
    let mut v = records.to_vec();
    v.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.ip.cmp(&b.ip))
            .then(a.id.cmp(&b.id))
    });
    v
}

async fn list_records(State(state): State<Arc<AppState>>) -> Json<Vec<Record>> {
    Json(sorted(&state.config.lock().await.records))
}

async fn create_record(State(state): State<Arc<AppState>>, body: Bytes) -> ApiResult<Response> {
    let input: RecordInput = parse_body(&body)?;
    let (name, ip, comment) = check_record(&input)?;
    let mut config = state.config.lock().await;
    let record = Record {
        id: config.next_id(),
        name,
        ip,
        enabled: input.enabled.unwrap_or(true),
        comment: comment.unwrap_or_default(),
    };
    let mut new = config.clone();
    new.records.push(record.clone());
    commit(&state, &mut config, new).await?;
    info!("Added record {} -> {}", record.name, record.ip);
    Ok((StatusCode::CREATED, Json(record)).into_response())
}

async fn update_record(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Record>> {
    let id: u32 = id.parse().map_err(|_| ApiError::not_found())?;
    let input: RecordInput = parse_body(&body)?;
    let (name, ip, comment) = check_record(&input)?;
    let mut config = state.config.lock().await;
    let mut new = config.clone();
    let rec = new
        .records
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(ApiError::not_found)?;
    rec.name = name;
    rec.ip = ip;
    if let Some(e) = input.enabled {
        rec.enabled = e;
    }
    if let Some(c) = comment {
        rec.comment = c;
    }
    let updated = rec.clone();
    commit(&state, &mut config, new).await?;
    let on = if updated.enabled { "on" } else { "off" };
    info!("Updated record {} -> {} ({on})", updated.name, updated.ip);
    Ok(Json(updated))
}

async fn delete_record(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id: u32 = id.parse().map_err(|_| ApiError::not_found())?;
    let mut config = state.config.lock().await;
    let mut new = config.clone();
    let before = new.records.len();
    new.records.retain(|r| r.id != id);
    if new.records.len() == before {
        return Err(ApiError::not_found());
    }
    commit(&state, &mut config, new).await?;
    info!("Deleted record {id}");
    Ok(StatusCode::NO_CONTENT)
}

// ---- settings and status -------------------------------------------------

#[derive(Serialize)]
struct Settings {
    upstreams: Vec<String>,
    timeout_ms: u64,
    ttl: u32,
    dns_listen: Vec<String>,
    web_listen: String,
}

fn settings_of(state: &AppState, config: &Config) -> Settings {
    Settings {
        upstreams: config.dns.upstreams.clone(),
        timeout_ms: config.dns.timeout_ms,
        ttl: config.dns.ttl,
        dns_listen: state.dns_listen.iter().map(|a| a.to_string()).collect(),
        web_listen: state.web_listen.to_string(),
    }
}

async fn get_settings(State(state): State<Arc<AppState>>) -> Json<Settings> {
    let config = state.config.lock().await;
    Json(settings_of(&state, &config))
}

#[derive(Deserialize)]
struct SettingsInput {
    #[serde(default)]
    upstreams: Vec<String>,
    timeout_ms: u64,
    ttl: u32,
}

async fn put_settings(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> ApiResult<Json<Settings>> {
    let input: SettingsInput = parse_body(&body)?;
    let mut config = state.config.lock().await;
    // Guard against loops on both the configured and the actually bound
    // ports (they differ when the config says port 0).
    let ours: Vec<_> = config
        .dns
        .listen
        .iter()
        .chain(&state.dns_listen)
        .copied()
        .collect();
    let upstreams = normalize_upstreams(&input.upstreams, &ours)?;
    validate_timeout(input.timeout_ms)?;
    validate_ttl(input.ttl)?;
    let mut new = config.clone();
    new.dns.upstreams = upstreams;
    new.dns.timeout_ms = input.timeout_ms;
    new.dns.ttl = input.ttl;
    commit(&state, &mut config, new).await?;
    info!(
        "Settings saved: upstreams {}, timeout {} ms, TTL {} s",
        config.dns.upstreams.join(", "),
        config.dns.timeout_ms,
        config.dns.ttl
    );
    Ok(Json(settings_of(&state, &config)))
}

async fn status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_s": state.started.elapsed().as_secs(),
        "config_path": state.config_path.display().to_string(),
        "dns_listen": state.dns_listen.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "counters": state.stats.read(),
    }))
}

async fn query_log(State(state): State<Arc<AppState>>) -> Json<Vec<crate::state::LogEntry>> {
    Json(state.recent_queries())
}

// ---- test lookup ---------------------------------------------------------

#[derive(Deserialize)]
struct ResolveParams {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    qtype: Option<String>,
}

#[derive(Serialize)]
struct Answer {
    #[serde(rename = "type")]
    rtype: String,
    value: String,
    ttl: u32,
}

/// Build a real query and run it through the same path as DNS clients,
/// forwarding included, then parse the reply for display.
async fn resolve(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ResolveParams>,
) -> ApiResult<Json<serde_json::Value>> {
    let name = names::normalize(&params.name).map_err(|e| ApiError::bad("name", e))?;
    let type_text = params
        .qtype
        .as_deref()
        .unwrap_or("A")
        .trim()
        .to_ascii_uppercase();
    let qtype = RecordType::from_str(&type_text)
        .ok()
        .filter(|t| !matches!(t, RecordType::Unknown(_)))
        .ok_or_else(|| ApiError::bad("type", "Unknown record type"))?;
    let qname =
        Name::from_ascii(format!("{name}.")).map_err(|e| ApiError::bad("name", e.to_string()))?;
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    msg.queries.push(DnsQuery::query(qname, qtype));
    let bytes = msg
        .to_vec()
        .map_err(|e| ApiError::bad("name", e.to_string()))?;

    let mut out = process(&state, &bytes, Transport::Udp, "web UI".into()).await;
    // A truncated UDP answer gets retried over TCP, as a real client would.
    if out
        .reply
        .as_ref()
        .is_some_and(|r| r.len() > 2 && r[2] & 0x02 != 0)
    {
        out = process(&state, &bytes, Transport::Tcp, "web UI".into()).await;
    }
    let reply = out.reply.as_deref().and_then(|r| Message::from_vec(r).ok());
    let Some(reply) = reply else {
        return Ok(Json(json!({
            "source": Source::Error, "rcode": "SERVFAIL", "answers": [], "ms": out.ms,
        })));
    };
    let answers: Vec<Answer> = reply
        .answers
        .iter()
        .map(|r| Answer {
            rtype: r.record_type().to_string(),
            value: r.data.to_string(),
            ttl: r.ttl,
        })
        .collect();
    let mut body = json!({
        "source": out.source,
        "rcode": rcode_name(reply.metadata.response_code.low()),
        "answers": answers,
        "ms": out.ms,
    });
    if let Some(up) = out.upstream {
        body["upstream"] = json!(format_upstream(up));
    }
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::INDEX_HTML;

    #[test]
    fn page_is_self_contained_and_never_uses_inner_html() {
        let code = INDEX_HTML.replace("never innerHTML", "");
        assert!(!code.contains("innerHTML"));
        assert!(!code.contains("outerHTML"));
        assert!(!code.contains("insertAdjacentHTML"));
        assert!(!code.contains("http://") && !code.contains("https://"));
        assert!(!code.contains("<script src") && !code.contains("<link rel=\"stylesheet\""));
    }
}
