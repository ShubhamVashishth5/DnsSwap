//! Shared application state: the lock-free snapshot for the DNS hot path,
//! the config behind the single writer lock, counters and the query log.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use serde::Serialize;

use crate::config::Config;
use crate::store::Snapshot;

#[derive(Debug, Default)]
pub struct Stats {
    pub queries: AtomicU64,
    pub local: AtomicU64,
    pub forwarded: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Counters {
    pub queries: u64,
    pub local: u64,
    pub forwarded: u64,
    pub failed: u64,
    pub dropped: u64,
}

impl Stats {
    pub fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn read(&self) -> Counters {
        let r = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Counters {
            queries: r(&self.queries),
            local: r(&self.local),
            forwarded: r(&self.forwarded),
            failed: r(&self.failed),
            dropped: r(&self.dropped),
        }
    }
}

/// Where an answer came from.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// Built here: a local record, or FORMERR/NOTIMP.
    Local,
    /// Relayed from an upstream.
    Upstream,
    /// Every upstream failed; SERVFAIL built here.
    Error,
}

/// One row of the in-memory query log shown in the UI.
#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    /// Unix time in milliseconds.
    pub time: u64,
    pub client: String,
    pub name: String,
    #[serde(rename = "type")]
    pub qtype: String,
    pub source: Source,
    /// Upstream that answered, when `source` is `upstream`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    pub rcode: String,
    pub ms: f64,
}

pub struct AppState {
    pub snapshot: ArcSwap<Snapshot>,
    /// The single writer lock: every config change holds it from validation
    /// to snapshot swap.
    pub config: tokio::sync::Mutex<Config>,
    pub stats: Stats,
    pub qlog: Mutex<VecDeque<LogEntry>>,
    pub qlog_cap: usize,
    pub started: Instant,
    pub config_path: PathBuf,
    /// DNS addresses actually bound (UDP), for the UI.
    pub dns_listen: Vec<SocketAddr>,
    pub web_listen: SocketAddr,
    /// `web.password` at startup; empty means no auth. Restart to change.
    pub web_password: String,
}

impl AppState {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        dns_listen: Vec<SocketAddr>,
        web_listen: SocketAddr,
    ) -> Arc<AppState> {
        let qlog_cap = config.log.query_log_size;
        let web_password = config.web.password.clone();
        Arc::new(AppState {
            snapshot: ArcSwap::from_pointee(Snapshot::from_config(&config)),
            config: tokio::sync::Mutex::new(config),
            stats: Stats::default(),
            qlog: Mutex::new(VecDeque::with_capacity(qlog_cap.min(1024))),
            qlog_cap,
            started: Instant::now(),
            config_path,
            dns_listen,
            web_listen,
            web_password,
        })
    }

    pub fn log_query(&self, entry: LogEntry) {
        if self.qlog_cap == 0 {
            return;
        }
        // A poisoned lock only means another task panicked mid-push; the
        // deque itself is still usable.
        let mut q = self.qlog.lock().unwrap_or_else(|e| e.into_inner());
        while q.len() >= self.qlog_cap {
            q.pop_front();
        }
        q.push_back(entry);
    }

    /// Newest first.
    pub fn recent_queries(&self) -> Vec<LogEntry> {
        let q = self.qlog.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().rev().cloned().collect()
    }
}

pub fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
