//! Config types, defaults, validation and atomic save (plan section 5).

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use serde::{Deserialize, Deserializer, Serialize};

use crate::names;

/// File name used next to the exe when `--config` is not given.
pub const DEFAULT_FILE_NAME: &str = "pocketdns.toml";

const HEADER: &str = "# PocketDNS config. The web UI rewrites this file; comments are not kept.\n";

/// What a first run writes. Parses to `Config::default()` (checked in tests).
pub const DEFAULT_TOML: &str = r#"# PocketDNS config. The web UI rewrites this file; comments are not kept.

[dns]
listen = ["0.0.0.0:53", "[::]:53"]   # restart needed to change
upstreams = ["1.1.1.1", "8.8.8.8"]    # 1-3 IP literals, optional :port
timeout_ms = 2000                     # per upstream attempt
ttl = 60                              # seconds, for local answers

[web]
listen = "127.0.0.1:8053"            # restart needed to change
password = ""                         # required when listen is not loopback

[log]
level = "info"                        # error | warn | info | debug
query_log_size = 200                  # entries kept in memory for the UI
"#;

pub const MAX_UPSTREAMS: usize = 3;
pub const TIMEOUT_RANGE_MS: (u64, u64) = (100, 10_000);
pub const MAX_TTL: u32 = 86_400;
pub const MAX_QUERY_LOG: usize = 10_000;
pub const MAX_COMMENT: usize = 200;
pub const LOG_LEVELS: [&str; 4] = ["error", "warn", "info", "debug"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    pub listen: Vec<SocketAddr>,
    #[serde(deserialize_with = "de_upstreams")]
    pub upstreams: Vec<String>,
    pub timeout_ms: u64,
    pub ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebConfig {
    pub listen: SocketAddr,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub level: String,
    pub query_log_size: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// 0 means "not assigned yet"; real ids start at 1.
    #[serde(default)]
    pub id: u32,
    #[serde(deserialize_with = "de_hostname")]
    pub name: String,
    pub ip: IpAddr,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: String,
}

fn yes() -> bool {
    true
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            listen: vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()],
            upstreams: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            timeout_ms: 2000,
            ttl: 60,
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        WebConfig {
            listen: "127.0.0.1:8053".parse().unwrap(),
            password: String::new(),
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig {
            level: "info".into(),
            query_log_size: 200,
        }
    }
}

/// Field-tagged validation error, reused by the web API for `400` replies.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

impl FieldError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        FieldError {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for FieldError {}

fn de_hostname<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let raw = String::deserialize(d)?;
    names::normalize(&raw).map_err(|e| serde::de::Error::custom(format!("'{raw}': {e}")))
}

fn de_upstreams<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let raw = Vec::<String>::deserialize(d)?;
    raw.iter()
        .map(|s| {
            parse_upstream(s)
                .map(format_upstream)
                .map_err(|e| serde::de::Error::custom(format!("'{s}': {e}")))
        })
        .collect()
}

/// Parse `1.1.1.1`, `9.9.9.9:53`, `2606:4700::1111` or `[2606:4700::1111]:53`.
/// Hostnames are rejected, which avoids a bootstrap problem.
pub fn parse_upstream(s: &str) -> Result<SocketAddr, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Enter an IP address".into());
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err("Port 0 is not valid".into());
        }
        return Ok(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<Ipv6Addr>() {
            return Ok(SocketAddr::new(IpAddr::V6(ip), 53));
        }
    }
    Err("Upstream must be an IP address, optionally with :port (hostnames are not allowed)".into())
}

/// Canonical text form: the bare IP when the port is 53, else `ip:port` /
/// `[ip]:port`.
pub fn format_upstream(sa: SocketAddr) -> String {
    if sa.port() == 53 {
        sa.ip().to_string()
    } else {
        sa.to_string()
    }
}

impl Config {
    /// Parse TOML text. Hostnames and upstreams are normalised and checked
    /// here; cross-field rules are in [`Config::validate`].
    pub fn from_toml(text: &str) -> anyhow::Result<Config> {
        let config: Config = toml::from_str(text).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(config)
    }

    pub fn to_toml(&self) -> String {
        let body = toml::to_string(self).expect("config always serialises");
        format!("{HEADER}\n{body}")
    }

    /// Upstreams as socket addresses. Entries are validated before they get
    /// into a `Config`, so invalid ones never occur; they are skipped anyway.
    pub fn upstream_addrs(&self) -> Vec<SocketAddr> {
        self.dns
            .upstreams
            .iter()
            .filter_map(|s| parse_upstream(s).ok())
            .collect()
    }

    /// Give every record with `id == 0` the next free id. Returns true if
    /// anything changed.
    pub fn assign_ids(&mut self) -> bool {
        let mut next = self.records.iter().map(|r| r.id).max().unwrap_or(0);
        let mut changed = false;
        for r in self.records.iter_mut().filter(|r| r.id == 0) {
            next += 1;
            r.id = next;
            changed = true;
        }
        changed
    }

    pub fn next_id(&self) -> u32 {
        self.records.iter().map(|r| r.id).max().unwrap_or(0) + 1
    }

    /// Full semantic validation: everything the type system does not catch.
    pub fn validate(&self) -> Result<(), FieldError> {
        validate_upstreams(&self.dns.upstreams, &self.dns.listen)?;
        validate_timeout(self.dns.timeout_ms)?;
        validate_ttl(self.dns.ttl)?;
        if self.dns.listen.is_empty() {
            return Err(FieldError::new("dns.listen", "List at least one address"));
        }
        if !self.web.listen.ip().is_loopback() && self.web.password.is_empty() {
            return Err(FieldError::new(
                "web.password",
                format!(
                    "web.listen is {}, which other machines can reach; set web.password \
                     or use 127.0.0.1",
                    self.web.listen
                ),
            ));
        }
        if !LOG_LEVELS.contains(&self.log.level.as_str()) {
            return Err(FieldError::new(
                "log.level",
                format!("Must be one of {}", LOG_LEVELS.join(", ")),
            ));
        }
        if self.log.query_log_size > MAX_QUERY_LOG {
            return Err(FieldError::new(
                "log.query_log_size",
                format!("Must be at most {MAX_QUERY_LOG}"),
            ));
        }
        let mut ids = HashSet::new();
        let mut pairs = HashSet::new();
        for (i, r) in self.records.iter().enumerate() {
            let at = |f: &str| format!("records[{i}].{f}");
            match names::normalize(&r.name) {
                Ok(n) if n == r.name => {}
                Ok(_) => return Err(FieldError::new(at("name"), "Name is not normalised")),
                Err(e) => return Err(FieldError::new(at("name"), e)),
            }
            validate_comment(&r.comment).map_err(|e| FieldError::new(at("comment"), e))?;
            if r.id != 0 && !ids.insert(r.id) {
                return Err(FieldError::new(at("id"), format!("Duplicate id {}", r.id)));
            }
            if !pairs.insert((r.name.as_str(), r.ip)) {
                return Err(FieldError::new(
                    at("ip"),
                    format!("{} already maps to {}", r.name, r.ip),
                ));
            }
        }
        Ok(())
    }

    /// Write atomically: serialise, write `<path>.tmp`, flush, rename over the
    /// original. `std::fs::rename` replaces the target on Windows too.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_atomic(path, self.to_toml().as_bytes())
    }
}

pub fn validate_upstreams(
    upstreams: &[String],
    dns_listen: &[SocketAddr],
) -> Result<(), FieldError> {
    normalize_upstreams(upstreams, dns_listen).map(|_| ())
}

/// Check upstream entries and return them in canonical form. Blank entries
/// (empty UI inputs) are skipped; error fields keep the original index, so
/// `upstreams[2]` always means the third entry as given.
pub fn normalize_upstreams(
    upstreams: &[String],
    dns_listen: &[SocketAddr],
) -> Result<Vec<String>, FieldError> {
    let mut out = Vec::new();
    for (i, s) in upstreams.iter().enumerate() {
        if s.trim().is_empty() {
            continue;
        }
        let field = format!("upstreams[{i}]");
        let sa = parse_upstream(s).map_err(|e| FieldError::new(&field, e))?;
        let ours = dns_listen.iter().any(|l| l.port() == sa.port());
        if (sa.ip().is_loopback() || sa.ip().is_unspecified()) && ours {
            return Err(FieldError::new(
                field,
                format!(
                    "{} is PocketDNS itself; queries would loop back to us",
                    s.trim()
                ),
            ));
        }
        out.push(format_upstream(sa));
    }
    if out.is_empty() || out.len() > MAX_UPSTREAMS {
        return Err(FieldError::new(
            "upstreams",
            format!("List between 1 and {MAX_UPSTREAMS} upstream servers"),
        ));
    }
    Ok(out)
}

pub fn validate_timeout(ms: u64) -> Result<(), FieldError> {
    let (lo, hi) = TIMEOUT_RANGE_MS;
    if !(lo..=hi).contains(&ms) {
        return Err(FieldError::new(
            "timeout_ms",
            format!("Timeout must be between {lo} and {hi} ms"),
        ));
    }
    Ok(())
}

pub fn validate_ttl(ttl: u32) -> Result<(), FieldError> {
    if ttl > MAX_TTL {
        return Err(FieldError::new(
            "ttl",
            format!("TTL must be at most {MAX_TTL} seconds"),
        ));
    }
    Ok(())
}

pub fn validate_comment(c: &str) -> Result<(), String> {
    if c.chars().count() > MAX_COMMENT {
        return Err(format!("Comment must be at most {MAX_COMMENT} characters"));
    }
    if c.chars().any(|c| c.is_control()) {
        return Err("Comment must be a single line".into());
    }
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = tmp_path(path);
    let result = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Default config location: `pocketdns.toml` in the exe's folder.
pub fn default_path() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("cannot find the exe's own path")?;
    let dir = exe.parent().context("the exe has no parent folder")?;
    Ok(dir.join(DEFAULT_FILE_NAME))
}

/// Outcome of [`load_or_create`], so `main` can log what happened once
/// logging is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded,
    Created,
    /// Loaded, then re-saved because ids were assigned or names normalised.
    Resaved,
}

/// Load the config, creating a default file on first run.
pub fn load_or_create(path: &Path) -> anyhow::Result<(Config, LoadOutcome)> {
    let not_writable = |e: std::io::Error| {
        anyhow::anyhow!(
            "Cannot write the config file {}: {e}\n\
             Move pocketdns.exe to a folder you can write to, or pass --config <PATH>.",
            path.display()
        )
    };
    if !path.exists() {
        write_atomic(path, DEFAULT_TOML.as_bytes()).map_err(not_writable)?;
        return Ok((Config::default(), LoadOutcome::Created));
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("Cannot read the config file {}", path.display()))?;
    let mut config = Config::from_toml(&text)
        .with_context(|| format!("Invalid config file {}", path.display()))?;
    let changed = config.assign_ids();
    if let Err(e) = config.validate() {
        bail!("Invalid config file {}: {e}", path.display());
    }
    // Names are normalised while parsing; if that changed any of them, the
    // file differs from what we would write, so write it back too.
    if changed || names_changed(&text, &config) {
        config.save(path).map_err(not_writable)?;
        return Ok((config, LoadOutcome::Resaved));
    }
    // Probe that the folder is writable now rather than at the first UI save.
    let probe = tmp_path(path);
    fs::write(&probe, b"")
        .and_then(|_| fs::remove_file(&probe))
        .map_err(not_writable)?;
    Ok((config, LoadOutcome::Loaded))
}

/// True if the raw names in the file differ from their normalised forms.
fn names_changed(text: &str, config: &Config) -> bool {
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default)]
        records: Vec<RawRecord>,
    }
    #[derive(Deserialize)]
    struct RawRecord {
        name: String,
    }
    let Ok(raw) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    let Ok(raw) = raw.try_into::<Raw>() else {
        return false;
    };
    raw.records
        .iter()
        .zip(&config.records)
        .any(|(a, b)| a.name != b.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pocketdns-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rec(id: u32, name: &str, ip: &str) -> Record {
        Record {
            id,
            name: name.into(),
            ip: ip.parse().unwrap(),
            enabled: true,
            comment: String::new(),
        }
    }

    #[test]
    fn example_config_is_valid() {
        let c = Config::from_toml(include_str!("../config.example.toml")).unwrap();
        c.validate().unwrap();
        assert_eq!(c.dns, Config::default().dns);
        assert_eq!(c.records.len(), 4);
        assert!(c.records.iter().all(|r| r.id != 0));
    }

    #[test]
    fn default_toml_parses_to_default() {
        let c = Config::from_toml(DEFAULT_TOML).unwrap();
        assert_eq!(c, Config::default());
        c.validate().unwrap();
    }

    #[test]
    fn ipv4_and_ipv6_records_parse() {
        let c = Config::from_toml(
            r#"
            [[records]]
            id = 1
            name = "a.test"
            ip = "192.168.1.50"
            [[records]]
            id = 2
            name = "a.test"
            ip = "fd00::5"
            "#,
        )
        .unwrap();
        assert!(c.records[0].ip.is_ipv4());
        assert!(c.records[1].ip.is_ipv6());
        assert!(c.records[0].enabled);
        assert_eq!(c.records[0].comment, "");
        assert!(Config::from_toml("[[records]]\nname = \"a.test\"\nip = \"300.1.1.1\"").is_err());
        assert!(Config::from_toml("[[records]]\nname = \"a.test\"\nip = \"host\"").is_err());
    }

    #[test]
    fn names_normalised_on_parse_and_errors_name_the_line() {
        let c =
            Config::from_toml("[[records]]\nname = \"HTTPS://X.Test/\"\nip = \"1.2.3.4\"").unwrap();
        assert_eq!(c.records[0].name, "x.test");
        let err = Config::from_toml(
            "[dns]\nttl = 5\n\n[[records]]\nname = \"bad..name\"\nip = \"1.2.3.4\"",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("line 5"), "{err}");
        assert!(err.contains("bad..name"), "{err}");
    }

    #[test]
    fn upstream_parsing() {
        let p = |s| parse_upstream(s).unwrap();
        assert_eq!(p("1.1.1.1"), "1.1.1.1:53".parse().unwrap());
        assert_eq!(p("9.9.9.9:5353"), "9.9.9.9:5353".parse().unwrap());
        assert_eq!(
            p("2606:4700:4700::1111"),
            "[2606:4700:4700::1111]:53".parse().unwrap()
        );
        assert_eq!(
            p("[2606:4700:4700::1111]"),
            "[2606:4700:4700::1111]:53".parse().unwrap()
        );
        assert_eq!(
            p("[2606:4700:4700::1111]:53"),
            "[2606:4700:4700::1111]:53".parse().unwrap()
        );
        assert!(parse_upstream("dns.google").is_err());
        assert!(parse_upstream("dns.google:53").is_err());
        assert!(parse_upstream("").is_err());
        assert!(parse_upstream("1.1.1.1:0").is_err());
        assert_eq!(format_upstream(p("1.1.1.1")), "1.1.1.1");
        assert_eq!(format_upstream(p("1.1.1.1:5353")), "1.1.1.1:5353");
        assert_eq!(format_upstream(p("[::2]:5353")), "[::2]:5353");
        assert_eq!(format_upstream(p("[::2]:53")), "::2");
    }

    #[test]
    fn upstream_count_and_loop_guard() {
        let listen: Vec<SocketAddr> = vec!["0.0.0.0:53".parse().unwrap()];
        let ok = |v: &[&str]| {
            validate_upstreams(
                &v.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &listen,
            )
        };
        assert!(ok(&["1.1.1.1"]).is_ok());
        assert!(ok(&[]).is_err());
        assert!(ok(&["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]).is_err());
        let e = ok(&["1.1.1.1", "127.0.0.1"]).unwrap_err();
        assert_eq!(e.field, "upstreams[1]");
        assert!(ok(&["0.0.0.0"]).is_err());
        assert!(ok(&["::1"]).is_err());
        assert!(ok(&["[::]:53"]).is_err());
        // Loopback on another port (e.g. a local resolver) is fine.
        assert!(ok(&["127.0.0.1:5300"]).is_ok());
        // A LAN address on port 53 is fine.
        assert!(ok(&["192.168.1.1"]).is_ok());
        // Blank entries are skipped but indices are kept.
        let raw: Vec<String> = ["9.9.9.9", "", " 1.1.1.1:5353 "].map(String::from).to_vec();
        assert_eq!(
            normalize_upstreams(&raw, &listen).unwrap(),
            ["9.9.9.9", "1.1.1.1:5353"]
        );
        let raw: Vec<String> = ["9.9.9.9", "", "nope"].map(String::from).to_vec();
        assert_eq!(
            normalize_upstreams(&raw, &listen).unwrap_err().field,
            "upstreams[2]"
        );
        let raw: Vec<String> = ["", " "].map(String::from).to_vec();
        assert_eq!(
            normalize_upstreams(&raw, &listen).unwrap_err().field,
            "upstreams"
        );
    }

    #[test]
    fn validation_rules() {
        let mut c = Config::default();
        c.validate().unwrap();
        c.dns.timeout_ms = 50;
        assert_eq!(c.validate().unwrap_err().field, "timeout_ms");
        c.dns.timeout_ms = 2000;
        c.web.listen = "0.0.0.0:8053".parse().unwrap();
        assert_eq!(c.validate().unwrap_err().field, "web.password");
        c.web.password = "secret".into();
        c.validate().unwrap();
        c.log.level = "loud".into();
        assert_eq!(c.validate().unwrap_err().field, "log.level");
        c.log.level = "debug".into();
        c.records = vec![rec(1, "a.test", "1.2.3.4"), rec(1, "b.test", "1.2.3.4")];
        assert_eq!(c.validate().unwrap_err().field, "records[1].id");
        c.records = vec![rec(1, "a.test", "1.2.3.4"), rec(2, "a.test", "1.2.3.4")];
        assert_eq!(c.validate().unwrap_err().field, "records[1].ip");
        c.records = vec![rec(1, "a.test", "1.2.3.4"), rec(2, "a.test", "1.2.3.5")];
        c.validate().unwrap();
    }

    #[test]
    fn id_assignment() {
        let mut c = Config {
            records: vec![
                rec(0, "a.test", "1.1.1.1"),
                rec(7, "b.test", "1.1.1.1"),
                rec(0, "c.test", "1.1.1.1"),
            ],
            ..Config::default()
        };
        assert!(c.assign_ids());
        let ids: Vec<u32> = c.records.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![8, 7, 9]);
        assert!(!c.assign_ids());
        assert_eq!(c.next_id(), 10);
    }

    #[test]
    fn toml_round_trip() {
        let mut c = Config::default();
        c.dns.upstreams = vec!["9.9.9.9:5353".into(), "2606:4700:4700::1111".into()];
        c.records = vec![
            Record {
                comment: "dev \"box\" # not a comment".into(),
                ..rec(1, "myapp.test", "192.168.1.50")
            },
            Record {
                enabled: false,
                ..rec(2, "*.dev.test", "fd00::1")
            },
        ];
        let text = c.to_toml();
        assert!(text.starts_with(HEADER));
        let back = Config::from_toml(&text).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn first_run_creates_file() {
        let dir = temp_dir("firstrun");
        let path = dir.join(DEFAULT_FILE_NAME);
        let (c, outcome) = load_or_create(&path).unwrap();
        assert_eq!(outcome, LoadOutcome::Created);
        assert_eq!(c, Config::default());
        assert_eq!(fs::read_to_string(&path).unwrap(), DEFAULT_TOML);
        let (c2, outcome) = load_or_create(&path).unwrap();
        assert_eq!(outcome, LoadOutcome::Loaded);
        assert_eq!(c2, c);
        assert!(!tmp_path(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_ids_are_assigned_and_file_resaved() {
        let dir = temp_dir("ids");
        let path = dir.join(DEFAULT_FILE_NAME);
        fs::write(
            &path,
            "[[records]]\nid = 4\nname = \"a.test\"\nip = \"1.1.1.1\"\n\n\
             [[records]]\nname = \"B.test\"\nip = \"1.1.1.2\"\n",
        )
        .unwrap();
        let (c, outcome) = load_or_create(&path).unwrap();
        assert_eq!(outcome, LoadOutcome::Resaved);
        assert_eq!(c.records[1].id, 5);
        assert_eq!(c.records[1].name, "b.test");
        let on_disk = Config::from_toml(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(on_disk, c);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_file_stops_startup() {
        let dir = temp_dir("invalid");
        let path = dir.join(DEFAULT_FILE_NAME);
        fs::write(&path, "[dns]\nupstreams = [\"127.0.0.1\"]\n").unwrap();
        let err = load_or_create(&path).unwrap_err().to_string();
        assert!(err.contains("upstreams[0]"), "{err}");
        fs::write(&path, "[dns]\nbogus = 1\n").unwrap();
        let err = format!("{:#}", load_or_create(&path).unwrap_err());
        assert!(err.contains("bogus"), "{err}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_is_atomic_and_replaces() {
        let dir = temp_dir("save");
        let path = dir.join(DEFAULT_FILE_NAME);
        fs::write(&path, "old").unwrap();
        let c = Config::default();
        c.save(&path).unwrap();
        assert_eq!(
            Config::from_toml(&fs::read_to_string(&path).unwrap()).unwrap(),
            c
        );
        assert!(!tmp_path(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unwritable_folder_gives_a_hint() {
        let path = Path::new("/definitely/not/a/real/folder/pocketdns.toml");
        let err = load_or_create(path).unwrap_err().to_string();
        assert!(err.contains("--config"), "{err}");
    }
}
