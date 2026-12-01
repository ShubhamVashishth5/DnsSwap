//! The immutable runtime view of the config, rebuilt and swapped atomically
//! on every change (plan section 5.3), and the name lookup (section 4.2).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::config::Config;

/// Addresses for one name, split by family.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Addrs {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

impl Addrs {
    fn push(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) if !self.v4.contains(&a) => self.v4.push(a),
            IpAddr::V6(a) if !self.v6.contains(&a) => self.v6.push(a),
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Normalised name -> addresses.
    pub exact: HashMap<String, Addrs>,
    /// `.dev.test`-style suffixes, longest first.
    pub wildcards: Vec<(String, Addrs)>,
    pub upstreams: Vec<SocketAddr>,
    pub timeout: Duration,
    pub ttl: u32,
}

impl Snapshot {
    /// Build from a validated config. Only enabled records are included.
    pub fn from_config(config: &Config) -> Snapshot {
        let mut exact: HashMap<String, Addrs> = HashMap::new();
        let mut wild: HashMap<String, Addrs> = HashMap::new();
        for r in config.records.iter().filter(|r| r.enabled) {
            match r.name.strip_prefix('*') {
                // Keep the dot: "*.dev.test" -> ".dev.test".
                Some(suffix) => wild.entry(suffix.to_string()).or_default().push(r.ip),
                None => exact.entry(r.name.clone()).or_default().push(r.ip),
            }
        }
        let mut wildcards: Vec<(String, Addrs)> = wild.into_iter().collect();
        wildcards.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Snapshot {
            exact,
            wildcards,
            upstreams: config.upstream_addrs(),
            timeout: Duration::from_millis(config.dns.timeout_ms),
            ttl: config.dns.ttl,
        }
    }

    /// Look up an already folded name (see [`crate::names::fold`]): exact
    /// match first, then the longest matching wildcard suffix.
    pub fn lookup(&self, name: &str) -> Option<&Addrs> {
        if let Some(a) = self.exact.get(name) {
            return Some(a);
        }
        self.wildcards
            .iter()
            .find(|(suffix, _)| name.len() > suffix.len() && name.ends_with(suffix.as_str()))
            .map(|(_, a)| a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Record;

    fn snap(records: &[(&str, &str, bool)]) -> Snapshot {
        let config = Config {
            records: records
                .iter()
                .enumerate()
                .map(|(i, (name, ip, enabled))| Record {
                    id: i as u32 + 1,
                    name: name.to_string(),
                    ip: ip.parse().unwrap(),
                    enabled: *enabled,
                    comment: String::new(),
                })
                .collect(),
            ..Config::default()
        };
        config.validate().unwrap();
        Snapshot::from_config(&config)
    }

    fn v4(s: &Snapshot, name: &str) -> Option<Vec<String>> {
        s.lookup(name)
            .map(|a| a.v4.iter().map(|ip| ip.to_string()).collect())
    }

    #[test]
    fn exact_beats_wildcard() {
        let s = snap(&[
            ("*.dev.test", "10.0.0.5", true),
            ("api.dev.test", "10.0.0.9", true),
        ]);
        assert_eq!(v4(&s, "api.dev.test").unwrap(), ["10.0.0.9"]);
        assert_eq!(v4(&s, "web.dev.test").unwrap(), ["10.0.0.5"]);
    }

    #[test]
    fn longest_wildcard_wins() {
        let s = snap(&[
            ("*.test", "10.0.0.1", true),
            ("*.b.a.test", "10.0.0.3", true),
            ("*.a.test", "10.0.0.2", true),
        ]);
        assert_eq!(v4(&s, "x.b.a.test").unwrap(), ["10.0.0.3"]);
        assert_eq!(v4(&s, "x.y.b.a.test").unwrap(), ["10.0.0.3"]);
        assert_eq!(v4(&s, "b.a.test").unwrap(), ["10.0.0.2"]);
        assert_eq!(v4(&s, "x.a.test").unwrap(), ["10.0.0.2"]);
        assert_eq!(v4(&s, "a.test").unwrap(), ["10.0.0.1"]);
        assert_eq!(v4(&s, "other.test").unwrap(), ["10.0.0.1"]);
        assert!(s.lookup("test").is_none());
    }

    #[test]
    fn wildcard_does_not_match_its_own_base() {
        let s = snap(&[("*.a.test", "10.0.0.2", true)]);
        assert!(s.lookup("a.test").is_none());
        assert!(s.lookup("xa.test").is_none());
        assert!(s.lookup("x.a.test").is_some());
        assert!(s.lookup("x.y.a.test").is_some());
    }

    #[test]
    fn disabled_records_are_ignored() {
        let s = snap(&[
            ("a.test", "10.0.0.1", false),
            ("*.b.test", "10.0.0.2", false),
        ]);
        assert!(s.lookup("a.test").is_none());
        assert!(s.lookup("x.b.test").is_none());
        assert!(s.exact.is_empty() && s.wildcards.is_empty());
    }

    #[test]
    fn several_ips_per_name() {
        let s = snap(&[
            ("a.test", "10.0.0.1", true),
            ("a.test", "10.0.0.2", true),
            ("a.test", "fd00::1", true),
            ("a.test", "10.0.0.3", false),
        ]);
        let a = s.lookup("a.test").unwrap();
        assert_eq!(
            a.v4,
            [
                "10.0.0.1".parse::<Ipv4Addr>().unwrap(),
                "10.0.0.2".parse().unwrap()
            ]
        );
        assert_eq!(a.v6, ["fd00::1".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn settings_carried_over() {
        let s = snap(&[]);
        assert_eq!(s.ttl, 60);
        assert_eq!(s.timeout, Duration::from_millis(2000));
        assert_eq!(
            s.upstreams,
            ["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()]
        );
    }
}
