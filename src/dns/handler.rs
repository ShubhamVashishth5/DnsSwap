//! The pure core of the DNS path: query bytes + snapshot -> decision.
//! No I/O happens here, so every rule in plan section 4 is unit-testable.

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

use crate::names;
use crate::store::{Addrs, Snapshot};

/// What to do with one incoming packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Send these bytes back to the client.
    Reply(Vec<u8>),
    /// Relay the query bytes unchanged to the upstreams.
    Forward,
    /// Send nothing.
    Drop,
}

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// The fixed 12-byte DNS header, read by hand so that even packets hickory
/// would reject can be classified.
#[derive(Debug, Clone, Copy)]
struct Header {
    id: u16,
    qr: bool,
    opcode: u8,
    rd: bool,
    qdcount: u16,
}

fn header(b: &[u8]) -> Option<Header> {
    if b.len() < 12 {
        return None;
    }
    Some(Header {
        id: u16::from_be_bytes([b[0], b[1]]),
        qr: b[2] & 0x80 != 0,
        opcode: (b[2] >> 3) & 0x0F,
        rd: b[2] & 0x01 != 0,
        qdcount: u16::from_be_bytes([b[4], b[5]]),
    })
}

/// Parse the single question. Returns it and the byte offset where it ends.
fn question(b: &[u8]) -> Option<(Query, usize)> {
    let mut dec = BinDecoder::new(b.get(12..)?);
    let q = Query::read(&mut dec).ok()?;
    Some((q, 12 + dec.index()))
}

/// Decide how to treat one query (plan sections 4.3 and 4.5).
pub fn decide(query: &[u8], snap: &Snapshot) -> Decision {
    let Some(h) = header(query) else {
        return Decision::Drop;
    };
    if h.qr {
        return Decision::Drop;
    }
    if h.opcode != 0 {
        return Decision::Reply(error_reply(query, RCODE_NOTIMP, false));
    }
    if h.qdcount != 1 {
        return Decision::Forward;
    }
    let Some((q, _)) = question(query) else {
        return Decision::Reply(error_reply(query, RCODE_FORMERR, false));
    };
    if q.query_class() != DNSClass::IN {
        return Decision::Forward;
    }
    let name = names::fold(&q.name().to_ascii());
    match snap.lookup(&name) {
        Some(addrs) => match local_answer(h, q, addrs, snap.ttl) {
            Some(bytes) => Decision::Reply(bytes),
            None => Decision::Reply(error_reply(query, RCODE_SERVFAIL, true)),
        },
        None => Decision::Forward,
    }
}

/// Build the authoritative answer for a matched name.
fn local_answer(h: Header, q: Query, addrs: &Addrs, ttl: u32) -> Option<Vec<u8>> {
    let mut msg = Message::response(h.id, OpCode::Query);
    msg.metadata.authoritative = true;
    msg.metadata.recursion_desired = h.rd;
    msg.metadata.recursion_available = true;
    msg.metadata.response_code = ResponseCode::NoError;
    let qtype = q.query_type();
    let owner = q.name().clone();
    if matches!(qtype, RecordType::A | RecordType::ANY) {
        for ip in &addrs.v4 {
            msg.answers
                .push(Record::from_rdata(owner.clone(), ttl, RData::A(A(*ip))));
        }
    }
    if matches!(qtype, RecordType::AAAA | RecordType::ANY) {
        for ip in &addrs.v6 {
            msg.answers.push(Record::from_rdata(
                owner.clone(),
                ttl,
                RData::AAAA(AAAA(*ip)),
            ));
        }
    }
    // Every other type (HTTPS, SVCB, MX, ...) gets NODATA: an empty answer
    // section. Owning all types for an overridden name keeps browsers from
    // getting the real site's address through a parallel query.
    msg.queries.push(q);
    msg.to_vec().ok()
}

/// A locally built error reply: same id and opcode, RD copied, RA set, and
/// the question echoed byte for byte when `echo_question` is set and it can
/// be parsed. Returns an empty vec only if `query` has no header.
pub fn error_reply(query: &[u8], rcode: u8, echo_question: bool) -> Vec<u8> {
    let Some(h) = header(query) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&h.id.to_be_bytes());
    out.push(0x80 | (h.opcode << 3) | u8::from(h.rd));
    out.push(0x80 | (rcode & 0x0F));
    let q_end = if echo_question && h.qdcount == 1 {
        question(query).map(|(_, end)| end)
    } else {
        None
    };
    out.extend_from_slice(&u16::from(q_end.is_some()).to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    if let Some(end) = q_end {
        out.extend_from_slice(&query[12..end]);
    }
    out
}

/// SERVFAIL for a query no upstream could answer.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    error_reply(query, RCODE_SERVFAIL, true)
}

/// Largest reply sent over UDP without EDNS (RFC 1035).
pub const UDP_PLAIN_MAX: usize = 512;

/// If a locally built UDP reply is over 512 bytes (a name with dozens of
/// addresses), send an empty reply with TC=1 instead so the client retries
/// over TCP. Local answers carry no EDNS, so 512 is the limit.
pub fn fit_udp(query: &[u8], reply: Vec<u8>) -> Vec<u8> {
    if reply.len() <= UDP_PLAIN_MAX {
        return reply;
    }
    let mut t = error_reply(query, RCODE_NOERROR, true);
    if t.len() > 2 {
        t[2] |= 0x04 | 0x02; // AA and TC
    }
    t
}

/// The low four bits of the response code in a DNS message.
pub fn rcode_of(msg: &[u8]) -> Option<u8> {
    msg.get(3).map(|b| b & 0x0F)
}

pub fn id_of(msg: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.first()?, *msg.get(1)?]))
}

/// Human name of a response code, as `dig` prints it.
pub fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        n => format!("RCODE{n}"),
    }
}

/// Name and type of the question, for the query log. `None` if the packet
/// has no parseable single question.
pub fn summary(query: &[u8]) -> Option<(String, String)> {
    let h = header(query)?;
    if h.qdcount != 1 {
        return None;
    }
    let (q, _) = question(query)?;
    Some((
        names::fold(&q.name().to_ascii()),
        q.query_type().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Record as ConfigRecord};
    use hickory_proto::op::MessageType;
    use hickory_proto::rr::Name;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Build a name keeping its letter case (`Name::from_str` lowercases).
    fn dns_name(s: &str) -> Name {
        let labels: Vec<&[u8]> = s
            .split('.')
            .filter(|l| !l.is_empty())
            .map(str::as_bytes)
            .collect();
        let mut n = Name::from_labels(labels).unwrap();
        n.set_fqdn(true);
        n
    }

    fn snap() -> Snapshot {
        let recs = [
            ("myapp.test", "192.168.1.50"),
            ("dual.test", "10.0.0.1"),
            ("dual.test", "10.0.0.2"),
            ("dual.test", "fd00::1"),
            ("v6only.test", "fd00::2"),
            ("*.dev.test", "10.0.0.5"),
        ];
        let config = Config {
            records: recs
                .iter()
                .enumerate()
                .map(|(i, (n, ip))| ConfigRecord {
                    id: i as u32 + 1,
                    name: n.to_string(),
                    ip: ip.parse().unwrap(),
                    enabled: true,
                    comment: String::new(),
                })
                .collect(),
            ..Config::default()
        };
        let mut config = config;
        config.dns.ttl = 42;
        Snapshot::from_config(&config)
    }

    fn query(name: &str, qtype: RecordType) -> Vec<u8> {
        let mut m = Message::query();
        m.metadata.id = 0xBEEF;
        m.metadata.recursion_desired = true;
        m.queries.push(Query::query(dns_name(name), qtype));
        m.to_vec().unwrap()
    }

    fn reply(d: Decision) -> Message {
        match d {
            Decision::Reply(b) => Message::from_vec(&b).unwrap(),
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    #[test]
    fn a_for_local_name() {
        let r = reply(decide(&query("MyApp.Test.", RecordType::A), &snap()));
        assert_eq!(r.metadata.id, 0xBEEF);
        assert_eq!(r.metadata.message_type, MessageType::Response);
        assert!(r.metadata.authoritative);
        assert!(r.metadata.recursion_desired);
        assert!(r.metadata.recursion_available);
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert!(r.edns.is_none());
        assert_eq!(r.queries.len(), 1);
        // Question echoed with the client's letter case.
        assert_eq!(r.queries[0].name().to_ascii(), "MyApp.Test.");
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].ttl, 42);
        assert_eq!(
            r.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 50)))
        );
    }

    #[test]
    fn question_bytes_echoed_exactly() {
        let q = query("MyApp.TEST.", RecordType::A);
        let Decision::Reply(r) = decide(&q, &snap()) else {
            panic!()
        };
        let (_, end) = question(&q).unwrap();
        assert_eq!(&r[12..end], &q[12..end]);
    }

    #[test]
    fn aaaa_for_ipv4_only_name_is_nodata() {
        let r = reply(decide(&query("myapp.test.", RecordType::AAAA), &snap()));
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert!(r.answers.is_empty());
    }

    #[test]
    fn a_for_ipv6_only_name_is_nodata() {
        let r = reply(decide(&query("v6only.test.", RecordType::A), &snap()));
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
        assert!(r.answers.is_empty());
    }

    #[test]
    fn other_types_are_nodata_not_forwarded() {
        for t in [
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::MX,
            RecordType::TXT,
            RecordType::CNAME,
        ] {
            let r = reply(decide(&query("myapp.test.", t), &snap()));
            assert_eq!(r.metadata.response_code, ResponseCode::NoError, "{t}");
            assert!(r.answers.is_empty(), "{t}");
            assert!(r.metadata.authoritative);
        }
    }

    #[test]
    fn aaaa_and_any() {
        let r = reply(decide(&query("dual.test.", RecordType::AAAA), &snap()));
        assert_eq!(r.answers.len(), 1);
        assert_eq!(
            r.answers[0].data,
            RData::AAAA(AAAA("fd00::1".parse::<Ipv6Addr>().unwrap()))
        );
        let r = reply(decide(&query("dual.test.", RecordType::A), &snap()));
        assert_eq!(r.answers.len(), 2);
        let r = reply(decide(&query("dual.test.", RecordType::ANY), &snap()));
        assert_eq!(r.answers.len(), 3);
    }

    #[test]
    fn wildcard_match() {
        let r = reply(decide(&query("x.y.Dev.test.", RecordType::A), &snap()));
        assert_eq!(r.answers[0].data, RData::A(A(Ipv4Addr::new(10, 0, 0, 5))));
        assert_eq!(
            decide(&query("dev.test.", RecordType::A), &snap()),
            Decision::Forward
        );
    }

    #[test]
    fn unknown_name_forwards() {
        assert_eq!(
            decide(&query("example.com.", RecordType::A), &snap()),
            Decision::Forward
        );
        assert_eq!(
            decide(&query(".", RecordType::NS), &snap()),
            Decision::Forward
        );
    }

    #[test]
    fn short_packets_and_responses_dropped() {
        assert_eq!(decide(&[], &snap()), Decision::Drop);
        assert_eq!(decide(&[0; 11], &snap()), Decision::Drop);
        let mut q = query("myapp.test.", RecordType::A);
        q[2] |= 0x80; // QR=1
        assert_eq!(decide(&q, &snap()), Decision::Drop);
    }

    #[test]
    fn non_query_opcode_is_notimp() {
        let mut q = query("myapp.test.", RecordType::A);
        q[2] |= 2 << 3; // opcode STATUS
        let Decision::Reply(r) = decide(&q, &snap()) else {
            panic!()
        };
        assert_eq!(rcode_of(&r), Some(RCODE_NOTIMP));
        assert_eq!(id_of(&r), Some(0xBEEF));
        assert_eq!((r[2] >> 3) & 0x0F, 2);
        assert_eq!(r[2] & 0x80, 0x80);
    }

    #[test]
    fn malformed_question_is_formerr() {
        let q = query("myapp.test.", RecordType::A);
        let Decision::Reply(r) = decide(&q[..16], &snap()) else {
            panic!()
        };
        assert_eq!(rcode_of(&r), Some(RCODE_FORMERR));
        assert_eq!(id_of(&r), Some(0xBEEF));
        // Header plus garbage label length.
        let mut bad = q[..12].to_vec();
        bad.extend_from_slice(&[0xC0, 0xFF]);
        let Decision::Reply(r) = decide(&bad, &snap()) else {
            panic!()
        };
        assert_eq!(rcode_of(&r), Some(RCODE_FORMERR));
    }

    #[test]
    fn qdcount_not_one_or_class_not_in_forwards() {
        let mut q = query("myapp.test.", RecordType::A);
        q[5] = 2;
        assert_eq!(decide(&q, &snap()), Decision::Forward);
        q[5] = 0;
        assert_eq!(decide(&q, &snap()), Decision::Forward);
        let mut m = Message::query();
        let mut qq = Query::query(dns_name("myapp.test."), RecordType::A);
        qq.set_query_class(DNSClass::CH);
        m.queries.push(qq);
        assert_eq!(decide(&m.to_vec().unwrap(), &snap()), Decision::Forward);
    }

    #[test]
    fn servfail_echoes_question() {
        let q = query("Example.COM.", RecordType::A);
        let r = Message::from_vec(&servfail(&q)).unwrap();
        assert_eq!(r.metadata.id, 0xBEEF);
        assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(r.metadata.message_type, MessageType::Response);
        assert!(r.metadata.recursion_available);
        assert_eq!(r.queries[0].name().to_ascii(), "Example.COM.");
    }

    #[test]
    fn random_bytes_never_panic() {
        let s = snap();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in 0..600 {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(x as u8);
            }
            let _ = decide(&buf, &s);
            // Also with a sane header in front.
            if len > 12 {
                buf[2] = 0x01;
                buf[4] = 0;
                buf[5] = 1;
                let _ = decide(&buf, &s);
                let _ = servfail(&buf);
                let _ = summary(&buf);
            }
        }
    }

    #[test]
    fn big_udp_answer_is_truncated() {
        let mut config = Config::default();
        for i in 0..40u32 {
            config.records.push(ConfigRecord {
                id: i + 1,
                name: "many.test".into(),
                ip: format!("10.0.0.{i}").parse().unwrap(),
                enabled: true,
                comment: String::new(),
            });
        }
        let q = query("many.test.", RecordType::A);
        let Decision::Reply(full) = decide(&q, &Snapshot::from_config(&config)) else {
            panic!()
        };
        assert!(full.len() > UDP_PLAIN_MAX);
        let small = fit_udp(&q, full.clone());
        let m = Message::from_vec(&small).unwrap();
        assert!(m.metadata.truncation);
        assert!(m.answers.is_empty());
        assert_eq!(m.metadata.id, 0xBEEF);
        assert_eq!(m.queries.len(), 1);
        let ok = reply(decide(&query("myapp.test.", RecordType::A), &snap()));
        assert!(!ok.metadata.truncation);
        assert_eq!(fit_udp(&q, vec![1, 2, 3]), vec![1, 2, 3]);
    }

    #[test]
    fn summary_for_log() {
        let q = query("MyApp.test.", RecordType::AAAA);
        assert_eq!(summary(&q), Some(("myapp.test".into(), "AAAA".into())));
        assert_eq!(summary(&[1, 2, 3]), None);
    }
}
