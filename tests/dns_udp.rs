//! DNS over UDP, end to end (plan section 9, cases 1-8, 10, 11).

mod common;

use std::time::{Duration, Instant};

use common::*;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::net::UdpSocket;

fn local_records() -> Vec<pocketdns::config::Record> {
    vec![
        record(1, "myapp.test", "192.168.1.50"),
        record(2, "*.dev.test", "10.0.0.5"),
        record(3, "api.dev.test", "10.0.0.9"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn case1_a_for_local_name() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let id = next_id();
    let raw = udp_exchange(
        srv.dns_udp[0],
        &query_bytes(id, "MyApp.TEST", RecordType::A),
    )
    .await;
    let m = Message::from_vec(&raw).unwrap();
    assert_eq!(m.metadata.id, id);
    assert!(m.metadata.authoritative);
    assert!(m.metadata.recursion_available);
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert_eq!(m.queries[0].name().to_ascii(), "MyApp.TEST.");
    assert_eq!(
        a_answers(&m),
        ["192.168.1.50".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    assert_eq!(m.answers[0].ttl, 60);
    assert_eq!(up.hits(), 0);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case2_aaaa_for_ipv4_only_name_is_nodata() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let m = udp_query(srv.dns_udp[0], "myapp.test", RecordType::AAAA).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty());
    assert_eq!(up.hits(), 0, "nothing may be sent upstream");
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case3_https_for_local_name_is_nodata() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let m = udp_query(srv.dns_udp[0], "myapp.test", RecordType::HTTPS).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty());
    assert_eq!(up.hits(), 0);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case4_wildcard_and_exact_beats_wildcard() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let m = udp_query(srv.dns_udp[0], "web.dev.test", RecordType::A).await;
    assert_eq!(
        a_answers(&m),
        ["10.0.0.5".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    let m = udp_query(srv.dns_udp[0], "api.dev.test", RecordType::A).await;
    assert_eq!(
        a_answers(&m),
        ["10.0.0.9".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case5_unknown_name_relayed_byte_for_byte() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let raw = udp_exchange(
        srv.dns_udp[0],
        &query_bytes(next_id(), "example.com", RecordType::A),
    )
    .await;
    assert_eq!(raw, up.last_sent());
    let m = Message::from_vec(&raw).unwrap();
    assert_eq!(a_answers(&m), [FAKE_IP]);
    assert_eq!(up.hits(), 1);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case6_failover_from_closed_port() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let dead = closed_port().await;
    let (srv, _) = start(test_config(&[dead, up.addr], vec![])).await;
    let m = udp_query(srv.dns_udp[0], "example.com", RecordType::A).await;
    assert_eq!(a_answers(&m), [FAKE_IP]);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case7_all_upstreams_dead_gives_servfail() {
    let (_h1, a1) = black_hole().await;
    let (_h2, a2) = black_hole().await;
    let mut cfg = test_config(&[a1, a2], vec![]);
    cfg.dns.timeout_ms = 300;
    let (srv, _) = start(cfg).await;
    let t = Instant::now();
    let m = udp_query(srv.dns_udp[0], "Example.com", RecordType::A).await;
    let took = t.elapsed();
    assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(m.queries[0].name().to_ascii(), "Example.com.");
    assert!(took >= Duration::from_millis(550), "{took:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert_eq!(srv.state.stats.read().failed, 1);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case8_refused_moves_to_next_upstream() {
    let refuser = FakeUpstream::start(FakeOpts {
        refuse_all: true,
        ..Default::default()
    })
    .await;
    let good = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[refuser.addr, good.addr], vec![])).await;
    let m = udp_query(srv.dns_udp[0], "example.com", RecordType::A).await;
    assert_eq!(a_answers(&m), [FAKE_IP]);
    assert_eq!(refuser.hits(), 1);
    assert_eq!(good.hits(), 1);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn last_upstream_refused_is_relayed() {
    let good = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[good.addr], vec![])).await;
    let m = udp_query(srv.dns_udp[0], "refuse.example.com", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case10_garbage_then_valid_query() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut x: u32 = 0xC0FF_EE11;
    for len in [3usize, 40, 700] {
        let pkt: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        s.send_to(&pkt, srv.dns_udp[0]).await.unwrap();
    }
    let m = udp_query(srv.dns_udp[0], "myapp.test", RecordType::A).await;
    assert_eq!(a_answers(&m).len(), 1);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case11_client_gone_before_reply() {
    let slow = FakeUpstream::start(FakeOpts {
        delay: Duration::from_millis(200),
        ..Default::default()
    })
    .await;
    let (srv, _) = start(test_config(&[slow.addr], local_records())).await;
    for _ in 0..3 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(
            &query_bytes(next_id(), "example.com", RecordType::A),
            srv.dns_udp[0],
        )
        .await
        .unwrap();
        drop(s);
    }
    // Let the replies hit the closed ports (WSAECONNRESET on Windows).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let m = udp_query(srv.dns_udp[0], "myapp.test", RecordType::A).await;
    assert_eq!(a_answers(&m).len(), 1);
    let m = udp_query(srv.dns_udp[0], "example.com", RecordType::A).await;
    assert_eq!(a_answers(&m), [FAKE_IP]);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn counters_and_query_log() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(&[up.addr], local_records())).await;
    udp_query(srv.dns_udp[0], "myapp.test", RecordType::A).await;
    udp_query(srv.dns_udp[0], "example.com", RecordType::A).await;
    let c = srv.state.stats.read();
    assert_eq!((c.queries, c.local, c.forwarded, c.failed), (2, 1, 1, 0));
    let log = srv.state.recent_queries();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].name, "example.com");
    assert_eq!(log[0].qtype, "A");
    assert_eq!(log[0].rcode, "NOERROR");
    assert_eq!(log[1].name, "myapp.test");
    assert_eq!(log[1].client, "127.0.0.1");
    srv.shutdown().await;
}
