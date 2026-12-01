//! DNS over TCP (plan section 9, case 9).

mod common;

use std::time::Duration;

use common::*;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread")]
async fn case9_tcp_local_and_forwarded_on_one_connection() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(
        &[up.addr],
        vec![record(1, "myapp.test", "192.168.1.50")],
    ))
    .await;
    let mut s = TcpStream::connect(srv.dns_tcp[0]).await.unwrap();

    let id = next_id();
    let raw = tcp_exchange(&mut s, &query_bytes(id, "MyApp.test", RecordType::A)).await;
    let m = Message::from_vec(&raw).unwrap();
    assert_eq!(m.metadata.id, id);
    assert!(m.metadata.authoritative);
    assert_eq!(m.queries[0].name().to_ascii(), "MyApp.test.");
    assert_eq!(
        a_answers(&m),
        ["192.168.1.50".parse::<std::net::Ipv4Addr>().unwrap()]
    );

    // Second query on the same connection goes upstream over TCP.
    let raw = tcp_exchange(
        &mut s,
        &query_bytes(next_id(), "example.com", RecordType::A),
    )
    .await;
    assert_eq!(raw, up.last_sent());
    assert_eq!(a_answers(&Message::from_vec(&raw).unwrap()), [FAKE_IP]);

    // And a third, local NODATA.
    let raw = tcp_exchange(
        &mut s,
        &query_bytes(next_id(), "myapp.test", RecordType::AAAA),
    )
    .await;
    let m = Message::from_vec(&raw).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty());

    assert_eq!(up.hits(), 1);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_failover_and_servfail() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let dead = closed_port().await;
    let (srv, _) = start(test_config(&[dead, up.addr], vec![])).await;
    let mut s = TcpStream::connect(srv.dns_tcp[0]).await.unwrap();
    let raw = tcp_exchange(
        &mut s,
        &query_bytes(next_id(), "example.com", RecordType::A),
    )
    .await;
    assert_eq!(a_answers(&Message::from_vec(&raw).unwrap()), [FAKE_IP]);
    srv.shutdown().await;

    let dead2 = closed_port().await;
    let (srv, _) = start(test_config(&[dead2], vec![])).await;
    let mut s = TcpStream::connect(srv.dns_tcp[0]).await.unwrap();
    let raw = tcp_exchange(
        &mut s,
        &query_bytes(next_id(), "example.com", RecordType::A),
    )
    .await;
    let m = Message::from_vec(&raw).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_garbage_closes_only_that_connection() {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, _) = start(test_config(
        &[up.addr],
        vec![record(1, "myapp.test", "192.168.1.50")],
    ))
    .await;
    {
        use tokio::io::AsyncWriteExt;
        let mut bad = TcpStream::connect(srv.dns_tcp[0]).await.unwrap();
        bad.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), bad.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "a dropped packet closes the connection");
    }
    let mut s = TcpStream::connect(srv.dns_tcp[0]).await.unwrap();
    let raw = tcp_exchange(&mut s, &query_bytes(next_id(), "myapp.test", RecordType::A)).await;
    assert_eq!(a_answers(&Message::from_vec(&raw).unwrap()).len(), 1);
    srv.shutdown().await;
}
