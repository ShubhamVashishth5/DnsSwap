//! Web API and its guard (plan section 9, cases 12-17).

mod common;

use common::*;
use hickory_proto::rr::RecordType;
use pocketdns::config::{self, Config};
use pocketdns::Server;
use serde_json::json;

async fn server() -> (pocketdns::RunningServer, std::path::PathBuf, FakeUpstream) {
    let up = FakeUpstream::start(FakeOpts::default()).await;
    let (srv, path) = start(test_config(
        &[up.addr],
        vec![record(1, "myapp.test", "192.168.1.50")],
    ))
    .await;
    (srv, path, up)
}

#[tokio::test(flavor = "multi_thread")]
async fn page_and_api_served_with_security_headers() {
    let (srv, _, _up) = server().await;
    let r = http(srv.web, "GET", "/", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("PocketDNS"));
    assert!(r
        .header("content-security-policy")
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert!(r.header("access-control-allow-origin").is_none());
    let r = http(
        srv.web,
        "GET",
        "/api/records",
        &[("Host", "localhost:8053")],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()[0]["name"], "myapp.test");
    assert_eq!(r.header("cache-control"), Some("no-store"));
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case12_foreign_host_is_403() {
    let (srv, _, _up) = server().await;
    for path in ["/", "/api/records", "/api/status"] {
        let r = http(srv.web, "GET", path, &[("Host", "evil.example")], None).await;
        assert_eq!(r.status, 403, "{path}");
        let r = http(srv.web, "GET", path, &[("Host", "evil.example:8053")], None).await;
        assert_eq!(r.status, 403, "{path}");
    }
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case13_csrf_header_and_origin() {
    let (srv, _, _up) = server().await;
    let body = r#"{"name":"a.test","ip":"10.0.0.1"}"#;
    let r = http(srv.web, "POST", "/api/records", &[], Some(body)).await;
    assert_eq!(r.status, 403, "missing X-PocketDNS");
    let r = http(
        srv.web,
        "POST",
        "/api/records",
        &[("X-PocketDNS", "0")],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 403, "wrong X-PocketDNS value");
    let r = http(
        srv.web,
        "POST",
        "/api/records",
        &[("X-PocketDNS", "1"), ("Origin", "http://evil.example")],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 403, "foreign Origin");
    let r = http(srv.web, "GET", "/api/records", &[("Origin", "null")], None).await;
    assert_eq!(r.status, 403, "foreign Origin on GET");
    for m in ["PUT", "DELETE"] {
        let r = http(srv.web, m, "/api/records/1", &[], Some(body)).await;
        assert_eq!(r.status, 403, "{m} without header");
    }
    let r = http(srv.web, "PUT", "/api/settings", &[], Some("{}")).await;
    assert_eq!(r.status, 403);
    let origin = format!("http://{}", srv.web);
    let r = http(
        srv.web,
        "POST",
        "/api/records",
        &[("X-PocketDNS", "1"), ("Origin", &origin)],
        Some(body),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    // Nothing changed by the refused requests: 2 records now, not more.
    let r = http(srv.web, "GET", "/api/records", &[], None).await;
    assert_eq!(r.json().as_array().unwrap().len(), 2);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case14_validation_errors_name_the_field() {
    let (srv, _, _up) = server().await;
    let cases = [
        (r#"{"name":"a.test","ip":"10.0.0.300"}"#, "ip"),
        (r#"{"name":"a.test","ip":""}"#, "ip"),
        (r#"{"name":"a.test","ip":"a.test"}"#, "ip"),
        (r#"{"name":"bad..name","ip":"10.0.0.1"}"#, "name"),
        (r#"{"name":"","ip":"10.0.0.1"}"#, "name"),
        (r#"{"name":"*","ip":"10.0.0.1"}"#, "name"),
        (r#"{"name":"bücher.test","ip":"10.0.0.1"}"#, "name"),
        (r#"{"name":"myapp.test","ip":"192.168.1.50"}"#, "ip"),
        (
            r#"{"name":"c.test","ip":"10.0.0.1","comment":"two\nlines"}"#,
            "comment",
        ),
    ];
    for (body, field) in cases {
        let r = api(srv.web, "POST", "/api/records", Some(body)).await;
        assert_eq!(r.status, 400, "{body}");
        let j = r.json();
        assert_eq!(j["field"], field, "{body}");
        assert!(j["error"].as_str().unwrap().len() > 3);
    }
    let r = api(srv.web, "POST", "/api/records", Some("not json")).await;
    assert_eq!(r.status, 400);
    assert!(r.json()["error"].as_str().unwrap().contains("JSON"));

    let ourselves = format!("127.0.0.1:{}", srv.dns_udp[0].port());
    let settings = [
        (
            json!({"upstreams": ["dns.google"], "timeout_ms": 2000, "ttl": 60}),
            "upstreams[0]",
        ),
        (
            json!({"upstreams": ["1.1.1.1", "", ourselves], "timeout_ms": 2000, "ttl": 60}),
            "upstreams[2]",
        ),
        (
            json!({"upstreams": [], "timeout_ms": 2000, "ttl": 60}),
            "upstreams",
        ),
        (
            json!({"upstreams": ["1.1.1.1"], "timeout_ms": 5, "ttl": 60}),
            "timeout_ms",
        ),
        (
            json!({"upstreams": ["1.1.1.1"], "timeout_ms": 2000, "ttl": 999999}),
            "ttl",
        ),
    ];
    for (body, field) in settings {
        let r = api(srv.web, "PUT", "/api/settings", Some(&body.to_string())).await;
        assert_eq!(r.status, 400, "{body}");
        assert_eq!(r.json()["field"], field, "{body}");
    }
    let r = api(
        srv.web,
        "PUT",
        "/api/records/999",
        Some(r#"{"name":"x.test","ip":"1.2.3.4"}"#),
    )
    .await;
    assert_eq!(r.status, 404);
    let r = api(srv.web, "DELETE", "/api/records/999", None).await;
    assert_eq!(r.status, 404);
    let r = api(srv.web, "DELETE", "/api/records/abc", None).await;
    assert_eq!(r.status, 404);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case15_add_record_answers_at_once_and_is_saved() {
    let (srv, path, up) = server().await;
    let r = api(
        srv.web,
        "POST",
        "/api/records",
        Some(r#"{"name":"https://New.Test:8443/login","ip":"10.9.8.7","comment":"from UI"}"#),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let rec = r.json();
    assert_eq!(rec["name"], "new.test");
    assert_eq!(rec["enabled"], true);
    let id = rec["id"].as_u64().unwrap();
    assert_eq!(id, 2);

    let m = udp_query(srv.dns_udp[0], "new.test", RecordType::A).await;
    assert_eq!(
        a_answers(&m),
        ["10.9.8.7".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    assert_eq!(up.hits(), 0);

    let on_disk = Config::from_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(on_disk
        .records
        .iter()
        .any(|r| r.name == "new.test" && r.comment == "from UI"));

    // Disable it: the name goes upstream again.
    let r = api(
        srv.web,
        "PUT",
        &format!("/api/records/{id}"),
        Some(r#"{"name":"new.test","ip":"10.9.8.7","enabled":false,"comment":"off"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["enabled"], false);
    let m = udp_query(srv.dns_udp[0], "new.test", RecordType::A).await;
    assert_eq!(a_answers(&m), [FAKE_IP]);

    // Edit the IP of the original record.
    let r = api(
        srv.web,
        "PUT",
        "/api/records/1",
        Some(r#"{"name":"myapp.test","ip":"fd00::50","enabled":true,"comment":""}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let m = udp_query(srv.dns_udp[0], "myapp.test", RecordType::A).await;
    assert!(m.answers.is_empty(), "IPv6 only now: NODATA for A");

    // Delete it.
    let r = api(srv.web, "DELETE", "/api/records/1", None).await;
    assert_eq!(r.status, 204);
    let on_disk = Config::from_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(!on_disk.records.iter().any(|r| r.id == 1));
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case16_restart_from_saved_file() {
    let (srv, path, up) = server().await;
    api(
        srv.web,
        "POST",
        "/api/records",
        Some(r#"{"name":"*.dev.test","ip":"10.0.0.5"}"#),
    )
    .await;
    let body =
        json!({"upstreams": [up.addr.to_string(), "", "9.9.9.9"], "timeout_ms": 750, "ttl": 30});
    let r = api(srv.web, "PUT", "/api/settings", Some(&body.to_string())).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.json()["upstreams"],
        json!([up.addr.to_string(), "9.9.9.9"])
    );
    let records_before = http(srv.web, "GET", "/api/records", &[], None).await.json();
    let settings_before = http(srv.web, "GET", "/api/settings", &[], None)
        .await
        .json();
    srv.shutdown().await;

    let (config, outcome) = config::load_or_create(&path).unwrap();
    assert_eq!(outcome, config::LoadOutcome::Loaded);
    let srv = Server::start(config, path.clone()).await.unwrap();
    let records_after = http(srv.web, "GET", "/api/records", &[], None).await.json();
    let mut settings_after = http(srv.web, "GET", "/api/settings", &[], None)
        .await
        .json();
    assert_eq!(records_after, records_before);
    // Listen ports are ephemeral in tests; compare the saved settings only.
    for k in ["dns_listen", "web_listen"] {
        settings_after[k] = settings_before[k].clone();
    }
    assert_eq!(settings_after, settings_before);
    let m = udp_query(srv.dns_udp[0], "x.dev.test", RecordType::A).await;
    assert_eq!(m.answers[0].ttl, 30);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn case17_non_loopback_web_needs_password() {
    let mut c = test_config(&["192.0.2.1:53".parse().unwrap()], vec![]);
    c.web.listen = "0.0.0.0:0".parse().unwrap();
    let err = Server::start(c, temp_dir("pw").join("pocketdns.toml"))
        .await
        .err()
        .expect("must refuse to start")
        .to_string();
    assert!(err.contains("web.password"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn password_protects_every_route() {
    let mut c = test_config(&["192.0.2.1:53".parse().unwrap()], vec![]);
    c.web.password = "s3cret".into();
    let (srv, _) = start(c).await;
    let r = http(srv.web, "GET", "/", &[], None).await;
    assert_eq!(r.status, 401);
    assert!(r.header("www-authenticate").unwrap().starts_with("Basic"));
    let r = http(
        srv.web,
        "GET",
        "/api/status",
        &[("Authorization", "Basic dXNlcjp3cm9uZw==")],
        None,
    )
    .await;
    assert_eq!(r.status, 401);
    // "anyone:s3cret"
    let auth = "Basic YW55b25lOnMzY3JldA==";
    let r = http(
        srv.web,
        "GET",
        "/api/status",
        &[("Authorization", auth)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = http(
        srv.web,
        "POST",
        "/api/records",
        &[("Authorization", auth), ("X-PocketDNS", "1")],
        Some(r#"{"name":"a.test","ip":"10.0.0.1"}"#),
    )
    .await;
    assert_eq!(r.status, 201);
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_status_and_log() {
    let (srv, _, up) = server().await;
    let r = http(
        srv.web,
        "GET",
        "/api/resolve?name=MyApp.test&type=A",
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["source"], "local");
    assert_eq!(j["rcode"], "NOERROR");
    assert_eq!(
        j["answers"],
        json!([{"type": "A", "value": "192.168.1.50", "ttl": 60}])
    );

    let r = http(
        srv.web,
        "GET",
        "/api/resolve?name=example.com&type=aaaa",
        &[],
        None,
    )
    .await;
    let j = r.json();
    assert_eq!(j["source"], "upstream");
    assert_eq!(j["upstream"], up.addr.to_string());
    assert_eq!(j["answers"], json!([]));

    let r = http(srv.web, "GET", "/api/resolve?name=example.com", &[], None).await;
    assert_eq!(r.json()["answers"][0]["value"], FAKE_IP.to_string());

    let r = http(srv.web, "GET", "/api/resolve?name=a..b&type=A", &[], None).await;
    assert_eq!((r.status, r.json()["field"].clone()), (400, json!("name")));
    let r = http(
        srv.web,
        "GET",
        "/api/resolve?name=a.test&type=NOPE",
        &[],
        None,
    )
    .await;
    assert_eq!((r.status, r.json()["field"].clone()), (400, json!("type")));

    udp_query(srv.dns_udp[0], "myapp.test", RecordType::A).await;
    let s = http(srv.web, "GET", "/api/status", &[], None).await.json();
    assert_eq!(s["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(s["counters"]["queries"], 4);
    assert_eq!(s["counters"]["local"], 2);
    assert_eq!(s["counters"]["forwarded"], 2);
    assert_eq!(s["dns_listen"][0], srv.dns_udp[0].to_string());

    let log = http(srv.web, "GET", "/api/log", &[], None).await.json();
    let log = log.as_array().unwrap();
    assert_eq!(log.len(), 4);
    assert_eq!(log[0]["client"], "127.0.0.1");
    assert_eq!(log[0]["source"], "local");
    assert_eq!(log[1]["client"], "web UI");
    assert_eq!(log[1]["source"], "upstream");
    assert_eq!(log[2]["type"], "AAAA");
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_save_changes_nothing() {
    let (srv, path, _up) = server().await;
    // Make the save fail: replace the config's folder with a file.
    let dir = path.parent().unwrap().to_path_buf();
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, "not a folder").unwrap();
    let r = api(
        srv.web,
        "POST",
        "/api/records",
        Some(r#"{"name":"a.test","ip":"10.0.0.1"}"#),
    )
    .await;
    assert_eq!(r.status, 500, "{}", r.body);
    let records = http(srv.web, "GET", "/api/records", &[], None).await.json();
    assert_eq!(records.as_array().unwrap().len(), 1);
    let m = udp_query(srv.dns_udp[0], "a.test", RecordType::A).await;
    assert_eq!(a_answers(&m), [FAKE_IP], "snapshot unchanged");
    std::fs::remove_file(&dir).unwrap();
    srv.shutdown().await;
}
