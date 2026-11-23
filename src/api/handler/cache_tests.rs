use super::*;
use crate::api::discovery::http_tests::Fixture;
use crate::maestro::generation::test_runtime_generation;
use http_body_util::BodyExt;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use serde_json::{Value, json};

const FIRST: &str = "0123456789abcdef0123456789abcdef";
const NEXT: &str = "fedcba9876543210fedcba9876543210";

fn user(name: &str, secret: &str, in_runtime: bool) -> Value {
    let unlimited = json!({
        "value": null, "configured_override": null, "global_value": 0, "origin": "unlimited"
    });
    let limits = json!({"max_tcp_conns": unlimited, "max_unique_ips": unlimited});
    json!({
        "username": name, "enabled": true, "in_runtime": in_runtime,
        "user_ad_tag": null, "max_tcp_conns": null, "expiration_rfc3339": null,
        "data_quota_bytes": null, "quota_period": null, "rate_limit_up_bps": null,
        "rate_limit_down_bps": null, "max_unique_ips": null,
        "limits": {
            "desired": limits, "effective": in_runtime.then_some(&limits),
            "effective_scope": "active_config_snapshot", "subsystem_convergence": "unknown"
        },
        "source_deny": [], "source_deny_status": {
            "effective": [], "runtime_reload_required": false, "apply_mode": "generation_reload",
            "reload_endpoint": "POST /v1/system/reload", "effective_scope": "request_generation_snapshot"
        },
        "current_connections": 0, "active_unique_ips": 0, "active_unique_ips_list": [],
        "recent_unique_ips": 0, "recent_unique_ips_list": [], "total_octets": 0,
        "links": {
            "classic": [format!("tg://proxy?server=proxy.test&port=443&secret={secret}")],
            "secure": [format!("tg://proxy?server=proxy.test&port=443&secret=dd{secret}")],
            "tls": [format!("tg://proxy?server=proxy.test&port=443&secret=ee{secret}6578616d706c652e636f6d")],
            "tls_domains": []
        }
    })
}

#[tokio::test]
async fn user_responses_preserve_payloads_and_forbid_storage() {
    let mut missing = Vec::new();
    // The startup display setting does not suppress credential-bearing API links.
    for show in ["'*'", "[]"] {
        let fixture = Fixture::new(false);
        let path = &fixture.shared.config_path;
        std::fs::write(
            path,
            format!(
                r#"
[server.api]
auth_header = 'Bearer discovery-test'
[general.modes]
classic = true
secure = true
tls = true
[general.links]
show = {show}
public_host = 'proxy.test'
public_port = 443
[censorship]
tls_domain = 'example.com'
[access.users]
alice = '{FIRST}'
"#
            ),
        )
        .unwrap();
        let config = ProxyConfig::load(path).unwrap();
        fixture
            .shared
            .active_runtime
            .store(test_runtime_generation(1, config));
        let alice = user("alice", FIRST, true);
        let updated = user("alice", NEXT, true);
        let mut disabled = updated.clone();
        disabled["enabled"] = json!(false);
        for (method, route, request, status, data) in [
            ("GET", "/v1/users", None, 200, json!([alice])),
            ("GET", "/v1/stats/users", None, 200, json!([alice])),
            ("GET", "/v1/users/alice/", None, 200, alice.clone()),
            (
                "PATCH",
                "/v1/users/alice",
                Some(json!({"secret": NEXT})),
                200,
                updated.clone(),
            ),
            ("POST", "/v1/users/alice/disable", None, 200, disabled),
            ("POST", "/v1/users/alice/enable", None, 200, updated),
            (
                "POST",
                "/v1/users/alice/rotate-secret",
                Some(json!({"secret": FIRST})),
                200,
                json!({"user": alice, "secret": FIRST}),
            ),
            (
                "POST",
                "/v1/users",
                Some(json!({"username": "bob", "secret": NEXT})),
                202,
                json!({"user": user("bob", NEXT, false), "secret": NEXT}),
            ),
        ] {
            let (actual, headers, body) = fixture
                .request_with_headers(method, route, true, request.as_ref(), &[])
                .await;
            assert_eq!(actual, status, "{method} {route}");
            assert_eq!(headers[CONTENT_TYPE], "application/json; charset=utf-8");
            let revision = current_revision(path).await.unwrap();
            assert_eq!(
                body,
                json!({"ok": true, "data": data, "revision": revision}),
                "{method} {route}"
            );
            if headers.get_all(CACHE_CONTROL).iter().ne(["no-store"]) {
                missing.push((method, route, show));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "expected exactly one no-store header on {missing:?}"
    );
}

#[tokio::test]
async fn empty_links_keep_the_same_cache_policy_and_response_bytes() {
    async fn check(status: StatusCode, data: &impl serde::Serialize) {
        let original = success_response(status, data, "fixture".into());
        let protected = sensitive_success_response(status, data, "fixture".into());
        assert_eq!(protected.status(), status);
        assert_eq!(protected.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            protected.into_body().collect().await.unwrap().to_bytes(),
            original.into_body().collect().await.unwrap().to_bytes()
        );
    }

    // The loader requires an enabled mode, so exercise empty links at the response boundary.
    let mut config = ProxyConfig::default();
    config.access.users = [("alice".to_owned(), FIRST.to_owned())].into();
    config.general.modes.tls = false;
    let mut users = users_from_config(
        &config,
        &Stats::new(),
        &UserIpTracker::new(),
        None,
        None,
        Some(&config),
    )
    .await;
    assert_eq!(
        serde_json::to_value(&users[0].links).unwrap(),
        json!({"classic": [], "secure": [], "tls": [], "tls_domains": []})
    );
    check(StatusCode::OK, &users).await;
    let user = users.pop().unwrap();
    check(StatusCode::OK, &user).await;
    let created = model::CreateUserResponse {
        user,
        secret: FIRST.into(),
    };
    check(StatusCode::CREATED, &created).await;
    check(StatusCode::ACCEPTED, &created).await;
}

#[tokio::test]
async fn config_with_upstream_credentials_forbids_storage() {
    let fixture = Fixture::new(false);
    let path = &fixture.shared.config_path;
    std::fs::write(
        path,
        r#"
[[upstreams]]
type = 'socks5'
address = '192.0.2.1:1080'
username = 'fixture'
password = 'test-password'
"#,
    )
    .unwrap();
    let (status, headers, body) = fixture
        .request_with_headers("GET", "/v1/config", true, None, &[])
        .await;
    let (data, revision) = config_edit::read_managed_config(path).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["data"]["upstreams"][0]["password"], "test-password");
    assert_eq!(
        body,
        json!({"ok": true, "data": data, "revision": revision})
    );
    assert_eq!(headers[CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn unrelated_json_responses_keep_their_cache_policy() {
    let fixture = Fixture::new(false);
    for route in ["/v1/health", "/v1/stats/users/active-ips"] {
        let (status, headers, _) = fixture
            .request_with_headers("GET", route, true, None, &[])
            .await;
        assert_eq!(status, 200);
        assert!(!headers.contains_key(CACHE_CONTROL));
    }
}
