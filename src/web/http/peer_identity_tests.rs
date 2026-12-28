use super::*;
use crate::peer_identity::{TRUST, exchange, listeners, pair};

#[tokio::test]
async fn web_bridge_requires_a_trusted_peer_and_an_unambiguous_identity() {
    let capability = [25; 32];
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(capability);
    let mut config = runtime_config(capability, WebCarrier::Https);
    // Keep repeated requests from the same IP below the bootstrap limit.
    config.web.limits.max_bootstraps_per_ip = 128;
    let generation = test_runtime_generation(1, config);
    let runtime = WebProcessRuntime::start(Arc::new(ArcSwap::from(generation.clone())));
    for (listener, ip) in listeners().await {
        for &(cidrs, allowed) in TRUST {
            for (headers, valid) in [
                ("", true),
                ("X-Forwarded-For: 192.0.2.10\r\n", true),
                (
                    "X-Forwarded-For: 192.0.2.10\r\nx-forwarded-for: 192.0.2.11\r\n",
                    false,
                ),
                ("X-Forwarded-For: 192.0.2.10, 192.0.2.11\r\n", false),
            ] {
                let (server, peer, client) = pair(&listener, ip).await;
                let request = format!(
                    "GET /?bridge={encoded} HTTP/1.1\r\nHost: proxy.example.com\r\n\
                     Connection: close\r\n{headers}\r\n"
                );
                let connection = serve_connection(
                    server,
                    peer,
                    WebClientIpSource::XForwardedFor,
                    cidrs.iter().map(|cidr| cidr.parse().unwrap()).collect(),
                    runtime.clone(),
                    CancellationToken::new(),
                    runtime.try_http_connection().unwrap(),
                );
                let ((), response) = tokio::join!(connection, exchange(client, &request));
                let (head, body) = split_response(&response);
                if allowed == Some(ip) && valid {
                    assert!(
                        head.starts_with(b"HTTP/1.1 200"),
                        "peer={ip} trust={cidrs:?}"
                    );
                    assert!(body.windows(11).any(|s| s == b"bootstrap=\""));
                } else {
                    // A valid capability must stay out of the decoy on identity rejection.
                    assert!(
                        head.starts_with(b"HTTP/1.1 404"),
                        "peer={ip} trust={cidrs:?}"
                    );
                    assert_eq!(body, b"not found\n");
                    assert_eq!(response_header(head, "cache-control"), "no-store");
                }
            }
        }
    }
    runtime.shutdown().await;
    generation.stop_sessions().await;
    generation.stop_background_tasks().await;
}
