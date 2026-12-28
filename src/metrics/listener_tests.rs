use super::*;
use std::io;
use std::net::IpAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};

async fn scrape(listen: &str, source: &str, whitelist: &[&str]) -> Vec<u8> {
    scrape_with_headers(listen, source, whitelist, "").await
}

async fn scrape_with_headers(
    listen: &str,
    source: &str,
    whitelist: &[&str],
    extra: &str,
) -> Vec<u8> {
    let bound = bind(0, Some(listen.to_string()), 128).unwrap();
    let port = bound.listeners[0].0.local_addr().unwrap().port();
    let source: IpAddr = source.parse().unwrap();
    let mut config = ProxyConfig::default();
    config.server.metrics_whitelist = whitelist.iter().map(|cidr| cidr.parse().unwrap()).collect();
    let runtime = crate::maestro::generation::test_runtime_generation(1, config);
    runtime.stats.increment_connects_all();
    let control_plane = ProcessControlPlane::new();
    let web_control = crate::web::control::WebRuntimeControl::new();
    serve(
        bound,
        Arc::new(ArcSwap::from(runtime)),
        web_control.subscribe(),
        Arc::new(TlsFullCertBudget::new()),
        control_plane.clone(),
    );
    let result = timeout(Duration::from_secs(5), async {
        closing_request(connect(port, source).await, "/metrics", extra).await
    })
    .await;
    assert!(control_plane.shutdown(Duration::from_secs(2)).await);
    result.expect("metrics socket must respond or reject within the test deadline")
}

async fn connect(port: u16, source: IpAddr) -> TcpStream {
    let target: IpAddr = if source.is_ipv4() { "127.0.0.1" } else { "::1" }
        .parse()
        .unwrap();
    let socket = if source.is_ipv4() {
        TcpSocket::new_v4().unwrap()
    } else {
        TcpSocket::new_v6().unwrap()
    };
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    socket.connect(SocketAddr::new(target, port)).await.unwrap()
}

async fn closing_request(mut stream: TcpStream, path: &str, extra: &str) -> Vec<u8> {
    let mut response = Vec::new();
    // Admission must depend on the socket peer, never on claimed forwarding headers.
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Forwarded-For: 127.0.0.1\r\nForwarded: for=127.0.0.1\r\n{extra}\r\n"
    );
    match stream.write_all(request.as_bytes()).await {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) =>
        {
            return response;
        }
        Err(error) => panic!("metrics request write failed: {error}"),
    }
    match stream.read_to_end(&mut response).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("metrics response read failed: {error}"),
    }
    response
}

fn assert_metrics(response: &[u8]) {
    let response = std::str::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
    assert!(
        response.contains("telemt_connections_total 1"),
        "{response}"
    );
}

#[tokio::test]
async fn dual_stack_listener_accepts_ipv4_whitelist() {
    assert_metrics(&scrape("[::]:0", "127.0.0.1", &["127.0.0.1/32"]).await);
    assert_metrics(&scrape("[::]:0", "127.0.0.2", &["127.0.0.0/8"]).await);
}

#[tokio::test]
async fn dual_stack_listener_preserves_ipv6_whitelist_semantics() {
    assert_metrics(&scrape("[::]:0", "127.0.0.2", &["::ffff:127.0.0.0/104"]).await);
    assert_metrics(&scrape("[::]:0", "127.0.0.1", &["::/0"]).await);
    assert_metrics(&scrape("[::]:0", "::1", &["::1/128"]).await);
}

#[tokio::test]
async fn dual_stack_listener_rejects_unlisted_peers_and_forwarded_headers() {
    for (source, whitelist) in [
        ("127.0.0.2", "127.0.0.1/32"),
        ("127.0.0.1", "::1/128"),
        ("::1", "127.0.0.0/8"),
        ("::1", "2001:db8::/32"),
    ] {
        assert!(scrape("[::]:0", source, &[whitelist]).await.is_empty());
    }
}

#[tokio::test]
async fn explicit_ipv4_listener_and_empty_whitelist_still_work() {
    assert_metrics(&scrape("0.0.0.0:0", "127.0.0.1", &["127.0.0.1/32"]).await);
    assert!(
        scrape("0.0.0.0:0", "127.0.0.2", &["127.0.0.1/32"])
            .await
            .is_empty()
    );
    assert_metrics(&scrape("[::]:0", "127.0.0.1", &[]).await);
    assert_metrics(&scrape("[::]:0", "::1", &[]).await);
}

#[tokio::test]
async fn metrics_port_defaults_to_loopback_not_all_interfaces() {
    let bound = bind(0, None, 128).unwrap();
    assert!(!bound.listeners.is_empty());
    for (listener, _) in &bound.listeners {
        let address = listener.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        if address.is_ipv4() {
            let other = SocketAddr::new("127.0.0.2".parse().unwrap(), address.port());
            let error = timeout(Duration::from_secs(2), TcpStream::connect(other))
                .await
                .expect("unbound interface must reject promptly")
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        }
    }
}

#[tokio::test]
async fn explicit_metrics_listen_overrides_port_and_accepts_other_interfaces() {
    let bound = bind(1, Some("0.0.0.0:0".to_string()), 128).unwrap();
    assert_eq!(bound.listeners.len(), 1);
    let address = bound.listeners[0].0.local_addr().unwrap();
    assert!(address.ip().is_unspecified());
    assert_ne!(address.port(), 1);
    let other = SocketAddr::new("127.0.0.2".parse().unwrap(), address.port());
    let client = timeout(Duration::from_secs(2), TcpStream::connect(other))
        .await
        .unwrap()
        .unwrap();
    let (accepted, _) = timeout(Duration::from_secs(2), bound.listeners[0].0.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.local_addr().unwrap().ip(), other.ip());
    drop(client);
}

// Consume the entire first response before publishing the replacement generation.
async fn first_request(stream: &mut TcpStream, path: &str) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "HTTP/1.1 200 OK\r\n");
    let mut length = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let mut body = vec![0; length.unwrap()];
    reader.read_exact(&mut body).await.unwrap();
    if path == "/metrics" {
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("telemt_connections_total 1\n")
        );
    } else {
        assert_eq!(body, b"beobachten disabled\n");
    }
}

async fn after_activation(listen: &str, path: &str, whitelist: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let bound = bind(0, Some(listen.to_string()), 128).unwrap();
    let port = bound.listeners[0].0.local_addr().unwrap().port();
    let source = "127.0.0.2".parse().unwrap();
    let mut config = ProxyConfig::default();
    config.server.metrics_whitelist = vec!["127.0.0.0/8".parse().unwrap()];
    config.general.beobachten = false;
    let first = crate::maestro::generation::test_runtime_generation(1, config.clone());
    first.stats.increment_connects_all();
    let active = Arc::new(ArcSwap::from(first));
    let control = ProcessControlPlane::new();
    let web = crate::web::control::WebRuntimeControl::new();
    serve(
        bound,
        active.clone(),
        web.subscribe(),
        Arc::new(TlsFullCertBudget::new()),
        control.clone(),
    );
    let result = timeout(Duration::from_secs(5), async {
        let mut stream = connect(port, source).await;
        first_request(&mut stream, path).await;
        config.server.metrics_whitelist =
            whitelist.iter().map(|cidr| cidr.parse().unwrap()).collect();
        config.general.beobachten = true;
        config.general.beobachten_minutes = 10;
        let next = crate::maestro::generation::test_runtime_generation(2, config);
        next.stats.increment_connects_all();
        next.stats.increment_connects_all();
        next.beobachten.record(
            "new-generation",
            "192.0.2.1".parse().unwrap(),
            Duration::from_secs(600),
        );
        active.store(next);

        let reused = closing_request(stream, path, "").await;
        let fresh = closing_request(connect(port, source).await, path, "").await;
        (reused, fresh)
    })
    .await;
    assert!(control.shutdown(Duration::from_secs(2)).await);
    result.expect("both requests must complete before the connection timeout")
}

#[tokio::test]
async fn removed_peer_gets_no_metrics_on_a_reused_connection() {
    let mut unexpected = Vec::new();
    for listen in ["127.0.0.1:0", "[::]:0"] {
        for path in ["/metrics", "/beobachten"] {
            let (reused, fresh) = after_activation(listen, path, &["127.0.0.1/32"]).await;
            if !reused.is_empty() || !fresh.is_empty() {
                unexpected.push((listen, path, reused.len(), fresh.len()));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected bytes (listener, path, reused, fresh) {unexpected:?}"
    );
}

#[tokio::test]
async fn still_allowed_mapped_peer_gets_the_new_generation_on_both_connections() {
    for whitelist in [&["127.0.0.2/32"][..], &["::ffff:127.0.0.2/128"], &[]] {
        for (path, expected) in [
            ("/metrics", "telemt_connections_total 2\n"),
            ("/beobachten", "[new-generation]"),
        ] {
            let (reused, fresh) = after_activation("[::]:0", path, whitelist).await;
            for response in [reused, fresh] {
                let text = std::str::from_utf8(&response).unwrap();
                assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
                assert!(text.contains(expected), "expected updated data at {path}");
            }
        }
    }
}

#[tokio::test]
async fn metrics_peer_identity_allows_both_mapped_forms_and_ignores_duplicate_headers() {
    use crate::peer_identity::{MAPPED, TRUST, V4, listeners};

    for (listener, ip) in listeners().await {
        let listen = SocketAddr::new(listener.local_addr().unwrap().ip(), 0).to_string();
        let source = ip.to_canonical().to_string();
        for &(cidrs, allowed) in TRUST {
            let response = scrape_with_headers(
                &listen,
                &source,
                cidrs,
                "X-Forwarded-For: 192.0.2.10\r\nForwarded: for=192.0.2.10\r\n",
            )
            .await;
            if cidrs.is_empty() || allowed == Some(ip) || (ip == MAPPED && allowed == Some(V4)) {
                assert_metrics(&response);
            } else {
                assert!(response.is_empty(), "peer={ip} whitelist={cidrs:?}");
            }
        }
    }
}
