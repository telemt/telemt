//! Socket cases shared by the control, PROXY and WEB listener tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

pub(crate) const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub(crate) const MAPPED: IpAddr = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
pub(crate) const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

// Expected matches for the literal socket address. The last nonempty network
// contains only the address claimed by the client, never the loopback peer.
pub(crate) const TRUST: &[(&[&str], Option<IpAddr>)] = &[
    (&["127.0.0.1/32"], Some(V4)),
    (&["::ffff:127.0.0.1/128"], Some(MAPPED)),
    (&["::1/128"], Some(V6)),
    (&["192.0.2.10/32"], None),
    (&[], None),
];

pub(crate) fn ipv6_unavailable(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::EAFNOSUPPORT) {
        return true;
    }
    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    )
}

pub(crate) async fn listeners() -> Vec<(TcpListener, IpAddr)> {
    let mut listeners = vec![(TcpListener::bind((V4, 0)).await.unwrap(), V4)];
    for (bind, expected) in [(V6, V6), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), MAPPED)] {
        let listener = match TcpListener::bind((bind, 0)).await {
            Ok(listener) => listener,
            Err(error) if ipv6_unavailable(&error) => continue,
            Err(error) => panic!("bind {bind}: {error}"),
        };
        if expected == MAPPED && socket2::SockRef::from(&listener).only_v6().unwrap() {
            continue;
        }
        listeners.push((listener, expected));
    }
    listeners
}

pub(crate) async fn pair(
    listener: &TcpListener,
    expected: IpAddr,
) -> (TcpStream, SocketAddr, TcpStream) {
    let target = SocketAddr::new(
        expected.to_canonical(),
        listener.local_addr().unwrap().port(),
    );
    let ((server, peer), client) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(listener.accept(), TcpStream::connect(target))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer.ip(), expected);
    assert_eq!(peer.port(), client.local_addr().unwrap().port());
    (server, peer, client)
}

pub(crate) async fn exchange(mut client: TcpStream, request: &str) -> Vec<u8> {
    timeout(Duration::from_secs(3), async {
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn native_proxy_checks_the_socket_peer_before_accepting_a_claim() {
    use crate::config::ProxyConfig;
    use crate::error::ProxyError;
    use crate::maestro::generation::test_runtime_generation;
    use crate::proxy::ClientHandler;
    use std::sync::{Arc, Mutex};

    let claimed: SocketAddr = "192.0.2.10:54321".parse().unwrap();
    let mut mismatches = Vec::new();
    for (listener, ip) in listeners().await {
        for header in [
            "PROXY TCP4 192.0.2.10 198.51.100.1 54321 443\r\n",
            "PROXY TCP6 ::ffff:192.0.2.10 2001:db8::1 54321 443\r\n",
        ] {
            for &(cidrs, allowed) in TRUST {
                let mut cfg = ProxyConfig::default();
                cfg.server.proxy_protocol_trusted_cidrs =
                    cidrs.iter().map(|cidr| cidr.parse().unwrap()).collect();
                let runtime = test_runtime_generation(1, cfg);
                let (stream, peer, mut client) = pair(&listener, ip).await;
                let report = Arc::new(Mutex::new(None));
                let handler = ClientHandler::new(
                    stream,
                    peer,
                    runtime.config(),
                    runtime.stats.clone(),
                    runtime.upstream_manager.clone(),
                    runtime.replay_checker.clone(),
                    runtime.buffer_pool.clone(),
                    runtime.rng.clone(),
                    None,
                    runtime.route_runtime.clone(),
                    None,
                    runtime.ip_tracker.clone(),
                    runtime.beobachten.clone(),
                    true,
                    report.clone(),
                );
                // EOF after the header ends an admitted connection before any MTProxy handshake.
                client.write_all(header.as_bytes()).await.unwrap();
                client.shutdown().await.unwrap();
                let result = timeout(Duration::from_secs(3), handler.run())
                    .await
                    .unwrap();
                let accepted = match result {
                    Ok(()) => true,
                    Err(ProxyError::InvalidProxyProtocol) => {
                        assert_eq!(
                            runtime.stats.get_connects_bad_class_counts(),
                            [("proxy_protocol_untrusted".to_string(), 1)]
                        );
                        false
                    }
                    Err(error) => panic!("unexpected PROXY outcome: {error}"),
                };
                assert_eq!(*report.lock().unwrap(), accepted.then_some(claimed));
                if accepted != (allowed == Some(ip)) {
                    mismatches.push((ip, cidrs, accepted));
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "unexpected (peer, trust, accepted): {mismatches:?}"
    );
}
