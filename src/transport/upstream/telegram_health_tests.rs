use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKS_CONNECTED: [u8; 10] = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];

#[derive(Clone, Copy)]
enum Reply {
    Valid,
    Invalid,
    Silent,
    Close,
    Refuse,
    ConnectOnly,
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn group(dc: i16) -> HealthCheckGroup {
    HealthCheckGroup {
        dc_idx: dc,
        v4_endpoints: vec![loopback(dc as u16)],
        v6_endpoints: Vec::new(),
    }
}

fn socks_upstream(listener: &TcpListener, weight: u16, scope: &str) -> UpstreamConfig {
    UpstreamConfig {
        upstream_type: UpstreamType::Socks5 {
            address: listener.local_addr().unwrap().to_string(),
            interface: None,
            username: None,
            password: None,
        },
        weight,
        enabled: true,
        scopes: scope.to_string(),
        selected_scope: String::new(),
        ipv4: None,
        ipv6: None,
        prefer: None,
    }
}

fn policy(mode: UpstreamDcProbeMode, timeout_ms: u64, fail_threshold: u32) -> GeneralConfig {
    GeneralConfig {
        use_middle_proxy: false,
        upstream_dc_probe: mode,
        upstream_dc_probe_timeout_ms: timeout_ms,
        upstream_dc_probe_interval_secs: 1,
        upstream_unhealthy_fail_threshold: fail_threshold,
        ..GeneralConfig::default()
    }
}

fn manager(configs: Vec<UpstreamConfig>, general: &GeneralConfig) -> UpstreamManager {
    manager_with_overrides(configs, general, &HashMap::new())
}

fn manager_with_overrides(
    configs: Vec<UpstreamConfig>,
    general: &GeneralConfig,
    dc_overrides: &HashMap<String, Vec<String>>,
) -> UpstreamManager {
    UpstreamManager::new(
        configs,
        1,
        1,
        1000,
        1,
        general.upstream_unhealthy_fail_threshold,
        false,
        Arc::new(Stats::new()),
    )
    .with_dc_probe(general, dc_overrides)
}

async fn recv_socks_connect(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut hello = [0; 3];
    peer.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello, [5, 1, 0]);
    peer.write_all(&[5, 0]).await.unwrap();
    let target = read_socks5_connect_request(&mut peer).await;
    (peer, target)
}

async fn read_socks5_connect_request(peer: &mut TcpStream) -> SocketAddr {
    let mut command = [0; 4];
    peer.read_exact(&mut command).await.unwrap();
    assert_eq!(&command[..3], &[5, 1, 0]);
    let ip = match command[3] {
        1 => {
            let mut addr = [0; 4];
            peer.read_exact(&mut addr).await.unwrap();
            IpAddr::from(addr)
        }
        4 => {
            let mut addr = [0; 16];
            peer.read_exact(&mut addr).await.unwrap();
            IpAddr::from(addr)
        }
        atyp => panic!("unexpected SOCKS5 address type {atyp}"),
    };
    let port = peer.read_u16().await.unwrap();
    SocketAddr::new(ip, port)
}

async fn read_probe(peer: &mut TcpStream) -> [u8; 48] {
    let mut request = [0; 48];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..4], &[0xee; 4]);
    request
}

fn valid_reply(request: &[u8; 48]) -> [u8; 80] {
    let mut reply = [0u8; 80];
    reply[0] = 76; // Frame length.
    reply[12] = 1; // Server message ID.
    reply[20] = 56; // Body length.
    reply[24..28].copy_from_slice(&[0x63, 0x24, 0x16, 0x05]);
    reply[28..44].copy_from_slice(&request[32..]);
    reply[44..60].fill(0x31); // Server nonce.
    reply[60..64].copy_from_slice(&[1, 7, 0, 0]); // TL bytes.
    reply[64..72].copy_from_slice(&[0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0]);
    reply
}

async fn serve(listener: &TcpListener, reply: Reply) -> SocketAddr {
    let (mut peer, target) = recv_socks_connect(listener).await;
    if matches!(reply, Reply::Refuse) {
        peer.write_all(&[5, 1, 0, 1]).await.unwrap();
        return target;
    }
    peer.write_all(&SOCKS_CONNECTED).await.unwrap();
    if matches!(reply, Reply::ConnectOnly) {
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        return target;
    }

    let request = read_probe(&mut peer).await;
    match reply {
        Reply::Valid => peer.write_all(&valid_reply(&request)).await.unwrap(),
        Reply::Invalid => peer.write_all(&[0; 4]).await.unwrap(),
        Reply::Silent => assert_eq!(peer.read(&mut [0]).await.unwrap(), 0),
        Reply::Close => {}
        _ => unreachable!(),
    }
    target
}

async fn cycle(
    manager: &UpstreamManager,
    listener: &TcpListener,
    groups: &[HealthCheckGroup],
    replies: &[Reply],
) -> Vec<SocketAddr> {
    let mut rotation = EndpointRotation::new();
    let peer = async {
        let mut targets = Vec::new();
        for &reply in replies {
            targets.push(serve(listener, reply).await);
        }
        targets
    };
    timeout(TEST_TIMEOUT, async {
        let (_, targets) = tokio::join!(
            manager.check_health_cycle(groups, None, true, true, true, &mut rotation),
            peer,
        );
        targets
    })
    .await
    .unwrap()
}

fn first_upstream(manager: &UpstreamManager) -> UpstreamApiItemSnapshot {
    manager.try_api_snapshot().unwrap().upstreams.remove(0)
}

fn start_checks(
    manager: &UpstreamManager,
    activation: Option<watch::Receiver<bool>>,
) -> JoinHandle<()> {
    let manager = manager.clone();
    tokio::spawn(async move {
        manager
            .run_health_checks_after_activation(false, true, false, HashMap::new(), activation)
            .await;
    })
}

#[tokio::test]
async fn connect_and_middle_proxy_skip_probes_while_observe_counts_connect() {
    use TelegramProbeStatus::{InvalidResponse, IoError, Timeout};
    use UpstreamDcProbeMode::{Connect, Observe, Telegram};

    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    for (mode, use_me, reply, status, healthy) in [
        (Connect, false, Reply::ConnectOnly, None, true),
        (Telegram, true, Reply::ConnectOnly, None, true),
        (Observe, false, Reply::Invalid, Some(InvalidResponse), true),
        (Observe, false, Reply::Silent, Some(Timeout), true),
        (Observe, false, Reply::Close, Some(IoError), true),
        (Telegram, false, Reply::Silent, Some(Timeout), false),
    ] {
        let general = GeneralConfig {
            use_middle_proxy: use_me,
            ..policy(mode, 500, 1)
        };
        let manager = manager(vec![socks_upstream(&listener, 1, "")], &general);
        let dc = if mode == Observe { 203 } else { 2 };
        cycle(&manager, &listener, &[group(dc)], &[reply]).await;
        let item = first_upstream(&manager);
        assert_eq!(item.healthy, healthy);
        assert!(item.dc[1].latency_ema_ms.is_some());
        assert_eq!(item.telegram_probe.is_some(), status.is_some());
        if let Some(probe) = item.telegram_probe {
            assert_eq!(probe.mode, mode);
            assert_eq!(probe.dc[0].dc, dc);
            assert_eq!(Some(probe.dc[0].status), status);
            assert!(probe.dc[0].connect_ms.is_some());
            assert_eq!(probe.dc[0].response_ms, None);
        }
    }
}

#[tokio::test]
async fn telegram_cycle_fallback_threshold_and_connect_health_are_independent() {
    use Reply::{ConnectOnly, Invalid, Refuse, Valid};
    use TelegramProbeStatus::{ConnectError, InvalidResponse};

    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let upstream = socks_upstream(&listener, 1, "");
    let manager = manager(
        vec![upstream.clone(), socks_upstream(&listener, 1, "edge")],
        &policy(UpstreamDcProbeMode::Telegram, 1000, 2),
    );
    let v6 = "[::1]:203".parse().unwrap();
    let groups = [
        group(2),
        HealthCheckGroup {
            v6_endpoints: vec![v6],
            ..group(203)
        },
    ];

    let targets = cycle(&manager, &listener, &groups, &[Valid, Invalid, Valid]).await;
    assert_eq!(targets, [loopback(2), v6, loopback(203)]);
    let item = first_upstream(&manager);
    let old_dc2_ema = item.dc[1].latency_ema_ms;
    let probe = item.telegram_probe.unwrap();
    assert_eq!(
        probe.dc.iter().map(|row| row.dc).collect::<Vec<_>>(),
        [2, 203]
    );
    assert!(probe.dc.iter().all(|row| row.response_ms.is_some()));

    cycle(&manager, &listener, &groups, &[Refuse, Valid]).await;
    let item = first_upstream(&manager);
    assert!(item.healthy);
    assert_eq!(item.fails, 1);
    assert_eq!(item.dc[1].latency_ema_ms, old_dc2_ema);
    let probe = item.telegram_probe.unwrap();
    assert_eq!(probe.dc[0].status, ConnectError);
    assert_eq!(probe.dc[0].connect_ms, None);
    assert_eq!(probe.dc[0].response_ms, None);
    assert_eq!(item.effective_latency_ms, probe.dc[1].response_ms);
    assert_eq!(manager.select_upstream(Some(-2), None).await, Some(0));

    cycle(&manager, &listener, &groups, &[Refuse, Refuse, Invalid]).await;
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 2);
    assert_eq!(item.effective_latency_ms, None);
    let probe = item.telegram_probe.unwrap();
    assert_eq!(probe.dc[1].status, InvalidResponse);
    assert!(probe.dc[1].connect_ms.is_some());
    assert_eq!(probe.dc[1].response_ms, None);
    assert_eq!(manager.select_upstream(Some(203), None).await, None);

    // A connection already selected when the cycle failed can still succeed.
    complete_client_connect(&manager, &listener, &upstream, ConnectOnly).await;
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 2);
    assert_eq!(item.dc[1].latency_ema_ms, old_dc2_ema);
    assert_eq!(manager.select_upstream(None, None).await, Some(0));

    let scoped = manager.try_api_snapshot().unwrap().upstreams.remove(1);
    assert!(scoped.telegram_probe.is_none());
    manager.upstreams.write().await[1].healthy = false;
    assert_eq!(
        manager.select_upstream(Some(203), Some("edge")).await,
        Some(1)
    );

    cycle(&manager, &listener, &groups, &[Valid, Valid]).await;
    assert!(first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 0);
    assert_eq!(manager.select_upstream(Some(203), None).await, Some(0));

    for _ in 0..2 {
        complete_client_connect(&manager, &listener, &upstream, Refuse).await;
    }
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 2);
    assert!(item.effective_latency_ms.is_some());
    assert_eq!(manager.select_upstream(Some(203), None).await, None);

    // A late client CONNECT repairs the base state before the next probe.
    complete_client_connect(&manager, &listener, &upstream, ConnectOnly).await;
    assert!(manager.upstreams.read().await[0].healthy);
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 0);
    assert_eq!(manager.select_upstream(Some(203), None).await, None);
    assert_eq!(manager.select_upstream(None, None).await, Some(0));

    cycle(&manager, &listener, &groups, &[Invalid, Invalid, Invalid]).await;
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 1);
    assert_eq!(manager.select_upstream(Some(203), None).await, None);

    complete_client_connect(&manager, &listener, &upstream, ConnectOnly).await;
    let item = first_upstream(&manager);
    assert!(!item.healthy);
    assert_eq!(item.fails, 1);
    assert_eq!(manager.select_upstream(Some(203), None).await, None);

    cycle(&manager, &listener, &groups, &[Valid, Valid]).await;
    assert!(first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 0);
    assert_eq!(manager.select_upstream(Some(203), None).await, Some(0));

    // A client failure and a background CONNECT failure share the base streak.
    complete_client_connect(&manager, &listener, &upstream, Refuse).await;
    assert!(first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 1);
    cycle(&manager, &listener, &groups, &[Refuse, Refuse, Refuse]).await;
    assert!(!first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 2);

    complete_client_connect(&manager, &listener, &upstream, ConnectOnly).await;
    assert!(manager.upstreams.read().await[0].healthy);
    assert!(!first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 1);
    assert_eq!(manager.select_upstream(Some(203), None).await, None);

    cycle(&manager, &listener, &groups, &[Valid, Valid]).await;
    assert!(first_upstream(&manager).healthy);
    assert_eq!(first_upstream(&manager).fails, 0);
    assert_eq!(manager.select_upstream(Some(203), None).await, Some(0));
}

async fn client_destination(
    manager: &UpstreamManager,
    listener: &TcpListener,
    target: SocketAddr,
    dc: i16,
) -> SocketAddr {
    let (_, destination) = timeout(TEST_TIMEOUT, async {
        let client = async {
            let _stream = manager.connect(target, Some(dc), None).await.unwrap();
        };
        tokio::join!(client, serve(listener, Reply::ConnectOnly))
    })
    .await
    .unwrap();
    destination
}

#[tokio::test]
async fn telegram_client_connect_uses_the_confirmed_family_only_for_the_same_group() {
    use UpstreamDcProbeMode::{Connect, Observe, Telegram};

    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let mut groups = UpstreamManager::build_health_check_groups(true, true, &HashMap::new());
    groups.retain(|group| group.dc_idx == 2);
    let v4 = groups[0].v4_endpoints[0];
    let v6 = groups[0].v6_endpoints[0];
    for mode in [Connect, Observe, Telegram] {
        let mut upstream = socks_upstream(&listener, 1, "");
        upstream.prefer = Some(6);
        let manager = manager(vec![upstream], &policy(mode, 1000, 2));
        manager.upstreams.write().await[0].dc_ip_pref[1] = IpPreference::PreferV6;

        let replies: &[Reply] = match mode {
            Connect => &[Reply::ConnectOnly],
            Observe => &[Reply::Invalid],
            Telegram => &[Reply::Invalid, Reply::Valid],
        };
        let targets = cycle(&manager, &listener, &groups, replies).await;
        if mode == Telegram {
            assert_eq!(targets, [v6, v4]);
            assert_eq!(client_destination(&manager, &listener, v6, 2).await, v4);
            assert_eq!(client_destination(&manager, &listener, v6, -2).await, v4);
            for target in [loopback(8443), SocketAddr::new(v4.ip(), v4.port() + 1)] {
                assert_eq!(
                    client_destination(&manager, &listener, target, 2).await,
                    target
                );
            }
        } else {
            assert_eq!(targets, [v6]);
            assert_eq!(client_destination(&manager, &listener, v6, 2).await, v6);
        }
    }
}

#[tokio::test]
async fn telegram_overrides_replace_builtins_and_preserve_the_signed_client_target() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let v4 = loopback(20443);
    let v6: SocketAddr = "[::1]:10443".parse().unwrap();
    let dc203 = loopback(20203);
    let overrides = HashMap::from([
        ("2".to_string(), vec![v6.to_string(), v4.to_string()]),
        ("-2".to_string(), vec![v6.to_string(), v4.to_string()]),
        ("02".to_string(), vec![loopback(30443).to_string()]),
        ("203".to_string(), vec![dc203.to_string()]),
    ]);
    let mut upstream = socks_upstream(&listener, 1, "");
    upstream.prefer = Some(6);
    let manager = manager_with_overrides(
        vec![upstream],
        &policy(UpstreamDcProbeMode::Telegram, 1000, 2),
        &overrides,
    );
    let legacy_groups = UpstreamManager::build_health_check_groups(true, true, &overrides);
    let probe_policy = manager.telegram_policy().unwrap();
    let mut groups = probe_policy.telegram_health_groups(&legacy_groups);
    assert!(!groups.iter().any(|group| group.dc_idx == -2));
    groups.retain(|group| group.dc_idx == 2);
    assert_eq!(groups[0].v4_endpoints, [v4]);
    assert_eq!(groups[0].v6_endpoints, [v6]);

    assert_eq!(
        client_destination(&manager, &listener, dc203, 203).await,
        dc203
    );
    assert_eq!(first_upstream(&manager).dc[1].latency_ema_ms, None);
    assert_eq!(client_destination(&manager, &listener, v4, 2).await, v4);

    let targets = cycle(
        &manager,
        &listener,
        &groups,
        &[Reply::Invalid, Reply::Valid],
    )
    .await;
    assert_eq!(targets, [v6, v4]);
    assert_eq!(client_destination(&manager, &listener, v6, 2).await, v4);
    assert_eq!(client_destination(&manager, &listener, v6, -2).await, v6);
    assert_eq!(probe_policy.response_group(-2), None);

    cycle(
        &manager,
        &listener,
        &groups,
        &[Reply::Invalid, Reply::Invalid],
    )
    .await;
    assert_eq!(client_destination(&manager, &listener, v6, 2).await, v6);
    assert_eq!(first_upstream(&manager).effective_latency_ms, None);
}

#[tokio::test]
async fn telegram_client_override_obeys_runtime_families_before_first_window() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let target: SocketAddr = "[::1]:10203".parse().unwrap();
    let overrides = HashMap::from([("203".to_string(), vec![target.to_string()])]);
    let general = policy(UpstreamDcProbeMode::Telegram, 1000, 2);
    for (upstream_ipv6, runtime_ipv6, allowed) in [
        (None, false, false),
        (Some(true), false, true),
        (Some(false), true, false),
    ] {
        let mut upstream = socks_upstream(&listener, 1, "");
        upstream.ipv6 = upstream_ipv6;
        let manager = manager_with_overrides(vec![upstream], &general, &overrides);
        manager.set_telegram_dc_families(true, runtime_ipv6);

        if allowed {
            assert_eq!(
                client_destination(&manager, &listener, target, 203).await,
                target
            );
        } else {
            let result = timeout(TEST_TIMEOUT, manager.connect(target, Some(203), None))
                .await
                .unwrap();
            assert!(matches!(
                result,
                Err(ProxyError::Config(message)) if message.contains("family policy")
            ));
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );
        }
        assert!(first_upstream(&manager).telegram_probe.is_none());
    }
}

#[tokio::test]
async fn scoped_direct_telegram_policy_applies_before_first_window() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let v4 = listener.local_addr().unwrap();
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, v4.port()));
    let overrides = HashMap::from([("203".to_string(), vec![v6.to_string()])]);
    let general = policy(UpstreamDcProbeMode::Telegram, 1000, 2);
    let scoped = UpstreamConfig {
        upstream_type: UpstreamType::Direct {
            interface: None,
            bind_addresses: None,
            bindtodevice: None,
        },
        weight: 1,
        enabled: true,
        scopes: "edge".to_string(),
        selected_scope: String::new(),
        ipv4: None,
        ipv6: None,
        prefer: None,
    };

    for unscoped_enabled in [None, Some(false), Some(true)] {
        let mut configs = vec![scoped.clone()];
        if let Some(enabled) = unscoped_enabled {
            configs.push(UpstreamConfig {
                enabled,
                scopes: String::new(),
                ..scoped.clone()
            });
        }
        let manager = manager_with_overrides(configs, &general, &overrides);
        manager.set_telegram_dc_families(true, false);

        let legacy = unscoped_enabled == Some(true);
        if legacy {
            let states = manager.upstreams.read().await;
            assert_eq!(
                manager
                    .resolve_selected_dc_target(v6, Some(203), &states[0])
                    .unwrap(),
                v6
            );
        } else {
            let result = timeout(TEST_TIMEOUT, manager.connect(v6, Some(203), Some("edge")))
                .await
                .unwrap();
            assert!(matches!(
                result,
                Err(ProxyError::Config(message)) if message.contains("family policy")
            ));
        }

        timeout(TEST_TIMEOUT, async {
            let (stream, peer) = tokio::join!(
                manager.connect(v4, Some(203), Some("edge")),
                listener.accept()
            );
            let _stream = stream.unwrap();
            let _peer = peer.unwrap();
        })
        .await
        .unwrap();

        let item = first_upstream(&manager);
        assert!(item.telegram_probe.is_none());
        assert_eq!(item.dc[1].latency_ema_ms.is_some(), legacy);
        assert_eq!(item.effective_latency_ms, item.dc[1].latency_ema_ms);
    }
}

#[tokio::test]
async fn telegram_selection_prioritizes_eligible_override_families_before_weight() {
    let ipv4_listener = TcpListener::bind(loopback(0)).await.unwrap();
    let ipv6_listener = TcpListener::bind(loopback(0)).await.unwrap();
    let target: SocketAddr = "[::1]:10203".parse().unwrap();
    let overrides = HashMap::from([("203".to_string(), vec![target.to_string()])]);
    let general = policy(UpstreamDcProbeMode::Telegram, 1000, 2);

    let mut ipv4 = socks_upstream(&ipv4_listener, 1, "");
    ipv4.ipv6 = Some(false);
    let mut ipv6 = socks_upstream(&ipv6_listener, 0, "");
    ipv6.ipv4 = Some(false);
    let manager = manager_with_overrides(vec![ipv4, ipv6], &general, &overrides);
    manager.set_telegram_dc_families(true, true);

    assert_eq!(manager.select_upstream(None, None).await, Some(0));
    assert_eq!(
        client_destination(&manager, &ipv6_listener, target, 203).await,
        target
    );
}

#[tokio::test]
async fn telegram_overrides_with_unavailable_families_publish_failed_checks() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let mut overrides: HashMap<_, _> = (1..=NUM_DCS)
        .map(|dc| (dc.to_string(), vec![format!("[::1]:{}", 10000 + dc)]))
        .collect();
    overrides.insert("203".to_string(), vec!["[::1]:10203".to_string()]);
    let manager = manager_with_overrides(
        vec![socks_upstream(&listener, 1, "")],
        &policy(UpstreamDcProbeMode::Telegram, 500, 2),
        &overrides,
    );
    let groups = UpstreamManager::build_health_check_groups(true, false, &overrides);
    let telegram_groups = manager
        .telegram_policy()
        .unwrap()
        .telegram_health_groups(&groups);
    assert_eq!(telegram_groups.len(), NUM_DCS + 1);
    assert_eq!(telegram_groups.last().unwrap().dc_idx, 203);
    assert!(
        telegram_groups
            .iter()
            .all(|group| { group.v4_endpoints.is_empty() && group.v6_endpoints.is_empty() })
    );

    let mut rotation = EndpointRotation::new();
    for failures in [1, 2] {
        timeout(
            TEST_TIMEOUT,
            manager.check_health_cycle(
                &groups,
                Some(&telegram_groups),
                false,
                true,
                false,
                &mut rotation,
            ),
        )
        .await
        .unwrap();
        let item = first_upstream(&manager);
        assert_eq!(item.healthy, failures < 2);
        assert_eq!(item.fails, failures);
        let dc = item.telegram_probe.unwrap().dc;
        assert_eq!(dc.len(), NUM_DCS + 1);
        assert_eq!(dc.last().unwrap().dc, 203);
        assert!(dc.iter().all(|entry| {
            entry.status == TelegramProbeStatus::ConnectError
                && entry.connect_ms.is_none()
                && entry.response_ms.is_none()
        }));

        if failures == 1 {
            for (dc, target) in [(2, "[::1]:10002"), (203, "[::1]:10203")] {
                let target = target.parse().unwrap();
                let result = timeout(TEST_TIMEOUT, manager.connect(target, Some(dc), None))
                    .await
                    .unwrap();
                assert!(
                    matches!(result, Err(ProxyError::Config(message)) if message.contains("family policy"))
                );
            }
        }
    }
    assert!(
        timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn scoped_socks5_uses_legacy_health_and_recovers_with_client_credentials() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    for mode in [UpstreamDcProbeMode::Observe, UpstreamDcProbeMode::Telegram] {
        let manager = manager(
            vec![socks_upstream(&listener, 1, "premium")],
            &policy(mode, 1, 2),
        );
        let serve_background = async {
            let (mut peer, target) = recv_socks_connect(&listener).await;
            assert_eq!(target, loopback(203));
            // Exceed the configured probe timeout while remaining inside the CONNECT timeout.
            sleep(Duration::from_millis(20)).await;
            peer.write_all(&SOCKS_CONNECTED).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        };
        timeout(TEST_TIMEOUT, async {
            let groups = [group(203)];
            let mut rotation = EndpointRotation::new();
            tokio::join!(
                manager.check_health_cycle(&groups, None, false, true, false, &mut rotation),
                serve_background,
            );
        })
        .await
        .unwrap();
        let item = first_upstream(&manager);
        assert!(item.healthy);
        assert!(item.telegram_probe.is_none());
        assert!(item.dc[1].latency_ema_ms.is_some());

        for _ in 0..2 {
            cycle(&manager, &listener, &[group(2)], &[Reply::Refuse]).await;
        }
        let item = first_upstream(&manager);
        assert!(!item.healthy);
        assert_eq!(item.fails, 2);
        assert!(item.telegram_probe.is_none());

        let serve_client = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut hello = [0; 4];
            peer.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 2, 0, 2]);
            peer.write_all(&[5, 2]).await.unwrap();

            let mut auth = [0; 17];
            peer.read_exact(&mut auth).await.unwrap();
            assert_eq!(&auth, b"\x01\x07premium\x07premium");
            peer.write_all(&[1, 0]).await.unwrap();

            assert_eq!(read_socks5_connect_request(&mut peer).await, loopback(2));
            peer.write_all(&SOCKS_CONNECTED).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        };
        timeout(TEST_TIMEOUT, async {
            let client = async {
                let _stream = manager
                    .connect(loopback(2), Some(2), Some("premium"))
                    .await
                    .unwrap();
            };
            tokio::join!(client, serve_client);
        })
        .await
        .unwrap();
        let item = first_upstream(&manager);
        assert!(item.healthy);
        assert_eq!(item.fails, 0);
        assert!(item.telegram_probe.is_none());
    }
}

#[tokio::test]
async fn scoped_socks4_health_check_sends_only_connect() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let scoped = UpstreamConfig {
        upstream_type: UpstreamType::Socks4 {
            address: listener.local_addr().unwrap().to_string(),
            interface: None,
            user_id: None,
        },
        ..socks_upstream(&listener, 1, "premium")
    };
    let manager = manager(
        vec![scoped],
        &policy(UpstreamDcProbeMode::Telegram, 1000, 1),
    );
    timeout(TEST_TIMEOUT, async {
        let groups = [group(2)];
        let mut rotation = EndpointRotation::new();
        let serve_background = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut request = [0; 9];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [4, 1, 0, 2, 127, 0, 0, 1, 0]);
            peer.write_all(&[0, 90, 0, 0, 127, 0, 0, 1]).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(
            manager.check_health_cycle(&groups, None, false, true, false, &mut rotation),
            serve_background,
        );
    })
    .await
    .unwrap();
    let item = first_upstream(&manager);
    assert!(item.healthy);
    assert!(item.telegram_probe.is_none());
}

#[tokio::test]
async fn unprobed_scoped_client_connect_preserves_legacy_dc_latency() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let scoped = socks_upstream(&listener, 1, "edge");
    let manager = manager(
        vec![scoped.clone(), socks_upstream(&listener, 1, "")],
        &policy(UpstreamDcProbeMode::Telegram, 1000, 2),
    );
    cycle(&manager, &listener, &[group(2)], &[Reply::Valid]).await;

    let before = manager.try_api_snapshot().unwrap();
    assert!(before.upstreams[1].telegram_probe.is_some());
    assert!(before.upstreams[0].telegram_probe.is_none());
    assert_eq!(before.upstreams[0].dc[1].latency_ema_ms, None);
    assert_eq!(before.upstreams[0].effective_latency_ms, None);

    complete_client_connect(&manager, &listener, &scoped, Reply::ConnectOnly).await;
    let current = first_upstream(&manager);
    assert!(current.telegram_probe.is_none());
    assert!(current.dc[1].latency_ema_ms.is_some());
    assert_eq!(current.effective_latency_ms, current.dc[1].latency_ema_ms);
}

async fn complete_client_connect(
    manager: &UpstreamManager,
    listener: &TcpListener,
    config: &UpstreamConfig,
    reply: Reply,
) {
    timeout(TEST_TIMEOUT, async {
        let connect = async {
            let result = manager
                .connect_selected_upstream(0, config.clone(), loopback(203), Some(203), None)
                .await;
            assert_eq!(result.is_ok(), matches!(reply, Reply::ConnectOnly));
        };
        tokio::join!(connect, serve(listener, reply));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn telegram_prefers_exact_dc_confirmation_over_configured_weight() {
    use Reply::{Invalid, Valid};

    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let manager = manager(
        vec![
            socks_upstream(&listener, 1, ""),
            socks_upstream(&listener, 0, ""),
        ],
        &policy(UpstreamDcProbeMode::Telegram, 1000, 2),
    );
    let groups = [group(1), group(2), group(3), group(203)];
    cycle(
        &manager,
        &listener,
        &groups,
        &[Valid, Valid, Valid, Invalid, Invalid, Valid, Valid, Valid],
    )
    .await;

    assert_eq!(manager.api_health_summary().await.healthy_total, 2);
    assert_eq!(manager.select_upstream(Some(203), None).await, Some(1));
    assert_eq!(manager.select_upstream(Some(-1), None).await, Some(0));
    assert_eq!(manager.select_upstream(Some(i16::MIN), None).await, Some(0));
    assert_eq!(manager.select_upstream(None, None).await, Some(0));
}

#[tokio::test]
async fn telegram_connect_and_response_share_one_deadline() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let manager = manager(
        vec![socks_upstream(&listener, 1, "")],
        &policy(UpstreamDcProbeMode::Telegram, 500, 1),
    );
    let peer = async {
        let (mut peer, _) = recv_socks_connect(&listener).await;
        sleep(Duration::from_millis(300)).await;
        peer.write_all(&SOCKS_CONNECTED).await.unwrap();
        let request = read_probe(&mut peer).await;
        sleep(Duration::from_millis(300)).await;
        // A reset while writing the late reply is equivalent to successful delivery too late.
        let _ = peer.write_all(&valid_reply(&request)).await;
    };
    timeout(TEST_TIMEOUT, async {
        let mut rotation = EndpointRotation::new();
        let groups = [group(2)];
        tokio::join!(
            manager.check_health_cycle(&groups, None, false, true, false, &mut rotation),
            peer,
        );
    })
    .await
    .unwrap();
    let item = first_upstream(&manager);
    let probe = item.telegram_probe.unwrap();
    let result = &probe.dc[0];
    assert_eq!(result.status, TelegramProbeStatus::Timeout);
    assert!(result.connect_ms.is_some());
    assert_eq!(result.response_ms, None);
}

#[tokio::test]
async fn generation_probes_wait_for_activation_and_stop_on_drain() {
    use crate::config::ProxyConfig;
    use crate::maestro::generation::test_runtime_generation_with_admission;

    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let mut config: ProxyConfig = toml::from_str("").unwrap();
    config.upstreams = vec![socks_upstream(&listener, 1, "")];
    config.general = policy(UpstreamDcProbeMode::Telegram, 60_000, 2);
    let (_, admission) = watch::channel(true);

    timeout(TEST_TIMEOUT, async {
        let (cancel_gate, cancel_rx) = watch::channel(false);
        let candidate =
            test_runtime_generation_with_admission(1, config.clone(), admission.clone());
        let checks = start_checks(&candidate.upstream_manager, Some(cancel_rx));
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        candidate.stop_accepting_sessions();
        cancel_gate.send_replace(true);
        checks.await.unwrap();

        let (activate, activation) = watch::channel(false);
        let generation = test_runtime_generation_with_admission(2, config, admission);
        let checks = start_checks(&generation.upstream_manager, Some(activation));
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        activate.send_replace(true);

        let (mut peer, _) = recv_socks_connect(&listener).await;
        peer.write_all(&SOCKS_CONNECTED).await.unwrap();
        read_probe(&mut peer).await;
        generation.stop_accepting_sessions();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        checks.await.unwrap();
        assert!(
            first_upstream(&generation.upstream_manager)
                .telegram_probe
                .is_none()
        );
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn telegram_interval_starts_at_end_of_background_cycle() {
    let listener = TcpListener::bind(loopback(0)).await.unwrap();
    let manager = manager(
        vec![socks_upstream(&listener, 1, "")],
        &policy(UpstreamDcProbeMode::Telegram, 2500, 2),
    );
    let checks = start_checks(&manager, None);
    timeout(TEST_TIMEOUT, async {
        for _ in 1..NUM_DCS {
            serve(&listener, Reply::Valid).await;
        }
        let (mut peer, _) = recv_socks_connect(&listener).await;
        peer.write_all(&SOCKS_CONNECTED).await.unwrap();
        let request = read_probe(&mut peer).await;
        sleep(Duration::from_millis(700)).await;
        peer.write_all(&valid_reply(&request)).await.unwrap();

        assert!(
            timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err()
        );
        let (_next_connection, _) = listener.accept().await.unwrap();
        manager.stop_mtproto_health_checks();
        checks.await.unwrap();
    })
    .await
    .unwrap();
}
