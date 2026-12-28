//! Manual HTTPS fallback occupancy measurement. Run in isolation as documented in PLAN.md.

use super::*;
use crate::protocol::constants::{HANDSHAKE_LEN, ProtoTag};
use crate::proxy::client::security_tests::make_valid_mtproto_handshake;
use crate::proxy::shared_state::ProxySharedState;
use crate::proxy::user_admission::UserAdmissionAuthority;
use crate::stats::Stats;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::sync::Semaphore;
use tokio::time::timeout;

mod https;
use https::Https;

const SLOTS: usize = 512;
const SECRET: &str = "55555555555555555555555555555555";
const STEP: Duration = Duration::from_secs(2);

async fn expect_eof(stream: &mut TcpStream) {
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
}

async fn wait_for_slots(runtime: &RuntimeGeneration, process_free: usize, fallback_free: usize) {
    timeout(Duration::from_secs(7), async {
        while runtime.max_connections.available_permits() != process_free
            || runtime.proxy_shared.available_masking_permits() != fallback_free
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("permits did not return");
}

fn resources(stage: &str) -> usize {
    let fds = std::fs::read_dir("/proc/self/fd").unwrap().count() - 1;
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap();
    println!("{stage} fds={fds} {peak}");
    fds
}

struct Fixture {
    front: SocketAddr,
    dc: TcpListener,
    manager: ListenerManager,
    runtime: Arc<RuntimeGeneration>,
}

impl Fixture {
    async fn start(https: &Https, cap: usize, budget_ms: u64) -> Self {
        let (listener, front) = bound_listener().await;
        let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = tempfile::NamedTempFile::new().unwrap();
        let toml = format!(
            r#"
[general]
use_middle_proxy = false
beobachten = false
[general.modes]
secure = true
tls = true
[server]
max_connections = {cap}
accept_permit_timeout_ms = 100
[[server.listeners]]
ip = "127.0.0.1"
port = {port}
[access.users]
fixture = "{SECRET}"
[dc_overrides]
"2" = "{dc_addr}"
[censorship]
tls_domain = "localhost"
mask = true
mask_host = "127.0.0.1"
mask_port = {mask_port}
server_hello_delay_min_ms = 0
server_hello_delay_max_ms = 0
mask_relay_max_bytes = 5242880
mask_relay_timeout_ms = 120000
mask_relay_idle_timeout_ms = 60000
mask_timing_normalization_enabled = true
mask_timing_normalization_floor_ms = {budget_ms}
mask_timing_normalization_ceiling_ms = {budget_ms}
"#,
            port = front.port(),
            dc_addr = dc.local_addr().unwrap(),
            mask_port = https.listener.local_addr().unwrap().port(),
        );
        std::fs::write(source.path(), toml).unwrap();
        let config = ProxyConfig::load(source.path()).unwrap();
        let mut runtime = test_runtime_generation(1, config.clone());
        let state = Arc::get_mut(&mut runtime).unwrap();
        state.max_connections = Arc::new(Semaphore::new(config.server.max_connections as usize));
        state.proxy_shared = ProxySharedState::new_with_direct_buffer_budget_and_user_admission(
            state.proxy_shared.direct_buffer_budget.clone(),
            UserAdmissionAuthority::new_with_quota_store(state.stats.quota_store()),
        );
        state
            .proxy_shared
            .user_admission()
            .activate_config_source(1, None, &config.access.users, &config.access.user_enabled)
            .unwrap();
        let active = Arc::new(ArcSwap::from(runtime.clone()));
        let bound = BoundListeners {
            listeners: vec![listener],
            unix_listener: None,
        };
        let trace = WebTraceStore::new(config.web.debug.clone(), &config.web.limits);
        let manager = ListenerManager::start(bound, active, trace, WebRuntimeControl::new());
        Self {
            front,
            dc,
            manager,
            runtime,
        }
    }

    fn cutover(&mut self) -> Arc<RuntimeGeneration> {
        let old = &self.runtime;
        let mut next = test_runtime_generation(2, (*old.config()).clone());
        let state = Arc::get_mut(&mut next).unwrap();
        state.max_connections = old.max_connections.clone();
        state.stats = Arc::new(Stats::with_process_authorities(
            old.stats.quota_store(),
            old.stats.connection_authority(),
        ));
        let shared = &old.proxy_shared;
        state.proxy_shared = ProxySharedState::new_with_process_authorities(
            shared.direct_buffer_budget.clone(),
            shared.traffic_limiter.clone(),
            shared.user_admission(),
        );
        old.stop_accepting_sessions();
        let retired = self.manager.activate_runtime_generation(next.clone());
        assert!(Arc::ptr_eq(&retired, old));
        self.runtime = next;
        retired
    }

    async fn hold(&self, https: &Https, count: usize) -> Vec<(TcpStream, TcpStream)> {
        let mut pairs = Vec::with_capacity(count);
        for i in 0..count {
            let (front, back, _) =
                timeout(STEP, https.open(self.front, &https.hello(), i % 2 == 1))
                    .await
                    .expect("fallback backend did not receive ClientHello");
            pairs.push((front, back));
        }
        pairs
    }

    async fn overflow(&self, https: &Https) {
        let before = self.runtime.stats.get_connects_all();
        let free = self.runtime.max_connections.available_permits();
        let mut socket = TcpStream::connect(self.front).await.unwrap();
        socket.write_all(&https.hello()).await.unwrap();
        wait_for_slots(&self.runtime, free - 1, 0).await;
        // The rejected fallback still owns the TCP slot while consuming input.
        assert!(
            timeout(Duration::from_millis(20), https.listener.accept())
                .await
                .is_err()
        );
        assert_eq!(self.runtime.max_connections.available_permits(), free - 1);
        socket.shutdown().await.unwrap();
        timeout(STEP, expect_eof(&mut socket)).await.unwrap();
        wait_for_slots(&self.runtime, free, 0).await;
        assert_eq!(self.runtime.stats.get_connects_all(), before + 1);
    }

    async fn process_limit(&self, https: &Https) {
        assert_eq!(self.runtime.max_connections.available_permits(), 0);
        let before = self.runtime.stats.get_connects_all();
        let owners = Arc::strong_count(&self.runtime.max_connections);
        let start = Instant::now();
        let mut socket = TcpStream::connect(self.front).await.unwrap();
        socket.write_all(&https.hello()).await.unwrap();
        // Sample both sockets once the acceptor owns the pending acquire future.
        timeout(STEP, async {
            while Arc::strong_count(&self.runtime.max_connections) == owners {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        resources("waiting_for_process_permit");
        // Closing with an unread ClientHello can reset the socket on Linux.
        match timeout(STEP, socket.read(&mut [0])).await.unwrap() {
            Ok(n) => assert_eq!(n, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        println!("accept_timeout_ms={}", start.elapsed().as_millis());
        assert_eq!(self.runtime.stats.get_connects_all(), before);
        assert_eq!(self.runtime.stats.get_accept_permit_timeout_total(), 1);
    }

    async fn authorized(&self) {
        // Keep the authorized peer independent of the per-IP failure history of HTTPS traffic.
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut client = socket.connect(self.front).await.unwrap();
        let handshake = make_valid_mtproto_handshake(SECRET, ProtoTag::Secure, 2);
        client.write_all(&handshake).await.unwrap();
        let (mut upstream, _) = self.dc.accept().await.unwrap();
        upstream.read_exact(&mut [0; HANDSHAKE_LEN]).await.unwrap();
        client.write_all(&[1; 128]).await.unwrap();
        upstream.read_exact(&mut [0; 128]).await.unwrap();
        upstream.write_all(&[2; 128]).await.unwrap();
        client.read_exact(&mut [0; 128]).await.unwrap();
        assert_eq!(self.runtime.proxy_shared.available_masking_permits(), 0);
    }

    async fn stop(mut self) {
        self.manager.shutdown().await.unwrap();
        assert!(self.runtime.stop_sessions().await);
        assert_eq!(
            self.runtime.max_connections.available_permits(),
            self.runtime.config().server.max_connections as usize
        );
        assert_eq!(self.runtime.proxy_shared.available_masking_permits(), SLOTS);
    }
}

async fn sample(https: &Https, fixture: Option<&Fixture>, stage: &str) {
    let addr = fixture.map_or_else(|| https.listener.local_addr().unwrap(), |f| f.front);
    let baseline = fixture.map(|f| {
        let runtime = &f.runtime;
        (
            runtime,
            runtime.max_connections.available_permits(),
            runtime.proxy_shared.available_masking_permits(),
        )
    });
    for fragmented in [false, true] {
        let start = Instant::now();
        let mut us = Vec::new();
        for i in 0..100 {
            let elapsed = timeout(
                STEP,
                https.request(addr, fragmented, i % 2 == 0, fixture.is_some()),
            )
            .await
            .expect("HTTPS exchange or FIN stalled");
            us.push(elapsed.as_micros());
            if let Some((runtime, process, fallback)) = baseline {
                wait_for_slots(runtime, process, fallback).await;
            }
        }
        let seconds = start.elapsed().as_secs_f64();
        us.sort_unstable();
        println!(
            "{stage} fragmented={fragmented} n=100 first_us p50={} p95={} p99={} requests/s={:.1}",
            us[49],
            us[94],
            us[98],
            100.0 / seconds
        );
    }
}

#[tokio::test]
#[ignore = "manual Linux loopback measurement, needs openssl and 8192 file descriptors"]
async fn https_fallback_ceiling() {
    let https = Https::new().await;
    let baseline_fds = resources("start");
    sample(&https, None, "direct").await;
    let mut fixture = Fixture::start(&https, 2 * SLOTS, 1).await;
    sample(&https, Some(&fixture), "idle").await;
    wait_for_slots(&fixture.runtime, 2 * SLOTS, SLOTS).await;
    let mut old_pairs = fixture.hold(&https, SLOTS - 1).await;
    wait_for_slots(&fixture.runtime, SLOTS + 1, 1).await;
    sample(&https, Some(&fixture), "held_511").await;
    wait_for_slots(&fixture.runtime, SLOTS + 1, 1).await;
    old_pairs.extend(fixture.hold(&https, 1).await);
    wait_for_slots(&fixture.runtime, SLOTS, 0).await;
    resources("held_512");
    fixture.overflow(&https).await;
    timeout(STEP, fixture.authorized())
        .await
        .expect("authorized DC session stalled");
    wait_for_slots(&fixture.runtime, SLOTS, 0).await;
    assert_eq!(fixture.runtime.stats.get_accept_permit_timeout_total(), 0);

    let old = fixture.cutover();
    let mut new_pairs = fixture.hold(&https, SLOTS).await;
    wait_for_slots(&fixture.runtime, 0, 0).await;
    assert_eq!(old.proxy_shared.available_masking_permits(), 0);
    resources("held_1024");
    fixture.process_limit(&https).await;
    let start = Instant::now();
    assert!(old.stop_sessions().await);
    assert_eq!(old.proxy_shared.available_masking_permits(), SLOTS);
    assert_eq!(fixture.runtime.max_connections.available_permits(), SLOTS);
    assert_eq!(fixture.runtime.proxy_shared.available_masking_permits(), 0);
    println!("cancel_512_us={}", start.elapsed().as_micros());
    drop(old_pairs);
    resources("retired");
    fixture.overflow(&https).await;
    // With shaping enabled the client FIN alone cannot release the slot.
    let (mut client, mut backend) = new_pairs.pop().unwrap();
    client.shutdown().await.unwrap();
    assert!(
        timeout(Duration::from_millis(20), backend.read_u8())
            .await
            .is_err()
    );
    assert_eq!(fixture.runtime.proxy_shared.available_masking_permits(), 0);
    backend.shutdown().await.unwrap();
    timeout(STEP, expect_eof(&mut client)).await.unwrap();
    drop((client, backend));
    wait_for_slots(&fixture.runtime, SLOTS + 1, 1).await;
    timeout(STEP, https.request(fixture.front, true, true, true))
        .await
        .unwrap();
    wait_for_slots(&fixture.runtime, SLOTS + 1, 1).await;
    drop(new_pairs);
    wait_for_slots(&fixture.runtime, 2 * SLOTS, SLOTS).await;
    fixture.stop().await;
    assert_eq!(resources("drained"), baseline_fds);

    // Reproduce the production outcome budget explicitly, since cfg(test) shortens MASK_TIMEOUT.
    let fixture = Fixture::start(&https, 2, 5_000).await;
    let start = Instant::now();
    for fragmented in [false, true] {
        timeout(
            STEP,
            https.request(fixture.front, fragmented, fragmented, true),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        fixture.runtime.proxy_shared.available_masking_permits(),
        SLOTS - 2
    );
    fixture.process_limit(&https).await;
    wait_for_slots(&fixture.runtime, 2, SLOTS).await;
    assert!(start.elapsed() >= Duration::from_secs(5));
    println!("two_slots_returned_ms={}", start.elapsed().as_millis());
    fixture.stop().await;
    assert_eq!(resources("end"), baseline_fds);
}
