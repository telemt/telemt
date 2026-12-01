//! Manual native pre-handshake occupancy measurement. Run in isolation as in PLAN.md.

use super::*;
use crate::protocol::constants::{HANDSHAKE_LEN, ProtoTag};
use crate::proxy::handshake::timing_manual_bench_tests::make_valid_mtproto_handshake;
use crate::proxy::shared_state::ProxySharedState;
use crate::proxy::user_admission::UserAdmissionAuthority;
use std::collections::VecDeque;
use std::time::Instant as WallClock;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, advance};

const SECRET: &str = "55555555555555555555555555555555";
const DELAYS: [u64; 10] = [9, 11, 19, 21, 29, 31, 60, 61, 299, 301];
const SWITCH_MS: u64 = 5_000;
const ACTIVE: usize = 2;
const FULL: usize = ACTIVE + 2 * DELAYS.len();
// Bracket timer-wheel rounding without racing a write against a deadline.
const MARGIN: u64 = 2;

struct Case {
    idle: Option<u64>,
    pressure: Option<&'static str>,
    cap: Option<usize>,
    deadlines_ms: [u64; 2],
}

impl Case {
    fn runtime(&self, dc: SocketAddr) -> (Arc<RuntimeGeneration>, usize) {
        let source = tempfile::NamedTempFile::new().unwrap();
        let limit = self
            .cap
            .map(|n| format!("max_connections = {n}"))
            .unwrap_or_default();
        let idle = self
            .idle
            .map(|n| format!("client_first_byte_idle_secs = {n}"))
            .unwrap_or_default();
        let toml = format!(
            r#"
[general]
use_middle_proxy = false
beobachten = false
[general.modes]
secure = true
[server]
{limit}
[server.conntrack_control]
profile = "{}"
[timeouts]
{idle}
[access.users]
fixture = "{SECRET}"
[dc_overrides]
"2" = "{dc}"
[censorship]
mask_host = "127.0.0.1"
mask_port = {}
"#,
            self.pressure.unwrap_or("balanced"),
            dc.port()
        );
        std::fs::write(source.path(), toml).unwrap();
        let config = ProxyConfig::load(source.path()).unwrap();
        let capacity = match config.server.max_connections {
            0 => Semaphore::MAX_PERMITS,
            n => n as usize,
        };
        let mut runtime = test_runtime_generation(1, config.clone());
        let state = Arc::get_mut(&mut runtime).unwrap();
        state.max_connections = Arc::new(Semaphore::new(capacity));
        state.proxy_shared = ProxySharedState::new_with_direct_buffer_budget_and_user_admission(
            state.proxy_shared.direct_buffer_budget.clone(),
            UserAdmissionAuthority::new_with_quota_store(state.stats.quota_store()),
        );
        state
            .proxy_shared
            .activate_user_config_source(1, None, &config.access.users, &config.access.user_enabled)
            .unwrap();
        (runtime, capacity)
    }
}

fn descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count() - 1
}

struct Relay<S> {
    client: S,
    upstream: TcpStream,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Relay<S> {
    async fn start(mut client: S, dc: &TcpListener, sequence: usize) -> (Self, u128) {
        let header =
            make_valid_mtproto_handshake(SECRET, ProtoTag::Secure, 2, sequence.try_into().unwrap());
        let started = WallClock::now();
        client.write_all(&header).await.unwrap();
        let (mut upstream, _) = dc.accept().await.unwrap();
        upstream.read_exact(&mut [0; HANDSHAKE_LEN]).await.unwrap();
        let elapsed = started.elapsed().as_micros();
        let mut relay = Self { client, upstream };
        relay.exchange().await;
        (relay, elapsed)
    }

    async fn exchange(&mut self) {
        self.client.write_all(&[1; 64]).await.unwrap();
        self.upstream.read_exact(&mut [0; 64]).await.unwrap();
        self.upstream.write_all(&[2; 64]).await.unwrap();
        self.client.read_exact(&mut [0; 64]).await.unwrap();
    }
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    while !condition() {
        tokio::task::yield_now().await;
    }
}

async fn check_full<S: AsyncRead + AsyncWrite + Unpin>(
    runtime: &RuntimeGeneration,
    owners: usize,
    mut socket: S,
) -> usize {
    socket
        .write_all(&make_valid_mtproto_handshake(
            SECRET,
            ProtoTag::Secure,
            2,
            255,
        ))
        .await
        .unwrap();
    // The acceptor holds an extra reference only while waiting for a slot.
    wait_until(|| Arc::strong_count(&runtime.max_connections) == owners + 1).await;
    let fds = descriptors();
    advance(Duration::from_millis(250 - MARGIN)).await;
    tokio::task::yield_now().await;
    assert_eq!(runtime.stats.get_accept_permit_timeout_total(), 0);
    advance(Duration::from_millis(2 * MARGIN)).await;
    match socket.read(&mut [0]).await {
        Ok(n) => assert_eq!(n, 0),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    assert_eq!(runtime.stats.get_accept_permit_timeout_total(), 1);
    assert_eq!(runtime.stats.get_connects_all(), FULL as u64);
    fds
}

// Between events every admitted socket is either silent or a verified Direct relay.
fn silent(runtime: &RuntimeGeneration, capacity: usize, active: usize) -> usize {
    assert_eq!(runtime.stats.get_current_connections_total(), active as u64);
    capacity - runtime.max_connections.available_permits() - active
}

async fn measure<S, F>(
    case: &Case,
    transport: &str,
    bound: BoundListeners,
    connect: impl Fn() -> F,
    samples: &mut Vec<u128>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (runtime, capacity) = case.runtime(dc.local_addr().unwrap());
    let config = runtime.config();
    let trace = WebTraceStore::new(config.web.debug.clone(), &config.web.limits);
    let mut manager = ListenerManager::start(
        bound,
        Arc::new(ArcSwap::from(runtime.clone())),
        trace,
        WebRuntimeControl::new(),
    );
    let mut active = Vec::new();
    for sequence in 0..ACTIVE {
        active.push(
            Relay::start(connect().await.unwrap(), &dc, sequence)
                .await
                .0,
        );
    }
    let busy_fds = descriptors();
    let start = Instant::now();
    let mut groups = [VecDeque::new(), VecDeque::new()];
    let mut permit_ms = 0;
    for (index, group) in groups.iter_mut().enumerate() {
        if index == 1 {
            permit_ms += silent(&runtime, capacity, active.len()) as u64 * SWITCH_MS;
            advance(Duration::from_millis(SWITCH_MS)).await;
            runtime
                .proxy_shared
                .set_conntrack_pressure_active(case.pressure.is_some());
        }
        for _ in DELAYS {
            group.push_back(connect().await.unwrap());
        }
        // On this single-thread runtime the handler samples pressure before its first read yields.
        let count = (index + 1) * DELAYS.len();
        wait_until(|| runtime.stats.get_connects_all() == (ACTIVE + count) as u64).await;
        assert_eq!(silent(&runtime, capacity, active.len()), count);
    }
    let full_fds = descriptors();
    assert_eq!(full_fds, busy_fds + 4 * DELAYS.len());
    let mut peak = if capacity == FULL {
        let owners = Arc::strong_count(&runtime.max_connections);
        check_full(&runtime, owners, connect().await.unwrap()).await
    } else {
        active.push(
            Relay::start(connect().await.unwrap(), &dc, active.len())
                .await
                .0,
        );
        descriptors()
    };

    let mut events = BTreeSet::from([SWITCH_MS + 1_000, 60_000, 120_000, 180_000, 240_000]);
    for (origin, deadline) in [0, SWITCH_MS].into_iter().zip(case.deadlines_ms) {
        events.extend(DELAYS.map(|t| origin + t * 1_000));
        events.extend([origin + deadline - MARGIN, origin + deadline + MARGIN]);
    }
    let mut successes = [0usize; 2];
    let mut previous = SWITCH_MS;
    let mut first_release = None;
    for at in events {
        let waiting = silent(&runtime, capacity, active.len());
        assert_eq!(waiting, groups[0].len() + groups[1].len());
        permit_ms += waiting as u64 * (at - previous);
        advance(Duration::from_millis(at) - start.elapsed()).await;
        previous = at;
        if at == SWITCH_MS + 1_000 {
            runtime.proxy_shared.set_conntrack_pressure_active(false);
        }
        // Drive the I/O scheduler before sampling either side of a deadline.
        // advance() alone need not poll the newly ready timers.
        active[0].exchange().await;
        assert_eq!(start.elapsed(), Duration::from_millis(at));
        for (index, group) in groups.iter_mut().enumerate() {
            let age = at - index as u64 * SWITCH_MS;
            if age == case.deadlines_ms[index] + MARGIN {
                assert!(!group.is_empty());
                for mut client in group.drain(..) {
                    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                }
                if first_release.is_none() {
                    first_release = Some(start.elapsed().as_millis() - u128::from(SWITCH_MS));
                    assert!(runtime.max_connections.available_permits() > 0);
                    active.push(
                        Relay::start(connect().await.unwrap(), &dc, active.len())
                            .await
                            .0,
                    );
                }
            } else if !group.is_empty() && age == DELAYS[successes[index]] * 1_000 {
                let (relay, us) = Relay::start(group.pop_front().unwrap(), &dc, active.len()).await;
                samples.push(us);
                successes[index] += 1;
                active.push(relay);
            }
        }
        let remaining = silent(&runtime, capacity, active.len());
        assert_eq!(remaining, groups[0].len() + groups[1].len());
        peak = peak.max(descriptors());
        if at == SWITCH_MS + 1_000 || at % 60_000 == 0 || remaining == 0 {
            for relay in &mut active {
                relay.exchange().await;
            }
        }
        if remaining == 0 {
            break;
        }
    }

    assert_eq!(runtime.stats.get_connects_bad(), 0);
    let timeouts = runtime.stats.get_handshake_timeouts();
    assert_eq!(timeouts, if case.idle == Some(0) { 6 } else { 0 });
    assert_eq!(
        runtime.stats.get_accept_permit_timeout_total(),
        u64::from(capacity == FULL)
    );
    println!(
        "{transport} cap={} idle={} pressure={} delayed_ok={successes:?} permit_ms={permit_ms} first_return_ms={} last_wait_ms={} fds={busy_fds}/{full_fds}/{peak} handshake_timeouts={timeouts} accept_timeouts={}",
        config.server.max_connections,
        config.timeouts.client_first_byte_idle_secs,
        case.pressure.unwrap_or("off"),
        first_release.unwrap(),
        start.elapsed().as_millis() - u128::from(SWITCH_MS),
        runtime.stats.get_accept_permit_timeout_total()
    );
    manager.shutdown().await.unwrap();
    assert!(runtime.stop_sessions().await);
    assert_eq!(runtime.max_connections.available_permits(), capacity);
    assert_eq!(runtime.stats.get_current_connections_total(), 0);
}

async fn matrix() {
    let baseline = descriptors();
    // Pin each observed deadline independently of the production timeout helper.
    let cases = [
        (None, None, Some(FULL), [300_000, 300_000]),
        (Some(0), Some("balanced"), Some(FULL), [60_750, 60_750]),
        (None, Some("balanced"), Some(FULL), [300_000, 20_000]),
        (Some(10), Some("balanced"), Some(FULL), [10_000, 10_000]),
        (Some(45), Some("balanced"), Some(FULL), [45_000, 20_000]),
        (None, Some("aggressive"), Some(FULL), [300_000, 10_000]),
        (None, Some("conservative"), Some(FULL), [300_000, 30_000]),
        (None, Some("balanced"), Some(0), [300_000, 20_000]),
        (None, Some("balanced"), None, [300_000, 20_000]),
    ];
    let mut samples = Vec::new();
    let wall = WallClock::now();
    for (idle, pressure, cap, deadlines_ms) in cases {
        let case = Case {
            idle,
            pressure,
            cap,
            deadlines_ms,
        };
        let (listener, addr) = bound_listener().await;
        let bound = BoundListeners {
            listeners: vec![listener],
            unix_listener: None,
        };
        measure(
            &case,
            "tcp",
            bound,
            || TcpStream::connect(addr),
            &mut samples,
        )
        .await;
        assert_eq!(descriptors(), baseline);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("native.sock");
        let bound = BoundListeners {
            listeners: vec![],
            unix_listener: Some(UnixListener::bind(&path).unwrap()),
        };
        measure(
            &case,
            "unix",
            bound,
            || UnixStream::connect(&path),
            &mut samples,
        )
        .await;
        assert_eq!(descriptors(), baseline);
    }
    let seconds = wall.elapsed().as_secs_f64();
    samples.sort_unstable();
    let n = samples.len();
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap();
    println!(
        "delayed_ok={n} first_write_to_dc_us p95={} p99={} wall_s={seconds:.4} delayed_per_s={:.1} drained_fds={baseline} {peak}",
        samples[(n * 95).div_ceil(100) - 1],
        samples[(n * 99).div_ceil(100) - 1],
        n as f64 / seconds
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "manual Linux admission measurement using real TCP and Unix sockets"]
async fn native_first_byte_occupancy() {
    // Keep a runnable future while the kernel handles socket I/O. Only explicit
    // advances may move the paused clock, even when the last read is pending.
    let wall = WallClock::now();
    tokio::select! {
        biased;
        _ = matrix() => {}
        _ = async {
            while wall.elapsed() < Duration::from_secs(15) {
                tokio::task::yield_now().await;
            }
        } => panic!("native socket measurement stalled"),
    }
}
