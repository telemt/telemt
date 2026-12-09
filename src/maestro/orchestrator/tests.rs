use super::*;
use crate::config::ProxyConfig;
use crate::maestro::reload::{ReloadControl, ReloadPhase, ReloadRequest};
use crate::startup::StartupTracker;
use crate::transport::middle_proxy::admission_test_support::IdlePoolFixture;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing_subscriber::{EnvFilter, Registry};

pub(super) struct ReloadProbe {
    config: Arc<ProxyConfig>,
    revision: String,
}

async fn pause_request(address: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    // Hyper emits 100 only once the handler has pinned its generation and polled the body.
    stream
        .write_all(
            b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n",
        )
        .await
        .unwrap();
    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut response = [0; CONTINUE.len()];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, CONTINUE);
    stream
}

async fn finish_request(mut stream: TcpStream, generation: u64) {
    // Reject the incomplete JSON, then read the current stats on the same connection.
    stream
        .write_all(
            b"!GET /v1/stats/summary HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 400 "));
    let (_, summary) = response.split_once("HTTP/1.1 200 ").unwrap();
    let (_, body) = summary.split_once("\r\n\r\n").unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["data"]["connections_total"], generation);
}

impl ReloadProbe {
    pub(super) async fn run(
        self,
        active: Arc<ArcSwap<generation::RuntimeGeneration>>,
        control: ReloadControl,
        supervisor: reload_supervisor::ReloadSupervisorHandle,
        plane: control_plane::ProcessControlPlane,
    ) {
        let mut retained = Vec::new();
        let ip_tracker = Arc::downgrade(&active.load().ip_tracker);
        let limiter = Arc::downgrade(&active.load().proxy_shared.traffic_limiter);
        for id in 1..=4 {
            let old = active.load_full();
            assert_eq!(old.id, id);
            let pool = IdlePoolFixture::new(false).await.pool();
            let me = Arc::downgrade(&pool);
            *old.me_pool_runtime.write().await = Some(pool);
            let stats = Arc::downgrade(&old.stats);
            let upstream = Arc::downgrade(&old.upstream_manager);
            let route = Arc::downgrade(&old.route_runtime);
            let proxy = Arc::downgrade(&old.proxy_shared);
            let buffers = Arc::downgrade(&old.buffer_pool);
            let config = Arc::downgrade(&old.config());
            drop(old);

            let request = if self.config.server.api.enabled {
                Some(pause_request(&self.config.server.api.listen).await)
            } else {
                None
            };
            let reload = control
                .submit(
                    self.config.clone(),
                    self.revision.clone(),
                    ReloadRequest::default(),
                )
                .await
                .unwrap();
            while control.in_progress().await.is_some() {
                tokio::task::yield_now().await;
            }
            let status = control.status(reload.reload_id).await.unwrap();
            assert_eq!(status.state, ReloadPhase::Succeeded);
            assert!(status.warnings.is_empty());
            let new = active.load_full();
            assert_eq!(new.id, id + 1);
            assert!(Arc::ptr_eq(&ip_tracker.upgrade().unwrap(), &new.ip_tracker));
            assert!(Arc::ptr_eq(
                &limiter.upgrade().unwrap(),
                &new.proxy_shared.traffic_limiter
            ));
            if let Some(request) = request {
                assert!(
                    stats.upgrade().is_some()
                        && me.upgrade().is_some()
                        && proxy.upgrade().is_some()
                );
                for _ in 0..new.id {
                    new.stats.increment_connects_all();
                }
                finish_request(request, new.id).await;
            }

            for (resource, owners) in [
                ("stats", stats.strong_count()),
                ("upstream", upstream.strong_count()),
                ("ME pool", me.strong_count()),
                ("route", route.strong_count()),
                ("proxy", proxy.strong_count()),
                ("buffers", buffers.strong_count()),
                ("config", config.strong_count()),
            ] {
                if owners != 0 {
                    retained.push((id, resource, owners));
                }
            }
        }
        let manager = supervisor.quiesce().await;
        manager.lock().await.shutdown().await.unwrap();
        let current = active.load_full();
        current.stop_sessions().await;
        current.stop_background_tasks().await;
        assert!(plane.shutdown(Duration::from_secs(2)).await);
        assert!(retained.is_empty(), "retired owners: {retained:?}");
    }
}

async fn check_retirement(api: bool, extra_general: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let body = format!(
        r#"
[general]
use_middle_proxy = false
{extra_general}
middle_proxy_nat_probe = false
beobachten = false
[general.links]
show = []
[censorship]
tls_emulation = false
[access]
replay_check_len = 128
[access.users]
alice = "00112233445566778899aabbccddeeff"
[server.api]
enabled = {api}
listen = "{address}"
[[server.listeners]]
ip = "127.0.0.1"
port = 0
"#
    );
    std::fs::write(&path, &body).unwrap();
    let mut config: ProxyConfig = toml::from_str(&body).unwrap();
    assert!(config.upstreams.is_empty());
    assert!(!config.server.conntrack_control.inline_conntrack_control);
    config.general.quota_state_path = dir.path().join("quota.json");
    let probe = ReloadProbe {
        config: Arc::new(config.clone()),
        revision: crate::config::observation::source_revision(&[(path.clone(), body)].into()),
    };
    let (_layer, handle) =
        tracing_subscriber::reload::Layer::<EnvFilter, Registry>::new(EnvFilter::new("info"));
    let startup = bootstrap::BootstrapState {
        process_started_at: Instant::now(),
        process_started_at_epoch_secs: 0,
        startup_tracker: Arc::new(StartupTracker::new(0)),
        effective_log_level: config.general.log_level.clone(),
        config,
        config_path: path,
        has_rust_log: false,
        runtime_log_filter: runtime_tasks::RuntimeLogFilter::new(handle),
        logging_guard: None,
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        run_bootstrapped(startup, false, || {}, Some(probe)),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn retired_generation_owners_without_api() {
    check_retirement(false, "").await;
}

#[tokio::test]
async fn retired_generation_owners_with_api() {
    check_retirement(true, "").await;
}

#[tokio::test]
async fn c2me_floor_warns_once_per_generation() {
    // Isolate the global subscriber from parallel tests that replace tracing filters.
    const CHILD: &str = "TELEMT_TEST_C2ME_WARNING_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .init();
        check_retirement(false, "me_c2me_channel_capacity = 127").await;
        check_retirement(false, "me_c2me_channel_capacity = 128").await;
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "maestro::orchestrator::tests::c2me_floor_warns_once_per_generation",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let logs = String::from_utf8(output.stdout).unwrap();
    let warnings: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("general.me_c2me_channel_capacity"))
        .collect();
    // One startup and four activations, with no warning at the floor.
    assert_eq!(warnings.len(), 5, "{warnings:?}");
    for (generation, line) in (1..=5).zip(warnings) {
        assert!(line.contains(&format!("generation={generation}")), "{line}");
        assert!(line.contains("configured=127"), "{line}");
        assert!(line.contains("effective=128"), "{line}");
    }
}
