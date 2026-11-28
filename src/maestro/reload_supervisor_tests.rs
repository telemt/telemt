use super::*;
use crate::config::ProxyConfig;
use crate::maestro::generation::test_runtime_generation;
use crate::maestro::reload::{ReloadRequest, ReloadSubmitError};
use crate::stats::QuotaStore;
use tokio::sync::Notify;
use tracing_subscriber::{EnvFilter, Registry};

// Shared-authority regressions exercise admission through actual runtime activation.
#[path = "reload_supervisor_admission_tests.rs"]
mod admission_tests;

struct ReloadFixture {
    supervisor: Arc<ReloadSupervisor>,
    control: ReloadControl,
    command: ReloadCommand,
    old_runtime: Arc<RuntimeGeneration>,
    new_runtime: Arc<RuntimeGeneration>,
    runtime_watch_rx: watch::Receiver<Option<RuntimeWatchState>>,
}

fn runtime_log_filter() -> RuntimeLogFilter {
    let (_layer, handle) =
        tracing_subscriber::reload::Layer::<EnvFilter, Registry>::new(EnvFilter::new("info"));
    RuntimeLogFilter::new(handle)
}

fn prepared_runtime(generation: Arc<RuntimeGeneration>) -> PreparedRuntime {
    let (config_watcher_activation, _activation_rx) = watch::channel(false);
    let user_admission_epoch = generation.proxy_shared.user_admission().epoch();
    PreparedRuntime {
        generation,
        detected_ips: (None, None),
        config_watcher_activation,
        user_admission_epoch,
    }
}

async fn fixture(request: ReloadRequest) -> ReloadFixture {
    let old_runtime = test_runtime_generation(1, ProxyConfig::default());
    let new_config = Arc::new(ProxyConfig::default());
    let new_runtime = test_runtime_generation(2, new_config.as_ref().clone());
    let active_runtime = Arc::new(ArcSwap::from(old_runtime.clone()));
    let (control, commands) = ReloadControl::channel(old_runtime.id);
    let accepted = control
        .submit(new_config.clone(), "revision".to_string(), request.clone())
        .await
        .unwrap();
    let (detected_ips_tx, _detected_ips_rx) = watch::channel((None, None));
    let (runtime_watch_tx, runtime_watch_rx) = watch::channel(Some(old_runtime.watch_state()));
    let listener_manager = Arc::new(Mutex::new(ListenerManager::empty(active_runtime.clone())));
    let web_trace = crate::web::trace::WebTraceStore::new(
        old_runtime.config().web.debug.clone(),
        &old_runtime.config().web.limits,
    );
    let supervisor = Arc::new(ReloadSupervisor {
        active_runtime,
        control: control.clone(),
        commands,
        shutdown: CancellationToken::new(),
        config_path: PathBuf::new(),
        quota_store: Arc::new(QuotaStore::default()),
        tls_full_cert_budget: Arc::new(crate::tls_front::cache::TlsFullCertBudget::new()),
        detected_ips_tx,
        runtime_log_filter: runtime_log_filter(),
        runtime_watch_tx,
        listener_manager,
        web_trace,
        conntrack_firewall: None,
    });
    let command = ReloadCommand {
        reload_id: accepted.reload_id,
        target_generation: accepted.target_generation,
        config: new_config,
        config_revision: accepted.config_revision,
        request,
    };
    ReloadFixture {
        supervisor,
        control,
        command,
        old_runtime,
        new_runtime,
        runtime_watch_rx,
    }
}

struct DropSignal(Arc<Notify>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[test]
fn revision_gate_proceeds_only_on_verified_match() {
    assert_eq!(
        revision_gate_action(
            "accepted",
            Ok("accepted".to_string()),
            ReloadFailurePolicy::Rollback,
        ),
        RevisionGateAction::Proceed
    );
}

#[test]
fn revision_gate_applies_failure_policy_to_mismatch_and_read_error() {
    for result in [Ok("changed".to_string()), Err("read failed".to_string())] {
        assert!(matches!(
            revision_gate_action("accepted", result.clone(), ReloadFailurePolicy::KeepNew,),
            RevisionGateAction::Warn(_)
        ));
        assert!(matches!(
            revision_gate_action("accepted", result, ReloadFailurePolicy::Rollback),
            RevisionGateAction::Rollback(_)
        ));
    }
}
#[tokio::test]
async fn revision_rollback_keeps_old_generation_and_cleans_candidate() {
    let fixture = fixture(ReloadRequest {
        failure_policy: ReloadFailurePolicy::Rollback,
        ..ReloadRequest::default()
    })
    .await;
    let candidate_dropped = Arc::new(Notify::new());
    let candidate_drop = candidate_dropped.clone();
    assert!(fixture.new_runtime.spawn_session(async move {
        let _drop_signal = DropSignal(candidate_drop);
        std::future::pending::<()>().await;
    }));
    tokio::task::yield_now().await;

    fixture
        .supervisor
        .activate_prepared(
            fixture.command,
            fixture.old_runtime.clone(),
            prepared_runtime(fixture.new_runtime),
            RevisionGateAction::Rollback("revision changed".to_string()),
        )
        .await;

    tokio::time::timeout(Duration::from_secs(1), candidate_dropped.notified())
        .await
        .unwrap();
    assert_eq!(fixture.supervisor.active_runtime.load().id, 1);
    assert_eq!(
        fixture
            .runtime_watch_rx
            .borrow()
            .as_ref()
            .unwrap()
            .generation_id,
        1
    );
    assert!(fixture.old_runtime.spawn_session(async {}));
    let status = fixture.control.status(1).await.unwrap();
    assert_eq!(status.state, ReloadPhase::RolledBack);
    let observed = fixture.control.observation().unwrap().unwrap();
    assert_eq!(observed.phase, ReloadPhase::RolledBack);
    assert_eq!(observed.activated_generation, None);
    assert_eq!(observed.retiring_generation, None);
    assert_eq!(observed.retirement, None);
    fixture.old_runtime.stop_sessions().await;
}

#[tokio::test]
async fn drain_publishes_new_generation_before_old_sessions_finish() {
    let mut fixture = fixture(ReloadRequest {
        mode: ReloadMode::Drain,
        timeout_secs: Some(30),
        ..ReloadRequest::default()
    })
    .await;
    let old_started = Arc::new(Notify::new());
    let old_release = Arc::new(Notify::new());
    let started = old_started.clone();
    let release = old_release.clone();
    assert!(fixture.old_runtime.spawn_session(async move {
        started.notify_one();
        release.notified().await;
    }));
    old_started.notified().await;

    let supervisor = fixture.supervisor.clone();
    let old_runtime = fixture.old_runtime.clone();
    let new_runtime = fixture.new_runtime.clone();
    let activation = tokio::spawn(async move {
        supervisor
            .activate_prepared(
                fixture.command,
                old_runtime,
                prepared_runtime(new_runtime),
                RevisionGateAction::Proceed,
            )
            .await;
    });

    fixture.runtime_watch_rx.changed().await.unwrap();
    assert_eq!(
        fixture
            .runtime_watch_rx
            .borrow()
            .as_ref()
            .unwrap()
            .generation_id,
        2
    );
    assert!(!activation.is_finished());
    assert!(!fixture.old_runtime.spawn_session(async {}));

    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.control.status(1).await.unwrap().state != ReloadPhase::Draining {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let observed = fixture.control.observation().unwrap().unwrap();
    assert_eq!(observed.phase, ReloadPhase::Draining);
    assert_eq!(observed.activated_generation, Some(2));
    assert_eq!(observed.retiring_generation, Some(1));
    assert_eq!(
        observed.retiring_config_epoch,
        Some(fixture.old_runtime.config().runtime_config_epoch)
    );
    assert_eq!(observed.retirement, Some("draining"));

    old_release.notify_one();
    activation.await.unwrap();
    assert_eq!(
        fixture.control.status(1).await.unwrap().state,
        ReloadPhase::Succeeded
    );
    let observed = fixture.control.observation().unwrap().unwrap();
    assert_eq!(observed.phase, ReloadPhase::Succeeded);
    assert_eq!(observed.retiring_generation, Some(1));
    assert_eq!(observed.retirement, Some("retired"));
    fixture.new_runtime.stop_sessions().await;
}

#[tokio::test(start_paused = true)]
async fn drain_timeout_cancels_old_sessions_and_records_one_warning() {
    let mut fixture = fixture(ReloadRequest {
        mode: ReloadMode::Drain,
        timeout_secs: Some(1),
        ..ReloadRequest::default()
    })
    .await;
    let dropped = Arc::new(Notify::new());
    let drop_signal = dropped.clone();
    assert!(fixture.old_runtime.spawn_session(async move {
        let _drop_signal = DropSignal(drop_signal);
        std::future::pending::<()>().await;
    }));
    tokio::task::yield_now().await;

    let supervisor = fixture.supervisor.clone();
    let old_runtime = fixture.old_runtime.clone();
    let new_runtime = fixture.new_runtime.clone();
    let activation = tokio::spawn(async move {
        supervisor
            .activate_prepared(
                fixture.command,
                old_runtime,
                prepared_runtime(new_runtime),
                RevisionGateAction::Proceed,
            )
            .await;
    });
    fixture.runtime_watch_rx.changed().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    activation.await.unwrap();

    dropped.notified().await;
    let status = fixture.control.status(1).await.unwrap();
    assert_eq!(status.state, ReloadPhase::Succeeded);
    assert_eq!(status.warnings.len(), 1);
    assert!(status.warnings[0].contains("exceeded drain timeout"));
    fixture.new_runtime.stop_sessions().await;
}

#[tokio::test]
async fn rejected_reload_observes_source_generation_without_activation() {
    let mut fixture = fixture(ReloadRequest::default()).await;
    Arc::make_mut(&mut fixture.command.config).web.enabled = true;
    fixture.supervisor.reload(fixture.command).await;
    let observed = fixture.control.observation().unwrap().unwrap();
    assert_eq!(observed.phase, ReloadPhase::Failed);
    assert_eq!(observed.source_generation, Some(1));
    assert_eq!(observed.activated_generation, None);
    assert_eq!(observed.retiring_generation, None);
    assert!(observed.error_present);
    assert!(Arc::ptr_eq(
        &fixture.supervisor.active_runtime.load_full(),
        &fixture.old_runtime
    ));
}

fn spawn_for_quiesce(
    config_path: PathBuf,
) -> (ReloadSupervisorHandle, Arc<ArcSwap<RuntimeGeneration>>) {
    let runtime = test_runtime_generation(1, ProxyConfig::default());
    let active_runtime = Arc::new(ArcSwap::from(runtime.clone()));
    let (control, commands) = ReloadControl::channel(runtime.id);
    let (detected_ips_tx, _detected_ips_rx) = watch::channel((None, None));
    let (runtime_watch_tx, _runtime_watch_rx) = watch::channel(Some(runtime.watch_state()));
    let listener_manager = ListenerManager::empty(active_runtime.clone());
    let handle = ReloadSupervisor::spawn(
        active_runtime.clone(),
        control,
        commands,
        config_path,
        Arc::new(QuotaStore::default()),
        Arc::new(crate::tls_front::cache::TlsFullCertBudget::new()),
        detected_ips_tx,
        runtime_log_filter(),
        runtime_watch_tx,
        listener_manager,
        crate::web::trace::WebTraceStore::new(
            runtime.config().web.debug.clone(),
            &runtime.config().web.limits,
        ),
        None,
    );
    (handle, active_runtime)
}

#[tokio::test]
async fn quiesce_joins_idle_supervisor_and_rejects_later_submissions() {
    let (handle, active_runtime) = spawn_for_quiesce(PathBuf::new());
    let control = handle.control.clone();
    tokio::time::timeout(Duration::from_secs(1), handle.quiesce())
        .await
        .unwrap();
    let result = control
        .submit(
            Arc::new(ProxyConfig::default()),
            "revision".to_string(),
            ReloadRequest::default(),
        )
        .await;

    assert_eq!(result, Err(ReloadSubmitError::MaestroUnavailable));
    active_runtime.load_full().stop_sessions().await;
}

#[tokio::test(start_paused = true)]
async fn quiesce_finishes_when_reserved_write_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (handle, active_runtime) = spawn_for_quiesce(dir.path().to_path_buf());
    let control = handle.control.clone();
    let reservation = control
        .reserve("candidate".to_string(), ReloadRequest::default())
        .await
        .unwrap();
    let id = control.in_progress().await.unwrap();

    // Paused time advances only once the supervisor is parked waiting for the permit.
    let mut quiesce = std::pin::pin!(handle.quiesce());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut quiesce)
            .await
            .is_err()
    );
    assert!(std::fs::write(dir.path(), "invalid target").is_err());
    drop(reservation);

    tokio::time::timeout(Duration::from_secs(1), quiesce)
        .await
        .expect("shutdown waited for a command after the write failed");
    assert!(control.in_progress().await.is_none());
    assert!(control.status(id).await.is_none());
    assert_eq!(active_runtime.load().id, 1);
}

#[tokio::test(start_paused = true)]
async fn quiesce_joins_after_reservation_was_already_dropped() {
    let (handle, active_runtime) = spawn_for_quiesce(PathBuf::new());
    let control = handle.control.clone();
    let reservation = control
        .reserve("candidate".to_string(), ReloadRequest::default())
        .await
        .unwrap();
    drop(reservation);

    tokio::time::timeout(Duration::from_secs(1), handle.quiesce())
        .await
        .unwrap();
    assert!(control.in_progress().await.is_none());
    assert_eq!(active_runtime.load().id, 1);
}

const QUIESCE_CONFIG: &str = concat!(
    "[general]\nuse_middle_proxy = false\nmiddle_proxy_nat_probe = false\n",
    "beobachten = false\n[censorship]\ntls_emulation = false\n",
);

#[tokio::test(start_paused = true)]
async fn quiesce_activates_a_reserved_write_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let body = QUIESCE_CONFIG;
    let config: ProxyConfig = toml::from_str(body).unwrap();
    let revision =
        crate::config::observation::source_revision(&[(path.clone(), body.into())].into());
    let (handle, active_runtime) = spawn_for_quiesce(path.clone());
    let control = handle.control.clone();
    let reservation = control
        .reserve(revision, ReloadRequest::default())
        .await
        .unwrap();
    let mut quiesce = std::pin::pin!(handle.quiesce());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut quiesce)
            .await
            .is_err()
    );

    // Runtime preparation reads the revision on the blocking pool.
    tokio::time::resume();
    std::fs::write(&path, body).unwrap();
    let accepted = reservation.enqueue(Arc::new(config));
    tokio::time::timeout(Duration::from_secs(5), quiesce)
        .await
        .unwrap();

    let observed = control.observation().unwrap().unwrap();
    assert_eq!(observed.reload_id, accepted.reload_id);
    assert_eq!(observed.phase, ReloadPhase::Succeeded);
    assert_eq!(observed.warning_count, 0);
    assert_eq!(observed.source_generation, Some(1));
    assert_eq!(observed.activated_generation, Some(2));
    assert_eq!(observed.retiring_generation, Some(1));
    assert!(control.in_progress().await.is_none());
    let active = active_runtime.load_full();
    assert_eq!(active.id, 2);
    active.stop_sessions().await;
    active.stop_background_tasks().await;
}

async fn wait_for_phase(control: &ReloadControl, id: u64, phase: ReloadPhase) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = control.status(id).await.unwrap();
            if status.state == phase {
                assert!(status.warnings.is_empty());
                return;
            }
            assert!(matches!(
                status.state,
                ReloadPhase::Accepted
                    | ReloadPhase::Preparing
                    | ReloadPhase::Activating
                    | ReloadPhase::Draining
            ));
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reload did not reach the expected phase");
}

#[tokio::test]
async fn quiesce_preempts_long_drain_and_retires_old_pool_once() {
    use crate::transport::middle_proxy::admission_test_support::IdlePoolFixture;
    use tokio::sync::oneshot;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, QUIESCE_CONFIG).unwrap();
    let config = Arc::new(toml::from_str(QUIESCE_CONFIG).unwrap());
    let revision = crate::config::observation::source_revision(
        &[(path.clone(), QUIESCE_CONFIG.into())].into(),
    );
    let (handle, active) = spawn_for_quiesce(path);
    let control = handle.control.clone();
    let old = active.load_full();
    let pool = IdlePoolFixture::new(true).await.pool();
    *old.me_pool_runtime.write().await = Some(pool.clone());
    let (ready, started) = oneshot::channel();
    let (keep_open, session) = oneshot::channel::<()>();
    assert!(old.spawn_session(async move {
        ready.send(()).unwrap();
        session.await.unwrap();
    }));
    started.await.unwrap();

    let request = ReloadRequest {
        mode: ReloadMode::Drain,
        timeout_secs: Some(3_600),
        ..ReloadRequest::default()
    };
    let accepted = control.submit(config, revision, request).await.unwrap();
    wait_for_phase(&control, accepted.reload_id, ReloadPhase::Draining).await;
    let committed = active.load_full();
    assert_eq!(committed.id, 2);

    // Let file-backed preparation finish before switching to virtual time.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert!(!keep_open.is_closed());
    assert_eq!(pool.shutdown_calls_for_test(), 0);
    assert_eq!(control.in_progress().await, Some(accepted.reload_id));

    // Session stop, background stop and ME shutdown each have a five-second budget.
    let manager = tokio::time::timeout(Duration::from_secs(15), handle.quiesce())
        .await
        .expect("shutdown waited for the reload drain deadline");
    assert!(keep_open.is_closed());
    assert!(!old.spawn_session(async {}));
    assert_eq!(pool.shutdown_calls_for_test(), 1);
    assert!(pool.register_connection().await.is_none());
    assert!(Arc::ptr_eq(&active.load_full(), &committed));
    assert!(committed.spawn_session(async {}));
    assert!(control.in_progress().await.is_none());
    let status = control.status(accepted.reload_id).await.unwrap();
    assert_eq!(status.state, ReloadPhase::Succeeded);
    assert!(status.finished_at_epoch_secs.is_some());
    assert!(status.warnings.is_empty());
    let observed = control.observation().unwrap().unwrap();
    assert_eq!(observed.activated_generation, Some(committed.id));
    assert_eq!(observed.retiring_generation, Some(old.id));
    assert_eq!(observed.retirement, Some("retired"));

    manager.lock().await.shutdown().await.unwrap();
    committed.stop_sessions().await;
    committed.stop_background_tasks().await;
}

#[path = "reload_supervisor_replay_tests.rs"]
mod replay_tests;

#[path = "reload_supervisor_retirement_tests.rs"]
mod retirement_tests;
