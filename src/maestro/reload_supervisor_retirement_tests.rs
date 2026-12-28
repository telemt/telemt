use super::*;
use crate::transport::middle_proxy::admission_test_support::IdlePoolFixture;
use tokio::time::{Instant, timeout};

const SESSION: &str = "generation 1 session shutdown timed out";
const BACKGROUND: &str = "generation 1 background task shutdown timed out";
const ME: &str = "generation 1 Middle-End lifecycle shutdown timed out";
const DRAIN: &str = "generation 1 exceeded drain timeout; remaining sessions were cancelled";

#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Sessions,
    Background,
    MiddleEnd,
}

use Scope::*;

async fn check_retirement(mode: ReloadMode, shutdown: bool, delayed: &[Scope], expected: &[&str]) {
    let mut fixture = fixture(ReloadRequest {
        mode,
        timeout_secs: (mode == ReloadMode::Drain).then_some(1),
        ..ReloadRequest::default()
    })
    .await;
    let pool = IdlePoolFixture::new(true).await.pool();
    *fixture.old_runtime.me_pool_runtime.write().await = Some(pool.clone());
    let (sessions, background) = fixture.old_runtime.task_trackers_for_test();
    let writers = pool.writer_tracker_for_test();
    // Keep ownership past cancellation without blocking the runtime or sleeping.
    let held: Vec<_> = delayed
        .iter()
        .map(|scope| match scope {
            Sessions => sessions.token(),
            Background => background.token(),
            MiddleEnd => writers.token(),
        })
        .collect();

    let id = fixture.command.reload_id;
    let supervisor = fixture.supervisor.clone();
    let old = fixture.old_runtime.clone();
    let new = fixture.new_runtime.clone();
    let started = Instant::now();
    let activation = tokio::spawn(async move {
        supervisor
            .activate_prepared(
                fixture.command,
                old,
                prepared_runtime(new),
                RevisionGateAction::Proceed,
            )
            .await;
    });
    timeout(Duration::from_secs(1), fixture.runtime_watch_rx.changed())
        .await
        .unwrap()
        .unwrap();
    if shutdown {
        assert_eq!(
            fixture.control.status(id).await.unwrap().state,
            ReloadPhase::Draining
        );
        fixture.supervisor.shutdown.cancel();
    }
    let grace = u64::from(mode == ReloadMode::Drain && delayed.contains(&Sessions) && !shutdown);
    let budget = Duration::from_secs(grace + 5 * delayed.len() as u64);
    timeout(budget + Duration::from_secs(1), activation)
        .await
        .expect("retirement exceeded its stop budgets")
        .unwrap();
    assert!(started.elapsed() >= budget);
    let status = fixture.control.status(id).await.unwrap();
    assert_eq!(status.state, ReloadPhase::Succeeded);
    assert_eq!(status.warnings, expected, "{mode:?} {delayed:?}");
    assert!(fixture.control.in_progress().await.is_none());
    let observed = fixture.control.observation().unwrap().unwrap();
    assert_eq!(observed.warning_count, expected.len());
    assert_eq!(observed.activated_generation, Some(2));
    assert_eq!(observed.retiring_generation, Some(1));
    let retirement = if delayed.contains(&MiddleEnd) {
        "cleanup_timeout"
    } else {
        "retired"
    };
    assert_eq!(observed.retirement, Some(retirement));

    drop(held);
    timeout(Duration::from_secs(1), async {
        sessions.wait().await;
        background.wait().await;
        writers.wait().await;
    })
    .await
    .expect("old trackers did not finish after release");
    tokio::task::yield_now().await;
    assert_eq!(pool.shutdown_calls_for_test(), 1);
    assert!(!fixture.runtime_watch_rx.has_changed().unwrap());
    assert!(Arc::ptr_eq(
        &fixture.supervisor.active_runtime.load_full(),
        &fixture.new_runtime
    ));
    assert_eq!(fixture.control.status(id).await.unwrap().warnings, expected);
}

#[tokio::test(start_paused = true)]
async fn instant_retirement_warns_once_per_delayed_scope() {
    use ReloadMode::Instant;
    check_retirement(Instant, false, &[], &[]).await;
    check_retirement(Instant, false, &[Sessions], &[SESSION]).await;
    check_retirement(Instant, false, &[Background], &[BACKGROUND]).await;
    check_retirement(
        Instant,
        false,
        &[Sessions, Background],
        &[SESSION, BACKGROUND],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn drain_retirement_separates_grace_and_forced_stop_deadlines() {
    use ReloadMode::Drain;
    check_retirement(Drain, false, &[], &[]).await;
    check_retirement(Drain, false, &[Background], &[BACKGROUND]).await;
    check_retirement(Drain, false, &[Sessions], &[DRAIN, SESSION]).await;
    check_retirement(Drain, true, &[Sessions, Background], &[SESSION, BACKGROUND]).await;
}

#[tokio::test(start_paused = true)]
async fn only_middle_end_timeout_changes_retirement_status() {
    check_retirement(ReloadMode::Instant, false, &[MiddleEnd], &[ME]).await;
    check_retirement(
        ReloadMode::Drain,
        false,
        &[Sessions, Background, MiddleEnd],
        &[DRAIN, SESSION, BACKGROUND, ME],
    )
    .await;
}
