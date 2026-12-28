use super::*;
use crate::config::MeTelemetryLevel;
use crate::transport::middle_proxy::{me_health_monitor, pool_writer_security_tests::make_pool};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

// An explicit negative DC keeps one group without an automatically mirrored peer.
const DC: i32 = -2;
const DEADLINE: Duration = Duration::from_secs(5);

fn addr(index: usize) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 2000 + index as u16))
}

async fn set_endpoints(pool: &MePool, first: usize, count: usize) {
    let endpoints = (first..first + count)
        .map(addr)
        .map(|addr| (addr.ip(), addr.port()))
        .collect();
    assert!(
        pool.update_proxy_maps(HashMap::from([(DC, endpoints)]), None)
            .await
            .changed()
    );
}

async fn empty_pool(count: usize) -> Arc<MePool> {
    let mut pool = make_pool().await;
    Arc::get_mut(&mut pool).unwrap().floor_test_reader_gate = Some(CancellationToken::new());
    let mut policy = pool.stats.telemetry_policy();
    policy.me_level = MeTelemetryLevel::Debug;
    pool.stats.apply_telemetry_policy(policy);
    // Keep the entire 130-writer floor within normal admission even on a single-core runner.
    pool.floor_runtime
        .me_adaptive_floor_cpu_cores_override
        .store(5, Ordering::Relaxed);
    set_endpoints(&pool, 0, count).await;
    pool
}

async fn fixture(count: usize) -> Arc<MePool> {
    let mut pool = empty_pool(count).await;
    // Exercise obsolescence on the last fallback attempt, with no retry to notice it.
    Arc::get_mut(&mut Arc::get_mut(&mut pool).unwrap().reconnect_runtime)
        .unwrap()
        .me_reconnect_fast_retry_count = 1;
    for i in 0..count {
        pool.connect_one_for_dc(addr(i), DC, &pool.rng)
            .await
            .unwrap();
    }
    pool
}

async fn lose_group(pool: &Arc<MePool>, additional: usize) {
    // Flap quarantine reads the wall clock even with Tokio time paused.
    for writer in pool.writers.write().await.iter_mut() {
        writer.created_at = Instant::now() - Duration::from_secs(60);
    }
    let writers = pool.writers.snapshot();
    let mut active = writers
        .iter()
        .filter(|w| w.generation == pool.current_generation());
    let first = active.next().unwrap();
    pool.remove_writer_and_close_clients(first.id).await;
    // The test transport holds an opening token for 10 ms of paused time.
    // Keep the first open suspended through every subsequent teardown.
    sleep(Duration::from_millis(1)).await;
    assert_eq!(
        pool.writer_connect_active_reserved.load(Ordering::Acquire),
        1
    );
    for writer in active {
        pool.remove_writer_and_close_clients(writer.id).await;
    }

    let pending = additional.min(128);
    let stats = &pool.stats;
    assert_eq!(
        stats.get_me_writer_removed_unexpected_total(),
        (additional + 1) as u64
    );
    assert_eq!(stats.get_me_refill_triggered_total(), 1);
    assert_eq!(
        stats.get_me_refill_skipped_inflight_total(),
        additional as u64
    );
    assert_eq!(pool.refill_running.load(Ordering::Acquire), 1);
    assert_eq!(pool.refill_pending.load(Ordering::Acquire), pending);
    let snapshot = pool.api_refill_snapshot().await;
    assert_eq!(snapshot.inflight_endpoints_total, pending + 1);
    assert_eq!(snapshot.running_dc_total, 1);
    assert_eq!(snapshot.pending_dc_total, 1);
    let states = pool.refill_states.lock();
    assert_eq!(states.len(), 1);
    let state = states.values().next().unwrap();
    assert_eq!(state.pending_count, pending);
    assert_eq!(state.next_addr, Some(addr(pending)));
}

async fn wait_for_refills(pool: &MePool) {
    timeout(DEADLINE, async {
        while pool.refill_running.load(Ordering::Acquire) != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

async fn drained(pool: &MePool) {
    wait_for_refills(pool).await;
    assert!(pool.refill_states.lock().is_empty());
    assert_eq!(pool.refill_pending.load(Ordering::Acquire), 0);
    assert_eq!(pool.writer_connect_warm_reserved.load(Ordering::Acquire), 0);
    assert_eq!(
        pool.writer_connect_active_reserved.load(Ordering::Acquire),
        0
    );
    let snapshot = pool.api_refill_snapshot().await;
    assert_eq!(snapshot.inflight_endpoints_total, 0);
    assert_eq!(snapshot.running_dc_total, 0);
    assert_eq!(snapshot.pending_dc_total, 0);
    assert!(snapshot.by_dc.is_empty());
}

async fn check_coverage(pool: &Arc<MePool>, count: usize) {
    let writers = pool.writers.snapshot();
    let registered = pool.registry.writer_idle_since_snapshot().await;
    assert_eq!(registered.len(), count);
    assert_eq!(pool.connection_count(), count);
    assert_eq!(writers.len(), count);
    for writer in writers.iter() {
        assert!(registered.contains_key(&writer.id));
        assert_eq!(writer.writer_dc, DC);
        assert_eq!(writer.generation, pool.current_generation());
        assert_eq!(
            WriterRole::from_writer(writer).contour,
            WriterContour::Active
        );
        assert!(!writer.draining.load(Ordering::Acquire));
        assert!(
            pool.endpoint_snapshot
                .load()
                .contains_dc_endpoint(DC, writer.addr)
        );
    }
}

async fn complete_on_health_tick(
    pool: &Arc<MePool>,
    count: usize,
    monitor: tokio::task::JoinHandle<()>,
) {
    let mut epoch = pool.writer_epoch.subscribe();
    timeout(DEADLINE, async {
        while pool.connection_count() < count {
            epoch.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
    assert_eq!(pool.stats.get_me_reconnect_success(), count as u64);
    check_coverage(pool, count).await;
    drained(pool).await;
}

async fn shutdown(pool: &Arc<MePool>) {
    assert!(pool.shutdown_until(DEADLINE).await);
    drained(pool).await;
    assert!(pool.writer_tracker_for_test().is_empty());
    check_coverage(pool, 0).await;
}

#[tokio::test(start_paused = true)]
async fn health_recovers_only_overflow_after_coalesced_loss() {
    for additional in [127, 128, 129] {
        let count = additional + 1;
        let pool = fixture(count).await;
        lose_group(&pool, additional).await;
        let monitor = tokio::spawn(me_health_monitor(pool.clone(), pool.rng.clone(), 0));
        drained(&pool).await;

        let immediate = count.min(129);
        assert_eq!(pool.stats.get_me_refill_triggered_total(), immediate as u64);
        assert_eq!(
            pool.stats.get_me_writer_restored_same_endpoint_total(),
            immediate as u64
        );
        assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
        check_coverage(&pool, immediate).await;
        complete_on_health_tick(&pool, count, monitor).await;
        assert_eq!(pool.stats.get_me_refill_triggered_total(), immediate as u64);
        shutdown(&pool).await;
    }
}

#[tokio::test(start_paused = true)]
async fn health_recovers_after_all_immediate_attempts_are_exhausted() {
    let pool = empty_pool(3).await;
    pool.floor_runtime
        .me_adaptive_floor_max_active_writers_global
        .store(3, Ordering::Relaxed);
    // Deny every open before transport setup, including the transient
    // reconnect allowance. The attempt counter counts whole fallback rounds.
    let mut held = Vec::new();
    while let Some(slot) = pool
        .reserve_writer_open(
            WriterContour::Active,
            WriterOpenIntent::Coverage,
            DC,
            addr(0),
        )
        .await
    {
        held.push(slot);
        assert!(
            held.len() <= 3 + pool.reconnect_runtime.me_reconnect_max_concurrent_per_dc as usize
        );
    }
    for _ in 0..130 {
        pool.trigger_immediate_refill_for_dc(addr(0), DC);
    }
    wait_for_refills(&pool).await;
    assert_eq!(pool.stats.get_me_reconnect_attempts(), 129 * 20);
    assert_eq!(pool.stats.get_me_refill_failed_total(), 129);
    check_coverage(&pool, 0).await;
    drop(held);
    drained(&pool).await;
    let monitor = tokio::spawn(me_health_monitor(pool.clone(), pool.rng.clone(), 0));
    complete_on_health_tick(&pool, 3, monitor).await;
    shutdown(&pool).await;
}

#[tokio::test(start_paused = true)]
async fn endpoint_aba_fences_the_open_and_its_coalesced_losses() {
    for additional in [127, 128, 129] {
        let count = additional + 1;
        let pool = fixture(count).await;
        lose_group(&pool, additional).await;
        // The original address is current again by publication time. Only
        // the revision distinguishes this old open from the new producer.
        set_endpoints(&pool, count, count).await;
        set_endpoints(&pool, 0, count).await;
        pool.trigger_immediate_refill_for_dc(addr(1), DC);
        assert_eq!(pool.refill_running.load(Ordering::Acquire), 2);
        drained(&pool).await;
        assert_eq!(pool.stats.get_me_writer_restored_same_endpoint_total(), 1);
        assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
        check_coverage(&pool, 1).await;
        assert_eq!(pool.writers.snapshot()[0].addr, addr(1));

        let monitor = tokio::spawn(me_health_monitor(pool.clone(), pool.rng.clone(), 0));
        complete_on_health_tick(&pool, count, monitor).await;
        shutdown(&pool).await;
    }
}

async fn quarantine_first(pool: &MePool) {
    pool.endpoint_quarantine
        .lock()
        .await
        .insert(addr(0), Instant::now() + Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn current_refill_keeps_coverage_above_an_undersized_cap() {
    let pool = fixture(3).await;
    pool.floor_runtime
        .me_adaptive_floor_max_active_writers_global
        .store(1, Ordering::Relaxed);
    quarantine_first(&pool).await;
    lose_group(&pool, 2).await;
    drained(&pool).await;
    assert_eq!(pool.stats.get_me_writer_restored_fallback_total(), 1);
    assert_eq!(pool.stats.get_me_writer_restored_same_endpoint_total(), 2);
    assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
    check_coverage(&pool, 3).await;
    shutdown(&pool).await;
}

#[tokio::test(start_paused = true)]
async fn superseded_fallback_stops_before_trying_another_candidate() {
    let pool = fixture(3).await;
    quarantine_first(&pool).await;
    lose_group(&pool, 2).await;
    let before = pool.next_writer_id.load(Ordering::Acquire);
    set_endpoints(&pool, 3, 3).await;
    set_endpoints(&pool, 0, 3).await;
    drained(&pool).await;

    assert_eq!(pool.stats.get_me_writer_restored_fallback_total(), 0);
    assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
    assert_eq!(pool.next_writer_id.load(Ordering::Acquire), before + 1);
    check_coverage(&pool, 0).await;
    let monitor = tokio::spawn(me_health_monitor(pool.clone(), pool.rng.clone(), 0));
    complete_on_health_tick(&pool, 3, monitor).await;
    shutdown(&pool).await;
}

#[tokio::test(start_paused = true)]
async fn hardswap_retires_the_open_and_its_coalesced_losses() {
    for (additional, fallback) in [(127, false), (128, false), (129, false), (129, true)] {
        let count = additional + 1;
        let pool = fixture(count).await;
        pool.reinit.hardswap.store(true, Ordering::Relaxed);
        let swap = || pool.reinit_endpoint_snapshot(&pool.rng, pool.endpoint_snapshot.load_full());
        // Pause warmup before its first publication, then prepare a complete
        // pending generation so commit can race the first active refill.
        assert!(timeout(Duration::from_millis(1), swap()).await.is_err());
        let next = pool.reinit.status.load().pending_hardswap_generation;
        assert!(next > pool.current_generation());
        for i in 0..count {
            pool.connect_one_with_generation_contour(
                addr(i),
                &pool.rng,
                next,
                WriterContour::Warm,
                DC,
            )
            .await
            .unwrap();
        }
        if fallback {
            quarantine_first(&pool).await;
        }
        lose_group(&pool, additional).await;
        let before = pool.next_writer_id.load(Ordering::Acquire);
        assert!(swap().await);
        assert_eq!(pool.current_generation(), next);
        assert_eq!(
            pool.writer_connect_active_reserved.load(Ordering::Acquire),
            1
        );
        drained(&pool).await;
        assert_eq!(pool.next_writer_id.load(Ordering::Acquire), before + 1);
        assert_eq!(pool.stats.get_me_reconnect_success(), 0);
        assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
        assert_eq!(pool.stats.get_me_refill_triggered_total(), 1);
        check_coverage(&pool, count).await;
        shutdown(&pool).await;
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_the_held_open_and_full_pending_queue() {
    let pool = fixture(130).await;
    lose_group(&pool, 129).await;
    shutdown(&pool).await;
    assert_eq!(pool.stats.get_me_reconnect_success(), 0);
    assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
}
