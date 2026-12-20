use super::*;

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of cold health recovery"]
async fn cold_coverage() {
    for (dcs, endpoints, dual, cap) in [
        (1, 1, false, 64),
        (1, 4, false, 64),
        (3, 4, false, 64),
        (3, 4, true, 64),
        (3, 4, false, 2),
    ] {
        let pool = fixture(dcs, endpoints, dual, 1).await;
        global_caps(&pool, cap, 64);
        let mut changed = pool.writer_epoch.subscribe();
        let start = Clock::now();
        let task = monitor(&pool).await;
        let target = pool
            .floor_runtime
            .me_adaptive_floor_target_writers_total
            .load(Ordering::Acquire) as usize;
        assert!(target > 0);
        let mut peak = 0;
        let mut first = None;
        timeout(Duration::from_secs(2), async {
            while pool.connection_count() < target {
                peak = peak.max(reservations(&pool)[0]);
                changed.changed().await.unwrap();
                first.get_or_insert(start.elapsed());
            }
        })
        .await
        .unwrap();
        report(
            &pool,
            &format!(
                "cold dcs={dcs} endpoints={endpoints} dual={dual} first={:?} restored={:?} peak={peak} attempts={}",
                first.unwrap(),
                start.elapsed(),
                pool.stats.get_me_reconnect_attempts()
            ),
        );
        assert_eq!(live(&pool), [target, 0, 0]);
        assert_eq!(pool.stats.get_me_reconnect_success(), target as u64);
        finish(&pool, task).await;
    }
}

async fn send(pool: &Arc<MePool>, id: u64) -> Result<()> {
    pool.send_proxy_req(
        id,
        DC as i16,
        endpoint(),
        endpoint(),
        &[1; 64],
        0,
        None,
        None,
    )
    .await
}

async fn ramp(pool: &Arc<MePool>) {
    let count = live(pool);
    let writers: Vec<_> = pool
        .writers
        .snapshot()
        .iter()
        .filter(|w| w.writer_dc == DC)
        .cloned()
        .collect();
    let slots = pool.writer_lifecycle.writer_cmd_channel_capacity;
    let permits = pool.writer_lifecycle.writer_byte_budget_permits;
    let capacity = writers.len() * slots.min(permits);
    let mut clients = Vec::new();
    for percent in [25, 50, 100] {
        let target = capacity * percent / 100;
        while clients.len() < target {
            let client = pool.registry.register().await;
            timeout(Duration::from_secs(1), send(pool, client.0))
                .await
                .unwrap()
                .unwrap();
            clients.push(client);
        }
        sleep(pool.health_interval_healthy()).await;
        let queued = writers
            .iter()
            .map(|w| slots - w.tx.capacity())
            .sum::<usize>();
        assert_eq!(queued, target);
        assert_eq!(pool.registry.active_conn_ids().await.len(), target);
        report(
            pool,
            &format!("ramp percent={percent} queued={queued} slots={slots} permits={permits}"),
        );
    }
    assert!(
        writers
            .iter()
            .all(|w| w.tx.capacity() == 0 || w.byte_budget.available_permits() == 0)
    );
    // The observation deadline belongs to the harness. A pending send is
    // backpressure and must not be counted as a rejected client.
    let (id, _rx) = pool.registry.register().await;
    let next = send(pool, id);
    tokio::pin!(next);
    let start = Clock::now();
    assert!(timeout(Duration::from_secs(12), &mut next).await.is_err());
    let stats = &pool.stats;
    println!(
        "pressure pending={:?} fallback={} byte_timeouts={} queued_bytes={}",
        start.elapsed(),
        stats.get_me_writer_pick_blocking_fallback_total(),
        stats.get_me_writer_byte_budget_timeout_total(),
        stats.get_me_writer_byte_budget_queued_bytes_gauge()
    );
    assert_eq!(live(pool), count);
    assert_eq!(reservations(pool), [0; 3]);
    assert!(stats.get_me_writer_pick_blocking_fallback_total() > 0);
    pool.floor_test_reader_gate.as_ref().unwrap().cancel();
    timeout(Duration::from_secs(1), &mut next)
        .await
        .unwrap()
        .unwrap();
    pool.registry.unregister(id).await;
    for (id, _rx) in clients {
        pool.registry.unregister(id).await;
    }
    sleep(Duration::from_secs(540)).await;
    report(pool, "idle-540s");
    assert_eq!(stats.get_me_writer_byte_budget_queued_bytes_gauge(), 0);
    assert!(
        writers
            .iter()
            .all(|w| w.tx.capacity() == slots && w.byte_budget.available_permits() == permits)
    );
    assert_eq!(live(pool), count);
}

async fn swap(pool: &Arc<MePool>) {
    let old = pool.writers.snapshot();
    let generation = pool.current_generation();
    let required = pool.active_coverage_required_total().await;
    let start = Clock::now();
    let swap = pool.reinit_endpoint_snapshot(&pool.rng, pool.endpoint_snapshot.load_full());
    // Sample halfway through the last dial, before the atomic promotion.
    let observe = async {
        sleep((PACE + OPEN) * required as u32 - OPEN / 2).await;
        report(pool, "last-warm-open");
        assert_eq!(live(pool), [old.len(), required - 1, 0]);
        assert_eq!(reservations(pool), [0, 1, 0]);
    };
    let (committed, ()) = tokio::join!(swap, observe);
    assert!(committed);
    assert!(pool.current_generation() > generation);
    // Retain the old role flags across commit. A fully covered swap removes
    // every draining predecessor before the reconcile future returns.
    let retired = old
        .iter()
        .filter(|w| w.draining.load(Ordering::Acquire))
        .count();
    report(
        pool,
        &format!(
            "swap elapsed={:?} retired={retired} forced={}",
            start.elapsed(),
            pool.stats.get_pool_force_close_total()
        ),
    );
    assert_eq!(retired, old.len());
    assert_eq!(pool.stats.get_pool_force_close_total(), retired as u64);
    assert_eq!(live(pool), [required, 0, 0]);
    assert_eq!(reservations(pool), [0; 3]);
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of traffic pressure and generation retirement"]
async fn traffic_and_hardswap() {
    for (dual, active, warm, extra, slots) in [
        (false, 256, 256, 0, 4096),
        (false, 4, 2, 0, 128),
        (false, 9, 3, 3, 128),
        (true, 1, 1, 0, 4096),
    ] {
        let mut pool = fixture(1, 1, dual, 1).await;
        global_caps(&pool, active, warm);
        Arc::get_mut(&mut Arc::get_mut(&mut pool).unwrap().writer_lifecycle)
            .unwrap()
            .writer_cmd_channel_capacity = slots;
        let start = Clock::now();
        pool.init(2, &pool.rng).await.unwrap();
        let ready = start.elapsed();
        for _ in 0..extra {
            pool.connect_one_for_dc(endpoint(), DC, &pool.rng)
                .await
                .unwrap();
        }
        let task = monitor(&pool).await;
        report(&pool, &format!("init ready={ready:?} extra={extra}"));
        if !dual {
            ramp(&pool).await;
        }
        swap(&pool).await;
        finish(&pool, task).await;
    }
}

/// Refresh checks read epoch seconds and std::time::Instant. Do not fast
/// forward this control with Tokio's clock.
#[tokio::test]
#[ignore = "275 seconds of real idle time across the default idle and recovery windows"]
async fn wall_clock_idle() {
    let pool = fixture(1, 1, false, 1).await;
    global_caps(&pool, 9, 3);
    pool.init(2, &pool.rng).await.unwrap();
    for _ in 0..3 {
        pool.connect_one_for_dc(endpoint(), DC, &pool.rng)
            .await
            .unwrap();
    }
    let task = monitor(&pool).await;
    let mut clients = Vec::new();
    for _ in 0..128 {
        let client = pool.registry.register().await;
        send(&pool, client.0).await.unwrap();
        clients.push(client);
    }
    pool.floor_test_reader_gate.as_ref().unwrap().cancel();
    for (id, _rx) in clients {
        pool.registry.unregister(id).await;
    }
    let initial = pool.next_writer_id.load(Ordering::Acquire);
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    let mut min_active = usize::MAX;
    for second in 0..=275 {
        timer.tick().await;
        min_active = min_active.min(live(&pool)[0]);
        if matches!(second, 0 | 50 | 91 | 181 | 275) {
            let opened = pool.next_writer_id.load(Ordering::Acquire) - initial;
            report(
                &pool,
                &format!("wall idle={second} min_active={min_active} new_ids={opened}"),
            );
        }
    }
    assert!(pool.next_writer_id.load(Ordering::Acquire) > initial);
    assert_eq!(min_active, 9);
    finish(&pool, task).await;
}
