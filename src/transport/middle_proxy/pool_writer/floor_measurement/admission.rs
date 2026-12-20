use super::*;
use WriterContour::{Active, Warm};
use WriterOpenIntent::{Coverage, Normal, Replacement};

/// Hold every accepted token through the first refusal. This probes only
/// admission, without pretending a token grants generation authority.
async fn fill(
    pool: &MePool,
    role: WriterContour,
    intent: WriterOpenIntent,
) -> Vec<WriterOpenReservation> {
    let mut held = Vec::new();
    while let Some(token) = pool.reserve_writer_open(role, intent, DC, endpoint()).await {
        held.push(token);
        assert!(held.len() <= 512, "no refusal in the measured range");
    }
    held
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of detected and overridden writer budgets"]
async fn cpu_and_reservation_limits() {
    for (cores, total) in [
        (0, 48),
        (1, 48),
        (2, 48),
        (3, 48),
        (4, 48),
        (5, 48),
        (8, 48),
        (4, 1),
    ] {
        let pool = fixture(1, 1, false, cores).await;
        pool.floor_runtime
            .me_adaptive_floor_writers_per_core_total
            .store(total, Ordering::Relaxed);
        pool.init(2, &pool.rng).await.unwrap();
        let task = monitor(&pool).await;
        assert_eq!(live(&pool), [6, 0, 0]);
        let active = fill(&pool, Active, Normal).await;
        let warm = fill(&pool, Warm, Normal).await;
        let replacement = fill(&pool, Active, Replacement).await;
        report(&pool, &format!("normal override={cores} total={total}"));
        let cap = pool.adaptive_floor_active_cap_configured_total();
        assert_eq!(active.len() + 6, cap);
        assert_eq!(warm.len(), pool.adaptive_floor_warm_cap_configured_total());
        assert_eq!(replacement.len(), cap.min(128));
        assert_eq!(
            reservations(&pool),
            [active.len(), warm.len(), replacement.len()]
        );
        assert!(
            pool.reserve_writer_open(Warm, Replacement, DC, endpoint())
                .await
                .is_none()
        );
        drop((active, warm, replacement));
        assert_eq!(reservations(&pool), [0; 3]);
        // Explicit demand for transports is distinct from client load. Check
        // that the same boundary applies after each open becomes a live writer.
        let start = Clock::now();
        for _ in 6..cap {
            pool.connect_one_for_dc(endpoint(), DC, &pool.rng)
                .await
                .unwrap();
        }
        let error = pool
            .connect_one_for_dc(endpoint(), DC, &pool.rng)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("writer cap reached"), "{error}");
        assert_eq!(live(&pool), [cap, 0, 0]);
        report(
            &pool,
            &format!("serial-opens elapsed={:?} refused=1", start.elapsed()),
        );
        finish(&pool, task).await;
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of deferred recovery"]
async fn recovery_after_reservation_pressure() {
    for hold in [false, true] {
        let pool = fixture(1, 1, false, 1).await;
        global_caps(&pool, 2, 1);
        let held = if hold {
            fill(&pool, Active, Coverage).await
        } else {
            Vec::new()
        };
        let mut changed = pool.writer_epoch.subscribe();
        let start = Clock::now();
        let task = monitor(&pool).await;
        report(&pool, "initial-recovery");
        if hold {
            sleep(Duration::from_millis(99)).await;
            assert_eq!(pool.stats.get_me_reconnect_attempts(), 0);
            assert_eq!(pool.connection_count(), 0);
        }
        drop(held);
        timeout(Duration::from_secs(2), async {
            while pool.connection_count() < 2 {
                changed.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        report(
            &pool,
            &format!("recovered hold={hold} elapsed={:?}", start.elapsed()),
        );
        assert_eq!(pool.stats.get_me_reconnect_success(), 2);
        finish(&pool, task).await;
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of simultaneous coverage opens"]
async fn coverage_and_publication() {
    let pool = fixture(1, 1, false, 1).await;
    global_caps(&pool, 2, 1);
    let active = fill(&pool, Active, Coverage).await;
    let warm = fill(&pool, Warm, Coverage).await;
    let required = pool.active_coverage_required_total().await;
    println!(
        "coverage required={required} held={:?}",
        reservations(&pool)
    );
    assert_eq!(required, 6);
    assert_eq!(reservations(&pool), [14, 14, 0]);
    drop((active, warm));
    // Four prepared transports race for three missing positions in +2.
    let opens = futures::future::join_all((0..4).map(|_| {
        pool.prepare_writer_with_intent(
            endpoint(),
            &pool.rng,
            pool.current_generation(),
            Active,
            DC,
            Coverage,
        )
    }))
    .await;
    assert_eq!(reservations(&pool), [4, 0, 0]);
    let results = futures::future::join_all(
        opens
            .into_iter()
            .map(|open| pool.publish_connected_writer(open.unwrap())),
    )
    .await;
    let rejected: Vec<_> = results.into_iter().filter_map(Result::err).collect();
    assert_eq!(rejected.len(), 1);
    assert!(rejected[0].to_string().contains("floor was restored"));
    assert_eq!(reservations(&pool), [0; 3]);
    assert_eq!(live(&pool), [3, 0, 0]);
    assert!(
        pool.reserve_writer_open(Active, Coverage, DC, endpoint())
            .await
            .is_none()
    );
    assert!(
        pool.reserve_writer_open(Active, Normal, -DC, endpoint())
            .await
            .is_none()
    );
    assert!(
        pool.reserve_writer_open(Active, Coverage, -DC, endpoint())
            .await
            .is_some()
    );
    let task = monitor(&pool).await;
    sleep(Duration::from_millis(50)).await;
    report(&pool, "four-prepared one-publication-refusal");
    finish(&pool, task).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of physical replacement overlap"]
async fn replacement_overlap() {
    let pool = fixture(1, 1, true, 1).await;
    global_caps(&pool, 1, 1);
    pool.init(2, &pool.rng).await.unwrap();
    let task = monitor(&pool).await;
    report(&pool, "before-replacements");
    let victims = pool.writers.snapshot();
    let mut refused = 0;
    for victim in victims.iter() {
        let role = WriterRole::from_writer(victim);
        let mut slot = pool
            .registry
            .try_reserve_writer_replacement(victim.id)
            .await
            .unwrap();
        let result = pool
            .replace_writer_with_generation_contour_for_dc(
                victim.addr,
                &pool.rng,
                role.generation,
                role.contour,
                role.dc,
                role,
                WriterReplacementPurpose::IdleRefresh,
                &mut slot,
            )
            .await;
        if let Err(error) = result {
            assert!(error.to_string().contains("writer cap reached"), "{error}");
            refused += 1;
        }
    }
    report(&pool, &format!("replacement denials={refused}"));
    assert_eq!(live(&pool), [12, 0, 8]);
    assert_eq!(reservations(&pool), [0, 0, 8]);
    assert_eq!(refused, 4);
    let start = Clock::now();
    let enforcer = tokio::spawn(super::super::super::me_drain_timeout_enforcer(pool.clone()));
    timeout(Duration::from_secs(2), async {
        while reservations(&pool)[2] > 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    report(
        &pool,
        &format!("replacement-drained after={:?}", start.elapsed()),
    );
    assert_eq!(live(&pool), [12, 0, 0]);
    enforcer.abort();
    assert!(enforcer.await.unwrap_err().is_cancelled());
    finish(&pool, task).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of an interrupted warm generation"]
async fn interrupted_warmup() {
    let pool = fixture(1, 1, false, 1).await;
    global_caps(&pool, 4, 2);
    // The pending generation reuse counter is available at debug level.
    let mut policy = pool.stats.telemetry_policy();
    policy.me_level = crate::config::MeTelemetryLevel::Debug;
    pool.stats.apply_telemetry_policy(policy);
    pool.reinit
        .me_hardswap_warmup_extra_passes
        .store(0, Ordering::Relaxed);
    pool.init(2, &pool.rng).await.unwrap();
    let task = monitor(&pool).await;
    let original = pool.current_generation();
    let reinit = || pool.reinit_endpoint_snapshot(&pool.rng, pool.endpoint_snapshot.load_full());
    let held = fill(&pool, Warm, Coverage).await;
    assert_eq!(held.len(), 14);
    let start = Clock::now();
    assert!(!reinit().await);
    assert_eq!(pool.current_generation(), original);
    let pending = pool.reinit.status.load().pending_hardswap_generation;
    assert!(pending > original);
    assert_eq!(live(&pool), [6, 0, 0]);
    report(
        &pool,
        &format!("warm-blocked elapsed={:?}", start.elapsed()),
    );
    drop(held);

    // Cancel during the fourth dial. Its permit is transient, while the
    // three published writers belong to the still-authoritative pending map.
    assert!(
        timeout((PACE + OPEN) * 3 + PACE + OPEN / 2, reinit())
            .await
            .is_err()
    );
    assert_eq!(pool.stats.get_me_hardswap_pending_reuse_total(), 1);
    assert_eq!(
        pool.reinit.status.load().pending_hardswap_generation,
        pending
    );
    assert_eq!(live(&pool), [6, 3, 0]);
    assert_eq!(reservations(&pool), [0; 3]);
    report(&pool, "warm-cancelled");

    // Add a second endpoint to fence the pending revision without losing
    // coverage of the active one. Sample before and after the first reap.
    let map = HashMap::from([(DC, vec![(endpoint().ip(), 2000), (endpoint().ip(), 2001)])]);
    assert!(pool.update_proxy_maps(map, None).await.changed());
    let enforcer = tokio::spawn(super::super::super::me_drain_timeout_enforcer(pool.clone()));
    let observe = async {
        sleep(Duration::from_millis(1)).await;
        report(&pool, "warm-superseded");
        assert_eq!(live(&pool), [6, 0, 3]);
        sleep(PACE).await;
        report(&pool, "warm-reaped");
        assert_eq!(live(&pool), [6, 0, 0]);
        assert_eq!(reservations(&pool), [0, 1, 0]);
    };
    let (committed, ()) = tokio::join!(reinit(), observe);
    assert!(committed);
    assert!(pool.current_generation() > original);
    assert_eq!(live(&pool), [6, 0, 0]);
    enforcer.abort();
    assert!(enforcer.await.unwrap_err().is_cancelled());
    finish(&pool, task).await;
}
