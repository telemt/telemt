use super::*;
use crate::stats::Stats;
use std::sync::Barrier;

#[test]
fn quota_counters_are_shared_across_stats_generations() {
    let store = Arc::new(QuotaStore::default());
    let first = Stats::with_quota_store(store.clone());
    store.user("alice").charge(512);
    assert_eq!(first.get_user_quota_used("alice"), 512);

    let second = Stats::with_quota_store(store);
    assert_eq!(second.get_user_quota_used("alice"), 512);
    second.reset_user_quota("alice");
    assert_eq!(first.get_user_quota_used("alice"), 0);
}

#[test]
fn quota_snapshot_never_combines_different_generations() {
    const ITERATIONS: u64 = 10_000;

    let store = Arc::new(QuotaStore::default());
    store.load("alice", 1, 1);
    let barrier = Arc::new(Barrier::new(2));
    let writer_store = Arc::clone(&store);
    let writer_barrier = Arc::clone(&barrier);
    let writer = std::thread::spawn(move || {
        writer_barrier.wait();
        for generation in 2..=ITERATIONS {
            writer_store.load("alice", generation, generation);
        }
    });

    barrier.wait();
    for _ in 0..ITERATIONS {
        let snapshot = store.snapshot().remove("alice").unwrap();
        assert_eq!(snapshot.used_bytes, snapshot.last_reset_epoch_secs);
    }
    writer.join().unwrap();
}

#[test]
fn repeated_old_generation_refunds_leave_new_usage_intact() {
    const ITERATIONS: u64 = 10_000;

    let store = QuotaStore::default();
    let state = store.user("alice");
    for generation in 1..=ITERATIONS {
        let reservation = state.try_reserve(80, 100).unwrap();
        store.load("alice", 40, generation);
        drop(reservation);
        assert_eq!(store.used("alice"), 40);
        store.reset("alice", generation);
    }
}

#[test]
fn retired_incarnation_cannot_charge_recreated_username() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    let retired = store.handle_exact("alice", 1).unwrap();
    retired.charge(40);
    store.retire_through("alice", 2);
    store.activate_fresh("alice", 3);

    retired.charge(20);

    assert_eq!(retired.used(), 60);
    assert_eq!(store.handle_exact("alice", 3).unwrap().used(), 0);
}

#[test]
fn credential_rotation_preserves_usage_without_sharing_future_charges() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    let old = store.handle_exact("alice", 1).unwrap();
    old.charge(40);
    store.advance_preserving_usage("alice", 2);
    let current = store.handle_exact("alice", 2).unwrap();

    old.charge(20);

    assert_eq!(old.used(), 60);
    assert_eq!(current.used(), 40);
}

#[test]
fn captured_reset_handle_cannot_reset_a_new_incarnation() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    let reset_target = store.handle_exact("alice", 1).unwrap();
    reset_target.charge(40);
    store.advance_preserving_usage("alice", 2);
    let current = store.handle_exact("alice", 2).unwrap();
    current.charge(20);

    reset_target.reset(7);

    assert_eq!(reset_target.used(), 0);
    assert_eq!(current.used(), 60);
}

#[test]
fn stale_retirement_cannot_remove_newer_quota_owner() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    store.retire_through("alice", 2);
    store.activate_fresh("alice", 3);

    store.retire_through("alice", 2);

    assert!(store.handle_exact("alice", 3).is_some());
}

#[test]
fn old_reservation_refund_does_not_debit_recreated_username() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    let old = store.handle_exact("alice", 1).unwrap();
    let reservation = old.try_reserve(80, 100).unwrap();
    store.retire_through("alice", 2);
    store.activate_fresh("alice", 3);
    let current = store.handle_exact("alice", 3).unwrap();
    current.charge(50);

    drop(reservation);

    assert_eq!(old.used(), 0);
    assert_eq!(current.used(), 50);
}

#[test]
fn retired_slots_leave_the_quota_snapshot_scan() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    let live = store.handle_exact("alice", 1).unwrap();
    live.charge(123);
    store.load("seed", 7, 42);
    let mut settled = Vec::new();
    for cycle in 0..4 {
        for id in 0..256 {
            let name = format!("tmp-{cycle}-{id:03}");
            for incarnation in [1, 3] {
                store.activate_fresh(&name, incarnation);
                let handle = store.handle_exact(&name, incarnation).unwrap();
                assert_eq!(handle.used(), 0);
                handle.charge(100);
                store.retire_through(&name, incarnation + 1);
                assert_eq!(Arc::strong_count(&handle.counters), 1);
                handle.charge(1);
            }
        }
        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot["alice"].used_bytes, 123);
        assert_eq!(snapshot["seed"].last_reset_epoch_secs, 42);
        assert_eq!(store.configured_quota_users(), ["alice".to_owned()].into());
        // Snapshot visits every slot in this map, including zero-usage accounts.
        let key_bytes = store
            .users
            .iter()
            .map(|entry| entry.key().len())
            .sum::<usize>();
        settled.push((store.users.len(), key_bytes));
        let retired = store.retired.lock();
        assert_eq!(retired.len(), (cycle + 1) * 256);
        assert_eq!(
            retired.keys().map(|name| name.len()).sum::<usize>(),
            (cycle + 1) * 2304
        );
        assert!(retired.values().all(|&last| last == 4));
    }
    assert_eq!(settled, [(2, 9); 4]);
}

#[test]
fn a_retired_name_rejects_late_activation_and_legacy_publication() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    store.retire_through("alice", 4);
    store.retire_through("alice", 2);
    store.activate_fresh("alice", 3);
    store.advance_preserving_usage("alice", 4);
    assert!(store.current_handle("alice").is_none());

    // A compatibility lookup can race a deletion from another generation.
    let late = store.current_or_legacy_handle("alice");
    assert_eq!(late.incarnation(), 4);
    late.charge(100);
    store.load("alice", 500, 7);
    assert!(store.current_handle("alice").is_none());
    assert!(store.configured_quota_users().is_empty());
    assert!(store.snapshot().is_empty());

    store.activate_fresh("bob", 1);
    assert!(store.handle_exact("bob", 1).is_some());
    store.activate_fresh("alice", 5);
    late.charge(200);
    assert_eq!(store.handle_exact("alice", 5).unwrap().used(), 0);
    assert!(store.retired.lock().is_empty());
}

#[test]
fn repeated_quota_removal_advances_the_retired_incarnation() {
    let store = QuotaStore::default();
    store.activate_fresh("alice", 1);
    store.remove("alice");
    store.remove("alice");
    store.activate_fresh("alice", 3);
    assert!(store.current_handle("alice").is_none());
    store.advance_preserving_usage("alice", 4);
    assert_eq!(store.handle_exact("alice", 4).unwrap().used(), 0);
    assert!(store.retired.lock().is_empty());
}

#[test]
fn concurrent_quota_retirement_and_activation_keep_the_newest_owner() {
    let store = QuotaStore::default();
    let start = Barrier::new(2);
    store.activate_fresh("alice", 1);
    for through in (2..=32).step_by(2) {
        let old = store.handle_exact("alice", through - 1).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                store.retire_through("alice", through);
            });
            start.wait();
            store.advance_preserving_usage("alice", through);
        });
        assert!(store.current_handle("alice").is_none());
        assert_eq!(store.retired.lock().get("alice"), Some(&through));

        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                store.retire_through("alice", through);
                old.charge(100);
            });
            start.wait();
            store.activate_fresh("alice", through + 1);
            store.handle_exact("alice", through + 1).unwrap().charge(77);
        });
        assert_eq!(store.handle_exact("alice", through + 1).unwrap().used(), 77);
        assert!(store.retired.lock().is_empty());
    }
}
