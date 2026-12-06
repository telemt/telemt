use super::*;
use crate::proxy::user_admission::{UserAdmissionAuthority, credential_id_from_hex};
use futures_util::FutureExt;

fn fixture() -> (Arc<UserAdmissionAuthority>, UserIpTracker) {
    let quotas = Arc::new(QuotaStore::default());
    let tracker = UserIpTracker::with_quota_store(&quotas);
    (
        UserAdmissionAuthority::new_with_quota_store(quotas),
        tracker,
    )
}

async fn expire_recent(tracker: &UserIpTracker) {
    let expired = Instant::now() - Duration::from_secs(120);
    for shard in tracker.shards.iter() {
        let mut shard = shard.write().await;
        for (user, addresses) in &mut shard.recent_ips {
            if user != "live" {
                addresses.values_mut().for_each(|seen| *seen = expired);
            }
        }
    }
    tracker.last_compact_epoch_secs.store(0, Ordering::Relaxed);
    tracker.maybe_compact_empty_users().await;
}

async fn incarnation_inventory(tracker: &UserIpTracker) -> (usize, usize) {
    let mut entries = 0;
    let mut bytes = 0;
    for shard in tracker.shards.iter() {
        let shard = shard.read().await;
        entries += shard.incarnations.len();
        bytes += shard.incarnations.keys().map(String::len).sum::<usize>();
    }
    (entries, bytes)
}

#[tokio::test]
async fn ip_incarnation_inventory_returns_to_the_live_set() {
    let (authority, tracker) = fixture();
    let ip = test_ipv4(192, 0, 2, 1);
    let secret = "00112233445566778899aabbccddeeff";
    let credential = credential_id_from_hex(secret).unwrap();
    let live = HashMap::from([("live".to_owned(), secret.to_owned())]);
    authority.apply_config(&live, &HashMap::new());
    let owner = authority
        .authenticated_incarnation("live", credential)
        .unwrap();
    tracker
        .check_and_add_for_incarnation("live", owner, ip)
        .await
        .unwrap();
    let mut settled = Vec::new();
    for cycle in 0..4 {
        let names = (0..256)
            .map(|id| format!("tmp-{cycle}-{id:03}"))
            .collect::<Vec<_>>();
        let mut batch = live.clone();
        batch.extend(names.iter().map(|name| (name.clone(), secret.to_owned())));
        authority.apply_config(&batch, &HashMap::new());
        for (id, name) in names.iter().enumerate() {
            let incarnation = authority
                .authenticated_incarnation(name, credential)
                .unwrap();
            tracker
                .check_and_add_for_incarnation(name, incarnation, ip)
                .await
                .unwrap();
            tracker.enqueue_cleanup_for_incarnation(name.clone(), incarnation, ip);
            // API deletion clears immediately. Config deletion only retires the owner.
            if id % 2 == 0 {
                let deleted = authority.delete_user(name);
                tracker
                    .clear_user_ips_if_not_newer(name, deleted.incarnation)
                    .await;
            }
        }
        authority.apply_config(&live, &HashMap::new());
        let pending = tracker.memory_stats().await;
        assert_eq!(
            (
                pending.active_entries,
                pending.recent_entries,
                pending.cleanup_queue_len
            ),
            (129, 129, 256)
        );
        tracker.drain_cleanup_queue().await;
        expire_recent(&tracker).await;
        let stats = tracker.memory_stats().await;
        assert_eq!((stats.active_users, stats.active_entries), (1, 1));
        assert_eq!((stats.recent_users, stats.recent_entries), (1, 1));
        assert_eq!(stats.cleanup_queue_len, 0);
        assert_eq!(tracker.cleanup_queue_physical_entries_for_tests(), 0);
        assert_eq!(tracker.active_entry_count.load(Ordering::Relaxed), 1);
        assert_eq!(tracker.recent_entry_count.load(Ordering::Relaxed), 1);
        settled.push(incarnation_inventory(&tracker).await);
    }
    assert_eq!(settled, [(1, 4); 4]);
}

#[tokio::test]
async fn delayed_ip_admission_rechecks_the_owner_after_the_shard_wait() {
    for existing in [false, true] {
        let (authority, tracker) = fixture();
        let user = "alice";
        let ip = test_ipv4(192, 0, 2, 2);
        let old = authority
            .stage_user_credential(user, [1; 16], true)
            .incarnation;
        if existing {
            tracker
                .check_and_add_for_incarnation(user, old, ip)
                .await
                .unwrap();
        }
        let guard = tracker.shards[UserIpTracker::shard_idx(user)].write().await;
        let other = test_ipv4(192, 0, 2, 3);
        let mut delayed = Box::pin(tracker.check_and_add_for_incarnation(user, old, other));
        assert!(delayed.as_mut().now_or_never().is_none());
        authority.delete_user(user);
        let fresh = authority
            .stage_user_credential(user, [1; 16], true)
            .incarnation;
        drop(guard);
        assert!(
            delayed
                .await
                .unwrap_err()
                .contains("stale user incarnation")
        );
        assert!(!tracker.is_ip_active(user, other).await);
        assert_eq!(tracker.is_ip_active(user, ip).await, existing);
        tracker
            .check_and_add_for_incarnation(user, fresh, ip)
            .await
            .unwrap();
        assert!(tracker.is_ip_active(user, ip).await);
    }
}

#[tokio::test]
async fn cancelled_old_ip_cleanup_cannot_release_a_recreated_owner() {
    let (authority, tracker) = fixture();
    let user = "alice";
    let ip = test_ipv4(192, 0, 2, 1);
    tracker.set_user_limit(user, 1).await;
    let old = authority
        .stage_user_credential(user, [1; 16], true)
        .incarnation;
    tracker
        .check_and_add_for_incarnation(user, old, ip)
        .await
        .unwrap();
    tracker.enqueue_cleanup_for_incarnation(user.to_owned(), old, ip);

    // Suspend the drain after detach and the old admission behind the drain lock.
    let idx = UserIpTracker::shard_idx(user);
    let shard = tracker.shards[idx].write().await;
    let mut drain = Box::pin(tracker.drain_cleanup_shard(idx));
    assert!(drain.as_mut().now_or_never().is_none());
    assert_eq!(tracker.cleanup_queue_physical_entries_for_tests(), 0);
    assert_eq!(tracker.cleanup_queue_len_for_tests(), 1);
    let mut delayed = Box::pin(tracker.check_and_add_for_incarnation(user, old, ip));
    assert!(delayed.as_mut().now_or_never().is_none());
    let deleted = authority.delete_user(user).incarnation;
    let fresh = authority
        .stage_user_credential(user, [1; 16], true)
        .incarnation;
    drop(drain);
    assert_eq!(tracker.cleanup_queue_physical_entries_for_tests(), 1);
    drop(shard);
    tracker.clear_user_ips_if_not_newer(user, deleted).await;
    assert_eq!(incarnation_inventory(&tracker).await, (0, 0));
    assert!(
        delayed
            .await
            .unwrap_err()
            .contains("stale user incarnation")
    );
    assert_eq!(tracker.cleanup_queue_len_for_tests(), 0);
    assert_eq!(tracker.cleanup_queue_physical_entries_for_tests(), 0);

    tracker
        .check_and_add_for_incarnation(user, fresh, ip)
        .await
        .unwrap();
    tracker.clear_user_ips_if_not_newer(user, deleted).await;
    tracker.remove_ip_for_incarnation(user, old, ip).await;
    tracker.enqueue_cleanup_for_incarnation(user.to_owned(), old, ip);
    tracker.drain_cleanup_queue().await;
    expire_recent(&tracker).await;
    assert!(tracker.is_ip_active(user, ip).await);
    assert_eq!(tracker.memory_stats().await.recent_entries, 0);
    assert!(
        tracker
            .check_and_add_for_incarnation(user, fresh, test_ipv4(192, 0, 2, 2))
            .await
            .unwrap_err()
            .contains("IP limit reached")
    );
    tracker.remove_ip_for_incarnation(user, fresh, ip).await;
    expire_recent(&tracker).await;
    assert_eq!(incarnation_inventory(&tracker).await, (0, 0));
    assert!(
        tracker
            .check_and_add_for_incarnation(user, old, ip)
            .await
            .is_err()
    );
    tracker
        .check_and_add_for_incarnation(user, fresh, ip)
        .await
        .unwrap();
}

#[tokio::test]
async fn deleting_an_unseen_user_leaves_no_ip_record_or_legacy_fallback() {
    let (authority, tracker) = fixture();
    let user = "alice";
    let ip = test_ipv4(192, 0, 2, 1);
    let old = authority
        .stage_user_credential(user, [1; 16], true)
        .incarnation;
    let deleted = authority.delete_user(user).incarnation;
    tracker.clear_user_ips_if_not_newer(user, deleted).await;
    assert!(
        tracker
            .check_and_add_for_incarnation(user, old, ip)
            .await
            .is_err()
    );
    assert!(tracker.check_and_add(user, ip).await.is_err());
    let fresh = authority
        .stage_user_credential(user, [1; 16], true)
        .incarnation;
    drop(authority);
    assert!(
        tracker
            .check_and_add_for_incarnation(user, fresh, ip)
            .await
            .is_err()
    );
    assert_eq!(incarnation_inventory(&tracker).await, (0, 0));
}

#[tokio::test]
async fn standalone_ip_tracking_keeps_nonzero_fences_after_expiry() {
    let tracker = UserIpTracker::new();
    let ip = test_ipv4(192, 0, 2, 1);
    tracker.check_and_add("legacy", ip).await.unwrap();
    tracker.remove_ip("legacy", ip).await;
    tracker.clear_user_ips("absent").await;
    tracker
        .check_and_add_for_incarnation("alice", 3, ip)
        .await
        .unwrap();
    tracker.remove_ip_for_incarnation("alice", 3, ip).await;
    expire_recent(&tracker).await;
    assert_eq!(incarnation_inventory(&tracker).await, (1, 5));
    assert!(
        tracker
            .check_and_add_for_incarnation("alice", 2, ip)
            .await
            .is_err()
    );
    tracker.clear_user_ips_if_not_newer("alice", 4).await;
    assert!(
        tracker
            .check_and_add_for_incarnation("alice", 3, ip)
            .await
            .is_err()
    );
    tracker
        .check_and_add_for_incarnation("alice", 5, ip)
        .await
        .unwrap();
    tracker.check_and_add("legacy", ip).await.unwrap();
}
