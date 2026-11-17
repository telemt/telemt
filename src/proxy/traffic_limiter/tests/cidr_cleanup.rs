use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Barrier;
use std::time::Duration;

use super::*;
use crate::maestro::control_plane::ProcessControlPlane;

fn auto_limiter() -> Arc<TrafficLimiter> {
    let limiter = TrafficLimiter::new();
    limiter.apply_policy(
        HashMap::new(),
        HashMap::from([
            (CidrRateLimitKey::AutoV4(24), rate(400_000, 400_000)),
            (CidrRateLimitKey::AutoV6(64), rate(400_000, 400_000)),
        ]),
    );
    limiter
}

fn bucket_count(limiter: &TrafficLimiter) -> usize {
    limiter.cidr_buckets.shards.iter().map(DashMap::len).sum()
}

fn auto_shard(limiter: &TrafficLimiter, ip: IpAddr) -> usize {
    let policy = limiter.policy.load();
    let Some(CidrPolicyMatch::Auto { key, .. }) = policy.match_cidr(ip) else {
        unreachable!()
    };
    limiter.cidr_buckets.shard_index(&key)
}

#[tokio::test(start_paused = true)]
async fn stable_policy_drains_disjoint_prefixes_while_one_lease_stays_live() {
    let limiter = auto_limiter();
    let control = ProcessControlPlane::new();
    assert!(
        control
            .spawn(Arc::clone(&limiter).run_cidr_cleanup())
            .is_ok()
    );
    let live = limiter
        .acquire_lease("alice", "203.0.113.1".parse().unwrap())
        .unwrap();
    let mut counts = Vec::new();
    for cycle in 0..3 {
        let mut idle = Vec::new();
        for prefix in 0..8 {
            for ip in [
                IpAddr::V4(Ipv4Addr::new(10, cycle, prefix, 1)),
                IpAddr::V6(Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    cycle.into(),
                    prefix.into(),
                    0,
                    0,
                    0,
                    1,
                )),
            ] {
                let lease = limiter.acquire_lease("bob", ip).unwrap();
                idle.push(Arc::downgrade(
                    lease.binding.load().cidr_bucket.as_ref().unwrap(),
                ));
            }
        }
        let peak = bucket_count(&limiter);
        tokio::time::sleep(Duration::from_secs(CLEANUP_INTERVAL_SECS + 1)).await;
        let retained = idle
            .iter()
            .filter(|bucket| bucket.upgrade().is_some())
            .count();
        counts.push((peak, bucket_count(&limiter), retained));
        assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 1);
    }
    drop(live);
    tokio::time::sleep(Duration::from_secs(CLEANUP_INTERVAL_SECS + 1)).await;
    assert_eq!(counts, [(17, 1, 0); 3]);
    assert_eq!(bucket_count(&limiter), 0);
    let owner = Arc::downgrade(&limiter);
    drop(limiter);
    assert!(control.shutdown(Duration::from_secs(1)).await);
    assert!(owner.upgrade().is_none());
}

#[test]
fn cleanup_cannot_restore_spent_credit_in_either_direction() {
    for direction in [RateDirection::Up, RateDirection::Down] {
        let limiter = auto_limiter();
        let ip = "203.0.113.1".parse().unwrap();
        let index = auto_shard(&limiter, ip);
        let lease = limiter.acquire_lease("alice", ip).unwrap();
        let reservation = lease.try_reserve(direction, 1_000);
        assert_eq!(reservation.result().granted, 1_000);
        let epoch = reservation.cidr.as_ref().unwrap().epoch;
        reservation.settle_written(1_000);
        drop(lease);

        limiter.cleanup_cidr_shard(index, epoch);

        let next = limiter
            .acquire_lease("bob", "203.0.113.2".parse().unwrap())
            .unwrap();
        let binding = next.binding.load_full();
        let bucket = binding.cidr_bucket.as_ref().unwrap();
        let share = binding.cidr_user_share.as_ref().unwrap();
        let retry = bucket
            .try_reserve_for_user(direction, share, epoch, 1, &mut ReserveCasBudget::new())
            .unwrap();
        assert_eq!(retry.granted, 0, "{direction:?}");
        drop(binding);
        drop(next);
        limiter.cleanup_cidr_shard(index, epoch + 1);
        assert_eq!(bucket_count(&limiter), 0);
    }
}

#[test]
fn racing_reacquisition_and_cleanup_leave_one_live_ledger() {
    let limiter = auto_limiter();
    let ip = "2001:db8:1::1".parse().unwrap();
    let peer = "2001:db8:1::2".parse().unwrap();
    let index = auto_shard(&limiter, ip);
    for _ in 0..32 {
        drop(limiter.acquire_lease("alice", ip).unwrap());
        let start = Barrier::new(2);
        let first = std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                limiter.cleanup_cidr_shard(index, 1);
            });
            start.wait();
            limiter.acquire_lease("alice", ip).unwrap()
        });
        let second = limiter.acquire_lease("bob", peer).unwrap();
        let a = first.binding.load();
        let b = second.binding.load();
        let bucket = a.cidr_bucket.as_ref().unwrap();
        assert!(Arc::ptr_eq(bucket, b.cidr_bucket.as_ref().unwrap()));
        assert_eq!(bucket.active_leases.load(Ordering::Relaxed), 2);
    }
    limiter.cleanup_cidr_shard(index, 1);
    assert_eq!(bucket_count(&limiter), 0);
    assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 0);
}

#[test]
fn pending_reservation_pins_the_ledger_after_policy_removal() {
    let limiter = TrafficLimiter::new();
    let network: IpNetwork = "203.0.113.0/24".parse().unwrap();
    let index = limiter.cidr_buckets.shard_index(&network.to_string());
    limiter.apply_policy(
        HashMap::new(),
        HashMap::from([(CidrRateLimitKey::Network(network), rate(400_000, 0))]),
    );
    let ip = "203.0.113.1".parse().unwrap();
    let first = limiter.acquire_lease("alice", ip).unwrap();
    let original = Arc::downgrade(first.binding.load().cidr_bucket.as_ref().unwrap());
    drop(first);
    limiter.cleanup_cidr_shard(index, 1);
    assert!(original.upgrade().is_some(), "configured explicit rule");

    let next = limiter.acquire_lease("bob", ip).unwrap();
    let pending = next.try_reserve(RateDirection::Up, 100);
    let epoch = pending.cidr.as_ref().unwrap().epoch;
    limiter.apply_policy(HashMap::new(), HashMap::new());
    drop(next);
    limiter.cleanup_cidr_shard(index, epoch + 1);
    assert_eq!(bucket_count(&limiter), 1);
    assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 1);

    drop(pending);
    limiter.cleanup_cidr_shard(index, epoch + 1);
    assert_eq!(bucket_count(&limiter), 0);
    assert!(original.upgrade().is_none());
}
