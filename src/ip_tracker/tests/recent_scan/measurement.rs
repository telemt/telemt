use super::*;
use crate::stats::QuotaStore;
use futures_util::FutureExt;
use std::pin::pin;

const HOT: &str = "busy-user";
const WARMUP: usize = 128;
const PAIRS: usize = 4096;

fn address(index: usize) -> IpAddr {
    test_ipv4(10, 0, (index >> 8) as u8, index as u8)
}

fn peer_name(shared: bool) -> String {
    let shard = UserIpTracker::shard_idx(HOT);
    (0..10_000)
        .map(|n| format!("peer-{n:04}"))
        .find(|name| (UserIpTracker::shard_idx(name) == shard) == shared)
        .unwrap()
}

// Keep one active address per owner. Seed the remaining recent-only addresses
// directly to avoid quadratic setup and fix cardinality across duplicate ratios.
async fn seed(tracker: &UserIpTracker, peer: &str, size: usize) {
    tracker
        .set_limit_policy(UserMaxUniqueIpsMode::Combined, 300)
        .await;
    tracker.set_user_limit(HOT, size).await;
    for (name, id) in [(HOT, 1), (peer, 2)] {
        tracker
            .check_and_add_for_incarnation(name, id, address(0))
            .await
            .unwrap();
    }
    let mut shard = tracker.shards[UserIpTracker::shard_idx(HOT)].write().await;
    let recent = shard.recent_ips.get_mut(HOT).unwrap();
    let now = Instant::now();
    recent.extend((1..size).map(|i| (address(i), now)));
    assert_eq!(recent.len(), size);
    tracker
        .recent_entry_count
        .fetch_add((size - 1) as u64, Ordering::Relaxed);
}

async fn pair(tracker: &UserIpTracker, peer: &str, ip: IpAddr, shared: bool) -> (Sample, Duration) {
    // Queue the busy owner first. Once the gate drops, Tokio reserves the
    // write permit for it. Poll the peer first to observe actual contention.
    let gate = tracker.shards[UserIpTracker::shard_idx(HOT)].write().await;
    let mut busy = pin!(SAMPLE.scope(Cell::default(), async {
        tracker
            .check_and_add_for_incarnation(HOT, 1, ip)
            .await
            .unwrap();
        SAMPLE.with(Cell::get)
    }));
    assert!(busy.as_mut().now_or_never().is_none());
    drop(gate);
    let mut other = pin!(tracker.check_and_add_for_incarnation(peer, 2, address(0)));
    let start = Instant::now();
    let first = other.as_mut().now_or_never();
    let (sample, elapsed) = match first {
        Some(result) => {
            let elapsed = start.elapsed();
            result.unwrap();
            assert!(!shared);
            (busy.await, elapsed)
        }
        None => {
            assert!(shared);
            let sample = busy.await;
            other.await.unwrap();
            (sample, start.elapsed())
        }
    };
    tracker.remove_ip_for_incarnation(HOT, 1, ip).await;
    tracker.remove_ip_for_incarnation(peer, 2, address(0)).await;
    (sample, elapsed)
}

fn percentile(sorted: &[Duration], percent: usize) -> u128 {
    sorted[(sorted.len() * percent).div_ceil(100) - 1].as_nanos()
}

async fn measure(size: usize, duplicates: usize, shared: bool) {
    let peer = peer_name(shared);
    let quotas = Arc::new(QuotaStore::default());
    quotas.activate_fresh(HOT, 1);
    quotas.activate_fresh(&peer, 2);
    let tracker = UserIpTracker::with_quota_store(&quotas);
    seed(&tracker, &peer, size).await;
    let mut holds = Vec::with_capacity(PAIRS);
    let mut peers = Vec::with_capacity(PAIRS);
    let mut examined = 0;
    let mut repeats = 0;
    let mut next = 0;
    let mut started = Instant::now();
    for i in 0..WARMUP + PAIRS {
        if i == WARMUP {
            started = Instant::now();
        }
        let duplicate = i % 2 * 50 < duplicates;
        let ip = if duplicate {
            address(0)
        } else {
            let ip = address(1 + next % (size - 1));
            next += 1;
            ip
        };
        let (sample, elapsed) = pair(&tracker, &peer, ip, shared).await;
        if i >= WARMUP {
            repeats += usize::from(duplicate);
            examined += sample.examined;
            holds.push(sample.held);
            peers.push(elapsed);
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    assert_eq!(repeats * 100, PAIRS * duplicates);
    assert_eq!(examined, PAIRS * size);
    let stats = tracker.memory_stats().await;
    assert_eq!(
        (
            stats.active_entries,
            stats.recent_entries,
            stats.cleanup_queue_len
        ),
        (2, size + 1, 0)
    );
    assert_eq!((stats.active_cap_rejects, stats.recent_cap_rejects), (0, 0));
    holds.sort_unstable();
    peers.sort_unstable();
    println!(
        "recent_scan n={size} dup_pct={duplicates} shared={shared} examined={examined} hold_p50_ns={} hold_p95_ns={} hold_p99_ns={} peer_p95_ns={} peer_p99_ns={} pairs_s={:.0}",
        percentile(&holds, 50),
        percentile(&holds, 95),
        percentile(&holds, 99),
        percentile(&peers, 95),
        percentile(&peers, 99),
        PAIRS as f64 / seconds
    );
}

#[tokio::test]
#[ignore = "manual release measurement of IP admission and same-shard delay"]
async fn recent_scan_contention() {
    // A cooperative yield must not be mistaken for a queued write.
    tokio::task::unconstrained(async {
        for size in [2, 64, 1024, 8192, 32_768] {
            for duplicates in [0, 50, 100] {
                for shared in [false, true] {
                    measure(size, duplicates, shared).await;
                }
            }
        }
    })
    .await;
}
