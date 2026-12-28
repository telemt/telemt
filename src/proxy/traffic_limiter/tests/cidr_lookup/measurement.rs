use super::*;
use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};

const USER: &str = "alice";
const BATCH: usize = 256;
const ROUNDS: usize = 16;

// Run just this test with one test thread. The counter sees the entire process.
#[cfg(feature = "measure_allocations")]
#[global_allocator]
static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

#[cfg(feature = "measure_allocations")]
type Reading = stats_alloc::Stats;
#[cfg(not(feature = "measure_allocations"))]
type Reading = u64;

fn sample<T>(readings: &mut Vec<Reading>, operation: impl FnOnce() -> T) -> T {
    #[cfg(feature = "measure_allocations")]
    let start = stats_alloc::Region::new(ALLOCATOR);
    #[cfg(not(feature = "measure_allocations"))]
    let start = std::time::Instant::now();

    let result = black_box(operation());

    #[cfg(feature = "measure_allocations")]
    let reading = start.change();
    #[cfg(not(feature = "measure_allocations"))]
    let reading = start.elapsed().as_nanos() as u64;
    readings.push(reading);
    result
}

#[cfg(not(feature = "measure_allocations"))]
fn report(case: &str, operation: &str, samples: &mut [Reading]) {
    samples.sort_unstable();
    let n = samples.len();
    let mean = samples.iter().sum::<u64>() as f64 / n as f64;
    let percentile = |p: usize| samples[(n * p).div_ceil(100) - 1];
    println!(
        "{case} {operation} n={n} mean_ns={mean:.1} p50={} p95={} p99={} ops_s={:.0}",
        percentile(50),
        percentile(95),
        percentile(99),
        1e9 / mean,
    );
}

#[cfg(feature = "measure_allocations")]
fn report(case: &str, operation: &str, samples: &mut [Reading]) {
    let n = samples.len();
    let avg = |get: fn(&Reading) -> usize| samples.iter().map(get).sum::<usize>() as f64 / n as f64;
    println!(
        "{case} {operation} n={n} alloc={:.3} realloc={:.3} bytes={:.3}",
        avg(|s| s.allocations),
        avg(|s| s.reallocations),
        avg(|s| s.bytes_allocated),
    );
}

#[derive(Clone, Copy, Debug)]
enum Match {
    Early,
    Late,
    Miss,
    Auto,
}

fn rules(ip: IpAddr, count: usize, hit: Match) -> HashMap<CidrRateLimitKey, RateLimitBps> {
    let prefix = if ip.is_ipv4() { 24 } else { 64 };
    let limit = rate(100_000_000_000, 0);
    let mut rules = HashMap::new();
    let explicit = matches!(hit, Match::Early | Match::Late);
    for i in 0..count - usize::from(explicit) {
        let addr = match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, i as u8, 0)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, i as u16, 0, 0, 0, 0)),
        };
        rules.insert(Network(IpNetwork::new(addr, prefix).unwrap()), limit);
    }
    // The unique longer or shorter prefix fixes the target's position even
    // though the input map randomizes iteration among equal-length prefixes.
    match hit {
        Match::Early | Match::Late => {
            let len = if matches!(hit, Match::Early) {
                prefix + 1
            } else {
                prefix - 1
            };
            let base = IpNetwork::new(ip, len).unwrap().network();
            rules.insert(Network(IpNetwork::new(base, len).unwrap()), limit);
        }
        Match::Auto => {
            rules.insert(
                if ip.is_ipv4() {
                    AutoV4(prefix)
                } else {
                    AutoV6(prefix)
                },
                limit,
            );
        }
        Match::Miss => {}
    }
    rules
}

fn check_match(policy: &PolicySnapshot, ip: IpAddr, count: usize, hit: Match) -> Option<String> {
    let sorted = if ip.is_ipv4() {
        &policy.cidr_rules_v4
    } else {
        &policy.cidr_rules_v6
    };
    assert_eq!(sorted.len(), count);
    match (hit, policy.match_cidr(ip)) {
        (Match::Early | Match::Late, Some(CidrPolicyMatch::Explicit(rule))) => {
            let index = if matches!(hit, Match::Early) {
                0
            } else {
                count - 1
            };
            assert!(std::ptr::eq(rule, &sorted[index]));
            Some(rule.key.clone())
        }
        (Match::Auto, Some(CidrPolicyMatch::Auto { key, .. })) => Some(key),
        (Match::Miss, None) => None,
        _ => panic!("unexpected {hit:?} fixture for {ip}"),
    }
}

fn measure(ip: IpAddr, count: usize, hit: Match) {
    let family = if ip.is_ipv4() { 4 } else { 6 };
    let case = format!("cidr v{family} {count} {hit:?}");
    let rules = rules(ip, count, hit);
    let limiter = TrafficLimiter::new();
    let publish = || limiter.apply_policy(HashMap::new(), rules.clone());
    let acquire = || limiter.acquire_lease(USER, ip).unwrap();
    publish();
    let key = check_match(&limiter.policy.load(), ip, count, hit);

    // Recreate only the bucket. Removing the idle fixture and destroying
    // its user registry are outside the measured acquisition.
    if let Some(key) = &key {
        let mut cold = Vec::with_capacity(2 * BATCH);
        for _ in 0..2 * BATCH {
            drop(sample(&mut cold, acquire));
            assert!(
                limiter
                    .cidr_buckets
                    .remove_if(key, |bucket| bucket.can_reclaim(1))
            );
        }
        report(&case, "cold", &mut cold[BATCH..]);
    }

    let leases: Vec<_> = (0..BATCH).map(|_| acquire()).collect();
    let samples = || Vec::with_capacity((ROUNDS + 1) * BATCH);
    let mut lookup = samples();
    let mut new = samples();
    let mut rebind = samples();
    let mut steady = samples();
    for _ in 0..=ROUNDS {
        // One real revision for the whole batch. Time only the work each
        // live lease does on its first and second byte after publication.
        publish();
        let policy = limiter.policy.load_full();
        for lease in &leases {
            let consume = || lease.try_consume(RateDirection::Up, 1);
            assert_ne!(lease.binding.load().revision, policy.revision);
            assert_eq!(sample(&mut rebind, consume).granted, 1);
            assert_eq!(lease.binding.load().revision, policy.revision);
            assert_eq!(sample(&mut steady, consume).granted, 1);
            drop(sample(&mut new, acquire));
            let matched = sample(&mut lookup, || policy.match_cidr(black_box(ip)));
            assert_eq!(matched.is_some(), key.is_some());
        }
    }
    for (name, mut samples) in [
        ("lookup", lookup),
        ("new", new),
        ("rebind", rebind),
        ("steady", steady),
    ] {
        report(&case, name, &mut samples[BATCH..]);
    }
    drop(leases);
    assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 0);
}

#[test]
#[ignore = "manual release measurement, run alone with --nocapture --test-threads=1"]
fn cidr_lease_churn() {
    for ip in ["192.0.2.7", "2001:db8::7"] {
        let ip = ip.parse().unwrap();
        for count in [0, 16, 16_384] {
            if count > 0 {
                measure(ip, count, Match::Early);
                measure(ip, count, Match::Late);
            }
            measure(ip, count, Match::Miss);
            measure(ip, count, Match::Auto);
        }
    }
}
