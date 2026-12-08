use super::*;
use CidrRateLimitKey::{AutoDual, AutoV4, AutoV6, Network};

mod measurement;

#[test]
fn live_lease_follows_longest_prefix_and_explicit_rules_before_auto_templates() {
    for (client, broad, narrow, template) in [
        ("192.0.2.7", "192.0.0.0/16", "192.0.2.0/24", AutoV4(32)),
        ("2001:db8::7", "2001:db8::/32", "2001:db8::/64", AutoV6(128)),
    ] {
        let limiter = TrafficLimiter::new();
        let lease = limiter
            .acquire_lease("alice", client.parse().unwrap())
            .unwrap();
        let broad = Network(broad.parse().unwrap());
        let narrow = Network(narrow.parse().unwrap());
        let mut rules = HashMap::new();
        let check = |epoch, rules: &HashMap<_, _>, expected| {
            assert!(limiter.apply_policy_from_source(epoch, HashMap::new(), rules.clone()));
            EPOCH.sync_scope(epoch, || {
                let result = lease.try_consume(RateDirection::Up, 8);
                assert_eq!(result.granted, expected, "{client}, revision {epoch}");
                if expected < 8 {
                    assert!(lease.try_consume(RateDirection::Up, 1).blocked_cidr);
                }
            });
        };
        assert_eq!(lease.try_consume(RateDirection::Up, 8).granted, 8);
        rules.insert(AutoDual(16), rate(400, 0));
        rules.insert(template, rate(800, 0));
        check(1, &rules, 2);
        rules.insert(broad, rate(1_200, 0));
        rules.insert(narrow.clone(), rate(1_600, 0));
        check(2, &rules, 4);
        rules.remove(&narrow);
        check(3, &rules, 3);
        rules.clear();
        check(4, &rules, 8);
        assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 0);
    }
}
