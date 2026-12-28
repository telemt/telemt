use super::*;
use std::io::Write;

const EPOCHS: u64 = 4_000;
const PAYLOAD: [u8; 8] = [1; 8];
const REQUEST: u64 = PAYLOAD.len() as u64;

fn publish(limiter: &TrafficLimiter, user: Option<RateLimitBps>, cidr: Option<RateLimitBps>) {
    let network = CidrRateLimitKey::Network("203.0.113.0/24".parse().unwrap());
    limiter.apply_policy(
        user.map(|limit| ("alice".into(), limit))
            .into_iter()
            .collect(),
        cidr.map(|limit| (network, limit)).into_iter().collect(),
    );
}

fn write(reservation: TrafficReservation, mut sink: &mut [u8]) -> u64 {
    let granted = reservation.result().granted as usize;
    let written = sink.write(&PAYLOAD[..granted]).unwrap() as u64;
    reservation.settle_written(written);
    written
}

fn offer_epoch(lease: &TrafficLease, direction: RateDirection, step: u64) -> (u64, u64, u64) {
    let mut sink = [0; PAYLOAD.len()];
    let first = lease.try_reserve(direction, REQUEST);
    let grant = first.result().granted;
    // Cancel, accept half, then accept two full writes.
    let written = match step % 4 {
        0 => {
            drop(first);
            0
        }
        1 => write(first, &mut sink[..grant as usize / 2]),
        _ => write(first, &mut sink),
    };
    let retry = lease.try_reserve(direction, REQUEST - written);
    let reissued = retry.result().granted;
    assert_eq!(reissued, grant - written);
    write(retry, &mut sink[written as usize..]);
    let received = sink.iter().filter(|&&byte| byte != 0).count() as u64;
    (grant + reissued, grant - written, received)
}

#[test]
fn saturated_lease_preserves_whole_byte_credits_across_refunds_and_rebinds() {
    assert_eq!(FAIR_EPOCH_MS, 20);
    for (user, cidr) in [(true, false), (false, true), (true, true)] {
        let limiter = TrafficLimiter::new();
        let lease = limiter
            .acquire_lease("alice", "203.0.113.7".parse().unwrap())
            .unwrap();
        let mut epoch = 0;
        for direction in [RateDirection::Up, RateDirection::Down] {
            // Configured bit/s, bytes available per epoch, excess or shortfall
            // against the unrounded request over 80 seconds of simulated time.
            for (bps, credit, delta) in [
                (0, REQUEST, 0),
                (1, 1, 3_990),
                (399, 1, 10),
                (400, 1, 0),
                (401, 1, -10),
                (799, 1, -3_990),
                (800, 2, 0),
            ] {
                let limits = match direction {
                    RateDirection::Up => rate(bps, 800),
                    RateDirection::Down => rate(800, bps),
                };
                publish(&limiter, user.then_some(limits), cidr.then_some(limits));
                let mut issued = 0;
                let mut returned = 0;
                let mut delivered = 0;
                for step in 0..EPOCHS {
                    epoch += 1;
                    let (granted, unused, received) =
                        EPOCH.sync_scope(epoch, || offer_epoch(&lease, direction, step));
                    assert_eq!(
                        received, credit,
                        "{bps} bit/s, {direction:?}, epoch {epoch}"
                    );
                    issued += granted;
                    returned += unused;
                    delivered += received;
                }
                let requested = if bps == 0 {
                    REQUEST * EPOCHS
                } else {
                    bps * EPOCHS * FAIR_EPOCH_MS / 8_000
                };
                println!(
                    "user={user} cidr={cidr} {direction:?} bps={bps} requested={requested} \
                     issued={issued} unused={returned} delivered={delivered}"
                );
                assert_eq!(issued - returned, delivered);
                assert_eq!(delivered as i64 - requested as i64, delta);
            }
        }
    }
}

#[test]
fn rebind_preserves_spent_credit_and_late_refunds_cannot_refill_a_new_epoch() {
    let limiter = TrafficLimiter::new();
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();
    let set = |user, cidr| publish(&limiter, Some(rate(user, 800)), Some(rate(cidr, 800)));
    let consume = || lease.try_consume(RateDirection::Up, REQUEST);
    EPOCH.sync_scope(1, || {
        set(400, 400);
        let pending = lease.try_reserve(RateDirection::Up, REQUEST);
        assert_eq!(pending.result().granted, 1);
        set(800, 800);
        assert_eq!(consume().granted, 1);
        drop(pending);
        assert_eq!(consume().granted, 1);
        set(1, 0);
        assert!(consume().blocked_user);
        set(0, 1);
        assert!(consume().blocked_cidr);
        set(0, 0);
        assert_eq!(consume().granted, REQUEST);
        assert_eq!(lease.try_consume(RateDirection::Down, REQUEST).granted, 2);
    });

    set(800, 1);
    let pending = EPOCH.sync_scope(2, || lease.try_reserve(RateDirection::Up, REQUEST));
    assert_eq!(pending.result().granted, 1);
    EPOCH.sync_scope(10, || {
        assert_eq!(consume().granted, 1);
        drop(pending);
        assert!(consume().blocked_cidr);
        set(800, 0);
        assert_eq!(consume().granted, 1);
        assert!(consume().blocked_user);
    });
}

#[test]
fn one_byte_cidr_credit_is_shared_across_users() {
    let limiter = TrafficLimiter::new();
    publish(&limiter, None, Some(rate(1, 0)));
    let leases = ["alice", "bob"].map(|user| {
        limiter
            .acquire_lease(user, "203.0.113.7".parse().unwrap())
            .unwrap()
    });
    let mut delivered = [0; 2];
    for epoch in 1..=EPOCHS {
        EPOCH.sync_scope(epoch, || {
            // Alternate who requests first. The bucket does not schedule callers.
            let first = (epoch % 2) as usize;
            let result = leases[first].try_consume(RateDirection::Up, REQUEST);
            assert_eq!(result.granted, 1);
            delivered[first] += result.granted;
            let peer = leases[1 - first].try_consume(RateDirection::Up, REQUEST);
            assert_eq!(peer.granted, 0);
            assert!(peer.blocked_cidr);
        });
    }
    assert_eq!(delivered, [EPOCHS / 2; 2]);
}
