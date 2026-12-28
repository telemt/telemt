use super::handover::{LIMIT, MIB, controller, controller_with_slots, tick};
use super::*;
use crate::config::defaults::{
    default_direct_relay_copy_buf_c2s_bytes, default_direct_relay_copy_buf_s2c_bytes,
};
use crate::proxy::adaptive_buffers::{AdaptiveTier, direct_copy_buffers_for_tier_with_ceilings};

const BASE: usize = DIRECT_BASE_C2S_BYTES + DIRECT_BASE_S2C_BYTES;

// Keep the total reservation independent of whether the probe can reach Tier1.
async fn replay(stages: &[(usize, usize)], retry: bool) -> Vec<DirectBufferBudgetSnapshot> {
    let budget = DirectBufferBudget::new(LIMIT);
    budget.activate_controller(1);
    let mut task = controller(&budget, 1);
    let pressure = budget.subscribe_pressure();
    let mut probe = budget.try_reserve(BASE, false).unwrap();
    let mut held = budget.try_reserve(stages[0].1 * MIB - BASE, false).unwrap();
    let tier = direct_copy_buffers_for_tier_with_ceilings(
        AdaptiveTier::Tier1,
        DIRECT_BASE_C2S_BYTES,
        DIRECT_BASE_S2C_BYTES,
        default_direct_relay_copy_buf_c2s_bytes(),
        default_direct_relay_copy_buf_s2c_bytes(),
    );
    let mut trace = Vec::new();
    let floor = budget.target_floor_bytes();
    assert_eq!(floor, (16 * MIB) as u64);
    let mut previous = None;
    println!("Tier1 retries = {retry}\nseconds,reserved_KiB,target_KiB,floor_KiB,denied");
    for &(ticks, mib) in stages {
        held.shrink_to(mib * MIB - BASE);
        for _ in 0..ticks {
            let second = trace.len();
            if retry && second > 0 && second.is_multiple_of(10) {
                if probe.try_grow_to(tier.0 + tier.1) {
                    probe.shrink_to(BASE);
                } else {
                    assert_eq!(probe.reserved_bytes(), BASE);
                }
            }
            tick(&mut task);
            let sample = budget.snapshot();
            assert_eq!(sample.hard_limit_bytes, LIMIT as u64);
            assert!((floor..=sample.hard_limit_bytes).contains(&sample.target_bytes));
            assert_eq!(sample.reserved_bytes, (mib * MIB) as u64);
            assert_eq!(held.reserved_bytes() + probe.reserved_bytes(), mib * MIB);
            let point = (
                sample.reserved_bytes,
                sample.target_bytes,
                sample.promotion_denied_total,
            );
            if previous != Some(point) {
                println!(
                    "{second},{},{},{},{}",
                    sample.reserved_bytes / 1024,
                    sample.target_bytes / 1024,
                    floor / 1024,
                    sample.promotion_denied_total
                );
                previous = Some(point);
            }
            trace.push(sample);
            tokio::time::advance(CONTROL_INTERVAL).await;
        }
    }
    drop((held, probe));
    assert_eq!(budget.snapshot().reserved_bytes, 0);
    assert_eq!(*pressure.borrow(), 1);
    trace
}

#[tokio::test(start_paused = true)]
async fn isolated_high_reservation_recovers_in_four_healthy_windows() {
    let trace = replay(&[(1, 60), (120, 32)], true).await;
    for (second, mib) in [(0, 48), (29, 48), (30, 52), (60, 56), (90, 60), (120, 64)] {
        assert_eq!(trace[second].target_bytes, (mib * MIB) as u64);
    }
    assert_eq!(trace[120].promotion_denied_total, 0);
}

#[tokio::test(start_paused = true)]
async fn sustained_reservations_release_pressure_even_with_promotion_retries() {
    let stages = [(30, 60), (60, 52), (120, 32), (360, 12)];
    let quiet = replay(&stages, false).await;
    let retries = replay(&stages, true).await;
    for (second, mib) in [
        (0, 48),
        (29, 48),
        (58, 48),
        (59, 52),
        (89, 56),
        (119, 60),
        (149, 64),
    ] {
        assert_eq!(quiet[second].target_bytes, (mib * MIB) as u64, "t={second}");
    }
    for (second, (a, b)) in quiet.iter().zip(&retries).enumerate() {
        assert_eq!(a.target_bytes, b.target_bytes, "t={second}");
    }
    assert_eq!(retries[89].promotion_denied_total, 8);
    assert_eq!(retries[90].promotion_total, 1);
    assert_eq!(retries.last().unwrap().promotion_denied_total, 8);
}

#[tokio::test(start_paused = true)]
async fn minimum_fallback_below_ninety_percent_of_the_ceiling_allows_recovery() {
    let budget = DirectBufferBudget::new(80 * MIB);
    budget.activate_controller(1);
    let mut task = controller(&budget, 1);
    let threshold = 72 * MIB;
    let mut held = budget
        .try_reserve(threshold - DIRECT_BUFFER_UNIT_BYTES, false)
        .unwrap();
    tick(&mut task);
    assert_eq!(budget.target_bytes(), 80 * MIB);
    assert!(held.try_grow_to(threshold));
    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut task);
    assert_eq!(budget.target_bytes(), 60 * MIB);

    // Sample one unit below the threshold, including a real minimum admission.
    held.shrink_to(threshold - DIRECT_BUFFER_UNIT_BYTES - BASE);
    for _ in 0..HEALTHY_RECOVERY_SAMPLES {
        tokio::time::advance(CONTROL_INTERVAL).await;
        assert!(budget.try_reserve(BASE, false).is_none());
        let _fallback = budget.try_reserve(BASE, true).unwrap();
        budget.increment_minimum_fallback();
        tick(&mut task);
    }
    assert_eq!(budget.target_bytes(), 64 * MIB);
    assert_eq!(budget.snapshot().minimum_fallback_total, 30);

    let _renewed = budget
        .try_reserve(BASE + DIRECT_BUFFER_UNIT_BYTES, true)
        .unwrap();
    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut task);
    assert_eq!(budget.target_bytes(), 60 * MIB);
    assert_eq!(*budget.subscribe_pressure().borrow(), 2);
}

#[tokio::test(start_paused = true)]
async fn hard_rejections_and_slot_pressure_can_still_reduce_the_target_to_the_floor() {
    let budget = DirectBufferBudget::new(LIMIT);
    budget.activate_controller(1);
    let slots = Arc::new(Semaphore::new(100));
    let mut task = controller_with_slots(&budget, 1, slots.clone());
    let mut held = budget.try_reserve(60 * MIB, false).unwrap();
    tick(&mut task);
    assert_eq!(budget.target_bytes(), 48 * MIB);

    let remainder = budget.try_reserve(4 * MIB, true).unwrap();
    assert!(budget.try_reserve(BASE, true).is_none());
    budget.increment_admission_rejected();
    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut task);
    assert_eq!(budget.target_bytes(), 36 * MIB);
    assert_eq!(budget.snapshot().reserved_bytes, LIMIT as u64);
    drop(remainder);

    let busy = slots.try_acquire_many(85).unwrap();
    for expected in [27 * MIB, 20 * MIB + MIB / 4, 16 * MIB, 16 * MIB] {
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut task);
        assert_eq!(budget.target_bytes(), expected);
        assert_eq!(budget.snapshot().reserved_bytes, (60 * MIB) as u64);
    }
    drop(busy);
    for _ in 0..HEALTHY_RECOVERY_SAMPLES {
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut task);
        assert_eq!(budget.target_bytes(), 16 * MIB);
    }
    held.shrink_to(32 * MIB);
    for _ in 0..HEALTHY_RECOVERY_SAMPLES {
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut task);
    }
    assert_eq!(budget.target_bytes(), 20 * MIB);
    drop(held);
    assert_eq!(budget.snapshot().reserved_bytes, 0);
}
