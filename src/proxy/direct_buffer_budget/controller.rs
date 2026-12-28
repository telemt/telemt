use std::sync::Arc;

use tokio::sync::Semaphore;

use super::*;
use crate::proxy::shared_state::ProxySharedState;
use crate::stats::Stats;
use crate::stream::BufferPool;

/// Resolves the startup hard ceiling from config, cgroup, and host memory.
pub(crate) async fn resolve_direct_buffer_hard_limit(configured: usize) -> usize {
    if configured != 0 {
        return align_down(configured);
    }
    automatic_hard_limit(read_system_memory_sample().await)
}

/// Runs the control-plane loop for Direct budget and shared pool pressure.
pub(crate) async fn run_direct_buffer_budget_controller(
    source_generation: u64,
    budget: Arc<DirectBufferBudget>,
    buffer_pool: Arc<BufferPool>,
    stats: Arc<Stats>,
    shared: Arc<ProxySharedState>,
    connection_slots: Arc<Semaphore>,
    max_connections: u32,
) {
    let mut interval = tokio::time::interval(CONTROL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let pool_trim_low = buffer_pool
        .max_buffers()
        .min(BUFFER_POOL_TRIM_LOW_WATERMARK);
    let pool_trim_high = buffer_pool
        .max_buffers()
        .min(BUFFER_POOL_TRIM_HIGH_WATERMARK);
    let mut pool_trim_armed = true;

    loop {
        interval.tick().await;
        if budget.active_controller_generation.load(Ordering::Acquire) != source_generation {
            continue;
        }
        let sample = read_system_memory_sample().await;
        let Some(mut state) = budget.begin_controller_update(source_generation) else {
            continue;
        };
        budget.update_system_sample(sample);

        let snapshot = budget.snapshot();
        let connection_pct = connection_fill_pct(connection_slots.as_ref(), max_connections);
        let memory_available_pct = sample
            .total_bytes
            .map(|total| percentage(sample.available_bytes, total).unwrap_or(0));
        let saturated = |capacity| {
            percentage(snapshot.reserved_bytes, capacity).is_some_and(|value| value >= 90)
        };
        let target_saturated = saturated(snapshot.target_bytes);
        let target_miss = snapshot.promotion_denied_total > state.promotion_denied_total
            || snapshot.minimum_fallback_total > state.minimum_fallback_total;
        let resource_pressure = shared.conntrack_pressure_active()
            || connection_pct.is_some_and(|value| value >= 85)
            || memory_available_pct.is_some_and(|value| value <= 15)
            || snapshot.admission_rejected_total > state.admission_rejected_total;
        state.promotion_denied_total = snapshot.promotion_denied_total;
        state.minimum_fallback_total = snapshot.minimum_fallback_total;
        state.admission_rejected_total = snapshot.admission_rejected_total;

        if !resource_pressure && !target_saturated && !target_miss {
            pool_trim_armed = true;
        } else if pool_trim_armed && buffer_pool.pooled() > pool_trim_high {
            buffer_pool.trim_to(pool_trim_low);
            pool_trim_armed = false;
        }

        let pool_snapshot = buffer_pool.stats();
        stats.set_buffer_pool_gauges(
            pool_snapshot.pooled,
            pool_snapshot.allocated,
            pool_snapshot.allocated.saturating_sub(pool_snapshot.pooled),
        );
        stats.set_buffer_pool_replaced_nonstandard_total(pool_snapshot.replaced_nonstandard);

        let headroom_target = if sample.total_bytes.is_none() {
            snapshot.hard_limit_bytes
        } else {
            snapshot
                .reserved_bytes
                .saturating_add(sample.available_bytes / 4)
                .min(snapshot.hard_limit_bytes)
        };

        // A reduced target can itself cause both high utilization and repeated
        // misses. Only independent pressure should compound the reduction.
        let backoff = resource_pressure || (target_miss && !target_saturated);
        if backoff || saturated(snapshot.hard_limit_bytes) {
            state.healthy_streak = 0;
            let basis = if backoff {
                snapshot.target_bytes
            } else {
                // Fixed reservations should impose a fixed cap until they drain.
                snapshot.hard_limit_bytes
            };
            let reduced = (basis.saturating_mul(3) / 4).min(headroom_target);
            if reduced < snapshot.target_bytes {
                budget.set_target_bytes(reduced);
            }
            continue;
        }

        let healthy = memory_available_pct.is_none_or(|value| value >= 30)
            && connection_pct.is_none_or(|value| value <= 70);
        if !healthy {
            state.healthy_streak = 0;
            if headroom_target < snapshot.target_bytes {
                budget.set_target_bytes(headroom_target);
            }
            continue;
        }

        state.healthy_streak = state.healthy_streak.saturating_add(1);
        if state.healthy_streak >= HEALTHY_RECOVERY_SAMPLES {
            state.healthy_streak = 0;
            let increment = (snapshot.target_bytes / 16).max(4 * 1024 * 1024);
            budget.set_target_bytes(
                snapshot
                    .target_bytes
                    .saturating_add(increment)
                    .min(headroom_target),
            );
        }
    }
}

pub(super) fn connection_fill_pct(
    connection_slots: &Semaphore,
    max_connections: u32,
) -> Option<u8> {
    if max_connections == 0 {
        return None;
    }
    let max_connections = max_connections as usize;
    let active =
        max_connections.saturating_sub(connection_slots.available_permits().min(max_connections));
    Some((active.saturating_mul(100) / max_connections).min(100) as u8)
}

fn percentage(value: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    Some(((value.saturating_mul(100)) / total).min(100) as u8)
}

async fn read_system_memory_sample() -> SystemMemorySample {
    #[cfg(test)]
    if let Some(sample) = handover::memory_sample().await {
        return sample;
    }

    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(|| linux::read_sample(std::path::Path::new("/")))
            .await
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        SystemMemorySample::default()
    }
}

fn automatic_hard_limit(sample: SystemMemorySample) -> usize {
    let Some(total) = sample.total_bytes else {
        return AUTO_HARD_FALLBACK_BYTES;
    };
    let derived = (total / 4)
        .clamp(AUTO_HARD_MIN_BYTES as u64, AUTO_HARD_MAX_BYTES as u64)
        .min(total);
    align_down(derived as usize).max(DIRECT_BUFFER_UNIT_BYTES)
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(test)]
mod handover;
#[cfg(test)]
mod recovery;
