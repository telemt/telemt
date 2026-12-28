use super::*;
use std::cell::Cell;
use tokio_test::task::{Spawn, spawn};

pub(super) const MIB: usize = 1024 * 1024;
pub(super) const LIMIT: usize = 64 * MIB;

tokio::task_local! {
    static SAMPLING: Cell<bool>;
}

// Suspend at the same boundary as the host reads so activation can race a sample.
pub(super) async fn memory_sample() -> Option<SystemMemorySample> {
    SAMPLING.try_with(|started| started.set(true)).ok()?;
    tokio::task::yield_now().await;
    Some(SystemMemorySample {
        total_bytes: Some(1024 * MIB as u64),
        available_bytes: 768 * MIB as u64,
        process_rss_bytes: MIB as u64,
    })
}

pub(super) fn controller(
    budget: &Arc<DirectBufferBudget>,
    generation: u64,
) -> Spawn<impl Future<Output = ()>> {
    controller_with_slots(budget, generation, Arc::new(Semaphore::new(100)))
}

pub(super) fn controller_with_slots(
    budget: &Arc<DirectBufferBudget>,
    generation: u64,
    slots: Arc<Semaphore>,
) -> Spawn<impl Future<Output = ()>> {
    spawn(run_direct_buffer_budget_controller(
        generation,
        budget.clone(),
        Arc::new(BufferPool::with_config(4096, 8)),
        Arc::new(Stats::new()),
        ProxySharedState::new_with_direct_buffer_budget(budget.clone()),
        slots,
        100,
    ))
}

fn poll_starts_sample(task: &mut Spawn<impl Future<Output = ()>>) -> bool {
    SAMPLING.sync_scope(Cell::new(false), || {
        assert!(task.poll().is_pending());
        SAMPLING.with(Cell::get)
    })
}

pub(super) fn tick(task: &mut Spawn<impl Future<Output = ()>>) {
    assert!(poll_starts_sample(task));
    assert!(!poll_starts_sample(task));
}

fn deny_promotion(budget: &Arc<DirectBufferBudget>) {
    let mut lease = budget.try_reserve(DIRECT_BUFFER_UNIT_BYTES, false).unwrap();
    assert!(!lease.try_grow_to(LIMIT + DIRECT_BUFFER_UNIT_BYTES));
}

#[tokio::test(start_paused = true)]
async fn two_handovers_after_recovery_match_uninterrupted_control() {
    let control = DirectBufferBudget::new(LIMIT);
    let reloaded = DirectBufferBudget::new(LIMIT);
    let mut control_rx = control.subscribe_pressure();
    let mut reload_rx = reloaded.subscribe_pressure();
    let mut uninterrupted = controller(&control, 1);
    let mut active = controller(&reloaded, 1);
    for budget in [&control, &reloaded] {
        budget.activate_controller(1);
        deny_promotion(budget);
        budget.increment_minimum_fallback();
        budget.increment_admission_rejected();
    }

    tick(&mut uninterrupted);
    tick(&mut active);
    assert_eq!(control.target_bytes(), 48 * MIB);
    assert_eq!(reloaded.target_bytes(), control.target_bytes());
    assert_eq!(*control_rx.borrow_and_update(), 1);
    assert_eq!(*reload_rx.borrow_and_update(), 1);
    for _ in 0..120 {
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut uninterrupted);
        tick(&mut active);
        assert_eq!(reloaded.target_bytes(), control.target_bytes());
    }
    assert_eq!(control.target_bytes(), LIMIT);

    assert!(!reload_rx.has_changed().unwrap());
    for generation in 2..=3 {
        let mut candidate = controller(&reloaded, generation);
        assert!(!poll_starts_sample(&mut candidate));
        reloaded.activate_controller(generation);
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut uninterrupted);
        tick(&mut candidate);
        assert!(!poll_starts_sample(&mut active));
        active = candidate;
        assert_eq!(control.target_bytes(), LIMIT);
        assert!(!control_rx.has_changed().unwrap());
        assert_eq!(reloaded.target_bytes(), control.target_bytes());
        assert!(!reload_rx.has_changed().unwrap());
    }
    let snapshot = reloaded.snapshot();
    assert_eq!(snapshot.promotion_denied_total, 1);
    assert_eq!(snapshot.minimum_fallback_total, 1);
    assert_eq!(snapshot.admission_rejected_total, 1);
}

#[tokio::test(start_paused = true)]
async fn prepared_candidate_inherits_the_last_completed_recovery_sample() {
    let budget = DirectBufferBudget::new(LIMIT);
    let mut old = controller(&budget, 1);
    let mut next = controller(&budget, 2);
    budget.activate_controller(1);
    assert!(!poll_starts_sample(&mut next));
    deny_promotion(&budget);
    tick(&mut old);
    for _ in 1..HEALTHY_RECOVERY_SAMPLES {
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut old);
    }
    assert_eq!(budget.target_bytes(), 48 * MIB);
    budget.activate_controller(2);
    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut next);
    assert_eq!(budget.target_bytes(), 52 * MIB);
    assert_eq!(*budget.subscribe_pressure().borrow(), 1);
}

#[tokio::test(start_paused = true)]
async fn stale_sample_cannot_consume_a_denial_or_publish_pressure() {
    let budget = DirectBufferBudget::new(LIMIT);
    let mut rx = budget.subscribe_pressure();
    let mut old = controller(&budget, 1);
    let mut next = controller(&budget, 2);
    budget.activate_controller(1);
    assert!(poll_starts_sample(&mut old));
    assert!(!poll_starts_sample(&mut next));
    deny_promotion(&budget);
    budget.activate_controller(2);
    assert!(!poll_starts_sample(&mut old));
    assert_eq!(budget.snapshot().process_rss_bytes, 0);
    assert_eq!(budget.target_bytes(), LIMIT);
    assert!(!rx.has_changed().unwrap());

    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut next);
    assert_eq!(budget.target_bytes(), 48 * MIB);
    assert_eq!(*rx.borrow_and_update(), 1);
    tokio::time::advance(CONTROL_INTERVAL).await;
    tick(&mut next);
    assert_eq!(budget.target_bytes(), 48 * MIB);
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test(start_paused = true)]
async fn each_counter_can_signal_fresh_pressure_during_the_first_active_sample() {
    let signals: [fn(&Arc<DirectBufferBudget>); 3] = [
        deny_promotion,
        |budget| budget.increment_minimum_fallback(),
        |budget| budget.increment_admission_rejected(),
    ];
    for signal in signals {
        let budget = DirectBufferBudget::new(LIMIT);
        let mut rx = budget.subscribe_pressure();
        let mut old = controller(&budget, 1);
        let mut next = controller(&budget, 2);
        budget.activate_controller(1);
        signal(&budget);
        tick(&mut old);
        assert_eq!(budget.target_bytes(), 48 * MIB);
        assert_eq!(*rx.borrow_and_update(), 1);

        assert!(!poll_starts_sample(&mut next));
        budget.activate_controller(2);
        tokio::time::advance(CONTROL_INTERVAL).await;
        assert!(poll_starts_sample(&mut next));
        signal(&budget);
        assert!(!poll_starts_sample(&mut next));
        assert_eq!(budget.target_bytes(), 36 * MIB);
        assert_eq!(*rx.borrow_and_update(), 2);

        budget.activate_controller(3);
        tokio::time::advance(CONTROL_INTERVAL).await;
        tick(&mut controller(&budget, 3));
        assert_eq!(budget.target_bytes(), 36 * MIB);
        assert!(!rx.has_changed().unwrap());
    }
}
