//! Network-free writer saturation measurements. Run the ignored tests with
//! a fixed CPU affinity and --test-threads=1 to vary detected parallelism.

use super::super::admission_test_support::unregistered_writer;
use super::super::me_health_monitor;
use super::super::pool_writer_security_tests::make_pool_with_decision;
use super::*;
use crate::network::probe::NetworkDecision;
use tokio::time::{Instant as Clock, sleep, timeout};

const OPEN: Duration = Duration::from_millis(10);
const PACE: Duration = Duration::from_millis(1000);
const DC: i32 = 2;

mod admission;
mod demand;

/// Substitute only the transport. The opening token is held across the
/// simulated dial and handed to the real publication or replacement path.
pub(super) async fn prepare(
    pool: &Arc<MePool>,
    addr: SocketAddr,
    generation: u64,
    contour: WriterContour,
    dc: i32,
    intent: WriterOpenIntent,
    reservation: WriterOpenReservation,
) -> PreparedWriter<'_> {
    sleep(OPEN).await;
    let id = pool.next_writer_id.fetch_add(1, Ordering::Relaxed);
    let (mut writer, _) = unregistered_writer(pool, id, dc, addr, generation, contour);
    let (tx, mut rx) = mpsc::channel(pool.writer_lifecycle.writer_cmd_channel_capacity);
    writer.tx = tx.clone();
    let cancel = writer.cancel.clone();
    let gate = pool.floor_test_reader_gate.clone().unwrap();
    let weak = Arc::downgrade(pool);
    let transport = async move {
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = async {
                gate.cancelled().await;
                while let Some(command) = rx.recv().await {
                    if matches!(command, WriterCommand::Close) {
                        break;
                    }
                }
            } => {}
        }
        if let Some(pool) = weak.upgrade() {
            pool.remove_writer_and_close_clients(id).await;
        }
    };
    PreparedWriter {
        tx,
        byte_budget: writer.byte_budget.clone(),
        writer,
        task_registration: pool.lifecycle.try_register().unwrap(),
        writer_task: WriterTransport::new(Box::pin(transport), reservation),
        intent,
    }
}

fn endpoint() -> SocketAddr {
    "127.0.0.1:2000".parse().unwrap()
}

async fn fixture(dcs: i32, endpoints: u16, dual: bool, cores: u32) -> Arc<MePool> {
    let mut pool = make_pool_with_decision(NetworkDecision {
        ipv4_me: true,
        ipv6_me: dual,
        effective_prefer: 4,
        effective_multipath: dual,
        ..NetworkDecision::default()
    })
    .await;
    Arc::get_mut(&mut pool).unwrap().floor_test_reader_gate = Some(CancellationToken::new());
    let map = |ip| {
        (DC..DC + dcs)
            .map(|dc| {
                let start = dc as u16 * 1000;
                (
                    dc,
                    (start..start + endpoints).map(|port| (ip, port)).collect(),
                )
            })
            .collect()
    };
    pool.update_proxy_maps(
        map(endpoint().ip()),
        dual.then(|| map("::1".parse().unwrap())),
    )
    .await;
    pool.floor_runtime
        .me_adaptive_floor_cpu_cores_override
        .store(cores, Ordering::Relaxed);
    // Keep scheduled shadow rotation out of the measured recovery work.
    pool.single_endpoint_runtime
        .me_single_endpoint_shadow_rotate_every_secs
        .store(0, Ordering::Relaxed);
    pool.reinit.hardswap.store(true, Ordering::Relaxed);
    pool.reinit
        .me_hardswap_warmup_delay_min_ms
        .store(PACE.as_millis() as u64, Ordering::Relaxed);
    pool.reinit
        .me_hardswap_warmup_delay_max_ms
        .store(PACE.as_millis() as u64, Ordering::Relaxed);
    pool
}

fn global_caps(pool: &MePool, active: u32, warm: u32) {
    pool.floor_runtime
        .me_adaptive_floor_max_active_writers_global
        .store(active, Ordering::Relaxed);
    pool.floor_runtime
        .me_adaptive_floor_max_warm_writers_global
        .store(warm, Ordering::Relaxed);
}

fn reservations(pool: &MePool) -> [usize; 3] {
    [
        pool.writer_connect_active_reserved.load(Ordering::Acquire),
        pool.writer_connect_warm_reserved.load(Ordering::Acquire),
        pool.writer_replacement_open_reserved
            .load(Ordering::Acquire),
    ]
}

fn live(pool: &MePool) -> [usize; 3] {
    let mut counts = [0; 3];
    for writer in pool.writers.snapshot().iter() {
        let index = match WriterRole::from_writer(writer).contour {
            WriterContour::Active => 0,
            WriterContour::Warm => 1,
            WriterContour::Draining => 2,
        };
        counts[index] += 1;
    }
    assert_eq!(counts.iter().sum::<usize>(), pool.connection_count());
    counts
}

fn report(pool: &MePool, phase: &str) {
    let floor = &pool.floor_runtime;
    println!(
        "floor {phase} detected={} cores={} configured={}/{} effective={}/{} target={} live={:?} reserved={:?} block_counter={}",
        pool.adaptive_floor_detected_cpu_cores(),
        pool.adaptive_floor_effective_cpu_cores(),
        floor
            .me_adaptive_floor_active_cap_configured
            .load(Ordering::Acquire),
        floor
            .me_adaptive_floor_warm_cap_configured
            .load(Ordering::Acquire),
        floor
            .me_adaptive_floor_active_cap_effective
            .load(Ordering::Acquire),
        floor
            .me_adaptive_floor_warm_cap_effective
            .load(Ordering::Acquire),
        floor
            .me_adaptive_floor_target_writers_total
            .load(Ordering::Acquire),
        live(pool),
        reservations(pool),
        pool.stats.get_me_floor_cap_block_total(),
    );
}

async fn monitor(pool: &Arc<MePool>) -> tokio::task::JoinHandle<()> {
    let task = tokio::spawn(me_health_monitor(pool.clone(), pool.rng.clone(), 0));
    sleep(Duration::from_millis(1)).await;
    assert!(!task.is_finished());
    task
}

async fn finish(pool: &Arc<MePool>, monitor: tokio::task::JoinHandle<()>) {
    monitor.abort();
    assert!(monitor.await.unwrap_err().is_cancelled());
    assert!(pool.shutdown_until(Duration::from_secs(5)).await);
    assert_eq!(live(pool), [0; 3]);
    assert_eq!(reservations(pool), [0; 3]);
    assert!(pool.registry.active_conn_ids().await.is_empty());
    assert!(pool.writer_tracker_for_test().is_empty());
}
