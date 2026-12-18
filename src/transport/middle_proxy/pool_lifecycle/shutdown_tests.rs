use super::super::MeResponse;
use super::super::admission_test_support::unregistered_writer;
use super::super::codec::{WriterCommand, build_control_payload};
use super::super::pool::WriterContour;
use super::super::pool_writer_security_tests::make_pool;
use super::super::registry::ConnMeta;
use super::*;
use crate::protocol::constants::{RPC_CLOSE_CONN_U32, RPC_PING_U32};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout};

const TEARDOWN: Duration = Duration::from_millis(10);

struct Writer {
    commands: mpsc::Receiver<WriterCommand>,
    cancelled: oneshot::Receiver<Instant>,
}

async fn publish(pool: &Arc<MePool>, id: u64, full: bool) -> Writer {
    let (writer, commands) = unregistered_writer(
        pool,
        id,
        2,
        "127.0.0.1:443".parse().unwrap(),
        pool.current_generation(),
        WriterContour::Active,
    );
    if full {
        for n in 0..commands.max_capacity() {
            let ping = build_control_payload(RPC_PING_U32, n as u64);
            writer
                .tx
                .try_send(WriterCommand::ControlAndFlush(ping))
                .unwrap();
        }
    }
    let cancel = writer.cancel.clone();
    let tx = writer.tx.clone();
    let budget = writer.byte_budget.clone();
    let registration = pool.lifecycle.try_register().unwrap();
    // A real cleanup worker must still be running when the writer drops a
    // service lease. Like the keepalive route, it has no client binding.
    let (lease, _rx) = pool.register_connection().await.unwrap();
    let (observed, cancelled) = oneshot::channel();
    let weak = Arc::downgrade(pool);
    let task = async move {
        cancel.cancelled().await;
        let _ = observed.send(Instant::now());
        sleep(TEARDOWN).await;
        drop(lease);
        weak.upgrade()
            .unwrap()
            .remove_writer_and_close_clients(id)
            .await;
    };
    pool.publish_prepared_writer(writer, tx, budget, registration, task)
        .await;
    Writer {
        commands,
        cancelled,
    }
}

fn client_meta() -> ConnMeta {
    ConnMeta {
        target_dc: 2,
        client_addr: "127.0.0.1:11000".parse().unwrap(),
        our_addr: "127.0.0.1:443".parse().unwrap(),
        proto_flags: 0,
    }
}

async fn bind(pool: &MePool, writer: u64) -> (u64, mpsc::Receiver<MeResponse>) {
    let (cid, rx) = pool.registry.register().await;
    assert!(pool.registry.bind_writer(cid, writer, client_meta()).await);
    (cid, rx)
}

fn expect_command(commands: &mut mpsc::Receiver<WriterCommand>, tag: u32, id: u64) {
    assert!(
        matches!(commands.try_recv(), Ok(WriterCommand::ControlAndFlush(bytes))
        if bytes == build_control_payload(tag, id))
    );
}

fn assert_joined(pool: &MePool) {
    for tracker in [
        &pool.lifecycle.producer_tasks,
        &pool.lifecycle.writer_tasks,
        &pool.lifecycle.cleanup_tasks,
    ] {
        assert!(tracker.is_closed() && tracker.is_empty());
    }
    assert_eq!(pool.connection_count(), 0);
    assert!(pool.writers.snapshot().is_empty());
}

#[tokio::test(start_paused = true)]
async fn full_writer_cannot_spend_the_join_deadline_on_client_closes() {
    let pool = make_pool().await;
    let mut full = publish(&pool, 1, true).await;
    let mut ready = publish(&pool, 2, false).await;
    let mut clients = Vec::new();
    let mut writable = Vec::new();
    for _ in 0..ready.commands.max_capacity() {
        for _ in 0..16 {
            clients.push(bind(&pool, 1).await.1);
        }
        let (cid, rx) = bind(&pool, 2).await;
        writable.push(cid);
        clients.push(rx);
    }
    // Preserve the registry snapshot's order within each writer. The binding
    // map does not promise that this is registration order.
    let snapshot = pool.registry.active_conn_ids().await;
    assert_eq!(snapshot.len(), 136);
    assert_eq!(writable.len(), 8);
    let start = Instant::now();
    let completed = pool.shutdown_until(Duration::from_secs(5)).await;
    assert!(
        completed,
        "shutdown exhausted its budget after {:?}",
        start.elapsed()
    );
    assert_joined(&pool);
    for writer in [&mut full, &mut ready] {
        let cancelled = writer.cancelled.try_recv().unwrap();
        assert!(cancelled.duration_since(start) <= Duration::from_millis(50));
        assert!(cancelled.elapsed() >= TEARDOWN);
    }
    // The full writer must have kept only its original commands. Count
    // admissions independently from the number of unregistered routes.
    assert_eq!(snapshot.len() - ready.commands.len(), 128);
    for n in 0..full.commands.max_capacity() {
        expect_command(&mut full.commands, RPC_PING_U32, n as u64);
    }
    for id in snapshot.iter().filter(|id| writable.contains(id)) {
        expect_command(&mut ready.commands, RPC_CLOSE_CONN_U32, *id);
    }
    assert!(full.commands.is_empty() && ready.commands.is_empty());
    assert!(clients.iter().all(mpsc::Receiver::is_closed));
    assert!(pool.registry.active_conn_ids().await.is_empty());
    assert_eq!(pool.registry.unregister_calls.load(Ordering::Relaxed), 138);
}

#[tokio::test(start_paused = true)]
async fn held_trackers_still_time_out_after_prompt_cancellation() {
    for hold_writer in [true, false] {
        let pool = make_pool().await;
        let mut writer = publish(&pool, 1, true).await;
        let (_, rx) = bind(&pool, 1).await;
        let tracker = if hold_writer {
            &pool.lifecycle.writer_tasks
        } else {
            &pool.lifecycle.cleanup_tasks
        };
        let held = tracker.token();
        let budget = Duration::from_millis(40);
        let start = Instant::now();
        assert!(!pool.shutdown_until(budget).await);
        assert_eq!(start.elapsed(), budget);
        assert!(writer.cancelled.try_recv().unwrap().duration_since(start) < budget);
        assert!(rx.is_closed());
        assert!(!tracker.is_empty());
        drop(held);
        timeout(Duration::from_secs(1), async {
            pool.lifecycle.writer_tasks.wait().await;
            pool.lifecycle.cleanup_tasks.wait().await;
        })
        .await
        .unwrap();
        assert_joined(&pool);
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_snapshot_uses_only_half_the_time_left_after_producers() {
    let pool = make_pool().await;
    let writer = publish(&pool, 1, false).await;
    let producer = pool.lifecycle.producer_tasks.token();
    let binding = pool.registry.prepare_writer_registration().await;
    let start = Instant::now();
    let (completed, cancelled) = tokio::join!(
        pool.shutdown_until(Duration::from_millis(200)),
        async move {
            sleep(Duration::from_millis(60)).await;
            drop(producer);
            // Hold the snapshot lock until cancellation, then let writer
            // teardown and the queued lease cleanup acquire it.
            let cancelled = timeout(Duration::from_secs(1), writer.cancelled)
                .await
                .unwrap()
                .unwrap();
            drop(binding);
            cancelled
        }
    );
    assert!(!completed, "a timed-out sweep must not report success");
    assert_eq!(cancelled.duration_since(start), Duration::from_millis(130));
    assert!(start.elapsed() < Duration::from_millis(200));
    assert_joined(&pool);
    assert_eq!(pool.registry.unregister_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn single_close_still_waits_for_a_transiently_full_queue() {
    let pool = make_pool().await;
    let mut writer = publish(&pool, 1, true).await;
    let (id, rx) = bind(&pool, 1).await;
    let (result, ()) = tokio::join!(pool.send_close_conn(id), async {
        sleep(Duration::from_millis(10)).await;
        assert!(!rx.is_closed());
        expect_command(&mut writer.commands, RPC_PING_U32, 0);
    });
    result.unwrap();
    assert!(rx.is_closed());
    for n in 1..writer.commands.max_capacity() {
        expect_command(&mut writer.commands, RPC_PING_U32, n as u64);
    }
    expect_command(&mut writer.commands, RPC_CLOSE_CONN_U32, id);
    assert!(pool.shutdown_until(Duration::from_secs(1)).await);
    assert_joined(&pool);
}

#[tokio::test]
async fn shutdown_reports_one_summary_for_mixed_outcomes() {
    // Isolate the debug subscriber from parallel tests that replace log filters.
    const CHILD: &str = "TELEMT_TEST_ME_CLOSE_SUMMARY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transport::middle_proxy::pool_lifecycle::shutdown_tests::shutdown_reports_one_summary_for_mixed_outcomes",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let logs = String::from_utf8(output.stdout).unwrap();
        let mut events = logs
            .lines()
            .filter(|line| line.contains("ME shutdown close commands"));
        let summary = events.next().unwrap();
        assert!(events.next().is_none(), "{logs}");
        for field in [
            "attempted=4",
            "enqueued=1",
            "skipped=3",
            "full=1",
            "closed=1",
            "missing=1",
            "unvisited=0",
        ] {
            assert!(
                summary.split_whitespace().any(|value| value == field),
                "{summary}"
            );
        }
        return;
    }

    tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .init();
    let pool = make_pool().await;
    let (tx, commands) = mpsc::channel(1);
    pool.registry
        .register_writer(1, tx, pool.new_writer_byte_budget())
        .await;
    let (tx, closed) = mpsc::channel(1);
    drop(closed);
    pool.registry
        .register_writer(2, tx, pool.new_writer_byte_budget())
        .await;
    let (_, first) = bind(&pool, 1).await;
    let (_, second) = bind(&pool, 1).await;
    let (_, third) = bind(&pool, 2).await;
    // Drop a route before the worker can remove its binding from the snapshot.
    let (lease, _) = pool.registry.register_leased().await.unwrap();
    assert!(
        pool.registry
            .bind_writer(lease.conn_id(), 1, client_meta())
            .await
    );
    drop(lease);
    assert_eq!(pool.shutdown_send_close_conn_all().await, 4);
    assert_eq!(commands.len(), 1);
    assert!(first.is_closed() && second.is_closed() && third.is_closed());
    assert!(pool.registry.active_conn_ids().await.is_empty());
}
