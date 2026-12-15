use super::*;
use crate::config::RateLimitBps;
use crate::protocol::constants::RPC_CLOSE_EXT_U32;
use crate::proxy::shared_state::ConntrackCloseReason;
use crate::proxy::user_admission::UserSessionRegistration;
use crate::transport::middle_proxy::codec::{WriterCommand, build_control_payload};
use crate::transport::middle_proxy::registry::ConnMeta;
use tokio::sync::{Semaphore, mpsc};

#[path = "relay_upload_memory.rs"]
mod memory;

const USER: &str = "completion-test";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const SLOTS: usize = 128;
const FRAME: u64 = 2048;

struct Upload {
    relay: RelayFixture,
    shared: Arc<ProxySharedState>,
    _registration: UserSessionRegistration,
    writer: mpsc::Receiver<WriterCommand>,
    writer_bytes: Arc<Semaphore>,
    client_bytes: Arc<Semaphore>,
    capacity: usize,
    unregisters: u64,
}

impl Upload {
    async fn new(send_timeout_ms: u64) -> Self {
        let mut config = ProxyConfig::default();
        config.general.me_c2me_channel_capacity = SLOTS;
        config.general.me_c2me_send_timeout_ms = send_timeout_ms;
        Self::with_buffers(config, Arc::new(BufferPool::new())).await
    }

    async fn with_buffers(mut config: ProxyConfig, buffers: Arc<BufferPool>) -> Self {
        let shared = ProxySharedState::new();
        shared.stage_user(USER, SECRET, true).unwrap();
        let registration = shared.register_user_session(USER, 1).unwrap();
        config.general.me_route_blocking_send_timeout_ms = 5_000;
        config.access.user_data_quota.insert(USER.into(), u64::MAX);
        let mut relay = RelayFixture::with_config(
            MeRouteNoWriterMode::AsyncRecoveryFailfast,
            config,
            shared.clone(),
            registration.token(),
            buffers,
        )
        .await;
        let registry = &relay.pool.registry;
        let unregisters = registry.unregister_calls.load(Ordering::Relaxed);
        let writer_bytes = relay.pool.new_writer_byte_budget();
        let (tx, mut writer) = mpsc::channel(1);
        registry.register_writer(1, tx, writer_bytes.clone()).await;
        assert!(
            registry
                .bind_writer(
                    relay.conn_id,
                    1,
                    ConnMeta {
                        target_dc: 2,
                        client_addr: "127.0.0.1:50000".parse().unwrap(),
                        our_addr: "127.0.0.1:443".parse().unwrap(),
                        proto_flags: 0,
                    }
                )
                .await
        );

        // A real queued request exposes the session's byte budget without a production hook.
        relay.send_frame().await;
        let Some(WriterCommand::ProxyReq(probe)) = timeout(Duration::from_secs(1), writer.recv())
            .await
            .unwrap()
        else {
            panic!("expected the initial frame");
        };
        let client_bytes = Arc::clone(probe._permit.semaphore());
        drop(probe);
        let capacity = client_bytes.available_permits();
        assert_eq!(relay.stats.get_user_quota_used(USER), FRAME);
        Self {
            relay,
            shared,
            _registration: registration,
            writer,
            writer_bytes,
            client_bytes,
            capacity,
            unregisters,
        }
    }

    async fn fill_slots(&mut self) -> tokio::sync::OwnedSemaphorePermit {
        let hold = hold_all(&self.writer_bytes);
        // The sender holds one frame while the next SLOTS frames remain in the queue.
        for _ in 0..=SLOTS {
            self.relay.send_frame().await;
        }
        settle_ready_work().await;
        assert_eq!(self.relay.stats.get_me_writer_byte_budget_wait_total(), 1);
        assert_eq!(
            self.client_bytes.available_permits(),
            self.capacity - SLOTS - 1
        );
        hold
    }

    async fn disable_and_join(&mut self, charged: u64) {
        assert_eq!(self.relay.stats.get_user_quota_used(USER), charged);
        assert!(!self.relay.task.is_finished());
        let (tx, mut closes) = mpsc::channel(2);
        self.shared.set_conntrack_close_sender(tx);
        let disabled = self.shared.stage_user(USER, SECRET, false).unwrap();
        assert_eq!(disabled.cancelled, 1);
        let result = self.relay.finish().await;
        assert!(
            matches!(result, Err(ProxyError::UserDisabled { ref user }) if user == USER),
            "{result:?}"
        );
        assert_eq!(
            self.relay
                .pool
                .registry
                .unregister_calls
                .load(Ordering::Relaxed),
            self.unregisters + 1
        );
        assert_eq!(self.relay.stats.get_user_quota_used(USER), charged);
        assert_eq!(self.relay.stats.get_user_total_octets(USER), charged);
        assert_eq!(self.relay.stats.get_me_c2me_send_timeout_total(), 0);
        assert_eq!(self.relay.stats.get_me_child_join_timeout_total(), 0);
        assert_eq!(self.relay.stats.get_me_child_abort_total(), 0);
        assert_eq!(self.relay.buffers.in_use(), 0);
        assert_eq!(
            closes.try_recv().unwrap().reason,
            ConntrackCloseReason::Other
        );
        assert!(closes.is_empty());
    }

    async fn disable(&mut self, charged: u64) {
        self.disable_and_join(charged).await;
        let Some(WriterCommand::ControlAndFlush(close)) = self.writer.try_recv().ok() else {
            panic!("expected only the close signal after disable");
        };
        assert_eq!(
            close,
            build_control_payload(RPC_CLOSE_EXT_U32, self.relay.conn_id)
        );
        assert!(self.writer.is_empty());
    }
}

fn hold_all(bytes: &Arc<Semaphore>) -> tokio::sync::OwnedSemaphorePermit {
    bytes
        .clone()
        .try_acquire_many_owned(bytes.available_permits() as u32)
        .unwrap()
}

// With the runtime paused, the clock only advances once ready tasks have parked.
async fn settle_ready_work() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn disable_during_upload_shaping() {
    for wait in [0, 4_000] {
        let mut upload = Upload::new(wait).await;
        upload.shared.traffic_limiter.apply_policy(
            [(
                USER.into(),
                RateLimitBps {
                    up_bps: 1,
                    down_bps: 0,
                },
            )]
            .into(),
            Default::default(),
        );
        upload.relay.send_frame().await;
        settle_ready_work().await;
        assert!(
            upload
                .shared
                .traffic_limiter
                .metrics_snapshot()
                .user_throttle_up_total
                > 0
        );
        upload.disable(FRAME).await;
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
        assert_eq!(
            upload
                .shared
                .traffic_limiter
                .metrics_snapshot()
                .user_active_leases,
            0
        );
    }
}

#[tokio::test(start_paused = true)]
async fn disable_during_client_byte_acquisition() {
    for wait in [0, 4_000] {
        let mut upload = Upload::new(wait).await;
        let hold = hold_all(&upload.client_bytes);
        upload.relay.send_frame().await;
        settle_ready_work().await;
        assert_eq!(upload.relay.stats.get_me_c2me_send_full_total(), 0);
        upload.disable(2 * FRAME).await;
        drop(hold);
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    }
}

#[tokio::test(start_paused = true)]
async fn disable_during_client_slot_reservation() {
    for wait in [0, 4_000] {
        let mut upload = Upload::new(wait).await;
        let hold = upload.fill_slots().await;
        upload.relay.send_frame().await;
        settle_ready_work().await;
        assert_eq!(upload.relay.stats.get_me_c2me_send_full_total(), 1);
        assert_eq!(
            upload.client_bytes.available_permits(),
            upload.capacity - SLOTS - 2
        );
        upload.disable((SLOTS as u64 + 3) * FRAME).await;
        drop(hold);
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    }
}

#[tokio::test(start_paused = true)]
async fn disable_while_close_is_blocked_by_full_queue() {
    for wait in [0, 4_000] {
        let mut upload = Upload::new(wait).await;
        let hold = upload.fill_slots().await;
        upload.relay.client.shutdown().await.unwrap();
        settle_ready_work().await;
        assert_eq!(upload.relay.stats.get_me_c2me_send_full_total(), 1);
        upload.disable((SLOTS as u64 + 2) * FRAME).await;
        drop(hold);
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    }
}

#[tokio::test(start_paused = true)]
async fn disable_wins_when_writer_capacity_is_ready_on_the_same_poll() {
    let mut upload = Upload::new(0).await;
    let hold = upload.fill_slots().await;
    // Both events precede the sender's next poll on this single-threaded runtime.
    drop(hold);
    upload.disable((SLOTS as u64 + 2) * FRAME).await;
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
}

#[tokio::test(start_paused = true)]
async fn disabled_sender_releases_writer_permits_even_if_close_cannot_fit() {
    let mut upload = Upload::new(0).await;
    let writer = upload
        .relay
        .pool
        .registry
        .get_writer(upload.relay.conn_id)
        .await
        .unwrap();
    let capacity = upload.writer_bytes.available_permits();
    let slot = writer.tx.try_reserve().unwrap();
    upload.relay.send_frame().await;
    settle_ready_work().await;
    assert!(upload.writer_bytes.available_permits() < capacity);
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity - 1);
    upload.disable_and_join(2 * FRAME).await;
    drop(slot);
    assert_eq!(upload.writer_bytes.available_permits(), capacity);
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    assert_eq!(
        upload
            .relay
            .stats
            .get_me_writer_byte_budget_queued_bytes_gauge(),
        0
    );
    assert!(upload.writer.is_empty());
}

#[tokio::test(start_paused = true)]
async fn finite_timeout_without_disable_still_reports_backpressure() {
    let mut upload = Upload::new(100).await;
    let hold = hold_all(&upload.client_bytes);
    upload.relay.send_frame().await;
    let result = upload.relay.finish().await;
    assert!(
        matches!(result, Err(ProxyError::Proxy(message)) if message == "ME sender byte budget timeout")
    );
    drop(hold);
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    assert_eq!(upload.relay.stats.get_me_c2me_send_timeout_total(), 1);
    assert_eq!(upload.relay.stats.get_user_quota_used(USER), 2 * FRAME);
    assert!(upload.writer.is_empty());
}

#[tokio::test(start_paused = true)]
async fn zero_timeout_without_disable_still_waits_then_delivers_once() {
    let mut upload = Upload::new(0).await;
    let hold = hold_all(&upload.client_bytes);
    upload.relay.send_frame().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!upload.relay.task.is_finished());
    assert!(upload.writer.is_empty());
    drop(hold);
    let Some(WriterCommand::ProxyReq(data)) = timeout(Duration::from_secs(1), upload.writer.recv())
        .await
        .unwrap()
    else {
        panic!("blocked data must resume");
    };
    assert_eq!(data.payload.as_ref(), &[0x42; FRAME as usize]);
    drop(data);
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    upload.relay.client.shutdown().await.unwrap();
    upload.relay.finish().await.unwrap();
    assert_eq!(upload.relay.stats.get_user_quota_used(USER), 2 * FRAME);
    assert_eq!(upload.relay.stats.get_me_c2me_send_timeout_total(), 0);
    assert!(matches!(
        upload.writer.try_recv(),
        Ok(WriterCommand::ControlAndFlush(_))
    ));
    assert!(upload.writer.is_empty());
}

#[tokio::test(start_paused = true)]
async fn c2me_byte_and_slot_waits_share_one_admission_budget() {
    for (wait_ms, expire) in [(100, true), (100, false), (0, false)] {
        let mut upload = Upload::new(wait_ms).await;
        let writer_capacity = upload.writer_bytes.available_permits();
        let writer = upload.fill_slots().await;
        let bytes = hold_all(&upload.client_bytes);
        let stats = upload.relay.stats.clone();
        let start = tokio::time::Instant::now();
        upload.relay.send_frame().await;
        let release_ms = if wait_ms == 0 { 1_000 } else { 98 };
        tokio::time::sleep_until(start + Duration::from_millis(release_ms)).await;
        assert_eq!(stats.get_user_quota_used(USER), (SLOTS as u64 + 3) * FRAME);
        assert_eq!(stats.get_me_c2me_send_full_total(), 0);
        drop(bytes);
        settle_ready_work().await;
        assert_eq!(stats.get_me_c2me_send_full_total(), 1);
        assert_eq!(stats.get_me_c2me_send_timeout_total(), 0);
        assert_eq!(
            upload.client_bytes.available_permits(),
            upload.capacity - SLOTS - 2
        );

        if expire {
            // Sample once per virtual millisecond until the relay observes expiry.
            while stats.get_me_c2me_send_timeout_total() == 0
                && start.elapsed() < Duration::from_millis(2 * wait_ms)
            {
                settle_ready_work().await;
            }
            assert_eq!(stats.get_me_c2me_send_timeout_total(), 1);
            assert!(
                (100..=101).contains(&start.elapsed().as_millis()),
                "{:?}",
                start.elapsed()
            );
            assert_eq!(
                upload.client_bytes.available_permits(),
                upload.capacity - SLOTS - 1
            );
            assert_eq!(upload.relay.buffers.in_use(), SLOTS + 1);
        } else if wait_ms == 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(stats.get_me_c2me_send_timeout_total(), 0);
        }

        drop(writer);
        // The sender and every previously queued command must still drain once.
        for _ in 0..SLOTS + 1 + usize::from(!expire) {
            let Some(WriterCommand::ProxyReq(data)) =
                timeout(Duration::from_secs(1), upload.writer.recv())
                    .await
                    .unwrap()
            else {
                panic!("expected an admitted frame");
            };
            assert_eq!(data.payload.as_ref(), &[0x42; FRAME as usize]);
        }
        if expire {
            assert!(
                matches!(upload.relay.finish().await, Err(ProxyError::Proxy(msg)) if msg == "ME sender queue timeout")
            );
        } else {
            upload.relay.client.shutdown().await.unwrap();
            upload.relay.finish().await.unwrap();
            assert!(matches!(
                upload.writer.try_recv(),
                Ok(WriterCommand::ControlAndFlush(_))
            ));
        }
        assert!(upload.writer.is_empty());
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
        assert_eq!(upload.writer_bytes.available_permits(), writer_capacity);
        assert_eq!(upload.relay.buffers.in_use(), 0);
        assert_eq!(stats.get_me_c2me_send_timeout_total(), u64::from(expire));
        assert_eq!(stats.get_me_c2me_send_closed_total(), 0);
        assert_eq!(stats.get_me_child_join_timeout_total(), 0);
        assert_eq!(stats.get_me_child_abort_total(), 0);
    }
}

#[path = "relay_route_changes.rs"]
mod route_changes;
