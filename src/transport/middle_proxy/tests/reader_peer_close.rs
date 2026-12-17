use super::data_continuity::receive_data;
use super::*;
use crate::transport::middle_proxy::codec::build_rpc_frame;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::time::{advance, timeout};
use tokio_util::task::AbortOnDropHandle;

const KEY: [u8; 32] = [1; 32];
const IV: [u8; 16] = [2; 16];

pub(super) struct Peer {
    input: DuplexStream,
    pub(super) commands: mpsc::Receiver<WriterCommand>,
    seq: i32,
    iv: [u8; 16],
    chunk: Vec<u8>,
    pub(super) reg: Arc<ConnRegistry>,
    pub(super) stats: Arc<Stats>,
    pub(super) fairshare: Arc<AtomicBool>,
    cancel: CancellationToken,
    reader: AbortOnDropHandle<Result<()>>,
}

impl Peer {
    fn new(backpressure: bool, wait_ms: u64, read_capacity: usize) -> Self {
        Self::with_routes(backpressure, wait_ms, read_capacity, 1)
    }

    pub(super) fn with_routes(
        backpressure: bool,
        wait_ms: u64,
        read_capacity: usize,
        slots: usize,
    ) -> Self {
        let (input, rd) = tokio::io::duplex(read_capacity);
        let (tx, commands) = mpsc::channel(8);
        let reg = Arc::new(ConnRegistry::with_route_channel_capacity(slots));
        let stats = Arc::new(Stats::new());
        let fairshare = Arc::new(AtomicBool::new(true));
        let cancel = CancellationToken::new();
        let reader = AbortOnDropHandle::new(tokio::spawn(reader_loop(
            rd,
            KEY,
            IV,
            RpcChecksumMode::Crc32,
            reg.clone(),
            BytesMut::new(),
            BytesMut::new(),
            tx,
            Default::default(),
            Default::default(),
            stats.clone(),
            1,
            Default::default(),
            Default::default(),
            Arc::new(AtomicBool::new(backpressure)),
            fairshare.clone(),
            Arc::new(AtomicU64::new(wait_ms)),
            cancel.clone(),
        )));
        Self {
            input,
            commands,
            seq: 0,
            iv: IV,
            chunk: Vec::new(),
            reg,
            stats,
            fairshare,
            cancel,
            reader,
        }
    }

    pub(super) fn rpc(&mut self, payload: &[u8]) {
        self.chunk
            .extend(build_rpc_frame(self.seq, payload, RpcChecksumMode::Crc32));
        self.seq += 1;
    }

    pub(super) fn data(&mut self, cid: u64, number: u32) {
        let mut payload = [0; 20];
        payload[..4].copy_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
        payload[8..16].copy_from_slice(&cid.to_le_bytes());
        payload[16..].copy_from_slice(&number.to_le_bytes());
        self.rpc(&payload);
    }

    pub(super) async fn send_chunk(&mut self) {
        while !self.chunk.len().is_multiple_of(16) {
            self.chunk.extend(4u32.to_le_bytes());
        }
        AesCbc::new(KEY, self.iv)
            .encrypt_in_place(&mut self.chunk)
            .unwrap();
        self.iv = *self.chunk.last_chunk().unwrap();
        self.input.write_all(&self.chunk).await.unwrap();
        self.chunk.clear();
    }

    // PONG confirms the reader has processed every preceding RPC.
    pub(super) async fn deliver(&mut self) {
        let ping_id = self.seq as u64;
        self.rpc(&build_control_payload(RPC_PING_U32, ping_id));
        self.send_chunk().await;
        let command = timeout(Duration::from_secs(2), self.commands.recv())
            .await
            .unwrap();
        assert!(
            matches!(command, Some(WriterCommand::ControlAndFlush(payload))
            if payload == build_control_payload(RPC_PONG_U32, ping_id)),
            "missing PONG or unexpected local close"
        );
    }

    pub(super) async fn stop(self) {
        self.cancel.cancel();
        self.reader.await.unwrap().unwrap();
    }
}

async fn check_close(tag: u32, split: bool, backpressure: bool, wait_ms: u64, count: u32) {
    // Each DATA RPC is 32 bytes. Limit the buffer to one RPC to force separate reads
    // of the very same encrypted bytes, without introducing extra scheduler turns.
    let mut peer = Peer::new(backpressure, wait_ms, if split { 32 } else { 8192 });
    let (cid, mut rx) = peer.reg.register().await;
    for number in 1..=count {
        peer.data(cid, number);
    }
    peer.rpc(&build_control_payload(tag, cid));
    peer.deliver().await;
    assert_eq!(
        peer.stats.get_me_fair_queued_bytes_gauge(),
        u64::from(count - 1) * 4
    );
    if count > 1 {
        assert!(peer.stats.get_me_route_drop_queue_full() > 0);
    }
    for number in 1..=count {
        timeout(Duration::from_secs(1), receive_data(&mut rx, number))
            .await
            .unwrap();
    }
    assert!(matches!(
        timeout(Duration::from_secs(1), rx.recv()).await.unwrap(),
        Some(MeResponse::Close)
    ));
    assert!(
        timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .is_none()
    );
    peer.deliver().await;
    assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
    assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 0);
    assert_eq!(peer.reg.unregister_calls.load(Ordering::Relaxed), 1);
    peer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn peer_close_follows_pending_data_across_read_boundaries() {
    for tag in [RPC_CLOSE_EXT_U32, RPC_CLOSE_CONN_U32] {
        for split in [false, true] {
            for backpressure in [false, true] {
                for wait_ms in [0, 2] {
                    check_close(tag, split, backpressure, wait_ms, 3).await;
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn peer_close_waits_for_a_slot_after_the_last_routed_frame() {
    for tag in [RPC_CLOSE_EXT_U32, RPC_CLOSE_CONN_U32] {
        check_close(tag, false, false, 0, 1).await;
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_peer_close_reclaims_backlog_and_signals_loss() {
    for tag in [RPC_CLOSE_EXT_U32, RPC_CLOSE_CONN_U32] {
        let mut peer = Peer::new(false, 0, 8192);
        let (cid, mut rx) = peer.reg.register().await;
        peer.data(cid, 1);
        peer.data(cid, 2);
        peer.rpc(&build_control_payload(tag, cid));
        peer.deliver().await;
        assert!(!rx.is_closed());
        assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 4);
        advance(Duration::from_millis(200)).await;
        // A duplicate close must not restart the deadline or send a second terminal event.
        peer.rpc(&build_control_payload(tag, cid));
        peer.deliver().await;
        assert!(!rx.is_closed());
        advance(Duration::from_millis(60)).await;
        tokio::task::yield_now().await;
        peer.deliver().await;
        assert!(rx.is_closed());
        receive_data(&mut rx, 1).await;
        assert!(
            rx.recv().await.is_none(),
            "a truncated stream must not report a graceful close"
        );
        assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
        assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 0);
        assert_eq!(peer.stats.get_me_route_drop_queue_full_high(), 1);
        assert_eq!(peer.reg.unregister_calls.load(Ordering::Relaxed), 1);
        peer.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn peer_close_respects_byte_budget_and_rejects_late_frames_without_blocking_a_peer() {
    let mut peer = Peer::new(false, 0, 8192);
    let (cid, mut rx) = peer.reg.register().await;
    let (other, mut other_rx) = peer.reg.register().await;
    peer.data(cid, 1);
    peer.deliver().await;
    let budget = receive_data(&mut rx, 1).await;
    let capacity = budget.available_permits();
    let held = budget
        .clone()
        .try_acquire_many_owned(capacity as u32)
        .unwrap();
    peer.data(cid, 2);
    peer.rpc(&build_control_payload(RPC_CLOSE_EXT_U32, cid));
    peer.data(cid, 3);
    let mut ack = build_control_payload(RPC_SIMPLE_ACK_U32, cid).to_vec();
    ack.extend(42u32.to_le_bytes());
    peer.rpc(&ack);
    peer.data(other, 10);
    peer.deliver().await;
    receive_data(&mut other_rx, 10).await;
    assert_eq!(peer.stats.get_me_route_drop_no_conn(), 2);
    assert!(rx.is_empty() && !rx.is_closed());
    assert_eq!(
        peer.reg.route_nowait(cid, MeResponse::Ack(0)).await,
        RouteResult::NoConn
    );
    drop(held);
    receive_data(&mut rx, 2).await;
    assert!(matches!(rx.recv().await, Some(MeResponse::Close)));
    assert!(rx.recv().await.is_none());
    assert_eq!(budget.available_permits(), capacity);
    peer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn dropping_the_consumer_releases_a_drain_waiting_for_bytes() {
    let mut peer = Peer::new(false, 0, 8192);
    let (cid, mut rx) = peer.reg.register().await;
    peer.data(cid, 1);
    peer.deliver().await;
    let budget = receive_data(&mut rx, 1).await;
    let held = budget
        .try_acquire_many(budget.available_permits() as u32)
        .unwrap();
    peer.data(cid, 2);
    peer.rpc(&build_control_payload(RPC_CLOSE_CONN_U32, cid));
    peer.deliver().await;
    assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 4);
    drop(rx);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(peer.stats.get_me_route_drop_channel_closed(), 1);
    assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
    assert_eq!(Arc::strong_count(&budget), 1);
    drop(held);
    peer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn reader_cancellation_aborts_a_stalled_peer_close() {
    let mut peer = Peer::new(false, 0, 8192);
    let (cid, mut rx) = peer.reg.register().await;
    peer.data(cid, 1);
    peer.data(cid, 2);
    peer.rpc(&build_control_payload(RPC_CLOSE_CONN_U32, cid));
    peer.deliver().await;
    assert!(!rx.is_closed());
    let start = tokio::time::Instant::now();
    peer.stop().await;
    let budget = receive_data(&mut rx, 1).await;
    assert!(rx.recv().await.is_none());
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(Arc::strong_count(&budget), 1);
}

#[test]
fn closing_fifo_stays_charged_until_completion() {
    let now = Instant::now();
    for (max_active_flows, max_total_queued_bytes) in [(1, 16), (2, 8)] {
        let mut fairness = WorkerFairnessState::new(
            WorkerFairnessConfig {
                max_active_flows,
                max_total_queued_bytes,
                max_flow_queued_bytes: 8,
                backpressure_enabled: false,
                ..Default::default()
            },
            now,
        );
        let data = Bytes::from_static(b"12345678");
        assert_eq!(
            fairness.enqueue_data(1, 0, data.clone(), now),
            AdmissionDecision::Admit
        );
        let queue = fairness.take_peer_close_queue(1).unwrap();
        assert_eq!(queue.len(), 1);
        assert!(fairness.debug_check_active_ring_consistency());
        assert_eq!(fairness.runnable_flows(), 0);
        assert_eq!(
            fairness.enqueue_data(2, 0, data.clone(), now),
            AdmissionDecision::RejectWorkerCap
        );
        drop(queue);
        fairness.remove_flow(1);
        assert_eq!(fairness.snapshot().total_queued_bytes, 0);
        assert_eq!(
            fairness.enqueue_data(2, 0, data, now),
            AdmissionDecision::Admit
        );
    }
}
