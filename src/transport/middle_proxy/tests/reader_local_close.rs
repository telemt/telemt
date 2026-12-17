use super::data_continuity::receive_data;
use super::head_of_line::{Input, data};
use super::*;
use crate::transport::middle_proxy::ConnLease;
use crate::transport::middle_proxy::codec::build_rpc_frame;
use crate::transport::middle_proxy::registry::ConnMeta;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const KEY: [u8; 32] = [1; 32];
const IV: [u8; 16] = [2; 16];
const FLOW_CAP: usize = 256;

struct Reader<'a> {
    input: &'a Input,
    task: Pin<Box<dyn Future<Output = Result<()>> + 'a>>,
    reg: Arc<ConnRegistry>,
    cleanup: mpsc::Receiver<u64>,
    commands: mpsc::Receiver<WriterCommand>,
    stats: Arc<Stats>,
    cancel: CancellationToken,
    iv: [u8; 16],
    seq: i32,
}

impl<'a> Reader<'a> {
    async fn new(input: &'a Input) -> Self {
        let reg = Arc::new(ConnRegistry::with_route_and_cleanup_capacity(
            1,
            FLOW_CAP + 1,
        ));
        Self::with_prefix(input, reg, BytesMut::new()).await
    }

    async fn with_prefix(input: &'a Input, reg: Arc<ConnRegistry>, prefix: BytesMut) -> Self {
        let seq = (prefix.len() / 32) as i32;
        let cleanup = reg.take_cleanup_receiver().unwrap();
        let (tx, commands) = mpsc::channel(8);
        reg.register_writer(1, tx.clone(), Arc::new(Semaphore::new(1)))
            .await;
        let stats = Arc::new(Stats::new());
        let cancel = CancellationToken::new();
        let task = Box::pin(reader_loop(
            input,
            KEY,
            IV,
            RpcChecksumMode::Crc32,
            reg.clone(),
            BytesMut::new(),
            prefix,
            tx,
            Default::default(),
            Default::default(),
            stats.clone(),
            1,
            Default::default(),
            Default::default(),
            Default::default(),
            Arc::new(AtomicBool::new(true)),
            Default::default(),
            cancel.clone(),
        ));
        Self {
            input,
            task,
            reg,
            cleanup,
            commands,
            stats,
            cancel,
            iv: IV,
            seq,
        }
    }

    async fn bind(&self) -> (ConnLease, mpsc::Receiver<MeResponse>) {
        let (lease, rx) = self.reg.register_leased().await.unwrap();
        let meta = ConnMeta {
            target_dc: 2,
            client_addr: "127.0.0.1:10000".parse().unwrap(),
            our_addr: "127.0.0.1:443".parse().unwrap(),
            proto_flags: 0,
        };
        assert!(self.reg.bind_writer(lease.conn_id(), 1, meta).await);
        (lease, rx)
    }

    async fn send(&mut self, cid: u64, n: u32) {
        self.send_observed(cid, n, || {}).await;
    }

    async fn send_observed(&mut self, cid: u64, n: u32, observe: impl FnMut()) {
        let mut frame = build_rpc_frame(self.seq, &data(cid, n), RpcChecksumMode::Crc32);
        self.seq += 1;
        AesCbc::new(KEY, self.iv)
            .encrypt_in_place(&mut frame)
            .unwrap();
        self.iv = *frame.last_chunk().unwrap();
        self.input.pass(self.task.as_mut(), &frame, observe).await;
    }

    // Keep the socket idle and the response receiver alive. Only the local
    // route lifetime can distinguish a retired flow from a quiet client.
    async fn wait_for_flows(&mut self, count: u64) {
        timeout(
            Duration::from_secs(1),
            poll_fn(|cx| {
                assert!(self.task.as_mut().poll(cx).is_pending());
                if self.stats.get_me_fair_active_flows_gauge() == count {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("reader retained a locally removed route");
        assert_eq!(self.stats.get_me_fair_queued_bytes_gauge(), 0);
    }

    async fn stop(self) {
        assert!(self.commands.is_empty());
        assert!(self.cleanup.is_empty());
        assert!(self.reg.active_conn_ids().await.is_empty());
        self.cancel.cancel();
        self.task.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn completed_leases_do_not_exhaust_the_writer_flow_cap() {
    let input = Input::default();
    let mut reader = Reader::new(&input).await;
    let (idle, mut idle_rx) = reader.bind().await;
    reader.send(idle.conn_id(), 0).await;
    let budget = receive_data(&mut idle_rx, 0).await;
    let capacity = budget.available_permits();
    for cycle in 1..=3 {
        for n in 1..=2 * FLOW_CAP {
            let (lease, mut rx) = reader.bind().await;
            let cid = lease.conn_id();
            reader.send(cid, n as u32).await;
            assert_eq!(rx.len(), 1, "failed admission at client {n}");
            let permits = receive_data(&mut rx, n as u32).await;
            if n % 2 == 0 {
                drop(lease);
                assert_eq!(reader.cleanup.try_recv(), Ok(cid));
                reader.reg.unregister(cid).await;
            } else {
                lease.unregister().await;
            }
            assert!(rx.is_closed() && rx.is_empty());
            assert_eq!(permits.available_permits(), capacity);
            assert_eq!(Arc::strong_count(&permits), 1);
        }
        reader.wait_for_flows(1).await;
        assert_eq!(reader.reg.active_conn_ids().await, vec![idle.conn_id()]);
        assert_eq!(reader.stats.get_me_fair_enqueue_rejects_total(), 0);
        reader.send(idle.conn_id(), cycle).await;
        assert!(Arc::ptr_eq(
            &budget,
            &receive_data(&mut idle_rx, cycle).await
        ));
    }
    idle.unregister().await;
    reader.wait_for_flows(0).await;
    reader.stop().await;
}

#[tokio::test(start_paused = true)]
async fn lease_drop_reclaims_idle_flow_before_binding_cleanup() {
    let input = Input::default();
    let mut reader = Reader::new(&input).await;
    let (lease, mut rx) = reader.bind().await;
    let cid = lease.conn_id();
    reader.send(cid, 1).await;
    receive_data(&mut rx, 1).await;
    assert_eq!(reader.stats.get_me_fair_active_flows_gauge(), 1);
    // Let the reader park first. The route removal must wake it without
    // waiting for either a retry or the test's timeout to poll it again.
    let start = tokio::time::Instant::now();
    let removal = tokio::spawn(async move {
        tokio::task::yield_now().await;
        drop(lease);
    });
    reader.wait_for_flows(0).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    removal.await.unwrap();
    assert_eq!(reader.cleanup.try_recv(), Ok(cid));
    reader.reg.unregister(cid).await;
    reader.stop().await;
}

#[tokio::test(start_paused = true)]
async fn locally_removed_backlog_closes_once_without_disturbing_a_live_flow() {
    let input = Input::default();
    let mut reader = Reader::new(&input).await;
    let (live, mut live_rx) = reader.bind().await;
    reader.send(live.conn_id(), 1).await;
    for n in 1..=3 {
        let (lease, mut rx) = reader.bind().await;
        let cid = lease.conn_id();
        reader.send(cid, 1).await;
        reader.send(cid, 2).await;
        reader.send(cid, 3).await;
        assert_eq!(reader.stats.get_me_fair_queued_bytes_gauge(), 8);
        drop(lease);
        reader.wait_for_flows(1).await;
        assert_eq!(reader.stats.get_me_route_drop_no_conn(), n);
        assert!(
            matches!(reader.commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
            if p == build_control_payload(RPC_CLOSE_CONN_U32, cid))
        );
        assert_eq!(reader.cleanup.try_recv(), Ok(cid));
        reader.reg.unregister(cid).await;
        let budget = receive_data(&mut rx, 1).await;
        assert_eq!(Arc::strong_count(&budget), 1);
        assert!(rx.is_closed() && rx.is_empty());
    }
    receive_data(&mut live_rx, 1).await;
    reader.send(live.conn_id(), 2).await;
    receive_data(&mut live_rx, 2).await;
    live.unregister().await;
    reader.wait_for_flows(0).await;
    reader.stop().await;
}

#[tokio::test(start_paused = true)]
async fn full_writer_keeps_idle_routes_and_admits_after_a_local_close() {
    let input = Input::default();
    let mut reader = Reader::new(&input).await;
    let mut live = Vec::new();
    for _ in 0..FLOW_CAP {
        let (lease, mut rx) = reader.bind().await;
        reader.send(lease.conn_id(), 1).await;
        receive_data(&mut rx, 1).await;
        live.push((lease, rx));
    }
    // Admission can fail before the scheduler creates any flow entry.
    let (rejected, mut rx) = reader.bind().await;
    reader.send(rejected.conn_id(), 2).await;
    assert!(rx.is_empty() && !rx.is_closed());
    assert_eq!(reader.stats.get_me_fair_enqueue_rejects_total(), 1);
    assert_eq!(
        reader.stats.get_me_fair_active_flows_gauge(),
        FLOW_CAP as u64
    );
    live.pop().unwrap().0.unregister().await;
    reader.send(rejected.conn_id(), 3).await;
    assert_eq!(rx.len(), 1);
    receive_data(&mut rx, 3).await;
    assert_eq!(reader.stats.get_me_fair_enqueue_rejects_total(), 1);
    assert_eq!(
        reader.stats.get_me_fair_active_flows_gauge(),
        FLOW_CAP as u64
    );
    rejected.unregister().await;
    for (lease, _) in live {
        lease.unregister().await;
    }
    reader.wait_for_flows(0).await;
    reader.stop().await;
}

#[tokio::test(start_paused = true)]
async fn local_close_during_a_retry_frees_capacity_for_already_buffered_data() {
    let input = Input::default();
    let reg = Arc::new(ConnRegistry::with_route_channel_capacity(1));
    let mut clients = Vec::new();
    let mut prefix = BytesMut::new();
    for seq in 0..FLOW_CAP {
        let (lease, rx) = reg.register_leased().await.unwrap();
        prefix.extend(build_rpc_frame(
            seq as i32,
            &data(lease.conn_id(), 1),
            RpcChecksumMode::Crc32,
        ));
        clients.push((lease, rx));
    }
    let (last, mut full) = clients.pop().unwrap();
    prefix.extend(build_rpc_frame(
        FLOW_CAP as i32,
        &data(last.conn_id(), 2),
        RpcChecksumMode::Crc32,
    ));
    let (retiring, _rx) = clients.pop().unwrap();
    let retired_id = retiring.conn_id();
    let mut retiring = Some(retiring);
    let mut reader = Reader::with_prefix(&input, reg, prefix).await;
    let (fresh, mut rx) = reader.bind().await;
    // Drop a different idle route while the last old client waits for a slot.
    // The fresh RPC will be decoded before the reader next polls its socket.
    reader
        .send_observed(fresh.conn_id(), 3, || {
            if !full.is_empty() && retiring.is_some() {
                drop(retiring.take());
                assert!(matches!(full.try_recv(), Ok(MeResponse::Data { .. })));
            }
        })
        .await;
    assert!(retiring.is_none());
    assert_eq!(reader.stats.get_me_fair_enqueue_rejects_total(), 0);
    assert_eq!(rx.len(), 1);
    receive_data(&mut rx, 3).await;
    assert_eq!(full.len(), 1);
    receive_data(&mut full, 2).await;
    assert_eq!(reader.cleanup.try_recv(), Ok(retired_id));
    reader.reg.unregister(retired_id).await;
    fresh.unregister().await;
    reader.wait_for_flows(FLOW_CAP as u64 - 1).await;
    last.unregister().await;
    for (lease, _) in clients {
        lease.unregister().await;
    }
    reader.wait_for_flows(0).await;
    reader.stop().await;
}

#[tokio::test(start_paused = true)]
async fn removal_reclaims_ring_and_streaks_including_a_rejected_route() {
    let reg = ConnRegistry::with_route_channel_capacity(1);
    let (tx, mut commands) = mpsc::channel(1);
    let stats = Stats::new();
    let mut streaks = HashMap::new();
    let now = Instant::now();
    let mut fairness = WorkerFairnessState::new(
        WorkerFairnessConfig {
            max_active_flows: 1,
            ..Default::default()
        },
        now,
    );
    let (id, _rx) = reg.register().await;
    assert_eq!(
        reg.route_nowait(id, MeResponse::Ack(0)).await,
        RouteResult::Routed
    );
    assert_eq!(
        fairness.enqueue_data(id, 0, Bytes::from_static(b"data"), now),
        AdmissionDecision::Admit
    );
    drain_fairness_scheduler(
        &mut fairness,
        None,
        &reg,
        &tx,
        &mut streaks,
        true,
        0,
        &stats,
    )
    .await;
    assert_eq!(streaks.get(&id), Some(&1));
    assert_eq!(fairness.runnable_flows(), 1);
    assert_eq!(fairness.snapshot().backpressured_flows, 1);
    let (other, _other_rx) = reg.register().await;
    assert_eq!(
        fairness.enqueue_data(other, 0, Bytes::from_static(b"late"), now),
        AdmissionDecision::RejectWorkerCap
    );
    streaks.insert(other, 1);
    reg.unregister(other).await;
    handle_removed_route(other, &mut fairness, &mut streaks, &tx, &stats).await;
    assert!(commands.is_empty());
    assert_eq!(streaks.len(), 1);
    assert_eq!(fairness.snapshot().total_queued_bytes, 4);
    reg.unregister(id).await;
    handle_removed_route(id, &mut fairness, &mut streaks, &tx, &stats).await;
    assert!(
        matches!(commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
        if p == build_control_payload(RPC_CLOSE_CONN_U32, id))
    );
    assert!(streaks.is_empty());
    assert_eq!(fairness.runnable_flows(), 0);
    assert!(fairness.debug_check_active_ring_consistency());
    let snapshot = fairness.snapshot();
    assert_eq!(snapshot.active_flows, 0);
    assert_eq!(snapshot.total_queued_bytes, 0);
    assert_eq!(snapshot.backpressured_flows, 0);
    assert_eq!(snapshot.standing_flows, 0);
}
