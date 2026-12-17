use super::data_continuity::receive_data;
use super::peer_close_tests::Peer;
use super::*;
use tokio::time::timeout;

const MIN_CAP: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(1);

fn sized_data(peer: &mut Peer, cid: u64, size: usize, marker: u8) {
    let mut payload = vec![marker; 16 + size];
    payload[..4].copy_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
    payload[4..8].copy_from_slice(&0u32.to_le_bytes());
    payload[8..16].copy_from_slice(&cid.to_le_bytes());
    peer.rpc(&payload);
}

async fn expect_data(rx: &mut mpsc::Receiver<MeResponse>, size: usize, marker: u8) {
    let Some(MeResponse::Data {
        flags: 0,
        data,
        route_permit: Some(_),
    }) = timeout(DEADLINE, rx.recv()).await.expect("DATA stalled")
    else {
        panic!("missing DATA");
    };
    assert_eq!(data.len(), size);
    assert!(data.iter().all(|&b| b == marker));
}

#[test]
fn an_impossible_first_frame_never_reserves_a_flow() {
    let now = Instant::now();
    let mut scheduler = WorkerFairnessState::new(
        WorkerFairnessConfig {
            max_flow_queued_bytes: 16,
            max_total_queued_bytes: 128,
            max_active_flows: 1,
            ..Default::default()
        },
        now,
    );
    let oversized = scheduler.enqueue_data(1, RPC_FLAG_QUICKACK, Bytes::from(vec![1; 20]), now);
    assert_eq!(oversized, AdmissionDecision::RejectFrameTooLarge);
    assert_eq!(scheduler.snapshot().active_flows, 0);
    assert_eq!(scheduler.snapshot().total_queued_bytes, 0);
    assert_eq!(scheduler.runnable_flows(), 0);
    assert!(scheduler.debug_check_active_ring_consistency());
    assert_eq!(
        scheduler.enqueue_data(2, 0, Bytes::from_static(b"data"), now),
        AdmissionDecision::Admit
    );
    let temporary = scheduler.enqueue_data(2, 0, Bytes::from(vec![2; 16]), now);
    assert_eq!(temporary, AdmissionDecision::RejectFlowCap);
    assert_eq!(scheduler.snapshot().total_queued_bytes, 4);
    assert_eq!(scheduler.snapshot().enqueue_rejects, 2);
    assert!(scheduler.debug_check_active_ring_consistency());
}

#[tokio::test(start_paused = true)]
async fn largest_rpc_fits_the_ordinary_route_but_exceeds_every_fairshare_cap() {
    // Length, sequence, constructor, flags, connection ID and CRC take 28 bytes.
    let size = (1 << 24) - 28;
    for fairshare in [false, true] {
        let mut peer = Peer::with_routes(false, 0, 64 * 1024, 1);
        peer.fairshare.store(fairshare, Ordering::Relaxed);
        let (cid, mut rx) = peer.reg.register().await;
        sized_data(&mut peer, cid, size, 1);
        peer.send_chunk().await;
        if fairshare {
            assert!(
                matches!(timeout(DEADLINE, peer.commands.recv()).await.unwrap(),
                Some(WriterCommand::ControlAndFlush(p))
                if p == build_control_payload(RPC_CLOSE_CONN_U32, cid))
            );
            assert!(rx.is_closed() && rx.is_empty());
            assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 1);
        } else {
            expect_data(&mut rx, size, 1).await;
            assert!(!rx.is_closed());
            assert!(peer.commands.is_empty());
            assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 0);
        }
        assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 0);
        assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
        peer.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn below_and_at_the_limit_data_progresses_without_more_input() {
    for (slots, cap) in [(1, MIN_CAP), (768, 1536 * 1024), (2048, 2 * 1024 * 1024)] {
        let mut peer = Peer::with_routes(true, 0, 8192, slots);
        let (cid, mut rx) = peer.reg.register().await;
        for size in [cap - 4, cap] {
            sized_data(&mut peer, cid, size, 1);
            peer.send_chunk().await;
            expect_data(&mut rx, size, 1).await;
            assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
        }
        assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 0);
        assert!(peer.commands.is_empty());
        assert!(!rx.is_closed());
        peer.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_data_cannot_leave_a_gap_on_an_open_route() {
    for (slots, cap) in [(1, MIN_CAP), (768, 1536 * 1024), (2048, 2 * 1024 * 1024)] {
        for backpressure in [false, true] {
            let mut peer = Peer::with_routes(backpressure, 0, 8192, slots);
            let (cid, rx) = peer.reg.register().await;
            let (other, mut other_rx) = peer.reg.register().await;
            sized_data(&mut peer, cid, cap + 4, 1);
            peer.data(other, 10);
            peer.send_chunk().await;
            timeout(DEADLINE, receive_data(&mut other_rx, 10))
                .await
                .unwrap();
            let closed = rx.is_closed();
            let close = peer.commands.try_recv();
            // The neighboring response is a barrier for the late DATA too.
            peer.data(cid, 2);
            peer.data(other, 11);
            peer.send_chunk().await;
            timeout(DEADLINE, receive_data(&mut other_rx, 11))
                .await
                .unwrap();
            assert!(rx.is_empty(), "delivered DATA 2 after losing DATA 1");
            assert!(closed);
            assert!(matches!(close, Ok(WriterCommand::ControlAndFlush(p))
                if p == build_control_payload(RPC_CLOSE_CONN_U32, cid)));
            assert_eq!(peer.stats.get_me_route_drop_no_conn(), 1);
            assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 1);
            assert_eq!(peer.stats.get_me_route_drop_queue_full_high(), 1);
            assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 1);
            assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
            peer.stop().await;
        }
    }
}

async fn queued_prefix(backpressure: bool) -> (Peer, u64, mpsc::Receiver<MeResponse>) {
    let mut peer = Peer::with_routes(backpressure, 0, 8192, 1);
    let (cid, rx) = peer.reg.register().await;
    assert_eq!(
        peer.reg.route_nowait(cid, MeResponse::Ack(0)).await,
        RouteResult::Routed
    );
    peer.data(cid, 1);
    peer.deliver().await;
    assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 4);
    (peer, cid, rx)
}

#[tokio::test(start_paused = true)]
async fn temporary_backlog_can_drain_in_order_before_admission() {
    // The first DATA needs two 32 KiB grants. It is still queued when
    // the reader handles the second DATA, even with a healthy consumer.
    let first = 32 * 1024 + 4;
    for backpressure in [false, true] {
        for size in [MIN_CAP - first, MIN_CAP] {
            let mut peer = Peer::with_routes(backpressure, 0, 128 * 1024, 1);
            let (cid, mut rx) = peer.reg.register().await;
            sized_data(&mut peer, cid, first, 1);
            sized_data(&mut peer, cid, size, 2);
            peer.send_chunk().await;
            expect_data(&mut rx, first, 1).await;
            expect_data(&mut rx, size, 2).await;
            assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 0);
            assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
            assert!(peer.commands.is_empty());
            assert!(!rx.is_closed());
            peer.stop().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unrecoverable_overflow_reclaims_only_the_stalled_route() {
    for backpressure in [false, true] {
        for size in [MIN_CAP, MIN_CAP + 4] {
            let (mut peer, cid, mut rx) = queued_prefix(backpressure).await;
            let (other, mut other_rx) = peer.reg.register().await;
            sized_data(&mut peer, cid, size, 2);
            peer.data(other, 10);
            peer.send_chunk().await;
            timeout(DEADLINE, receive_data(&mut other_rx, 10))
                .await
                .unwrap();
            assert!(rx.is_closed());
            assert!(matches!(rx.try_recv(), Ok(MeResponse::Ack(0))));
            assert!(rx.recv().await.is_none());
            assert!(
                matches!(peer.commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
                if p == build_control_payload(RPC_CLOSE_CONN_U32, cid))
            );
            assert!(peer.commands.is_empty());
            assert_eq!(peer.stats.get_me_fair_enqueue_rejects_total(), 1);
            assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
            assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 1);
            assert_eq!(peer.stats.get_me_fair_backpressured_flows_gauge(), 0);
            peer.stop().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn deferred_data_cannot_revive_a_consumer_lost_during_dispatch() {
    let mut peer = Peer::with_routes(false, 0, 128 * 1024, 1);
    let (cid, rx) = peer.reg.register().await;
    drop(rx);
    let (other, mut other_rx) = peer.reg.register().await;
    sized_data(&mut peer, cid, 32 * 1024 + 4, 1);
    sized_data(&mut peer, cid, MIN_CAP, 2);
    peer.data(other, 10);
    peer.send_chunk().await;
    timeout(DEADLINE, receive_data(&mut other_rx, 10))
        .await
        .unwrap();
    assert_eq!(peer.stats.get_me_route_drop_channel_closed(), 1);
    assert_eq!(peer.stats.get_me_fair_active_flows_gauge(), 1);
    assert_eq!(peer.stats.get_me_fair_queued_bytes_gauge(), 0);
    assert!(
        matches!(peer.commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
        if p == build_control_payload(RPC_CLOSE_CONN_U32, cid))
    );
    assert!(peer.commands.is_empty());
    peer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn shedding_the_prefix_cannot_make_room_for_its_successor() {
    let reg = ConnRegistry::with_route_channel_capacity(1);
    let (cid, rx) = reg.register().await;
    assert_eq!(
        reg.route_nowait(cid, MeResponse::Ack(0)).await,
        RouteResult::Routed
    );
    let (tx, mut commands) = mpsc::channel(1);
    let mut streaks = HashMap::new();
    let stats = Stats::new();
    // Make the pass enter saturation just before dispatch and recover as
    // soon as the queued bytes are shed. The receiver has no free slot.
    let mut cfg = WorkerFairnessConfig {
        max_flow_queued_bytes: 16,
        max_total_queued_bytes: 24,
        ..Default::default()
    };
    cfg.pressure.evaluate_every_rounds = 1;
    cfg.pressure.transition_hysteresis_rounds = 2;
    let now = Instant::now();
    let mut scheduler = WorkerFairnessState::new(cfg, now);
    assert_eq!(
        scheduler.enqueue_data(cid, 0, Bytes::from(vec![1; 16]), now),
        AdmissionDecision::Admit
    );
    // Two runnable neighbors keep the pass going after the failed send,
    // allowing pressure to fall before the deferred admission.
    let (a, _a_rx) = reg.register().await;
    let (b, _b_rx) = reg.register().await;
    for id in [a, b] {
        assert_eq!(
            scheduler.enqueue_data(id, 0, Bytes::from_static(b"peer"), now),
            AdmissionDecision::Admit
        );
    }
    assert!(scheduler.needs_flow_drain(cid, 4));
    let deferred = Some((cid, 0, Bytes::from_static(b"next")));
    drain_fairness_scheduler(
        &mut scheduler,
        deferred,
        &reg,
        &tx,
        &mut streaks,
        true,
        0,
        &stats,
    )
    .await;
    assert_eq!(scheduler.snapshot().shed_drops, 1);
    assert_eq!(scheduler.pressure_state(), PressureState::Normal);
    assert!(rx.is_closed());
    assert!(!scheduler.has_flow(cid));
    assert_eq!(scheduler.snapshot().active_flows, 2);
    assert!(streaks.is_empty());
    assert!(
        matches!(commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
        if p == build_control_payload(RPC_CLOSE_CONN_U32, cid))
    );
}
