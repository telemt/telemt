use super::data_continuity::receive_data;
use super::head_of_line::{Input, data};
use super::*;
use crate::transport::middle_proxy::codec::build_rpc_frame;
use crate::transport::middle_proxy::pool_writer_security_tests::make_pool;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use tokio::time::{Instant, timeout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reload {
    Disable,
    DisableWithEmptyTail,
    Reenable,
}

async fn check_reload(wait_ms: u64, backpressure: bool, reload: Reload) {
    let reenable = reload == Reload::Reenable;
    let empty_tail = reload == Reload::DisableWithEmptyTail;
    let pool = make_pool().await;
    let set_fairshare = |enabled| {
        pool.update_runtime_transport_policy(
            Default::default(),
            backpressure,
            enabled,
            25,
            120,
            80,
            wait_ms,
        );
    };
    set_fairshare(true);
    let policy = &pool.transport_policy;
    let reg = pool.registry();
    let mut blocked = Vec::new();
    let tags: &[u32] = if reenable { &[10, 20] } else { &[10] };
    for &tag in tags {
        let (id, rx) = reg.register().await;
        for _ in 0..rx.max_capacity() {
            assert_eq!(
                reg.route_nowait(id, MeResponse::Ack(0)).await,
                RouteResult::Routed
            );
        }
        blocked.push((id, rx, tag));
    }
    let input = Input::default();
    let stats = Arc::new(Stats::new());
    let cancel = CancellationToken::new();
    let (tx, commands) = mpsc::channel(4);
    let key = [1; 32];
    let mut iv = [2; 16];
    let reader = reader_loop(
        &input,
        key,
        iv,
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
        policy.me_route_backpressure_enabled.clone(),
        policy.me_route_fairshare_enabled.clone(),
        policy.me_reader_route_data_wait_ms.clone(),
        cancel.clone(),
    );
    tokio::pin!(reader);
    let mut seq = 0;
    let mut send = async |reader: Pin<&mut _>, payload: &[u8]| {
        let mut bytes = build_rpc_frame(seq, payload, RpcChecksumMode::Crc32);
        seq += 1;
        while !bytes.len().is_multiple_of(16) {
            bytes.extend(4u32.to_le_bytes());
        }
        AesCbc::new(key, iv).encrypt_in_place(&mut bytes).unwrap();
        iv = *bytes.last_chunk().unwrap();
        input.pass(reader, &bytes, || {}).await;
    };

    // Keep at most half the tracked flows blocked. A majority can trigger
    // the separate shedding policy and close a route after three stalls.
    let (healthy, mut healthy_rx) = reg.register().await;
    let (other, mut other_rx) = reg.register().await;
    send(reader.as_mut(), &data(healthy, 1)).await;
    receive_data(&mut healthy_rx, 1).await;
    send(reader.as_mut(), &data(other, 0)).await;
    receive_data(&mut other_rx, 0).await;

    for (id, _, tag) in &blocked {
        send(reader.as_mut(), &data(*id, tag + 1)).await;
    }
    let queued = 4 * blocked.len() as u64;
    assert_eq!(stats.get_me_fair_queued_bytes_gauge(), queued);
    set_fairshare(false);
    // The pending read already sampled the old policy. Complete it with a
    // healthy flow while all earlier DATA is still blocked.
    send(reader.as_mut(), &data(other, 1)).await;
    receive_data(&mut other_rx, 1).await;
    let rounds = stats.get_me_fair_scheduler_rounds_total();
    send(reader.as_mut(), &data(other, 2)).await;
    receive_data(&mut other_rx, 2).await;
    assert_eq!(stats.get_me_fair_scheduler_rounds_total(), rounds);

    for (id, rx, tag) in &mut blocked {
        // Free just one slot and supply DATA before the idle retry can run.
        assert!(matches!(rx.try_recv(), Ok(MeResponse::Ack(0))));
        let second = data(*id, *tag + 2);
        let payload = if empty_tail { &second[..16] } else { &second };
        send(reader.as_mut(), payload).await;
        assert_eq!(rx.len(), rx.max_capacity());
        assert_eq!(
            stats.get_me_fair_queued_bytes_gauge(),
            if empty_tail { 0 } else { queued }
        );
    }
    if reenable {
        set_fairshare(true);
        send(reader.as_mut(), &data(other, 3)).await;
        receive_data(&mut other_rx, 3).await;
        for (id, _, tag) in &blocked {
            send(reader.as_mut(), &data(*id, tag + 3)).await;
        }
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 2 * queued);
    }
    for (_, rx, tag) in &mut blocked {
        for _ in 1..rx.max_capacity() {
            assert!(matches!(rx.try_recv(), Ok(MeResponse::Ack(0))));
        }
        receive_data(rx, *tag + 1).await;
        assert!(rx.is_empty());
    }
    // Supply no further input until the timer has delivered the entire backlog.
    let start = Instant::now();
    poll_fn(|cx| {
        assert!(reader.as_mut().poll(cx).is_pending());
        if blocked.iter().all(|(_, rx, _)| !rx.is_empty()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(start.elapsed(), Duration::from_millis(wait_ms.max(1)));
    assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 0);
    let rounds = stats.get_me_fair_scheduler_rounds_total();
    for (id, rx, tag) in &mut blocked {
        if empty_tail {
            assert!(
                matches!(rx.try_recv(), Ok(MeResponse::Data { data, route_permit: Some(_), .. }) if data.is_empty())
            );
        } else {
            receive_data(rx, *tag + 2).await;
        }
        if reenable {
            receive_data(rx, *tag + 3).await;
        }
        assert!(rx.is_empty());
        let next = *tag + if reenable { 4 } else { 3 };
        send(reader.as_mut(), &data(*id, next)).await;
        receive_data(rx, next).await;
        assert!(rx.is_empty() && !rx.is_closed());
    }
    assert_eq!(
        stats.get_me_fair_scheduler_rounds_total() > rounds,
        reenable
    );
    assert_eq!(
        stats.get_me_fair_active_flows_gauge(),
        blocked.len() as u64 + 2
    );
    assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 0);
    assert_eq!(stats.get_me_fair_enqueue_rejects_total(), 0);
    assert_eq!(stats.get_me_fair_shed_drops_total(), 0);
    assert_eq!(stats.get_me_fair_backpressured_flows_gauge(), 0);
    assert_eq!(stats.get_me_route_drop_no_conn(), 0);
    assert_eq!(stats.get_me_route_drop_channel_closed(), 0);
    assert!(other_rx.is_empty() && healthy_rx.is_empty() && commands.is_empty());
    cancel.cancel();
    reader.await.unwrap();
}

async fn check_modes(reload: Reload) {
    for backpressure in [false, true] {
        for wait_ms in [0, 2] {
            timeout(
                Duration::from_secs(1),
                check_reload(wait_ms, backpressure, reload),
            )
            .await
            .expect("reader made no progress");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn disabling_fairshare_preserves_pending_data_order() {
    check_modes(Reload::Disable).await;
}

#[tokio::test(start_paused = true)]
async fn disabling_fairshare_retries_an_empty_data_frame_without_more_input() {
    check_modes(Reload::DisableWithEmptyTail).await;
}

#[tokio::test(start_paused = true)]
async fn toggling_fairshare_preserves_both_queues() {
    check_modes(Reload::Reenable).await;
}
