use super::data_continuity::receive_data;
use super::*;
use crate::transport::middle_proxy::MePool;
use crate::transport::middle_proxy::codec::build_rpc_frame;
use crate::transport::middle_proxy::pool_writer_security_tests::make_pool;
use tokio::time::{Instant, sleep};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stall {
    Bytes,
    Slot,
    BytesThenSlot,
}

fn data() -> MeResponse {
    MeResponse::Data {
        flags: 0,
        data: Bytes::from_static(&[0; 4]),
        route_permit: None,
    }
}

async fn check_reader(
    pool: &MePool,
    (stall, wait_ms, expected_ms): (Stall, u64, u64),
    fairshare: bool,
    backpressure: bool,
    (base, high, watermark): (u64, u64, u8),
) {
    pool.update_runtime_transport_policy(
        Default::default(),
        backpressure,
        fairshare,
        base,
        high,
        watermark,
        wait_ms,
    );
    let policy = &pool.transport_policy;
    let reg = pool.registry();
    let (cid, mut rx) = reg.register().await;
    let mut held = None;
    if stall != Stall::Slot {
        assert_eq!(reg.route_nowait(cid, data()).await, RouteResult::Routed);
        let budget = receive_data(&mut rx, 0).await;
        let permits = budget.available_permits() as u32;
        held = Some(budget.try_acquire_many_owned(permits).unwrap());
    }
    if stall != Stall::Bytes {
        for _ in 0..rx.max_capacity() {
            assert_eq!(
                reg.route_nowait(cid, MeResponse::Ack(1)).await,
                RouteResult::Routed
            );
        }
    }

    // Verify that the profile timers actually changed on the same blocked route.
    let start = Instant::now();
    assert_eq!(reg.route(cid, data()).await, RouteResult::QueueFullHigh);
    let profile_ms = if stall == Stall::Slot { high } else { base };
    assert_eq!(start.elapsed(), Duration::from_millis(profile_ms));

    // One encrypted DATA RPC followed by EOF isolates one dispatch even with fairshare retries.
    let mut payload = [0; 20];
    payload[..4].copy_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
    payload[8..16].copy_from_slice(&cid.to_le_bytes());
    let mut frame = build_rpc_frame(0, &payload, RpcChecksumMode::Crc32);
    AesCbc::new([1; 32], [2; 16])
        .encrypt_in_place(&mut frame)
        .unwrap();
    let stats = Arc::new(Stats::new());
    let (tx, _commands) = mpsc::channel(1);
    let reader = reader_loop(
        frame.as_slice(),
        [1; 32],
        [2; 16],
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
        CancellationToken::new(),
    );
    let start = Instant::now();
    let (result, ()) = tokio::join!(reader, async {
        if stall == Stall::BytesThenSlot {
            sleep(Duration::from_millis(wait_ms - 1)).await;
            drop(held.take());
        }
    });
    assert!(matches!(result, Err(ProxyError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof));
    assert_eq!(
        start.elapsed(),
        Duration::from_millis(expected_ms),
        "{stall:?} wait={wait_ms} fairshare={fairshare} backpressure={backpressure} base={base} high={high} watermark={watermark}"
    );
    let base_label = stall == Stall::Slot && wait_ms == 0;
    assert_eq!(stats.get_me_route_drop_queue_full(), 1);
    assert_eq!(
        stats.get_me_route_drop_queue_full_base(),
        u64::from(base_label)
    );
    assert_eq!(
        stats.get_me_route_drop_queue_full_high(),
        u64::from(!base_label)
    );
    assert_eq!(
        stats.get_me_fair_downstream_stalls_total(),
        u64::from(fairshare && backpressure)
    );
    assert_eq!(
        stats.get_me_fair_queued_bytes_gauge(),
        4 * u64::from(fairshare)
    );
    assert_eq!(rx.is_closed(), !fairshare);
    reg.unregister(cid).await;
}

#[tokio::test(start_paused = true)]
async fn reader_data_wait_is_independent_of_the_registry_timeout_profile() {
    let pool = make_pool().await;
    let profiles = [
        (25, 120, 80),
        (1, 120, 80),
        (25, 5000, 80),
        (25, 120, 1),
        (25, 120, 100),
    ];
    // (blocked stage, configured wait, elapsed ms). In the mixed case bytes become
    // available 1 ms before expiry, then all three slot waits run to completion.
    let cases = [
        (Stall::Bytes, 0, 0),
        (Stall::Slot, 0, 0),
        (Stall::Bytes, 2, 6),
        (Stall::Slot, 2, 6),
        (Stall::BytesThenSlot, 2, 7),
        (Stall::Bytes, 20, 60),
        (Stall::Slot, 20, 60),
        (Stall::BytesThenSlot, 20, 79),
    ];
    for fairshare in [false, true] {
        for backpressure in [false, true] {
            for profile in profiles {
                for case in cases {
                    check_reader(&pool, case, fairshare, backpressure, profile).await;
                }
            }
        }
    }
}
