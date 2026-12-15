use super::*;
use crate::protocol::constants::RPC_FLAG_QUICKACK;
use crate::protocol::framing::encode_intermediate_header;
use crate::proxy::route_mode::cutover_stagger_delay;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    RoundTrip,
    Unchanged,
    SenderDropped,
    Direct,
    RoundTripThenDirect,
}

// No yield between publications on this paused current-thread runtime.
fn round_trip(routes: &RouteRuntimeController) {
    let direct = routes.set_mode(RelayRouteMode::Direct).unwrap();
    let middle = routes.set_mode(RelayRouteMode::Middle).unwrap();
    assert_eq!((direct.generation, middle.generation), (1, 2));
}

async fn split_frame(split: usize, change: Change) {
    let mut upload = Upload::new(4_000).await;
    let relay = &mut upload.relay;
    let stats = relay.stats.clone();
    let writer_capacity = upload.writer_bytes.available_permits();
    // At the payload split, treating the remaining eight bytes as a new
    // frame would silently turn the first payload into a four-byte one.
    let first = [0x61, 0x62, 0x63, 0x64, 4, 0, 0, 0, 1, 2, 3, 4];
    let second = [0x52; 8];
    let frames = [(first.as_slice(), true), (second.as_slice(), false)];
    let mut wire = Vec::new();
    for (payload, quickack) in frames {
        wire.extend(
            encode_intermediate_header(payload.len(), quickack)
                .unwrap()
                .to_le_bytes(),
        );
        wire.extend(payload);
    }
    let encrypted = relay.cipher.encrypt(&wire);
    relay.client.write_all(&encrypted[..split]).await.unwrap();
    settle_ready_work().await;
    assert_eq!(relay.buffers.in_use(), usize::from(split > 4));
    assert!(upload.writer.is_empty());
    assert_eq!(stats.get_user_quota_used(USER), FRAME);

    match change {
        Change::RoundTrip => round_trip(&relay.routes),
        Change::Unchanged => assert!(relay.routes.set_mode(RelayRouteMode::Middle).is_none()),
        Change::SenderDropped => relay.routes = RouteRuntimeController::new(RelayRouteMode::Middle),
        Change::Direct | Change::RoundTripThenDirect => {
            if change == Change::RoundTripThenDirect {
                round_trip(&relay.routes);
                settle_ready_work().await;
                assert_eq!(stats.get_route_cutover_parked_middle_total(), 0);
            }
            relay.routes.set_mode(RelayRouteMode::Direct).unwrap();
        }
    }
    // Let the notification run with the remainder still unavailable.
    let start = tokio::time::Instant::now();
    settle_ready_work().await;
    let charged = if matches!(change, Change::Direct | Change::RoundTripThenDirect) {
        assert_eq!(stats.get_route_cutover_parked_middle_current(), 1);
        assert_eq!(relay.buffers.in_use(), 0);
        let generation = relay.routes.snapshot().generation;
        if change == Change::RoundTripThenDirect {
            // A return after the decision cannot revive the discarded read.
            relay.routes.set_mode(RelayRouteMode::Middle).unwrap();
        }
        assert!(matches!(
            relay.finish_with_deadline(Duration::from_secs(3)).await,
            Err(ProxyError::RouteSwitched)
        ));
        assert_eq!(start.elapsed(), cutover_stagger_delay(0xB5, generation));
        FRAME
    } else {
        assert_eq!(stats.get_route_cutover_parked_middle_total(), 0);
        assert_eq!(relay.buffers.in_use(), usize::from(split > 4));
        relay.client.write_all(&encrypted[split..]).await.unwrap();
        for (payload, quickack) in frames {
            let Ok(Some(WriterCommand::ProxyReq(request))) =
                timeout(Duration::from_secs(1), upload.writer.recv()).await
            else {
                panic!(
                    "expected DATA after split at {split}, desync closes: {}",
                    stats.get_relay_protocol_desync_close_total()
                );
            };
            assert_eq!(request.conn_id, relay.conn_id);
            assert_eq!(request.payload.as_ref(), payload);
            assert_eq!(request.proto_flags & RPC_FLAG_QUICKACK != 0, quickack);
        }
        relay.client.shutdown().await.unwrap();
        relay.finish().await.unwrap();
        FRAME + (first.len() + second.len()) as u64
    };
    assert!(
        matches!(upload.writer.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
        if p == build_control_payload(RPC_CLOSE_EXT_U32, relay.conn_id))
    );
    assert!(upload.writer.is_empty());
    assert_eq!(stats.get_route_cutover_parked_middle_current(), 0);
    assert_eq!(stats.get_relay_protocol_desync_close_total(), 0);
    assert_eq!(stats.get_user_quota_used(USER), charged);
    assert_eq!(stats.get_user_total_octets(USER), charged);
    assert_eq!(relay.buffers.in_use(), 0);
    assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
    assert_eq!(upload.writer_bytes.available_permits(), writer_capacity);
}

#[tokio::test(start_paused = true)]
async fn round_trip_preserves_partial_header() {
    split_frame(2, Change::RoundTrip).await;
}

#[tokio::test(start_paused = true)]
async fn round_trip_preserves_partial_payload() {
    split_frame(8, Change::RoundTrip).await;
}

#[tokio::test(start_paused = true)]
async fn unchanged_mode_preserves_partial_frames() {
    for split in [2, 8] {
        split_frame(split, Change::Unchanged).await;
    }
}

#[tokio::test(start_paused = true)]
async fn closed_route_watch_preserves_partial_frames() {
    for split in [2, 8] {
        split_frame(split, Change::SenderDropped).await;
    }
}

#[tokio::test(start_paused = true)]
async fn direct_cutover_discards_partial_frames_and_closes_once() {
    for split in [2, 8] {
        split_frame(split, Change::Direct).await;
        split_frame(split, Change::RoundTripThenDirect).await;
    }
}

#[tokio::test(start_paused = true)]
async fn round_trip_does_not_restart_the_legacy_read_timeout() {
    let mut config = ProxyConfig::default();
    config.timeouts.relay_idle_policy_v2_enabled = false;
    let mut upload = Upload::with_buffers(config, Arc::new(BufferPool::new())).await;
    let relay = &mut upload.relay;
    let partial = relay.cipher.encrypt(&[12, 0, 0, 0, 1, 2, 3, 4]);
    relay.client.write_all(&partial).await.unwrap();
    let start = tokio::time::Instant::now();
    settle_ready_work().await;
    assert_eq!(relay.buffers.in_use(), 1);
    // The fixture sets a 120 s read timeout. Only the original timer should fire.
    tokio::time::sleep(Duration::from_secs(110)).await;
    round_trip(&relay.routes);
    let result = relay.finish_with_deadline(Duration::from_secs(11)).await;
    assert!(matches!(result, Err(ProxyError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut));
    assert_eq!(start.elapsed(), Duration::from_secs(120));
    assert!(upload.writer.is_empty());
    assert_eq!(relay.buffers.in_use(), 0);
    assert_eq!(relay.stats.get_user_quota_used(USER), FRAME);
}
