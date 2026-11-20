use super::*;
use crate::transport::middle_proxy::codec::RpcWriter;
use crate::transport::middle_proxy::registry::ConnMeta;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::error::TryRecvError;
use tokio_util::task::AbortOnDropHandle;

async fn send_data(writer: &mut RpcWriter, id: u64, number: u32) {
    let mut payload = [0; 20];
    payload[..4].copy_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
    payload[8..16].copy_from_slice(&id.to_le_bytes());
    payload[16..].copy_from_slice(&number.to_le_bytes());
    writer.send(&payload).await.unwrap();
}

pub(super) async fn receive_data(
    rx: &mut mpsc::Receiver<MeResponse>,
    number: u32,
) -> Arc<Semaphore> {
    let Some(MeResponse::Data {
        data,
        route_permit: Some(permit),
        ..
    }) = rx.recv().await
    else {
        panic!("missing DATA {number}");
    };
    assert_eq!(data.as_ref(), number.to_le_bytes());
    Arc::clone(permit._permit.semaphore())
}

async fn check_stalled_route(backpressure: bool, wait_ms: u64, full_writer: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    client.set_nodelay(true).unwrap();
    let mut peer = RpcWriter {
        writer: tokio::io::split(client).1,
        key: [1; 32],
        iv: [2; 16],
        seq_no: 0,
        crc_mode: RpcChecksumMode::Crc32,
        frame_buf: Vec::new(),
    };
    let reg = Arc::new(ConnRegistry::with_route_channel_capacity(1));
    let (slow, mut slow_rx) = reg.register().await;
    let (healthy, mut healthy_rx) = reg.register().await;
    let (tx, mut controls) = mpsc::channel(1);
    let _held = full_writer.then(|| tx.try_reserve().unwrap());
    reg.register_writer(1, tx.clone(), Arc::new(Semaphore::new(1)))
        .await;
    for id in [slow, healthy] {
        let meta = ConnMeta {
            target_dc: 2,
            client_addr: server.1,
            our_addr: addr,
            proto_flags: 0,
        };
        assert!(reg.bind_writer(id, 1, meta).await);
    }

    let stats = Arc::new(Stats::new());
    let cancel = CancellationToken::new();
    let reader = AbortOnDropHandle::new(tokio::spawn(reader_loop(
        tokio::io::split(server.0).0,
        peer.key,
        peer.iv,
        peer.crc_mode,
        reg.clone(),
        BytesMut::new(),
        BytesMut::new(),
        tx.clone(),
        Default::default(),
        Default::default(),
        stats.clone(),
        1,
        Default::default(),
        Default::default(),
        Arc::new(AtomicBool::new(backpressure)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(wait_ms)),
        cancel.clone(),
    )));

    // Each healthy response proves that the same reader finished the preceding RPC.
    send_data(&mut peer, slow, 0).await;
    let mut ack = [0; 16];
    ack[..12].copy_from_slice(&build_control_payload(RPC_SIMPLE_ACK_U32, slow));
    ack[12..].copy_from_slice(&42u32.to_le_bytes());
    peer.send(&ack).await.unwrap();
    send_data(&mut peer, healthy, 10).await;
    receive_data(&mut healthy_rx, 10).await;
    assert_eq!(stats.get_me_route_drop_queue_full_base(), 1);
    assert!(controls.is_empty());
    let budget = receive_data(&mut slow_rx, 0).await;
    let idle_permits = budget.available_permits();
    peer.send(&ack).await.unwrap();
    assert!(matches!(slow_rx.recv().await, Some(MeResponse::Ack(42))));

    send_data(&mut peer, slow, 1).await;
    send_data(&mut peer, slow, 2).await;
    send_data(&mut peer, healthy, 11).await;
    receive_data(&mut healthy_rx, 11).await;
    assert_eq!(stats.get_me_route_drop_queue_full(), 2);
    assert_eq!(
        stats.get_me_route_drop_queue_full_high(),
        u64::from(wait_ms > 0)
    );
    let closed_before_drain = slow_rx.is_closed();
    let close = controls.try_recv();
    assert!(budget.available_permits() < idle_permits);
    receive_data(&mut slow_rx, 1).await;
    assert_eq!(budget.available_permits(), idle_permits);

    send_data(&mut peer, slow, 3).await;
    send_data(&mut peer, healthy, 12).await;
    receive_data(&mut healthy_rx, 12).await;
    let late = slow_rx.try_recv();
    assert!(
        matches!(late, Err(TryRecvError::Disconnected)),
        "DATA after missing frame 2, backpressure={backpressure}, wait_ms={wait_ms}: {late:?}"
    );
    assert!(closed_before_drain);
    assert_eq!(reg.active_conn_ids().await, vec![healthy]);
    assert_eq!(stats.get_me_route_drop_no_conn(), 1);
    if full_writer {
        assert!(matches!(close, Err(TryRecvError::Empty)));
    } else {
        assert!(matches!(close, Ok(WriterCommand::ControlAndFlush(payload))
            if payload == build_control_payload(RPC_CLOSE_CONN_U32, slow)));
    }
    cancel.cancel();
    reader.await.unwrap().unwrap();
}

#[tokio::test]
async fn ordinary_data_gap_terminates_only_the_stalled_route() {
    for backpressure in [false, true] {
        for wait_ms in [0, 2] {
            tokio::time::timeout(
                Duration::from_secs(2),
                check_stalled_route(backpressure, wait_ms, false),
            )
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn full_control_queue_does_not_prevent_local_termination() {
    tokio::time::timeout(Duration::from_secs(2), check_stalled_route(true, 2, true))
        .await
        .unwrap();
}

#[tokio::test]
async fn last_data_attempt_can_still_deliver_in_order() {
    let reg = ConnRegistry::with_route_channel_capacity(1);
    let (id, mut rx) = reg.register().await;
    let data = |number: u32| Bytes::copy_from_slice(&number.to_le_bytes());
    assert_eq!(
        route_data_with_retry(&reg, id, 0, data(1), 0).await,
        RouteResult::Routed
    );
    let mut retry = tokio_test::task::spawn(route_data_with_retry(&reg, id, 0, data(2), 0));
    assert!(retry.poll().is_pending());
    assert!(retry.poll().is_pending());
    receive_data(&mut rx, 1).await;
    assert_eq!(retry.poll(), std::task::Poll::Ready(RouteResult::Routed));
    receive_data(&mut rx, 2).await;
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
}
