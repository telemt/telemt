//! Offline timing fixture for one ME reader and its bound routes.

use super::*;
use crate::config::GeneralConfig;
use crate::transport::middle_proxy::codec::build_rpc_frame;
use crate::transport::middle_proxy::registry::ConnMeta;
use std::cell::Cell;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};

const KEY: [u8; 32] = [1; 32];
const IV: [u8; 16] = [2; 16];
const HEALTHY: usize = 4;
const RPC_BYTES: usize = 32;

// The driver and reader share one task. Returning to read after a single RPC
// marks the end of its pass, including the last dispatch or queue-full yield.
#[derive(Default)]
pub(super) struct Input {
    frame: Cell<Option<[u8; RPC_BYTES]>>,
    waiting: Cell<bool>,
}

impl AsyncRead for &Input {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(frame) = self.frame.take() {
            buf.put_slice(&frame);
            Poll::Ready(Ok(()))
        } else {
            // The driver polls the reader directly when supplying the next frame.
            self.waiting.set(true);
            Poll::Pending
        }
    }
}

impl Input {
    pub(super) async fn pass(
        &self,
        mut reader: Pin<&mut (impl Future<Output = Result<()>> + ?Sized)>,
        frame: &[u8],
        mut observe: impl FnMut(),
    ) -> Duration {
        self.frame.set(Some(frame.try_into().unwrap()));
        self.waiting.set(false);
        let start = Instant::now();
        poll_fn(|cx| {
            assert!(reader.as_mut().poll(cx).is_pending(), "reader exited early");
            observe();
            if self.waiting.get() {
                Poll::Ready(start.elapsed())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

struct Flow {
    id: u64,
    rx: mpsc::Receiver<MeResponse>,
}

impl Flow {
    async fn bind(reg: &ConnRegistry) -> Self {
        let (id, rx) = reg.register().await;
        let meta = ConnMeta {
            target_dc: 2,
            client_addr: "127.0.0.1:10000".parse().unwrap(),
            our_addr: "127.0.0.1:443".parse().unwrap(),
            proto_flags: 0,
        };
        assert!(reg.bind_writer(id, 1, meta).await);
        Self { id, rx }
    }

    fn expect_data(&mut self, number: u32) {
        assert!(matches!(self.rx.try_recv(),
            Ok(MeResponse::Data { data, route_permit: Some(_), .. })
            if data.as_ref() == number.to_le_bytes()));
        assert!(self.rx.is_empty());
    }
}

pub(super) fn data(id: u64, number: u32) -> [u8; 20] {
    let mut payload = [0; 20];
    payload[..4].copy_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
    payload[8..16].copy_from_slice(&id.to_le_bytes());
    payload[16..].copy_from_slice(&number.to_le_bytes());
    payload
}

fn encrypted_input(slow: &[Flow], healthy: &[Flow], ack: u64, probes: usize) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut append = |payload: &[u8]| {
        let seq = (wire.len() / RPC_BYTES) as i32;
        wire.extend(build_rpc_frame(seq, payload, RpcChecksumMode::Crc32));
        while !wire.len().is_multiple_of(RPC_BYTES) {
            wire.extend(4u32.to_le_bytes());
        }
    };
    for flow in slow {
        append(&data(flow.id, 0));
    }
    // Reserve the last probe for after the idle backlog drain.
    for i in 0..=probes {
        append(&data(healthy[i % HEALTHY].id, i as u32));
        append(&build_control_payload(RPC_PING_U32, i as u64));
        let mut payload = [0; 16];
        payload[..12].copy_from_slice(&build_control_payload(RPC_SIMPLE_ACK_U32, ack));
        payload[12..].copy_from_slice(&(i as u32).to_le_bytes());
        append(&payload);
    }
    AesCbc::new(KEY, IV).encrypt_in_place(&mut wire).unwrap();
    wire
}

#[derive(Default)]
struct Samples {
    passes: Vec<Duration>,
    data: Vec<Duration>,
    pong: Vec<Duration>,
    ack: Vec<Duration>,
}

impl Samples {
    async fn probe(
        &mut self,
        input: &Input,
        mut reader: Pin<&mut impl Future<Output = Result<()>>>,
        group: &[u8],
        healthy: &mut Flow,
        commands: &mut mpsc::Receiver<WriterCommand>,
        ack: &mut Flow,
        i: usize,
    ) {
        // All three RPCs are ready together. Observe output queues after each
        // poll, including polls that suspended partway through a fairshare pass.
        let mut delivery = [None; 3];
        let start = Instant::now();
        for rpc in group.chunks_exact(RPC_BYTES) {
            let elapsed = input
                .pass(reader.as_mut(), rpc, || {
                    let ready = [
                        !healthy.rx.is_empty(),
                        !commands.is_empty(),
                        !ack.rx.is_empty(),
                    ];
                    for (time, ready) in delivery.iter_mut().zip(ready) {
                        if ready && time.is_none() {
                            *time = Some(start.elapsed());
                        }
                    }
                })
                .await;
            self.passes.push(elapsed);
        }
        let [data, pong, confirm] = delivery.map(Option::unwrap);
        self.data.push(data);
        self.pong.push(pong);
        self.ack.push(confirm);
        healthy.expect_data(i as u32);
        assert!(
            matches!(commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
            if p == build_control_payload(RPC_PONG_U32, i as u64))
        );
        assert!(matches!(ack.rx.try_recv(), Ok(MeResponse::Ack(n)) if n == i as u32));
        assert!(commands.is_empty() && ack.rx.is_empty());
    }
}

fn percentiles(values: &mut [Duration]) -> [u128; 3] {
    values.sort_unstable();
    [50, 95, 99].map(|p| values[(p * values.len()).div_ceil(100) - 1].as_nanos())
}

async fn measure(
    blocked: usize,
    fair: bool,
    wait_ms: u64,
    probes: usize,
    paused: bool,
) -> [Duration; 3] {
    let defaults = GeneralConfig::default();
    let reg = Arc::new(ConnRegistry::with_route_channel_capacity(
        defaults.me_route_channel_capacity,
    ));
    let (tx, mut commands) = mpsc::channel(blocked + 1);
    reg.register_writer(1, tx.clone(), Arc::new(Semaphore::new(1)))
        .await;
    let mut slow = Vec::new();
    for _ in 0..blocked {
        let flow = Flow::bind(&reg).await;
        // Hold all slots while leaving the byte budget available.
        for _ in 0..flow.rx.max_capacity() {
            assert_eq!(
                reg.route_nowait(flow.id, MeResponse::Ack(0)).await,
                RouteResult::Routed
            );
        }
        slow.push(flow);
    }
    let mut healthy = Vec::new();
    for _ in 0..HEALTHY {
        healthy.push(Flow::bind(&reg).await);
    }
    let mut ack = Flow::bind(&reg).await;
    let wire = encrypted_input(&slow, &healthy, ack.id, probes);
    let (seed, groups) = wire.split_at(blocked * RPC_BYTES);
    let mut groups = groups.chunks_exact(3 * RPC_BYTES);

    let input = Input::default();
    let stats = Arc::new(Stats::new());
    let cancel = CancellationToken::new();
    let reader = reader_loop(
        &input,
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
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(fair)),
        Arc::new(AtomicU64::new(wait_ms)),
        cancel.clone(),
    );
    tokio::pin!(reader);

    let mut slowest = Duration::ZERO;
    let start = Instant::now();
    for frame in seed.chunks_exact(RPC_BYTES) {
        slowest = slowest.max(input.pass(reader.as_mut(), frame, || {}).await);
    }
    let buildup = start.elapsed();
    let seed_full = stats.get_me_route_drop_queue_full();
    let closed = commands.len();
    assert_eq!(closed, if fair { 0 } else { blocked });
    for flow in slow.iter().take(closed) {
        assert!(
            matches!(commands.try_recv(), Ok(WriterCommand::ControlAndFlush(p))
            if p == build_control_payload(RPC_CLOSE_CONN_U32, flow.id))
        );
    }
    let mut samples = Samples::default();
    let start = Instant::now();
    for i in 0..probes {
        samples
            .probe(
                &input,
                reader.as_mut(),
                groups.next().unwrap(),
                &mut healthy[i % HEALTHY],
                &mut commands,
                &mut ack,
                i,
            )
            .await;
    }
    let elapsed = start.elapsed();
    let full = stats.get_me_route_drop_queue_full();
    let queued = stats.get_me_fair_queued_bytes_gauge();
    assert_eq!(queued, if fair { 4 * blocked as u64 } else { 0 });
    if !fair {
        assert_eq!(full, blocked as u64);
    }
    // For simultaneous arrivals include the blocked prefix, excluding the
    // driver's work checking close commands between the prefix and the probes.
    let first = [samples.data[0], samples.pong[0], samples.ack[0]].map(|dt| buildup + dt);

    // Free one slot per flow. Leave the input idle until the normal retry
    // timer drains every retained frame, even when that takes several passes.
    let start = Instant::now();
    for flow in &mut slow {
        assert!(matches!(flow.rx.try_recv(), Ok(MeResponse::Ack(0))));
    }
    if queued > 0 {
        timeout(
            Duration::from_secs(2),
            poll_fn(|cx| {
                assert!(reader.as_mut().poll(cx).is_pending());
                if stats.get_me_fair_queued_bytes_gauge() == 0 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .unwrap();
    }
    let recovery = start.elapsed();
    let mut after = Samples::default();
    after
        .probe(
            &input,
            reader.as_mut(),
            groups.next().unwrap(),
            &mut healthy[probes % HEALTHY],
            &mut commands,
            &mut ack,
            probes,
        )
        .await;
    cancel.cancel();
    reader.await.unwrap();
    for flow in &mut slow {
        for _ in 1..flow.rx.max_capacity() {
            assert!(matches!(flow.rx.try_recv(), Ok(MeResponse::Ack(0))));
        }
        assert_eq!(flow.rx.is_closed(), !fair);
        if fair {
            flow.expect_data(0);
        }
        assert!(flow.rx.is_empty());
    }
    assert_eq!(stats.get_me_route_drop_queue_full(), full);
    assert_eq!(stats.get_me_route_drop_no_conn(), 0);
    assert_eq!(stats.get_me_route_drop_channel_closed(), 0);
    assert_eq!(stats.get_me_fair_enqueue_rejects_total(), 0);
    assert_eq!(stats.get_me_fair_shed_drops_total(), 0);
    assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 0);
    if fair {
        assert_eq!(
            stats.get_me_fair_deficit_grants_total(),
            full + (blocked + probes + 1) as u64
        );
    }
    for id in reg.active_conn_ids().await {
        reg.unregister(id).await;
    }

    // Every failed dispatch here exhausted three attempts. A successful
    // dispatch never had to wait because capacity only changed between passes.
    if paused {
        let failed = Duration::from_millis(3 * wait_ms);
        assert_eq!(buildup, failed * seed_full as u32);
        assert_eq!(elapsed, failed * (full - seed_full) as u32);
        assert_eq!(after.data[0], Duration::ZERO);
    }
    if probes == 1 {
        return first;
    }
    println!(
        "HOL {}",
        serde_json::json!({
            "paused": paused, "fair": fair, "blocked": blocked, "wait_ms": wait_ms, "probes": probes,
            "buildup_ns": buildup.as_nanos(), "max_seed_pass_ns": slowest.as_nanos(),
            "first_ns": first.map(|dt| dt.as_nanos()),
            "seed_full": seed_full, "probe_full": full - seed_full, "retries": 2 * full,
            "closed": closed, "recovered": blocked - closed, "queued_bytes": queued,
            "probes_ns": elapsed.as_nanos(), "pass_ns": percentiles(&mut samples.passes),
            "data_ns": percentiles(&mut samples.data), "pong_ns": percentiles(&mut samples.pong),
            "ack_ns": percentiles(&mut samples.ack), "recovery_ns": recovery.as_nanos(),
            "after_ns": after.data[0].as_nanos(),
        })
    );
    first
}

#[tokio::test(start_paused = true)]
async fn shared_reader_recovers_after_slots_reopen() {
    let direct = measure(4, false, 2, 8, true).await;
    let fair = measure(4, true, 2, 8, true).await;
    assert_eq!(direct, [Duration::from_millis(24); 3]);
    assert_eq!(fair, [84, 84, 108].map(Duration::from_millis));
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement of backlog and timer scaling, run alone with --nocapture"]
async fn shared_reader_timer_scaling() {
    for (blocked, wait_ms) in [
        (0, 2),
        (1, 2),
        (4, 2),
        (16, 2),
        (64, 2),
        (127, 2),
        (128, 2),
        (256, 2),
        (128, 0),
        (128, 20),
    ] {
        for fair in [false, true] {
            measure(blocked, fair, wait_ms, 128, true).await;
        }
    }
}

#[tokio::test]
#[ignore = "release wall-clock measurement, run alone with --nocapture"]
async fn shared_reader_wall_clock() {
    for (blocked, wait_ms) in [(0, 2), (1, 2), (4, 2), (128, 0)] {
        for fair in [false, true] {
            measure(blocked, fair, wait_ms, 128, false).await;
        }
        // Fresh routes put both policies behind the same blocked prefix on
        // every sample, even though ordinary routing closes those flows.
        if wait_ms > 0 {
            let mut fresh = Vec::new();
            for _ in 0..24 {
                for fair in [false, true] {
                    let times = measure(blocked, fair, wait_ms, 1, false).await;
                    fresh.push(times.map(|dt| dt.as_nanos()));
                }
            }
            println!("FRESH {blocked} {}", serde_json::to_string(&fresh).unwrap());
        }
    }
}
