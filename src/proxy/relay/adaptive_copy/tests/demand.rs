use super::*;

const FRAME: usize = 8192;
const TOTAL: usize = 10 * 1024 * 1024;
const USER: &str = "direct-demand";

fn client(
    sink: &Arc<Mutex<SinkState>>,
    counters: &Arc<SharedCounters>,
    stats: &Arc<Stats>,
) -> WritePressureIo<StatsIo<Sink>> {
    let inner = StatsIo::new(
        Sink(sink.clone()),
        counters.clone(),
        stats.clone(),
        USER.to_owned(),
        Some(TOTAL as u64),
        Arc::new(AtomicBool::new(false)),
        Instant::now(),
    );
    WritePressureIo::new(inner, counters.clone())
}

fn wake_sink(sink: &Mutex<SinkState>, allowance: usize) {
    let waker = {
        let mut state = sink.lock().unwrap();
        state.allowance = allowance;
        state.waker.take().expect("blocked writer must register")
    };
    waker.wake();
}

/// Release exactly one successful write after each group of readiness notifications.
fn replay(input: &[u8], max_write: usize, retries: usize) -> RelaySignalSample {
    let counters = Arc::new(SharedCounters::new());
    let stats = Arc::new(Stats::new());
    let sink = SinkState::new(if retries == 0 { usize::MAX } else { 0 }, max_write);
    let mut writer = client(&sink, &counters, &stats);
    let mut reader = AdaptiveBufReader::new(input, AdaptiveBufferState::new(FRAME));
    let mut copy = std::pin::pin!(copy_with_flush(&mut reader, &mut writer));
    let wake = Arc::new(WakeCount::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    let writes = input.len() / max_write;
    for _ in 0..writes {
        for attempt in 0..retries {
            assert!(copy.as_mut().poll(&mut cx).is_pending());
            wake_sink(&sink, if attempt + 1 == retries { max_write } else { 0 });
        }
    }
    assert!(matches!(copy.as_mut().poll(&mut cx), Poll::Ready(Ok(n)) if n == input.len() as u64));
    assert_eq!(wake.0.load(Ordering::Relaxed), writes * retries);
    assert_eq!(sink.lock().unwrap().bytes, input);
    assert_eq!(stats.get_user_total_octets(USER), input.len() as u64);
    assert_eq!(stats.get_user_quota_used(USER), input.len() as u64);
    let sample = current_sample(&counters, &RelaySignalSample::default());
    assert_eq!(sample.s2c_written_bytes, input.len() as u64);
    assert_eq!(sample.s2c_write_ops, writes as u64);
    assert_eq!(sample.s2c_consecutive_pending_writes, 0);
    sample
}

#[test]
fn retry_wakeups_do_not_inflate_demand_or_change_promotions() {
    let mut input = vec![0; TOTAL];
    for (index, chunk) in input.chunks_mut(FRAME / 2).enumerate() {
        chunk.fill((index % 251) as u8);
    }
    let mut results = Vec::new();
    for max_write in [FRAME, FRAME / 2] {
        for retries in [0, 1, 8] {
            let sample = replay(&input, max_write, retries);
            let mut controller = SessionAdaptiveController::new(AdaptiveTier::Base);
            let transition = controller.observe(sample, WATCHDOG_INTERVAL.as_secs_f64());
            println!("limit={max_write} pending={retries} {sample:?} {transition:?}");
            results.push((
                sample.s2c_requested_bytes,
                sample.s2c_partial_writes,
                transition.map(|t| t.reason),
            ));
        }
    }
    let full = (TOTAL as u64, 0, None);
    // Each successful short write leaves a half-frame for the next request.
    let partial = (
        (TOTAL + TOTAL / 2) as u64,
        (TOTAL / FRAME) as u64,
        Some(TierTransitionReason::HardPressure),
    );
    assert_eq!(results, [full, full, full, partial, partial, partial]);
}

#[test]
fn blocked_offer_and_partial_tail_are_each_sampled_once() {
    let counters = Arc::new(SharedCounters::new());
    let stats = Arc::new(Stats::new());
    let sink = SinkState::new(0, FRAME);
    let mut writer = client(&sink, &counters, &stats);
    let input = [7; FRAME];
    let mut reader = input.as_slice();
    let mut copy = std::pin::pin!(copy_with_flush(&mut reader, &mut writer));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(copy.as_mut().poll(&mut cx).is_pending());
    let first = current_sample(&counters, &RelaySignalSample::default());
    assert_eq!(first.s2c_consecutive_pending_writes, 1);
    assert_eq!(first.s2c_requested_bytes, FRAME as u64);
    assert_eq!(first.s2c_written_bytes, 0);
    assert_eq!(stats.get_user_quota_used(USER), 0);
    for _ in 0..64 {
        wake_sink(&sink, 0);
        assert!(copy.as_mut().poll(&mut cx).is_pending());
    }
    let held = current_sample(&counters, &first);
    assert_eq!(held.s2c_consecutive_pending_writes, 2);
    assert_eq!(sample_delta(held, first).s2c_requested_bytes, 0);
    wake_sink(&sink, FRAME / 2);
    assert!(copy.as_mut().poll(&mut cx).is_pending());
    let partial = current_sample(&counters, &held);
    let delta = sample_delta(partial, held);
    assert_eq!(delta.s2c_requested_bytes, (FRAME / 2) as u64);
    assert_eq!(delta.s2c_written_bytes, (FRAME / 2) as u64);
    assert_eq!(delta.s2c_partial_writes, 1);
    assert_eq!(delta.s2c_consecutive_pending_writes, 1);
    wake_sink(&sink, FRAME);
    assert!(matches!(copy.as_mut().poll(&mut cx), Poll::Ready(Ok(n)) if n == FRAME as u64));
    let delta = sample_delta(current_sample(&counters, &partial), partial);
    assert_eq!(delta.s2c_requested_bytes, 0);
    assert_eq!(delta.s2c_written_bytes, (FRAME / 2) as u64);
    assert_eq!(delta.s2c_consecutive_pending_writes, 0);
    assert_eq!(sink.lock().unwrap().bytes, input);
    assert_eq!(stats.get_user_quota_used(USER), FRAME as u64);
}

#[test]
fn quota_exhaustion_while_pending_clears_the_stall_without_recounting() {
    let counters = Arc::new(SharedCounters::new());
    let stats = Arc::new(Stats::new());
    let sink = SinkState::new(0, FRAME);
    let mut writer = client(&sink, &counters, &stats);
    let mut reader = &b"waiting"[..];
    let mut copy = std::pin::pin!(copy_with_flush(&mut reader, &mut writer));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(copy.as_mut().poll(&mut cx).is_pending());
    let first = current_sample(&counters, &RelaySignalSample::default());
    assert_eq!(first.s2c_consecutive_pending_writes, 1);
    assert_eq!(stats.get_user_quota_used(USER), 0);

    // Another session uses the remaining quota before the sink becomes writable.
    stats.current_user_quota_handle(USER).charge(TOTAL as u64);
    wake_sink(&sink, FRAME);
    assert!(matches!(copy.as_mut().poll(&mut cx), Poll::Ready(Err(e)) if is_quota_io_error(&e)));
    let delta = sample_delta(current_sample(&counters, &first), first);
    assert_eq!(delta.s2c_consecutive_pending_writes, 0);
    assert_eq!(delta.s2c_requested_bytes, 0);
    assert_eq!(delta.s2c_written_bytes, 0);
    assert_eq!(stats.get_user_quota_used(USER), TOTAL as u64);
    assert!(sink.lock().unwrap().bytes.is_empty());
}

#[tokio::test(start_paused = true)]
async fn real_stall_tracks_observations_independently_of_extra_polls() {
    let mut traces = Vec::new();
    for retries in [0, 64] {
        let stats = Arc::new(Stats::new());
        let sink = SinkState::new(0, FRAME);
        let budget = DirectBufferBudget::new(1024 * 1024);
        let cancel = CancellationToken::new();
        let mut relay = std::pin::pin!(relay_direct_adaptive(
            tokio::io::empty(),
            Sink(sink.clone()),
            BurstReader {
                bytes: vec![3; FRAME],
                pos: 0,
                eof: false
            },
            tokio::io::sink(),
            65536,
            262144,
            0,
            USER,
            stats.clone(),
            stats.current_user_quota_handle(USER),
            None,
            None,
            Duration::from_secs(120),
            cancel.clone(),
            budget.clone(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        let mut tiers = Vec::new();
        for _ in 0..5 {
            for _ in 0..retries {
                wake_sink(&sink, 0);
                assert!(relay.as_mut().poll(&mut cx).is_pending());
            }
            tokio::time::advance(WATCHDOG_INTERVAL).await;
            assert!(relay.as_mut().poll(&mut cx).is_pending());
            let snapshot = budget.snapshot();
            tiers.push(snapshot.tier_sessions.iter().position(|&n| n == 1).unwrap());
            assert_eq!(stats.get_user_total_octets(USER), 0);
        }
        println!("extra polls={retries} tiers={tiers:?}");
        traces.push(tiers);
        assert_eq!(budget.snapshot().write_pressure_demotion_total, 1);
        wake_sink(&sink, FRAME);
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        assert_eq!(sink.lock().unwrap().bytes, vec![3; FRAME]);
        cancel.cancel();
        assert!(matches!(
            relay.as_mut().poll(&mut cx),
            Poll::Ready(Err(ProxyError::UserDisabled { .. }))
        ));
        assert_eq!(budget.snapshot().reserved_bytes, 0);
    }
    assert_eq!(traces, [[0, 0, 1, 2, 1]; 2]);
}
