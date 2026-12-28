//! Replay an identical, paced downstream workload through the Direct relay.
//! Run each ignored sweep alone to measure process CPU with the same test binary.

use super::*;
use crate::config::defaults::{
    default_direct_relay_copy_buf_c2s_bytes, default_direct_relay_copy_buf_s2c_bytes,
};
use futures::task::AtomicWaker;
use std::future::poll_fn;
use std::sync::atomic::AtomicU64;
use std::task::{Wake, Waker};
use tokio::time::{Interval, Sleep, interval_at, sleep_until};

tokio::task_local! {
    pub(super) static PERIOD: Duration;
}

const FINE: Duration = Duration::from_secs(1);
const STEP: Duration = Duration::from_millis(125);
const FRAME: usize = 8192;
const FRAMES_PER_STEP: usize = 32;
const IDLE: Duration = super::super::ACTIVITY_TIMEOUT;
const SHORT_END: Duration = Duration::from_millis(60_500);
const OFFSETS_MS: [u64; 4] = [0, 2500, 5000, 9750];
const BURSTS_S: [u64; 5] = [1, 2, 5, 10, 30];

/// Each release falls halfway between 125 ms boundaries. No input event
/// competes with a controller or watchdog tick, even at a split burst.
struct PacedSource {
    timer: Interval,
    releases: u64,
    frames: usize,
    eof: Option<Pin<Box<Sleep>>>,
}

impl AsyncRead for PacedSource {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.frames == 0 {
            if this.releases == 0 {
                let Some(eof) = &mut this.eof else {
                    return Poll::Pending;
                };
                return eof.as_mut().poll(cx).map(Ok);
            }
            std::task::ready!(this.timer.poll_tick(cx));
            this.releases -= 1;
            this.frames = FRAMES_PER_STEP;
        }
        this.frames -= 1;
        out.put_slice(&[0x5a; FRAME]);
        Poll::Ready(Ok(()))
    }
}

/// One half-write every four frames yields five successful writes for four
/// frames. This crosses the soft ratio threshold without invoking hard pressure.
struct Client {
    partial: bool,
    bytes: u64,
    delivered: Arc<AtomicU64>,
}

impl AsyncWrite for Client {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let split = self.partial && self.bytes.is_multiple_of(4 * FRAME as u64);
        let n = if split { FRAME / 2 } else { bytes.len() };
        assert_eq!(bytes[n - 1], 0x5a);
        self.bytes += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.delivered.store(self.bytes, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

/// Count actual wake calls, including any from sources other than the timers.
#[derive(Default)]
struct RelayWaker {
    parent: AtomicWaker,
    calls: AtomicUsize,
}

impl Wake for RelayWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.parent.wake();
    }
}

#[derive(Default, Debug)]
struct Trace {
    changes: Vec<(u64, usize)>,
    peak: u64,
    wakes: usize,
    delivered: u64,
    end_ms: u64,
}

async fn monitor(
    relay: impl Future<Output = Result<()>>,
    budget: &DirectBufferBudget,
    epoch: Instant,
    trace: &mut Trace,
) {
    tokio::pin!(relay);
    let wake = Arc::new(RelayWaker::default());
    let waker = Waker::from(wake.clone());
    let mut tier = 0;
    poll_fn(|cx| {
        wake.parent.register(cx.waker());
        let result = relay.as_mut().poll(&mut Context::from_waker(&waker));
        if result.is_pending() {
            let snapshot = budget.snapshot();
            trace.peak = trace.peak.max(snapshot.reserved_bytes);
            let current = snapshot.tier_sessions.iter().position(|&n| n == 1).unwrap();
            if tier != current {
                assert_eq!(tier.abs_diff(current), 1);
                tier = current;
                trace
                    .changes
                    .push((epoch.elapsed().as_millis() as u64, tier));
            }
        }
        result
    })
    .await
    .unwrap();
    trace.wakes = wake.calls.load(Ordering::Relaxed);
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum End {
    Idle,
    Eof,
}

async fn replay(
    period: Duration,
    seconds: u64,
    offset: u64,
    partial: bool,
    end: End,
    mut trace: Option<&mut Trace>,
) {
    let epoch = Instant::now();
    let start = epoch + Duration::from_millis(offset);
    let source = PacedSource {
        timer: interval_at(start + STEP / 2, STEP),
        releases: seconds * 8,
        frames: 0,
        eof: (end == End::Eof).then(|| Box::pin(sleep_until(epoch + SHORT_END))),
    };
    let delivered = Arc::new(AtomicU64::default());
    let writer = Client {
        bytes: 0,
        delivered: delivered.clone(),
        partial,
    };
    let stats = Arc::new(Stats::new());
    let budget = DirectBufferBudget::new(1024 * 1024);
    let user = "direct-cadence";
    let relay = relay_direct_adaptive(
        tokio::io::empty(),
        writer,
        source,
        tokio::io::sink(),
        default_direct_relay_copy_buf_c2s_bytes(),
        default_direct_relay_copy_buf_s2c_bytes(),
        0,
        user,
        stats.clone(),
        stats.current_user_quota_handle(user),
        None,
        None,
        IDLE,
        CancellationToken::new(),
        budget.clone(),
    );
    let relay = PERIOD.scope(period, relay);
    // The CPU sweeps run the very same workload without a wake counter or
    // per-poll budget snapshots. Only the diagnostic pass installs the monitor.
    if let Some(trace) = &mut trace {
        monitor(relay, &budget, epoch, trace).await;
    } else {
        relay.await.unwrap();
    }
    let elapsed = epoch.elapsed().as_millis() as u64;
    let bytes = delivered.load(Ordering::Relaxed);
    assert_eq!(bytes, seconds * 2 * 1024 * 1024);
    assert_eq!(stats.get_user_total_octets(user), bytes);
    let snapshot = budget.snapshot();
    assert_eq!(snapshot.tier_sessions, [0; 4]);
    assert_eq!(snapshot.reserved_bytes, 0);
    assert_eq!(snapshot.promotion_denied_total, 0);
    assert_eq!(snapshot.write_pressure_demotion_total, 0);
    if let Some(trace) = trace {
        trace.end_ms = elapsed;
        trace.delivered = bytes;
        assert_eq!(
            snapshot.promotion_total + snapshot.quiet_demotion_total,
            trace.changes.len() as u64
        );
    }
    let expected = if end == End::Eof {
        SHORT_END.as_millis() as u64
    } else {
        // The last frame precedes the burst boundary by half a step.
        (offset + seconds * 1000).div_ceil(10_000) * 10_000 + IDLE.as_millis() as u64
    };
    assert!(
        elapsed.abs_diff(expected) <= 1,
        "ended at {elapsed} ms, expected {expected}"
    );
}

async fn traced(period: Duration, seconds: u64, offset: u64, partial: bool, end: End) -> Trace {
    let mut trace = Trace::default();
    replay(period, seconds, offset, partial, end, Some(&mut trace)).await;
    trace
}

#[tokio::test(start_paused = true)]
async fn observation_spacing_keeps_the_watchdog_and_idle_deadline() {
    for (period, first) in [(WATCHDOG_INTERVAL, 10_000), (FINE, 4000)] {
        let full = traced(period, 10, 2500, false, End::Idle).await;
        assert!(full.changes.is_empty());
        let split = traced(period, 10, 2500, true, End::Idle).await;
        assert_eq!(full.end_ms, split.end_ms);
        assert_eq!(full.wakes, split.wakes);
        assert_eq!(full.delivered, split.delivered);
        assert_eq!(split.changes[0], (first, 1));
        assert_eq!(split.wakes, 80 + 1820 / period.as_secs() as usize);
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "Direct burst replay with wake and transition tracing"]
async fn compare_bursts() {
    for seconds in BURSTS_S {
        for offset in OFFSETS_MS {
            for period in [WATCHDOG_INTERVAL, FINE] {
                let short = traced(period, seconds, offset, true, End::Eof).await;
                let long = traced(period, seconds, offset, true, End::Idle).await;
                assert_eq!(short.delivered, long.delivered);
                assert_eq!(short.peak, long.peak);
                assert!(long.changes.starts_with(&short.changes));
                println!(
                    "period={} burst={seconds} offset={offset} eof_wakes={} {long:?}",
                    period.as_secs(),
                    short.wakes
                );
            }
        }
    }
}

async fn sweep(period: Duration, end: End) {
    for seconds in BURSTS_S {
        for offset in OFFSETS_MS {
            replay(period, seconds, offset, true, end, None).await;
        }
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "Direct burst replay through idle expiry"]
async fn watchdog_to_idle() {
    sweep(WATCHDOG_INTERVAL, End::Idle).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "Direct burst replay through idle expiry"]
async fn finer_to_idle() {
    sweep(FINE, End::Idle).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "Direct burst replay with fixed EOF"]
async fn watchdog_to_eof() {
    sweep(WATCHDOG_INTERVAL, End::Eof).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "Direct burst replay with fixed EOF"]
async fn finer_to_eof() {
    sweep(FINE, End::Eof).await;
}
