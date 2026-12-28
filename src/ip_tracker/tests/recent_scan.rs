use super::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

mod measurement;

// Scope the clock and the measurements to one future, even when its peer
// runs on the same thread and shares the same tracker.
tokio::task_local! {
    static AT: Instant;
    static SAMPLE: Cell<Sample>;
}

#[derive(Clone, Copy, Default)]
struct Sample {
    examined: usize,
    held: Duration,
}

pub(in crate::ip_tracker) fn admission_time(now: Instant) -> Instant {
    AT.try_with(|at| *at).unwrap_or(now)
}

pub(in crate::ip_tracker) fn record_scan(entries: usize) {
    // HashMap::retain visits each occupied entry once. Avoid a timer or
    // counter inside the predicate, which would distort the scan cost.
    let _ = SAMPLE.try_with(|sample| {
        let mut current = sample.get();
        current.examined += entries;
        sample.set(current);
    });
}

pub(in crate::ip_tracker) struct Hold(Instant);

pub(in crate::ip_tracker) fn start_hold() -> Option<Hold> {
    SAMPLE.try_with(|_| Hold(Instant::now())).ok()
}

impl Drop for Hold {
    fn drop(&mut self) {
        let held = self.0.elapsed();
        SAMPLE.with(|sample| {
            sample.set(Sample {
                held,
                ..sample.get()
            })
        });
    }
}

#[derive(Default)]
struct Model {
    sessions: Vec<IpAddr>,
    last_seen: BTreeMap<IpAddr, Duration>,
}

impl Model {
    fn open(
        &mut self,
        ip: IpAddr,
        now: Duration,
        window: Duration,
        mode: UserMaxUniqueIpsMode,
    ) -> bool {
        self.last_seen.retain(|_, seen| *seen + window >= now);
        let active = self.sessions.iter().copied().collect::<BTreeSet<_>>();
        let fits_active = mode == UserMaxUniqueIpsMode::TimeWindow || active.len() < 2;
        let fits_recent = mode == UserMaxUniqueIpsMode::ActiveWindow
            || self.last_seen.contains_key(&ip)
            || self.last_seen.len() < 2;
        if active.contains(&ip) || (fits_active && fits_recent) {
            self.sessions.push(ip);
            self.last_seen.insert(ip, now);
            return true;
        }
        false
    }

    async fn assert_state(&self, tracker: &UserIpTracker, base: Instant) {
        let shard = tracker.shards[UserIpTracker::shard_idx("user")]
            .read()
            .await;
        let mut counts = HashMap::new();
        for &ip in &self.sessions {
            *counts.entry(ip).or_insert(0) += 1;
        }
        assert_eq!(
            shard.active_ips.get("user").cloned().unwrap_or_default(),
            counts
        );
        let recent = self
            .last_seen
            .iter()
            .map(|(&ip, &seen)| (ip, base + seen))
            .collect::<HashMap<_, _>>();
        assert_eq!(shard.recent_ips["user"], recent);
        assert_eq!(
            tracker.active_entry_count.load(Ordering::Relaxed) as usize,
            counts.len()
        );
        assert_eq!(
            tracker.recent_entry_count.load(Ordering::Relaxed) as usize,
            recent.len()
        );
    }
}

#[derive(Debug)]
enum Step {
    Open(u8),
    Close(u8),
    Advance(Duration),
    Window(u64),
}

#[tokio::test]
async fn recent_ip_decisions_match_session_and_timestamp_model() {
    use Step::*;
    use UserMaxUniqueIpsMode::*;

    let second = Duration::from_secs(1);
    let tick = Duration::from_nanos(1);
    let traces: &[&[Step]] = &[
        // Expiration is strict. A rejection must not refresh either timestamp.
        &[
            Open(1),
            Open(2),
            Close(1),
            Advance(10 * second),
            Open(3),
            Advance(tick),
            Open(3),
        ],
        // A shorter policy takes effect immediately, including its exact boundary.
        &[
            Open(1),
            Close(1),
            Advance(second),
            Open(2),
            Advance(2 * second),
            Window(2),
            Open(3),
            Open(4),
            Advance(tick),
            Open(4),
        ],
        // Refresh a still-active IP after its timestamp expired and the window refilled.
        &[
            Open(1),
            Advance(11 * second),
            Open(2),
            Open(3),
            Open(1),
            Close(1),
            Open(4),
            Close(1),
            Open(2),
            Close(2),
            Open(4),
        ],
    ];
    for mode in [ActiveWindow, TimeWindow, Combined] {
        for trace in traces {
            let tracker = UserIpTracker::new();
            let mut model = Model::default();
            let base = Instant::now();
            let mut now = Duration::ZERO;
            let mut window = 10;
            tracker.set_limit_policy(mode, window).await;
            tracker.set_user_limit("user", 2).await;
            for step in *trace {
                match *step {
                    Open(id) => {
                        let ip = test_ipv4(192, 0, 2, id);
                        let expected = model.open(ip, now, Duration::from_secs(window), mode);
                        let result = AT
                            .scope(base + now, tracker.check_and_add("user", ip))
                            .await;
                        assert_eq!(result.is_ok(), expected, "{mode:?} {step:?} {now:?}");
                        if let Err(reason) = result {
                            assert!(reason.starts_with("IP limit reached"), "{reason}");
                        }
                    }
                    Close(id) => {
                        let ip = test_ipv4(192, 0, 2, id);
                        let index = model.sessions.iter().position(|&addr| addr == ip).unwrap();
                        model.sessions.swap_remove(index);
                        tracker.remove_ip("user", ip).await;
                    }
                    Advance(delta) => now += delta,
                    Window(secs) => {
                        window = secs;
                        tracker.set_limit_policy(mode, window).await;
                    }
                }
                model.assert_state(&tracker, base).await;
            }
        }
    }
}
