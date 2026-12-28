use super::*;
use tokio::time::{Instant, timeout};

const MIN_REGULAR: Duration = Duration::from_secs(4 * 3600);
const MAX_REGULAR: Duration = Duration::from_secs(8 * 3600);
// Tokio rounds sleep deadlines to the next millisecond.
const TICK: Duration = Duration::from_millis(1);

async fn mark_fetched(cache: &TlsFrontCache, domain: &str) {
    let mut profile = cache.default_entry().as_ref().clone();
    profile.domain = domain.to_owned();
    cache.set(domain, profile).await;
}

#[tokio::test(start_paused = true)]
async fn persistent_default_does_not_starve_regular_refresh() {
    let domains = ["ready.example".to_string(), "pending.example".to_string()];
    let cache = TlsFrontCache::new(&domains, 1024, "");
    mark_fetched(&cache, &domains[0]).await;

    let start = Instant::now();
    let mut regular = Vec::new();
    let mut retries = Vec::new();
    let refresh = async {
        let mut schedule = RefreshSchedule::new();
        loop {
            let (batch, _) = schedule.next_batch(&cache, &domains).await;
            let batch = batch.domains(&domains);
            assert!(!batch.is_empty());
            for domain in batch.iter() {
                if domain == &domains[0] {
                    regular.push(start.elapsed());
                    mark_fetched(&cache, domain).await;
                } else {
                    assert_eq!(domain, &domains[1]);
                    retries.push(start.elapsed());
                }
            }
        }
    };
    let horizon = MAX_REGULAR * 2 + Duration::from_secs(1);
    assert!(timeout(horizon, refresh).await.is_err());
    assert!(
        regular.len() >= 2,
        "regular refreshes {regular:?}, retries {}",
        retries.len()
    );

    let mut last = Duration::ZERO;
    for at in regular {
        assert!((MIN_REGULAR..=MAX_REGULAR + TICK).contains(&(at - last)));
        last = at;
    }
    let mut last = Duration::ZERO;
    let mut backoff = TLS_FRONT_RETRY_INITIAL;
    for at in retries {
        assert!(
            (backoff / 2..=backoff + TICK).contains(&(at - last)),
            "retry after {:?} at backoff {backoff:?}",
            at - last
        );
        last = at;
        backoff = (backoff * 2).min(TLS_FRONT_RETRY_MAX);
    }
    assert!(horizon - last <= TLS_FRONT_RETRY_MAX + TICK);
}

#[tokio::test(start_paused = true)]
async fn recovery_keeps_the_existing_regular_deadline() {
    let domains = ["ready.example".to_string(), "pending.example".to_string()];
    let cache = TlsFrontCache::new(&domains, 1024, "");
    mark_fetched(&cache, &domains[0]).await;
    let mut schedule = RefreshSchedule::new();
    let regular_at = Instant::now() + MIN_REGULAR;
    schedule.regular_at = Some(regular_at);
    for _ in 0..4 {
        let (batch, _) = schedule.next_batch(&cache, &domains).await;
        assert_eq!(batch.domains(&domains), &domains[1..]);
    }

    mark_fetched(&cache, &domains[1]).await;
    let (batch, _) = schedule.next_batch(&cache, &domains).await;
    assert_eq!(batch.domains(&domains), &domains);
    assert!((regular_at..=regular_at + TICK).contains(&Instant::now()));
    assert_eq!(schedule.retry_backoff, TLS_FRONT_RETRY_INITIAL);
    assert!(schedule.retry_at.is_none());
}

#[tokio::test(start_paused = true)]
async fn simultaneous_deadlines_share_one_batch_without_resetting_backoff() {
    let domains = ["ready.example".to_string(), "pending.example".to_string()];
    let cache = TlsFrontCache::new(&domains, 1024, "");
    mark_fetched(&cache, &domains[0]).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut schedule = RefreshSchedule {
        regular_at: Some(deadline),
        retry_at: Some(deadline),
        retry_backoff: TLS_FRONT_RETRY_MAX,
    };
    let (batch, _) = schedule.next_batch(&cache, &domains).await;
    assert_eq!(batch.domains(&domains), &domains);
    let start = Instant::now();
    let (batch, _) = schedule.next_batch(&cache, &domains).await;
    assert_eq!(batch.domains(&domains), &domains[1..]);
    assert!((TLS_FRONT_RETRY_MAX / 2..=TLS_FRONT_RETRY_MAX + TICK).contains(&start.elapsed()));
}

#[tokio::test(start_paused = true)]
async fn regular_deadline_does_not_pull_retries_forward() {
    for mixed in [true, false] {
        let domains = ["first.example".to_string(), "second.example".to_string()];
        let cache = TlsFrontCache::new(&domains, 1024, "");
        if mixed {
            mark_fetched(&cache, &domains[0]).await;
        }
        let start = Instant::now();
        let mut schedule = RefreshSchedule {
            regular_at: Some(start + Duration::from_secs(10)),
            retry_at: Some(start + Duration::from_secs(20)),
            retry_backoff: Duration::from_secs(60),
        };
        if mixed {
            let (batch, _) = schedule.next_batch(&cache, &domains).await;
            assert_eq!(batch.domains(&domains), &domains[..1]);
            assert_eq!(start.elapsed(), Duration::from_secs(10));
        }
        let (batch, _) = schedule.next_batch(&cache, &domains).await;
        assert_eq!(batch.domains(&domains), &domains[usize::from(mixed)..]);
        assert_eq!(start.elapsed(), Duration::from_secs(20));
        assert_eq!(schedule.retry_backoff, Duration::from_secs(60));
    }
}

#[tokio::test(start_paused = true)]
async fn stopping_the_generation_cancels_both_deadlines() {
    let scope = RuntimeTaskScope::new();
    let domains = ["ready.example".to_string(), "pending.example".to_string()];
    let cache = TlsFrontCache::new(&domains, 1024, "");
    mark_fetched(&cache, &domains[0]).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    scope.spawn(async move {
        let mut schedule = RefreshSchedule::new();
        loop {
            let (batch, _) = schedule.next_batch(&cache, &domains).await;
            tx.send(batch.domains(&domains).to_vec()).await.unwrap();
        }
    });
    let first = timeout(TLS_FRONT_RETRY_INITIAL + TICK, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, ["pending.example"]);
    let stopped_at = Instant::now();
    scope.stop().await;
    assert!(rx.is_closed() && rx.is_empty());
    assert_eq!(stopped_at.elapsed(), Duration::ZERO);
}
