use super::*;
use crate::protocol::tls::extract_sni_from_client_hello;
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::advance;

const WINDOW: usize = TLS_FETCH_MAX_IN_FLIGHT;
const BUDGET: Duration = Duration::from_secs(30);

fn origin(dir: &std::path::Path) -> (ProxyConfig, UnixListener) {
    let path = dir.join("origin.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut config = test_config(dir);
    config.censorship.mask_unix_sock = Some(path.display().to_string());
    config.censorship.tls_fetch.attempt_timeout_ms = 60_000;
    config.censorship.tls_fetch.total_budget_ms = BUDGET.as_millis() as u64;
    (config, listener)
}

async fn accept_hello(listener: &UnixListener) -> (String, UnixStream) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut record = vec![0; 5];
    stream.read_exact(&mut record).await.unwrap();
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    record.resize(5 + len, 0);
    stream.read_exact(&mut record[5..]).await.unwrap();
    (extract_sni_from_client_hello(&record).unwrap(), stream)
}

async fn accept_window(
    listener: &UnixListener,
    expected: &[String],
) -> HashMap<String, UnixStream> {
    let mut streams = HashMap::new();
    for _ in expected {
        let (domain, stream) = accept_hello(listener).await;
        assert!(expected.contains(&domain), "unexpected fetch for {domain}");
        assert!(streams.insert(domain, stream).is_none());
    }
    streams
}

async fn assert_closed(streams: HashMap<String, UnixStream>) {
    for (domain, mut stream) in streams {
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0, "{domain}");
    }
}

async fn start(
    config: &ProxyConfig,
    domains: &[String],
    scope: &RuntimeTaskScope,
) -> Arc<TlsFrontCache> {
    bootstrap_tls_front(
        config,
        domains,
        upstream_manager(config),
        &Arc::new(StartupTracker::new(1)),
        scope.clone(),
        Arc::new(TlsFullCertBudget::new()),
        TlsBootstrapPolicy::BestEffort,
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn stalled_origin_bounds_tasks_and_sockets_and_stops_with_generation() {
    let dir = tempfile::tempdir().unwrap();
    let (config, listener) = origin(dir.path());
    let domains: Vec<_> = (0..64).map(|id| format!("d{id}.example")).collect();
    let scope = RuntimeTaskScope::new();
    let cache = start(&config, &domains, &scope).await;

    tokio::time::timeout(Duration::from_secs(3), async {
        let stalled = accept_window(&listener, &domains[..WINDOW]).await;
        // Only the caller, refresh context and one owner per fetch task hold the cache.
        assert_eq!(Arc::strong_count(&cache) - 2, WINDOW);
        assert!(scope.stop().await);
        assert_closed(stalled).await;
        assert_eq!(Arc::strong_count(&cache), 1);
        assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
    })
    .await
    .unwrap();
}

async fn serve_profile(listener: &UnixListener, domain: &str, mut stream: UnixStream) {
    // A minimal ServerHello and four application records complete the raw fetch.
    let mut records = vec![22, 3, 3, 0, 44, 2, 0, 0, 40, 3, 3];
    records.extend_from_slice(&[0; 32]);
    records.extend_from_slice(&[0, 0x13, 1, 0, 0, 0]);
    for _ in 0..4 {
        records.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
    }
    stream.write_all(&records).await.unwrap();
    // Close the optional certificate fetch so the raw profile is used.
    let (sni, _) = accept_hello(listener).await;
    assert_eq!(sni, domain);
}

async fn with_manual_time(test: impl Future<Output = ()>) {
    // Keep virtual time fixed during real socket and disk I/O.
    let wall = std::time::Instant::now();
    tokio::select! {
        biased;
        _ = test => {}
        _ = async {
            while wall.elapsed() < Duration::from_secs(5) {
                tokio::task::yield_now().await;
            }
        } => panic!("TLS profile fetch stalled"),
    }
}

#[tokio::test(start_paused = true)]
async fn exhausted_batches_preserve_cached_profiles_and_reach_the_tail() {
    with_manual_time(async {
        let dir = tempfile::tempdir().unwrap();
        let (config, listener) = origin(dir.path());
        let domains: Vec<_> = (0..=3 * WINDOW)
            .map(|id| format!("d{id}.example"))
            .collect();
        let scope = RuntimeTaskScope::new();
        let cache = start(&config, &domains, &scope).await;
        let mut profile = cache.default_entry().as_ref().clone();
        profile.domain = domains[0].clone();
        cache.set(&domains[0], profile).await;
        let cached = cache.get(&domains[0]).await;

        for (cycle, expected) in domains[..2 * WINDOW].chunks(WINDOW).enumerate() {
            // Close the raw fetch, then hold every certificate connection until the shared deadline.
            drop(accept_window(&listener, expected).await);
            let stalled = accept_window(&listener, expected).await;
            assert_eq!(Arc::strong_count(&cache) - 2, WINDOW);
            advance(BUDGET + Duration::from_millis(1)).await;
            assert_closed(stalled).await;
            tokio::task::yield_now().await;
            assert_eq!(Arc::strong_count(&cache), 2);
            assert!(Arc::ptr_eq(&cached, &cache.get(&domains[0]).await));
            advance(TLS_FRONT_RETRY_INITIAL * (1 << cycle) + Duration::from_millis(1)).await;
        }

        // The last two healthy domains must progress with all other slots still stalled.
        let mut stalled = accept_window(&listener, &domains[2 * WINDOW..3 * WINDOW]).await;
        let first = &domains[3 * WINDOW - 1];
        serve_profile(&listener, first, stalled.remove(first).unwrap()).await;
        let (last, stream) = accept_hello(&listener).await;
        assert_eq!(last, domains[3 * WINDOW]);
        assert_eq!(cache.get(first).await.domain, *first);
        serve_profile(&listener, &last, stream).await;
        let (next, stream) = accept_hello(&listener).await;
        assert_eq!(next, domains[1]);
        assert_eq!(cache.get(&last).await.domain, last);
        stalled.insert(next, stream);
        assert!(scope.stop().await);
        assert_closed(stalled).await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn require_ready_fetches_missing_tail_before_stalled_cached_domains() {
    with_manual_time(async {
        let dir = tempfile::tempdir().unwrap();
        let (config, listener) = origin(dir.path());
        let mut domains: Vec<_> = (0..2 * WINDOW).map(|id| format!("d{id}.example")).collect();
        let seed = TlsFrontCache::new(&domains, 1234, dir.path());
        let mut profile = seed.default_entry().as_ref().clone();
        for domain in &domains {
            profile.domain = domain.clone();
            tokio::fs::write(
                dir.path().join(format!("{domain}.json")),
                serde_json::to_vec(&profile).unwrap(),
            )
            .await
            .unwrap();
        }
        let missing = "new.example";
        domains.push(missing.to_string());
        let scope = RuntimeTaskScope::new();
        let tracker = Arc::new(StartupTracker::new(1));
        let bootstrap = bootstrap_tls_front(
            &config,
            &domains,
            upstream_manager(&config),
            &tracker,
            scope.clone(),
            Arc::new(TlsFullCertBudget::new()),
            TlsBootstrapPolicy::RequireReady,
        );
        let origin = async {
            let mut first = domains[..WINDOW - 1].to_vec();
            first.push(missing.to_string());
            let mut stalled = accept_window(&listener, &first).await;
            serve_profile(&listener, missing, stalled.remove(missing).unwrap()).await;
            let (next, stream) = accept_hello(&listener).await;
            assert_eq!(next, domains[WINDOW - 1]);
            stalled.insert(next, stream);
            drop(stalled);
            let stalled = accept_window(&listener, &domains[..WINDOW]).await;
            advance(BUDGET + Duration::from_millis(1)).await;
            assert_closed(stalled).await;
        };
        let (cache, ()) = tokio::join!(bootstrap, origin);
        let cache = cache.unwrap().unwrap();
        assert!(cache.default_profile_domains(&domains).await.is_empty());
        assert_eq!(cache.get(missing).await.domain, missing);
        assert_eq!(cache.get(&domains[0]).await.total_app_data_len, 1234);

        // The next regular cycle must inherit the initial batch's progress.
        tokio::task::yield_now().await;
        advance(Duration::from_secs(8 * 3600 + 1)).await;
        let regular = accept_window(&listener, &domains[WINDOW - 1..2 * WINDOW - 1]).await;
        assert!(scope.stop().await);
        assert_closed(regular).await;
    })
    .await;
}
