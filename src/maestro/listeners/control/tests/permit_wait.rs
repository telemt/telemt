use super::*;
use crate::maestro::generation::SessionDrainOutcome;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(2);

async fn wait_until(mut ready: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener did not make progress");
}

async fn check_handover<S, F>(config: ProxyConfig, bound: BoundListeners, connect: impl Fn() -> F)
where
    S: AsyncRead + Unpin,
    F: Future<Output = std::io::Result<S>>,
{
    let limit = Arc::new(Semaphore::new(1));
    let generation = |id| {
        let mut runtime = test_runtime_generation(id, config.clone());
        Arc::get_mut(&mut runtime).unwrap().max_connections = limit.clone();
        runtime
    };
    let old = generation(1);
    let new = generation(2);
    let active = Arc::new(ArcSwap::from(old.clone()));
    let trace = WebTraceStore::new(config.web.debug.clone(), &config.web.limits);
    let mut manager = ListenerManager::start(bound, active, trace, WebRuntimeControl::new());
    assert!(manager.prepare_transition(&config).unwrap().is_none());

    // One registered session keeps the shared slot occupied through cutover.
    let permit = limit.clone().acquire_owned().await.unwrap();
    let (release, held) = oneshot::channel();
    assert!(old.spawn_session(async move {
        let _permit = permit;
        held.await.unwrap();
    }));
    let owners = Arc::strong_count(&limit);
    let mut stale = connect().await.unwrap();
    // The acceptor's acquire_owned future holds a semaphore reference only after accept.
    wait_until(|| Arc::strong_count(&limit) == owners + 1).await;
    old.stop_accepting_sessions();
    let replaced = manager.activate_runtime_generation(new.clone());
    assert!(Arc::ptr_eq(&replaced, &old));
    drop(replaced);

    let eof = timeout(DEADLINE, stale.read(&mut [0u8; 1]))
        .await
        .expect("stale socket still waits for the old generation's permit")
        .unwrap();
    assert_eq!(eof, 0);
    assert_eq!(Arc::strong_count(&old), 1);
    assert_eq!(Arc::strong_count(&limit), owners);
    assert_eq!(limit.available_permits(), 0);
    assert_eq!(old.task_trackers_for_test().0.len(), 1);
    assert_eq!(old.stats.get_accept_permit_timeout_total(), 0);
    assert_eq!(old.stats.get_connects_all(), 0);
    assert_eq!(new.stats.get_connects_all(), 0);

    let fresh = connect().await.unwrap();
    wait_until(|| Arc::strong_count(&limit) == owners + 1).await;
    release.send(()).unwrap();
    let drain = old
        .drain_sessions(DEADLINE, &CancellationToken::new())
        .await;
    assert_eq!(drain.outcome, SessionDrainOutcome::Drained);
    wait_until(|| new.stats.get_connects_all() == 1).await;
    assert_eq!(limit.available_permits(), 0);
    drop(fresh);
    wait_until(|| limit.available_permits() == 1).await;
    assert_eq!(old.stats.get_connects_all(), 0);
    assert_eq!(new.stats.get_connects_all(), 1);
    assert_eq!(new.stats.get_accept_permit_timeout_total(), 0);
    timeout(DEADLINE, manager.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(new.stop_sessions().await);
}

async fn tcp_handover(timeout_ms: u64) {
    let (mut listener, addr) = bound_listener().await;
    let mut config = ProxyConfig::default();
    config.server.listeners = vec![listener_config(addr)];
    config.server.accept_permit_timeout_ms = timeout_ms;
    listener.spec = listener_bind_plan(&config).unwrap().remove(&addr).unwrap();
    let bound = BoundListeners {
        listeners: vec![listener],
        #[cfg(unix)]
        unix_listener: None,
    };
    check_handover(config, bound, || TcpStream::connect(addr)).await;
}

#[cfg(unix)]
async fn unix_handover(timeout_ms: u64) {
    use tokio::net::{UnixListener, UnixStream};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("listener.sock");
    let mut config = ProxyConfig::default();
    config.server.accept_permit_timeout_ms = timeout_ms;
    let bound = BoundListeners {
        listeners: vec![],
        unix_listener: Some(UnixListener::bind(&path).unwrap()),
    };
    check_handover(config, bound, || UnixStream::connect(&path)).await;
}

#[tokio::test]
async fn tcp_handover_interrupts_unbounded_wait() {
    tcp_handover(0).await;
}

#[tokio::test]
async fn tcp_handover_interrupts_finite_wait() {
    tcp_handover(60_000).await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_handover_interrupts_unbounded_wait() {
    unix_handover(0).await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_handover_interrupts_finite_wait() {
    unix_handover(60_000).await;
}
