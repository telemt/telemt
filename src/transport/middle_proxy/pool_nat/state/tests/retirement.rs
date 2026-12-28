use super::*;
use crate::transport::middle_proxy::pool_nat::tests::{
    binding_response, recovery::check_bound_handshake,
};
use futures::{future::join_all, poll};
use tokio::net::UdpSocket;

const BIND: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const WAITERS: usize = 8;

async fn bound_pool(socket: &UdpSocket) -> Arc<MePool> {
    let mut pool = nat_pool(vec![socket.local_addr().unwrap().to_string()], vec![]).await;
    set_bind_addresses(&mut pool, &["127.0.0.2"]);
    pool
}

fn lookup(
    pool: &Arc<MePool>,
    bind: Option<IpAddr>,
) -> impl Future<Output = Vec<Option<SocketAddr>>> {
    join_all((0..WAITERS).map(|_| pool.maybe_reflect_public_addr(IpFamily::V4, bind)))
}

struct Request {
    peer: SocketAddr,
    header: [u8; 20],
}

impl Request {
    async fn receive(socket: &UdpSocket, source: IpAddr) -> Self {
        let mut header = [0; 20];
        let (size, peer) = timeout(TEST_DEADLINE, socket.recv_from(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(size, header.len());
        assert_eq!(peer.ip(), source);
        Self { peer, header }
    }

    async fn reply(self, socket: &UdpSocket, mapped: SocketAddr) {
        let response = binding_response(&self.header, mapped);
        assert_eq!(
            socket.send_to(&response, self.peer).await.unwrap(),
            response.len()
        );
    }
}

fn assert_no_more_requests(socket: &UdpSocket) {
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn context(pool: &MePool) -> Arc<BoundDiscovery> {
    pool.nat_runtime.discovery.bound.lock()[&(IpFamily::V4, BIND)].clone()
}

fn remove_bind(pool: &MePool) {
    // Reconcile the same empty candidate set as a temporarily unassigned interface.
    assert!(
        pool.bound_context(IpFamily::V4, BIND, &BTreeSet::new())
            .is_none()
    );
}

#[tokio::test]
async fn repeated_rebind_isolates_late_replies_from_current_and_shared_lookups() {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = bound_pool(&stun).await;
    let mut shared = Box::pin(lookup(&pool, None));
    assert!(poll!(&mut shared).is_pending());
    let family_request = Request::receive(&stun, Ipv4Addr::LOCALHOST.into()).await;
    let stale = SocketAddr::from(([203, 0, 113, 1], 1));
    let mut current = None;
    for cycle in 1..=8 {
        if current.is_some() {
            remove_bind(&pool);
        }
        let mut old = Box::pin(lookup(&pool, Some(BIND)));
        assert!(poll!(&mut old).is_pending());
        let late = Request::receive(&stun, BIND).await;
        let retired = Arc::downgrade(&context(&pool));
        remove_bind(&pool);

        let mut new = Box::pin(lookup(&pool, Some(BIND)));
        assert!(poll!(&mut new).is_pending());
        let fresh = Request::receive(&stun, BIND).await;
        assert_eq!(
            timeout(TEST_DEADLINE, old).await.unwrap(),
            vec![None; WAITERS]
        );
        assert!(retired.upgrade().is_none());
        // Model UDP port reuse without depending on the kernel allocator. The
        // delayed reply reaches the new socket before its own transaction.
        let delayed = binding_response(&late.header, stale);
        stun.send_to(&delayed, fresh.peer).await.unwrap();
        let mapped = SocketAddr::from(([203, 0, 113, 10 + cycle], 2));
        fresh.reply(&stun, mapped).await;
        assert_eq!(
            timeout(TEST_DEADLINE, new).await.unwrap(),
            vec![Some(mapped); WAITERS]
        );
        late.reply(&stun, stale).await;
        assert_eq!(
            pool.maybe_reflect_public_addr(IpFamily::V4, Some(BIND))
                .await,
            Some(mapped)
        );
        assert_eq!(pool.nat_runtime.discovery.bound.lock().len(), 1);
        assert_eq!(pool.nat_runtime.nat_reflection_cache.lock().await.v4, None);
        current = Some(mapped);
    }

    let family = SocketAddr::from(([203, 0, 113, 100], 3));
    family_request.reply(&stun, family).await;
    assert_eq!(
        timeout(TEST_DEADLINE, shared).await.unwrap(),
        vec![Some(family); WAITERS]
    );
    assert_eq!(
        pool.maybe_reflect_public_addr(IpFamily::V4, None).await,
        Some(family)
    );
    timeout(
        TEST_DEADLINE,
        check_bound_handshake(&pool, BIND, current.unwrap()),
    )
    .await
    .unwrap();
    assert_no_more_requests(&stun);
    assert!(pool.shutdown_until(TEST_DEADLINE).await);
}

#[tokio::test]
async fn a_completed_reply_cannot_escape_after_its_bind_was_retired() {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = bound_pool(&stun).await;
    let mut delayed = Box::pin(pool.maybe_reflect_public_addr(IpFamily::V4, Some(BIND)));
    assert!(poll!(&mut delayed).is_pending());
    let request = Request::receive(&stun, BIND).await;
    let old = context(&pool);
    let stale = SocketAddr::from(([203, 0, 113, 1], 1));
    request.reply(&stun, stale).await;
    // The producer has sent its result, but the original handshake has not polled it.
    let state = timeout(TEST_DEADLINE, old.state.lock()).await.unwrap();
    assert_eq!(state.reflection.unwrap().1, stale);
    drop(state);
    remove_bind(&pool);
    assert!(old.cancel.is_cancelled());
    assert_eq!(timeout(TEST_DEADLINE, delayed).await.unwrap(), None);
    assert!(pool.shutdown_until(TEST_DEADLINE).await);
}

#[tokio::test]
async fn shutdown_reclaims_contexts_while_a_new_pool_refreshes_the_same_bind() {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = bound_pool(&stun).await;
    let mut bound = Box::pin(lookup(&pool, Some(BIND)));
    assert!(poll!(&mut bound).is_pending());
    let old_bound = Request::receive(&stun, BIND).await;
    let retired = Arc::downgrade(&context(&pool));
    let mut shared = Box::pin(lookup(&pool, None));
    assert!(poll!(&mut shared).is_pending());
    let old_shared = Request::receive(&stun, Ipv4Addr::LOCALHOST.into()).await;

    let next = bound_pool(&stun).await;
    let mut current = Box::pin(lookup(&next, Some(BIND)));
    assert!(poll!(&mut current).is_pending());
    let new_bound = Request::receive(&stun, BIND).await;
    assert!(pool.shutdown_until(TEST_DEADLINE).await);
    assert_eq!(
        timeout(TEST_DEADLINE, bound).await.unwrap(),
        vec![None; WAITERS]
    );
    assert_eq!(
        timeout(TEST_DEADLINE, shared).await.unwrap(),
        vec![None; WAITERS]
    );
    assert!(
        retired.upgrade().is_none(),
        "retired pool retained its bound context"
    );
    assert_eq!(
        pool.maybe_reflect_public_addr(IpFamily::V4, Some(BIND))
            .await,
        None
    );
    assert!(pool.nat_runtime.discovery.bound.lock().is_empty());

    let mapped = SocketAddr::from(([203, 0, 113, 20], 2));
    new_bound.reply(&stun, mapped).await;
    assert_eq!(
        timeout(TEST_DEADLINE, current).await.unwrap(),
        vec![Some(mapped); WAITERS]
    );
    let stale = SocketAddr::from(([203, 0, 113, 1], 1));
    old_bound.reply(&stun, stale).await;
    old_shared.reply(&stun, stale).await;
    assert_eq!(
        next.maybe_reflect_public_addr(IpFamily::V4, Some(BIND))
            .await,
        Some(mapped)
    );
    assert_eq!(pool.nat_runtime.nat_reflection_cache.lock().await.v4, None);
    assert_eq!(next.nat_runtime.nat_reflection_cache.lock().await.v4, None);
    assert!(
        pool.nat_runtime
            .nat_stun_live_servers
            .read()
            .await
            .is_empty()
    );
    assert_no_more_requests(&stun);
    assert!(next.shutdown_until(TEST_DEADLINE).await);
}

#[tokio::test]
async fn pool_retirement_fences_completed_shared_and_bound_replies() {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = bound_pool(&stun).await;
    let mut shared = Box::pin(pool.maybe_reflect_public_addr(IpFamily::V4, None));
    assert!(poll!(&mut shared).is_pending());
    let request = Request::receive(&stun, Ipv4Addr::LOCALHOST.into()).await;
    let mapped = SocketAddr::from(([203, 0, 113, 1], 1));
    request.reply(&stun, mapped).await;
    let gate = timeout(
        TEST_DEADLINE,
        pool.nat_runtime.nat_reflection_singleflight_v4.lock(),
    )
    .await
    .unwrap();
    drop(gate);
    assert_eq!(
        pool.maybe_reflect_public_addr(IpFamily::V4, None).await,
        Some(mapped)
    );

    let mut bound = Box::pin(pool.maybe_reflect_public_addr(IpFamily::V4, Some(BIND)));
    assert!(poll!(&mut bound).is_pending());
    let request = Request::receive(&stun, BIND).await;
    let old = context(&pool);
    request.reply(&stun, mapped).await;
    let state = timeout(TEST_DEADLINE, old.state.lock()).await.unwrap();
    assert_eq!(state.reflection.unwrap().1, mapped);
    drop(state);

    pool.begin_shutdown();
    // A caller may have obtained the allowed addresses just before shutdown.
    assert!(
        pool.bound_context(IpFamily::V4, BIND, &BTreeSet::from([BIND]))
            .is_none()
    );
    assert_eq!(timeout(TEST_DEADLINE, shared).await.unwrap(), None);
    assert_eq!(timeout(TEST_DEADLINE, bound).await.unwrap(), None);
    assert!(old.cancel.is_cancelled());
    assert_eq!(
        pool.maybe_reflect_public_addr(IpFamily::V4, None).await,
        None
    );
    assert_eq!(
        pool.maybe_reflect_public_addr(IpFamily::V4, Some(BIND))
            .await,
        None
    );
    assert_no_more_requests(&stun);
    assert!(pool.shutdown_until(TEST_DEADLINE).await);
}

#[tokio::test]
async fn tcp_fallback_only_accepts_its_own_transaction() {
    use crate::network::stun::stun_probe_family_with_bind_and_tcp_fallback;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let (tcp, udp) = timeout(TEST_DEADLINE, async {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => break (tcp, udp),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::task::yield_now().await
                }
                Err(e) => panic!("UDP bind failed: {e}"),
            }
        }
    })
    .await
    .unwrap();
    let endpoint = tcp.local_addr().unwrap();
    let mapped = SocketAddr::from(([203, 0, 113, 9], 4));
    for current in [false, true] {
        let server = async {
            let first = Request::receive(&udp, BIND).await;
            udp.send_to(&[0], first.peer).await.unwrap();
            let (mut stream, source) = tcp.accept().await.unwrap();
            assert_eq!(source.ip(), BIND);
            let mut request = [0; 20];
            stream.read_exact(&mut request).await.unwrap();
            let reply_to = if current { &request } else { &first.header };
            stream
                .write_all(&binding_response(reply_to, mapped))
                .await
                .unwrap();
        };
        let address = endpoint.to_string();
        let probe =
            stun_probe_family_with_bind_and_tcp_fallback(&address, IpFamily::V4, Some(BIND), true);
        let ((), result) = timeout(TEST_DEADLINE, async { tokio::join!(server, probe) })
            .await
            .unwrap();
        assert_eq!(
            result.unwrap().map(|r| r.reflected_addr),
            current.then_some(mapped)
        );
    }
}
