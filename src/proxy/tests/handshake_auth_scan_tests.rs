//! Regression tests for complete, deduplicated, admission-bounded user scans.

use super::security_tests::{
    make_valid_mtproto_handshake, make_valid_tls_client_hello_with_sni_and_alpn,
    make_valid_tls_handshake_with_fill,
};
use super::*;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn secret_hex_for(idx: u32) -> String {
    format!("{:032x}", 0x1000_0000_u128 + u128::from(idx))
}

fn secret_bytes(secret_hex: &str) -> Vec<u8> {
    hex::decode(secret_hex).expect("test secret must be hex")
}

fn base_config() -> ProxyConfig {
    let mut config = ProxyConfig::default();
    config.access.users.clear();
    config.access.ignore_time_skew = true;
    config.general.modes.secure = true;
    config
}

fn config_with_numbered_users(prefix: &str, count: u32) -> ProxyConfig {
    let mut config = base_config();
    for idx in 0..count {
        config
            .access
            .users
            .insert(format!("{prefix}{idx:03}"), secret_hex_for(idx));
    }
    config
}

fn force_global_overload(shared: &ProxySharedState) {
    let now = Instant::now();
    let mut saturation = shared.handshake.auth_probe_saturation.lock().unwrap();
    *saturation = Some(AuthProbeSaturationState {
        fail_streak: AUTH_PROBE_BACKOFF_START_FAILS,
        blocked_until: now + Duration::from_secs(30),
        last_seen: now,
    });
}

fn expensive_checks(shared: &ProxySharedState) -> u64 {
    shared
        .handshake
        .auth_expensive_checks_total
        .load(Ordering::Relaxed)
}

async fn tls_auth(
    config: &ProxyConfig,
    shared: &ProxySharedState,
    peer: SocketAddr,
    handshake: &[u8],
) -> Option<String> {
    let replay_checker = ReplayChecker::new(128, Duration::from_secs(60));
    let rng = SecureRandom::new();
    match handle_tls_handshake_with_shared(
        handshake,
        tokio::io::empty(),
        tokio::io::sink(),
        peer,
        config,
        &replay_checker,
        &rng,
        None,
        shared,
    )
    .await
    {
        HandshakeResult::Success((_, _, user)) => Some(user),
        _ => None,
    }
}

async fn mtproto_auth(
    config: &ProxyConfig,
    shared: &ProxySharedState,
    peer: SocketAddr,
    secret_hex: &str,
) -> Option<String> {
    let handshake = make_valid_mtproto_handshake(secret_hex, ProtoTag::Secure, 2);
    let replay_checker = ReplayChecker::new(128, Duration::from_secs(60));
    match handle_mtproto_handshake_with_shared(
        &handshake,
        tokio::io::empty(),
        tokio::io::sink(),
        peer,
        config,
        &replay_checker,
        false,
        None,
        shared,
    )
    .await
    {
        HandshakeResult::Success((_, _, success)) => Some(success.user.clone()),
        _ => None,
    }
}

// Defect 1: one process-wide overload flag used to truncate every scan to
// 8/16 candidates, rejecting valid users that sort later.

#[tokio::test]
async fn tls_overload_still_authenticates_user_outside_first_candidates() {
    let mut config = config_with_numbered_users("user-", 32);
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();
    force_global_overload(shared.as_ref());

    let last = secret_hex_for(31);
    let handshake = make_valid_tls_handshake_with_fill(&secret_bytes(&last), 0, 0x42);
    let peer: SocketAddr = "198.51.100.31:40001".parse().unwrap();

    let user = tls_auth(&config, shared.as_ref(), peer, &handshake).await;
    assert_eq!(user.as_deref(), Some("user-031"));
    assert_eq!(expensive_checks(shared.as_ref()), 32);
}

#[tokio::test]
async fn mtproto_overload_still_authenticates_user_outside_first_candidates() {
    let mut config = config_with_numbered_users("user-", 32);
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();
    force_global_overload(shared.as_ref());

    let peer: SocketAddr = "198.51.100.32:40001".parse().unwrap();
    let user = mtproto_auth(&config, shared.as_ref(), peer, &secret_hex_for(31)).await;
    assert_eq!(user.as_deref(), Some("user-031"));
    assert_eq!(expensive_checks(shared.as_ref()), 32);
}

// Defect 2: the 64-entry tried list stopped deduplicating, so hint lists longer
// than 64 re-checked users and consumed the budget before the full pass ended.

#[tokio::test]
async fn tls_long_sni_hint_list_checks_each_user_once() {
    // 100 users share the SNI initial 'a', so the SNI-initial hint list holds 100
    // ids; the valid user sorts last and is only reached by the full pass.
    let mut config = config_with_numbered_users("a", 100);
    let valid_secret = secret_hex_for(500);
    config
        .access
        .users
        .insert("zz-last".to_string(), valid_secret.clone());
    config.censorship.tls_domain = "a-front.example".to_string();
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();

    let handshake = make_valid_tls_client_hello_with_sni_and_alpn(
        &secret_bytes(&valid_secret),
        0,
        "a-front.example",
        &[b"h2"],
    );
    let peer: SocketAddr = "198.51.100.40:40001".parse().unwrap();

    let user = tls_auth(&config, shared.as_ref(), peer, &handshake).await;
    assert_eq!(user.as_deref(), Some("zz-last"));
    assert_eq!(
        expensive_checks(shared.as_ref()),
        101,
        "every user must be checked exactly once"
    );
}

#[tokio::test]
async fn mtproto_repeated_recent_hints_check_each_user_once() {
    // 70 users share one secret, so one hint key maps to 70 ids; the recent ring
    // repeats that key, and the valid user sorts last.
    let mut config = base_config();
    let shared_secret = secret_hex_for(7);
    for idx in 0..70u32 {
        config
            .access
            .users
            .insert(format!("shared-{idx:03}"), shared_secret.clone());
    }
    let valid_secret = secret_hex_for(900);
    config
        .access
        .users
        .insert("zz-last".to_string(), valid_secret.clone());
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();

    let snapshot = config.runtime_user_auth().unwrap();
    let shared_hint = snapshot
        .entry_by_id(snapshot.user_id_by_name("shared-000").unwrap())
        .unwrap()
        .hint_key;
    assert_eq!(
        snapshot
            .candidate_ids_by_hint_key(shared_hint)
            .unwrap()
            .len(),
        70
    );
    for _ in 0..RECENT_USER_RING_SCAN_LIMIT {
        record_recent_user_success_in(shared.as_ref(), shared_hint);
    }

    let peer: SocketAddr = "198.51.100.41:40001".parse().unwrap();
    let user = mtproto_auth(&config, shared.as_ref(), peer, &valid_secret).await;
    assert_eq!(user.as_deref(), Some("zz-last"));
    assert_eq!(
        expensive_checks(shared.as_ref()),
        71,
        "every user must be checked exactly once"
    );
}

#[tokio::test]
async fn tls_invalid_scan_with_long_hint_lists_checks_each_user_once() {
    let mut config = config_with_numbered_users("a", 150);
    config.censorship.tls_domain = "a-front.example".to_string();
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();

    let handshake =
        make_valid_tls_client_hello_with_sni_and_alpn(&[0xEE; 16], 0, "a-front.example", &[b"h2"]);
    let peer: SocketAddr = "198.51.100.42:40001".parse().unwrap();

    assert!(
        tls_auth(&config, shared.as_ref(), peer, &handshake)
            .await
            .is_none()
    );
    assert_eq!(expensive_checks(shared.as_ref()), 150);
    assert_eq!(
        shared
            .handshake
            .auth_budget_exhausted_total
            .load(Ordering::Relaxed),
        0,
        "a complete scan is not a budget exhaustion"
    );
}

// Reload safety: hints are secret-derived keys resolved against the snapshot of
// the handshake, so adding, rotating or deleting users cannot redirect a stale
// hint to a different user.

#[tokio::test]
async fn tls_reload_add_rotate_delete_follow_current_snapshot() {
    let alice_v1 = secret_hex_for(1);
    let alice_v2 = secret_hex_for(2);
    let bob = secret_hex_for(3);
    let aaron = secret_hex_for(4);
    let dave = secret_hex_for(5);
    let peer: SocketAddr = "198.51.100.50:40001".parse().unwrap();
    let shared = ProxySharedState::new();
    let mut fill = 0x10u8;
    let mut hello = |secret: &str| {
        fill = fill.wrapping_add(1);
        make_valid_tls_handshake_with_fill(&secret_bytes(secret), 0, fill)
    };

    let mut gen1 = base_config();
    gen1.access.users.insert("alice".into(), alice_v1.clone());
    gen1.access.users.insert("bob".into(), bob.clone());
    gen1.rebuild_runtime_user_auth().unwrap();
    assert_eq!(
        tls_auth(&gen1, shared.as_ref(), peer, &hello(&alice_v1))
            .await
            .as_deref(),
        Some("alice")
    );
    let alice_gen1_id = gen1.runtime_user_auth().unwrap().user_id_by_name("alice");

    // Rotate alice and add aaron, which takes alice's old positional id.
    let mut gen2 = base_config();
    gen2.access.users.insert("aaron".into(), aaron.clone());
    gen2.access.users.insert("alice".into(), alice_v2.clone());
    gen2.access.users.insert("bob".into(), bob.clone());
    gen2.rebuild_runtime_user_auth().unwrap();
    assert_eq!(
        gen2.runtime_user_auth().unwrap().user_id_by_name("aaron"),
        alice_gen1_id,
        "test precondition: positional ids shift on reload"
    );
    assert_eq!(
        tls_auth(&gen2, shared.as_ref(), peer, &hello(&alice_v1)).await,
        None,
        "rotated-away secret must be rejected"
    );
    assert_eq!(
        tls_auth(&gen2, shared.as_ref(), peer, &hello(&aaron))
            .await
            .as_deref(),
        Some("aaron"),
        "stale sticky hint must not map aaron onto alice"
    );
    assert_eq!(
        tls_auth(&gen2, shared.as_ref(), peer, &hello(&alice_v2))
            .await
            .as_deref(),
        Some("alice")
    );

    // Delete alice, add dave.
    let mut gen3 = base_config();
    gen3.access.users.insert("aaron".into(), aaron.clone());
    gen3.access.users.insert("bob".into(), bob.clone());
    gen3.access.users.insert("dave".into(), dave.clone());
    gen3.rebuild_runtime_user_auth().unwrap();
    assert_eq!(
        tls_auth(&gen3, shared.as_ref(), peer, &hello(&alice_v2)).await,
        None,
        "deleted user must be rejected even with a fresh sticky hint"
    );
    assert_eq!(
        tls_auth(&gen3, shared.as_ref(), peer, &hello(&dave))
            .await
            .as_deref(),
        Some("dave")
    );
    assert_eq!(
        tls_auth(&gen3, shared.as_ref(), peer, &hello(&bob))
            .await
            .as_deref(),
        Some("bob")
    );
}

#[tokio::test]
async fn mtproto_reload_moved_secret_authenticates_its_new_owner() {
    let moved = secret_hex_for(10);
    let peer: SocketAddr = "198.51.100.51:40001".parse().unwrap();
    let shared = ProxySharedState::new();

    let mut gen1 = base_config();
    gen1.access.users.insert("carol".into(), moved.clone());
    gen1.access.users.insert("erin".into(), secret_hex_for(11));
    gen1.rebuild_runtime_user_auth().unwrap();
    assert_eq!(
        mtproto_auth(&gen1, shared.as_ref(), peer, &moved)
            .await
            .as_deref(),
        Some("carol")
    );

    // The secret now belongs to a different user; carol is rotated.
    let mut gen2 = base_config();
    gen2.access.users.insert("aaa".into(), moved.clone());
    gen2.access.users.insert("carol".into(), secret_hex_for(12));
    gen2.access.users.insert("erin".into(), secret_hex_for(11));
    gen2.rebuild_runtime_user_auth().unwrap();
    assert_eq!(
        mtproto_auth(&gen2, shared.as_ref(), peer, &moved)
            .await
            .as_deref(),
        Some("aaa")
    );
    assert_eq!(
        mtproto_auth(&gen2, shared.as_ref(), peer, &secret_hex_for(12))
            .await
            .as_deref(),
        Some("carol")
    );
    assert_eq!(
        mtproto_auth(&gen2, shared.as_ref(), peer, &secret_hex_for(10_000)).await,
        None
    );
}

// Overload stays bounded: admission caps concurrent full scans and queued
// handshakes; refusals are counted on their own and are not bad secrets.

#[tokio::test]
async fn saturated_admission_refuses_explicitly_without_penalizing_peers() {
    let mut config = config_with_numbered_users("user-", 64);
    config.rebuild_runtime_user_auth().unwrap();
    let shared = ProxySharedState::new();
    let admission = &shared.handshake.auth_scan_admission;

    let mut held = Vec::new();
    for _ in 0..admission.max_concurrent() {
        held.push(admission.acquire().await.unwrap());
    }

    let attempts = AUTH_SCAN_MAX_QUEUED + 3;
    let peers = (0..attempts)
        .map(|idx| SocketAddr::from(([203, 0, 113, idx as u8 + 1], 40_000)))
        .collect::<Vec<_>>();
    let started = Instant::now();
    let results = futures::future::join_all(peers.iter().enumerate().map(|(idx, peer)| {
        let config = &config;
        let shared = shared.as_ref();
        async move {
            let hello = make_valid_tls_handshake_with_fill(&[0xEE; 16], 0, idx as u8);
            tls_auth(config, shared, *peer, &hello).await
        }
    }))
    .await;
    assert!(results.iter().all(Option::is_none));
    assert!(
        started.elapsed() >= AUTH_SCAN_ADMISSION_WAIT,
        "queued handshakes wait for admission before refusal"
    );

    assert_eq!(admission.refused_total(), attempts as u64);
    assert_eq!(
        expensive_checks(shared.as_ref()),
        (attempts * AUTH_SCAN_FAST_PATH_CHECKS) as u64,
        "refused handshakes only run the bounded fast path"
    );
    assert_eq!(admission.peak_active(), admission.max_concurrent());
    assert_eq!(admission.queued(), 0);
    assert_eq!(
        shared
            .handshake
            .auth_budget_exhausted_total
            .load(Ordering::Relaxed),
        0
    );
    for peer in &peers {
        assert_eq!(
            auth_probe_fail_streak_for_testing_in_shared(shared.as_ref(), peer.ip()),
            None,
            "an overload refusal is not a bad secret"
        );
    }

    drop(held);
    let last = secret_hex_for(63);
    let hello = make_valid_tls_handshake_with_fill(&secret_bytes(&last), 0, 0x77);
    let peer: SocketAddr = "203.0.113.200:40000".parse().unwrap();
    assert_eq!(
        tls_auth(&config, shared.as_ref(), peer, &hello)
            .await
            .as_deref(),
        Some("user-063"),
        "once capacity frees up, the full scan reaches every user"
    );
    assert_eq!(admission.active(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_invalid_scans_never_exceed_admission_limits() {
    const USERS: u32 = 1_500;
    const TASKS: usize = 24;

    let mut config = config_with_numbered_users("user-", USERS);
    config.rebuild_runtime_user_auth().unwrap();
    let config = Arc::new(config);
    let shared = ProxySharedState::new();

    let mut tasks = Vec::new();
    for idx in 0..TASKS {
        let config = Arc::clone(&config);
        let shared = Arc::clone(&shared);
        tasks.push(tokio::spawn(async move {
            let peer = SocketAddr::from(([198, 18, 0, idx as u8 + 1], 40_000));
            let user =
                mtproto_auth(&config, shared.as_ref(), peer, &secret_hex_for(USERS + 7)).await;
            assert!(user.is_none());
            auth_probe_fail_streak_for_testing_in_shared(shared.as_ref(), peer.ip()).is_some()
        }));
    }
    let mut completed = 0u64;
    for task in tasks {
        if task.await.unwrap() {
            completed += 1;
        }
    }

    let admission = &shared.handshake.auth_scan_admission;
    let refused = admission.refused_total();
    assert!(admission.peak_active() <= admission.max_concurrent());
    assert!(completed >= 1);
    assert_eq!(completed + refused, TASKS as u64);
    assert_eq!(
        expensive_checks(shared.as_ref()),
        completed * u64::from(USERS) + refused * AUTH_SCAN_FAST_PATH_CHECKS as u64,
        "admitted scans check every user once; refused ones stop after the fast path"
    );
    assert_eq!(admission.active(), 0);
    assert_eq!(admission.queued(), 0);
}
