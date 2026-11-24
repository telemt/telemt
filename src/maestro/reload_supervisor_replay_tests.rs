use super::*;
use crate::stats::ReplayChecker;
use std::path::Path;
use tokio::sync::oneshot;

const CONFIG: &str = r#"
[general]
use_middle_proxy = false
middle_proxy_nat_probe = false
beobachten = false
[censorship]
tls_emulation = false
[access]
replay_check_len = 512
replay_window_secs = 60
[access.users]
alice = "00112233445566778899aabbccddeeff"
"#;

async fn wait_for_phase(control: &ReloadControl, id: u64, phase: ReloadPhase) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = control.status(id).await.unwrap();
            if status.state == phase {
                assert!(status.warnings.is_empty());
                return;
            }
            assert!(matches!(
                status.state,
                ReloadPhase::Accepted
                    | ReloadPhase::Preparing
                    | ReloadPhase::Activating
                    | ReloadPhase::Draining
            ));
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reload did not reach the expected phase");
}

async fn reload(control: &ReloadControl, path: &Path, mode: ReloadMode) -> u64 {
    let body = std::fs::read_to_string(path).unwrap();
    let config = Arc::new(toml::from_str::<ProxyConfig>(&body).unwrap());
    let revision =
        crate::config::observation::source_revision(&[(path.to_path_buf(), body)].into());
    let request = ReloadRequest {
        mode,
        timeout_secs: (mode == ReloadMode::Drain).then_some(30),
        ..ReloadRequest::default()
    };
    let accepted = control.submit(config, revision, request).await.unwrap();
    let phase = match mode {
        ReloadMode::Instant => ReloadPhase::Succeeded,
        ReloadMode::Drain => ReloadPhase::Draining,
    };
    wait_for_phase(control, accepted.reload_id, phase).await;
    accepted.reload_id
}

async fn check_replay_continuity(mode: ReloadMode) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, CONFIG).unwrap();
    let (handle, active) = spawn_for_quiesce(path.clone());
    let control = &handle.control;

    // Both sides of the measured reload must use production runtime construction.
    reload(control, &path, ReloadMode::Instant).await;
    let old = active.load_full();
    let reference = ReplayChecker::new(512, Duration::from_secs(60));
    for checker in [&*old.replay_checker, &reference] {
        assert!(!checker.check_and_add_handshake(b"before"));
        assert!(checker.claim_tls_digest(b"before").unwrap().commit());
        checker.age_entries_for_test(Duration::from_secs(45));
    }

    let (ready, started) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let (result, completed) = oneshot::channel();
    let checker = old.replay_checker.clone();
    assert!(old.spawn_session(async move {
        let claim = checker.claim_tls_digest(b"in-flight").unwrap();
        ready.send(()).unwrap();
        released.await.unwrap();
        let seen = checker.check_and_add_handshake(b"after");
        result.send((seen, claim.commit())).unwrap();
    }));
    started.await.unwrap();

    let id = reload(control, &path, mode).await;
    let new = active.load_full();
    assert_eq!(new.id, old.id + 1);
    let current = &*new.replay_checker;
    for checker in [&reference, current] {
        assert!(checker.check_and_add_handshake(b"before"), "{mode:?}");
        assert!(checker.claim_tls_digest(b"before").is_none(), "{mode:?}");
        assert!(!checker.check_and_add_handshake(b"after"));
        assert!(checker.claim_tls_digest(b"after").unwrap().commit());
    }
    if mode == ReloadMode::Drain {
        assert!(current.claim_tls_digest(b"in-flight").is_none());
        release.send(()).unwrap();
        assert_eq!(completed.await.unwrap(), (true, true));
        wait_for_phase(control, id, ReloadPhase::Succeeded).await;
        assert!(current.check_tls_digest(b"in-flight"));
    } else {
        assert!(completed.await.is_err());
        assert!(current.claim_tls_digest(b"in-flight").is_some());
    }

    // Original ages are now 75s and then 135s. TLS has a 120s minimum.
    for checker in [&reference, current] {
        checker.age_entries_for_test(Duration::from_secs(30));
        assert!(!checker.check_and_add_handshake(b"before"));
        assert!(checker.check_and_add_handshake(b"after"));
        assert!(checker.check_tls_digest(b"before"));
        checker.age_entries_for_test(Duration::from_secs(60));
        assert!(!checker.check_tls_digest(b"before"));
        assert!(checker.check_tls_digest(b"after"));
    }
    handle.quiesce().await;
    new.stop_sessions().await;
    new.stop_background_tasks().await;
}

#[tokio::test]
async fn instant_reload_keeps_replay_history_and_releases_cancelled_claims() {
    check_replay_continuity(ReloadMode::Instant).await;
}

#[tokio::test]
async fn draining_reload_keeps_replay_history_and_pending_claims() {
    check_replay_continuity(ReloadMode::Drain).await;
}

#[tokio::test]
async fn replay_eviction_matches_one_bounded_checker_across_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, CONFIG).unwrap();
    let (handle, active) = spawn_for_quiesce(path.clone());
    let reference = ReplayChecker::new(512, Duration::from_secs(60));
    for round in 0..3 {
        reload(&handle.control, &path, ReloadMode::Instant).await;
        let current = active.load_full().replay_checker.clone();
        // Reverse each pass so the most recent entries are checked before eviction.
        for i in 0..2048_u32 {
            let key = if round % 2 == 0 { i } else { 2047 - i }.to_le_bytes();
            assert_eq!(
                current.check_and_add_tls_digest(&key),
                reference.check_and_add_tls_digest(&key)
            );
            assert_eq!(
                current.check_and_add_handshake(&key),
                reference.check_and_add_handshake(&key)
            );
        }
        let stats = current.stats();
        assert_eq!(stats.total_entries, reference.stats().total_entries);
        assert!(stats.total_entries <= 2 * 512);
        assert_eq!(stats.total_queue_len, stats.total_entries);
    }
    handle.quiesce().await;
    active.load_full().stop_background_tasks().await;
}

#[tokio::test]
async fn changing_replay_window_isolates_the_new_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, CONFIG).unwrap();
    let (handle, active) = spawn_for_quiesce(path.clone());
    reload(&handle.control, &path, ReloadMode::Instant).await;
    let old = active.load_full().replay_checker.clone();
    assert!(!old.check_and_add_handshake(b"old"));
    let claim = old.claim_tls_digest(b"pending").unwrap();

    std::fs::write(&path, CONFIG.replace("window_secs = 60", "window_secs = 0")).unwrap();
    reload(&handle.control, &path, ReloadMode::Instant).await;
    let new = active.load_full().replay_checker.clone();
    assert_eq!(new.stats().window_secs, 0);
    assert!(!new.check_and_add_handshake(b"old"));
    assert!(!new.check_and_add_handshake(b"old"));
    assert!(claim.commit());
    assert!(!new.check_and_add_tls_digest(b"pending"));
    assert!(new.check_and_add_tls_digest(b"pending"));
    assert!(old.check_and_add_handshake(b"old"));
    handle.quiesce().await;
    active.load_full().stop_background_tasks().await;
}

#[test]
fn replay_compatibility_requires_matching_policy_and_credential_identities() {
    let mut current: ProxyConfig = toml::from_str(CONFIG).unwrap();
    current.rebuild_runtime_user_auth().unwrap();
    let mut candidate = current.clone();
    candidate.general.beobachten = true;
    candidate
        .access
        .users
        .get_mut("alice")
        .unwrap()
        .make_ascii_uppercase();
    candidate.rebuild_runtime_user_auth().unwrap();
    assert!(compatible_replay_policy(&current, &candidate));

    let mut changed = current.clone();
    changed.access.replay_check_len += 1;
    assert!(!compatible_replay_policy(&current, &changed));
    changed = current.clone();
    changed.access.ignore_time_skew = !current.access.ignore_time_skew;
    assert!(!compatible_replay_policy(&current, &changed));

    let rotated = "ffeeddccbbaa99887766554433221100";
    for (name, secret) in [
        ("alice", rotated),
        ("bob", current.access.users["alice"].as_str()),
    ] {
        let mut changed = current.clone();
        changed.access.users = [(name.into(), secret.into())].into();
        changed.rebuild_runtime_user_auth().unwrap();
        assert!(!compatible_replay_policy(&current, &changed));
    }
    candidate.access.users.insert("bob".into(), rotated.into());
    candidate.rebuild_runtime_user_auth().unwrap();
    assert!(!compatible_replay_policy(&current, &candidate));
    assert!(!compatible_replay_policy(&candidate, &current));
}
