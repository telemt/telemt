use super::*;

fn users(secret: &str) -> HashMap<String, String> {
    HashMap::from([("alice".to_string(), secret.to_string())])
}

#[test]
fn shared_authority_rejects_registration_through_an_old_generation() {
    let authority = UserAdmissionAuthority::new();
    let secret = "00112233445566778899aabbccddeeff";
    authority.apply_config(&users(secret), &HashMap::new());
    let credential = credential_id_from_hex(secret).unwrap();

    assert!(authority.claim_authenticated("alice", credential).is_some());
    authority.stage_user("alice", secret, false).unwrap();

    assert!(authority.claim_authenticated("alice", credential).is_none());
}

#[test]
fn stale_credential_cannot_cross_delete_and_recreate() {
    let authority = UserAdmissionAuthority::new();
    let old_secret = "00112233445566778899aabbccddeeff";
    let new_secret = "ffeeddccbbaa99887766554433221100";
    authority.apply_config(&users(old_secret), &HashMap::new());
    let old_credential = credential_id_from_hex(old_secret).unwrap();
    let old_incarnation = authority
        .authenticated_incarnation("alice", old_credential)
        .unwrap();

    authority.delete_user("alice");
    let recreated = authority.stage_user("alice", new_secret, true).unwrap();

    assert!(recreated.incarnation > old_incarnation);
    assert!(
        authority
            .authenticated_incarnation("alice", old_credential)
            .is_none()
    );
}

#[test]
fn stale_candidate_cannot_overwrite_newer_mutation() {
    let authority = UserAdmissionAuthority::new();
    let secret = "00112233445566778899aabbccddeeff";
    authority
        .activate_config_source(1, None, &users(secret), &HashMap::new())
        .unwrap();
    let candidate_epoch = authority.epoch();
    authority.stage_user("alice", secret, false).unwrap();

    assert!(
        authority
            .activate_config_source(2, Some(candidate_epoch), &users(secret), &HashMap::new(),)
            .is_none()
    );
    assert!(!authority.is_user_enabled("alice"));

    let disabled = HashMap::from([("alice".to_string(), false)]);
    assert!(
        authority
            .apply_config_from_source(1, &users(secret), &disabled)
            .is_none()
    );
    assert!(
        authority
            .apply_config_from_source(2, &users(secret), &disabled)
            .is_some()
    );
    assert!(!authority.is_user_enabled("alice"));
}

#[test]
fn stale_generation_snapshot_cannot_reopen_reconciled_user() {
    let authority = UserAdmissionAuthority::new();
    let secret = "00112233445566778899aabbccddeeff";
    authority
        .activate_config_source(1, None, &users(secret), &HashMap::new())
        .unwrap();
    authority.stage_user("alice", secret, false).unwrap();

    let disabled = HashMap::from([("alice".to_string(), false)]);
    let epoch = authority.epoch();
    authority
        .activate_config_source(2, Some(epoch), &users(secret), &disabled)
        .unwrap();
    assert!(
        authority
            .apply_config_from_source(1, &users(secret), &HashMap::new())
            .is_none()
    );

    assert!(!authority.is_user_enabled("alice"));
    assert_eq!(authority.stale_config_source_rejections(), 1);
}

#[test]
fn registration_dropped_before_publication_cannot_leave_an_owner() {
    let authority = UserAdmissionAuthority::new();
    let secret = "00112233445566778899aabbccddeeff";
    authority.apply_config(&users(secret), &HashMap::new());
    let credential = credential_id_from_hex(secret).unwrap();
    let mut publication = authority.claim_authenticated("alice", credential).unwrap();
    let registration = publication.take_registration().unwrap();

    drop(registration);
    publication.commit();

    assert_eq!(authority.cancel_user_owners("alice"), 0);
}

#[test]
fn quota_identity_follows_credential_rotation_and_recreation() {
    let quota_store = Arc::new(QuotaStore::default());
    let authority = UserAdmissionAuthority::new_with_quota_store(quota_store.clone());
    let old_secret = "00112233445566778899aabbccddeeff";
    let new_secret = "ffeeddccbbaa99887766554433221100";
    authority.apply_config(&users(old_secret), &HashMap::new());
    let old_incarnation = authority
        .authenticated_incarnation("alice", credential_id_from_hex(old_secret).unwrap())
        .unwrap();
    let old_quota = quota_store.handle_exact("alice", old_incarnation).unwrap();
    old_quota.charge(40);

    let rotated = authority.stage_user("alice", new_secret, true).unwrap();
    let rotated_quota = quota_store
        .handle_exact("alice", rotated.incarnation)
        .unwrap();
    old_quota.charge(20);

    assert_eq!(rotated_quota.used(), 40);
    authority.delete_user("alice");
    let recreated = authority.stage_user("alice", old_secret, true).unwrap();
    assert_eq!(
        quota_store
            .handle_exact("alice", recreated.incarnation)
            .unwrap()
            .used(),
        0
    );
}

#[test]
fn settled_admission_records_return_to_the_fixed_live_set() {
    let authority = UserAdmissionAuthority::new();
    let live = users("00112233445566778899aabbccddeeff");
    authority.apply_config(&live, &HashMap::new());
    let owner = authority.register_legacy("alice").unwrap();
    let mut settled = Vec::new();
    for cycle in 0..4 {
        let mut batch = live.clone();
        for id in 0..256 {
            let name = format!("tmp-{cycle}-{id:03}");
            let secret = format!("{:032x}", cycle * 256 + id + 1);
            authority.stage_user(&name, &secret, true).unwrap();
            batch.insert(name, secret);
        }
        authority.apply_config(&batch, &HashMap::new());
        for name in batch.keys().filter(|name| !live.contains_key(*name)) {
            authority.delete_user(name);
        }
        authority.apply_config(&live, &HashMap::new());
        let state = authority.state.lock();
        let key_bytes = state.users.keys().map(String::len).sum::<usize>();
        settled.push((state.users.len(), key_bytes));
        assert_eq!(state.owners_by_user.len(), 1);
        assert_eq!(state.owners_by_user["alice"].len(), 1);
        assert!(!owner.is_cancelled());
    }
    assert_eq!(settled, [(1, "alice".len()); 4]);
}

#[test]
fn admission_record_requires_both_deletion_acknowledgement_and_last_unregister() {
    let secret = "00112233445566778899aabbccddeeff";
    let credential = credential_id_from_hex(secret).unwrap();
    let configured = users(secret);
    let absent = HashMap::new();
    let enabled = HashMap::new();
    for drop_first in [true, false] {
        let authority = UserAdmissionAuthority::new();
        authority.apply_config(&absent, &enabled);
        // The API can create and delete the user before the watcher sees either change.
        authority.stage_user("alice", secret, true).unwrap();
        let mut owner = authority.register_legacy("alice");
        let stale_epoch = authority.epoch();
        let deleted = authority.delete_user("alice");
        assert!(owner.as_ref().unwrap().is_cancelled());
        if drop_first {
            drop(owner.take());
        }
        assert!(
            authority
                .apply_config_from_source(1, &absent, &enabled)
                .is_none()
        );
        assert!(matches!(
            authority.state.lock().users["alice"].mutation_override,
            Some(UserOverride::Deleted)
        ));
        authority.apply_config(&configured, &enabled);
        assert!(!authority.is_user_enabled("alice"));
        assert!(authority.claim_authenticated("alice", credential).is_none());

        authority.apply_config(&absent, &enabled);
        let epoch = authority.epoch();
        assert_eq!(
            authority.state.lock().users.contains_key("alice"),
            !drop_first
        );
        drop(owner);
        assert!(authority.state.lock().users.is_empty());
        assert!(authority.state.lock().owners_by_user.is_empty());
        assert_eq!(authority.epoch(), epoch);
        assert!(
            authority
                .activate_config_source(0, Some(stale_epoch), &configured, &enabled)
                .is_none()
        );
        assert!(
            authority
                .authenticated_incarnation("alice", credential)
                .is_none()
        );
        authority.apply_config(&configured, &enabled);
        let fresh = authority.register_legacy("alice").unwrap();
        assert!(fresh.incarnation() > deleted.incarnation);
    }
}

#[test]
fn config_removal_racing_owner_drops_retires_the_record_once_drained() {
    let authority = UserAdmissionAuthority::new();
    let configured = users("00112233445566778899aabbccddeeff");
    for _ in 0..16 {
        authority.apply_config(&configured, &HashMap::new());
        let owners = [(); 2].map(|_| authority.register_legacy("alice").unwrap());
        let tokens = owners.each_ref().map(UserSessionRegistration::token);
        let start = std::sync::Barrier::new(3);
        let cancelled = std::thread::scope(|scope| {
            for owner in owners {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    drop(owner);
                });
            }
            start.wait();
            authority.apply_config(&HashMap::new(), &HashMap::new())
        });
        let revoked = tokens.iter().filter(|token| token.is_cancelled()).count();
        assert_eq!(cancelled, [("alice".to_owned(), revoked)]);
        let state = authority.state.lock();
        assert!(state.users.is_empty());
        assert!(state.owners_by_user.is_empty());
    }
}

#[test]
fn late_unregister_preserves_a_recreated_user_and_its_quota() {
    let secret = "00112233445566778899aabbccddeeff";
    for register_first in [false, true] {
        let authority = UserAdmissionAuthority::new();
        authority.apply_config(&users(secret), &HashMap::new());
        let old = authority.register_legacy("alice").unwrap();
        let old_quota = authority
            .quota_store
            .handle_exact("alice", old.incarnation())
            .unwrap();
        old_quota.charge(42);
        // A direct configuration removal has no API override.
        assert_eq!(
            authority.apply_config(&HashMap::new(), &HashMap::new()),
            [("alice".to_owned(), 1)]
        );
        assert!(old.is_cancelled());
        assert!(authority.state.lock().users.contains_key("alice"));
        let fresh = authority.stage_user("alice", secret, true).unwrap();
        assert!(fresh.incarnation > old.incarnation());
        let current = register_first.then(|| authority.register_legacy("alice").unwrap());
        let epoch = authority.epoch();
        drop(old);
        old_quota.charge(1);
        assert_eq!(authority.epoch(), epoch);
        let current = current.unwrap_or_else(|| authority.register_legacy("alice").unwrap());
        assert_eq!(current.incarnation(), fresh.incarnation);
        assert!(!current.is_cancelled());
        assert_eq!(
            authority
                .quota_store
                .handle_exact("alice", fresh.incarnation)
                .unwrap()
                .used(),
            0
        );
        assert_eq!(authority.cancel_user_owners("alice"), 1);
        assert!(current.is_cancelled());
    }
}
