use super::*;

pub(super) struct TlsClientValidation {
    pub(super) digest: [u8; tls::TLS_DIGEST_LEN],
    pub(super) session_id: [u8; 32],
    pub(super) session_id_len: usize,
    pub(super) user: String,
    pub(super) secret: [u8; ACCESS_SECRET_BYTES],
    /// Secret-derived hint key of the matched snapshot entry, if any.
    pub(super) hint_key: Option<u64>,
}

pub(super) async fn validate_tls_client(
    handshake: &[u8],
    peer: SocketAddr,
    config: &ProxyConfig,
    shared: &ProxySharedState,
    preferred_user_hint: Option<&str>,
    client_sni: &Option<String>,
) -> Option<TlsClientValidation> {
    let validation_digest: [u8; tls::TLS_DIGEST_LEN];
    let mut validation_session_id = [0u8; 32];
    let validation_session_id_len: usize;
    let validated_user: String;
    let mut validated_secret = [0u8; ACCESS_SECRET_BYTES];
    let mut validated_hint_key: Option<u64> = None;

    if let Some(snapshot) = config.runtime_user_auth() {
        let parsed = match parse_tls_auth_material(
            handshake,
            config.access.ignore_time_skew,
            config.access.replay_window_secs,
        ) {
            Some(parsed) => parsed,
            None => {
                auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
                maybe_apply_server_hello_delay(config).await;
                debug!(peer = %peer, "TLS handshake auth material parsing failed");
                return None;
            }
        };

        let sticky_ip_hint = sticky_hint_get_by_ip(shared, peer.ip());
        let sticky_ip_candidates =
            sticky_ip_hint.and_then(|hint_key| snapshot.candidate_ids_by_hint_key(hint_key));
        let preferred_user_id = preferred_user_hint.and_then(|user| snapshot.user_id_by_name(user));
        let sticky_sni_hint = client_sni
            .as_deref()
            .and_then(|sni| sticky_hint_get_by_sni(shared, sni));
        let sticky_sni_candidates =
            sticky_sni_hint.and_then(|hint_key| snapshot.candidate_ids_by_hint_key(hint_key));
        let sticky_prefix_hint = sticky_hint_get_by_ip_prefix(shared, peer.ip());
        let sticky_prefix_candidates =
            sticky_prefix_hint.and_then(|hint_key| snapshot.candidate_ids_by_hint_key(hint_key));
        let sni_candidates = client_sni
            .as_deref()
            .and_then(|sni| snapshot.sni_candidates(sni));
        let sni_initial_candidates = client_sni
            .as_deref()
            .and_then(|sni| snapshot.sni_initial_candidates(sni));

        let overload = auth_probe_saturation_is_throttled_in(shared, Instant::now());

        // Every id below is resolved against `snapshot`, the same snapshot the
        // scan validates against, so a reload cannot redirect a hint.
        let preferred_ids = preferred_user_id.map(|user_id| [user_id]);
        let mut hint_lists: Vec<&[u32]> = Vec::with_capacity(6 + RECENT_USER_RING_SCAN_LIMIT);
        hint_lists.extend(sticky_ip_candidates);
        hint_lists.extend(preferred_ids.as_ref().map(|ids| ids.as_slice()));
        hint_lists.extend(sticky_sni_candidates);
        hint_lists.extend(sticky_prefix_candidates);
        hint_lists.extend(sni_candidates);
        hint_lists.extend(sni_initial_candidates);
        recent_hint_lists_in(shared, snapshot, &mut hint_lists);

        let (scan, validation_checks) =
            scan_auth_candidates(shared, snapshot, &hint_lists, true, |entry| {
                validate_tls_secret_candidate(&parsed, handshake, &entry.secret)
            })
            .await;
        drop(hint_lists);

        shared
            .handshake
            .auth_expensive_checks_total
            .fetch_add(validation_checks as u64, Ordering::Relaxed);

        match scan {
            CandidateScan::Matched { user_id, value } => {
                let Some(entry) = snapshot.entry_by_id(user_id) else {
                    unreachable!("scan only matches ids of its snapshot");
                };
                validation_digest = value.digest;
                validation_session_id = value.session_id;
                validation_session_id_len = value.session_id_len;
                validated_secret.copy_from_slice(&entry.secret);
                validated_user = entry.user.clone();
                validated_hint_key = Some(entry.hint_key);
            }
            CandidateScan::NoMatch => {
                let failure_now = Instant::now();
                auth_probe_note_expensive_invalid_scan_in(
                    shared,
                    failure_now,
                    validation_checks,
                    overload,
                );
                auth_probe_record_failure_in(shared, peer.ip(), failure_now);
                maybe_apply_server_hello_delay(config).await;
                debug!(
                    peer = %peer,
                    ignore_time_skew = config.access.ignore_time_skew,
                    validation_checks = validation_checks,
                    "TLS handshake validation failed - no matching user or time skew"
                );
                return None;
            }
            CandidateScan::Refused(refusal) => {
                // Overload, not a bad secret: no per-IP failure is recorded.
                maybe_apply_server_hello_delay(config).await;
                debug!(
                    peer = %peer,
                    refusal = ?refusal,
                    validation_checks = validation_checks,
                    "TLS handshake refused: authentication scan admission unavailable"
                );
                return None;
            }
            CandidateScan::DeadlineExceeded => {
                shared
                    .handshake
                    .auth_budget_exhausted_total
                    .fetch_add(1, Ordering::Relaxed);
                auth_probe_note_saturation_in(shared, Instant::now());
                maybe_apply_server_hello_delay(config).await;
                debug!(
                    peer = %peer,
                    validation_checks = validation_checks,
                    "TLS handshake refused: authentication scan deadline exceeded"
                );
                return None;
            }
        }
    } else {
        let secrets = decode_user_secrets_in(shared, config, preferred_user_hint);
        let validation = match tls::validate_tls_handshake_with_replay_window(
            handshake,
            &secrets,
            config.access.ignore_time_skew,
            config.access.replay_window_secs,
        ) {
            Some(v) => v,
            None => {
                auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
                maybe_apply_server_hello_delay(config).await;
                debug!(
                    peer = %peer,
                    ignore_time_skew = config.access.ignore_time_skew,
                    "TLS handshake validation failed - no matching user or time skew"
                );
                return None;
            }
        };
        let secret = match secrets.iter().find(|(name, _)| *name == validation.user) {
            Some((_, s)) if s.len() == ACCESS_SECRET_BYTES => s,
            _ => {
                maybe_apply_server_hello_delay(config).await;
                return None;
            }
        };

        validation_digest = validation.digest;
        validation_session_id_len = validation.session_id.len();
        if validation_session_id_len > validation_session_id.len() {
            maybe_apply_server_hello_delay(config).await;
            return None;
        }
        validation_session_id[..validation_session_id_len].copy_from_slice(&validation.session_id);
        validated_user = validation.user;
        validated_secret.copy_from_slice(secret);
    }

    if config
        .access
        .is_user_source_ip_denied(validated_user.as_str(), peer.ip())
    {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        maybe_apply_server_hello_delay(config).await;
        warn!(
            peer = %peer,
            user = %validated_user,
            "TLS handshake rejected: client source IP on per-user deny list (access.user_source_deny)"
        );
        return None;
    }

    Some(TlsClientValidation {
        digest: validation_digest,
        session_id: validation_session_id,
        session_id_len: validation_session_id_len,
        user: validated_user,
        secret: validated_secret,
        hint_key: validated_hint_key,
    })
}
