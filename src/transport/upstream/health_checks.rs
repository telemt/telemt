use super::*;
use tokio::sync::watch;
use tokio::time::{sleep, timeout_at};

type EndpointRotation = HashMap<(usize, i16, bool), usize>;

impl UpstreamManager {
    pub(crate) async fn run_health_checks_after_activation(
        &self,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        dc_overrides: HashMap<String, Vec<String>>,
        activation: Option<watch::Receiver<bool>>,
    ) {
        let checks = self.run_health_checks(prefer_ipv6, ipv4_enabled, ipv6_enabled, dc_overrides);
        if let Some(policy) = &self.dc_probe {
            tokio::select! {
                biased;
                _ = policy.cancel.cancelled() => {}
                _ = async {
                    if let Some(mut activation) = activation
                        && activation.wait_for(|active| *active).await.is_err()
                    {
                        return;
                    }
                    checks.await;
                } => {}
            }
        } else {
            checks.await;
        }
    }

    /// Background health check based on reachable DC groups through each upstream.
    /// Upstream stays healthy while at least `MIN_HEALTHY_DC_GROUPS` groups are reachable.
    pub async fn run_health_checks(
        &self,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        dc_overrides: HashMap<String, Vec<String>>,
    ) {
        let (health_ipv4_enabled, health_ipv6_enabled) = {
            let guard = self.upstreams.read().await;
            (
                ipv4_enabled
                    || guard
                        .iter()
                        .any(|upstream| upstream.config.ipv4 == Some(true)),
                ipv6_enabled
                    || guard
                        .iter()
                        .any(|upstream| upstream.config.ipv6 == Some(true)),
            )
        };
        let groups = Self::build_health_check_groups(
            health_ipv4_enabled,
            health_ipv6_enabled,
            &dc_overrides,
        );
        let telegram_groups = self
            .telegram_policy()
            .map(|policy| policy.telegram_health_groups(&groups));
        let mut endpoint_rotation = EndpointRotation::new();

        if groups.is_empty() && telegram_groups.as_ref().is_none_or(Vec::is_empty) {
            warn!("No DC groups available for upstream health-checks");
        }

        let interval = self
            .dc_probe
            .as_ref()
            .map_or(Duration::from_secs(HEALTH_CHECK_INTERVAL_SECS), |policy| {
                policy.interval
            });
        if self.dc_probe.is_none() {
            sleep(interval).await;
        }
        loop {
            self.check_health_cycle(
                &groups,
                telegram_groups.as_deref(),
                prefer_ipv6,
                ipv4_enabled,
                ipv6_enabled,
                &mut endpoint_rotation,
            )
            .await;
            sleep(interval).await;
        }
    }

    fn health_probe_policy(&self, config: &UpstreamConfig) -> Option<&DcProbePolicy> {
        // Scoped SOCKS clients select credentials that background checks do not have.
        self.dc_probe.as_ref().filter(|_| {
            Self::is_unscoped_upstream(config)
                || !matches!(
                    &config.upstream_type,
                    UpstreamType::Socks4 { .. } | UpstreamType::Socks5 { .. }
                )
        })
    }

    async fn check_health_cycle(
        &self,
        groups: &[HealthCheckGroup],
        telegram_groups: Option<&[HealthCheckGroup]>,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        endpoint_rotation: &mut EndpointRotation,
    ) {
        if groups.is_empty() && telegram_groups.is_none_or(<[_]>::is_empty) {
            return;
        }
        let target_upstreams: Vec<usize> = {
            let guard = self.upstreams.read().await;
            let has_unscoped = guard
                .iter()
                .any(|upstream| Self::is_unscoped_upstream(&upstream.config));
            guard
                .iter()
                .enumerate()
                .filter(|(_, upstream)| {
                    Self::should_check_in_default_dc_connectivity(has_unscoped, &upstream.config)
                })
                .map(|(idx, _)| idx)
                .collect()
        };

        for i in target_upstreams {
            let (config, bind_rr) = {
                let guard = self.upstreams.read().await;
                let u = &guard[i];
                (u.config.clone(), u.bind_rr.clone())
            };
            let (upstream_ipv4_enabled, upstream_ipv6_enabled) =
                Self::resolve_probe_dc_families(&config, ipv4_enabled, ipv6_enabled);
            let upstream_prefer_ipv6 = config.prefer_ipv6(prefer_ipv6);
            let probe_policy = self.health_probe_policy(&config);
            let require_response =
                probe_policy.is_some_and(|policy| policy.mode == UpstreamDcProbeMode::Telegram);
            let groups = if require_response {
                telegram_groups.unwrap_or(groups)
            } else {
                groups
            };
            let required_healthy_groups = Self::required_healthy_group_count(groups.len());
            if required_healthy_groups == 0 {
                continue;
            }

            let mut connected_groups = 0usize;
            let mut responding_groups = 0usize;
            let mut response_ms_sum = 0.0;
            let mut latency_updates = Vec::new();
            let mut confirmed_endpoints = Vec::new();
            // The group builder orders entries by DC ID, which also orders this snapshot.
            let mut results =
                probe_policy.map(|policy| (policy.mode, Vec::with_capacity(groups.len())));

            for group in groups {
                let mut best: Option<UpstreamApiTelegramDcSnapshot> = None;

                'families: for (is_primary, endpoints) in
                    Self::health_check_endpoint_order(group, upstream_prefer_ipv6)
                {
                    let filtered_endpoints: Vec<SocketAddr> = endpoints
                        .iter()
                        .copied()
                        .filter(|endpoint| {
                            if endpoint.is_ipv4() {
                                upstream_ipv4_enabled
                            } else {
                                upstream_ipv6_enabled
                            }
                        })
                        .collect();

                    if filtered_endpoints.is_empty() {
                        continue;
                    }

                    let rotation_key = (i, group.dc_idx, is_primary);
                    let len = filtered_endpoints.len();
                    let start_idx = *endpoint_rotation.entry(rotation_key).or_insert(0) % len;

                    for step in 0..len {
                        let idx = (start_idx + step) % len;
                        let attempt = self
                            .check_health_endpoint(
                                rotation_key,
                                &config,
                                &bind_rr,
                                filtered_endpoints[idx],
                                probe_policy,
                            )
                            .await;
                        let group_ok = if require_response {
                            attempt.response_ms.is_some()
                        } else {
                            attempt.connect_ms.is_some()
                        };
                        if group_ok {
                            endpoint_rotation.insert(rotation_key, (idx + 1) % len);
                            if require_response {
                                confirmed_endpoints.push((group.dc_idx, filtered_endpoints[idx]));
                            }
                            best = Some(attempt);
                            break 'families;
                        }
                        if best.as_ref().is_none_or(|saved| {
                            saved.connect_ms.is_none() && attempt.connect_ms.is_some()
                        }) {
                            best = Some(attempt);
                        }
                    }

                    endpoint_rotation.insert(rotation_key, (start_idx + 1) % len);
                }

                if let Some(attempt) = best {
                    if let Some(connect_ms) = attempt.connect_ms {
                        connected_groups += 1;
                        let dc_idx = if require_response {
                            self.connect_latency_index(group.dc_idx)
                        } else {
                            UpstreamState::dc_array_idx(group.dc_idx)
                        };
                        if let Some(dc_idx) = dc_idx {
                            latency_updates.push((dc_idx, connect_ms));
                        }
                    }
                    if let Some(response_ms) = attempt.response_ms {
                        response_ms_sum += response_ms;
                        responding_groups += 1;
                    }
                    if let Some((_, dc)) = &mut results {
                        dc.push(attempt);
                    }
                } else if require_response && let Some((_, dc)) = &mut results {
                    dc.push(UpstreamApiTelegramDcSnapshot {
                        dc: group.dc_idx,
                        status: TelegramProbeStatus::ConnectError,
                        connect_ms: None,
                        response_ms: None,
                    });
                }
            }

            let mut guard = self.upstreams.write().await;
            let u = &mut guard[i];

            for (dc_idx, connect_ms) in latency_updates {
                u.dc_latency[dc_idx].update(connect_ms);
            }

            if connected_groups >= required_healthy_groups {
                if !u.healthy && !require_response {
                    info!(
                        upstream = i,
                        healthy_groups = connected_groups,
                        total_groups = groups.len(),
                        required_groups = required_healthy_groups,
                        "Upstream recovered by DC-group health threshold"
                    );
                }
                u.healthy = true;
                u.fails = 0;
            } else {
                u.fails = u.fails.saturating_add(1);
                if !require_response {
                    debug!(
                        upstream = i,
                        healthy_groups = connected_groups,
                        total_groups = groups.len(),
                        required_groups = required_healthy_groups,
                        fails = u.fails,
                        "Upstream health-check below DC-group threshold"
                    );
                }
                if u.fails >= self.unhealthy_fail_threshold {
                    u.healthy = false;
                    if !require_response {
                        warn!(
                            upstream = i,
                            healthy_groups = connected_groups,
                            total_groups = groups.len(),
                            required_groups = required_healthy_groups,
                            fails = u.fails,
                            "Upstream unhealthy (insufficient reachable DC groups)"
                        );
                    }
                }
            }

            if let Some((mode, dc)) = results {
                let previous = u.telegram_health();
                let previous_failures = previous.map_or(0, |window| window.failed_cycles);
                let failed_cycles =
                    if require_response && responding_groups < required_healthy_groups {
                        previous_failures.saturating_add(1)
                    } else {
                        0
                    };
                let requires_probe_recovery = failed_cycles != 0
                    && (!u.healthy
                        || previous.is_some_and(|window| window.requires_probe_recovery));
                match (
                    previous_failures >= self.unhealthy_fail_threshold,
                    failed_cycles >= self.unhealthy_fail_threshold,
                ) {
                    (false, true) => warn!(
                        upstream = i,
                        failed_cycles, "Upstream unhealthy after Telegram DC probe failures"
                    ),
                    (true, false) => {
                        info!(upstream = i, "Upstream recovered by Telegram DC probes")
                    }
                    _ => {}
                }
                u.telegram_probe = Some(TelegramProbeWindow {
                    mode,
                    dc,
                    confirmed_endpoints,
                    ipv4_enabled: upstream_ipv4_enabled,
                    ipv6_enabled: upstream_ipv6_enabled,
                    mean_response_ms: (responding_groups != 0)
                        .then(|| response_ms_sum / responding_groups as f64),
                    failed_cycles,
                    requires_probe_recovery,
                });
            }
            u.last_check = std::time::Instant::now();
        }
    }

    async fn check_health_endpoint(
        &self,
        (upstream, dc, primary): (usize, i16, bool),
        config: &UpstreamConfig,
        bind_rr: &Arc<AtomicUsize>,
        endpoint: SocketAddr,
        probe_policy: Option<&DcProbePolicy>,
    ) -> UpstreamApiTelegramDcSnapshot {
        let budget = probe_policy.map_or(
            Duration::from_secs(HEALTH_CHECK_CONNECT_TIMEOUT_SECS),
            |policy| policy.timeout,
        );
        let start = Instant::now();
        let deadline = start + budget;
        let mut result = UpstreamApiTelegramDcSnapshot {
            dc,
            status: TelegramProbeStatus::Timeout,
            connect_ms: None,
            response_ms: None,
        };
        match timeout_at(
            deadline,
            self.connect_via_upstream(upstream, config, endpoint, Some(bind_rr.clone()), budget),
        )
        .await
        {
            Ok(Ok((mut stream, _))) => {
                result.connect_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                result.status = TelegramProbeStatus::Ok;
                if probe_policy.is_some() {
                    result.status = match timeout_at(deadline, telegram_probe::probe(&mut stream))
                        .await
                    {
                        Ok(Ok(())) => {
                            result.response_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                            TelegramProbeStatus::Ok
                        }
                        Ok(Err(error)) if is_timeout_error(&error) => TelegramProbeStatus::Timeout,
                        Ok(Err(
                            ProxyError::InvalidHandshake(_)
                            | ProxyError::InvalidMessageLength { .. },
                        )) => TelegramProbeStatus::InvalidResponse,
                        Ok(Err(ProxyError::Io(_))) => TelegramProbeStatus::IoError,
                        Ok(Err(_)) => TelegramProbeStatus::InternalError,
                        Err(_) => TelegramProbeStatus::Timeout,
                    };
                }
            }
            Ok(Err(error)) => {
                if probe_policy.is_none() {
                    debug!(
                        upstream,
                        dc,
                        endpoint = %endpoint,
                        primary,
                        error = %error,
                        "Health-check endpoint failed"
                    );
                }
                if !is_timeout_error(&error) {
                    result.status = TelegramProbeStatus::ConnectError;
                }
            }
            Err(_) => {
                if probe_policy.is_none() {
                    debug!(
                        upstream,
                        dc,
                        endpoint = %endpoint,
                        primary,
                        "Health-check endpoint timed out"
                    );
                }
            }
        }
        result
    }

    /// Get the preferred IP for a DC (for use by other components)
    #[allow(dead_code)]
    pub async fn get_dc_ip_preference(&self, dc_idx: i16) -> Option<IpPreference> {
        let guard = self.upstreams.read().await;
        if guard.is_empty() {
            return None;
        }

        UpstreamState::dc_array_idx(dc_idx).map(|idx| guard[0].dc_ip_pref[idx])
    }

    /// Get preferred DC address based on config preference
    #[allow(dead_code)]
    pub async fn get_dc_addr(&self, dc_idx: i16, prefer_ipv6: bool) -> Option<SocketAddr> {
        let arr_idx = UpstreamState::dc_array_idx(dc_idx)?;

        let ip = if prefer_ipv6 {
            TG_DATACENTERS_V6[arr_idx]
        } else {
            TG_DATACENTERS_V4[arr_idx]
        };

        Some(SocketAddr::new(ip, TG_DATACENTER_PORT))
    }
}

fn is_timeout_error(error: &ProxyError) -> bool {
    matches!(
        error,
        ProxyError::ConnectionTimeout { .. } | ProxyError::TgHandshakeTimeout
    ) || matches!(error, ProxyError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut)
}

#[cfg(test)]
#[path = "telegram_health_tests.rs"]
mod telegram_health_tests;
