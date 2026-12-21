use super::*;

impl UpstreamManager {
    /// Select upstream using latency-weighted random selection.
    pub(super) async fn select_upstream(
        &self,
        dc_idx: Option<i16>,
        scope: Option<&str>,
    ) -> Option<usize> {
        let upstreams = self.upstreams.read().await;
        if upstreams.is_empty() {
            return None;
        }
        // Scope filter:
        //   If scope is set: only scoped and matched items
        //   If scope is not set: only unscoped items
        let mut filtered_upstreams: Vec<usize> = upstreams
            .iter()
            .enumerate()
            .filter(|(_, u)| {
                scope.map_or(u.config.scopes.is_empty(), |req_scope| {
                    u.config
                        .scopes
                        .split(',')
                        .map(str::trim)
                        .any(|s| s == req_scope)
                })
            })
            .map(|(i, _)| i)
            .collect();

        if filtered_upstreams.is_empty() {
            if Self::should_emit_warn(self.no_upstreams_warn_epoch_ms.as_ref(), 5_000) {
                warn!(
                    scope = scope,
                    "No upstreams available! Using first (direct?)"
                );
            }
            return None;
        }

        let telegram_dc = dc_idx.filter(|_| self.telegram_policy().is_some());
        let response_dc = telegram_dc.and_then(|dc| self.telegram_policy()?.response_group(dc));
        let mut healthy: Vec<usize> = filtered_upstreams
            .iter()
            .copied()
            .filter(|&i| {
                if telegram_dc.is_some() {
                    upstreams[i].dc_health(self.unhealthy_fail_threshold).0
                } else {
                    upstreams[i].healthy
                }
            })
            .collect();

        if healthy.is_empty() {
            if telegram_dc.is_some() {
                // A completed Telegram health check owns eligibility for DC traffic.
                filtered_upstreams.retain(|&i| upstreams[i].telegram_health().is_none());
                if filtered_upstreams.is_empty() {
                    return None;
                }
            }
            if Self::should_emit_warn(self.no_healthy_warn_epoch_ms.as_ref(), 5_000) {
                warn!(
                    scope = scope,
                    "No healthy upstreams available! Using random."
                );
            }
            return Some(filtered_upstreams[rand::rng().random_range(0..filtered_upstreams.len())]);
        }

        if let Some(dc) = telegram_dc.filter(|&dc| dc > 0 && healthy.len() > 1)
            && let Some(addresses) = self.telegram_policy().and_then(|p| p.dc_overrides.get(&dc))
        {
            let has_ipv4 = addresses.iter().any(SocketAddr::is_ipv4);
            let has_ipv6 = addresses.iter().any(SocketAddr::is_ipv6);
            let permitted = |&i: &usize| {
                let state = &upstreams[i];
                let policy = self.telegram_policy_for_upstream(&state.config)?;
                let (ipv4, ipv6) = policy.target_families(state, dc);
                Some((ipv4 && has_ipv4) || (ipv6 && has_ipv6))
            };
            if healthy.iter().any(|i| permitted(i) == Some(true)) {
                healthy.retain(|i| permitted(i) != Some(false));
            }
        }

        if let Some(dc) = response_dc.filter(|_| healthy.len() > 1) {
            let confirmed = |&i: &usize| {
                upstreams[i]
                    .telegram_health()
                    .and_then(|window| window.response_ms(dc))
                    .is_some()
            };
            if healthy.iter().any(&confirmed) {
                healthy.retain(confirmed);
            }
        }

        if healthy.len() == 1 {
            return Some(healthy[0]);
        }

        let weights: Vec<(usize, f64)> = healthy
            .iter()
            .map(|&i| {
                let upstream = &upstreams[i];
                let base = upstream.config.weight as f64;
                let latency = if telegram_dc.is_some()
                    && let Some(window) = upstream.telegram_health()
                {
                    response_dc
                        .and_then(|dc| window.response_ms(dc))
                        .or(window.mean_response_ms)
                } else {
                    upstream.effective_latency(dc_idx)
                };
                let latency_factor = latency
                    .map(|ms| if ms > 1.0 { 1000.0 / ms } else { 1000.0 })
                    .unwrap_or(1.0);

                (i, base * latency_factor)
            })
            .collect();

        let total: f64 = weights.iter().map(|(_, w)| w).sum();

        if total <= 0.0 {
            return Some(healthy[rand::rng().random_range(0..healthy.len())]);
        }

        let mut choice: f64 = rand::rng().random_range(0.0..total);

        for &(idx, weight) in &weights {
            if choice < weight {
                trace!(
                    upstream = idx,
                    dc = ?dc_idx,
                    weight = format!("{:.2}", weight),
                    total = format!("{:.2}", total),
                    "Upstream selected"
                );
                return Some(idx);
            }
            choice -= weight;
        }

        Some(healthy[0])
    }

    /// Connect to target through a selected upstream.
    pub async fn connect(
        &self,
        target: SocketAddr,
        dc_idx: Option<i16>,
        scope: Option<&str>,
    ) -> Result<UpstreamStream> {
        let idx = self
            .select_upstream(dc_idx, scope)
            .await
            .ok_or_else(|| ProxyError::Config("No upstreams available".to_string()))?;

        let (mut upstream, bind_rr, target) = {
            let guard = self.upstreams.read().await;
            let state = &guard[idx];
            (
                state.config.clone(),
                Some(state.bind_rr.clone()),
                self.resolve_selected_dc_target(target, dc_idx, state)?,
            )
        };

        if let Some(s) = scope {
            upstream.selected_scope = s.to_string();
        }

        let (stream, _) = self
            .connect_selected_upstream(idx, upstream, target, dc_idx, bind_rr)
            .await?;
        Ok(stream)
    }

    /// Connect to target through a selected upstream and return egress details.
    pub async fn connect_with_details(
        &self,
        target: SocketAddr,
        dc_idx: Option<i16>,
        scope: Option<&str>,
    ) -> Result<(TcpStream, UpstreamEgressInfo)> {
        let idx = self
            .select_upstream(dc_idx, scope)
            .await
            .ok_or_else(|| ProxyError::Config("No upstreams available".to_string()))?;

        let (mut upstream, bind_rr, target) = {
            let guard = self.upstreams.read().await;
            let state = &guard[idx];
            (
                state.config.clone(),
                Some(state.bind_rr.clone()),
                self.resolve_selected_dc_target(target, dc_idx, state)?,
            )
        };

        // Set scope for configuration copy
        if let Some(s) = scope {
            upstream.selected_scope = s.to_string();
        }

        let (stream, egress) = self
            .connect_selected_upstream(idx, upstream, target, dc_idx, bind_rr)
            .await?;
        Ok((stream.into_tcp()?, egress))
    }
}
