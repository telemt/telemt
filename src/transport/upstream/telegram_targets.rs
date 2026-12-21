use super::*;

impl DcProbePolicy {
    pub(super) fn parse_dc_overrides(
        overrides: &HashMap<String, Vec<String>>,
    ) -> HashMap<i16, Vec<SocketAddr>> {
        overrides
            .iter()
            .filter_map(|(key, addresses)| {
                let dc = key.parse::<i16>().ok()?;
                if *key != dc.to_string() {
                    return None;
                }
                let mut addresses: Vec<SocketAddr> = addresses
                    .iter()
                    .filter_map(|address| address.parse().ok())
                    .collect();
                addresses.sort_unstable();
                addresses.dedup();
                (!addresses.is_empty()).then_some((dc, addresses))
            })
            .collect()
    }

    pub(super) fn telegram_health_groups(
        &self,
        groups: &[HealthCheckGroup],
    ) -> Vec<HealthCheckGroup> {
        let mut groups: Vec<_> = groups
            .iter()
            .filter(|group| {
                (1..=NUM_DCS).contains(&usize::from(group.dc_idx.unsigned_abs()))
                    || self.dc_overrides.contains_key(&group.dc_idx)
            })
            .cloned()
            .map(|mut group| {
                let dc = group.dc_idx;
                group
                    .v4_endpoints
                    .retain(|endpoint| self.contains_endpoint(dc, *endpoint));
                group
                    .v6_endpoints
                    .retain(|endpoint| self.contains_endpoint(dc, *endpoint));
                group
            })
            .collect();
        // Legacy groups are sorted and omit override-only DCs when all their families are disabled.
        let existing = groups.len();
        for &dc_idx in self.dc_overrides.keys().filter(|&&dc| dc > 0) {
            if groups[..existing]
                .binary_search_by_key(&dc_idx, |group| group.dc_idx)
                .is_err()
            {
                groups.push(HealthCheckGroup {
                    dc_idx,
                    v4_endpoints: Vec::new(),
                    v6_endpoints: Vec::new(),
                });
            }
        }
        groups.sort_unstable_by_key(|group| group.dc_idx);
        groups
    }

    pub(super) fn response_group(&self, dc: i16) -> Option<i16> {
        if self.dc_overrides.contains_key(&dc) {
            return (dc > 0).then_some(dc);
        }
        let absolute = dc.checked_abs()?;
        // A negative DC without its own override uses the built-in targets,
        // even when the corresponding positive key specifies different ones.
        (dc == absolute || !self.dc_overrides.contains_key(&absolute)).then_some(absolute)
    }

    pub(super) fn target_families(&self, state: &UpstreamState, dc: i16) -> (bool, bool) {
        let (ipv4, ipv6) = if let Some(window) = state.telegram_health() {
            (window.ipv4_enabled, window.ipv6_enabled)
        } else if let Some(&(ipv4, ipv6)) = self.runtime_dc_families.get() {
            UpstreamManager::resolve_probe_dc_families(&state.config, ipv4, ipv6)
        } else {
            UpstreamManager::resolve_runtime_dc_families(&state.config, state.dc_preference(dc))
        };
        let ipv6 = ipv6 && !matches!(&state.config.upstream_type, UpstreamType::Socks4 { .. });
        (ipv4, ipv6)
    }

    fn contains_endpoint(&self, dc: i16, endpoint: SocketAddr) -> bool {
        if let Some(addresses) = self.dc_overrides.get(&dc) {
            return addresses.binary_search(&endpoint).is_ok();
        }

        let Some(index) = dc.unsigned_abs().checked_sub(1).map(usize::from) else {
            return false;
        };
        let address = if endpoint.is_ipv4() {
            TG_DATACENTERS_V4.get(index)
        } else {
            TG_DATACENTERS_V6.get(index)
        };
        address.map(|&ip| SocketAddr::new(ip, TG_DATACENTER_PORT)) == Some(endpoint)
    }
}

impl UpstreamManager {
    pub(super) fn telegram_policy(&self) -> Option<&DcProbePolicy> {
        self.dc_probe
            .as_ref()
            .filter(|policy| policy.mode == UpstreamDcProbeMode::Telegram)
    }

    pub(super) fn telegram_policy_for_upstream(
        &self,
        state: &UpstreamState,
    ) -> Option<&DcProbePolicy> {
        self.telegram_policy().filter(|_| {
            state.telegram_health().is_some() || Self::is_unscoped_upstream(&state.config)
        })
    }

    pub(super) fn resolve_selected_dc_target(
        &self,
        target: SocketAddr,
        dc_idx: Option<i16>,
        state: &UpstreamState,
    ) -> Result<SocketAddr> {
        let Some(dc) = dc_idx else {
            return Ok(target);
        };
        let preference = state.dc_preference(dc);
        let Some(policy) = self.telegram_policy_for_upstream(state) else {
            return Self::resolve_runtime_dc_target(target, Some(dc), &state.config, preference);
        };

        let window = state.telegram_health();
        let (ipv4, ipv6) = policy.target_families(state, dc);
        let family_allowed = |endpoint: &SocketAddr| if endpoint.is_ipv4() { ipv4 } else { ipv6 };

        if policy.contains_endpoint(dc, target) {
            if let Some(endpoint) =
                window.and_then(|window| window.confirmed_endpoint(policy.response_group(dc)?))
                && policy.contains_endpoint(dc, endpoint)
                && family_allowed(&endpoint)
            {
                return Ok(endpoint);
            }

            if let Some(addresses) = policy.dc_overrides.get(&dc) {
                if family_allowed(&target) {
                    return Ok(target);
                }
                if dc > 0
                    && let Some(endpoint) =
                        addresses.iter().find(|endpoint| family_allowed(endpoint))
                {
                    return Ok(*endpoint);
                }
            } else {
                if let Ok(endpoint) =
                    Self::resolve_runtime_dc_target(target, Some(dc), &state.config, preference)
                    && family_allowed(&endpoint)
                {
                    return Ok(endpoint);
                }
                if family_allowed(&target) {
                    return Ok(target);
                }
                if let Some(alternate) = Self::dc_table_addr(dc, !target.is_ipv6(), target.port())
                    && family_allowed(&alternate)
                {
                    return Ok(alternate);
                }
            }
        } else if family_allowed(&target) {
            return Ok(target);
        }

        Err(ProxyError::Config(
            "Upstream DC family policy blocks the requested target".to_string(),
        ))
    }
}
