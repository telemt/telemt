use super::*;

#[test]
fn upstream_dc_probe_defaults_match_for_serde_and_rust() {
    let loaded = load_config_from_temp_toml("[general]\n");
    assert!(loaded.general.use_middle_proxy);
    for general in [GeneralConfig::default(), loaded.general] {
        assert_eq!(general.upstream_dc_probe, UpstreamDcProbeMode::Connect);
        assert_eq!(general.upstream_dc_probe_interval_secs, 30);
        assert_eq!(general.upstream_dc_probe_timeout_ms, 5000);
    }
}

#[test]
fn upstream_dc_probe_modes_and_timing_bounds_load_in_strict_config() {
    for (token, mode, interval, timeout) in [
        ("connect", UpstreamDcProbeMode::Connect, 30, 5000),
        ("observe", UpstreamDcProbeMode::Observe, 1, 60_000),
        ("telegram", UpstreamDcProbeMode::Telegram, 86_400, 1),
    ] {
        let source = format!(
            "[general]\nconfig_strict = true\nuse_middle_proxy = false\n\
             upstream_dc_probe = '{token}'\nupstream_dc_probe_interval_secs = {interval}\n\
             upstream_dc_probe_timeout_ms = {timeout}\n\
             [[upstreams]]\ntype = 'socks5'\naddress = '127.0.0.1:1080'\n"
        );
        let general = load_config_from_temp_toml(&source).general;
        assert_eq!(general.upstream_dc_probe, mode);
        assert_eq!(
            serde_json::to_value(general.upstream_dc_probe).unwrap(),
            token
        );
        assert_eq!(general.upstream_dc_probe_interval_secs, interval);
        assert_eq!(general.upstream_dc_probe_timeout_ms, timeout);
    }
}

#[test]
fn upstream_dc_probe_rejects_out_of_range_timing_values() {
    for (field, value, max) in [
        ("upstream_dc_probe_interval_secs", 0, 86_400),
        ("upstream_dc_probe_interval_secs", 86_401, 86_400),
        ("upstream_dc_probe_timeout_ms", 0, 60_000),
        ("upstream_dc_probe_timeout_ms", 60_001, 60_000),
    ] {
        let error = load_config_error_from_temp_toml(&format!("[general]\n{field} = {value}\n"));
        assert!(
            error.contains(&format!("general.{field} must be within [1, {max}]")),
            "{error}"
        );
    }
}

#[test]
fn upstream_dc_probe_rejects_mtproto_modes_with_middle_proxy() {
    for mode in ["observe", "telegram"] {
        for middle_proxy in ["", "use_middle_proxy = true\n"] {
            let error = load_config_error_from_temp_toml(&format!(
                "[general]\n{middle_proxy}upstream_dc_probe = '{mode}'\n"
            ));
            assert!(error.contains("general.upstream_dc_probe"), "{error}");
            assert!(
                error.contains("general.use_middle_proxy = false"),
                "{error}"
            );
        }
    }
}

#[test]
fn upstream_dc_probe_rejects_an_unknown_mode() {
    let error = load_config_error_from_temp_toml(
        "[general]\nuse_middle_proxy = false\nupstream_dc_probe = 'invalid'\n",
    );
    assert!(error.contains("upstream_dc_probe"), "{error}");
    assert!(error.contains("unknown variant"), "{error}");
}

#[test]
fn upstream_dc_probe_fields_are_excluded_from_the_hot_overlay() {
    let old = load_config_from_temp_toml("[general]\nuse_middle_proxy = false\n");
    let mut new = old.clone();
    new.general.upstream_dc_probe = UpstreamDcProbeMode::Telegram;
    new.general.upstream_dc_probe_interval_secs = 15;
    new.general.upstream_dc_probe_timeout_ms = 2500;

    let applied = crate::config::hot_reload::overlay_hot_fields(&old, &new);
    assert_eq!(
        applied.general.upstream_dc_probe,
        old.general.upstream_dc_probe
    );
    assert_eq!(
        applied.general.upstream_dc_probe_interval_secs,
        old.general.upstream_dc_probe_interval_secs
    );
    assert_eq!(
        applied.general.upstream_dc_probe_timeout_ms,
        old.general.upstream_dc_probe_timeout_ms
    );
}

#[test]
fn shadowsocks_upstream_url_loads_successfully() {
    let toml = format!(
        r#"
        [general]
        use_middle_proxy = false

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"

        [[upstreams]]
        type = "shadowsocks"
        url = "{url}"
        interface = "127.0.0.2"
        "#,
        url = TEST_SHADOWSOCKS_URL,
    );
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_shadowsocks_valid_test.toml");
    std::fs::write(&path, toml).unwrap();
    let cfg = ProxyConfig::load(&path).unwrap();

    assert!(matches!(
        &cfg.upstreams[0].upstream_type,
        UpstreamType::Shadowsocks { url, interface }
            if url == TEST_SHADOWSOCKS_URL && interface.as_deref() == Some("127.0.0.2")
    ));

    let _ = std::fs::remove_file(path);
}

#[test]
fn shadowsocks_requires_direct_mode() {
    let toml = format!(
        r#"
        [general]
        use_middle_proxy = true

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"

        [[upstreams]]
        type = "shadowsocks"
        url = "{url}"
        "#,
        url = TEST_SHADOWSOCKS_URL,
    );
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_shadowsocks_me_reject_test.toml");
    std::fs::write(&path, toml).unwrap();
    let err = ProxyConfig::load(&path).unwrap_err().to_string();

    assert!(err.contains("shadowsocks upstreams require general.use_middle_proxy = false"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn invalid_shadowsocks_url_is_rejected() {
    let toml = r#"
        [general]
        use_middle_proxy = false

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"

        [[upstreams]]
        type = "shadowsocks"
        url = "not-a-valid-ss-url"
    "#;
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_shadowsocks_invalid_url_test.toml");
    std::fs::write(&path, toml).unwrap();
    let err = ProxyConfig::load(&path).unwrap_err().to_string();

    assert!(err.contains("invalid shadowsocks url"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn shadowsocks_plugins_are_rejected() {
    let toml = format!(
        r#"
        [general]
        use_middle_proxy = false

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"

        [[upstreams]]
        type = "shadowsocks"
        url = "{url}?plugin=obfs-local%3Bobfs%3Dhttp"
        "#,
        url = TEST_SHADOWSOCKS_URL,
    );
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_shadowsocks_plugin_reject_test.toml");
    std::fs::write(&path, toml).unwrap();
    let err = ProxyConfig::load(&path).unwrap_err().to_string();

    assert!(err.contains("shadowsocks plugins are not supported"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn invalid_user_ad_tag_reports_access_user_ad_tags_key() {
    let toml = r#"
        [censorship]
        tls_domain = "example.com"

        [access.users]
        alice = "00000000000000000000000000000000"

        [access.user_ad_tags]
        alice = "not_hex"
    "#;
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_invalid_user_ad_tag_message_test.toml");
    std::fs::write(&path, toml).unwrap();
    let cfg = ProxyConfig::load(&path).unwrap();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("access.user_ad_tags['alice'] must be exactly 32 hex characters"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn invalid_dns_override_is_rejected() {
    let toml = r#"
        [network]
        dns_overrides = ["example.com:443:2001:db8::10"]

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"
    "#;
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_invalid_dns_override_test.toml");
    std::fs::write(&path, toml).unwrap();
    let err = ProxyConfig::load(&path).unwrap_err().to_string();
    assert!(err.contains("must be bracketed"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn valid_dns_override_is_accepted() {
    let toml = r#"
        [network]
        dns_overrides = ["example.com:443:127.0.0.1", "example.net:443:[2001:db8::10]"]

        [censorship]
        tls_domain = "example.com"

        [access.users]
        user = "00000000000000000000000000000000"
    "#;
    let dir = std::env::temp_dir();
    let path = dir.join("telemt_valid_dns_override_test.toml");
    std::fs::write(&path, toml).unwrap();
    let cfg = ProxyConfig::load(&path).unwrap();
    assert_eq!(cfg.network.dns_overrides.len(), 2);
    let _ = std::fs::remove_file(path);
}
