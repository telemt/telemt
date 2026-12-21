use serde_json::{Value, json};

use super::model::UpstreamStatus;
use super::runtime_min::RuntimeUpstreamQualityUpstreamData;
use crate::config::UpstreamDcProbeMode;
use crate::transport::UpstreamRouteKind;
use crate::transport::upstream::{
    IpPreference, TelegramProbeStatus, UpstreamApiDcSnapshot, UpstreamApiItemSnapshot,
    UpstreamApiTelegramDcSnapshot, UpstreamApiTelegramProbeSnapshot,
};

fn serialize_both(snapshot: UpstreamApiItemSnapshot) -> [Value; 2] {
    [
        serde_json::to_value(UpstreamStatus::from(snapshot.clone())).unwrap(),
        serde_json::to_value(RuntimeUpstreamQualityUpstreamData::from(snapshot)).unwrap(),
    ]
}

fn snapshot(telegram_probe: Option<UpstreamApiTelegramProbeSnapshot>) -> UpstreamApiItemSnapshot {
    UpstreamApiItemSnapshot {
        upstream_id: 1,
        route_kind: UpstreamRouteKind::Socks5,
        address: "127.0.0.1:1080".to_string(),
        weight: 7,
        scopes: "edge".to_string(),
        healthy: false,
        fails: 4,
        last_check_age_secs: 9,
        effective_latency_ms: Some(21.25),
        dc: vec![
            UpstreamApiDcSnapshot {
                dc: 2,
                latency_ema_ms: Some(12.5),
                ip_preference: IpPreference::PreferV4,
            },
            UpstreamApiDcSnapshot {
                dc: 3,
                latency_ema_ms: None,
                ip_preference: IpPreference::Unknown,
            },
        ],
        telegram_probe,
    }
}

fn legacy_json() -> Value {
    json!({
        "upstream_id": 1,
        "route_kind": "socks5",
        "address": "127.0.0.1:1080",
        "weight": 7,
        "scopes": "edge",
        "healthy": false,
        "fails": 4,
        "last_check_age_secs": 9,
        "effective_latency_ms": 21.25,
        "dc": [
            {"dc": 2, "latency_ema_ms": 12.5, "ip_preference": "prefer_v4"},
            {"dc": 3, "latency_ema_ms": null, "ip_preference": "unknown"}
        ]
    })
}

#[test]
fn telegram_probe_is_omitted_from_both_legacy_projections_without_a_snapshot() {
    for upstream in serialize_both(snapshot(None)) {
        assert_eq!(upstream, legacy_json());
    }
}

#[test]
fn telegram_probe_has_the_same_shape_in_both_projections() {
    use TelegramProbeStatus::{ConnectError, InternalError, InvalidResponse, IoError, Ok, Timeout};

    for (mode, name) in [
        (UpstreamDcProbeMode::Observe, "observe"),
        (UpstreamDcProbeMode::Telegram, "telegram"),
    ] {
        let dc = [
            (2, ConnectError, None, None),
            (3, Timeout, Some(14.0), None),
            (4, InvalidResponse, Some(15.0), None),
            (5, IoError, Some(16.0), None),
            (6, InternalError, Some(17.0), None),
            (7, Timeout, None, None),
            (203, Ok, Some(8.0), Some(21.25)),
        ]
        .into_iter()
        .map(
            |(dc, status, connect_ms, response_ms)| UpstreamApiTelegramDcSnapshot {
                dc,
                status,
                connect_ms,
                response_ms,
            },
        )
        .collect();
        let probe = UpstreamApiTelegramProbeSnapshot {
            mode,
            last_check_age_secs: 9,
            dc,
        };

        let mut expected = legacy_json();
        expected["telegram_probe"] = json!({
            "mode": name,
            "last_check_age_secs": 9,
            "dc": [
                {"dc": 2, "status": "connect_error", "connect_ms": null, "response_ms": null},
                {"dc": 3, "status": "timeout", "connect_ms": 14.0, "response_ms": null},
                {"dc": 4, "status": "invalid_response", "connect_ms": 15.0, "response_ms": null},
                {"dc": 5, "status": "io_error", "connect_ms": 16.0, "response_ms": null},
                {"dc": 6, "status": "internal_error", "connect_ms": 17.0, "response_ms": null},
                {"dc": 7, "status": "timeout", "connect_ms": null, "response_ms": null},
                {"dc": 203, "status": "ok", "connect_ms": 8.0, "response_ms": 21.25}
            ]
        });

        for upstream in serialize_both(snapshot(Some(probe))) {
            assert_eq!(upstream, expected);
        }
    }
}
