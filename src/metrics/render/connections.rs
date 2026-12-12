use super::*;
use std::fmt::Write;

pub(super) fn render(
    out: &mut String,
    stats: &Stats,
    shared_state: &ProxySharedState,
    core_enabled: bool,
) {
    let _ = writeln!(
        out,
        "# HELP telemt_connections_total Total accepted connections"
    );
    let _ = writeln!(out, "# TYPE telemt_connections_total counter");
    let _ = writeln!(
        out,
        "telemt_connections_total {}",
        if core_enabled {
            stats.get_connects_all()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_connections_bad_total Bad/rejected connections"
    );
    let _ = writeln!(out, "# TYPE telemt_connections_bad_total counter");
    let _ = writeln!(
        out,
        "telemt_connections_bad_total {}",
        if core_enabled {
            stats.get_connects_bad()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_connections_bad_by_class_total Bad/rejected connections by class"
    );
    let _ = writeln!(out, "# TYPE telemt_connections_bad_by_class_total counter");
    if core_enabled {
        for (class, total) in stats.get_connects_bad_class_counts() {
            let _ = writeln!(
                out,
                "telemt_connections_bad_by_class_total{{class=\"{}\"}} {}",
                class, total
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP telemt_handshake_timeouts_total Handshake timeouts"
    );
    let _ = writeln!(out, "# TYPE telemt_handshake_timeouts_total counter");
    let _ = writeln!(
        out,
        "telemt_handshake_timeouts_total {}",
        if core_enabled {
            stats.get_handshake_timeouts()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_handshake_failures_by_class_total Handshake failures by class"
    );
    let _ = writeln!(
        out,
        "# TYPE telemt_handshake_failures_by_class_total counter"
    );
    if core_enabled {
        for (class, total) in stats.get_handshake_failure_class_counts() {
            let _ = writeln!(
                out,
                "telemt_handshake_failures_by_class_total{{class=\"{}\"}} {}",
                class, total
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP telemt_auth_expensive_checks_total Expensive authentication candidate checks executed during handshake validation"
    );
    let _ = writeln!(out, "# TYPE telemt_auth_expensive_checks_total counter");
    let _ = writeln!(
        out,
        "telemt_auth_expensive_checks_total {}",
        if core_enabled {
            shared_state
                .handshake
                .auth_expensive_checks_total
                .load(std::sync::atomic::Ordering::Relaxed)
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_auth_budget_exhausted_total Handshake validations whose admitted user scan hit its processing deadline before checking every candidate"
    );
    let _ = writeln!(out, "# TYPE telemt_auth_budget_exhausted_total counter");
    let _ = writeln!(
        out,
        "telemt_auth_budget_exhausted_total {}",
        if core_enabled {
            shared_state
                .handshake
                .auth_budget_exhausted_total
                .load(std::sync::atomic::Ordering::Relaxed)
        } else {
            0
        }
    );

    let admission = &shared_state.handshake.auth_scan_admission;
    let _ = writeln!(
        out,
        "# HELP telemt_auth_scan_admission_refused_total Handshakes refused because full user-scan admission was unavailable (queue full or wait timeout)"
    );
    let _ = writeln!(
        out,
        "# TYPE telemt_auth_scan_admission_refused_total counter"
    );
    let _ = writeln!(
        out,
        "telemt_auth_scan_admission_refused_total {}",
        if core_enabled {
            admission.refused_total()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_auth_scan_active Full user scans currently holding an admission permit"
    );
    let _ = writeln!(out, "# TYPE telemt_auth_scan_active gauge");
    let _ = writeln!(
        out,
        "telemt_auth_scan_active {}",
        if core_enabled { admission.active() } else { 0 }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_auth_scan_queued Handshakes waiting for full user-scan admission"
    );
    let _ = writeln!(out, "# TYPE telemt_auth_scan_queued gauge");
    let _ = writeln!(
        out,
        "telemt_auth_scan_queued {}",
        if core_enabled { admission.queued() } else { 0 }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_accept_permit_timeout_total Accepted connections dropped due to permit wait timeout"
    );
    let _ = writeln!(out, "# TYPE telemt_accept_permit_timeout_total counter");
    let _ = writeln!(
        out,
        "telemt_accept_permit_timeout_total {}",
        if core_enabled {
            stats.get_accept_permit_timeout_total()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_route_cutover_parked_current Sessions currently parked in route cutover stagger delay"
    );
    let _ = writeln!(out, "# TYPE telemt_route_cutover_parked_current gauge");
    let _ = writeln!(
        out,
        "telemt_route_cutover_parked_current{{route=\"direct\"}} {}",
        stats.get_route_cutover_parked_direct_current()
    );
    let _ = writeln!(
        out,
        "telemt_route_cutover_parked_current{{route=\"middle\"}} {}",
        stats.get_route_cutover_parked_middle_current()
    );
    let _ = writeln!(
        out,
        "# HELP telemt_route_cutover_parked_total Sessions parked in route cutover stagger delay"
    );
    let _ = writeln!(out, "# TYPE telemt_route_cutover_parked_total counter");
    let _ = writeln!(
        out,
        "telemt_route_cutover_parked_total{{route=\"direct\"}} {}",
        stats.get_route_cutover_parked_direct_total()
    );
    let _ = writeln!(
        out,
        "telemt_route_cutover_parked_total{{route=\"middle\"}} {}",
        stats.get_route_cutover_parked_middle_total()
    );

    let _ = writeln!(
        out,
        "# HELP telemt_quota_refund_bytes_total Reserved quota bytes returned before commit"
    );
    let _ = writeln!(out, "# TYPE telemt_quota_refund_bytes_total counter");
    let _ = writeln!(
        out,
        "telemt_quota_refund_bytes_total {}",
        if core_enabled {
            stats.get_quota_refund_bytes_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "# HELP telemt_quota_contention_total Quota reservation CAS contention events"
    );
    let _ = writeln!(out, "# TYPE telemt_quota_contention_total counter");
    let _ = writeln!(
        out,
        "telemt_quota_contention_total {}",
        if core_enabled {
            stats.get_quota_contention_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "# HELP telemt_quota_contention_timeout_total Quota reservations that hit the bounded contention budget"
    );
    let _ = writeln!(out, "# TYPE telemt_quota_contention_timeout_total counter");
    let _ = writeln!(
        out,
        "telemt_quota_contention_timeout_total {}",
        if core_enabled {
            stats.get_quota_contention_timeout_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "# HELP telemt_quota_acquire_cancelled_total Quota acquisitions cancelled before reservation completed"
    );
    let _ = writeln!(out, "# TYPE telemt_quota_acquire_cancelled_total counter");
    let _ = writeln!(
        out,
        "telemt_quota_acquire_cancelled_total {}",
        if core_enabled {
            stats.get_quota_acquire_cancelled_total()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_control_state Runtime conntrack control state flags"
    );
    let _ = writeln!(out, "# TYPE telemt_conntrack_control_state gauge");
    let _ = writeln!(
        out,
        "telemt_conntrack_control_state{{flag=\"enabled\"}} {}",
        if stats.get_conntrack_control_enabled() {
            1
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_control_state{{flag=\"available\"}} {}",
        if stats.get_conntrack_control_available() {
            1
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_control_state{{flag=\"pressure_active\"}} {}",
        if stats.get_conntrack_pressure_active() {
            1
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_control_state{{flag=\"rule_apply_ok\"}} {}",
        if stats.get_conntrack_rule_apply_ok() {
            1
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_rule_reconcile_total Conntrack firewall reconciliations by result"
    );
    let _ = writeln!(out, "# TYPE telemt_conntrack_rule_reconcile_total counter");
    let _ = writeln!(
        out,
        "telemt_conntrack_rule_reconcile_total{{result=\"success\"}} {}",
        if core_enabled {
            stats.get_conntrack_rule_reconcile_success_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_rule_reconcile_total{{result=\"error\"}} {}",
        if core_enabled {
            stats.get_conntrack_rule_reconcile_error_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_rule_rollback_total Conntrack firewall rollbacks by result"
    );
    let _ = writeln!(out, "# TYPE telemt_conntrack_rule_rollback_total counter");
    let _ = writeln!(
        out,
        "telemt_conntrack_rule_rollback_total{{result=\"success\"}} {}",
        if core_enabled {
            stats.get_conntrack_rule_rollback_success_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_rule_rollback_total{{result=\"error\"}} {}",
        if core_enabled {
            stats.get_conntrack_rule_rollback_error_total()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_event_queue_depth Pending close events in conntrack control queue"
    );
    let _ = writeln!(out, "# TYPE telemt_conntrack_event_queue_depth gauge");
    let _ = writeln!(
        out,
        "telemt_conntrack_event_queue_depth {}",
        stats.get_conntrack_event_queue_depth()
    );

    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_delete_total Conntrack delete attempts by outcome"
    );
    let _ = writeln!(out, "# TYPE telemt_conntrack_delete_total counter");
    let _ = writeln!(
        out,
        "telemt_conntrack_delete_total{{result=\"attempt\"}} {}",
        if core_enabled {
            stats.get_conntrack_delete_attempt_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_delete_total{{result=\"success\"}} {}",
        if core_enabled {
            stats.get_conntrack_delete_success_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_delete_total{{result=\"not_found\"}} {}",
        if core_enabled {
            stats.get_conntrack_delete_not_found_total()
        } else {
            0
        }
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_delete_total{{result=\"error\"}} {}",
        if core_enabled {
            stats.get_conntrack_delete_error_total()
        } else {
            0
        }
    );

    let _ = writeln!(
        out,
        "# HELP telemt_conntrack_close_event_drop_total Dropped conntrack close events due to queue pressure or unavailable sender"
    );
    let _ = writeln!(
        out,
        "# TYPE telemt_conntrack_close_event_drop_total counter"
    );
    let _ = writeln!(
        out,
        "telemt_conntrack_close_event_drop_total {}",
        if core_enabled {
            stats.get_conntrack_close_event_drop_total()
        } else {
            0
        }
    );
}
