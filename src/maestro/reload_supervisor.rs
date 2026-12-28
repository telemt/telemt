use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::ProxyConfig;
use crate::conntrack_control::FirewallAuthority;
use crate::stats::QuotaStore;
use crate::tls_front::cache::TlsFullCertBudget;
use crate::web::trace::WebTraceStore;

use super::generation::{RuntimeGeneration, RuntimeWatchState, SessionDrainOutcome};
use super::listeners::{ListenerManager, PreparedListenerTransition};
use super::reload::{
    ReloadCommand, ReloadCommandReceiver, ReloadControl, ReloadFailurePolicy, ReloadMode,
    ReloadPhase,
};
use super::runtime_build::{PreparedRuntime, prepare_runtime, resolve_reload_config};
use super::runtime_tasks::RuntimeLogFilter;

const MIDDLE_END_STOP_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct ReloadSupervisor {
    active_runtime: Arc<ArcSwap<RuntimeGeneration>>,
    control: ReloadControl,
    commands: ReloadCommandReceiver,
    shutdown: CancellationToken,
    config_path: PathBuf,
    quota_store: Arc<QuotaStore>,
    tls_full_cert_budget: Arc<TlsFullCertBudget>,
    detected_ips_tx: watch::Sender<(Option<std::net::IpAddr>, Option<std::net::IpAddr>)>,
    runtime_log_filter: RuntimeLogFilter,
    runtime_watch_tx: watch::Sender<Option<RuntimeWatchState>>,
    listener_manager: Arc<Mutex<ListenerManager>>,
    web_trace: Arc<WebTraceStore>,
    conntrack_firewall: Option<FirewallAuthority>,
}

/// Process-owned handle that quiesces reloads before shutdown snapshots the runtime.
pub(crate) struct ReloadSupervisorHandle {
    control: ReloadControl,
    shutdown: CancellationToken,
    join: tokio::task::JoinHandle<()>,
    listener_manager: Arc<Mutex<ListenerManager>>,
}

impl ReloadSupervisorHandle {
    /// Stops submissions and shortens the old session drain while awaiting retirement.
    pub(crate) async fn quiesce(self) -> Arc<Mutex<ListenerManager>> {
        self.control.begin_shutdown().await;
        self.shutdown.cancel();
        if let Err(error) = self.join.await {
            warn!(error = %error, "Reload supervisor failed while quiescing");
        }
        self.listener_manager
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RevisionGateAction {
    Proceed,
    Warn(String),
    Rollback(String),
}

fn revision_gate_action(
    accepted_revision: &str,
    current_revision: Result<String, String>,
    failure_policy: ReloadFailurePolicy,
) -> RevisionGateAction {
    let warning = match current_revision {
        Ok(current) if current == accepted_revision => return RevisionGateAction::Proceed,
        Ok(current) => format!(
            "config revision changed during preparation: accepted={} current={}",
            accepted_revision, current
        ),
        Err(error) => format!("config revision verification failed: {}", error),
    };
    match failure_policy {
        ReloadFailurePolicy::KeepNew => RevisionGateAction::Warn(warning),
        ReloadFailurePolicy::Rollback => RevisionGateAction::Rollback(warning),
    }
}

async fn cleanup_candidate(generation: &RuntimeGeneration) -> bool {
    generation.stop_sessions().await;
    generation.stop_background_tasks().await;
    !generation.stop_middle_end(MIDDLE_END_STOP_TIMEOUT).await
}

impl ReloadSupervisor {
    #[allow(clippy::too_many_arguments)]
    /// Starts the process-scoped reload supervisor and returns its shutdown owner.
    pub(crate) fn spawn(
        active_runtime: Arc<ArcSwap<RuntimeGeneration>>,
        control: ReloadControl,
        commands: ReloadCommandReceiver,
        config_path: PathBuf,
        quota_store: Arc<QuotaStore>,
        tls_full_cert_budget: Arc<TlsFullCertBudget>,
        detected_ips_tx: watch::Sender<(Option<std::net::IpAddr>, Option<std::net::IpAddr>)>,
        runtime_log_filter: RuntimeLogFilter,
        runtime_watch_tx: watch::Sender<Option<RuntimeWatchState>>,
        listener_manager: ListenerManager,
        web_trace: Arc<WebTraceStore>,
        conntrack_firewall: Option<FirewallAuthority>,
    ) -> ReloadSupervisorHandle {
        let listener_manager = Arc::new(Mutex::new(listener_manager));
        let shutdown = CancellationToken::new();
        let supervisor = Self {
            active_runtime,
            control,
            commands,
            shutdown: shutdown.clone(),
            config_path,
            quota_store,
            tls_full_cert_budget,
            detected_ips_tx,
            runtime_log_filter,
            runtime_watch_tx,
            listener_manager: listener_manager.clone(),
            web_trace,
            conntrack_firewall,
        };
        let control = supervisor.control.clone();
        let join = tokio::spawn(supervisor.run());
        ReloadSupervisorHandle {
            control,
            shutdown,
            join,
            listener_manager,
        }
    }

    async fn run(mut self) {
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => {
                    // Closing makes recv finish even with live senders if a config
                    // write fails and releases its permit without sending a command.
                    self.commands.close();
                    while let Some(command) = self.commands.recv().await {
                        self.reload(command).await;
                    }
                    break;
                }
                command = self.commands.recv() => {
                    let Some(command) = command else {
                        break;
                    };
                    self.reload(command).await;
                }
            }
        }
    }

    async fn reload(&self, command: ReloadCommand) {
        self.control
            .mark_phase(command.reload_id, ReloadPhase::Preparing)
            .await;
        let old_runtime = self.active_runtime.load_full();
        self.control
            .record_source_generation(command.reload_id, old_runtime.id);
        let current = old_runtime.config();
        let resolved = match resolve_reload_config(&current, &command.config) {
            Ok(resolved) => resolved,
            Err(error) => {
                self.control.fail(command.reload_id, error).await;
                return;
            }
        };
        let replay_checker = compatible_replay_policy(&current, &resolved.effective)
            .then(|| old_runtime.replay_checker.clone());
        drop(current);
        self.control
            .set_deferred_fields(command.reload_id, resolved.deferred_process_fields.clone())
            .await;

        let prepared = match prepare_runtime(
            command.target_generation,
            resolved.effective,
            &self.config_path,
            self.quota_store.clone(),
            old_runtime.stats.connection_authority(),
            self.runtime_log_filter.clone(),
            self.tls_full_cert_budget.clone(),
            old_runtime.proxy_shared.user_admission(),
            old_runtime.ip_tracker.clone(),
            old_runtime.proxy_shared.traffic_limiter.clone(),
            old_runtime.proxy_shared.direct_buffer_budget.clone(),
            old_runtime.max_connections.clone(),
            replay_checker,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                self.control.fail(command.reload_id, error).await;
                return;
            }
        };

        let listener_transition = match self
            .listener_manager
            .lock()
            .await
            .prepare_transition(prepared.generation.config().as_ref())
        {
            Ok(transition) => transition,
            Err(error) => {
                let _ = cleanup_candidate(&prepared.generation).await;
                self.runtime_log_filter
                    .apply_reload(&old_runtime.config().general.log_level);
                self.control.fail(command.reload_id, error).await;
                return;
            }
        };
        let revision_action = revision_gate_action(
            &command.config_revision,
            crate::api::config_store::current_revision_for_maestro(&self.config_path).await,
            command.request.failure_policy,
        );
        self.activate_prepared_with_transition(
            command,
            old_runtime,
            prepared,
            listener_transition,
            revision_action,
        )
        .await;
    }

    #[cfg(test)]
    async fn activate_prepared(
        &self,
        command: ReloadCommand,
        old_runtime: Arc<RuntimeGeneration>,
        prepared: PreparedRuntime,
        revision_action: RevisionGateAction,
    ) {
        let listener_transition = match self
            .listener_manager
            .lock()
            .await
            .prepare_transition(prepared.generation.config().as_ref())
        {
            Ok(transition) => transition,
            Err(error) => {
                let _ = cleanup_candidate(&prepared.generation).await;
                self.control.fail(command.reload_id, error).await;
                return;
            }
        };
        self.activate_prepared_with_transition(
            command,
            old_runtime,
            prepared,
            listener_transition,
            revision_action,
        )
        .await;
    }

    async fn activate_prepared_with_transition(
        &self,
        command: ReloadCommand,
        old_runtime: Arc<RuntimeGeneration>,
        prepared: PreparedRuntime,
        listener_transition: Option<PreparedListenerTransition>,
        revision_action: RevisionGateAction,
    ) {
        match revision_action {
            RevisionGateAction::Proceed => {}
            RevisionGateAction::Warn(warning) => {
                self.control.add_warning(command.reload_id, warning).await;
            }
            RevisionGateAction::Rollback(warning) => {
                let _ = cleanup_candidate(&prepared.generation).await;
                self.runtime_log_filter
                    .apply_reload(&old_runtime.config().general.log_level);
                self.control.rolled_back(command.reload_id, warning).await;
                return;
            }
        }

        self.control
            .mark_phase(command.reload_id, ReloadPhase::Activating)
            .await;
        let PreparedRuntime {
            generation: new_runtime,
            detected_ips,
            config_watcher_activation,
            user_admission_epoch,
        } = prepared;
        let pending_listener_transition = if let Some(listener_transition) = listener_transition {
            match self
                .listener_manager
                .lock()
                .await
                .begin_transition(listener_transition)
                .await
            {
                Ok(pending) => Some(pending),
                Err(error) => {
                    let _ = cleanup_candidate(&new_runtime).await;
                    self.runtime_log_filter
                        .apply_reload(&old_runtime.config().general.log_level);
                    self.control.fail(command.reload_id, error).await;
                    return;
                }
            }
        } else {
            None
        };
        let quota_guard = new_runtime
            .proxy_shared
            .quota_mutation_gate()
            .lock_owned()
            .await;
        let config = new_runtime.config();
        let user_config_accepted = new_runtime
            .proxy_shared
            .activate_user_config_source(
                new_runtime.id,
                Some(user_admission_epoch),
                &config.access.users,
                &config.access.user_enabled,
            )
            .is_some();
        let _ = new_runtime
            .ip_tracker
            .apply_policy_from_source(
                new_runtime.id,
                config.access.user_max_unique_ips_global_each,
                &config.access.user_max_unique_ips,
                config.access.user_max_unique_ips_mode,
                config.access.user_max_unique_ips_window_secs,
            )
            .await;
        let _ = new_runtime
            .proxy_shared
            .traffic_limiter
            .apply_policy_from_source(
                new_runtime.id,
                config.access.user_rate_limits.clone(),
                config.access.cidr_rate_limits.clone(),
            );
        new_runtime
            .proxy_shared
            .direct_buffer_budget
            .activate_controller(new_runtime.id);
        let replaced = {
            let listener_manager = self.listener_manager.lock().await;
            old_runtime.stop_accepting_sessions();
            listener_manager.activate_runtime_generation(new_runtime.clone())
        };
        self.control.record_activation(
            command.reload_id,
            new_runtime.id,
            replaced.id,
            replaced.config().runtime_config_epoch,
        );
        // A rejected admission epoch must not be bypassed by reapplying the prepared
        // snapshot. Quota publication retains its credential and source checks.
        let config = new_runtime.config();
        new_runtime.proxy_shared.publish_quota_config(
            new_runtime.id,
            &config,
            user_config_accepted,
        );
        drop(quota_guard);
        let conntrack_firewall_published = match &self.conntrack_firewall {
            Some(conntrack_firewall) => conntrack_firewall.publish(
                new_runtime.id,
                new_runtime.config(),
                new_runtime.stats.clone(),
            ),
            None => true,
        };
        self.web_trace
            .apply_policy(new_runtime.id, &new_runtime.config().web.debug);
        config_watcher_activation.send_replace(true);
        if let Some(pending) = pending_listener_transition {
            self.listener_manager
                .lock()
                .await
                .finish_transition(pending);
        }
        self.detected_ips_tx.send_replace(detected_ips);
        self.runtime_log_filter
            .apply_reload(&new_runtime.config().general.log_level);
        super::runtime_tasks::warn_on_c2me_capacity_floor(new_runtime.id, &config);
        self.runtime_watch_tx
            .send_replace(Some(new_runtime.watch_state()));
        if !conntrack_firewall_published {
            let warning =
                "conntrack firewall reconciler is unavailable after runtime activation".to_string();
            warn!(reload_id = command.reload_id, warning = %warning);
            self.control.add_warning(command.reload_id, warning).await;
        }

        info!(
            reload_id = command.reload_id,
            old_generation = replaced.id,
            new_generation = new_runtime.id,
            config_revision = %command.config_revision,
            "Runtime generation activated"
        );

        let sessions_stopped = match command.request.mode {
            ReloadMode::Instant => replaced.stop_sessions().await,
            ReloadMode::Drain => {
                self.control
                    .mark_phase(command.reload_id, ReloadPhase::Draining)
                    .await;
                let timeout = Duration::from_secs(
                    command
                        .request
                        .timeout_secs
                        .expect("validated drain request must carry timeout_secs"),
                );
                let drain = replaced.drain_sessions(timeout, &self.shutdown).await;
                if drain.outcome == SessionDrainOutcome::TimedOut {
                    let warning = format!(
                        "generation {} exceeded drain timeout; remaining sessions were cancelled",
                        replaced.id
                    );
                    warn!(reload_id = command.reload_id, warning = %warning);
                    self.control.add_warning(command.reload_id, warning).await;
                }
                drain.sessions_stopped
            }
        };

        let background_stopped = replaced.stop_background_tasks().await;
        let me_stopped = replaced.stop_middle_end(MIDDLE_END_STOP_TIMEOUT).await;
        // The retirement field reports only the Middle-End lifecycle result.
        self.control
            .record_retirement(command.reload_id, !me_stopped);
        for (stopped, scope) in [
            (sessions_stopped, "session"),
            (background_stopped, "background task"),
            (me_stopped, "Middle-End lifecycle"),
        ] {
            if stopped {
                continue;
            }
            let warning = format!("generation {} {scope} shutdown timed out", replaced.id);
            warn!(reload_id = command.reload_id, warning = %warning);
            self.control.add_warning(command.reload_id, warning).await;
        }
        self.control
            .succeed(command.reload_id, new_runtime.id)
            .await;
    }
}

fn compatible_replay_policy(current: &ProxyConfig, candidate: &ProxyConfig) -> bool {
    let old = &current.access;
    let new = &candidate.access;
    // Replay keys are shared by all users and carry no credential identity.
    // A partial credential match cannot safely transfer a subset of the cache.
    old.replay_check_len == new.replay_check_len
        && old.replay_window_secs == new.replay_window_secs
        && old.ignore_time_skew == new.ignore_time_skew
        && old.users.len() == new.users.len()
        && old.users.keys().all(|user| {
            current
                .runtime_user_credential_id(user)
                .is_some_and(|id| candidate.runtime_user_credential_id(user) == Some(id))
        })
}

#[cfg(test)]
#[path = "reload_supervisor_tests.rs"]
mod tests;
