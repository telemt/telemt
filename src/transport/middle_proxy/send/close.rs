use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::mpsc::error::TrySendError;
use tracing::debug;

use crate::error::Result;
use crate::protocol::constants::{RPC_CLOSE_CONN_U32, RPC_CLOSE_EXT_U32};

use super::super::MePool;
use super::super::codec::{WriterCommand, build_control_payload};
use super::{WriterCommandReserveError, reserve_writer_command_slot, writer_send_deadline};

const ME_CLOSE_SIGNAL_SEND_TIMEOUT: Duration = Duration::from_millis(50);

impl MePool {
    /// Sends an extended close signal for a client-bound ME connection.
    pub async fn send_close(self: &Arc<Self>, conn_id: u64) -> Result<()> {
        self.send_close_signal(conn_id).await;
        self.registry.unregister(conn_id).await;
        Ok(())
    }

    /// Sends the bounded close signal while leaving unregistration to the route lease.
    pub(crate) async fn send_close_signal(self: &Arc<Self>, conn_id: u64) {
        if let Some(w) = self.registry.get_writer(conn_id).await {
            let payload = build_control_payload(RPC_CLOSE_EXT_U32, conn_id);
            match w.tx.try_send(WriterCommand::ControlAndFlush(payload)) {
                Ok(()) => {}
                Err(TrySendError::Full(cmd)) => {
                    match reserve_writer_command_slot(
                        &w.tx,
                        writer_send_deadline(Some(ME_CLOSE_SIGNAL_SEND_TIMEOUT)),
                    )
                    .await
                    {
                        Ok(permit) => {
                            permit.send(cmd);
                        }
                        Err(WriterCommandReserveError::TimedOut) => {
                            debug!(conn_id, "ME close skipped: writer command channel is full");
                        }
                        Err(WriterCommandReserveError::Closed) => {
                            debug!(
                                conn_id,
                                "ME close skipped: writer command channel is closed"
                            );
                            self.remove_writer_and_close_clients(w.writer_id).await;
                        }
                    }
                }
                Err(TrySendError::Closed(_)) => {
                    debug!(
                        conn_id,
                        "ME close skipped: writer command channel is closed"
                    );
                    self.remove_writer_and_close_clients(w.writer_id).await;
                }
            }
        } else {
            debug!(conn_id, "ME close skipped (writer missing)");
        }
    }

    /// A single forced close can still wait briefly for writer capacity.
    #[allow(
        dead_code,
        reason = "Keep the single-route retry contract outside pool shutdown"
    )]
    pub async fn send_close_conn(self: &Arc<Self>, conn_id: u64) -> Result<()> {
        if let Some(w) = self.registry.get_writer(conn_id).await {
            let payload = build_control_payload(RPC_CLOSE_CONN_U32, conn_id);
            match w.tx.try_send(WriterCommand::ControlAndFlush(payload)) {
                Ok(()) => {}
                Err(TrySendError::Full(cmd)) => {
                    let _ = reserve_writer_command_slot(
                        &w.tx,
                        writer_send_deadline(Some(ME_CLOSE_SIGNAL_SEND_TIMEOUT)),
                    )
                    .await
                    .map(|permit| permit.send(cmd));
                }
                Err(TrySendError::Closed(_)) => {
                    debug!(conn_id, "ME close_conn skipped: writer channel closed");
                }
            }
        } else {
            debug!(conn_id, "ME close_conn skipped (writer missing)");
        }

        self.registry.unregister(conn_id).await;
        Ok(())
    }

    /// Returns the number of routes visited, including skipped best-effort closes.
    pub async fn shutdown_send_close_conn_all(self: &Arc<Self>) -> usize {
        let conn_ids = self.registry.active_conn_ids().await;
        let mut progress = ShutdownCloses {
            total: conn_ids.len(),
            enqueued: 0,
            full: 0,
            closed: 0,
            missing: 0,
        };
        // Keep snapshot order without making later writers wait for a full queue.
        for conn_id in conn_ids {
            // Let the sweep timeout run even when all lookups complete immediately.
            tokio::task::consume_budget().await;
            if let Some(writer) = self.registry.get_writer(conn_id).await {
                let payload = build_control_payload(RPC_CLOSE_CONN_U32, conn_id);
                match writer.tx.try_send(WriterCommand::ControlAndFlush(payload)) {
                    Ok(()) => progress.enqueued += 1,
                    Err(TrySendError::Full(_)) => progress.full += 1,
                    Err(TrySendError::Closed(_)) => progress.closed += 1,
                }
            } else {
                progress.missing += 1;
            }
            self.registry.unregister(conn_id).await;
        }
        progress.total
    }

    /// Returns the current number of active ME writers tracked by the pool.
    pub fn connection_count(&self) -> usize {
        self.conn_count.load(Ordering::Relaxed)
    }
}

struct ShutdownCloses {
    total: usize,
    enqueued: usize,
    full: usize,
    closed: usize,
    missing: usize,
}

impl Drop for ShutdownCloses {
    fn drop(&mut self) {
        // Keep partial counts if the shutdown deadline interrupts unregistration.
        let skipped = self.full + self.closed + self.missing;
        let attempted = self.enqueued + skipped;
        debug!(
            attempted,
            enqueued = self.enqueued,
            skipped,
            full = self.full,
            closed = self.closed,
            missing = self.missing,
            unvisited = self.total - attempted,
            "ME shutdown close commands"
        );
    }
}
