use super::*;
use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::time::{Instant as TokioInstant, timeout_at};

pub(in crate::proxy::middle_relay) enum C2MeCommand {
    Data {
        payload: PooledBuffer,
        flags: u32,
        _permit: OwnedSemaphorePermit,
    },
    Close,
}

pub(super) fn should_yield_c2me_sender(sent_since_yield: usize, has_backlog: bool) -> bool {
    has_backlog && sent_since_yield >= C2ME_SENDER_FAIRNESS_BUDGET
}

pub(super) fn c2me_payload_permits(payload_len: usize) -> u32 {
    payload_len
        .max(1)
        .div_ceil(C2ME_QUEUED_BYTE_PERMIT_UNIT)
        .min(u32::MAX as usize) as u32
}

pub(super) fn c2me_queued_permit_budget(channel_capacity: usize, frame_limit: usize) -> usize {
    channel_capacity
        .saturating_mul(C2ME_QUEUED_PERMITS_PER_SLOT)
        .max(c2me_payload_permits(frame_limit) as usize)
        .max(1)
}

pub(super) async fn acquire_c2me_payload_permit(
    semaphore: &Arc<Semaphore>,
    payload_len: usize,
    deadline: Option<TokioInstant>,
    stats: &Stats,
) -> Result<OwnedSemaphorePermit> {
    let permits = c2me_payload_permits(payload_len);
    let acquire = semaphore.clone().acquire_many_owned(permits);
    match deadline {
        Some(deadline) => match timeout_at(deadline, acquire).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(ProxyError::Proxy("ME sender byte budget closed".into())),
            Err(_) => {
                stats.increment_me_c2me_send_timeout_total();
                Err(ProxyError::Proxy("ME sender byte budget timeout".into()))
            }
        },
        None => acquire
            .await
            .map_err(|_| ProxyError::Proxy("ME sender byte budget closed".into())),
    }
}

pub(super) async fn enqueue_c2me_command_in(
    shared: &ProxySharedState,
    tx: &mpsc::Sender<C2MeCommand>,
    cmd: C2MeCommand,
    deadline: Option<TokioInstant>,
    stats: &Stats,
    session_cancel: &CancellationToken,
) -> std::result::Result<(), SendTimeoutError<C2MeCommand>> {
    let permit = match tx.try_reserve() {
        Ok(permit) => permit,
        Err(mpsc::error::TrySendError::Closed(())) => {
            stats.increment_me_c2me_send_closed_total();
            return Err(SendTimeoutError::Closed(cmd));
        }
        Err(mpsc::error::TrySendError::Full(())) => {
            stats.increment_me_c2me_send_full_total();
            stats.increment_me_c2me_send_high_water_total();
            note_relay_pressure_event_in(shared);
            let reserve = async {
                // Include the cooperative yield under pressure in the admission budget.
                if tx.capacity() <= C2ME_SOFT_PRESSURE_MIN_FREE_SLOTS {
                    tokio::task::yield_now().await;
                }
                tx.reserve().await
            };
            let reserve_result = match deadline {
                Some(deadline) => match timeout_at(deadline, reserve).await {
                    Ok(result) => result,
                    Err(_) => {
                        stats.increment_me_c2me_send_timeout_total();
                        return Err(SendTimeoutError::Timeout(cmd));
                    }
                },
                None => reserve.await,
            };
            match reserve_result {
                Ok(permit) => permit,
                Err(_) => {
                    stats.increment_me_c2me_send_closed_total();
                    return Err(SendTimeoutError::Closed(cmd));
                }
            }
        }
    };
    // The session select interrupts pending waits. Recheck at the commit point
    // for capacity that became available during the same poll as revocation.
    if session_cancel.is_cancelled() {
        return Err(SendTimeoutError::Closed(cmd));
    }
    // timeout_at can poll a ready resource first when the task resumes late.
    if deadline.is_some_and(|until| TokioInstant::now() >= until) {
        stats.increment_me_c2me_send_timeout_total();
        return Err(SendTimeoutError::Timeout(cmd));
    }
    permit.send(cmd);
    Ok(())
}

pub(super) fn c2me_queue(
    general: &crate::config::GeneralConfig,
) -> (
    mpsc::Sender<C2MeCommand>,
    mpsc::Receiver<C2MeCommand>,
    Arc<Semaphore>,
) {
    let capacity = general.effective_me_c2me_channel_capacity();
    let permits = c2me_queued_permit_budget(capacity, general.max_client_frame);
    let bytes = Arc::new(Semaphore::new(permits));
    let (tx, rx) = mpsc::channel(capacity);
    (tx, rx, bytes)
}

#[cfg(test)]
pub(crate) async fn enqueue_c2me_command(
    tx: &mpsc::Sender<C2MeCommand>,
    cmd: C2MeCommand,
    send_timeout: Option<Duration>,
    stats: &Stats,
) -> std::result::Result<(), SendTimeoutError<C2MeCommand>> {
    let shared = ProxySharedState::new();
    enqueue_c2me_command_in(
        shared.as_ref(),
        tx,
        cmd,
        send_timeout.map(|wait| TokioInstant::now() + wait),
        stats,
        &CancellationToken::new(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c2me_capacity_floor_preserves_config_and_sizes_both_budgets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // A 4 KiB frame exposes the slot-derived budget. With the default
        // 16 MiB frame the semaphore must also fit a single maximum frame.
        for (configured, slots, small, default) in [
            (1, 128, 512, 1024),
            (127, 128, 512, 1024),
            (128, 128, 512, 1024),
            (129, 129, 516, 1024),
            (1024, 1024, 4096, 4096),
            (8192, 8192, 32768, 32768),
        ] {
            for (frame, permits) in [("max_client_frame = 4096", small), ("", default)] {
                let source = format!(
                    "[general]\nconfig_strict = true\nme_c2me_channel_capacity = {configured}\n{frame}\n"
                );
                std::fs::write(&path, source).unwrap();
                let config = ProxyConfig::load(&path).unwrap();
                assert_eq!(config.general.me_c2me_channel_capacity, configured);
                let (tx, _rx, bytes) = c2me_queue(&config.general);
                assert_eq!(tx.max_capacity(), slots);
                assert_eq!(bytes.available_permits(), permits);
                let _all = tx.try_reserve_many(slots).unwrap();
                assert!(matches!(
                    tx.try_reserve(),
                    Err(mpsc::error::TrySendError::Full(()))
                ));
            }
        }
    }

    #[tokio::test]
    async fn revoked_upload_returns_ready_slot_without_publishing_data() {
        let shared = ProxySharedState::new();
        let stats = Stats::new();
        let bytes = Arc::new(Semaphore::new(1));
        let (tx, mut rx) = mpsc::channel(1);
        for initially_full in [false, true] {
            let cancel = CancellationToken::new();
            let slot = initially_full.then(|| tx.try_reserve().unwrap());
            let cmd = C2MeCommand::Data {
                payload: Arc::new(BufferPool::new()).get(),
                flags: 0,
                _permit: bytes.clone().try_acquire_owned().unwrap(),
            };
            let mut enqueue = tokio_test::task::spawn(enqueue_c2me_command_in(
                &shared, &tx, cmd, None, &stats, &cancel,
            ));
            if initially_full {
                assert!(enqueue.poll().is_pending()); // Cooperative yield.
                assert!(enqueue.poll().is_pending()); // Slot reservation.
            }
            cancel.cancel();
            drop(slot);
            assert!(matches!(enqueue.poll(), std::task::Poll::Ready(Err(_))));
            assert_eq!(stats.get_me_c2me_send_timeout_total(), 0);
            assert_eq!(stats.get_me_c2me_send_closed_total(), 0);
            assert_eq!(tx.capacity(), 1);
            assert_eq!(bytes.available_permits(), 1);
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn c2me_receiver_close_returns_the_command_without_a_timeout() {
        let shared = ProxySharedState::new();
        let pool = Arc::new(BufferPool::new());
        let bytes = Arc::new(Semaphore::new(1));
        for deadline in [None, Some(TokioInstant::now() + Duration::from_millis(100))] {
            for full in [true, false] {
                let stats = Stats::new();
                let cancel = CancellationToken::new();
                let (tx, mut rx) = mpsc::channel(1);
                let slot = full.then(|| tx.try_reserve().unwrap());
                let cmd = C2MeCommand::Data {
                    payload: pool.get(),
                    flags: 0,
                    _permit: bytes.clone().try_acquire_owned().unwrap(),
                };
                let mut enqueue = tokio_test::task::spawn(enqueue_c2me_command_in(
                    &shared, &tx, cmd, deadline, &stats, &cancel,
                ));
                if full {
                    assert!(enqueue.poll().is_pending()); // Cooperative yield.
                    assert!(enqueue.poll().is_pending()); // Slot reservation.
                }
                rx.close();
                let std::task::Poll::Ready(Err(err)) = enqueue.poll() else {
                    panic!("closed receiver must return the unsent command");
                };
                assert!(matches!(err, SendTimeoutError::Closed(_)));
                assert_eq!(bytes.available_permits(), 0);
                assert_eq!(pool.in_use(), 1);
                drop(err);
                drop(slot);
                assert_eq!(bytes.available_permits(), 1);
                assert_eq!(pool.in_use(), 0);
                assert_eq!(tx.capacity(), 1);
                assert!(rx.is_empty());
                assert_eq!(stats.get_me_c2me_send_timeout_total(), 0);
                assert_eq!(stats.get_me_c2me_send_closed_total(), 1);
                assert_eq!(stats.get_me_c2me_send_full_total(), u64::from(full));
                assert_eq!(stats.get_me_c2me_send_high_water_total(), u64::from(full));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn c2me_deadline_prevents_publication_when_a_slot_is_ready_on_resume() {
        let shared = ProxySharedState::new();
        let pool = Arc::new(BufferPool::new());
        let bytes = Arc::new(Semaphore::new(1));
        for yielding in [false, true] {
            let stats = Stats::new();
            let cancel = CancellationToken::new();
            let (tx, rx) = mpsc::channel(1);
            let slot = tx.try_reserve().unwrap();
            let cmd = C2MeCommand::Data {
                payload: pool.get(),
                flags: 0,
                _permit: bytes.clone().try_acquire_owned().unwrap(),
            };
            let budget = Duration::from_millis(10);
            let deadline = TokioInstant::now() + budget;
            let mut enqueue = tokio_test::task::spawn(enqueue_c2me_command_in(
                &shared,
                &tx,
                cmd,
                Some(deadline),
                &stats,
                &cancel,
            ));
            assert!(enqueue.poll().is_pending());
            if !yielding {
                assert!(enqueue.poll().is_pending());
            }
            tokio::time::advance(budget).await;
            drop(slot);
            let std::task::Poll::Ready(Err(SendTimeoutError::Timeout(cmd))) = enqueue.poll() else {
                panic!("deadline must win over a simultaneously ready slot");
            };
            assert!(rx.is_empty());
            assert_eq!(tx.capacity(), 1);
            assert_eq!(bytes.available_permits(), 0);
            drop(cmd);
            assert_eq!(bytes.available_permits(), 1);
            assert_eq!(pool.in_use(), 0);
            assert_eq!(stats.get_me_c2me_send_timeout_total(), 1);
            assert_eq!(stats.get_me_c2me_send_closed_total(), 0);
        }
    }
}
