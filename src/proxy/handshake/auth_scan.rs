//! Complete, deduplicated user-candidate scans with bounded FIFO admission.
//!
//! Every handshake may run a short fast path of unique candidate checks
//! (hinted users first) without coordination. A scan that needs more checks
//! must hold a full-scan admission permit. Admitted scans check every unique
//! candidate of the snapshot exactly once, yield cooperatively, and stop at a
//! processing deadline. Scans that cannot be admitted are refused explicitly
//! and counted separately; they are never reported as a bad secret.

use super::*;
use crate::config::{UserAuthEntry, UserAuthSnapshot};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Unique candidate checks a handshake may run before it needs admission.
pub(super) const AUTH_SCAN_FAST_PATH_CHECKS: usize = 16;
/// Admitted checks between cooperative yields and deadline checks.
const AUTH_SCAN_YIELD_INTERVAL: usize = 64;
/// Maximum handshakes waiting for a full-scan permit.
#[cfg(not(test))]
pub(super) const AUTH_SCAN_MAX_QUEUED: usize = 256;
#[cfg(test)]
pub(super) const AUTH_SCAN_MAX_QUEUED: usize = 4;
/// Maximum time a handshake waits in the admission queue.
#[cfg(not(test))]
pub(super) const AUTH_SCAN_ADMISSION_WAIT: Duration = Duration::from_millis(500);
#[cfg(test)]
pub(super) const AUTH_SCAN_ADMISSION_WAIT: Duration = Duration::from_millis(150);
/// Processing deadline for one admitted scan.
#[cfg(not(test))]
const AUTH_SCAN_DEADLINE: Duration = Duration::from_secs(1);
#[cfg(test)]
const AUTH_SCAN_DEADLINE: Duration = Duration::from_secs(5);

/// Number of concurrent full scans allowed per process.
fn auth_scan_max_concurrent() -> usize {
    #[cfg(test)]
    {
        2
    }
    #[cfg(not(test))]
    {
        std::thread::available_parallelism()
            .map(|cores| cores.get() / 2)
            .unwrap_or(2)
            .clamp(2, 16)
    }
}

/// Why a scan was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthScanRefusal {
    /// The bounded admission queue was full.
    QueueFull,
    /// The handshake waited for the admission wait limit without a permit.
    WaitTimeout,
}

/// Process-wide FIFO admission for full authentication scans.
pub(crate) struct AuthScanAdmission {
    permits: Semaphore,
    max_concurrent: usize,
    queued: AtomicUsize,
    active: AtomicUsize,
    peak_active: AtomicUsize,
    refused_total: AtomicU64,
    deadline_exceeded_total: AtomicU64,
}

/// Admission permit held for the duration of one full scan.
pub(crate) struct AuthScanPermit<'a> {
    _permit: SemaphorePermit<'a>,
    admission: &'a AuthScanAdmission,
}

impl Drop for AuthScanPermit<'_> {
    fn drop(&mut self) {
        self.admission.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct QueuedGuard<'a>(&'a AtomicUsize);

impl Drop for QueuedGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for AuthScanAdmission {
    fn default() -> Self {
        Self::new(auth_scan_max_concurrent())
    }
}

impl AuthScanAdmission {
    pub(crate) fn new(max_concurrent: usize) -> Self {
        let max_concurrent = max_concurrent.max(1);
        Self {
            permits: Semaphore::new(max_concurrent),
            max_concurrent,
            queued: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            refused_total: AtomicU64::new(0),
            deadline_exceeded_total: AtomicU64::new(0),
        }
    }

    /// Waits in FIFO order for a full-scan permit, refusing when the queue is
    /// full or the wait limit passes. Refusals are counted.
    pub(crate) async fn acquire(&self) -> Result<AuthScanPermit<'_>, AuthScanRefusal> {
        // Tokio's semaphore is fair: released permits go to queued waiters
        // first, so this fast path cannot overtake the queue.
        let permit = match self.permits.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                if self
                    .queued
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                        (queued < AUTH_SCAN_MAX_QUEUED).then_some(queued + 1)
                    })
                    .is_err()
                {
                    return Err(self.refuse(AuthScanRefusal::QueueFull));
                }
                let _queued = QueuedGuard(&self.queued);
                match tokio::time::timeout(AUTH_SCAN_ADMISSION_WAIT, self.permits.acquire()).await {
                    Ok(Ok(permit)) => permit,
                    _ => return Err(self.refuse(AuthScanRefusal::WaitTimeout)),
                }
            }
        };
        let active = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak_active.fetch_max(active, Ordering::Relaxed);
        Ok(AuthScanPermit {
            _permit: permit,
            admission: self,
        })
    }

    fn refuse(&self, reason: AuthScanRefusal) -> AuthScanRefusal {
        self.refused_total.fetch_add(1, Ordering::Relaxed);
        reason
    }

    pub(crate) fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Full scans currently holding a permit.
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Handshakes currently waiting for a permit.
    pub(crate) fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// Highest number of concurrently admitted full scans observed.
    pub(crate) fn peak_active(&self) -> usize {
        self.peak_active.load(Ordering::Relaxed)
    }

    /// Handshakes refused because full-scan admission was unavailable.
    pub(crate) fn refused_total(&self) -> u64 {
        self.refused_total.load(Ordering::Relaxed)
    }

    /// Admitted scans stopped by the per-scan processing deadline.
    pub(crate) fn deadline_exceeded_total(&self) -> u64 {
        self.deadline_exceeded_total.load(Ordering::Relaxed)
    }
}

/// Visited set over the user ids of one snapshot.
struct CandidateVisitSet {
    words: Vec<u64>,
    total: usize,
    visited: usize,
}

impl CandidateVisitSet {
    fn new(total: usize) -> Self {
        Self {
            words: vec![0; total.div_ceil(64)],
            total,
            visited: 0,
        }
    }

    /// Marks `user_id` visited; returns false when it was already visited or
    /// lies outside the snapshot.
    fn insert(&mut self, user_id: u32) -> bool {
        let Ok(idx) = usize::try_from(user_id) else {
            return false;
        };
        if idx >= self.total {
            return false;
        }
        let (word, bit) = (idx / 64, 1u64 << (idx % 64));
        if self.words[word] & bit != 0 {
            return false;
        }
        self.words[word] |= bit;
        self.visited += 1;
        true
    }

    fn is_complete(&self) -> bool {
        self.visited >= self.total
    }
}

/// Result of one candidate scan.
pub(super) enum CandidateScan<T> {
    /// A candidate validated.
    Matched { user_id: u32, value: T },
    /// Every requested unique candidate was checked without a match.
    NoMatch,
    /// Full-scan admission was refused before every candidate was checked.
    Refused(AuthScanRefusal),
    /// The admitted scan hit its processing deadline before finishing.
    DeadlineExceeded,
}

/// Checks hinted candidates first, then (with `full_pass`) every other user of
/// the snapshot. Each user is checked at most once. Ids in `hint_lists` must
/// come from `snapshot`; ids outside it are ignored. Returns the outcome and
/// the number of expensive checks performed.
pub(super) async fn scan_auth_candidates<T, F>(
    shared: &ProxySharedState,
    snapshot: &UserAuthSnapshot,
    hint_lists: &[&[u32]],
    full_pass: bool,
    mut check: F,
) -> (CandidateScan<T>, usize)
where
    F: FnMut(&UserAuthEntry) -> Option<T>,
{
    let total = snapshot.entries().len();
    let full_pass_ids = 0..if full_pass {
        u32::try_from(total).unwrap_or(u32::MAX)
    } else {
        0
    };
    let ordered = hint_lists
        .iter()
        .flat_map(|ids| ids.iter().copied())
        .chain(full_pass_ids);

    let admission = &shared.handshake.auth_scan_admission;
    let mut visited = CandidateVisitSet::new(total);
    let mut checks = 0usize;
    let mut permit = None;
    let mut deadline = None;

    for user_id in ordered {
        if visited.is_complete() {
            break;
        }
        if !visited.insert(user_id) {
            continue;
        }
        let Some(entry) = snapshot.entry_by_id(user_id) else {
            continue;
        };

        if checks >= AUTH_SCAN_FAST_PATH_CHECKS {
            if permit.is_none() {
                match admission.acquire().await {
                    Ok(admitted) => {
                        permit = Some(admitted);
                        deadline = Some(Instant::now() + AUTH_SCAN_DEADLINE);
                    }
                    Err(refusal) => return (CandidateScan::Refused(refusal), checks),
                }
            } else if (checks - AUTH_SCAN_FAST_PATH_CHECKS).is_multiple_of(AUTH_SCAN_YIELD_INTERVAL)
            {
                tokio::task::yield_now().await;
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    admission
                        .deadline_exceeded_total
                        .fetch_add(1, Ordering::Relaxed);
                    return (CandidateScan::DeadlineExceeded, checks);
                }
            }
        }

        checks += 1;
        if let Some(value) = check(entry) {
            return (CandidateScan::Matched { user_id, value }, checks);
        }
    }

    (CandidateScan::NoMatch, checks)
}

/// Collects recent-success hint lists, newest first, resolved against `snapshot`.
pub(super) fn recent_hint_lists_in<'a>(
    shared: &ProxySharedState,
    snapshot: &'a UserAuthSnapshot,
    out: &mut Vec<&'a [u32]>,
) {
    let ring = &shared.handshake.recent_user_ring;
    if ring.is_empty() {
        return;
    }
    let next_seq = shared
        .handshake
        .recent_user_ring_seq
        .load(Ordering::Relaxed);
    let scan_limit = ring.len().min(RECENT_USER_RING_SCAN_LIMIT);
    let mut seen_keys = [0u64; RECENT_USER_RING_SCAN_LIMIT];
    let mut seen_len = 0usize;
    for offset in 0..scan_limit {
        let idx = (next_seq as usize + ring.len() - 1 - offset) % ring.len();
        let hint_key = ring[idx].load(Ordering::Relaxed);
        if hint_key == 0 || seen_keys[..seen_len].contains(&hint_key) {
            continue;
        }
        seen_keys[seen_len] = hint_key;
        seen_len += 1;
        if let Some(ids) = snapshot.candidate_ids_by_hint_key(hint_key) {
            out.push(ids);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visit_set_rejects_duplicates_and_out_of_range_ids() {
        let mut set = CandidateVisitSet::new(130);
        assert!(set.insert(0));
        assert!(!set.insert(0));
        assert!(set.insert(129));
        assert!(!set.insert(130));
        assert!(!set.insert(u32::MAX));
        for id in 0..130 {
            set.insert(id);
        }
        assert!(set.is_complete());
    }

    #[tokio::test]
    async fn admission_refuses_when_queue_is_full() {
        let admission = AuthScanAdmission::new(1);
        let held = admission.acquire().await.unwrap();
        assert_eq!(admission.active(), 1);

        let waiters = (0..AUTH_SCAN_MAX_QUEUED)
            .map(|_| admission.acquire())
            .collect::<Vec<_>>();
        let waiting = futures::future::join_all(waiters);
        tokio::pin!(waiting);
        // Poll once so every waiter enters the queue.
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        assert_eq!(admission.queued(), AUTH_SCAN_MAX_QUEUED);

        assert_eq!(
            admission.acquire().await.err(),
            Some(AuthScanRefusal::QueueFull)
        );
        drop(held);
        // join_all keeps the first admitted permit alive, so the head of the
        // queue is admitted in FIFO order and the rest time out.
        let results = waiting.await;
        assert!(results[0].is_ok());
        assert!(
            results[1..]
                .iter()
                .all(|result| result.as_ref().err() == Some(&AuthScanRefusal::WaitTimeout))
        );
        drop(results);
        assert_eq!(admission.refused_total(), AUTH_SCAN_MAX_QUEUED as u64);
        assert_eq!(admission.peak_active(), 1);
        assert_eq!(admission.active(), 0);
        assert_eq!(admission.queued(), 0);
    }
}
