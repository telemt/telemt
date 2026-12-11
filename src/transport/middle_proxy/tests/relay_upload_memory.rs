//! Offline residency measurement. Run this test alone for process-wide allocator totals.

use super::*;
use futures_util::future::join_all;
use std::time::Instant;

const KIB: usize = 1024;
const SLOT_COUNT: usize = 1024;
const POOL_LIMIT: usize = 4096;

struct Client {
    upload: Upload,
    wire: Vec<u8>,
    writer_capacity: usize,
}

impl Client {
    async fn new(pool: &Arc<BufferPool>, len: usize) -> Self {
        let config = ProxyConfig::default();
        assert_eq!(config.general.me_c2me_channel_capacity, SLOT_COUNT);
        let upload = Upload::with_buffers(config, pool.clone()).await;
        assert_eq!(upload.capacity, 4096);
        Self {
            writer_capacity: upload.writer_bytes.available_permits(),
            upload,
            wire: vec![0; len + 4],
        }
    }

    async fn send(&mut self, count: usize) {
        let relay = &mut self.upload.relay;
        let len = (self.wire.len() - 4) as u32;
        for _ in 0..count {
            self.wire[..4].copy_from_slice(&len.to_le_bytes());
            self.wire[4..].fill(0x42);
            relay.cipher.apply(&mut self.wire);
            relay.client.write_all(&self.wire).await.unwrap();
        }
    }

    async fn drain(&mut self, count: usize) -> usize {
        let len = self.wire.len() - 4;
        let mut capacity = 0;
        for i in 0..count {
            let Some(WriterCommand::ProxyReq(cmd)) = self.upload.writer.recv().await else {
                panic!("expected a pooled upload");
            };
            assert_eq!(cmd.payload.len(), len);
            assert_eq!(cmd._permit.num_permits(), len.div_ceil(16 * KIB));
            assert!(Arc::ptr_eq(
                cmd._permit.semaphore(),
                &self.upload.client_bytes
            ));
            // The first frame belongs to the blocked sender and the last to the reader.
            if i == 0 {
                capacity = cmd.payload.capacity();
            }
            assert_eq!(cmd.payload.capacity(), capacity);
        }
        capacity
    }

    async fn join_cancelled(&mut self) {
        assert!(matches!(
            self.upload.relay.finish().await,
            Err(ProxyError::UserDisabled { .. })
        ));
        assert!(matches!(
            self.upload.writer.try_recv(),
            Ok(WriterCommand::ControlAndFlush(_))
        ));
    }

    fn assert_released(&self) {
        let upload = &self.upload;
        assert!(upload.writer.is_empty());
        assert_eq!(upload.client_bytes.available_permits(), upload.capacity);
        assert_eq!(
            upload.writer_bytes.available_permits(),
            self.writer_capacity
        );
        let stats = &upload.relay.stats;
        assert_eq!(stats.get_me_writer_byte_budget_queued_bytes_gauge(), 0);
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);
        assert_eq!(stats.get_me_c2me_send_timeout_total(), 0);
        assert_eq!(stats.get_me_child_join_timeout_total(), 0);
        assert_eq!(stats.get_me_child_abort_total(), 0);
    }
}

// At a quiescent barrier, rotate the FIFO once. The pool can retain 128 KiB
// buffers, so multiplying its length by the standard size would undercount.
fn idle_bytes(pool: &Arc<BufferPool>) -> usize {
    (0..pool.pooled())
        .map(|_| pool.try_get().unwrap().capacity())
        .sum()
}

#[cfg(feature = "measure_allocations")]
fn net(stats: stats_alloc::Stats) -> i64 {
    stats.bytes_allocated as i64 - stats.bytes_deallocated as i64
}

async fn measure(pool: &Arc<BufferPool>, sessions: usize, len: usize) {
    let cold = pool.pooled() == 0;
    let mut clients = Vec::new();
    for _ in 0..sessions {
        clients.push(Client::new(pool, len).await);
    }
    // Discard the probe's lone buffer in cold cases. Preserve the full pool
    // left by the preceding large-frame case for the small-frame replay.
    if cold {
        pool.trim_to(0);
    }
    let units = len.div_ceil(16 * KIB);
    let admitted = (clients[0].upload.capacity / units).min(SLOT_COUNT + 1);
    let queued = admitted - 1;
    let count = admitted + 1;
    let total = count * sessions;
    let mut holds = Vec::with_capacity(sessions);
    let mut capacity = None;
    const DRAINS: usize = 3;
    for cycle in 0..=DRAINS {
        let cancel = cycle == DRAINS;
        let before_idle = idle_bytes(pool);
        let before = pool.stats();
        assert_eq!(pool.in_use(), 0);
        let waits: Vec<_> = clients
            .iter()
            .map(|client| {
                let upload = &client.upload;
                holds.push(hold_all(&upload.writer_bytes));
                upload.relay.stats.get_me_writer_byte_budget_wait_total()
            })
            .collect();

        #[cfg(feature = "measure_allocations")]
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        let start = Instant::now();
        join_all(clients.iter_mut().map(|c| c.send(1))).await;
        settle_ready_work().await;
        for (c, waits) in clients.iter().zip(&waits) {
            assert_eq!(
                c.upload.relay.stats.get_me_writer_byte_budget_wait_total(),
                waits + 1
            );
        }
        join_all(clients.iter_mut().map(|c| c.send(count - 1))).await;
        settle_ready_work().await;
        let fill_us = start.elapsed().as_micros();
        #[cfg(feature = "measure_allocations")]
        let peak = region.change();
        let stalled = pool.stats();
        assert_eq!(pool.in_use(), total);
        assert_eq!(
            stalled.hits - before.hits + stalled.misses - before.misses,
            total
        );
        assert_eq!(stalled.pooled, before.pooled.saturating_sub(total));
        let stalled_idle = idle_bytes(pool);
        let mut held = 0;
        for client in &clients {
            let upload = &client.upload;
            let stats = &upload.relay.stats;
            assert!(upload.writer.is_empty());
            assert_eq!(
                stats.get_user_quota_used(USER),
                FRAME + ((cycle + 1) * count * len) as u64
            );
            assert_eq!(
                stats.get_me_c2me_send_full_total(),
                if queued == SLOT_COUNT {
                    (cycle + 1) as u64
                } else {
                    0
                }
            );
            // Tokio may assign the remainder to an incomplete acquire_many.
            let permits = upload.capacity - upload.client_bytes.available_permits();
            assert_eq!(permits, (count * units).min(upload.capacity));
            held += permits;
        }

        let start = Instant::now();
        if cancel {
            for c in &clients {
                c.upload.relay.cancel.cancel();
            }
            join_all(clients.iter_mut().map(Client::join_cancelled)).await;
            holds.clear();
        } else {
            holds.clear();
            for observed in join_all(clients.iter_mut().map(|c| c.drain(count))).await {
                assert_eq!(*capacity.get_or_insert(observed), observed);
            }
        }
        let release_us = start.elapsed().as_micros();
        #[cfg(feature = "measure_allocations")]
        let end = region.change();
        for c in &clients {
            c.assert_released();
        }
        let after = pool.stats();
        let after_idle = idle_bytes(pool);
        // Cancellation drops the commands. Use the capacity verified on all
        // three preceding drains with the same input and pool size class.
        let cap = capacity.unwrap();
        let replaced = after.replaced_nonstandard - before.replaced_nonstandard;
        let dropped = after.dropped_pool_full - before.dropped_pool_full;
        assert_eq!(pool.in_use(), 0);
        assert_eq!(after.pooled, after.allocated);
        assert_eq!(after.pooled + dropped, stalled.pooled + total);
        assert_eq!(after.pooled, stalled.allocated.min(POOL_LIMIT));
        assert_eq!(replaced, if cap > 128 * KIB { total } else { 0 });
        let returned_size = if replaced > 0 {
            pool.buffer_size()
        } else {
            cap
        };
        assert_eq!(after_idle, stalled_idle + (total - dropped) * returned_size);

        print!(
            "A27 n={sessions} len={len} cold={cold} cycle={cycle} cancel={cancel} queued={} payload={} cap={cap} out={} units={} held={held} idle_before={before_idle} idle_peak={stalled_idle} idle_end={after_idle} replaced={replaced} dropped={dropped} fill_us={fill_us} release_us={release_us}",
            queued * sessions,
            total * len,
            total * cap,
            queued * sessions * units,
        );
        #[cfg(feature = "measure_allocations")]
        print!(
            " alloc={} realloc={} net={} end={}",
            peak.bytes_allocated,
            peak.reallocations,
            net(peak),
            net(end)
        );
        println!();
    }
}

// A frame at the configured maximum can reach writer admission before it
// stalls. Park it at the client byte gate first to isolate reader growth.
async fn maximum_frame(pool: &Arc<BufferPool>) {
    let mut client = Client::new(pool, 16 * KIB - 4).await;
    client.send(1).await;
    assert_eq!(client.drain(1).await, pool.buffer_size());
    let len = ProxyConfig::default().general.max_client_frame;
    client.wire.resize(len + 4, 0);
    let hold = hold_all(&client.upload.client_bytes);
    #[cfg(feature = "measure_allocations")]
    let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
    client.send(1).await;
    settle_ready_work().await;
    #[cfg(feature = "measure_allocations")]
    let growth = region.change();
    assert_eq!(pool.in_use(), 1);
    assert!(client.upload.writer.is_empty());
    drop(hold);
    settle_ready_work().await;
    let oversized = client
        .upload
        .relay
        .stats
        .get_me_writer_byte_budget_oversize_total();
    if oversized == 0 {
        client.drain(1).await;
        client.upload.relay.cancel.cancel();
        client.join_cancelled().await;
    } else {
        assert_eq!(oversized, 1);
        assert!(matches!(
            client.upload.relay.finish().await,
            Err(ProxyError::Proxy(msg)) if msg == "ME writer payload exceeds configured byte budget"
        ));
    }
    client.assert_released();
    assert_eq!(pool.in_use(), 0);
    println!(
        "maximum len={len} writer_units={} oversized={oversized}",
        client.writer_capacity
    );
    #[cfg(feature = "measure_allocations")]
    println!(
        "maximum growth={} realloc={} net={}",
        growth.bytes_reallocated,
        growth.reallocations,
        net(growth)
    );
}

fn trim(pool: &Arc<BufferPool>) {
    assert_eq!(Arc::strong_count(pool), 1);
    assert_eq!(pool.in_use(), 0);
    #[cfg(feature = "measure_allocations")]
    let idle = idle_bytes(pool);
    #[cfg(feature = "measure_allocations")]
    let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
    pool.trim_to(0);
    #[cfg(feature = "measure_allocations")]
    assert_eq!(region.change().bytes_deallocated, idle);
    assert_eq!(pool.allocated(), 0);
}

#[tokio::test(start_paused = true)]
#[ignore = "release measurement with up to 4096 idle buffers, run alone with --nocapture"]
async fn stalled_upload_residency() {
    // Match runtime_build. Each session has a separate writer and shares this pool.
    let pool = Arc::new(BufferPool::with_config(64 * KIB, POOL_LIMIT));
    timeout(Duration::from_secs(30), maximum_frame(&pool))
        .await
        .unwrap();
    trim(&pool);
    for (sessions, len) in [
        (1, 4),
        (1, 16 * KIB),
        (1, 16 * KIB + 4),
        (1, 64 * KIB),
        (1, 64 * KIB + 4),
        (1, 128 * KIB),
        (1, 128 * KIB + 4),
        (1, 1024 * KIB),
        (1, 8192 * KIB),
        (5, 4),
        (5, 64 * KIB + 4),
    ] {
        timeout(Duration::from_secs(30), measure(&pool, sessions, len))
            .await
            .unwrap();
        if sessions == 5 && len == 64 * KIB + 4 {
            assert_eq!(idle_bytes(&pool), POOL_LIMIT * 128 * KIB);
            timeout(Duration::from_secs(30), measure(&pool, 1, 4))
                .await
                .unwrap();
        }
        trim(&pool);
    }
}
