use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

use super::super::io::SharedCounters;

/// Direct-only writer wrapper that exposes bounded backpressure signals.
pub(super) struct WritePressureIo<W> {
    inner: W,
    counters: Arc<SharedCounters>,
}

impl<W> WritePressureIo<W> {
    /// Wraps the client writer without changing its I/O or error contract.
    pub(super) fn new(inner: W, counters: Arc<SharedCounters>) -> Self {
        Self { inner, counters }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for WritePressureIo<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // copy_with_flush retries the same slice until Ready. A short write
        // advances the reader, so its remaining suffix is a new offer.
        let pending = this.counters.s2c_write_pending.load(Ordering::Relaxed);
        if !pending && !buffer.is_empty() {
            this.counters
                .s2c_requested_bytes
                .fetch_add(buffer.len() as u64, Ordering::Relaxed);
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buffer);
        if result.is_pending() != pending {
            this.counters
                .s2c_write_pending
                .store(result.is_pending(), Ordering::Relaxed);
        }
        if let Poll::Ready(Ok(written)) = result
            && written < buffer.len()
        {
            this.counters
                .s2c_partial_writes
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
