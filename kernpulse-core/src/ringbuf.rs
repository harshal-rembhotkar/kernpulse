use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use aya::maps::{MapData, RingBuf};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::events::{RawEvent, decode_ringbuf_record};

/// Spawns an epoll-driven (`AsyncFd`) Tokio task that drains the kernel `EVENTS` RingBuf
/// with zero busy-waiting and pushes decoded events into a bounded channel.
pub fn spawn_ringbuf_consumer(
    ring_buf: RingBuf<MapData>,
    tx: mpsc::Sender<RawEvent>,
    userspace_dropped: Arc<AtomicU64>,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    // SAFETY: `RingBuf<MapData>` owns its underlying BPF map file descriptor for the full
    // lifetime of `AsyncFd` and will not close or replace it while registered with epoll.
    let mut async_fd = unsafe { AsyncFd::register(ring_buf) }
        .context("failed to register eBPF RingBuf fd with Tokio AsyncFd")?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!("RingBuf consumer cancelled, draining remaining entries");
                    let rb = async_fd.get_mut();
                    while let Some(item) = rb.next() {
                        if let Ok(event) = decode_ringbuf_record(&item) {
                            if tx.try_send(event).is_err() {
                                userspace_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    break;
                }
                guard_res = async_fd.readable_mut() => {
                    let mut guard = match guard_res {
                        Ok(g) => g,
                        Err(err) => {
                            tracing::error!(error = %err, "AsyncFd readable wait failed");
                            break;
                        }
                    };

                    let rb = guard.get_inner_mut();
                    while let Some(item) = rb.next() {
                        match decode_ringbuf_record(&item) {
                            Ok(event) => {
                                if tx.try_send(event).is_err() {
                                    userspace_dropped.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "discarded malformed ringbuf record");
                            }
                        }
                    }

                    guard.clear_ready();
                }
            }
        }
    });

    Ok(handle)
}
