use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::histogram::{IoHistogramSnapshot, LatencyPercentiles};
use crate::loader::{KernelStats, KernpulseLoader, ProgramRuntimeStat};
use crate::metrics::MetricsRegistry;

/// Periodic, lock-free snapshot of kernel counters, I/O latency percentiles, and self-metrics
/// published to both Prometheus and the optional live TUI.
#[derive(Debug, Clone, Default)]
pub struct AgentSnapshot {
    pub uptime_secs: u64,
    pub attached_programs: Vec<String>,
    pub kernel_stats: KernelStats,
    pub io_histogram: IoHistogramSnapshot,
    pub io_histogram_delta: IoHistogramSnapshot,
    pub read_percentiles: LatencyPercentiles,
    pub write_percentiles: LatencyPercentiles,
    pub prog_stats: Vec<ProgramRuntimeStat>,
    pub userspace_dropped: u64,
    pub enrichment_cache_hit_ratio: f64,
    pub agent_rss_bytes: u64,
}

/// Reads current process resident set size (RSS) in bytes from `/proc/self/statm`.
pub fn read_self_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let rss_pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    rss_pages.saturating_mul(page_size)
}

/// Spawns a periodic poller that scrapes per-CPU BPF maps (`STATS`, `IO_HIST`), BPF program
/// runtime info, and agent RSS, publishing snapshots to Prometheus and `watch::Sender`.
pub fn spawn_stats_poller(
    loader: Arc<Mutex<KernpulseLoader>>,
    metrics: Arc<MetricsRegistry>,
    userspace_dropped: Arc<AtomicU64>,
    cache_hit_ratio_fn: Arc<dyn Fn() -> f64 + Send + Sync>,
    interval: Duration,
    cancel: CancellationToken,
) -> (watch::Receiver<AgentSnapshot>, tokio::task::JoinHandle<()>) {
    let initial = {
        let guard = loader.lock().expect("loader mutex poisoned");
        AgentSnapshot {
            attached_programs: guard.attached_programs().to_vec(),
            ..AgentSnapshot::default()
        }
    };
    let (tx, rx) = watch::channel(initial);
    let started_at = Instant::now();

    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        let mut prev_hist = IoHistogramSnapshot::default();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!("stats poller shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    let (attached_programs, kernel_stats, io_histogram, prog_stats) = {
                        let guard = loader.lock().expect("loader mutex poisoned");
                        (
                            guard.attached_programs().to_vec(),
                            guard.read_kernel_stats().unwrap_or_default(),
                            guard.read_io_histogram().unwrap_or_default(),
                            guard.read_program_stats(),
                        )
                    };

                    let io_histogram_delta = io_histogram.delta_since(&prev_hist);
                    prev_hist = io_histogram.clone();

                    let read_percentiles = io_histogram.read_percentiles();
                    let write_percentiles = io_histogram.write_percentiles();

                    let snap = AgentSnapshot {
                        uptime_secs: started_at.elapsed().as_secs(),
                        attached_programs,
                        kernel_stats,
                        io_histogram,
                        io_histogram_delta,
                        read_percentiles,
                        write_percentiles,
                        prog_stats,
                        userspace_dropped: userspace_dropped.load(Ordering::Relaxed),
                        enrichment_cache_hit_ratio: cache_hit_ratio_fn(),
                        agent_rss_bytes: read_self_rss_bytes(),
                    };

                    metrics.update_from_snapshot(&snap);
                    let _ = tx.send(snap);
                }
            }
        }
    });

    (rx, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nonzero_rss_on_linux() {
        assert!(read_self_rss_bytes() > 0);
    }
}
