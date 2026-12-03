use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::events::{EventDetails, RawEvent};
use crate::poller::AgentSnapshot;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OpLabels {
    op: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct StatusLabels {
    status: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct QuantileLabels {
    op: &'static str,
    quantile: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ProgramLabels {
    program: String,
}

/// Prometheus / OpenMetrics telemetry & self-observability registry for `kernpulse`.
pub struct MetricsRegistry {
    registry: Mutex<Registry>,

    // Signal metrics
    process_exec_total: Counter,
    process_exit_total: Counter,
    tcp_connect_total: Family<StatusLabels, Counter>,
    tcp_retransmit_total: Counter,
    tcp_state_transitions_total: Counter,
    vfs_io_ops_total: Family<OpLabels, Gauge>,
    vfs_io_slow_events_total: Family<OpLabels, Counter>,
    vfs_io_latency_quantile_seconds: Family<QuantileLabels, Gauge<f64, AtomicU64>>,

    // Self-observability metrics
    ringbuf_events_total: Gauge,
    ringbuf_dropped_total: Gauge,
    ringbuf_filtered_total: Gauge,
    userspace_dropped_total: Gauge,
    prog_run_time_ns_total: Family<ProgramLabels, Gauge>,
    prog_run_count_total: Family<ProgramLabels, Gauge>,
    enrichment_cache_hit_ratio: Gauge<f64, AtomicU64>,
    agent_rss_bytes: Gauge,
}

impl MetricsRegistry {
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::default();

        let process_exec_total = Counter::default();
        let process_exit_total = Counter::default();
        let tcp_connect_total = Family::<StatusLabels, Counter>::default();
        let tcp_retransmit_total = Counter::default();
        let tcp_state_transitions_total = Counter::default();
        let vfs_io_ops_total = Family::<OpLabels, Gauge>::default();
        let vfs_io_slow_events_total = Family::<OpLabels, Counter>::default();
        let vfs_io_latency_quantile_seconds =
            Family::<QuantileLabels, Gauge<f64, AtomicU64>>::default();

        let ringbuf_events_total = Gauge::default();
        let ringbuf_dropped_total = Gauge::default();
        let ringbuf_filtered_total = Gauge::default();
        let userspace_dropped_total = Gauge::default();
        let prog_run_time_ns_total = Family::<ProgramLabels, Gauge>::default();
        let prog_run_count_total = Family::<ProgramLabels, Gauge>::default();
        let enrichment_cache_hit_ratio = Gauge::<f64, AtomicU64>::default();
        let agent_rss_bytes = Gauge::default();

        registry.register(
            "kernpulse_process_exec",
            "Total process exec events observed via sched_process_exec",
            process_exec_total.clone(),
        );
        registry.register(
            "kernpulse_process_exit",
            "Total process exit events observed via sched_process_exit",
            process_exit_total.clone(),
        );
        registry.register(
            "kernpulse_tcp_connect",
            "Total TCP IPv4 connect attempts observed via tcp_v4_connect",
            tcp_connect_total.clone(),
        );
        registry.register(
            "kernpulse_tcp_retransmit",
            "Total TCP packet retransmissions observed via tcp_retransmit_skb",
            tcp_retransmit_total.clone(),
        );
        registry.register(
            "kernpulse_tcp_state_transitions",
            "Total TCP socket state transitions observed via inet_sock_set_state",
            tcp_state_transitions_total.clone(),
        );
        registry.register(
            "kernpulse_vfs_io_ops_total",
            "Cumulative VFS I/O operations counted in kernel per-CPU maps",
            vfs_io_ops_total.clone(),
        );
        registry.register(
            "kernpulse_vfs_io_slow_events",
            "Total slow VFS I/O anomaly events exceeding configured latency threshold",
            vfs_io_slow_events_total.clone(),
        );
        registry.register(
            "kernpulse_vfs_io_latency_quantile_seconds",
            "Estimated VFS I/O latency quantiles (p50/p95/p99) computed from in-kernel log2 histograms",
            vfs_io_latency_quantile_seconds.clone(),
        );
        registry.register(
            "kernpulse_ringbuf_events_total",
            "Total discrete telemetry events submitted to the eBPF RingBuf",
            ringbuf_events_total.clone(),
        );
        registry.register(
            "kernpulse_ringbuf_dropped_total",
            "Total telemetry events dropped inside the kernel because the eBPF RingBuf was full",
            ringbuf_dropped_total.clone(),
        );
        registry.register(
            "kernpulse_ringbuf_filtered_total",
            "Total kernel events discarded by in-kernel BPF filter rules",
            ringbuf_filtered_total.clone(),
        );
        registry.register(
            "kernpulse_userspace_dropped_total",
            "Total decoded events dropped in user space due to bounded channel backpressure",
            userspace_dropped_total.clone(),
        );
        registry.register(
            "kernpulse_prog_run_time_ns_total",
            "Cumulative kernel CPU execution time in nanoseconds per eBPF program",
            prog_run_time_ns_total.clone(),
        );
        registry.register(
            "kernpulse_prog_run_count_total",
            "Cumulative invocation count per eBPF program",
            prog_run_count_total.clone(),
        );
        registry.register(
            "kernpulse_enrichment_cache_hit_ratio",
            "User-space procfs/cgroup enrichment cache hit ratio (0.0 to 1.0)",
            enrichment_cache_hit_ratio.clone(),
        );
        registry.register(
            "kernpulse_agent_rss_bytes",
            "Resident set size (RSS) memory usage of the kernpulse agent in bytes",
            agent_rss_bytes.clone(),
        );

        Arc::new(Self {
            registry: Mutex::new(registry),
            process_exec_total,
            process_exit_total,
            tcp_connect_total,
            tcp_retransmit_total,
            tcp_state_transitions_total,
            vfs_io_ops_total,
            vfs_io_slow_events_total,
            vfs_io_latency_quantile_seconds,
            ringbuf_events_total,
            ringbuf_dropped_total,
            ringbuf_filtered_total,
            userspace_dropped_total,
            prog_run_time_ns_total,
            prog_run_count_total,
            enrichment_cache_hit_ratio,
            agent_rss_bytes,
        })
    }

    /// Updates discrete event counters upon receiving a RingBuf event.
    pub fn record_raw_event(&self, raw: &RawEvent) {
        match raw {
            RawEvent::ProcessExec(_) => {
                self.process_exec_total.inc();
            }
            RawEvent::ProcessExit(_) => {
                self.process_exit_total.inc();
            }
            RawEvent::TcpConnect(e) => {
                let status = if e.ret_code == 0 || e.ret_code == -libc::EINPROGRESS {
                    "ok"
                } else {
                    "err"
                };
                self.tcp_connect_total
                    .get_or_create(&StatusLabels { status })
                    .inc();
            }
            RawEvent::TcpRetransmit(_) => {
                self.tcp_retransmit_total.inc();
            }
            RawEvent::TcpStateChange(_) => {
                self.tcp_state_transitions_total.inc();
            }
            RawEvent::SlowIo(e) => {
                let op = if e.op == 0 { "read" } else { "write" };
                self.vfs_io_slow_events_total
                    .get_or_create(&OpLabels { op })
                    .inc();
            }
        }
    }

    pub fn record_enriched_details(&self, details: &EventDetails) {
        let _ = details;
    }

    /// Updates gauges derived from periodic per-CPU kernel map & runtime stats polling.
    pub fn update_from_snapshot(&self, snap: &AgentSnapshot) {
        self.ringbuf_events_total
            .set(snap.kernel_stats.events_emitted as i64);
        self.ringbuf_dropped_total
            .set(snap.kernel_stats.events_dropped as i64);
        self.ringbuf_filtered_total
            .set(snap.kernel_stats.events_filtered as i64);
        self.userspace_dropped_total
            .set(snap.userspace_dropped as i64);

        self.vfs_io_ops_total
            .get_or_create(&OpLabels { op: "read" })
            .set(snap.kernel_stats.io_ops_read as i64);
        self.vfs_io_ops_total
            .get_or_create(&OpLabels { op: "write" })
            .set(snap.kernel_stats.io_ops_write as i64);

        let r = snap.read_percentiles;
        self.set_quantiles("read", r.p50_us, r.p95_us, r.p99_us);
        let w = snap.write_percentiles;
        self.set_quantiles("write", w.p50_us, w.p95_us, w.p99_us);

        for p in &snap.prog_stats {
            let lbl = ProgramLabels {
                program: p.name.clone(),
            };
            self.prog_run_time_ns_total
                .get_or_create(&lbl)
                .set(p.run_time_ns as i64);
            self.prog_run_count_total
                .get_or_create(&lbl)
                .set(p.run_count as i64);
        }

        self.enrichment_cache_hit_ratio
            .set(snap.enrichment_cache_hit_ratio);
        self.agent_rss_bytes.set(snap.agent_rss_bytes as i64);
    }

    fn set_quantiles(&self, op: &'static str, p50_us: f64, p95_us: f64, p99_us: f64) {
        self.vfs_io_latency_quantile_seconds
            .get_or_create(&QuantileLabels {
                op,
                quantile: "0.5",
            })
            .set(p50_us / 1_000_000.0);
        self.vfs_io_latency_quantile_seconds
            .get_or_create(&QuantileLabels {
                op,
                quantile: "0.95",
            })
            .set(p95_us / 1_000_000.0);
        self.vfs_io_latency_quantile_seconds
            .get_or_create(&QuantileLabels {
                op,
                quantile: "0.99",
            })
            .set(p99_us / 1_000_000.0);
    }

    pub fn render_openmetrics(&self) -> String {
        let mut buf = String::with_capacity(4096);
        let guard = self.registry.lock().expect("metrics registry poisoned");
        let _ = encode(&mut buf, &guard);
        buf
    }
}

/// Spawns a lightweight, zero-dependency HTTP/1.1 Prometheus exporter serving `/metrics` and `/healthz`.
pub async fn spawn_metrics_server(
    addr: SocketAddr,
    metrics: Arc<MetricsRegistry>,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind Prometheus metrics server on {addr}"))?;
    let bound = listener.local_addr()?;
    tracing::info!(addr = %bound, "Prometheus /metrics HTTP server listening");

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::debug!("metrics HTTP server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((mut stream, _peer)) = accept_res else {
                        continue;
                    };
                    let metrics = Arc::clone(&metrics);
                    tokio::spawn(async move {
                        let mut req_buf = [0u8; 1024];
                        let n = match stream.read(&mut req_buf).await {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&req_buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                        let (status, content_type, body) = match path {
                            "/metrics" => (
                                "200 OK",
                                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                                metrics.render_openmetrics(),
                            ),
                            "/healthz" | "/readyz" => (
                                "200 OK",
                                "application/json",
                                "{\"status\":\"ok\"}\n".to_string(),
                            ),
                            _ => (
                                "404 Not Found",
                                "text/plain; charset=utf-8",
                                "not found\n".to_string(),
                            ),
                        };

                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });

    Ok((bound, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernpulse_common::{EventHeader, EventKind, ProcessExecEvent};

    #[tokio::test]
    async fn metrics_http_server_serves_openmetrics_and_healthz() {
        let metrics = MetricsRegistry::new();
        metrics.record_raw_event(&RawEvent::ProcessExec(ProcessExecEvent {
            header: EventHeader {
                kind: EventKind::ProcessExec as u32,
                ..EventHeader::zeroed()
            },
            ppid: 1,
            _pad: 0,
        }));

        let cancel = CancellationToken::new();
        let (addr, handle) = spawn_metrics_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&metrics),
            cancel.clone(),
        )
        .await
        .expect("bind metrics server");

        // Request /metrics
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("kernpulse_process_exec_total 1"));

        // Request /healthz
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.contains("\"status\":\"ok\""));

        cancel.cancel();
        let _ = handle.await;
    }
}
