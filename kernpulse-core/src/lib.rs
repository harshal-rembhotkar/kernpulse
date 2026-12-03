//! Core library for `kernpulse`: eBPF loading, epoll-driven `RingBuf` consumption,
//! bounded procfs/cgroup enrichment, log2 latency histogram aggregation, Prometheus exporter,
//! and structured NDJSON sinks.

pub mod config;
pub mod enrich;
pub mod events;
pub mod histogram;
pub mod loader;
pub mod metrics;
pub mod output;
pub mod poller;
pub mod preflight;
pub mod ringbuf;

/// Compiled eBPF ELF bytecode embedded at build time by `build.rs` via `aya-build`.
pub const EBPF_BYTECODE: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/kernpulse-ebpf"));
