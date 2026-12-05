# kernpulse

[![CI](https://github.com/harshal-rembhotkar/kernpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/harshal-rembhotkar/kernpulse/actions/workflows/ci.yml)

**Production-grade Linux kernel observability agent built in pure Rust with eBPF ([Aya](https://aya-rs.dev)).**

`kernpulse` embeds CO-RE eBPF bytecode into a single user-space binary and delivers low-overhead, real-time visibility into Linux hosts and Kubernetes nodes across **process lifecycle**, **TCP network health**, and **VFS I/O latency histograms** — with zero busy-wait polling, bounded memory enrichment, Prometheus `/metrics`, structured NDJSON streaming, and a live `ratatui` TUI.

---

## Architecture

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel Space (kernpulse-ebpf / bpfel-unknown-none)"]
        P1["Process Tracepoints<br/>sched_process_fork / exec / exit<br/>syscalls/sys_enter_exit_group"]
        P2["TCP Probes<br/>tcp_v4_connect (kprobe/kretprobe)<br/>tcp_retransmit_skb, inet_sock_set_state"]
        P3["VFS I/O Probes<br/>vfs_read / vfs_write (kprobe/kretprobe)"]

        CFG["FILTER_CONFIG (Array)"]
        HIST["IO_HIST (PerCpuArray, 64 log2 buckets)"]
        STATS["STATS (PerCpuArray)"]
        RB["EVENTS (1 MiB RingBuf)"]

        P1 & P2 & P3 --> CFG
        P3 --> HIST
        P1 & P2 & P3 --> STATS
        P1 & P2 & P3 --> RB
    end

    subgraph Userspace["User Space (kernpulse-core + kernpulse-cli / Tokio)"]
        LDR["KernpulseLoader + SIGHUP Reloader<br/>(Post-attach cap drop via caps)"]
        CON["AsyncFd RingBuf Consumer<br/>(epoll-driven, zero sleep)"]
        POL["Per-CPU Map & BPF Stats Poller<br/>(p50/p95/p99, run_time_ns, RSS)"]
        ENR["Bounded LRU+TTL Enricher<br/>(/proc cmdline, cgroup2 container, UID)"]

        PROM["Prometheus /metrics + /healthz"]
        NDJSON["Structured NDJSON Sink<br/>(stdout / size-rotated file)"]
        TUI["Live Ratatui TUI (--tui)"]

        LDR -. "update_filter()" .-> CFG
        RB --> CON --> ENR --> PROM & NDJSON & TUI
        HIST & STATS --> POL --> PROM & TUI
    end
```

---

## Key Capabilities

- **Process Lifecycle Telemetry**: Tracks `fork` -> `exec` -> `exit_group` -> `exit` with PID, TID, PPID, UID/GID, `comm`, cgroup v2 ID, exit code, and exact lifetime in milliseconds.
- **TCP Health & Anomalies**: Captures outbound `tcp_v4_connect` latency/errors, `inet_sock_set_state` transitions, and `tcp_retransmit_skb` retransmissions attributed to PID and workload.
- **In-Kernel VFS I/O Latency Histograms**: Aggregates `vfs_read` and `vfs_write` latencies inside lock-free per-CPU log2 BPF histograms (`IO_HIST`) so high-frequency I/O never floods user space; emits discrete `SlowIo` RingBuf anomalies only when latency exceeds `slow_io_threshold_ms`.
- **In-Kernel Filtering + Zero-Downtime `SIGHUP` Reload**: Filter by PID, UID, cgroup v2 ID, subsystem bitmask, or slow-I/O threshold inside the kernel (with automatic self-PID exclusion). Send `SIGHUP` to reload the TOML config and update `FILTER_CONFIG` in-place without detaching probes.
- **Zero-Busy-Wait Data Plane**: Polls `BPF_MAP_TYPE_RINGBUF` via Tokio's epoll-backed `AsyncFd::register` with bounded channels and explicit kernel + user-space drop counters.
- **Bounded Enrichment**: Resolves `/proc/<pid>/cmdline`, `/etc/passwd` usernames, and cgroup v2 container/Kubernetes/systemd workloads (`k8s`, `docker`, `containerd`, `crio`, `podman`, `systemd`) behind bounded TTL caches for flat memory usage.
- **Self-Observability**: Exposes RingBuf drops, kernel-filtered counts, user-space backpressure drops, per-program kernel execution time (`BPF_STATS_RUN_TIME`), enrichment cache hit ratio, and agent RSS on `/metrics`.
- **Least-Privilege Security**: Preflight diagnostics (`kernpulse check`), optional non-root capability execution (`CAP_BPF` + `CAP_PERFMON`), and post-attach capability dropping (`--drop-caps` by default).

---

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| `kernpulse-common` | `#![no_std]` shared `#[repr(C)]` ABI structs, log2 bucket math, and layout/alignment tests |
| `kernpulse-ebpf` | `#![no_std]` eBPF kernel programs compiled to `bpfel-unknown-none` with BTF |
| `kernpulse-core` | `aya-build` integration, preflight checks, loader, `AsyncFd` RingBuf consumer, enricher, histogram engine, Prometheus server, and rotating NDJSON sink |
| `kernpulse-cli` | `kernpulse` binary (`run`, `check`, `config init`), `SIGHUP`/`SIGTERM` lifecycle manager, and live `ratatui` TUI |

---

## Prerequisites

- **Linux kernel >= 5.8** with **BTF** (`/sys/kernel/btf/vmlinux`) and **cgroup v2**
- **Rust stable** + **Rust nightly** with `rust-src`:
  ```bash
  rustup toolchain install nightly --component rust-src
  ```
- **`bpf-linker`** (prebuilt binary or `cargo install bpf-linker`):
  ```bash
  cargo install bpf-linker
  ```

---

## Building & Running

```bash
# Build debug binary (automatically compiles & embeds kernpulse-ebpf via build.rs)
cargo build

# Build optimized release binary
cargo build --release

# 1. Run host preflight diagnostics (no root required)
./target/release/kernpulse check

# 2. Generate a starter configuration file
./target/release/kernpulse config init --output kernpulse.toml

# 3. Run in headless NDJSON + Prometheus mode
sudo ./target/release/kernpulse run --config kernpulse.toml

# 4. Run in interactive live TUI mode
sudo ./target/release/kernpulse run --tui --metrics-addr 127.0.0.1:9464

# 5. Filter a single PID and capture slow I/O > 5ms
sudo ./target/release/kernpulse run --pid 1234 --slow-io-ms 5 --ndjson

# 6. Hot-reload kernel filters without detaching probes
sudo kill -HUP "$(pgrep kernpulse)"
```

### Running Without Root (`setcap`)

```bash
sudo setcap cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search+ep ./target/release/kernpulse
./target/release/kernpulse run --tui
```

---

## Prometheus Metrics

Scrape `http://127.0.0.1:9464/metrics` (health endpoint at `/healthz`):

- **Signals**: `kernpulse_process_exec_total`, `kernpulse_process_exit_total`, `kernpulse_tcp_connect_total{status}`, `kernpulse_tcp_retransmit_total`, `kernpulse_tcp_state_transitions_total`, `kernpulse_vfs_io_ops_total{op}`, `kernpulse_vfs_io_slow_events_total{op}`, `kernpulse_vfs_io_latency_quantile_seconds{op,quantile}`
- **Self-Metrics**: `kernpulse_ringbuf_events_total`, `kernpulse_ringbuf_dropped_total`, `kernpulse_ringbuf_filtered_total`, `kernpulse_userspace_dropped_total`, `kernpulse_prog_run_time_ns_total{program}`, `kernpulse_prog_run_count_total{program}`, `kernpulse_enrichment_cache_hit_ratio`, `kernpulse_agent_rss_bytes`

---

## Testing & Benchmarking

```bash
# Unprivileged unit tests + embedded BPF ELF/BTF validation
cargo test

# Lint & format verification
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Privileged end-to-end kernel integration test (compiles as user, runs binary under sudo)
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo \
  cargo test --test integration_ebpf -- --ignored --nocapture

# CPU & wall-time overhead benchmark
sudo ./scripts/bench-overhead.sh 500
```

---

## Kubernetes Deployment

Deploy as a least-privilege `DaemonSet` (no `privileged: true` required):

```bash
kubectl apply -f deploy/k8s-daemonset.yaml
kubectl -n kernpulse get pods -o wide
```

---

## Troubleshooting

- **`[FAIL] kernel_btf`**: Host kernel lacks `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux` missing). Upgrade to a modern distro kernel (Ubuntu 22.04+, Debian 12+, Fedora, Amazon Linux 2023).
- **`[FAIL] capabilities` / `EPERM`**: Run with `sudo` or apply `setcap cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search+ep`.
- **BPF verifier rejection**: Inspect detailed kernel verifier output by running with `--log-level debug`.
- **High `kernpulse_ringbuf_dropped_total`**: Narrow in-kernel filters (`--pid`, `--uid`, `--cgroup-id`, or higher `--slow-io-ms`) or increase `runtime.event_channel_capacity` in `kernpulse.toml`.
