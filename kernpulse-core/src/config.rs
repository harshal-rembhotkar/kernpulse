use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use kernpulse_common::{FEATURE_IO, FEATURE_PROCESS, FEATURE_TCP, FilterConfig};
use serde::{Deserialize, Serialize};

/// Top-level configuration for `kernpulse`, loadable from TOML and overridable via CLI flags.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct AppConfig {
    pub probes: ProbeConfig,
    pub filters: FilterSettings,
    pub outputs: OutputConfig,
    pub enrichment: EnrichmentConfig,
    pub runtime: RuntimeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProbeConfig {
    pub process: bool,
    pub tcp: bool,
    pub io: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            process: true,
            tcp: true,
            io: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FilterSettings {
    /// Capture only events for this PID (TGID).
    pub pid: Option<u32>,
    /// Capture only events for this UID.
    pub uid: Option<u32>,
    /// Capture only events for this cgroup v2 inode ID.
    pub cgroup_id: Option<u64>,
    /// Emit a `SlowIo` RingBuf event when a VFS read/write exceeds this threshold in milliseconds.
    /// Set to `0` to disable slow-I/O RingBuf events (histograms still record all operations).
    pub slow_io_threshold_ms: u64,
}

impl Default for FilterSettings {
    fn default() -> Self {
        Self {
            pid: None,
            uid: None,
            cgroup_id: None,
            slow_io_threshold_ms: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OutputConfig {
    /// Emit structured NDJSON events to stdout (automatically disabled when TUI mode is active).
    pub ndjson_stdout: bool,
    /// Optional path to write structured NDJSON events with automatic size-based rotation.
    pub ndjson_file: Option<PathBuf>,
    /// Maximum NDJSON file size in bytes before rotating (default 50 MiB).
    pub ndjson_max_bytes: u64,
    /// Number of rotated backup files to retain.
    pub ndjson_max_files: usize,
    /// Optional address for the Prometheus `/metrics` and `/healthz` HTTP server.
    pub metrics_addr: Option<SocketAddr>,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            ndjson_stdout: true,
            ndjson_file: None,
            ndjson_max_bytes: 50 * 1024 * 1024,
            ndjson_max_files: 5,
            metrics_addr: Some("127.0.0.1:9464".parse().expect("valid default socket addr")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EnrichmentConfig {
    /// Maximum number of cached PID/cgroup enrichment records.
    pub max_entries: usize,
    /// Cache entry TTL in seconds.
    pub ttl_secs: u64,
    /// Whether to inspect `/proc/<pid>` for cmdline and cgroup container metadata.
    pub enable_procfs: bool,
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            ttl_secs: 60,
            enable_procfs: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RuntimeConfig {
    /// Interval in milliseconds for polling per-CPU BPF maps and program runtime stats.
    pub poll_interval_ms: u64,
    /// Capacity of the bounded user-space event channel between RingBuf reader and consumers.
    pub event_channel_capacity: usize,
    /// Drop non-essential Linux capabilities after eBPF programs are loaded and attached.
    pub drop_caps: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            poll_interval_ms: 1000,
            event_channel_capacity: 8192,
            drop_caps: true,
        }
    }
}

impl AppConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.probes.process || self.probes.tcp || self.probes.io,
            "at least one probe subsystem (process, tcp, io) must be enabled"
        );
        anyhow::ensure!(
            self.runtime.poll_interval_ms >= 50,
            "runtime.poll_interval_ms must be at least 50 ms"
        );
        anyhow::ensure!(
            self.runtime.event_channel_capacity >= 64,
            "runtime.event_channel_capacity must be at least 64"
        );
        anyhow::ensure!(
            self.enrichment.max_entries >= 64,
            "enrichment.max_entries must be at least 64"
        );
        Ok(())
    }

    pub fn to_bpf_filter(&self, self_pid: u32) -> FilterConfig {
        let mut feature_flags = 0u32;
        if self.probes.process {
            feature_flags |= FEATURE_PROCESS;
        }
        if self.probes.tcp {
            feature_flags |= FEATURE_TCP;
        }
        if self.probes.io {
            feature_flags |= FEATURE_IO;
        }

        let (filter_uid_enabled, target_uid) = match self.filters.uid {
            Some(uid) => (1, uid),
            None => (0, 0),
        };

        FilterConfig {
            target_cgroup_id: self.filters.cgroup_id.unwrap_or(0),
            slow_io_threshold_ns: self.filters.slow_io_threshold_ms.saturating_mul(1_000_000),
            target_pid: self.filters.pid.unwrap_or(0),
            target_uid,
            filter_uid_enabled,
            exclude_pid: self_pid,
            feature_flags,
            _pad: 0,
        }
    }

    pub fn sample_toml() -> &'static str {
        r#"# kernpulse production configuration
# Send SIGHUP to reload [filters] and [probes] flags in-kernel without detaching probes.

[probes]
process = true
tcp = true
io = true

[filters]
# pid = 1234
# uid = 1000
# cgroup_id = 4096
slow_io_threshold_ms = 10

[outputs]
ndjson_stdout = true
# ndjson_file = "/var/log/kernpulse/events.ndjson"
ndjson_max_bytes = 52428800
ndjson_max_files = 5
metrics_addr = "127.0.0.1:9464"

[enrichment]
max_entries = 4096
ttl_secs = 60
enable_procfs = true

[runtime]
poll_interval_ms = 1000
event_channel_capacity = 8192
drop_caps = true
"#
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_toml_parses_and_validates() {
        let cfg: AppConfig = toml::from_str(AppConfig::sample_toml()).expect("valid sample toml");
        cfg.validate().expect("valid config");
        assert!(cfg.probes.process);
        assert!(cfg.probes.tcp);
        assert!(cfg.probes.io);
        assert_eq!(cfg.filters.slow_io_threshold_ms, 10);
    }

    #[test]
    fn converts_to_bpf_filter_correctly() {
        let mut cfg = AppConfig::default();
        cfg.probes.tcp = false;
        cfg.filters.pid = Some(4242);
        cfg.filters.uid = Some(0);
        cfg.filters.cgroup_id = Some(999);
        cfg.filters.slow_io_threshold_ms = 25;

        let bpf = cfg.to_bpf_filter(777);
        assert_eq!(bpf.feature_flags, FEATURE_PROCESS | FEATURE_IO);
        assert_eq!(bpf.target_pid, 4242);
        assert_eq!(bpf.filter_uid_enabled, 1);
        assert_eq!(bpf.target_uid, 0);
        assert_eq!(bpf.target_cgroup_id, 999);
        assert_eq!(bpf.exclude_pid, 777);
        assert_eq!(bpf.slow_io_threshold_ns, 25_000_000);
    }

    #[test]
    fn rejects_all_probes_disabled() {
        let mut cfg = AppConfig::default();
        cfg.probes.process = false;
        cfg.probes.tcp = false;
        cfg.probes.io = false;
        assert!(cfg.validate().is_err());
    }
}
