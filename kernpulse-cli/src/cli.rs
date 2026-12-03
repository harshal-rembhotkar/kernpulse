use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use kernpulse_core::config::AppConfig;

/// Production-grade Linux kernel observability agent powered by Rust and eBPF (Aya).
#[derive(Debug, Parser)]
#[command(name = "kernpulse", version, about, long_about = None)]
pub struct Cli {
    /// Operational log verbosity for stderr (e.g. error, warn, info, debug, trace).
    #[arg(long, global = true, env = "KERNPULSE_LOG", default_value = "info")]
    pub log_level: String,

    /// Format internal operational logs on stderr as JSON (recommended for Kubernetes/Docker).
    #[arg(long, global = true, default_value_t = false)]
    pub json_logs: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the eBPF observability agent (daemon, NDJSON stream, Prometheus, or live TUI).
    Run(Box<RunArgs>),

    /// Verify host kernel version, BTF availability, cgroup v2, and Linux capabilities.
    Check {
        /// Output the preflight report as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Configuration helpers.
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print or write a documented starter TOML configuration file.
    Init {
        /// Optional file path to write instead of printing to stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to a TOML configuration file (reloaded on SIGHUP to update kernel filters live).
    #[arg(short, long, env = "KERNPULSE_CONFIG")]
    pub config: Option<PathBuf>,

    /// Launch interactive live Ratatui terminal dashboard (disables stdout NDJSON).
    #[arg(long, default_value_t = false)]
    pub tui: bool,

    /// Emit structured NDJSON events to stdout.
    #[arg(long, conflicts_with = "no_ndjson")]
    pub ndjson: bool,

    /// Disable structured NDJSON events on stdout.
    #[arg(long, conflicts_with = "ndjson")]
    pub no_ndjson: bool,

    /// Write structured NDJSON events to a rotating log file.
    #[arg(long)]
    pub ndjson_file: Option<PathBuf>,

    /// Listen address for the Prometheus `/metrics` and `/healthz` HTTP server.
    #[arg(long, env = "KERNPULSE_METRICS_ADDR", conflicts_with = "no_metrics")]
    pub metrics_addr: Option<SocketAddr>,

    /// Disable the Prometheus HTTP metrics server.
    #[arg(long, default_value_t = false)]
    pub no_metrics: bool,

    /// In-kernel filter: capture only events from this PID (TGID).
    #[arg(long)]
    pub pid: Option<u32>,

    /// In-kernel filter: capture only events from this UID.
    #[arg(long)]
    pub uid: Option<u32>,

    /// In-kernel filter: capture only events from this cgroup v2 inode ID.
    #[arg(long)]
    pub cgroup_id: Option<u64>,

    /// Threshold in milliseconds above which VFS I/O emits a discrete SlowIo RingBuf event (0 = off).
    #[arg(long)]
    pub slow_io_ms: Option<u64>,

    /// Disable process lifecycle probes (sched_process_fork/exec/exit).
    #[arg(long, default_value_t = false)]
    pub disable_process: bool,

    /// Disable TCP health probes (tcp_v4_connect, tcp_retransmit_skb, inet_sock_set_state).
    #[arg(long, default_value_t = false)]
    pub disable_tcp: bool,

    /// Disable VFS I/O latency histogram probes (vfs_read, vfs_write).
    #[arg(long, default_value_t = false)]
    pub disable_io: bool,

    /// Interval in milliseconds for polling per-CPU BPF maps and program stats.
    #[arg(long)]
    pub poll_interval_ms: Option<u64>,

    /// Keep all initial Linux capabilities after eBPF probe attachment.
    #[arg(long, default_value_t = false)]
    pub no_drop_caps: bool,
}

impl RunArgs {
    /// Applies explicit CLI overrides on top of a loaded (or default) [`AppConfig`].
    pub fn apply_overrides(&self, cfg: &mut AppConfig) {
        if self.disable_process {
            cfg.probes.process = false;
        }
        if self.disable_tcp {
            cfg.probes.tcp = false;
        }
        if self.disable_io {
            cfg.probes.io = false;
        }

        if let Some(pid) = self.pid {
            cfg.filters.pid = Some(pid);
        }
        if let Some(uid) = self.uid {
            cfg.filters.uid = Some(uid);
        }
        if let Some(cgroup_id) = self.cgroup_id {
            cfg.filters.cgroup_id = Some(cgroup_id);
        }
        if let Some(slow_ms) = self.slow_io_ms {
            cfg.filters.slow_io_threshold_ms = slow_ms;
        }

        if self.tui {
            cfg.outputs.ndjson_stdout = false;
        } else if self.ndjson {
            cfg.outputs.ndjson_stdout = true;
        } else if self.no_ndjson {
            cfg.outputs.ndjson_stdout = false;
        }

        if let Some(path) = &self.ndjson_file {
            cfg.outputs.ndjson_file = Some(path.clone());
        }
        if self.no_metrics {
            cfg.outputs.metrics_addr = None;
        } else if let Some(addr) = self.metrics_addr {
            cfg.outputs.metrics_addr = Some(addr);
        }

        if let Some(interval) = self.poll_interval_ms {
            cfg.runtime.poll_interval_ms = interval;
        }
        if self.no_drop_caps {
            cfg.runtime.drop_caps = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_overrides_apply_cleanly() {
        let cli = Cli::try_parse_from([
            "kernpulse",
            "run",
            "--tui",
            "--pid",
            "555",
            "--slow-io-ms",
            "50",
            "--disable-tcp",
            "--no-metrics",
        ])
        .expect("parse cli");

        let Commands::Run(args) = cli.command else {
            panic!("expected Run subcommand");
        };
        let mut cfg = AppConfig::default();
        args.apply_overrides(&mut cfg);

        assert!(!cfg.outputs.ndjson_stdout);
        assert!(cfg.outputs.metrics_addr.is_none());
        assert_eq!(cfg.filters.pid, Some(555));
        assert_eq!(cfg.filters.slow_io_threshold_ms, 50);
        assert!(!cfg.probes.tcp);
        assert!(cfg.probes.process);
        assert!(cfg.probes.io);
    }
}
