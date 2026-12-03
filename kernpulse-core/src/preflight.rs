use std::path::Path;

use caps::{CapSet, Capability};
use serde::Serialize;

/// Status of an individual host preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreflightReport {
    pub kernel_release: String,
    pub checks: Vec<CheckItem>,
}

impl PreflightReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn format_table(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "kernpulse preflight check (kernel: {})\n",
            self.kernel_release
        ));
        out.push_str("------------------------------------------------------------\n");
        for item in &self.checks {
            let badge = match item.status {
                CheckStatus::Pass => "[PASS]",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Fail => "[FAIL]",
            };
            out.push_str(&format!("{badge} {:<22} {}\n", item.name, item.detail));
            if let Some(fix) = &item.remediation {
                out.push_str(&format!("       -> {fix}\n"));
            }
        }
        out
    }
}

/// Parses the `(major, minor, patch)` triple from a Linux release string like `"7.0.0-43-generic"`.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32, u32)> {
    let core = release.trim().split(['-', '+', ' ']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

/// Runs non-destructive host diagnostics to verify kernel, BTF, cgroup v2, and capability readiness.
pub fn run_preflight() -> PreflightReport {
    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let mut checks = Vec::new();

    // 1. Kernel version >= 5.8 (required for BPF_MAP_TYPE_RINGBUF).
    match parse_kernel_version(&kernel_release) {
        Some((major, minor, patch)) if (major, minor) >= (5, 8) => {
            let note = if (major, minor) < (5, 11) {
                format!("{major}.{minor}.{patch} (supported; RLIMIT_MEMLOCK bump required)")
            } else {
                format!("{major}.{minor}.{patch} (RingBuf + memcg BPF accounting supported)")
            };
            checks.push(CheckItem {
                name: "kernel_version",
                status: CheckStatus::Pass,
                detail: note,
                remediation: None,
            });
        }
        Some((major, minor, patch)) => {
            checks.push(CheckItem {
                name: "kernel_version",
                status: CheckStatus::Fail,
                detail: format!("{major}.{minor}.{patch} is below minimum 5.8.0"),
                remediation: Some("Upgrade to Linux kernel >= 5.8 for BPF RingBuf support.".into()),
            });
        }
        None => {
            checks.push(CheckItem {
                name: "kernel_version",
                status: CheckStatus::Warn,
                detail: format!("could not parse release '{kernel_release}'"),
                remediation: None,
            });
        }
    }

    // 2. Kernel BTF availability for CO-RE.
    let btf_path = Path::new("/sys/kernel/btf/vmlinux");
    if btf_path.exists() {
        match std::fs::metadata(btf_path) {
            Ok(meta) => checks.push(CheckItem {
                name: "kernel_btf",
                status: CheckStatus::Pass,
                detail: format!("/sys/kernel/btf/vmlinux readable ({} bytes)", meta.len()),
                remediation: None,
            }),
            Err(err) => checks.push(CheckItem {
                name: "kernel_btf",
                status: CheckStatus::Fail,
                detail: format!("cannot stat /sys/kernel/btf/vmlinux: {err}"),
                remediation: Some("Ensure kernel is built with CONFIG_DEBUG_INFO_BTF=y.".into()),
            }),
        }
    } else {
        checks.push(CheckItem {
            name: "kernel_btf",
            status: CheckStatus::Fail,
            detail: "/sys/kernel/btf/vmlinux not found".into(),
            remediation: Some("Enable CONFIG_DEBUG_INFO_BTF=y in your kernel config.".into()),
        });
    }

    // 3. Cgroup v2 unified hierarchy.
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        checks.push(CheckItem {
            name: "cgroup_v2",
            status: CheckStatus::Pass,
            detail: "unified cgroup v2 hierarchy mounted at /sys/fs/cgroup".into(),
            remediation: None,
        });
    } else {
        checks.push(CheckItem {
            name: "cgroup_v2",
            status: CheckStatus::Warn,
            detail: "cgroup v2 not detected at /sys/fs/cgroup".into(),
            remediation: Some(
                "Mount cgroup2 or boot with systemd.unified_cgroup_hierarchy=1 for full container attribution.".into(),
            ),
        });
    }

    // 4. Linux capabilities for eBPF loading & probe attachment.
    let has_sys_admin =
        caps::has_cap(None, CapSet::Effective, Capability::CAP_SYS_ADMIN).unwrap_or(false);
    let has_bpf = caps::has_cap(None, CapSet::Effective, Capability::CAP_BPF).unwrap_or(false);
    let has_perfmon =
        caps::has_cap(None, CapSet::Effective, Capability::CAP_PERFMON).unwrap_or(false);
    let has_dac_read =
        caps::has_cap(None, CapSet::Effective, Capability::CAP_DAC_READ_SEARCH).unwrap_or(false);

    if has_sys_admin || (has_bpf && has_perfmon) {
        let mode = if has_sys_admin {
            "CAP_SYS_ADMIN effective".to_string()
        } else {
            format!(
                "CAP_BPF + CAP_PERFMON effective (CAP_DAC_READ_SEARCH={})",
                if has_dac_read { "yes" } else { "no" }
            )
        };
        checks.push(CheckItem {
            name: "capabilities",
            status: CheckStatus::Pass,
            detail: mode,
            remediation: None,
        });
    } else {
        checks.push(CheckItem {
            name: "capabilities",
            status: CheckStatus::Fail,
            detail: format!(
                "missing eBPF privileges (CAP_BPF={has_bpf}, CAP_PERFMON={has_perfmon}, CAP_SYS_ADMIN={has_sys_admin})"
            ),
            remediation: Some(
                "Run with `sudo kernpulse run` or grant least-privilege caps: `sudo setcap cap_bpf,cap_perfmon,cap_dac_read_search+ep $(which kernpulse)`."
                    .into(),
            ),
        });
    }

    PreflightReport {
        kernel_release,
        checks,
    }
}

/// Raises `RLIMIT_MEMLOCK` to infinity for older Linux kernels (< 5.11) that still charge BPF maps
/// against locked memory limits. Safe best-effort call on newer kernels.
pub fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        tracing::debug!(
            errno = std::io::Error::last_os_error().raw_os_error(),
            "RLIMIT_MEMLOCK bump skipped (non-fatal on Linux >= 5.11)"
        );
    }
}

/// Drops elevated capabilities that are no longer needed once eBPF programs are loaded and attached.
/// Keeps `CAP_BPF` (for reading/updating BPF maps & `SIGHUP` filter reloads) and `CAP_DAC_READ_SEARCH`
/// (if present, for cross-UID `/proc/<pid>` enrichment).
pub fn drop_post_attach_caps() {
    let to_drop = [
        Capability::CAP_SYS_ADMIN,
        Capability::CAP_NET_ADMIN,
        Capability::CAP_SYS_RESOURCE,
        Capability::CAP_SYS_PTRACE,
        Capability::CAP_SETUID,
        Capability::CAP_SETGID,
    ];

    let mut dropped = 0usize;
    for cap in to_drop {
        if caps::has_cap(None, CapSet::Effective, cap).unwrap_or(false)
            && caps::drop(None, CapSet::Effective, cap).is_ok()
        {
            let _ = caps::drop(None, CapSet::Permitted, cap);
            dropped += 1;
        }
    }
    if dropped > 0 {
        tracing::info!(
            dropped_caps = dropped,
            "dropped non-essential Linux capabilities after probe attachment"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_various_kernel_releases() {
        assert_eq!(parse_kernel_version("7.0.0-43-generic"), Some((7, 0, 0)));
        assert_eq!(parse_kernel_version("6.12.5-arch1-1"), Some((6, 12, 5)));
        assert_eq!(parse_kernel_version("5.8.0"), Some((5, 8, 0)));
        assert_eq!(parse_kernel_version("5.15+custom"), Some((5, 15, 0)));
        assert_eq!(parse_kernel_version("invalid"), None);
    }

    #[test]
    fn preflight_runs_safely_unprivileged() {
        let report = run_preflight();
        assert!(!report.kernel_release.is_empty());
        assert_eq!(report.checks.len(), 4);
        assert!(report.format_table().contains("kernpulse preflight check"));
    }
}
