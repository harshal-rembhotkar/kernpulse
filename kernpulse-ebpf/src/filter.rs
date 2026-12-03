use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
    bpf_get_current_uid_gid, bpf_ktime_get_ns,
};
use kernpulse_common::{EventHeader, EventKind, FilterConfig, StatIndex};

use crate::maps::{bump_stat, FILTER_CONFIG};

#[inline(always)]
pub fn current_filter() -> Option<&'static FilterConfig> {
    FILTER_CONFIG.get(0)
}

/// Evaluates runtime kernel-side filters (feature bitmask, self-exclusion, PID, UID, cgroup v2).
/// Returns `true` if the event should be captured.
#[inline(always)]
pub fn should_capture(pid: u32, uid: u32, cgroup_id: u64, feature_bit: u32) -> bool {
    let Some(cfg) = current_filter() else {
        return true;
    };

    if (cfg.feature_flags & feature_bit) == 0 {
        return false;
    }

    if cfg.exclude_pid != 0 && pid == cfg.exclude_pid {
        bump_stat(StatIndex::EventsFiltered);
        return false;
    }

    if cfg.target_pid != 0 && pid != cfg.target_pid {
        bump_stat(StatIndex::EventsFiltered);
        return false;
    }

    if cfg.filter_uid_enabled != 0 && uid != cfg.target_uid {
        bump_stat(StatIndex::EventsFiltered);
        return false;
    }

    if cfg.target_cgroup_id != 0 && cgroup_id != cfg.target_cgroup_id {
        bump_stat(StatIndex::EventsFiltered);
        return false;
    }

    true
}

/// Builds a populated [`EventHeader`] using portable BPF helpers (CO-RE independent).
#[inline(always)]
pub fn build_header(kind: EventKind) -> (EventHeader, u64) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;

    let uid_gid = bpf_get_current_uid_gid();
    let uid = uid_gid as u32;
    let gid = (uid_gid >> 32) as u32;

    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    let header = EventHeader {
        timestamp_ns,
        cgroup_id,
        pid,
        tid,
        uid,
        gid,
        kind: kind as u32,
        _pad: 0,
        comm,
    };

    (header, pid_tgid)
}
