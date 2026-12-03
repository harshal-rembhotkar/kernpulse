#![no_std]

//! Shared `#![no_std]` ABI types exchanged between `kernpulse-ebpf` (kernel space)
//! and `kernpulse-core` (user space) via BPF maps and `RingBuf`.
//!
//! All structs are `#[repr(C)]`, naturally aligned, and free of uninitialized padding
//! hazards when initialized explicitly.

/// Maximum length of a Linux task `comm` name (`TASK_COMM_LEN`).
pub const TASK_COMM_LEN: usize = 16;

/// Number of log2 latency buckets per I/O direction (read / write).
/// Bucket `i` covers `[2^i, 2^(i+1))` microseconds (bucket 0 = `< 1 us`, bucket 31 = `>= 2^30 us`).
pub const IO_HIST_BUCKETS: usize = 32;

/// Total number of slots in the `IO_HIST` per-CPU array (`read` + `write`).
pub const IO_HIST_TOTAL_SLOTS: usize = IO_HIST_BUCKETS * 2;

/// Offset into `IO_HIST` for read operations.
pub const IO_HIST_READ_OFFSET: usize = 0;

/// Offset into `IO_HIST` for write operations.
pub const IO_HIST_WRITE_OFFSET: usize = IO_HIST_BUCKETS;

/// Bitmask flags in [`FilterConfig::feature_flags`].
pub const FEATURE_PROCESS: u32 = 1 << 0;
pub const FEATURE_TCP: u32 = 1 << 1;
pub const FEATURE_IO: u32 = 1 << 2;
pub const FEATURE_ALL: u32 = FEATURE_PROCESS | FEATURE_TCP | FEATURE_IO;

/// Discriminant stored in [`EventHeader::kind`].
#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EventKind {
    ProcessExec = 1,
    ProcessExit = 2,
    TcpConnect = 3,
    TcpStateChange = 4,
    TcpRetransmit = 5,
    SlowIo = 6,
}

impl EventKind {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::ProcessExec),
            2 => Some(Self::ProcessExit),
            3 => Some(Self::TcpConnect),
            4 => Some(Self::TcpStateChange),
            5 => Some(Self::TcpRetransmit),
            6 => Some(Self::SlowIo),
            _ => None,
        }
    }
}

/// Direction of a VFS I/O operation.
#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IoOp {
    Read = 0,
    Write = 1,
}

impl IoOp {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Read),
            1 => Some(Self::Write),
            _ => None,
        }
    }
}

/// Indices into the `STATS` per-CPU BPF array map.
#[repr(usize)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StatIndex {
    EventsEmitted = 0,
    EventsDropped = 1,
    EventsFiltered = 2,
    IoOpsRead = 3,
    IoOpsWrite = 4,
    TcpConnects = 5,
    TcpRetransmits = 6,
    TcpStateChanges = 7,
    ProcExecs = 8,
    ProcExits = 9,
}

/// Total number of slots in the `STATS` per-CPU array map.
pub const STAT_COUNT: usize = 10;

/// Common header prefixed to every event submitted over the `EVENTS` RingBuf.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct EventHeader {
    /// Monotonic kernel timestamp from `bpf_ktime_get_ns()`.
    pub timestamp_ns: u64,
    /// Cgroup v2 inode ID from `bpf_get_current_cgroup_id()`.
    pub cgroup_id: u64,
    /// Process ID (TGID in kernel terminology).
    pub pid: u32,
    /// Thread ID (PID in kernel terminology).
    pub tid: u32,
    /// Effective user ID.
    pub uid: u32,
    /// Effective group ID.
    pub gid: u32,
    /// Event discriminant matching [`EventKind`].
    pub kind: u32,
    /// Explicit alignment padding.
    pub _pad: u32,
    /// Task command name (`TASK_COMM_LEN`).
    pub comm: [u8; TASK_COMM_LEN],
}

impl EventHeader {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            cgroup_id: 0,
            pid: 0,
            tid: 0,
            uid: 0,
            gid: 0,
            kind: 0,
            _pad: 0,
            comm: [0u8; TASK_COMM_LEN],
        }
    }
}

/// Emitted on `sched_process_exec`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcessExecEvent {
    pub header: EventHeader,
    /// Parent process ID (populated from `sched_process_fork` map when tracked, else 0).
    pub ppid: u32,
    pub _pad: u32,
}

/// Emitted on `sched_process_exit`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcessExitEvent {
    pub header: EventHeader,
    /// Process lifetime in nanoseconds (0 if exec/fork was not observed).
    pub duration_ns: u64,
    /// Parent process ID if tracked.
    pub ppid: u32,
    /// Kernel exit code / status when available.
    pub exit_code: i32,
}

/// Emitted on `kretprobe/tcp_v4_connect`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpConnectEvent {
    pub header: EventHeader,
    /// Syscall/connect call duration in nanoseconds.
    pub latency_ns: u64,
    /// Kernel return value (0 or `-EINPROGRESS` on non-blocking success, negative errno on error).
    pub ret_code: i32,
    /// Address family (`AF_INET = 2`, `AF_INET6 = 10`).
    pub family: u16,
    /// Destination port (host byte order).
    pub dport: u16,
    /// Destination IPv4 address (network byte order, 0 if unavailable).
    pub daddr_v4: u32,
    pub _pad: u32,
}

/// Emitted on `tracepoint/sock/inet_sock_set_state`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpStateEvent {
    pub header: EventHeader,
    pub saddr_v4: u32,
    pub daddr_v4: u32,
    pub sport: u16,
    pub dport: u16,
    pub old_state: i32,
    pub new_state: i32,
    pub family: u16,
    pub protocol: u16,
    pub _pad: u32,
}

/// Emitted on `tracepoint/tcp/tcp_retransmit_skb`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpRetransmitEvent {
    pub header: EventHeader,
    pub saddr_v4: u32,
    pub daddr_v4: u32,
    pub sport: u16,
    pub dport: u16,
    pub family: u16,
    pub state: u16,
}

/// Emitted when a `vfs_read` or `vfs_write` exceeds [`FilterConfig::slow_io_threshold_ns`].
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SlowIoEvent {
    pub header: EventHeader,
    /// Operation duration in nanoseconds.
    pub latency_ns: u64,
    /// Bytes transferred (or negative errno if failed).
    pub bytes: i64,
    /// Operation kind matching [`IoOp`].
    pub op: u32,
    pub _pad: u32,
}

/// Runtime filter configuration stored at index 0 of `FILTER_CONFIG` BPF array map.
/// Updated at startup and hot-reloaded in-place on `SIGHUP`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FilterConfig {
    /// If non-zero, only capture events matching this cgroup v2 ID.
    pub target_cgroup_id: u64,
    /// Threshold in nanoseconds above which VFS I/O emits a `SlowIoEvent` (0 disables slow-IO events).
    pub slow_io_threshold_ns: u64,
    /// If non-zero, only capture events for this PID (TGID).
    pub target_pid: u32,
    /// If `filter_uid_enabled != 0`, only capture events for this UID.
    pub target_uid: u32,
    /// Non-zero enables UID filtering (needed because UID 0 is valid root).
    pub filter_uid_enabled: u32,
    /// PID to always exclude (populated with the agent's own PID to prevent feedback loops).
    pub exclude_pid: u32,
    /// Bitmask of enabled subsystems (`FEATURE_PROCESS | FEATURE_TCP | FEATURE_IO`).
    pub feature_flags: u32,
    /// Explicit alignment padding.
    pub _pad: u32,
}

impl FilterConfig {
    pub const fn default_with_exclude(exclude_pid: u32) -> Self {
        Self {
            target_cgroup_id: 0,
            slow_io_threshold_ns: 10_000_000, // 10 ms default slow-I/O anomaly threshold
            target_pid: 0,
            target_uid: 0,
            filter_uid_enabled: 0,
            exclude_pid,
            feature_flags: FEATURE_ALL,
            _pad: 0,
        }
    }
}

/// Per-process tracking metadata stored in the `PROC_START` kernel BPF hash map.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ProcMeta {
    pub start_ns: u64,
    pub ppid: u32,
    pub exit_code: i32,
}

/// In-flight VFS I/O tracking metadata stored in `IO_INFLIGHT` keyed by `pid_tgid`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct IoStart {
    pub start_ns: u64,
    pub op: u32,
    pub _pad: u32,
}

/// In-flight TCP connect tracking metadata stored in `TCP_CONNECT_INFLIGHT` keyed by `pid_tgid`.
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TcpConnectStart {
    pub start_ns: u64,
    pub daddr_v4: u32,
    pub dport: u16,
    pub family: u16,
}

/// Maps a latency in nanoseconds into a log2 microsecond bucket in `0..IO_HIST_BUCKETS`.
///
/// - `0` => `< 1 us`
/// - `k` (`1..31`) => `[2^(k-1), 2^k)` microseconds
/// - `31` => `>= 2^30` microseconds (~1073 s)
#[inline(always)]
pub const fn latency_ns_to_bucket(latency_ns: u64) -> usize {
    let us = latency_ns / 1_000;
    if us == 0 {
        return 0;
    }
    let idx = (64 - us.leading_zeros()) as usize;
    if idx >= IO_HIST_BUCKETS {
        IO_HIST_BUCKETS - 1
    } else {
        idx
    }
}

#[cfg(feature = "user")]
mod aya_pod_impls {
    use super::*;

    unsafe impl aya::Pod for EventHeader {}
    unsafe impl aya::Pod for ProcessExecEvent {}
    unsafe impl aya::Pod for ProcessExitEvent {}
    unsafe impl aya::Pod for TcpConnectEvent {}
    unsafe impl aya::Pod for TcpStateEvent {}
    unsafe impl aya::Pod for TcpRetransmitEvent {}
    unsafe impl aya::Pod for SlowIoEvent {}
    unsafe impl aya::Pod for FilterConfig {}
    unsafe impl aya::Pod for ProcMeta {}
    unsafe impl aya::Pod for IoStart {}
    unsafe impl aya::Pod for TcpConnectStart {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn abi_struct_sizes_and_alignment() {
        assert_eq!(align_of::<EventHeader>(), 8);
        assert_eq!(size_of::<EventHeader>(), 56);

        assert_eq!(align_of::<ProcessExecEvent>(), 8);
        assert_eq!(size_of::<ProcessExecEvent>(), 64);

        assert_eq!(align_of::<ProcessExitEvent>(), 8);
        assert_eq!(size_of::<ProcessExitEvent>(), 72);

        assert_eq!(align_of::<TcpConnectEvent>(), 8);
        assert_eq!(size_of::<TcpConnectEvent>(), 80);

        assert_eq!(align_of::<TcpStateEvent>(), 8);
        assert_eq!(size_of::<TcpStateEvent>(), 84 + 4);

        assert_eq!(align_of::<TcpRetransmitEvent>(), 8);
        assert_eq!(size_of::<TcpRetransmitEvent>(), 72);

        assert_eq!(align_of::<SlowIoEvent>(), 8);
        assert_eq!(size_of::<SlowIoEvent>(), 80);

        assert_eq!(align_of::<FilterConfig>(), 8);
        assert_eq!(size_of::<FilterConfig>(), 40);

        // Verify all structs remain comfortably below the 512-byte eBPF stack limit.
        assert!(size_of::<TcpStateEvent>() <= 128);
    }

    #[test]
    fn latency_bucket_boundaries() {
        assert_eq!(latency_ns_to_bucket(0), 0);
        assert_eq!(latency_ns_to_bucket(999), 0);
        assert_eq!(latency_ns_to_bucket(1_000), 1); // 1 us
        assert_eq!(latency_ns_to_bucket(2_000), 2); // 2 us
        assert_eq!(latency_ns_to_bucket(3_999), 2); // 3 us
        assert_eq!(latency_ns_to_bucket(4_000), 3); // 4 us
        assert_eq!(latency_ns_to_bucket(1_000_000), 10); // 1 ms = 1000 us -> 2^9..2^10 => bucket 10
        assert_eq!(latency_ns_to_bucket(u64::MAX), IO_HIST_BUCKETS - 1);
    }

    #[test]
    fn event_kind_roundtrip() {
        for (raw, expected) in [
            (1, Some(EventKind::ProcessExec)),
            (2, Some(EventKind::ProcessExit)),
            (3, Some(EventKind::TcpConnect)),
            (4, Some(EventKind::TcpStateChange)),
            (5, Some(EventKind::TcpRetransmit)),
            (6, Some(EventKind::SlowIo)),
            (0, None),
            (99, None),
        ] {
            assert_eq!(EventKind::from_u32(raw), expected);
        }
    }
}
