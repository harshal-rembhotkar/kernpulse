use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, PerCpuArray, RingBuf},
};
use kernpulse_common::{
    FilterConfig, IoStart, ProcMeta, TcpConnectStart, IO_HIST_TOTAL_SLOTS, STAT_COUNT,
};

/// 1 MiB shared multi-producer single-consumer ring buffer for discrete telemetry events.
#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Single-slot runtime filter configuration updated at startup and on `SIGHUP`.
#[map]
pub static FILTER_CONFIG: Array<FilterConfig> = Array::with_max_entries(1, 0);

/// Per-process lifecycle tracking (keyed by TGID/PID).
#[map]
pub static PROC_START: HashMap<u32, ProcMeta> = HashMap::with_max_entries(65_536, 0);

/// In-flight VFS I/O operations (keyed by `pid_tgid`).
#[map]
pub static IO_INFLIGHT: HashMap<u64, IoStart> = HashMap::with_max_entries(65_536, 0);

/// In-flight `tcp_v4_connect` calls (keyed by `pid_tgid`).
#[map]
pub static TCP_CONNECT_INFLIGHT: HashMap<u64, TcpConnectStart> =
    HashMap::with_max_entries(32_768, 0);

/// In-kernel log2 VFS I/O latency histogram buckets (per-CPU lock-free counters).
/// Slots `0..32` = read, `32..64` = write.
#[map]
pub static IO_HIST: PerCpuArray<u64> = PerCpuArray::with_max_entries(IO_HIST_TOTAL_SLOTS as u32, 0);

/// Per-CPU internal telemetry & self-observability counters indexed by `StatIndex`.
#[map]
pub static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT as u32, 0);

#[inline(always)]
pub fn bump_stat(idx: kernpulse_common::StatIndex) {
    if let Some(slot) = STATS.get_ptr_mut(idx as u32) {
        // SAFETY: PerCpuArray guarantees exclusive access for the current CPU.
        unsafe {
            *slot = (*slot).wrapping_add(1);
        }
    }
}

#[inline(always)]
pub fn bump_io_hist(slot_idx: u32) {
    if let Some(slot) = IO_HIST.get_ptr_mut(slot_idx) {
        // SAFETY: PerCpuArray guarantees exclusive access for the current CPU.
        unsafe {
            *slot = (*slot).wrapping_add(1);
        }
    }
}
