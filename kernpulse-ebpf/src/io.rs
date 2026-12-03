use aya_ebpf::{
    macros::{kprobe, kretprobe},
    programs::{ProbeContext, RetProbeContext},
};
use kernpulse_common::{
    latency_ns_to_bucket, EventKind, IoOp, IoStart, SlowIoEvent, StatIndex, FEATURE_IO,
    IO_HIST_READ_OFFSET, IO_HIST_WRITE_OFFSET,
};

use crate::{
    filter::{build_header, current_filter, should_capture},
    maps::{bump_io_hist, bump_stat, EVENTS, IO_INFLIGHT},
};

#[kprobe]
pub fn kprobe_vfs_read(ctx: ProbeContext) -> u32 {
    let _ = record_io_start(&ctx, IoOp::Read);
    0
}

#[kretprobe]
pub fn kretprobe_vfs_read(ctx: RetProbeContext) -> u32 {
    let _ = record_io_end(&ctx, IoOp::Read);
    0
}

#[kprobe]
pub fn kprobe_vfs_write(ctx: ProbeContext) -> u32 {
    let _ = record_io_start(&ctx, IoOp::Write);
    0
}

#[kretprobe]
pub fn kretprobe_vfs_write(ctx: RetProbeContext) -> u32 {
    let _ = record_io_end(&ctx, IoOp::Write);
    0
}

#[inline(always)]
fn record_io_start(_ctx: &ProbeContext, op: IoOp) -> Result<(), i64> {
    let (header, pid_tgid) = build_header(EventKind::SlowIo);
    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_IO) {
        return Ok(());
    }

    let start = IoStart {
        start_ns: header.timestamp_ns,
        op: op as u32,
        _pad: 0,
    };
    let _ = IO_INFLIGHT.insert(&pid_tgid, &start, 0);
    Ok(())
}

#[inline(always)]
fn record_io_end(ctx: &RetProbeContext, expected_op: IoOp) -> Result<(), i64> {
    let (header, pid_tgid) = build_header(EventKind::SlowIo);
    let Some(start) = (unsafe { IO_INFLIGHT.get(&pid_tgid).copied() }) else {
        return Ok(());
    };
    let _ = IO_INFLIGHT.remove(&pid_tgid);

    if start.op != expected_op as u32 {
        return Ok(());
    }

    let latency_ns = header.timestamp_ns.saturating_sub(start.start_ns);
    let bucket = latency_ns_to_bucket(latency_ns);

    match expected_op {
        IoOp::Read => {
            bump_io_hist((IO_HIST_READ_OFFSET + bucket) as u32);
            bump_stat(StatIndex::IoOpsRead);
        }
        IoOp::Write => {
            bump_io_hist((IO_HIST_WRITE_OFFSET + bucket) as u32);
            bump_stat(StatIndex::IoOpsWrite);
        }
    }

    // Only emit a discrete RingBuf event when latency exceeds the slow-I/O anomaly threshold.
    let threshold_ns = current_filter()
        .map(|c| c.slow_io_threshold_ns)
        .unwrap_or(10_000_000);

    if threshold_ns > 0 && latency_ns >= threshold_ns {
        let bytes: i64 = ctx.ret();
        if let Some(mut entry) = EVENTS.reserve::<SlowIoEvent>(0) {
            entry.write(SlowIoEvent {
                header,
                latency_ns,
                bytes,
                op: expected_op as u32,
                _pad: 0,
            });
            entry.submit(0);
            bump_stat(StatIndex::EventsEmitted);
        } else {
            bump_stat(StatIndex::EventsDropped);
        }
    }

    Ok(())
}
