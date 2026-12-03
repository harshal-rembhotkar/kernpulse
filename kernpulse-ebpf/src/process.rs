use aya_ebpf::{helpers::bpf_ktime_get_ns, macros::tracepoint, programs::TracePointContext};
use kernpulse_common::{
    EventKind, ProcMeta, ProcessExecEvent, ProcessExitEvent, StatIndex, FEATURE_PROCESS,
};

use crate::{
    filter::{build_header, should_capture},
    maps::{bump_stat, EVENTS, PROC_START},
};

/// Offsets in `tracepoint/sched/sched_process_fork` (verified against kernel BTF):
/// - `0..8`: `struct trace_entry`
/// - `8..12`: `u32 __data_loc_parent_comm`
/// - `12..16`: `pid_t parent_pid` (`i32`)
/// - `16..20`: `u32 __data_loc_child_comm`
/// - `20..24`: `pid_t child_pid` (`i32`)
const FORK_PARENT_PID_OFFSET: usize = 12;
const FORK_CHILD_PID_OFFSET: usize = 20;

/// Offset of `error_code` argument in `tracepoint/syscalls/sys_enter_exit_group`:
/// - `0..8`: `struct trace_entry`
/// - `8..16`: `__syscall_nr` (`i32` + 4-byte alignment padding)
/// - `16..24`: `error_code` (`long` / `i64`)
const EXIT_GROUP_CODE_OFFSET: usize = 16;

#[tracepoint(category = "sched", name = "sched_process_fork")]
pub fn trace_sched_process_fork(ctx: TracePointContext) -> u32 {
    match try_sched_process_fork(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_sched_process_fork(ctx: &TracePointContext) -> Result<(), i64> {
    let parent_pid: i32 = unsafe { ctx.read_at(FORK_PARENT_PID_OFFSET)? };
    let child_pid: i32 = unsafe { ctx.read_at(FORK_CHILD_PID_OFFSET)? };
    if child_pid <= 0 {
        return Ok(());
    }

    let meta = ProcMeta {
        start_ns: unsafe { bpf_ktime_get_ns() },
        ppid: if parent_pid > 0 { parent_pid as u32 } else { 0 },
        exit_code: 0,
    };
    let _ = PROC_START.insert(&(child_pid as u32), &meta, 0);
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn trace_sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_sched_process_exec(_ctx: &TracePointContext) -> Result<(), i64> {
    let (header, _) = build_header(EventKind::ProcessExec);
    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_PROCESS) {
        return Ok(());
    }

    let ppid = unsafe { PROC_START.get(&header.pid).map(|m| m.ppid).unwrap_or(0) };

    let meta = ProcMeta {
        start_ns: header.timestamp_ns,
        ppid,
        exit_code: 0,
    };
    let _ = PROC_START.insert(&header.pid, &meta, 0);

    bump_stat(StatIndex::ProcExecs);

    if let Some(mut entry) = EVENTS.reserve::<ProcessExecEvent>(0) {
        entry.write(ProcessExecEvent {
            header,
            ppid,
            _pad: 0,
        });
        entry.submit(0);
        bump_stat(StatIndex::EventsEmitted);
    } else {
        bump_stat(StatIndex::EventsDropped);
    }

    Ok(())
}

#[tracepoint(category = "syscalls", name = "sys_enter_exit_group")]
pub fn trace_sys_enter_exit_group(ctx: TracePointContext) -> u32 {
    match try_sys_enter_exit_group(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_sys_enter_exit_group(ctx: &TracePointContext) -> Result<(), i64> {
    let (header, _) = build_header(EventKind::ProcessExit);
    let code: i64 = unsafe { ctx.read_at(EXIT_GROUP_CODE_OFFSET)? };
    if let Some(meta_ptr) = PROC_START.get_ptr_mut(&header.pid) {
        unsafe {
            (*meta_ptr).exit_code = code as i32;
        }
    }
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn trace_sched_process_exit(ctx: TracePointContext) -> u32 {
    match try_sched_process_exit(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_sched_process_exit(_ctx: &TracePointContext) -> Result<(), i64> {
    let (header, _) = build_header(EventKind::ProcessExit);

    // Only emit process exit when the thread group leader exits (avoid per-thread noise).
    if header.pid != header.tid {
        return Ok(());
    }

    let tracked = unsafe { PROC_START.get(&header.pid).copied() };
    let _ = PROC_START.remove(&header.pid);

    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_PROCESS) {
        return Ok(());
    }

    let (duration_ns, ppid, exit_code) = match tracked {
        Some(meta) => (
            header.timestamp_ns.saturating_sub(meta.start_ns),
            meta.ppid,
            meta.exit_code,
        ),
        None => (0, 0, 0),
    };

    bump_stat(StatIndex::ProcExits);

    if let Some(mut entry) = EVENTS.reserve::<ProcessExitEvent>(0) {
        entry.write(ProcessExitEvent {
            header,
            duration_ns,
            ppid,
            exit_code,
        });
        entry.submit(0);
        bump_stat(StatIndex::EventsEmitted);
    } else {
        bump_stat(StatIndex::EventsDropped);
    }

    Ok(())
}
