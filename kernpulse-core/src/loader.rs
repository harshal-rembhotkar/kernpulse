use std::os::fd::OwnedFd;

use anyhow::{Context, Result, anyhow};
use aya::Ebpf;
use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::{KProbe, TracePoint};
use aya::sys::{Stats, enable_stats};
use kernpulse_common::{
    FilterConfig, IO_HIST_BUCKETS, IO_HIST_READ_OFFSET, IO_HIST_TOTAL_SLOTS, IO_HIST_WRITE_OFFSET,
    STAT_COUNT, StatIndex,
};

use crate::EBPF_BYTECODE;
use crate::config::AppConfig;
use crate::histogram::IoHistogramSnapshot;
use crate::preflight::{bump_memlock_rlimit, drop_post_attach_caps};

/// Cumulative kernel-side counters read from the `STATS` per-CPU BPF array.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelStats {
    pub events_emitted: u64,
    pub events_dropped: u64,
    pub events_filtered: u64,
    pub io_ops_read: u64,
    pub io_ops_write: u64,
    pub tcp_connects: u64,
    pub tcp_retransmits: u64,
    pub tcp_state_changes: u64,
    pub proc_execs: u64,
    pub proc_exits: u64,
}

/// Per-program execution statistics queried from kernel `BPF_OBJ_GET_INFO_BY_FD`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramRuntimeStat {
    pub name: String,
    pub run_time_ns: u64,
    pub run_count: u64,
}

/// Manages the loaded eBPF object, attached kernel probes, runtime filter updates,
/// BPF stats file descriptor, and per-CPU map reads.
///
/// Dropping `KernpulseLoader` cleanly detaches all probes via Aya's RAII link handles.
pub struct KernpulseLoader {
    ebpf: Ebpf,
    attached_programs: Vec<String>,
    _stats_fd: Option<OwnedFd>,
}

impl KernpulseLoader {
    /// Loads the embedded eBPF bytecode, writes initial kernel filter configuration,
    /// attaches enabled probes, enables BPF runtime stats, and optionally drops non-essential caps.
    pub fn load_and_attach(config: &AppConfig) -> Result<Self> {
        config.validate()?;
        bump_memlock_rlimit();

        let mut ebpf =
            Ebpf::load(EBPF_BYTECODE).context("failed to load embedded kernpulse eBPF bytecode")?;

        if let Err(err) = aya_log::EbpfLogger::init(&mut ebpf) {
            tracing::debug!(error = %err, "aya-log initialization skipped");
        }

        let stats_fd = match enable_stats(Stats::RunTime) {
            Ok(fd) => {
                tracing::debug!("enabled kernel BPF_STATS_RUN_TIME accounting");
                Some(fd)
            }
            Err(err) => {
                tracing::debug!(error = %err, "BPF_STATS_RUN_TIME unavailable (non-fatal)");
                None
            }
        };

        let mut loader = Self {
            ebpf,
            attached_programs: Vec::new(),
            _stats_fd: stats_fd,
        };

        // Write initial in-kernel filter map before attaching probes so no unfiltered burst occurs.
        let initial_filter = config.to_bpf_filter(std::process::id());
        loader.update_filter(initial_filter)?;

        if config.probes.process {
            loader.attach_tracepoint("trace_sched_process_fork", "sched", "sched_process_fork")?;
            loader.attach_tracepoint("trace_sched_process_exec", "sched", "sched_process_exec")?;
            loader.attach_tracepoint(
                "trace_sys_enter_exit_group",
                "syscalls",
                "sys_enter_exit_group",
            )?;
            loader.attach_tracepoint("trace_sched_process_exit", "sched", "sched_process_exit")?;
        }

        if config.probes.tcp {
            loader.attach_kprobe("kprobe_tcp_v4_connect", "tcp_v4_connect")?;
            loader.attach_kprobe("kretprobe_tcp_v4_connect", "tcp_v4_connect")?;
            loader.attach_tracepoint("trace_tcp_retransmit_skb", "tcp", "tcp_retransmit_skb")?;
            loader.attach_tracepoint("trace_inet_sock_set_state", "sock", "inet_sock_set_state")?;
        }

        if config.probes.io {
            loader.attach_kprobe("kprobe_vfs_read", "vfs_read")?;
            loader.attach_kprobe("kretprobe_vfs_read", "vfs_read")?;
            loader.attach_kprobe("kprobe_vfs_write", "vfs_write")?;
            loader.attach_kprobe("kretprobe_vfs_write", "vfs_write")?;
        }

        if config.runtime.drop_caps {
            drop_post_attach_caps();
        }

        tracing::info!(
            attached = ?loader.attached_programs,
            "kernpulse eBPF programs loaded and attached"
        );

        Ok(loader)
    }

    fn attach_tracepoint(&mut self, prog_name: &str, category: &str, name: &str) -> Result<()> {
        let Some(prog) = self.ebpf.program_mut(prog_name) else {
            return Err(anyhow!(
                "eBPF tracepoint program '{prog_name}' not found in ELF"
            ));
        };
        let tp: &mut TracePoint = prog
            .try_into()
            .with_context(|| format!("program '{prog_name}' is not a TracePoint"))?;
        tp.load()
            .with_context(|| format!("BPF verifier rejected tracepoint '{prog_name}'"))?;
        tp.attach(category, name)
            .with_context(|| format!("failed to attach tracepoint {category}/{name}"))?;
        self.attached_programs.push(prog_name.to_string());
        Ok(())
    }

    fn attach_kprobe(&mut self, prog_name: &str, kernel_fn: &str) -> Result<()> {
        let Some(prog) = self.ebpf.program_mut(prog_name) else {
            return Err(anyhow!(
                "eBPF kprobe program '{prog_name}' not found in ELF"
            ));
        };
        let kp: &mut KProbe = prog
            .try_into()
            .with_context(|| format!("program '{prog_name}' is not a KProbe/KRetProbe"))?;
        kp.load()
            .with_context(|| format!("BPF verifier rejected kprobe '{prog_name}'"))?;
        kp.attach(kernel_fn, 0)
            .with_context(|| format!("failed to attach kprobe to '{kernel_fn}'"))?;
        self.attached_programs.push(prog_name.to_string());
        Ok(())
    }

    /// Hot-reloads kernel filter configuration in-place without detaching any probe.
    pub fn update_filter(&mut self, filter: FilterConfig) -> Result<()> {
        let map = self
            .ebpf
            .map_mut("FILTER_CONFIG")
            .ok_or_else(|| anyhow!("FILTER_CONFIG map not found in eBPF object"))?;
        let mut array: Array<_, FilterConfig> = Array::try_from(map)?;
        array
            .set(0, &filter, 0)
            .context("failed to update FILTER_CONFIG[0] BPF map")?;
        Ok(())
    }

    /// Takes ownership of the `EVENTS` RingBuf map for the `AsyncFd` consumer task.
    pub fn take_ringbuf(&mut self) -> Result<RingBuf<MapData>> {
        let map = self
            .ebpf
            .take_map("EVENTS")
            .ok_or_else(|| anyhow!("EVENTS RingBuf map already taken or missing"))?;
        RingBuf::try_from(map).context("failed to convert EVENTS map into RingBuf")
    }

    /// Reads and sums per-CPU kernel counters from the `STATS` BPF map.
    pub fn read_kernel_stats(&self) -> Result<KernelStats> {
        let map = self
            .ebpf
            .map("STATS")
            .ok_or_else(|| anyhow!("STATS map not found"))?;
        let array: PerCpuArray<_, u64> = PerCpuArray::try_from(map)?;

        let mut sums = [0u64; STAT_COUNT];
        for (idx, slot) in sums.iter_mut().enumerate() {
            if let Ok(vals) = array.get(&(idx as u32), 0) {
                *slot = vals.iter().copied().sum();
            }
        }

        Ok(KernelStats {
            events_emitted: sums[StatIndex::EventsEmitted as usize],
            events_dropped: sums[StatIndex::EventsDropped as usize],
            events_filtered: sums[StatIndex::EventsFiltered as usize],
            io_ops_read: sums[StatIndex::IoOpsRead as usize],
            io_ops_write: sums[StatIndex::IoOpsWrite as usize],
            tcp_connects: sums[StatIndex::TcpConnects as usize],
            tcp_retransmits: sums[StatIndex::TcpRetransmits as usize],
            tcp_state_changes: sums[StatIndex::TcpStateChanges as usize],
            proc_execs: sums[StatIndex::ProcExecs as usize],
            proc_exits: sums[StatIndex::ProcExits as usize],
        })
    }

    /// Reads and sums all CPUs' log2 latency buckets from the `IO_HIST` per-CPU map.
    pub fn read_io_histogram(&self) -> Result<IoHistogramSnapshot> {
        let map = self
            .ebpf
            .map("IO_HIST")
            .ok_or_else(|| anyhow!("IO_HIST map not found"))?;
        let array: PerCpuArray<_, u64> = PerCpuArray::try_from(map)?;

        let mut snap = IoHistogramSnapshot::default();
        for i in 0..IO_HIST_TOTAL_SLOTS {
            let sum: u64 = array
                .get(&(i as u32), 0)
                .map(|vals| vals.iter().copied().sum())
                .unwrap_or(0);
            if i < IO_HIST_BUCKETS {
                snap.read_buckets[i - IO_HIST_READ_OFFSET] = sum;
            } else {
                snap.write_buckets[i - IO_HIST_WRITE_OFFSET] = sum;
            }
        }
        Ok(snap)
    }

    /// Queries kernel runtime stats (`run_time_ns`, `run_count`) for all attached eBPF programs.
    pub fn read_program_stats(&self) -> Vec<ProgramRuntimeStat> {
        let mut out = Vec::with_capacity(self.attached_programs.len());
        for (name, prog) in self.ebpf.programs() {
            if let Ok(info) = prog.info() {
                out.push(ProgramRuntimeStat {
                    name: name.to_string(),
                    run_time_ns: info.run_time().as_nanos() as u64,
                    run_count: info.run_count(),
                });
            }
        }
        out
    }

    pub fn attached_programs(&self) -> &[String] {
        &self.attached_programs
    }
}
