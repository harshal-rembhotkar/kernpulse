use aya_ebpf::{
    helpers::bpf_probe_read_kernel,
    macros::{kprobe, kretprobe, tracepoint},
    programs::{ProbeContext, RetProbeContext, TracePointContext},
};
use kernpulse_common::{
    EventKind, StatIndex, TcpConnectEvent, TcpConnectStart, TcpRetransmitEvent, TcpStateEvent,
    FEATURE_TCP,
};

use crate::{
    filter::{build_header, should_capture},
    maps::{bump_stat, EVENTS, TCP_CONNECT_INFLIGHT},
};

/// Minimal `struct sockaddr_in` layout from Linux UAPI (`include/uapi/linux/in.h`).
#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port_be: u16,
    sin_addr_be: u32,
}

/// Verified offsets in `struct trace_event_raw_inet_sock_set_state`:
/// - `0..8`: `struct trace_entry`
/// - `8..16`: `const void *skaddr`
/// - `16..20`: `int oldstate`
/// - `20..24`: `int newstate`
/// - `24..26`: `u16 sport`
/// - `26..28`: `u16 dport`
/// - `28..30`: `u16 family`
/// - `30..32`: `u16 protocol`
/// - `32..36`: `u8 saddr[4]`
/// - `36..40`: `u8 daddr[4]`
const SET_STATE_OLD_OFFSET: usize = 16;
const SET_STATE_NEW_OFFSET: usize = 20;
const SET_STATE_SPORT_OFFSET: usize = 24;
const SET_STATE_DPORT_OFFSET: usize = 26;
const SET_STATE_FAMILY_OFFSET: usize = 28;
const SET_STATE_PROTOCOL_OFFSET: usize = 30;
const SET_STATE_SADDR_OFFSET: usize = 32;
const SET_STATE_DADDR_OFFSET: usize = 36;

/// Verified offsets in `struct trace_event_raw_tcp_retransmit_skb`:
/// - `0..8`: `struct trace_entry`
/// - `8..16`: `const void *skbaddr`
/// - `16..24`: `const void *skaddr`
/// - `24..28`: `int state`
/// - `28..30`: `u16 sport`
/// - `30..32`: `u16 dport`
/// - `32..34`: `u16 family`
/// - `34..38`: `u8 saddr[4]`
/// - `38..42`: `u8 daddr[4]`
const RETRANS_STATE_OFFSET: usize = 24;
const RETRANS_SPORT_OFFSET: usize = 28;
const RETRANS_DPORT_OFFSET: usize = 30;
const RETRANS_FAMILY_OFFSET: usize = 32;
const RETRANS_SADDR_OFFSET: usize = 34;
const RETRANS_DADDR_OFFSET: usize = 38;

const AF_INET: u16 = 2;
const IPPROTO_TCP: u16 = 6;

#[kprobe]
pub fn kprobe_tcp_v4_connect(ctx: ProbeContext) -> u32 {
    match try_kprobe_tcp_v4_connect(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_kprobe_tcp_v4_connect(ctx: &ProbeContext) -> Result<(), i64> {
    let (header, pid_tgid) = build_header(EventKind::TcpConnect);
    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_TCP) {
        return Ok(());
    }

    // tcp_v4_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)
    let uaddr_ptr: *const SockAddrIn = ctx.arg(1).ok_or(1i64)?;
    let (family, dport, daddr_v4) = if !uaddr_ptr.is_null() {
        match unsafe { bpf_probe_read_kernel(uaddr_ptr) } {
            Ok(sa) => (sa.sin_family, u16::from_be(sa.sin_port_be), sa.sin_addr_be),
            Err(_) => (AF_INET, 0, 0),
        }
    } else {
        (AF_INET, 0, 0)
    };

    let start = TcpConnectStart {
        start_ns: header.timestamp_ns,
        daddr_v4,
        dport,
        family,
    };
    let _ = TCP_CONNECT_INFLIGHT.insert(&pid_tgid, &start, 0);
    Ok(())
}

#[kretprobe]
pub fn kretprobe_tcp_v4_connect(ctx: RetProbeContext) -> u32 {
    match try_kretprobe_tcp_v4_connect(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_kretprobe_tcp_v4_connect(ctx: &RetProbeContext) -> Result<(), i64> {
    let (header, pid_tgid) = build_header(EventKind::TcpConnect);
    let Some(start) = (unsafe { TCP_CONNECT_INFLIGHT.get(&pid_tgid).copied() }) else {
        return Ok(());
    };
    let _ = TCP_CONNECT_INFLIGHT.remove(&pid_tgid);

    let ret_code: i32 = ctx.ret();
    let latency_ns = header.timestamp_ns.saturating_sub(start.start_ns);
    bump_stat(StatIndex::TcpConnects);

    if let Some(mut entry) = EVENTS.reserve::<TcpConnectEvent>(0) {
        entry.write(TcpConnectEvent {
            header,
            latency_ns,
            ret_code,
            family: start.family,
            dport: start.dport,
            daddr_v4: start.daddr_v4,
            _pad: 0,
        });
        entry.submit(0);
        bump_stat(StatIndex::EventsEmitted);
    } else {
        bump_stat(StatIndex::EventsDropped);
    }

    Ok(())
}

#[tracepoint(category = "tcp", name = "tcp_retransmit_skb")]
pub fn trace_tcp_retransmit_skb(ctx: TracePointContext) -> u32 {
    match try_tcp_retransmit_skb(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_tcp_retransmit_skb(ctx: &TracePointContext) -> Result<(), i64> {
    let (header, _) = build_header(EventKind::TcpRetransmit);
    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_TCP) {
        return Ok(());
    }

    let state: i32 = unsafe { ctx.read_at(RETRANS_STATE_OFFSET)? };
    let sport: u16 = unsafe { ctx.read_at(RETRANS_SPORT_OFFSET)? };
    let dport: u16 = unsafe { ctx.read_at(RETRANS_DPORT_OFFSET)? };
    let family: u16 = unsafe { ctx.read_at(RETRANS_FAMILY_OFFSET)? };
    let saddr_bytes: [u8; 4] = unsafe { ctx.read_at(RETRANS_SADDR_OFFSET)? };
    let daddr_bytes: [u8; 4] = unsafe { ctx.read_at(RETRANS_DADDR_OFFSET)? };

    bump_stat(StatIndex::TcpRetransmits);

    if let Some(mut entry) = EVENTS.reserve::<TcpRetransmitEvent>(0) {
        entry.write(TcpRetransmitEvent {
            header,
            saddr_v4: u32::from_ne_bytes(saddr_bytes),
            daddr_v4: u32::from_ne_bytes(daddr_bytes),
            sport,
            dport,
            family,
            state: state as u16,
        });
        entry.submit(0);
        bump_stat(StatIndex::EventsEmitted);
    } else {
        bump_stat(StatIndex::EventsDropped);
    }

    Ok(())
}

#[tracepoint(category = "sock", name = "inet_sock_set_state")]
pub fn trace_inet_sock_set_state(ctx: TracePointContext) -> u32 {
    match try_inet_sock_set_state(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn try_inet_sock_set_state(ctx: &TracePointContext) -> Result<(), i64> {
    let protocol: u16 = unsafe { ctx.read_at(SET_STATE_PROTOCOL_OFFSET)? };
    if protocol != IPPROTO_TCP {
        return Ok(());
    }

    let (header, _) = build_header(EventKind::TcpStateChange);
    if !should_capture(header.pid, header.uid, header.cgroup_id, FEATURE_TCP) {
        return Ok(());
    }

    let old_state: i32 = unsafe { ctx.read_at(SET_STATE_OLD_OFFSET)? };
    let new_state: i32 = unsafe { ctx.read_at(SET_STATE_NEW_OFFSET)? };
    let sport: u16 = unsafe { ctx.read_at(SET_STATE_SPORT_OFFSET)? };
    let dport: u16 = unsafe { ctx.read_at(SET_STATE_DPORT_OFFSET)? };
    let family: u16 = unsafe { ctx.read_at(SET_STATE_FAMILY_OFFSET)? };
    let saddr_bytes: [u8; 4] = unsafe { ctx.read_at(SET_STATE_SADDR_OFFSET)? };
    let daddr_bytes: [u8; 4] = unsafe { ctx.read_at(SET_STATE_DADDR_OFFSET)? };

    bump_stat(StatIndex::TcpStateChanges);

    if let Some(mut entry) = EVENTS.reserve::<TcpStateEvent>(0) {
        entry.write(TcpStateEvent {
            header,
            saddr_v4: u32::from_ne_bytes(saddr_bytes),
            daddr_v4: u32::from_ne_bytes(daddr_bytes),
            sport,
            dport,
            old_state,
            new_state,
            family,
            protocol,
            _pad: 0,
        });
        entry.submit(0);
        bump_stat(StatIndex::EventsEmitted);
    } else {
        bump_stat(StatIndex::EventsDropped);
    }

    Ok(())
}
