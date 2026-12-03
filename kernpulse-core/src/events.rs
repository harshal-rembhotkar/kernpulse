use std::mem::size_of;
use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use kernpulse_common::{
    EventHeader, EventKind, IoOp, ProcessExecEvent, ProcessExitEvent, SlowIoEvent, TASK_COMM_LEN,
    TcpConnectEvent, TcpRetransmitEvent, TcpStateEvent,
};
use serde::Serialize;
use thiserror::Error;

use crate::enrich::ProcessContext;

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("ringbuf record too short for EventHeader: got {got} bytes, need {need}")]
    HeaderTooShort { got: usize, need: usize },
    #[error("unknown event kind discriminant: {0}")]
    UnknownKind(u32),
    #[error("ringbuf record too short for {kind:?}: got {got} bytes, need {need}")]
    PayloadTooShort {
        kind: EventKind,
        got: usize,
        need: usize,
    },
}

/// Decoded, strongly typed raw event received directly from the kernel `EVENTS` RingBuf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawEvent {
    ProcessExec(ProcessExecEvent),
    ProcessExit(ProcessExitEvent),
    TcpConnect(TcpConnectEvent),
    TcpStateChange(TcpStateEvent),
    TcpRetransmit(TcpRetransmitEvent),
    SlowIo(SlowIoEvent),
}

impl RawEvent {
    pub fn header(&self) -> &EventHeader {
        match self {
            Self::ProcessExec(e) => &e.header,
            Self::ProcessExit(e) => &e.header,
            Self::TcpConnect(e) => &e.header,
            Self::TcpStateChange(e) => &e.header,
            Self::TcpRetransmit(e) => &e.header,
            Self::SlowIo(e) => &e.header,
        }
    }

    pub fn kind(&self) -> EventKind {
        match self {
            Self::ProcessExec(_) => EventKind::ProcessExec,
            Self::ProcessExit(_) => EventKind::ProcessExit,
            Self::TcpConnect(_) => EventKind::TcpConnect,
            Self::TcpStateChange(_) => EventKind::TcpStateChange,
            Self::TcpRetransmit(_) => EventKind::TcpRetransmit,
            Self::SlowIo(_) => EventKind::SlowIo,
        }
    }
}

/// Safely decodes a raw byte slice from the eBPF RingBuf using unaligned reads and length checks.
pub fn decode_ringbuf_record(bytes: &[u8]) -> Result<RawEvent, DecodeError> {
    if bytes.len() < size_of::<EventHeader>() {
        return Err(DecodeError::HeaderTooShort {
            got: bytes.len(),
            need: size_of::<EventHeader>(),
        });
    }

    // SAFETY: Length verified >= size_of::<EventHeader>(); EventHeader is #[repr(C)] POD.
    let header: EventHeader = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
    let kind = EventKind::from_u32(header.kind).ok_or(DecodeError::UnknownKind(header.kind))?;

    fn read_checked<T: Copy>(bytes: &[u8], kind: EventKind) -> Result<T, DecodeError> {
        let need = size_of::<T>();
        if bytes.len() < need {
            return Err(DecodeError::PayloadTooShort {
                kind,
                got: bytes.len(),
                need,
            });
        }
        // SAFETY: Length verified >= size_of::<T>(); all event types are #[repr(C)] POD.
        Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) })
    }

    match kind {
        EventKind::ProcessExec => Ok(RawEvent::ProcessExec(read_checked(bytes, kind)?)),
        EventKind::ProcessExit => Ok(RawEvent::ProcessExit(read_checked(bytes, kind)?)),
        EventKind::TcpConnect => Ok(RawEvent::TcpConnect(read_checked(bytes, kind)?)),
        EventKind::TcpStateChange => Ok(RawEvent::TcpStateChange(read_checked(bytes, kind)?)),
        EventKind::TcpRetransmit => Ok(RawEvent::TcpRetransmit(read_checked(bytes, kind)?)),
        EventKind::SlowIo => Ok(RawEvent::SlowIo(read_checked(bytes, kind)?)),
    }
}

/// Converts a NUL-terminated Linux `comm` byte array to a clean UTF-8 string.
pub fn comm_to_string(comm: &[u8; TASK_COMM_LEN]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(TASK_COMM_LEN);
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

/// Converts a network-byte-order IPv4 `u32` (as stored in Linux kernel `saddr`/`daddr`) into `Ipv4Addr`.
pub fn ipv4_from_kernel_be(addr: u32) -> Ipv4Addr {
    Ipv4Addr::from(addr.to_ne_bytes())
}

/// Human-readable Linux TCP state name matching `include/net/tcp_states.h`.
pub fn tcp_state_name(state: i32) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

/// Enriched, JSON-serializable telemetry record emitted to NDJSON sinks and the live TUI.
#[derive(Debug, Clone, Serialize)]
pub struct EnrichedEvent {
    pub ts: DateTime<Utc>,
    pub ktime_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    pub comm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    #[serde(flatten)]
    pub details: EventDetails,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventDetails {
    ProcessExec {
        ppid: u32,
    },
    ProcessExit {
        ppid: u32,
        exit_code: i32,
        duration_ms: f64,
    },
    TcpConnect {
        daddr: String,
        dport: u16,
        family: u16,
        ret_code: i32,
        latency_us: f64,
    },
    TcpStateChange {
        saddr: String,
        daddr: String,
        sport: u16,
        dport: u16,
        old_state: &'static str,
        new_state: &'static str,
    },
    TcpRetransmit {
        saddr: String,
        daddr: String,
        sport: u16,
        dport: u16,
        state: &'static str,
    },
    SlowIo {
        op: &'static str,
        latency_ms: f64,
        bytes: i64,
    },
}

impl EnrichedEvent {
    pub fn from_raw(raw: RawEvent, ctx: ProcessContext) -> Self {
        let h = *raw.header();
        let details = match raw {
            RawEvent::ProcessExec(e) => EventDetails::ProcessExec { ppid: e.ppid },
            RawEvent::ProcessExit(e) => EventDetails::ProcessExit {
                ppid: e.ppid,
                exit_code: e.exit_code,
                duration_ms: (e.duration_ns as f64) / 1_000_000.0,
            },
            RawEvent::TcpConnect(e) => EventDetails::TcpConnect {
                daddr: ipv4_from_kernel_be(e.daddr_v4).to_string(),
                dport: e.dport,
                family: e.family,
                ret_code: e.ret_code,
                latency_us: (e.latency_ns as f64) / 1_000.0,
            },
            RawEvent::TcpStateChange(e) => EventDetails::TcpStateChange {
                saddr: ipv4_from_kernel_be(e.saddr_v4).to_string(),
                daddr: ipv4_from_kernel_be(e.daddr_v4).to_string(),
                sport: e.sport,
                dport: e.dport,
                old_state: tcp_state_name(e.old_state),
                new_state: tcp_state_name(e.new_state),
            },
            RawEvent::TcpRetransmit(e) => EventDetails::TcpRetransmit {
                saddr: ipv4_from_kernel_be(e.saddr_v4).to_string(),
                daddr: ipv4_from_kernel_be(e.daddr_v4).to_string(),
                sport: e.sport,
                dport: e.dport,
                state: tcp_state_name(i32::from(e.state)),
            },
            RawEvent::SlowIo(e) => EventDetails::SlowIo {
                op: match IoOp::from_u32(e.op) {
                    Some(IoOp::Read) => "read",
                    Some(IoOp::Write) => "write",
                    None => "unknown",
                },
                latency_ms: (e.latency_ns as f64) / 1_000_000.0,
                bytes: e.bytes,
            },
        };

        Self {
            ts: Utc::now(),
            ktime_ns: h.timestamp_ns,
            pid: h.pid,
            tid: h.tid,
            uid: h.uid,
            gid: h.gid,
            cgroup_id: h.cgroup_id,
            comm: comm_to_string(&h.comm),
            username: ctx.username,
            cmdline: ctx.cmdline,
            workload: ctx.workload,
            details,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_bytes<T>(val: &T) -> Vec<u8> {
        unsafe {
            std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()).to_vec()
        }
    }

    #[test]
    fn decodes_process_exec_and_rejects_truncated() {
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"curl");
        let ev = ProcessExecEvent {
            header: EventHeader {
                timestamp_ns: 123_456,
                cgroup_id: 99,
                pid: 1000,
                tid: 1000,
                uid: 1000,
                gid: 1000,
                kind: EventKind::ProcessExec as u32,
                _pad: 0,
                comm,
            },
            ppid: 900,
            _pad: 0,
        };

        let bytes = to_bytes(&ev);
        let decoded = decode_ringbuf_record(&bytes).expect("decode ok");
        assert_eq!(decoded, RawEvent::ProcessExec(ev));

        // Truncated payload
        assert!(matches!(
            decode_ringbuf_record(&bytes[..size_of::<EventHeader>()]),
            Err(DecodeError::PayloadTooShort {
                kind: EventKind::ProcessExec,
                ..
            })
        ));
        // Truncated header
        assert!(matches!(
            decode_ringbuf_record(&bytes[..8]),
            Err(DecodeError::HeaderTooShort { .. })
        ));
    }

    #[test]
    fn decodes_slow_io_and_serializes_ndjson() {
        let ev = SlowIoEvent {
            header: EventHeader {
                kind: EventKind::SlowIo as u32,
                pid: 42,
                ..EventHeader::zeroed()
            },
            latency_ns: 15_500_000,
            bytes: 4096,
            op: IoOp::Write as u32,
            _pad: 0,
        };
        let raw = decode_ringbuf_record(&to_bytes(&ev)).expect("decode slow io");
        let enriched = EnrichedEvent::from_raw(raw, ProcessContext::default());
        let json = serde_json::to_string(&enriched).expect("serialize");
        assert!(json.contains("\"event\":\"slow_io\""));
        assert!(json.contains("\"op\":\"write\""));
        assert!(json.contains("\"bytes\":4096"));
    }

    #[test]
    fn formats_ipv4_and_tcp_states() {
        let ip_raw = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(ipv4_from_kernel_be(ip_raw), Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(tcp_state_name(1), "ESTABLISHED");
        assert_eq!(tcp_state_name(2), "SYN_SENT");
        assert_eq!(tcp_state_name(99), "UNKNOWN");
    }
}
