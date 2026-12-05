use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use kernpulse_common::FilterConfig;
use kernpulse_core::EBPF_BYTECODE;
use kernpulse_core::config::AppConfig;
use kernpulse_core::events::RawEvent;
use kernpulse_core::loader::KernpulseLoader;
use kernpulse_core::metrics::{MetricsRegistry, spawn_metrics_server};
use kernpulse_core::ringbuf::spawn_ringbuf_consumer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Unprivileged test verifying the embedded eBPF artifact is a valid 64-bit BPF ELF containing BTF.
#[test]
fn embedded_ebpf_elf_is_valid_bpf_with_btf() {
    assert!(
        EBPF_BYTECODE.len() > 1024,
        "embedded eBPF ELF unexpectedly small"
    );
    // ELF magic
    assert_eq!(&EBPF_BYTECODE[0..4], b"\x7fELF");
    // EI_CLASS = ELFCLASS64 (2)
    assert_eq!(EBPF_BYTECODE[4], 2);
    // e_machine at offset 18..20 == EM_BPF (247 = 0x00f7)
    let e_machine = u16::from_le_bytes([EBPF_BYTECODE[18], EBPF_BYTECODE[19]]);
    assert_eq!(e_machine, 247, "expected EM_BPF (247)");
    // Verify `.BTF` section name is present in the ELF string table
    let has_btf = EBPF_BYTECODE.windows(4).any(|w| w == b".BTF");
    assert!(has_btf, "embedded eBPF ELF missing .BTF section");
}

/// Privileged end-to-end test that loads all 12 eBPF programs into the live Linux kernel,
/// generates real process, TCP, and file I/O workloads, verifies RingBuf + per-CPU histogram
/// capture, tests in-place BPF filter updates, and validates Prometheus `/metrics` output.
///
/// Run with:
/// `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --test integration_ebpf -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires CAP_BPF + CAP_PERFMON or root (run via: CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test --test integration_ebpf -- --ignored)"]
async fn end_to_end_kernel_probes_and_metrics() {
    let mut cfg = AppConfig::default();
    cfg.outputs.ndjson_stdout = false;
    cfg.runtime.drop_caps = false;
    cfg.filters.slow_io_threshold_ms = 0;

    let mut loader =
        KernpulseLoader::load_and_attach(&cfg).expect("load and attach all eBPF probes");
    assert_eq!(loader.attached_programs().len(), 12);

    // Hot-reload filter in-place so even microsecond file I/O triggers SlowIo events
    // while keeping self-PID exclusion disabled for this test process.
    let mut test_filter = FilterConfig::default_with_exclude(0);
    test_filter.slow_io_threshold_ns = 1;
    loader
        .update_filter(test_filter)
        .expect("hot-reload FILTER_CONFIG map");

    let ring_buf = loader.take_ringbuf().expect("take EVENTS ringbuf");
    let cancel = CancellationToken::new();
    let metrics = MetricsRegistry::new();
    let userspace_dropped = Arc::new(AtomicU64::new(0));

    let (tx, mut rx) = mpsc::channel::<RawEvent>(4096);
    let rb_handle =
        spawn_ringbuf_consumer(ring_buf, tx, Arc::clone(&userspace_dropped), cancel.clone())
            .expect("spawn ringbuf consumer");

    let (metrics_addr, metrics_handle) = spawn_metrics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&metrics),
        cancel.clone(),
    )
    .await
    .expect("spawn metrics server");

    // 1. Trigger process exec + exit workload
    let status = Command::new("/bin/true").status().expect("spawn /bin/true");
    assert!(status.success());

    // 2. Trigger local TCP connect + state transition workload
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local tcp listener");
    let target = listener.local_addr().unwrap();
    let accept_thread = std::thread::spawn(move || {
        let _ = listener.accept();
    });
    {
        let mut client = TcpStream::connect(target).expect("connect local tcp");
        let _ = client.write_all(b"kernpulse-ping");
    }
    let _ = accept_thread.join();

    // 3. Trigger VFS write + read workload
    let tmp = std::env::temp_dir().join(format!("kernpulse-it-{}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).expect("create temp file");
        f.write_all(&vec![b'k'; 8192]).expect("write temp file");
        f.sync_all().expect("sync temp file");
    }
    {
        let mut f = std::fs::File::open(&tmp).expect("open temp file");
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).expect("read temp file");
        assert_eq!(buf.len(), 8192);
    }
    let _ = std::fs::remove_file(&tmp);

    // Collect RingBuf events for up to 2 seconds
    let mut saw_exec = false;
    let mut saw_exit = false;
    let mut saw_tcp_connect = false;
    let mut saw_tcp_state = false;
    let mut saw_slow_io = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(ev)) => {
                metrics.record_raw_event(&ev);
                match ev {
                    RawEvent::ProcessExec(_) => saw_exec = true,
                    RawEvent::ProcessExit(_) => saw_exit = true,
                    RawEvent::TcpConnect(_) => saw_tcp_connect = true,
                    RawEvent::TcpStateChange(_) => saw_tcp_state = true,
                    RawEvent::SlowIo(_) => saw_slow_io = true,
                    RawEvent::TcpRetransmit(_) => {}
                }
                if saw_exec && saw_exit && saw_tcp_connect && saw_tcp_state && saw_slow_io {
                    break;
                }
            }
            _ => continue,
        }
    }

    let stats = loader.read_kernel_stats().expect("read STATS map");
    let hist = loader.read_io_histogram().expect("read IO_HIST map");

    assert!(saw_exec, "expected ProcessExec event from /bin/true");
    assert!(saw_exit, "expected ProcessExit event from /bin/true");
    assert!(
        saw_tcp_connect,
        "expected TcpConnect event from loopback TCP"
    );
    assert!(
        saw_tcp_state,
        "expected TcpStateChange event from loopback TCP"
    );
    assert!(saw_slow_io, "expected SlowIo event with 1ns threshold");
    assert!(stats.events_emitted > 0);
    assert!(hist.read_percentiles().total_ops > 0);
    assert!(hist.write_percentiles().total_ops > 0);

    // Verify Prometheus HTTP /metrics endpoint
    let mut http = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
    http.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    http.read_to_string(&mut body).await.unwrap();
    assert!(body.contains("kernpulse_process_exec_total"));
    assert!(body.contains("kernpulse_tcp_connect_total"));

    cancel.cancel();
    let _ = rb_handle.await;
    let _ = metrics_handle.await;
    drop(loader);
}
