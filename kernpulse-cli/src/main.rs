mod cli;
mod tui;

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use kernpulse_core::config::AppConfig;
use kernpulse_core::enrich::Enricher;
use kernpulse_core::events::{EnrichedEvent, RawEvent};
use kernpulse_core::loader::KernpulseLoader;
use kernpulse_core::metrics::{MetricsRegistry, spawn_metrics_server};
use kernpulse_core::output::NdjsonSink;
use kernpulse_core::poller::spawn_stats_poller;
use kernpulse_core::preflight::run_preflight;
use kernpulse_core::ringbuf::spawn_ringbuf_consumer;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Commands, ConfigCommand, RunArgs};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let tui_active = matches!(&cli.command, Commands::Run(args) if args.tui);
    init_logging(&cli.log_level, cli.json_logs, tui_active);

    match cli.command {
        Commands::Check { json } => {
            let report = run_preflight();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.format_table());
            }
            if report.has_failures() {
                std::process::exit(2);
            }
            Ok(())
        }
        Commands::Config { action } => match action {
            ConfigCommand::Init { output } => {
                let sample = AppConfig::sample_toml();
                if let Some(path) = output {
                    std::fs::write(&path, sample)
                        .with_context(|| format!("failed to write {}", path.display()))?;
                    eprintln!("wrote starter configuration to {}", path.display());
                } else {
                    print!("{sample}");
                }
                Ok(())
            }
        },
        Commands::Run(args) => run_agent(*args).await,
    }
}

fn init_logging(level: &str, json: bool, tui_active: bool) {
    if tui_active {
        // Avoid writing logs onto the alternate terminal screen while Ratatui owns stdout/stderr.
        return;
    }
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_target(false)
            .init();
    }
}

async fn run_agent(args: RunArgs) -> Result<()> {
    // 1. Preflight check before invoking bpf() syscalls.
    let preflight = run_preflight();
    if preflight.has_failures() {
        eprint!("{}", preflight.format_table());
        anyhow::bail!("host preflight checks failed; resolve items marked [FAIL] above");
    }

    // 2. Load config file (if provided) and merge CLI overrides.
    let mut config = match &args.config {
        Some(path) => AppConfig::load_from_file(path)?,
        None => AppConfig::default(),
    };
    args.apply_overrides(&mut config);
    config.validate()?;

    // 3. Load embedded eBPF bytecode, configure kernel filters, and attach probes.
    let mut loader = KernpulseLoader::load_and_attach(&config)?;
    let ring_buf = loader.take_ringbuf()?;
    let loader = Arc::new(Mutex::new(loader));

    let cancel = CancellationToken::new();
    let metrics = MetricsRegistry::new();
    let userspace_dropped = Arc::new(AtomicU64::new(0));

    // 4. Optional Prometheus /metrics + /healthz HTTP server.
    let metrics_handle = if let Some(addr) = config.outputs.metrics_addr {
        let (_bound, handle) =
            spawn_metrics_server(addr, Arc::clone(&metrics), cancel.clone()).await?;
        Some(handle)
    } else {
        None
    };

    // 5. Epoll-driven RingBuf consumer -> bounded event channel.
    let (raw_tx, mut raw_rx) = mpsc::channel::<RawEvent>(config.runtime.event_channel_capacity);
    let rb_handle = spawn_ringbuf_consumer(
        ring_buf,
        raw_tx,
        Arc::clone(&userspace_dropped),
        cancel.clone(),
    )?;

    // 6. Enricher + shared hit ratio callback for periodic self-metrics poller.
    let enricher = Arc::new(Mutex::new(Enricher::new(&config.enrichment)));
    let enricher_for_stats = Arc::clone(&enricher);
    let cache_hit_ratio_fn = Arc::new(move || {
        enricher_for_stats
            .lock()
            .map(|e| e.cache_hit_ratio())
            .unwrap_or(1.0)
    });

    let (snap_rx, poller_handle) = spawn_stats_poller(
        Arc::clone(&loader),
        Arc::clone(&metrics),
        Arc::clone(&userspace_dropped),
        cache_hit_ratio_fn,
        Duration::from_millis(config.runtime.poll_interval_ms),
        cancel.clone(),
    );

    // 7. Signal handler: SIGINT/SIGTERM for graceful shutdown, SIGHUP for live BPF filter reload.
    let signal_cancel = cancel.clone();
    let signal_loader = Arc::clone(&loader);
    let config_path = args.config.clone();
    let cli_args_snapshot = args.tui;
    let signal_handle = tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();

        loop {
            tokio::select! {
                _ = signal_cancel.cancelled() => break,
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received SIGINT, initiating graceful shutdown");
                    signal_cancel.cancel();
                    break;
                }
                _ = async {
                    match &mut sigterm {
                        Some(s) => { let _ = s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    tracing::info!("received SIGTERM, initiating graceful shutdown");
                    signal_cancel.cancel();
                    break;
                }
                _ = async {
                    match &mut sighup {
                        Some(s) => { let _ = s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if let Some(path) = &config_path {
                        match AppConfig::load_from_file(path) {
                            Ok(new_cfg) => {
                                let new_filter = new_cfg.to_bpf_filter(std::process::id());
                                let mut guard = signal_loader.lock().expect("loader mutex poisoned");
                                match guard.update_filter(new_filter) {
                                    Ok(()) => tracing::info!(
                                        path = %path.display(),
                                        ?new_filter,
                                        "reloaded in-kernel BPF filter map on SIGHUP without detaching probes"
                                    ),
                                    Err(err) => tracing::error!(error = %err, "failed to update BPF filter map on SIGHUP"),
                                }
                            }
                            Err(err) => {
                                tracing::error!(error = %err, path = %path.display(), "failed to reload config on SIGHUP");
                            }
                        }
                    } else if !cli_args_snapshot {
                        tracing::warn!("received SIGHUP but no --config file was specified");
                    }
                }
            }
        }
    });

    // 8. Structured NDJSON sink + optional TUI fan-out.
    let mut ndjson_sink = NdjsonSink::new(
        config.outputs.ndjson_stdout,
        config.outputs.ndjson_file.clone(),
        config.outputs.ndjson_max_bytes,
        config.outputs.ndjson_max_files,
    )
    .await?;

    let (tui_tx, tui_rx) = if args.tui {
        let (tx, rx) = mpsc::channel::<EnrichedEvent>(2048);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let processor_cancel = cancel.clone();
    let processor_metrics = Arc::clone(&metrics);
    let processor_enricher = Arc::clone(&enricher);
    let processor_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = processor_cancel.cancelled() => {
                    while let Ok(raw) = raw_rx.try_recv() {
                        process_single_event(
                            raw,
                            &processor_metrics,
                            &processor_enricher,
                            &mut ndjson_sink,
                            &tui_tx,
                        ).await;
                    }
                    let _ = ndjson_sink.flush().await;
                    break;
                }
                maybe_raw = raw_rx.recv() => {
                    let Some(raw) = maybe_raw else {
                        let _ = ndjson_sink.flush().await;
                        break;
                    };
                    process_single_event(
                        raw,
                        &processor_metrics,
                        &processor_enricher,
                        &mut ndjson_sink,
                        &tui_tx,
                    ).await;
                }
            }
        }
    });

    // 9. Run TUI in foreground if requested, otherwise await cancellation.
    if let Some(tui_rx) = tui_rx {
        tui::run_tui(tui_rx, snap_rx, cancel.clone()).await?;
    } else {
        cancel.cancelled().await;
    }

    // 10. Graceful teardown: wait for tasks to flush, then drop loader to detach probes.
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let _ = rb_handle.await;
        let _ = poller_handle.await;
        let _ = processor_handle.await;
        let _ = signal_handle.await;
        if let Some(h) = metrics_handle {
            let _ = h.await;
        }
    })
    .await;

    drop(loader);
    tracing::info!("kernpulse shutdown complete; all eBPF probes detached");
    Ok(())
}

async fn process_single_event(
    raw: RawEvent,
    metrics: &MetricsRegistry,
    enricher: &Arc<Mutex<Enricher>>,
    sink: &mut NdjsonSink,
    tui_tx: &Option<mpsc::Sender<EnrichedEvent>>,
) {
    metrics.record_raw_event(&raw);
    let h = raw.header();
    let refresh = matches!(raw, RawEvent::ProcessExec(_));
    let ctx = {
        let mut guard = enricher.lock().expect("enricher mutex poisoned");
        let ctx = guard.enrich(h.pid, h.uid, refresh);
        if matches!(raw, RawEvent::ProcessExit(_)) {
            guard.invalidate_pid(h.pid);
        }
        ctx
    };

    let enriched = EnrichedEvent::from_raw(raw, ctx);
    metrics.record_enriched_details(&enriched.details);

    if let Err(err) = sink.emit(&enriched).await {
        tracing::error!(error = %err, "failed to write NDJSON event");
    }
    if let Some(tx) = tui_tx {
        let _ = tx.try_send(enriched);
    }
}
