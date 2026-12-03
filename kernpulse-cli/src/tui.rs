use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use kernpulse_core::events::{EnrichedEvent, EventDetails};
use kernpulse_core::histogram::bucket_label;
use kernpulse_core::poller::AgentSnapshot;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{BarChart, Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

const MAX_FEED_ROWS: usize = 200;

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

struct TuiState {
    paused: bool,
    delta_hist: bool,
    proc_rows: VecDeque<String>,
    tcp_rows: VecDeque<String>,
    slow_io_rows: VecDeque<String>,
    snapshot: AgentSnapshot,
}

impl TuiState {
    fn new(initial: AgentSnapshot) -> Self {
        Self {
            paused: false,
            delta_hist: false,
            proc_rows: VecDeque::with_capacity(MAX_FEED_ROWS),
            tcp_rows: VecDeque::with_capacity(MAX_FEED_ROWS),
            slow_io_rows: VecDeque::with_capacity(MAX_FEED_ROWS),
            snapshot: initial,
        }
    }

    fn push_event(&mut self, ev: EnrichedEvent) {
        if self.paused {
            return;
        }
        let ts = ev.ts.format("%H:%M:%S");
        let user = ev
            .username
            .clone()
            .unwrap_or_else(|| format!("uid:{}", ev.uid));
        let workload = ev.workload.as_deref().unwrap_or("-");

        match ev.details {
            EventDetails::ProcessExec { ppid } => {
                let cmd = ev.cmdline.as_deref().unwrap_or(&ev.comm);
                let line = format!(
                    "{ts} EXEC pid={:<6} ppid={:<6} {user:<10} [{workload}] {cmd}",
                    ev.pid, ppid
                );
                push_bounded(&mut self.proc_rows, line);
            }
            EventDetails::ProcessExit {
                ppid,
                exit_code,
                duration_ms,
            } => {
                let line = format!(
                    "{ts} EXIT pid={:<6} ppid={:<6} {user:<10} {} code={exit_code} dur={duration_ms:.1}ms",
                    ev.pid, ppid, ev.comm
                );
                push_bounded(&mut self.proc_rows, line);
            }
            EventDetails::TcpConnect {
                daddr,
                dport,
                ret_code,
                latency_us,
                ..
            } => {
                let line = format!(
                    "{ts} CONN pid={:<6} {} -> {daddr}:{dport} ret={ret_code} ({latency_us:.0}us)",
                    ev.pid, ev.comm
                );
                push_bounded(&mut self.tcp_rows, line);
            }
            EventDetails::TcpRetransmit {
                saddr,
                daddr,
                sport,
                dport,
                state,
            } => {
                let line = format!(
                    "{ts} RETX pid={:<6} {} {saddr}:{sport} -> {daddr}:{dport} [{state}]",
                    ev.pid, ev.comm
                );
                push_bounded(&mut self.tcp_rows, line);
            }
            EventDetails::TcpStateChange {
                saddr,
                daddr,
                sport,
                dport,
                old_state,
                new_state,
            } => {
                let line = format!(
                    "{ts} STATE {} {saddr}:{sport}->{daddr}:{dport} {old_state}->{new_state}",
                    ev.comm
                );
                push_bounded(&mut self.tcp_rows, line);
            }
            EventDetails::SlowIo {
                op,
                latency_ms,
                bytes,
            } => {
                let line = format!(
                    "{ts} SLOW-{op} pid={:<6} {} {latency_ms:.2}ms bytes={bytes} [{workload}]",
                    ev.pid, ev.comm
                );
                push_bounded(&mut self.slow_io_rows, line);
            }
        }
    }
}

fn push_bounded(buf: &mut VecDeque<String>, line: String) {
    if buf.len() >= MAX_FEED_ROWS {
        buf.pop_front();
    }
    buf.push_back(line);
}

/// Runs the interactive live Ratatui dashboard on the current terminal until `q`/`Ctrl-C` or cancellation.
pub async fn run_tui(
    mut event_rx: mpsc::Receiver<EnrichedEvent>,
    mut snap_rx: watch::Receiver<AgentSnapshot>,
    cancel: CancellationToken,
) -> Result<()> {
    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut state = TuiState::new(snap_rx.borrow().clone());
    let mut render_tick = tokio::time::interval(Duration::from_millis(120));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            maybe_ev = event_rx.recv() => {
                if let Some(ev) = maybe_ev {
                    state.push_event(ev);
                    // Drain any queued burst without starving rendering.
                    for _ in 0..64 {
                        match event_rx.try_recv() {
                            Ok(extra) => state.push_event(extra),
                            Err(_) => break,
                        }
                    }
                } else {
                    break;
                }
            }
            changed = snap_rx.changed() => {
                if changed.is_ok() {
                    state.snapshot = snap_rx.borrow().clone();
                }
            }
            _ = render_tick.tick() => {
                if event::poll(Duration::from_millis(0))? {
                    if let Event::Key(key) = event::read()? {
                        match key.code {
                            KeyCode::Char('q') => {
                                cancel.cancel();
                                break;
                            }
                            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                                cancel.cancel();
                                break;
                            }
                            KeyCode::Char('p') => state.paused = !state.paused,
                            KeyCode::Char('c') => {
                                state.proc_rows.clear();
                                state.tcp_rows.clear();
                                state.slow_io_rows.clear();
                            }
                            KeyCode::Char('r') => state.delta_hist = !state.delta_hist,
                            _ => {}
                        }
                    }
                }
                terminal.draw(|f| draw_ui(f, &state))?;
            }
        }
    }

    Ok(())
}

fn draw_ui(f: &mut Frame<'_>, state: &TuiState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(f.area());

    draw_header(f, root[0], state);

    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(root[1]);

    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(columns[0]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),
            Constraint::Min(8),
            Constraint::Length(8),
        ])
        .split(columns[1]);

    draw_feed_box(
        f,
        left[0],
        "Process Lifecycle (exec / exit)",
        &state.proc_rows,
        Color::Cyan,
    );
    draw_feed_box(
        f,
        left[1],
        &format!(
            "TCP Health (conn={} retx={} state={})",
            state.snapshot.kernel_stats.tcp_connects,
            state.snapshot.kernel_stats.tcp_retransmits,
            state.snapshot.kernel_stats.tcp_state_changes
        ),
        &state.tcp_rows,
        Color::Yellow,
    );

    draw_io_summary(f, right[0], state);
    draw_io_barchart(f, right[1], state);
    draw_feed_box(
        f,
        right[2],
        "Slow VFS I/O Anomalies",
        &state.slow_io_rows,
        Color::Red,
    );

    let footer = Paragraph::new(
        " [q] Quit   [p] Pause/Resume   [c] Clear feeds   [r] Toggle Cumulative/Delta I/O histogram ",
    )
    .style(Style::default().fg(Color::DarkGray));
    f.render_widget(footer, root[2]);
}

fn draw_header(f: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let snap = &state.snapshot;
    let total_prog_ms: f64 = snap
        .prog_stats
        .iter()
        .map(|p| p.run_time_ns as f64)
        .sum::<f64>()
        / 1_000_000.0;
    let rss_mb = (snap.agent_rss_bytes as f64) / (1024.0 * 1024.0);
    let drops = snap.kernel_stats.events_dropped + snap.userspace_dropped;

    let mut spans = vec![
        Span::styled(
            " KERNPULSE ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " up={}s | probes={} | events={} | drops={} | filt={} | eBPF_cpu={total_prog_ms:.2}ms | RSS={rss_mb:.1}MiB | cache={:.0}% ",
            snap.uptime_secs,
            snap.attached_programs.len(),
            snap.kernel_stats.events_emitted,
            drops,
            snap.kernel_stats.events_filtered,
            snap.enrichment_cache_hit_ratio * 100.0,
        )),
    ];

    if state.paused {
        spans.push(Span::styled(
            " PAUSED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let bar = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green)),
    );
    f.render_widget(bar, area);
}

fn draw_feed_box(
    f: &mut Frame<'_>,
    area: Rect,
    title: &str,
    rows: &VecDeque<String>,
    color: Color,
) {
    let max_lines = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line<'_>> = rows
        .iter()
        .rev()
        .take(max_lines)
        .rev()
        .map(|s| Line::raw(s.as_str()))
        .collect();

    let widget = Paragraph::new(lines).block(
        Block::default()
            .title(format!(" {title} "))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(color)),
    );
    f.render_widget(widget, area);
}

fn draw_io_summary(f: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let r = state.snapshot.read_percentiles;
    let w = state.snapshot.write_percentiles;

    let rows = vec![
        Row::new(vec![
            Cell::from("vfs_read"),
            Cell::from(format!("{}", r.total_ops)),
            Cell::from(format!("{:.1}us", r.p50_us)),
            Cell::from(format!("{:.1}us", r.p95_us)),
            Cell::from(format!("{:.1}us", r.p99_us)),
        ]),
        Row::new(vec![
            Cell::from("vfs_write"),
            Cell::from(format!("{}", w.total_ops)),
            Cell::from(format!("{:.1}us", w.p50_us)),
            Cell::from(format!("{:.1}us", w.p95_us)),
            Cell::from(format!("{:.1}us", w.p99_us)),
        ]),
    ];

    let table = Table::new(
        rows,
        [
            Constraint::Length(11),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(["Op", "Ops", "p50", "p95", "p99"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .title(" VFS I/O Latency Percentiles ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta)),
    );
    f.render_widget(table, area);
}

fn draw_io_barchart(f: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let hist = if state.delta_hist {
        &state.snapshot.io_histogram_delta
    } else {
        &state.snapshot.io_histogram
    };
    let mode = if state.delta_hist {
        "Delta / tick"
    } else {
        "Cumulative"
    };

    // Combine read+write per log2 bucket and show active non-zero window (or buckets 0..14).
    let combined: Vec<(String, u64)> = (0..16)
        .map(|i| {
            let total = hist.read_buckets[i].saturating_add(hist.write_buckets[i]);
            (bucket_label(i), total)
        })
        .collect();
    let bars: Vec<(&str, u64)> = combined.iter().map(|(l, v)| (l.as_str(), *v)).collect();

    let chart = BarChart::default()
        .block(
            Block::default()
                .title(format!(" VFS I/O Log2 Histogram ({mode}) "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        )
        .data(&bars)
        .bar_width(5)
        .bar_gap(1)
        .bar_style(Style::default().fg(Color::LightBlue))
        .value_style(
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );

    f.render_widget(chart, area);
}
