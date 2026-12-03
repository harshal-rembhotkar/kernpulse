#!/usr/bin/env bash
set -euo pipefail

# Reproducible CPU & wall-time overhead benchmark for kernpulse.
# Usage: sudo ./scripts/bench-overhead.sh [iterations]

ITERATIONS="${1:-500}"
BIN="${KERNPULSE_BIN:-./target/release/kernpulse}"

if [[ $EUID -ne 0 ]]; then
  echo "error: run this script with sudo (needs CAP_BPF/CAP_PERFMON to attach probes)" >&2
  exit 1
fi

if [[ ! -x "$BIN" ]]; then
  echo "error: release binary not found at $BIN (run: cargo build --release)" >&2
  exit 1
fi

run_workload() {
  local tmpfile
  tmpfile="$(mktemp)"
  local start_ns end_ns
  start_ns="$(date +%s%N)"
  for _ in $(seq 1 "$ITERATIONS"); do
    /bin/true
    dd if=/dev/zero of="$tmpfile" bs=4096 count=8 status=none
    dd if="$tmpfile" of=/dev/null bs=4096 count=8 status=none
  done
  end_ns="$(date +%s%N)"
  rm -f "$tmpfile"
  echo $(( (end_ns - start_ns) / 1000000 ))
}

echo "=== Baseline (without kernpulse), iterations=$ITERATIONS ==="
BASE_MS="$(run_workload)"
echo "Baseline wall time: ${BASE_MS} ms"

echo "=== With kernpulse attached (no-ndjson + Prometheus) ==="
"$BIN" run --no-ndjson --metrics-addr 127.0.0.1:19464 &
AGENT_PID=$!
trap 'kill -TERM "$AGENT_PID" 2>/dev/null || true' EXIT
sleep 1

AGENT_MS="$(run_workload)"
echo "With kernpulse wall time: ${AGENT_MS} ms"

echo "=== kernpulse self-metrics snapshot ==="
curl -fsS http://127.0.0.1:19464/metrics | grep -E 'kernpulse_(ringbuf|prog_run|agent_rss|vfs_io_ops)' || true

kill -TERM "$AGENT_PID"
wait "$AGENT_PID" || true

awk -v base="$BASE_MS" -v agent="$AGENT_MS" 'BEGIN {
  overhead = ((agent - base) / base) * 100.0;
  printf("\nMeasured wall-time overhead: %+.2f%% (base=%dms, agent=%dms)\n", overhead, base, agent);
}'
