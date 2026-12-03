use kernpulse_common::IO_HIST_BUCKETS;
use serde::Serialize;

/// Cumulative log2 microsecond histogram snapshot across all CPUs for VFS reads and writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IoHistogramSnapshot {
    pub read_buckets: [u64; IO_HIST_BUCKETS],
    pub write_buckets: [u64; IO_HIST_BUCKETS],
}

impl Default for IoHistogramSnapshot {
    fn default() -> Self {
        Self {
            read_buckets: [0; IO_HIST_BUCKETS],
            write_buckets: [0; IO_HIST_BUCKETS],
        }
    }
}

/// Summary percentiles in microseconds for one I/O direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct LatencyPercentiles {
    pub total_ops: u64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

impl IoHistogramSnapshot {
    /// Computes per-bucket positive delta between `self` (current) and `prev`.
    pub fn delta_since(&self, prev: &Self) -> Self {
        let mut out = Self::default();
        for i in 0..IO_HIST_BUCKETS {
            out.read_buckets[i] = self.read_buckets[i].saturating_sub(prev.read_buckets[i]);
            out.write_buckets[i] = self.write_buckets[i].saturating_sub(prev.write_buckets[i]);
        }
        out
    }

    pub fn read_percentiles(&self) -> LatencyPercentiles {
        compute_percentiles(&self.read_buckets)
    }

    pub fn write_percentiles(&self) -> LatencyPercentiles {
        compute_percentiles(&self.write_buckets)
    }
}

/// Returns the `(lower_us, upper_us)` bounds for log2 bucket `idx` matching
/// `kernpulse_common::latency_ns_to_bucket`.
pub fn bucket_bounds_us(idx: usize) -> (f64, f64) {
    if idx == 0 {
        (0.0, 1.0)
    } else {
        let shift = (idx - 1).min(30) as u32;
        let low = (1u64 << shift) as f64;
        let high = (1u64 << (shift + 1)) as f64;
        (low, high)
    }
}

/// Human-readable label for a log2 histogram bucket (used in TUI bar charts).
pub fn bucket_label(idx: usize) -> String {
    let (_, upper_us) = bucket_bounds_us(idx);
    if upper_us < 1_000.0 {
        format!("<{}us", upper_us as u64)
    } else if upper_us < 1_000_000.0 {
        format!("<{}ms", (upper_us / 1_000.0) as u64)
    } else {
        format!("<{:.1}s", upper_us / 1_000_000.0)
    }
}

/// Estimates p50, p95, and p99 latencies (in microseconds) from a log2 histogram using
/// linear interpolation within the target bucket.
pub fn compute_percentiles(buckets: &[u64; IO_HIST_BUCKETS]) -> LatencyPercentiles {
    let total: u64 = buckets.iter().sum();
    if total == 0 {
        return LatencyPercentiles::default();
    }

    LatencyPercentiles {
        total_ops: total,
        p50_us: estimate_quantile(buckets, total, 0.50),
        p95_us: estimate_quantile(buckets, total, 0.95),
        p99_us: estimate_quantile(buckets, total, 0.99),
    }
}

fn estimate_quantile(buckets: &[u64; IO_HIST_BUCKETS], total: u64, q: f64) -> f64 {
    let target = (total as f64) * q;
    let mut cumulative = 0u64;
    for (idx, &count) in buckets.iter().enumerate() {
        if count == 0 {
            continue;
        }
        let next = cumulative + count;
        if (next as f64) >= target {
            let (low, high) = bucket_bounds_us(idx);
            let frac = ((target - cumulative as f64) / (count as f64)).clamp(0.0, 1.0);
            return low + frac * (high - low);
        }
        cumulative = next;
    }
    bucket_bounds_us(IO_HIST_BUCKETS - 1).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernpulse_common::latency_ns_to_bucket;

    #[test]
    fn empty_histogram_returns_zero_percentiles() {
        let hist = IoHistogramSnapshot::default();
        let p = hist.read_percentiles();
        assert_eq!(p.total_ops, 0);
        assert_eq!(p.p50_us, 0.0);
        assert_eq!(p.p99_us, 0.0);
    }

    #[test]
    fn computes_accurate_percentiles_and_deltas() {
        let mut h1 = IoHistogramSnapshot::default();
        // 90 ops at ~10 us, 9 ops at ~100 us, 1 op at ~10 ms
        h1.read_buckets[latency_ns_to_bucket(10_000)] = 90;
        h1.read_buckets[latency_ns_to_bucket(100_000)] = 9;
        h1.read_buckets[latency_ns_to_bucket(10_000_000)] = 1;

        let p = h1.read_percentiles();
        assert_eq!(p.total_ops, 100);
        assert!(p.p50_us >= 8.0 && p.p50_us <= 16.0, "p50={}", p.p50_us);
        assert!(p.p95_us >= 64.0 && p.p95_us <= 128.0, "p95={}", p.p95_us);
        assert!(p.p99_us >= 64.0 && p.p99_us <= 16384.0, "p99={}", p.p99_us);

        let mut h2 = h1.clone();
        h2.read_buckets[latency_ns_to_bucket(10_000)] += 50;
        let delta = h2.delta_since(&h1);
        assert_eq!(delta.read_buckets[latency_ns_to_bucket(10_000)], 50);
        assert_eq!(delta.read_buckets[latency_ns_to_bucket(100_000)], 0);
    }
}
