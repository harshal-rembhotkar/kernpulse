use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::EnrichmentConfig;

/// Enriched metadata resolved in user space for a PID/UID/cgroup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessContext {
    pub username: Option<String>,
    pub cmdline: Option<String>,
    pub workload: Option<String>,
}

/// Parsed workload identity extracted from a `/proc/<pid>/cgroup` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentity {
    pub runtime: &'static str,
    pub name: String,
}

impl WorkloadIdentity {
    pub fn display_label(&self) -> String {
        format!("{}:{}", self.runtime, self.name)
    }
}

struct CacheEntry<V> {
    value: V,
    inserted_at: Instant,
}

/// Bounded FIFO/LRU-style cache with TTL eviction to keep memory usage strictly bounded.
struct BoundedTtlCache<K, V> {
    map: HashMap<K, CacheEntry<V>>,
    order: VecDeque<K>,
    max_entries: usize,
    ttl: Duration,
}

impl<K: Eq + std::hash::Hash + Clone, V: Clone> BoundedTtlCache<K, V> {
    fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            map: HashMap::with_capacity(max_entries.min(1024)),
            order: VecDeque::with_capacity(max_entries.min(1024)),
            max_entries: max_entries.max(1),
            ttl,
        }
    }

    fn get(&mut self, key: &K) -> Option<V> {
        let now = Instant::now();
        if let Some(entry) = self.map.get(key) {
            if now.duration_since(entry.inserted_at) <= self.ttl {
                return Some(entry.value.clone());
            }
            self.map.remove(key);
        }
        None
    }

    fn insert(&mut self, key: K, value: V) {
        let now = Instant::now();
        if !self.map.contains_key(&key) {
            while self.map.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(
            key,
            CacheEntry {
                value,
                inserted_at: now,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Bounded, TTL-cached user-space enricher resolving `/proc/<pid>/cmdline`,
/// cgroup v2 container/Kubernetes/systemd workload names, and `/etc/passwd` usernames.
pub struct Enricher {
    enabled: bool,
    pid_cache: BoundedTtlCache<u32, (Option<String>, Option<String>)>,
    uid_cache: HashMap<u32, String>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Enricher {
    pub fn new(cfg: &EnrichmentConfig) -> Self {
        let uid_cache = load_passwd_map();
        Self {
            enabled: cfg.enable_procfs,
            pid_cache: BoundedTtlCache::new(cfg.max_entries, Duration::from_secs(cfg.ttl_secs)),
            uid_cache,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Resolves `ProcessContext` for `(pid, uid)`. Set `refresh` to `true` on `ProcessExec` so a
    /// freshly exec'd process does not inherit stale cached cmdline from before `execve`.
    pub fn enrich(&mut self, pid: u32, uid: u32, refresh: bool) -> ProcessContext {
        let username = self.uid_cache.get(&uid).cloned();
        if !self.enabled || pid == 0 {
            return ProcessContext {
                username,
                cmdline: None,
                workload: None,
            };
        }

        if !refresh {
            if let Some((cmdline, workload)) = self.pid_cache.get(&pid) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return ProcessContext {
                    username,
                    cmdline,
                    workload,
                };
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let cmdline = read_proc_cmdline(pid);
        let workload = read_proc_cgroup(pid)
            .and_then(|raw| parse_cgroup_workload(&raw))
            .map(|w| w.display_label());

        if cmdline.is_some() || workload.is_some() {
            self.pid_cache
                .insert(pid, (cmdline.clone(), workload.clone()));
        }

        ProcessContext {
            username,
            cmdline,
            workload,
        }
    }

    pub fn invalidate_pid(&mut self, pid: u32) {
        self.pid_cache.map.remove(&pid);
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        if total == 0 {
            1.0
        } else {
            (hits as f64) / (total as f64)
        }
    }
}

fn read_proc_cmdline(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for slice in raw.split(|&b| b == 0) {
        if !slice.is_empty() {
            parts.push(String::from_utf8_lossy(slice).into_owned());
        }
    }
    if parts.is_empty() {
        return None;
    }
    let mut joined = parts.join(" ");
    if joined.len() > 512 {
        joined.truncate(512);
        joined.push_str("...");
    }
    Some(joined)
}

fn read_proc_cgroup(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
}

fn load_passwd_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/etc/passwd") else {
        return map;
    };
    for line in content.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _pw = fields.next();
        let Some(uid_str) = fields.next() else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.insert(uid, name.to_string());
        }
    }
    map
}

/// Parses `/proc/<pid>/cgroup` content into a normalized container / Kubernetes / systemd workload identity.
pub fn parse_cgroup_workload(cgroup_content: &str) -> Option<WorkloadIdentity> {
    for line in cgroup_content.lines() {
        // Cgroup v2 lines start with "0::/..."
        let path = line.splitn(3, ':').nth(2)?;
        if path == "/" || path.is_empty() {
            continue;
        }

        // Kubernetes containerd / CRI-O / Docker under kubepods.slice
        if path.contains("kubepods") {
            let pod = path
                .split('/')
                .find(|seg| seg.contains("-pod") || seg.starts_with("pod"))
                .map(|seg| {
                    seg.trim_start_matches("kubepods-burstable-pod")
                        .trim_start_matches("kubepods-besteffort-pod")
                        .trim_start_matches("kubepods-pod")
                        .trim_start_matches("pod")
                        .trim_end_matches(".slice")
                });
            let last = path.rsplit('/').next().unwrap_or("");
            let short_cid = extract_short_container_id(last);
            let label = match (pod, short_cid) {
                (Some(p), Some(c)) if !p.is_empty() => format!("pod:{p}/{c}"),
                (_, Some(c)) => c,
                (Some(p), None) if !p.is_empty() => format!("pod:{p}"),
                _ => last.to_string(),
            };
            return Some(WorkloadIdentity {
                runtime: "k8s",
                name: label,
            });
        }

        let last = path.rsplit('/').next().unwrap_or("");
        if last.starts_with("docker-") || path.contains("/docker/") {
            let id = extract_short_container_id(last).unwrap_or_else(|| last.to_string());
            return Some(WorkloadIdentity {
                runtime: "docker",
                name: id,
            });
        }
        if last.starts_with("cri-containerd-") || path.contains("containerd") {
            let id = extract_short_container_id(last).unwrap_or_else(|| last.to_string());
            return Some(WorkloadIdentity {
                runtime: "containerd",
                name: id,
            });
        }
        if last.starts_with("crio-") {
            let id = extract_short_container_id(last).unwrap_or_else(|| last.to_string());
            return Some(WorkloadIdentity {
                runtime: "crio",
                name: id,
            });
        }
        if last.starts_with("libpod-") {
            let id = extract_short_container_id(last).unwrap_or_else(|| last.to_string());
            return Some(WorkloadIdentity {
                runtime: "podman",
                name: id,
            });
        }
        if last.ends_with(".service") || last.ends_with(".scope") {
            return Some(WorkloadIdentity {
                runtime: "systemd",
                name: last.to_string(),
            });
        }
    }
    None
}

fn extract_short_container_id(segment: &str) -> Option<String> {
    let trimmed = segment
        .trim_end_matches(".scope")
        .trim_end_matches(".service");
    let candidate = trimmed.rsplit('-').next().unwrap_or(trimmed);
    if candidate.len() >= 12 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(candidate[..12].to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_containerd_cgroup() {
        let cg = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b3c4d_5e6f.slice/cri-containerd-0123456789abcdef0123456789abcdef.scope\n";
        let id = parse_cgroup_workload(cg).expect("parsed");
        assert_eq!(id.runtime, "k8s");
        assert_eq!(id.name, "pod:1a2b3c4d_5e6f/0123456789ab");
    }

    #[test]
    fn parses_docker_and_systemd_cgroups() {
        let docker = "0::/system.slice/docker-abcdef1234567890abcdef1234567890.scope\n";
        let d = parse_cgroup_workload(docker).expect("docker");
        assert_eq!(d.runtime, "docker");
        assert_eq!(d.name, "abcdef123456");

        let sysd = "0::/system.slice/nginx.service\n";
        let s = parse_cgroup_workload(sysd).expect("systemd");
        assert_eq!(s.runtime, "systemd");
        assert_eq!(s.name, "nginx.service");
    }

    #[test]
    fn bounded_cache_evicts_oldest() {
        let mut cache = BoundedTtlCache::new(2, Duration::from_secs(60));
        cache.insert(1, "a");
        cache.insert(2, "b");
        cache.insert(3, "c");
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.get(&2), Some("b"));
        assert_eq!(cache.get(&3), Some("c"));
    }
}
