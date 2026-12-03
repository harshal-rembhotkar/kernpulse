use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncWriteExt, BufWriter};

use crate::events::EnrichedEvent;

/// Async structured NDJSON sink supporting stdout and/or size-rotated files.
pub struct NdjsonSink {
    stdout: Option<BufWriter<tokio::io::Stdout>>,
    file: Option<RotatingFileWriter>,
}

struct RotatingFileWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    written_bytes: u64,
    max_bytes: u64,
    max_files: usize,
}

impl RotatingFileWriter {
    async fn open(path: PathBuf, max_bytes: u64, max_files: usize) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await.with_context(|| {
                    format!("failed to create log directory {}", parent.display())
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
            .with_context(|| format!("failed to open NDJSON file {}", path.display()))?;
        let existing_len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            writer: BufWriter::new(file),
            written_bytes: existing_len,
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
        })
    }

    async fn write_line(&mut self, line: &[u8]) -> Result<()> {
        if self.written_bytes + (line.len() as u64) + 1 > self.max_bytes {
            self.rotate().await?;
        }
        self.writer.write_all(line).await?;
        self.writer.write_all(b"\n").await?;
        self.written_bytes += (line.len() as u64) + 1;
        Ok(())
    }

    async fn rotate(&mut self) -> Result<()> {
        self.writer.flush().await?;

        // Shift older backups: .N-1 -> .N ... .1 -> .2
        for idx in (1..self.max_files).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            if src.exists() {
                let _ = tokio::fs::rename(&src, &dst).await;
            }
        }
        let first = rotated_path(&self.path, 1);
        if self.path.exists() {
            tokio::fs::rename(&self.path, &first).await?;
        }

        let new_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .await?;
        self.writer = BufWriter::new(new_file);
        self.written_bytes = 0;
        Ok(())
    }

    async fn flush(&mut self) -> Result<()> {
        self.writer.flush().await?;
        Ok(())
    }
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

impl NdjsonSink {
    pub async fn new(
        emit_stdout: bool,
        file_path: Option<PathBuf>,
        max_bytes: u64,
        max_files: usize,
    ) -> Result<Self> {
        let stdout = emit_stdout.then(|| BufWriter::new(tokio::io::stdout()));
        let file = match file_path {
            Some(path) => Some(RotatingFileWriter::open(path, max_bytes, max_files).await?),
            None => None,
        };
        Ok(Self { stdout, file })
    }

    pub async fn emit(&mut self, event: &EnrichedEvent) -> Result<()> {
        if self.stdout.is_none() && self.file.is_none() {
            return Ok(());
        }
        let line = serde_json::to_vec(event)?;
        if let Some(out) = &mut self.stdout {
            out.write_all(&line).await?;
            out.write_all(b"\n").await?;
            out.flush().await?;
        }
        if let Some(f) = &mut self.file {
            f.write_line(&line).await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        if let Some(out) = &mut self.stdout {
            out.flush().await?;
        }
        if let Some(f) = &mut self.file {
            f.flush().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::ProcessContext;
    use crate::events::RawEvent;
    use kernpulse_common::{EventHeader, EventKind, ProcessExecEvent};

    #[tokio::test]
    async fn rotates_ndjson_file_when_max_bytes_exceeded() {
        let dir = std::env::temp_dir().join(format!("kernpulse-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("events.ndjson");

        let mut sink = NdjsonSink::new(false, Some(log_path.clone()), 1024, 3)
            .await
            .expect("create sink");

        let ev = EnrichedEvent::from_raw(
            RawEvent::ProcessExec(ProcessExecEvent {
                header: EventHeader {
                    kind: EventKind::ProcessExec as u32,
                    pid: 123,
                    ..EventHeader::zeroed()
                },
                ppid: 1,
                _pad: 0,
            }),
            ProcessContext::default(),
        );

        for _ in 0..20 {
            sink.emit(&ev).await.expect("emit");
        }
        sink.flush().await.expect("flush");

        assert!(log_path.exists());
        assert!(rotated_path(&log_path, 1).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
