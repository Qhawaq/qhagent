//! Append-only, hash-chained audit log (JSON lines).
//!
//! Each entry carries `prev` (hash of the previous entry) and `hash` =
//! SHA-256(prev | seq | ts | event | data-json). Editing or deleting a line in the middle
//! breaks the chain, which `qhagent audit-verify` detects. (Truncating the tail is only
//! detectable against the copy shipped to the server: every entry is also logged via tracing.)

use chrono::{SecondsFormat, Utc};
use qh_protocol::keys::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub event: String,
    pub data: Value,
    pub prev: String,
    pub hash: String,
}

fn compute(prev: &str, seq: u64, ts: &str, event: &str, data: &Value) -> String {
    sha256_hex(
        format!(
            "{prev}|{seq}|{ts}|{event}|{}",
            serde_json::to_string(data).unwrap_or_default()
        )
        .as_bytes(),
    )
}

struct State {
    file: File,
    prev: String,
    seq: u64,
}

pub struct Audit {
    path: PathBuf,
    st: Mutex<State>,
}

impl Audit {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let (prev, seq) = match File::open(path) {
            Ok(f) => {
                let mut last = None;
                for line in BufReader::new(f).lines() {
                    let line = line?;
                    if !line.trim().is_empty() {
                        last = Some(line);
                    }
                }
                match last {
                    Some(l) => {
                        let e: Entry = serde_json::from_str(&l)?;
                        (e.hash, e.seq + 1)
                    }
                    None => (GENESIS.to_string(), 0),
                }
            }
            Err(_) => (GENESIS.to_string(), 0),
        };
        let mut oo = OpenOptions::new();
        oo.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            oo.mode(0o600);
        }
        let file = oo.open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            st: Mutex::new(State { file, prev, seq }),
        })
    }

    pub fn record(&self, event: &str, data: Value) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let hash = compute(&st.prev, st.seq, &ts, event, &data);
        let e = Entry {
            seq: st.seq,
            ts,
            event: event.to_string(),
            data,
            prev: st.prev.clone(),
            hash: hash.clone(),
        };
        let line = serde_json::to_string(&e).unwrap_or_default();
        tracing::info!(target: "audit", seq = e.seq, event = %e.event, data = %serde_json::to_string(&e.data).unwrap_or_default());
        if let Err(err) = writeln!(st.file, "{line}").and_then(|_| st.file.sync_data()) {
            tracing::error!("audit write failed ({}): {err}", self.path.display());
            return;
        }
        st.prev = hash;
        st.seq += 1;
    }
}

/// Verify the whole chain. Returns the number of entries.
pub fn verify(path: &Path) -> anyhow::Result<u64> {
    let f = File::open(path)?;
    let mut prev = GENESIS.to_string();
    let mut n = 0u64;
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let e: Entry = serde_json::from_str(&line)
            .map_err(|err| anyhow::anyhow!("line {}: invalid json: {err}", i + 1))?;
        anyhow::ensure!(
            e.seq == n,
            "line {}: sequence gap (expected {n}, found {})",
            i + 1,
            e.seq
        );
        anyhow::ensure!(
            e.prev == prev,
            "line {}: chain broken (prev mismatch)",
            i + 1
        );
        let h = compute(&e.prev, e.seq, &e.ts, &e.event, &e.data);
        anyhow::ensure!(h == e.hash, "line {}: entry altered (hash mismatch)", i + 1);
        prev = e.hash;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chain_detects_tamper() {
        let dir = std::env::temp_dir().join(format!("qhaudit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("a.jsonl");
        {
            let a = Audit::open(&p).unwrap();
            a.record("x", serde_json::json!({"n": 1}));
            a.record("y", serde_json::json!({"n": 2}));
        }
        {
            // reopen continues the chain
            let a = Audit::open(&p).unwrap();
            a.record("z", serde_json::json!({"n": 3}));
        }
        assert_eq!(verify(&p).unwrap(), 3);
        let s = std::fs::read_to_string(&p)
            .unwrap()
            .replace("\"n\":2", "\"n\":9");
        std::fs::write(&p, s).unwrap();
        assert!(verify(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
