//! Replay protection: remembers every executed job id until the job's own expiry.
//! Since jobs cannot be valid for longer than MAX_JOB_WINDOW, the store stays small.

use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub struct ReplayStore {
    path: PathBuf,
    seen: Mutex<HashMap<Uuid, DateTime<Utc>>>,
}

impl ReplayStore {
    pub fn open(path: &Path) -> Self {
        let seen = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            seen: Mutex::new(seen),
        }
    }

    /// Returns false if the job id was already seen. Persists before returning true,
    /// so a crash right after cannot lead to a second execution.
    pub fn check_and_insert(&self, id: Uuid, expires: DateTime<Utc>) -> anyhow::Result<bool> {
        let mut g = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now();
        g.retain(|_, exp| *exp > now - chrono::Duration::hours(1));
        if g.contains_key(&id) {
            return Ok(false);
        }
        g.insert(id, expires);
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(&*g)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(true)
    }
}
