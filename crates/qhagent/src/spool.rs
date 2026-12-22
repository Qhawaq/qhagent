//! Store-and-forward queue of results. Written atomically (tmp + rename), uploaded oldest first,
//! deleted only after the server acknowledged. Survives restarts and network outages.

use qh_protocol::report::ResultEnvelope;
use std::path::{Path, PathBuf};

pub const MAX_FILES: usize = 1000;

pub struct Spool {
    dir: PathBuf,
}

impl Spool {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    pub fn put(&self, env: &ResultEnvelope) -> anyhow::Result<PathBuf> {
        let name = format!(
            "{}-{}.json",
            env.finished_at.format("%Y%m%dT%H%M%S%.3fZ"),
            env.result_id
        );
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let dst = self.dir.join(&name);
        std::fs::write(&tmp, serde_json::to_vec(env)?)?;
        std::fs::rename(&tmp, &dst)?;
        self.enforce_cap();
        Ok(dst)
    }

    /// Oldest first.
    pub fn list(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension().is_some_and(|e| e == "json")
                            && !p
                                .file_name()
                                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn read(&self, p: &Path) -> anyhow::Result<ResultEnvelope> {
        Ok(serde_json::from_slice(&std::fs::read(p)?)?)
    }

    pub fn remove(&self, p: &Path) {
        let _ = std::fs::remove_file(p);
    }

    fn enforce_cap(&self) {
        let v = self.list();
        if v.len() > MAX_FILES {
            for p in &v[..v.len() - MAX_FILES] {
                tracing::warn!("spool full, dropping oldest {}", p.display());
                let _ = std::fs::remove_file(p);
            }
        }
    }
}
