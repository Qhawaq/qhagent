//! Signed configuration (core v0.2a) on the agent side.
//!
//! `agent.toml` stays the base (written by the installation, root only). A signed configuration
//! (`qh-agent-config/1`) is stored verbatim in `<state_dir>/managed.json` and laid over it at every
//! start, after its signature has been checked again with `trust.config_keys` (which only
//! `agent.toml` can set). Fields it does not set keep the local value.
//!
//! A new configuration is applied in trial: the previous one is kept, the agent restarts with the new
//! one, and the first successful heartbeat confirms it. If none succeeds within
//! `server.confirm_window` (default 15 min) the previous one comes back on its own, and the refused
//! generation is reported to the server: on a host nobody can reach, a wrong configuration without
//! a way back would mean sending a technician.
//!
//! The same trial protects a renewed client certificate.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use crate::config::{Config, ScheduleEntry};
use anyhow::Context;
use chrono::{DateTime, Utc};
use qh_protocol::config::{AgentConfigSpec, ConfigReport, ManagedSettings, Rejected, SignedConfig};
use qh_protocol::keys::TrustStore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trial {
    /// "config" or "cert"
    pub kind: String,
    pub generation: u64,
    pub started_at: DateTime<Utc>,
    /// Config: there was a configuration before this one (restore it) or not (remove).
    pub had_previous: bool,
}

/// What the agent runs with, regarding signed configuration.
#[derive(Debug, Clone, Default)]
pub struct Managed {
    pub generation: u64,
    pub spec: Option<AgentConfigSpec>,
    pub trial: Option<Trial>,
    pub last_rejected: Option<Rejected>,
    /// The stored configuration could not be used (signature, key removed from agent.toml…).
    pub load_error: Option<String>,
}

impl Managed {
    pub fn report(&self) -> ConfigReport {
        ConfigReport {
            generation: self.generation,
            state: if self.trial.as_ref().is_some_and(|t| t.kind == "config") { "trial".into() } else { "ok".into() },
            last_rejected: self.last_rejected.clone(),
        }
    }
}

fn p(cfg: &Config, name: &str) -> PathBuf {
    cfg.state_dir.join(name)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// Write a file atomically (temporary file + rename). Mode 0600 becomes, on Windows, a list of its
/// own for SYSTEM and Administrators.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(mode);
        }
        let mut f = o.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        #[cfg(windows)]
        if mode == 0o600 {
            qh_winsec::protect_file(&tmp).with_context(|| format!("protecting {}", tmp.display()))?; // before the content
        }
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(())
}

/// Lay `settings` over `cfg` (fields that are `None` keep the local value) and validate the result.
pub fn overlay(cfg: &mut Config, s: &ManagedSettings) -> anyhow::Result<()> {
    if let Some(v) = s.allow_mutating {
        cfg.allow_mutating = v;
    }
    if let Some(v) = &s.job_keys {
        cfg.trust.job_keys = v.clone();
    }
    if let Some(v) = &s.plugins_enabled {
        cfg.plugins.enabled = v.clone();
    }
    if let Some(v) = &s.allowed_capabilities {
        cfg.plugins.allowed_capabilities = v.clone();
    }
    if let Some(v) = &s.schedule {
        cfg.schedule = v.iter().map(|e| ScheduleEntry {
            plugin: e.plugin.clone(),
            action: e.action.clone(),
            params: e.params.clone(),
            every: Duration::from_secs(e.every_secs),
            jitter: Duration::from_secs(e.jitter_secs),
            run_at_start: e.run_at_start,
        }).collect();
    }
    if let Some(text) = &s.pkg_policy {
        // plugins read their policy files from QHAGENT_CONFIG_DIR: a directory owned by root under
        // the state dir, never writable by anyone else (the pkg plugin checks ownership and mode)
        let dir = cfg.managed_dir();
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        }
        let f = dir.join("pkg-policy.toml");
        if std::fs::read_to_string(&f).ok().as_deref() != Some(text.as_str()) {
            write_atomic(&f, text.as_bytes(), 0o644)?;
        }
        cfg.config_dir = dir;
    }
    TrustStore::from_b64_list(&cfg.trust.job_keys).context("job_keys of the signed configuration")?;
    cfg.validate()
}

fn config_trust(cfg: &Config) -> anyhow::Result<TrustStore> {
    TrustStore::from_b64_list(&cfg.trust.config_keys).context("trust.config_keys")
}

/// Load the stored signed configuration and lay it over `cfg` (every command does this at start).
/// A stored configuration that no longer verifies is not used, and the error is reported.
pub fn load(cfg: &mut Config) -> Managed {
    let mut m = Managed {
        trial: read_json(&p(cfg, "managed-trial.json")),
        last_rejected: read_json(&p(cfg, "managed-rejected.json")),
        ..Default::default()
    };
    let Some(sc) = read_json::<SignedConfig>(&p(cfg, "managed.json")) else { return m };
    let verified = config_trust(cfg).and_then(|t| sc.verify_stored(&t, &cfg.agent_id).map_err(anyhow::Error::from));
    match verified {
        Ok(spec) => {
            let mut c2 = cfg.clone();
            match overlay(&mut c2, &spec.settings) {
                Ok(()) => {
                    *cfg = c2;
                    m.generation = spec.generation;
                    m.spec = Some(spec);
                }
                Err(e) => m.load_error = Some(format!("stored configuration {} cannot be applied: {e:#}", spec.generation)),
            }
        }
        Err(e) => m.load_error = Some(format!("stored configuration not used: {e:#}")),
    }
    if let Some(e) = &m.load_error {
        tracing::error!("{e} (running with agent.toml only)");
    }
    m
}

/// Check a configuration just received and install it in trial. Ok(true): installed, the caller must
/// restart. Ok(false): not newer than what we have, ignored. Err: refused (recorded, reported).
pub fn accept(cfg_running: &Config, m: &Managed, sc: &SignedConfig) -> anyhow::Result<bool> {
    let trust = config_trust(cfg_running)?;
    let peek = sc.decode_unverified().ok().map(|s| s.generation).unwrap_or(0);
    let floor = m.generation.max(m.last_rejected.as_ref().map(|r| r.generation).unwrap_or(0));
    if peek <= floor {
        return Ok(false);
    }
    let r = (|| -> anyhow::Result<AgentConfigSpec> {
        anyhow::ensure!(m.trial.is_none(), "another change is still in trial");
        let spec = sc.verify_new(&trust, &cfg_running.agent_id, Utc::now()).map_err(|e| anyhow::anyhow!("{e}"))?;
        // the base is agent.toml as it is on disk, not the configuration in use
        let mut base = Config::load(&cfg_running.config_path)?;
        overlay(&mut base, &spec.settings)?;
        Ok(spec)
    })();
    let spec = match r {
        Ok(s) => s,
        Err(e) => {
            record_rejected(cfg_running, peek, &format!("{e:#}"));
            return Err(e);
        }
    };
    let cur = p(cfg_running, "managed.json");
    let prev = p(cfg_running, "managed.prev.json");
    let had_previous = cur.exists();
    if had_previous {
        std::fs::copy(&cur, &prev).context("keeping the previous configuration")?;
    }
    let trial = Trial { kind: "config".into(), generation: spec.generation, started_at: Utc::now(), had_previous };
    write_atomic(&p(cfg_running, "managed-trial.json"), &serde_json::to_vec(&trial)?, 0o600)?;
    write_atomic(&cur, &serde_json::to_vec_pretty(sc)?, 0o600)?;
    Ok(true)
}

pub fn record_rejected(cfg: &Config, generation: u64, reason: &str) {
    let r = Rejected { generation, reason: reason.chars().take(500).collect(), at: Utc::now() };
    if let Err(e) = serde_json::to_vec(&r).map_err(anyhow::Error::from).and_then(|b| write_atomic(&p(cfg, "managed-rejected.json"), &b, 0o600)) {
        tracing::error!("recording the refused configuration: {e:#}");
    }
}

/// The first successful heartbeat after a change: keep it.
pub fn confirm(cfg: &Config, t: &Trial) {
    match t.kind.as_str() {
        "cert" => {
            let sc = cfg.server.as_ref().expect("server");
            let _ = std::fs::remove_file(old(&sc.client_cert));
            let _ = std::fs::remove_file(old(&sc.client_key));
        }
        _ => {
            let _ = std::fs::remove_file(p(cfg, "managed.prev.json"));
        }
    }
    let _ = std::fs::remove_file(p(cfg, "managed-trial.json"));
}

/// No successful heartbeat in time: put the previous state back. The caller restarts.
pub fn rollback(cfg: &Config, t: &Trial, reason: &str) -> anyhow::Result<()> {
    match t.kind.as_str() {
        "cert" => {
            let sc = cfg.server.as_ref().context("server")?;
            std::fs::rename(old(&sc.client_key), &sc.client_key).context("restoring the previous key")?;
            std::fs::rename(old(&sc.client_cert), &sc.client_cert).context("restoring the previous certificate")?;
        }
        _ => {
            let cur = p(cfg, "managed.json");
            if t.had_previous {
                std::fs::rename(p(cfg, "managed.prev.json"), &cur).context("restoring the previous configuration")?;
            } else {
                let _ = std::fs::remove_file(&cur);
            }
            record_rejected(cfg, t.generation, reason);
        }
    }
    let _ = std::fs::remove_file(p(cfg, "managed-trial.json"));
    Ok(())
}

pub fn old(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".old");
    PathBuf::from(s)
}

pub fn next(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".next");
    PathBuf::from(s)
}

/// Install a renewed certificate (files `<cert>.next`, `<key>.next`) in trial: the current ones are
/// kept as `.old` until a heartbeat with the new ones succeeds.
pub fn start_cert_trial(cfg: &Config) -> anyhow::Result<()> {
    let sc = cfg.server.as_ref().context("server")?;
    std::fs::copy(&sc.client_cert, old(&sc.client_cert))?;
    std::fs::copy(&sc.client_key, old(&sc.client_key))?;
    #[cfg(windows)]
    qh_winsec::protect_file(&old(&sc.client_key))?;
    let trial = Trial { kind: "cert".into(), generation: 0, started_at: Utc::now(), had_previous: true };
    write_atomic(&p(cfg, "managed-trial.json"), &serde_json::to_vec(&trial)?, 0o600)?;
    std::fs::rename(next(&sc.client_key), &sc.client_key)?;
    std::fs::rename(next(&sc.client_cert), &sc.client_cert)?;
    Ok(())
}

/// Start the agent again: the new configuration or certificate is read from scratch.
/// Unix: this process is replaced by a fresh one (same arguments, same PID under systemd).
#[cfg(unix)]
pub async fn restart() -> ! {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().expect("current executable");
    tracing::info!("restarting the agent");
    let e = std::process::Command::new(exe).args(std::env::args_os().skip(1)).exec();
    tracing::error!("restart failed: {e}; leaving it to the service manager");
    std::process::exit(75);
}

/// Windows: the run loop (`run_until`) drops everything and begins again in this same process, so
/// the service manager does not see a failure. The caller never continues.
#[cfg(windows)]
pub async fn restart() -> ! {
    tracing::info!("restarting the agent");
    RESTART.notify_one();
    loop {
        std::future::pending::<()>().await;
    }
}

#[cfg(windows)]
static RESTART: tokio::sync::Notify = tokio::sync::Notify::const_new();

#[cfg(windows)]
pub async fn restart_requested() {
    RESTART.notified().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use qh_protocol::config::ManagedSchedule;

    fn base(dir: &Path) -> Config {
        let p = dir.join("agent.toml");
        std::fs::write(&p, format!("agent_id = \"a1\"\nstate_dir = '{}'\nallow_mutating = true\n[trust]\nplugin_keys = [\"{}\"]\njob_keys = []\n[plugins]\nenabled = [\"hello\"]\n[[schedule]]\nplugin = \"hello\"\naction = \"ping\"\nevery = \"1h\"\n",
            dir.join("state").display(), qh_protocol::keys::encode_verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).verifying_key()))).unwrap();
        Config::load(&p).unwrap()
    }

    #[test]
    fn overlay_sets_only_what_it_names() {
        let d = std::env::temp_dir().join(format!("qh-managed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let mut c = base(&d);
        let k = qh_protocol::keys::encode_verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]).verifying_key());
        overlay(&mut c, &ManagedSettings { allow_mutating: Some(false), job_keys: Some(vec![k.clone()]), ..Default::default() }).unwrap();
        assert!(!c.allow_mutating);
        assert_eq!(c.trust.job_keys, vec![k]);
        assert_eq!(c.plugins.enabled, vec!["hello".to_string()], "not named: local value kept");
        assert_eq!(c.schedule.len(), 1);
        overlay(&mut c, &ManagedSettings {
            schedule: Some(vec![ManagedSchedule { plugin: "patch-os".into(), action: "scan".into(), params: serde_json::Value::Null, every_secs: 7200, jitter_secs: 60, run_at_start: false }]),
            pkg_policy: Some("[internal]\napt_uris = [\"http://x\"]\n".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!((c.schedule[0].plugin.as_str(), c.schedule[0].every), ("patch-os", Duration::from_secs(7200)));
        assert_eq!(c.config_dir, c.managed_dir());
        assert!(std::fs::read_to_string(c.managed_dir().join("pkg-policy.toml")).unwrap().contains("apt_uris"));
        // invalid key in the overlay: refused, the configuration in use is not touched
        let mut c2 = c.clone();
        assert!(overlay(&mut c2, &ManagedSettings { job_keys: Some(vec!["x".into()]), ..Default::default() }).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
