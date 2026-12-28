//! Plugin registry: loads only enabled plugins whose manifest is signed by a trusted key,
//! targets this OS, declares only allowed capabilities and whose files are not writable
//! by unprivileged users.

use crate::audit::Audit;
use crate::config::Config;
use qh_protocol::keys::{TrustStore, sha256_hex};
use qh_protocol::manifest::{DetachedSig, PluginManifest, current_os};
use qh_protocol::report::PluginInfo;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub manifest: PluginManifest,
    pub binary_path: PathBuf,
    pub binary_sha256: String,
}

impl LoadedPlugin {
    /// Re-hash the binary right before spawning it (it may have changed since load).
    pub fn verify_binary(&self) -> anyhow::Result<()> {
        let bytes = read_binary(&self.binary_path)?;
        let h = sha256_hex(&bytes);
        anyhow::ensure!(
            h == self.binary_sha256,
            "binary hash changed since load ({} != {})",
            h,
            self.binary_sha256
        );
        Ok(())
    }
}

/// Read a plugin program. Antivirus programs quarantine unknown programs: say so, or the operator
/// only sees "file not found".
fn read_binary(p: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(p).map_err(|e| {
        // 225, 226: ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
        let hint = if e.kind() == std::io::ErrorKind::NotFound {
            MISSING
        } else if cfg!(windows) && matches!(e.raw_os_error(), Some(225 | 226)) {
            ": blocked by the antivirus"
        } else {
            ""
        };
        anyhow::anyhow!("{}: {e}{hint}", p.display())
    })
}

pub const MISSING: &str = ": the program of the plugin is missing, perhaps removed by the antivirus (check its quarantine), restore it or install qhagent again";

#[derive(Debug, Default)]
pub struct Registry {
    pub plugins: BTreeMap<String, LoadedPlugin>,
    /// Enabled plugins that were not loaded, and why.
    pub refused: BTreeMap<String, String>,
}

impl Registry {
    pub fn load(cfg: &Config, trust: &TrustStore, audit: &Audit) -> Self {
        let mut reg = Registry::default();
        for name in &cfg.plugins.enabled {
            match load_one(cfg, trust, name) {
                Ok(lp) => {
                    audit.record(
                        "plugin.loaded",
                        json!({"plugin": name, "version": lp.manifest.version, "sha256": lp.binary_sha256,
                               "privilege": lp.manifest.privilege, "capabilities": lp.manifest.capabilities}),
                    );
                    reg.plugins.insert(name.clone(), lp);
                }
                Err(e) => {
                    tracing::warn!("plugin '{name}' not loaded: {e:#}");
                    audit.record(
                        "plugin.rejected",
                        json!({"plugin": name, "reason": format!("{e:#}")}),
                    );
                    reg.refused.insert(name.clone(), format!("{e:#}"));
                }
            }
        }
        reg
    }

    pub fn get(&self, name: &str) -> Option<&LoadedPlugin> {
        self.plugins.get(name)
    }

    pub fn info(&self) -> Vec<PluginInfo> {
        self.plugins
            .values()
            .map(|p| PluginInfo {
                name: p.manifest.name.clone(),
                version: p.manifest.version.clone(),
                actions: p.manifest.actions.iter().map(|a| a.name.clone()).collect(),
            })
            .collect()
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn load_one(cfg: &Config, trust: &TrustStore, name: &str) -> anyhow::Result<LoadedPlugin> {
    use anyhow::Context;
    anyhow::ensure!(valid_name(name), "invalid plugin name (allowed: [a-z0-9-])");
    let dir = &cfg.plugin_dir;
    let mpath = dir.join(format!("{name}.manifest.json"));
    let spath = dir.join(format!("{name}.manifest.sig"));

    if !cfg.plugins.insecure_skip_permission_check {
        check_secure(dir)?;
        check_secure(&mpath)?;
    }

    let mbytes = std::fs::read(&mpath).with_context(|| format!("reading {}", mpath.display()))?;
    let sig: DetachedSig = serde_json::from_slice(
        &std::fs::read(&spath).with_context(|| format!("reading {}", spath.display()))?,
    )
    .context("parsing signature file")?;
    trust
        .verify(&sig.key_id, &mbytes, &sig.sig)
        .context("manifest signature")?;

    let m: PluginManifest = serde_json::from_slice(&mbytes).context("parsing manifest")?;
    anyhow::ensure!(m.name == name, "manifest name '{}' != '{}'", m.name, name);
    let os = current_os();
    anyhow::ensure!(m.os.iter().any(|o| o == os), "plugin does not support {os}");
    for c in &m.capabilities {
        anyhow::ensure!(
            cfg.plugins.allowed_capabilities.iter().any(|a| a == c),
            "capability '{c}' not allowed on this host (plugins.allowed_capabilities)"
        );
    }
    let bin_name = m.binary_file_name();
    anyhow::ensure!(
        !bin_name.contains('/') && !bin_name.contains('\\') && !bin_name.contains(".."),
        "binary must be a plain file name"
    );
    let bin = dir.join(&bin_name);
    anyhow::ensure!(bin.try_exists().unwrap_or(true), "{}{MISSING}", bin.display());
    if !cfg.plugins.insecure_skip_permission_check {
        check_secure(&bin)?;
    }
    let expected = m
        .binary_sha256
        .get(os)
        .with_context(|| format!("manifest has no binary_sha256 for {os}"))?
        .to_lowercase();
    let actual =
        sha256_hex(&read_binary(&bin)?);
    anyhow::ensure!(
        actual == expected,
        "binary hash mismatch: manifest {expected}, file {actual}"
    );
    Ok(LoadedPlugin {
        manifest: m,
        binary_path: bin,
        binary_sha256: actual,
    })
}

/// Unix: file/dir must be owned by root or by the agent's own user, and not group/world writable.
#[cfg(unix)]
fn check_secure(p: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
    let me = nix::unistd::geteuid().as_raw();
    anyhow::ensure!(
        md.uid() == 0 || md.uid() == me,
        "{}: owned by uid {}, expected root or {me}",
        p.display(),
        md.uid()
    );
    anyhow::ensure!(
        md.mode() & 0o022 == 0,
        "{}: group/world writable (mode {:o})",
        p.display(),
        md.mode() & 0o7777
    );
    Ok(())
}

/// Windows: owned and writable only by SYSTEM, Administrators, TrustedInstaller or the agent's own
/// account.
#[cfg(windows)]
fn check_secure(p: &Path) -> anyhow::Result<()> {
    qh_winsec::check_secure(p, true).map_err(|e| anyhow::anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_named() {
        let p = std::env::temp_dir().join("qh-no-such-plugin.exe");
        let e = read_binary(&p).unwrap_err().to_string();
        assert!(e.contains("qh-no-such-plugin.exe") && e.contains("antivirus"), "{e}");
    }
}
