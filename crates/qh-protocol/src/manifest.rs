//! Plugin manifest. Stored next to the plugin binary as `<name>.manifest.json`,
//! signed (detached) in `<name>.manifest.sig` = `{"key_id":..., "sig":...}` over the exact file bytes.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Privilege {
    /// Runs as the configured unprivileged account (Unix: dropped uid/gid).
    User,
    /// Runs with the agent's own privileges (root / SYSTEM).
    Elevated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionSpec {
    pub name: String,
    /// Does this action change the system? Mutating actions are only accepted from
    /// signed jobs and only when the host policy allows it; never from local schedules.
    #[serde(default)]
    pub mutating: bool,
    /// Declared output format, e.g. "cyclonedx-1.6", "json". The core validates it.
    #[serde(default = "default_output")]
    pub output: String,
    /// Upper bound for the action, in seconds. The core kills the plugin after this.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn default_output() -> String {
    "json".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    /// File name of the executable, relative to the plugin directory.
    /// May contain `{exe}` which expands to ".exe" on Windows and "" elsewhere.
    pub binary: String,
    /// Lowercase hex SHA-256 of the executable for each target OS ("linux", "windows", "macos").
    pub binary_sha256: std::collections::BTreeMap<String, String>,
    /// Supported OS families: "linux", "windows", "macos".
    pub os: Vec<String>,
    pub privilege: Privilege,
    /// Declared capabilities, e.g. "fs.read", "registry.read", "exec.pkgmgr", "net.outbound".
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub actions: Vec<ActionSpec>,
}

impl PluginManifest {
    pub fn action(&self, name: &str) -> Option<&ActionSpec> {
        self.actions.iter().find(|a| a.name == name)
    }

    pub fn binary_file_name(&self) -> String {
        let ext = if cfg!(windows) { ".exe" } else { "" };
        self.binary.replace("{exe}", ext)
    }
}

/// Detached signature file content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetachedSig {
    pub key_id: String,
    pub sig: String,
}

/// OS family of the running binary, in manifest vocabulary.
pub fn current_os() -> &'static str {
    match std::env::consts::OS {
        "linux" => "linux",
        "windows" => "windows",
        "macos" => "macos",
        other => other,
    }
}
