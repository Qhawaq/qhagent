//! Agent configuration (TOML).

use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Must match the CN of the client certificate (the server enforces it).
    pub agent_id: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_plugin_dir")]
    pub plugin_dir: PathBuf,
    /// Host policy: accept mutating actions (install/remove/patch) from signed jobs.
    #[serde(default)]
    pub allow_mutating: bool,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub server: Option<ServerConfig>,
    pub trust: TrustConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
    #[serde(default)]
    pub schedule: Vec<ScheduleEntry>,
    /// Directory of the loaded configuration file (passed to plugins: their policy files
    /// such as `pkg-policy.toml` live next to `agent.toml`). A signed configuration that sets
    /// `pkg_policy` points it at `<state_dir>/managed`.
    #[serde(skip)]
    pub config_dir: PathBuf,
    /// Path of the loaded agent.toml (to rebuild the base configuration).
    #[serde(skip)]
    pub config_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// e.g. "https://sccm.example.lan:8443"
    pub url: String,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    #[serde(default = "d60s", with = "humantime_serde")]
    pub poll_interval: Duration,
    #[serde(default = "d15s", with = "humantime_serde")]
    pub poll_jitter: Duration,
    #[serde(default = "d5m", with = "humantime_serde")]
    pub heartbeat_interval: Duration,
    #[serde(default = "d60s", with = "humantime_serde")]
    pub request_timeout: Duration,
    /// HTTP proxy with CONNECT, e.g. "http://proxy.lan:3128" (core v0.2). A proxy that inspects TLS
    /// breaks mutual TLS: the server name must be excluded from inspection.
    #[serde(default)]
    pub proxy: Option<String>,
    /// One-time enrollment token (core v0.2): when the client certificate does not exist yet,
    /// `run` enrolls with it first, then deletes the file.
    #[serde(default)]
    pub enroll_token_file: Option<PathBuf>,
    /// How often to ask whether the certificate request has been signed.
    #[serde(default = "d60s", with = "humantime_serde")]
    pub enroll_poll: Duration,
    /// A new signed configuration (or a renewed certificate) must be confirmed by a successful
    /// heartbeat within this time, or the previous one is restored.
    #[serde(default = "d15m", with = "humantime_serde")]
    pub confirm_window: Duration,
    /// Ask for a new certificate this long before the current one expires.
    #[serde(default = "d30d", with = "humantime_serde")]
    pub renew_before: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Public keys (base64) allowed to sign plugin manifests.
    pub plugin_keys: Vec<String>,
    /// Public keys (base64) allowed to sign jobs.
    #[serde(default)]
    pub job_keys: Vec<String>,
    /// Public keys (base64) allowed to sign agent configurations (core v0.2). Set only here, from
    /// the installation: a signed configuration can never change them.
    #[serde(default)]
    pub config_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    /// Only these plugins are loaded (and only if their manifest signature is valid).
    #[serde(default)]
    pub enabled: Vec<String>,
    /// Capabilities a plugin may declare on this host.
    #[serde(default = "default_caps")]
    pub allowed_capabilities: Vec<String>,
    /// Unix: account used for `privilege = "user"` plugins when the agent runs as root.
    #[serde(default)]
    pub unprivileged_user: Option<String>,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
    #[serde(default = "d10m", with = "humantime_serde")]
    pub default_timeout: Duration,
    #[serde(default = "d15s", with = "humantime_serde")]
    pub hello_timeout: Duration,
    /// Development only: skip ownership/permission checks on plugin files.
    #[serde(default)]
    pub insecure_skip_permission_check: bool,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            enabled: vec![],
            allowed_capabilities: default_caps(),
            unprivileged_user: None,
            max_output_bytes: default_max_output(),
            default_timeout: d10m(),
            hello_timeout: d15s(),
            insecure_skip_permission_check: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleEntry {
    pub plugin: String,
    pub action: String,
    #[serde(default)]
    pub params: Value,
    #[serde(with = "humantime_serde")]
    pub every: Duration,
    #[serde(default, with = "humantime_serde")]
    pub jitter: Duration,
    #[serde(default = "yes")]
    pub run_at_start: bool,
}

fn yes() -> bool {
    true
}
fn d15s() -> Duration {
    Duration::from_secs(15)
}
fn d15m() -> Duration {
    Duration::from_secs(900)
}
fn d30d() -> Duration {
    Duration::from_secs(30 * 86400)
}
fn d60s() -> Duration {
    Duration::from_secs(60)
}
fn d5m() -> Duration {
    Duration::from_secs(300)
}
fn d10m() -> Duration {
    Duration::from_secs(600)
}
fn default_max_output() -> usize {
    64 * 1024 * 1024
}
/// Read-only capabilities are allowed by default; mutating ones must be granted per host.
fn default_caps() -> Vec<String> {
    [
        "fs.read",
        "registry.read",
        "wmi.read",
        "wua.read",
        "proc.exec",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[cfg(windows)]
fn default_state_dir() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\qhagent\state")
}
#[cfg(not(windows))]
fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/qhagent")
}
#[cfg(windows)]
fn default_plugin_dir() -> PathBuf {
    PathBuf::from(r"C:\Program Files\qhagent\plugins")
}
#[cfg(not(windows))]
fn default_plugin_dir() -> PathBuf {
    PathBuf::from("/usr/lib/qhagent/plugins")
}
#[cfg(windows)]
pub fn default_config_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\qhagent\agent.toml")
}
#[cfg(not(windows))]
pub fn default_config_path() -> PathBuf {
    PathBuf::from("/etc/qhagent/agent.toml")
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        use anyhow::Context;
        let s =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut c: Config =
            toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))?;
        c.validate()?;
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        c.config_dir = abs.parent().map(Path::to_path_buf).unwrap_or_default();
        c.config_path = abs;
        Ok(c)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.agent_id.is_empty()
                && self.agent_id.len() <= 128
                && self
                    .agent_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)),
            "agent_id must be 1..128 chars of [A-Za-z0-9-_.]"
        );
        anyhow::ensure!(
            !self.trust.plugin_keys.is_empty(),
            "trust.plugin_keys is empty: no plugin could ever load"
        );
        if let Some(s) = &self.server {
            anyhow::ensure!(s.url.starts_with("https://"), "server.url must be https://");
            if let Some(p) = &s.proxy {
                anyhow::ensure!(p.starts_with("http://") || p.starts_with("https://"), "server.proxy must be http://host:port (CONNECT proxy)");
            }
            anyhow::ensure!(s.confirm_window >= Duration::from_secs(10), "server.confirm_window must be at least 10s");
            anyhow::ensure!(s.enroll_poll >= Duration::from_secs(1), "server.enroll_poll must be at least 1s");
        }
        for e in &self.schedule {
            anyhow::ensure!(
                e.every >= Duration::from_secs(60),
                "schedule {}/{}: 'every' must be >= 60s",
                e.plugin,
                e.action
            );
        }
        Ok(())
    }

    pub fn audit_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }
    pub fn spool_dir(&self) -> PathBuf {
        self.state_dir.join("spool")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.state_dir.join("run")
    }
    pub fn replay_path(&self) -> PathBuf {
        self.state_dir.join("seen_jobs.json")
    }
    pub fn managed_dir(&self) -> PathBuf {
        self.state_dir.join("managed")
    }
}

/// The example with the paths of this system (literal strings on Windows: no escapes).
pub fn example() -> String {
    if !cfg!(windows) {
        return EXAMPLE.to_string();
    }
    let lines = EXAMPLE.lines().filter(|l| !l.starts_with("unprivileged_user")).map(|l| {
        let l = l.replace("\"/var/lib/qhagent\"", r"'C:\ProgramData\qhagent\state'").replace("\"/usr/lib/qhagent/plugins\"", r"'C:\Program Files\qhagent\plugins'");
        match l.split_once("\"/etc/qhagent/") {
            Some((a, b)) => format!(r"{a}'C:\ProgramData\qhagent\{}", b.replacen('"', "'", 1)),
            None => l,
        }
    });
    lines.map(|l| l + "\n").collect()
}

const EXAMPLE: &str = r#"# qhagent configuration
agent_id = "pc01.site1"            # must equal the CN of client_cert
# state_dir  = "/var/lib/qhagent"
# plugin_dir = "/usr/lib/qhagent/plugins"
allow_mutating = false               # true = accept signed install/remove/patch jobs

[server]                              # omit the whole section to run offline (results stay in spool)
url = "https://sccm.example.lan:8443"
ca_cert = "/etc/qhagent/ca.pem"
client_cert = "/etc/qhagent/agent.pem"
client_key = "/etc/qhagent/agent.key"
poll_interval = "60s"
poll_jitter = "15s"
heartbeat_interval = "5m"
# proxy = "http://proxy.lan:3128"     # CONNECT proxy; it must not inspect TLS towards the server
# enroll_token_file = "/etc/qhagent/enroll.token"   # first start: enroll with this one-time token
# enroll_poll = "60s"                # how often to check whether the certificate was signed
# confirm_window = "15m"             # a new signed configuration / certificate must be confirmed by a heartbeat
# renew_before = "30d"               # certificate renewal request this long before expiry

[trust]
plugin_keys = ["<base64 ed25519 public key>"]   # qhctl keygen
job_keys    = ["<base64 ed25519 public key>"]
# config_keys = ["<base64 ed25519 public key>"]  # signed configurations (security-officer); only from here

[plugins]
enabled = ["hello"]
allowed_capabilities = ["fs.read", "registry.read", "wmi.read", "wua.read", "proc.exec"]
unprivileged_user = "qhagent-plugin"  # Unix: account for privilege="user" plugins
default_timeout = "10m"

[[schedule]]
plugin = "hello"
action = "ping"
every = "1h"
jitter = "5m"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_is_valid() {
        let c: Config = toml::from_str(&example()).unwrap();
        c.validate().unwrap();
        let ca = c.server.unwrap().ca_cert;
        assert!(ca.is_absolute() && ca.ends_with("ca.pem"), "{}", ca.display());
    }
}
