//! Signed agent configuration (`qh-agent-config/1`, core v0.2) and enrollment messages.
//!
//! A configuration document targets exactly one agent and carries a generation number that must
//! grow: the agent refuses anything not newer than what it has applied or rolled back.
//! It is signed by a *configuration* key (`trust.config_keys`), a class separate from the job keys:
//! changing which keys an agent trusts is a privilege escalation and must not be possible with a
//! job key.
//!
//! What it may change is deliberately limited ([`ManagedSettings`]): job keys, mutating policy,
//! plugins, capabilities, schedules, `pkg-policy.toml`. Never the server URL, the CA, the plugin
//! keys or the configuration keys themselves: those change only by reinstalling the package, so a
//! stolen configuration key cannot take a host away. Every field is optional: absent = the local
//! `agent.toml` value stays. Unknown fields are refused, so an older agent never silently ignores
//! a setting it does not understand.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use crate::keys::{self, KeyError, TrustStore};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA: &str = "qh-agent-config/1";

/// Longest acceptance window of a configuration (same rule as jobs).
pub const MAX_CONFIG_WINDOW_SECS: i64 = 7 * 24 * 3600;
pub const MAX_PKG_POLICY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedSchedule {
    pub plugin: String,
    pub action: String,
    #[serde(default)]
    pub params: Value,
    pub every_secs: u64,
    #[serde(default)]
    pub jitter_secs: u64,
    #[serde(default = "yes")]
    pub run_at_start: bool,
}

fn yes() -> bool {
    true
}

/// Settings a signed configuration may set. `None` = keep the local value.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_mutating: Option<bool>,
    /// Replaces `trust.job_keys` (base64 Ed25519 public keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_keys: Option<Vec<String>>,
    /// Replaces `plugins.enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugins_enabled: Option<Vec<String>>,
    /// Replaces `plugins.allowed_capabilities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_capabilities: Option<Vec<String>>,
    /// Replaces every `[[schedule]]` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Vec<ManagedSchedule>>,
    /// Content of `pkg-policy.toml` (TOML text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_policy: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{0}")]
    Invalid(String),
}

fn bad(m: impl Into<String>) -> SettingsError {
    SettingsError::Invalid(m.into())
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

impl ManagedSettings {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Checks both sides apply before anything is signed or applied.
    pub fn validate(&self) -> Result<(), SettingsError> {
        if let Some(k) = &self.job_keys {
            anyhow_like(k.len() <= 64, "job_keys: at most 64 keys")?;
            for x in k {
                keys::parse_verifying_key(x).map_err(|e| bad(format!("job_keys: {e}")))?;
            }
        }
        if let Some(p) = &self.plugins_enabled {
            for n in p {
                anyhow_like(valid_name(n), &format!("plugins_enabled: invalid plugin name {n:?}"))?;
            }
        }
        if let Some(c) = &self.allowed_capabilities {
            for n in c {
                anyhow_like(valid_name(n), &format!("allowed_capabilities: invalid capability {n:?}"))?;
            }
        }
        if let Some(s) = &self.schedule {
            anyhow_like(s.len() <= 64, "schedule: at most 64 entries")?;
            for e in s {
                anyhow_like(valid_name(&e.plugin) && valid_name(&e.action), "schedule: invalid plugin/action name")?;
                anyhow_like(e.every_secs >= 60, &format!("schedule {}/{}: every_secs must be >= 60", e.plugin, e.action))?;
                anyhow_like(e.jitter_secs <= e.every_secs, &format!("schedule {}/{}: jitter_secs above every_secs", e.plugin, e.action))?;
            }
        }
        if let Some(p) = &self.pkg_policy {
            anyhow_like(p.len() <= MAX_PKG_POLICY_BYTES, "pkg_policy larger than 16 KiB")?;
            toml::from_str::<toml::Value>(p).map_err(|e| bad(format!("pkg_policy is not valid TOML: {e}")))?;
        }
        Ok(())
    }
}

fn anyhow_like(c: bool, m: &str) -> Result<(), SettingsError> {
    if c { Ok(()) } else { Err(bad(m)) }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfigSpec {
    pub schema: String,
    pub config_id: uuid::Uuid,
    pub agent_id: String,
    pub generation: u64,
    pub issued_at: DateTime<Utc>,
    /// Acceptance window: the agent applies the document only inside it. Once applied it stays.
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub approved_by: String,
    pub settings: ManagedSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedConfig {
    pub key_id: String,
    /// base64(JSON bytes of AgentConfigSpec)
    pub payload: String,
    pub sig: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("invalid payload encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported schema {0:?}")]
    Schema(String),
    #[error("configuration is for agent {0:?}")]
    WrongAgent(String),
    #[error("acceptance window too long ({0} s)")]
    WindowTooLong(i64),
    #[error("not yet valid (not_before {0})")]
    NotYetValid(DateTime<Utc>),
    #[error("expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("settings: {0}")]
    Settings(#[from] SettingsError),
}

impl SignedConfig {
    pub fn sign(spec: &AgentConfigSpec, key: &SigningKey) -> Result<Self, ConfigError> {
        let bytes = serde_json::to_vec(spec)?;
        Ok(Self { key_id: keys::key_id(&key.verifying_key()), payload: B64.encode(&bytes), sig: keys::sign_b64(key, &bytes) })
    }

    /// Signature, schema, target and settings. Used when loading the stored configuration at start
    /// (the acceptance window applies only when a new document arrives: see [`Self::verify_new`]).
    pub fn verify_stored(&self, trust: &TrustStore, agent_id: &str) -> Result<AgentConfigSpec, ConfigError> {
        let bytes = B64.decode(self.payload.trim())?;
        trust.verify(&self.key_id, &bytes, &self.sig)?;
        let spec: AgentConfigSpec = serde_json::from_slice(&bytes)?;
        if spec.schema != SCHEMA {
            return Err(ConfigError::Schema(spec.schema));
        }
        if spec.agent_id != agent_id {
            return Err(ConfigError::WrongAgent(spec.agent_id));
        }
        spec.settings.validate()?;
        Ok(spec)
    }

    /// Everything of [`Self::verify_stored`] plus the acceptance window.
    pub fn verify_new(&self, trust: &TrustStore, agent_id: &str, now: DateTime<Utc>) -> Result<AgentConfigSpec, ConfigError> {
        let spec = self.verify_stored(trust, agent_id)?;
        let w = (spec.expires_at - spec.not_before).num_seconds();
        if w > MAX_CONFIG_WINDOW_SECS {
            return Err(ConfigError::WindowTooLong(w));
        }
        if now + chrono::Duration::seconds(crate::job::CLOCK_SKEW_SECS) < spec.not_before {
            return Err(ConfigError::NotYetValid(spec.not_before));
        }
        if now > spec.expires_at {
            return Err(ConfigError::Expired(spec.expires_at));
        }
        Ok(spec)
    }

    /// Decode without verifying (the server reads the payload of what it is about to verify).
    pub fn decode_unverified(&self) -> Result<AgentConfigSpec, ConfigError> {
        Ok(serde_json::from_slice(&B64.decode(self.payload.trim())?)?)
    }
}

/// State of the signed configuration, reported in the heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfigReport {
    /// Generation in use (0 = none: only agent.toml).
    pub generation: u64,
    /// "ok" | "trial" (applied, waiting for a successful heartbeat to confirm)
    pub state: String,
    /// The last document refused or rolled back, with the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rejected: Option<Rejected>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rejected {
    pub generation: u64,
    pub reason: String,
    pub at: DateTime<Utc>,
}

// ---------- enrollment (POST /api/v1/enroll, /api/v1/enroll/status: no client certificate) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub agent_id: String,
    /// One-time token given by the operator (`qh-server enroll token`).
    pub token: String,
    /// PKCS#10, PEM. Subject CN = agent_id.
    pub csr_pem: String,
    pub hostname: String,
    pub os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollStatusRequest {
    pub agent_id: String,
    pub token: String,
}

/// Answer of both enrollment endpoints and of the renewal endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollStatus {
    pub request_id: i64,
    /// pending | issued | rejected
    pub state: String,
    /// SHA-256 of the public key (SubjectPublicKeyInfo, DER) the server holds for this request.
    pub spki_sha256: String,
    /// Issued certificate with its chain (leaf first), PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// POST /api/v1/agent/renew (mTLS): a new key for the same agent, signed offline like an enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub agent_id: String,
    pub csr_pem: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(agent: &str, settings: ManagedSettings) -> AgentConfigSpec {
        let now = Utc::now();
        AgentConfigSpec {
            schema: SCHEMA.into(), config_id: uuid::Uuid::new_v4(), agent_id: agent.into(), generation: 1,
            issued_at: now, not_before: now, expires_at: now + chrono::Duration::hours(1), approved_by: "t".into(), settings,
        }
    }

    #[test]
    fn sign_verify_and_rules() {
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let trust = TrustStore::from_b64_list(&[keys::encode_verifying_key(&k.verifying_key())]).unwrap();
        let s = ManagedSettings { allow_mutating: Some(false), job_keys: Some(vec![keys::encode_verifying_key(&k.verifying_key())]), ..Default::default() };
        let sc = SignedConfig::sign(&spec("a1", s.clone()), &k).unwrap();
        assert_eq!(sc.verify_new(&trust, "a1", Utc::now()).unwrap().settings, s);
        assert!(matches!(sc.verify_new(&trust, "a2", Utc::now()), Err(ConfigError::WrongAgent(_))));
        assert!(matches!(sc.verify_new(&trust, "a1", Utc::now() + chrono::Duration::hours(2)), Err(ConfigError::Expired(_))));
        assert!(sc.verify_stored(&trust, "a1").is_ok(), "an applied configuration stays valid after its window");
        let other = TrustStore::from_b64_list(&[keys::encode_verifying_key(&SigningKey::from_bytes(&[4u8; 32]).verifying_key())]).unwrap();
        assert!(sc.verify_stored(&other, "a1").is_err());
        // unknown settings refused
        let mut v: Value = serde_json::from_slice(&B64.decode(&sc.payload).unwrap()).unwrap();
        v["settings"]["server_url"] = "https://evil".into();
        let bytes = serde_json::to_vec(&v).unwrap();
        let forged = SignedConfig { key_id: sc.key_id.clone(), payload: B64.encode(&bytes), sig: keys::sign_b64(&k, &bytes) };
        assert!(matches!(forged.verify_stored(&trust, "a1"), Err(ConfigError::Json(_))));
    }

    #[test]
    fn settings_validation() {
        assert!(ManagedSettings::default().validate().is_ok());
        assert!(ManagedSettings { job_keys: Some(vec!["nope".into()]), ..Default::default() }.validate().is_err());
        assert!(ManagedSettings { pkg_policy: Some("[internal\n".into()), ..Default::default() }.validate().is_err());
        assert!(ManagedSettings { pkg_policy: Some("[internal]\napt_uris = [\"http://x\"]\n".into()), ..Default::default() }.validate().is_ok());
        let sch = |every| ManagedSettings { schedule: Some(vec![ManagedSchedule { plugin: "patch-os".into(), action: "scan".into(), params: Value::Null, every_secs: every, jitter_secs: 0, run_at_start: true }]), ..Default::default() };
        assert!(sch(3600).validate().is_ok());
        assert!(sch(10).validate().is_err());
        assert!(ManagedSettings { plugins_enabled: Some(vec!["../x".into()]), ..Default::default() }.validate().is_err());
    }
}
