//! Agent -> server messages.
//!
//! API (all under `/api/v1/agent/`, mTLS; the server must check that the client
//! certificate CN equals `agent_id`):
//! * `POST heartbeat`        body [`Heartbeat`]          -> 2xx
//! * `GET  jobs?agent_id=..` -> `[SignedJob]`
//! * `POST results`          body [`ResultEnvelope`]     -> 2xx (idempotent on `result_id`)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub name: String,
    pub version: String,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub agent_id: String,
    pub agent_version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub time: DateTime<Utc>,
    pub plugins: Vec<PluginInfo>,
    /// Host policy: does this agent accept mutating jobs?
    pub allow_mutating: bool,
    /// Key ids of `trust.job_keys` in use (core v0.2): the server spots keys that should not be there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_key_ids: Option<Vec<String>>,
    /// Key ids of `trust.config_keys` (core v0.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_key_ids: Option<Vec<String>>,
    /// Signed configuration in use (core v0.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<crate::config::ConfigReport>,
    /// Expiry of the agent's client certificate (core v0.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Ok,
    Failed,
    Rejected,
    Timeout,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Schedule,
    Job,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub time: DateTime<Utc>,
    pub level: crate::ipc::LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultEnvelope {
    pub result_id: uuid::Uuid,
    pub agent_id: String,
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<uuid::Uuid>,
    pub plugin: String,
    pub plugin_version: String,
    pub action: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub status: ResultStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Declared output format of the action (e.g. "cyclonedx-1.6").
    pub output_format: String,
    #[serde(default)]
    pub output: Value,
    #[serde(default)]
    pub logs: Vec<LogLine>,
}
