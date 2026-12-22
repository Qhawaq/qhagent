//! Typed parameters of the core <-> plugin conversation.
//!
//! Sequence (one session per plugin process):
//! ```text
//! core   : spawn plugin with QHAGENT_IPC / QHAGENT_TOKEN / QHAGENT_PLUGIN
//! plugin : connect -> request  "hello"    {HelloParams}
//! core   :          response              {HelloResult}  (or UNAUTHORIZED, then close)
//! core   : request  "run"      {RunParams}
//! plugin : notification "log" / "progress"  (0..n)
//! plugin : response {RunResult} | error
//! core   : notification "shutdown"         -> plugin exits
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod method {
    pub const HELLO: &str = "hello";
    pub const RUN: &str = "run";
    pub const LOG: &str = "log";
    pub const PROGRESS: &str = "progress";
    pub const SHUTDOWN: &str = "shutdown";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloParams {
    pub protocol: u32,
    pub token: String,
    pub plugin: String,
    pub version: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol: u32,
    pub agent_id: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunParams {
    pub task_id: String,
    pub action: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    /// Action-specific output (e.g. a CycloneDX BOM for `inventory-software/collect`).
    pub output: Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogParams {
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressParams {
    /// 0..=100
    pub percent: u8,
    #[serde(default)]
    pub message: String,
}
