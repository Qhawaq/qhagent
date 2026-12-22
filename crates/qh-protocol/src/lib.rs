//! qh-protocol — the contract between every piece of the system.
//!
//! * [`rpc`] / [`framing`] / [`ipc`]: JSON-RPC 2.0 over length-prefixed frames,
//!   spoken between the agent core and its plugins over a local socket / named pipe.
//! * [`manifest`]: the signed description of a plugin (binary hash, privilege, capabilities, actions).
//! * [`job`]: signed jobs issued by an operator (via the server) and verified by the agent.
//! * [`report`]: what the agent sends to the server (heartbeat, results).
//! * [`patch`]: output of the `patch-os` plugin (`qh-patch-scan/1`).
//! * [`pkg`]: contract of the `pkg` plugin (`qh-pkg-result/1`).
//! * [`config`]: signed agent configuration (`qh-agent-config/1`) and enrollment messages.
//! * [`keys`]: Ed25519 key encoding helpers shared by agent and operator tool.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

pub mod activation;
pub mod config;
pub mod framing;
pub mod ipc;
pub mod job;
pub mod keys;
pub mod manifest;
pub mod patch;
pub mod pkg;
pub mod report;
pub mod rpc;

/// Version of the core <-> plugin IPC protocol. Bumped on breaking changes.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Version of the agent <-> server API.
pub const API_VERSION: &str = "v1";

/// Environment variables the core passes to a plugin process.
pub mod env {
    /// Local socket name (Unix socket path or Windows named pipe name).
    pub const IPC_NAME: &str = "QHAGENT_IPC";
    /// One-time session token the plugin must present in `hello`.
    pub const TOKEN: &str = "QHAGENT_TOKEN";
    /// Name the core expects the plugin to declare.
    pub const PLUGIN: &str = "QHAGENT_PLUGIN";
    /// "fs" (filesystem path) or "ns" (namespaced, i.e. Windows named pipe).
    pub const IPC_KIND: &str = "QHAGENT_IPC_KIND";
    /// Directory of the agent configuration (where plugin policy files such as
    /// `pkg-policy.toml` live). Absent in standalone mode: plugins use the OS default.
    pub const CONFIG_DIR: &str = "QHAGENT_CONFIG_DIR";
}
