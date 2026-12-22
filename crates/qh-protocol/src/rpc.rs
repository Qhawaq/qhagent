//! Minimal JSON-RPC 2.0 message model (requests, responses, notifications).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Standard and application error codes.
pub mod code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    /// Plugin does not implement the requested action.
    pub const UNKNOWN_ACTION: i64 = -32001;
    /// Action failed while running.
    pub const ACTION_FAILED: i64 = -32002;
    /// Action not supported on this OS.
    pub const UNSUPPORTED_OS: i64 = -32003;
    /// Authentication failure (bad token, wrong plugin name...).
    pub const UNAUTHORIZED: i64 = -32010;
}

/// A single JSON-RPC message. Which kind it is depends on which fields are set:
/// * request: `id` + `method`
/// * notification: `method` without `id`
/// * response: `id` + (`result` | `error`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RpcMessage {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

pub enum Kind<'a> {
    Request { id: &'a Value, method: &'a str },
    Notification { method: &'a str },
    Response { id: &'a Value },
    Invalid,
}

impl RpcMessage {
    pub fn request(id: impl Into<Value>, method: &str, params: impl Serialize) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id.into()),
            method: Some(method.into()),
            params: Some(serde_json::to_value(params).unwrap_or(Value::Null)),
            ..Default::default()
        }
    }

    pub fn notification(method: &str, params: impl Serialize) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: Some(method.into()),
            params: Some(serde_json::to_value(params).unwrap_or(Value::Null)),
            ..Default::default()
        }
    }

    pub fn ok(id: Value, result: impl Serialize) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id),
            result: Some(serde_json::to_value(result).unwrap_or(Value::Null)),
            ..Default::default()
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id),
            error: Some(RpcError {
                code,
                message: message.into(),
                data,
            }),
            ..Default::default()
        }
    }

    pub fn kind(&self) -> Kind<'_> {
        match (&self.id, &self.method) {
            (Some(id), Some(m)) => Kind::Request { id, method: m },
            (None, Some(m)) => Kind::Notification { method: m },
            (Some(id), None) if self.result.is_some() || self.error.is_some() => {
                Kind::Response { id }
            }
            _ => Kind::Invalid,
        }
    }

    /// Deserialize `params` into `T`.
    pub fn params_as<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_value(self.params.clone().unwrap_or(Value::Null))
    }
}
