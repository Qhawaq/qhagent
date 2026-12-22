//! Parameter parsing. Every value ends up in a command run as root/SYSTEM, so validation is
//! strict even though jobs are signed: unknown keys rejected, names and paths whitelisted.

use qh_plugin_sdk::PluginError;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reboot {
    Never,
    IfRequired,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Iso {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RepairParams {
    /// First level to run (operator asks e.g. for a components reset straight away). Default 1.
    pub start_level: u8,
    pub max_level: u8,
    pub reboot: Reboot,
    pub reboot_delay_secs: u64,
    /// Repair even if the diagnosis finds nothing (or only causes outside the agent's reach).
    pub force: bool,
    pub busy_wait_secs: u64,
    /// Windows level 3: DISM repair source (`\\server\share\Windows`, `wim:D:\sources\install.wim:1`).
    pub dism_source: Option<String>,
    /// Windows level 4: installation media, verified by hash before use.
    pub iso: Option<Iso>,
    pub search_timeout_secs: u64,
}

impl Default for RepairParams {
    fn default() -> Self {
        Self {
            start_level: 1,
            max_level: 2,
            reboot: Reboot::Never,
            reboot_delay_secs: 300,
            force: false,
            busy_wait_secs: 600,
            dism_source: None,
            iso: None,
            search_timeout_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    Security,
    All,
    List,
}

impl Select {
    pub fn as_str(self) -> &'static str {
        match self {
            Select::Security => "security",
            Select::All => "all",
            Select::List => "list",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstallParams {
    pub select: Select,
    /// Package names (Linux, optionally `name:arch`) or KB numbers / update ids (Windows).
    pub names: Vec<String>,
    pub include_drivers: bool,
    pub include_optional: bool,
    /// apt: full upgrade that may remove packages (dist-upgrade). Default: never remove.
    pub allow_remove: bool,
    pub reboot: Reboot,
    pub reboot_delay_secs: u64,
    /// Repair the update stack automatically (before, and after a failure) up to this level.
    pub auto_repair_max_level: u8,
    pub busy_wait_secs: u64,
}

impl Default for InstallParams {
    fn default() -> Self {
        Self {
            select: Select::Security,
            names: Vec::new(),
            include_drivers: false,
            include_optional: false,
            allow_remove: false,
            reboot: Reboot::Never,
            reboot_delay_secs: 300,
            auto_repair_max_level: 2,
            busy_wait_secs: 600,
        }
    }
}

fn obj(v: &Value) -> Result<Option<&Map<String, Value>>, PluginError> {
    match v {
        Value::Null => Ok(None),
        Value::Object(o) => Ok(Some(o)),
        _ => Err(PluginError::invalid_params("params must be an object")),
    }
}
fn bad(m: impl Into<String>) -> PluginError {
    PluginError::invalid_params(m)
}
fn uint(v: &Value, k: &str, lo: u64, hi: u64) -> Result<u64, PluginError> {
    v.as_u64()
        .filter(|x| (lo..=hi).contains(x))
        .ok_or_else(|| bad(format!("{k}: integer {lo}..{hi}")))
}
fn boolean(v: &Value, k: &str) -> Result<bool, PluginError> {
    v.as_bool().ok_or_else(|| bad(format!("{k}: boolean")))
}
fn reboot(v: &Value) -> Result<Reboot, PluginError> {
    match v.as_str() {
        Some("never") => Ok(Reboot::Never),
        Some("if-required") => Ok(Reboot::IfRequired),
        _ => Err(bad("reboot: \"never\" or \"if-required\"")),
    }
}

/// Characters that never appear in a legitimate package name, KB id or path we accept.
fn shell_safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 260
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\n'
                )
        })
}

/// Debian/RPM package name, optionally with `:arch`.
pub fn valid_pkg(s: &str) -> bool {
    let (n, a) = s.split_once(':').unwrap_or((s, "x"));
    !n.is_empty()
        && n.len() <= 128
        && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-._".contains(c))
        && !a.is_empty()
        && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `KB5034441` or an update GUID.
pub fn valid_win_id(s: &str) -> bool {
    let kb = s
        .strip_prefix("KB")
        .is_some_and(|d| !d.is_empty() && d.len() <= 9 && d.bytes().all(|c| c.is_ascii_digit()));
    let guid = s.len() == 36
        && s.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    kb || guid
}

/// Absolute Windows path (drive or UNC) or a DISM source spec (`wim:`/`esd:` prefix).
pub fn valid_win_path(s: &str) -> bool {
    let body = s
        .strip_prefix("wim:")
        .or_else(|| s.strip_prefix("esd:"))
        .or_else(|| s.strip_prefix("WIM:"))
        .or_else(|| s.strip_prefix("ESD:"))
        .unwrap_or(s);
    let abs = body.starts_with(r"\\")
        || (body.len() > 2
            && body.as_bytes()[0].is_ascii_alphabetic()
            && body.as_bytes()[1] == b':'
            && body.as_bytes()[2] == b'\\');
    abs && shell_safe(s)
}

pub fn parse_repair(v: &Value) -> Result<RepairParams, PluginError> {
    let mut p = RepairParams::default();
    let Some(o) = obj(v)? else { return Ok(p) };
    for (k, val) in o {
        match k.as_str() {
            "max_level" => {
                p.max_level = uint(val, k, 1, qh_protocol::patch::MAX_LEVEL as u64)? as u8
            }
            "start_level" => {
                p.start_level = uint(val, k, 1, qh_protocol::patch::MAX_LEVEL as u64)? as u8
            }
            "reboot" => p.reboot = reboot(val)?,
            "reboot_delay_secs" => p.reboot_delay_secs = uint(val, k, 60, 86400)?,
            "force" => p.force = boolean(val, k)?,
            "busy_wait_secs" => p.busy_wait_secs = uint(val, k, 0, 7200)?,
            "search_timeout_secs" => p.search_timeout_secs = uint(val, k, 30, 3600)?,
            "dism_source" => {
                let s = val
                    .as_str()
                    .filter(|s| valid_win_path(s))
                    .ok_or_else(|| bad("dism_source: absolute path or wim:/esd: spec"))?;
                p.dism_source = Some(s.to_string());
            }
            "iso" => {
                let path = val.get("path").and_then(Value::as_str);
                let sha = val.get("sha256").and_then(Value::as_str);
                match (path, sha) {
                    (Some(path), Some(sha))
                        if valid_win_path(path)
                            && path.to_ascii_lowercase().ends_with(".iso")
                            && sha.len() == 64
                            && sha.bytes().all(|c| c.is_ascii_hexdigit()) =>
                    {
                        p.iso = Some(Iso {
                            path: path.to_string(),
                            sha256: sha.to_ascii_uppercase(),
                        })
                    }
                    _ => {
                        return Err(bad(
                            "iso: {\"path\": \"<absolute path>.iso\", \"sha256\": \"<64 hex>\"}",
                        ));
                    }
                }
                if val.as_object().is_some_and(|o| o.len() != 2) {
                    return Err(bad("iso: only path and sha256"));
                }
            }
            other => return Err(bad(format!("unknown parameter '{other}'"))),
        }
    }
    if p.start_level > p.max_level {
        return Err(bad("start_level must not exceed max_level"));
    }
    if p.max_level == 4 && p.iso.is_none() {
        return Err(bad(
            "max_level 4 (in-place repair) needs iso {path, sha256}",
        ));
    }
    Ok(p)
}

pub fn parse_install(v: &Value) -> Result<InstallParams, PluginError> {
    let mut p = InstallParams::default();
    let Some(o) = obj(v)? else { return Ok(p) };
    for (k, val) in o {
        match k.as_str() {
            "select" => {
                p.select = match val.as_str() {
                    Some("security") => Select::Security,
                    Some("all") => Select::All,
                    Some("list") => Select::List,
                    _ => return Err(bad("select: \"security\", \"all\" or \"list\"")),
                }
            }
            "names" => {
                let a = val
                    .as_array()
                    .ok_or_else(|| bad("names: array of strings"))?;
                if a.len() > 500 {
                    return Err(bad("names: at most 500"));
                }
                for n in a {
                    let s = n
                        .as_str()
                        .filter(|s| valid_pkg(s) || valid_win_id(s))
                        .ok_or_else(|| {
                            bad(format!(
                                "names: invalid entry {n} (package name, KB number or update id)"
                            ))
                        })?;
                    p.names.push(s.to_string());
                }
            }
            "include_drivers" => p.include_drivers = boolean(val, k)?,
            "include_optional" => p.include_optional = boolean(val, k)?,
            "allow_remove" => p.allow_remove = boolean(val, k)?,
            "reboot" => p.reboot = reboot(val)?,
            "reboot_delay_secs" => p.reboot_delay_secs = uint(val, k, 60, 86400)?,
            "auto_repair_max_level" => p.auto_repair_max_level = uint(val, k, 0, 3)? as u8,
            "busy_wait_secs" => p.busy_wait_secs = uint(val, k, 0, 7200)?,
            other => return Err(bad(format!("unknown parameter '{other}'"))),
        }
    }
    if (p.select == Select::List) != !p.names.is_empty() {
        return Err(bad(
            "names is required with select=list and only allowed with it",
        ));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repair_params() {
        assert_eq!(parse_repair(&Value::Null).unwrap(), RepairParams::default());
        let p = parse_repair(&json!({"max_level": 3, "reboot": "if-required", "dism_source": r"\\nas\win11\Windows"})).unwrap();
        assert_eq!((p.max_level, p.reboot), (3, Reboot::IfRequired));
        assert!(
            parse_repair(&json!({"max_level": 4})).is_err(),
            "level 4 needs media"
        );
        let iso = json!({"max_level": 4, "iso": {"path": r"\\nas\iso\Win11_26H2_Italian_x64.iso", "sha256": "a".repeat(64)}});
        assert_eq!(
            parse_repair(&iso).unwrap().iso.unwrap().sha256,
            "A".repeat(64)
        );
        for bad in [
            json!({"max_level": 5}),
            json!({"max_level": 0}),
            json!({"dism_source": "relative\\path"}),
            json!({"dism_source": r"C:\x'; Remove-Item C:\ -Recurse; '"}),
            json!({"iso": {"path": r"C:\a.iso", "sha256": "zz"}}),
            json!({"iso": {"path": r"C:\a.iso", "sha256": "a".repeat(64), "x": 1}}),
            json!({"reboot": "now"}),
            json!({"start_level": 3}),
            json!({"nope": 1}),
        ] {
            assert!(parse_repair(&bad).is_err(), "{bad}");
        }
        assert!(valid_win_path(r"wim:D:\sources\install.wim:6"));
    }

    #[test]
    fn install_params() {
        let p = parse_install(&Value::Null).unwrap();
        assert_eq!((p.select, p.auto_repair_max_level), (Select::Security, 2));
        let p = parse_install(&json!({"select": "list", "names": ["openssl", "libssl3:i386", "KB5034441", "6f1a2b3c-0000-4000-8000-000000000001"]})).unwrap();
        assert_eq!(p.names.len(), 4);
        for bad in [
            json!({"select": "list"}),
            json!({"select": "all", "names": ["x"]}),
            json!({"select": "list", "names": ["-rf"]}),
            json!({"select": "list", "names": ["a;b"]}),
            json!({"select": "list", "names": ["a b"]}),
            json!({"auto_repair_max_level": 4}),
            json!({"select": "everything"}),
        ] {
            assert!(parse_install(&bad).is_err(), "{bad}");
        }
        assert!(valid_pkg("libstdc++6") && valid_pkg("g++-13") && valid_pkg("python3.12"));
        assert!(!valid_pkg("--force-yes") && !valid_pkg(".hidden"));
    }
}
