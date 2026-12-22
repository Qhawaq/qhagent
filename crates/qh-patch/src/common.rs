//! Shared collection state and helpers.

use qh_plugin_sdk::Ctx;
use qh_protocol::patch::{AutoUpdate, Update};

/// What a backend fills in; `main.rs` turns it into a `PatchScan`.
#[derive(Default)]
pub struct Collected {
    pub manager: String,
    pub updates: Vec<Update>,
    /// (RFC 3339, method) of the last metadata refresh, when known.
    pub metadata_time: Option<(String, String)>,
    pub online: Option<bool>,
    pub service: Option<String>,
    pub last_install_success: Option<String>,
    pub auto: AutoUpdate,
    pub reboot_reasons: Vec<String>,
    pub reboot_packages: Vec<String>,
    pub running_kernel: Option<String>,
    pub latest_kernel: Option<String>,
    pub warnings: Vec<String>,
    /// A secondary query failed: classification is incomplete.
    pub partial: bool,
}

impl Collected {
    pub fn warn(&mut self, ctx: &Ctx, m: String) {
        ctx.warn(&m);
        self.warnings.push(m);
    }
    pub fn partial(&mut self, ctx: &Ctx, m: String) {
        self.partial = true;
        self.warn(ctx, m);
    }
}

/// Run a tool by absolute path with the C locale (parsers expect English output; in managed
/// mode the core already sets it, in `--run` mode the caller's locale must not leak in).
#[cfg(unix)]
pub fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    run_codes(cmd, args, &[0]).map(|(_, o)| o)
}

/// Like `run`, accepting the listed exit codes (e.g. 100 = "updates available").
#[cfg(unix)]
pub fn run_codes(cmd: &str, args: &[&str], ok: &[i32]) -> Result<(i32, String), String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8")
        .env("LANGUAGE", "")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    let code = out.status.code().unwrap_or(-1);
    if !ok.contains(&code) {
        let err = String::from_utf8_lossy(&out.stderr);
        let err: String = err.trim().chars().take(400).collect();
        return Err(format!("{cmd} exited with {code}: {err}"));
    }
    Ok((code, String::from_utf8_lossy(&out.stdout).into_owned()))
}

#[cfg(unix)]
pub fn mtime_rfc3339(p: &std::path::Path) -> Option<String> {
    let t = std::fs::metadata(p).ok()?.modified().ok()?;
    let dt: chrono::DateTime<chrono::Utc> = t.into();
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// Push unique, keep order.
pub fn push_uniq(v: &mut Vec<String>, s: impl Into<String>) {
    let s = s.into();
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Run a command with extra environment, stdout and stderr merged in order (one pipe).
/// Returns the exit code and the whole output; Err only if it could not be started.
pub fn run_combined(
    cmd: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> Result<(i32, String), String> {
    use std::io::Read;
    let (mut r, w) = std::io::pipe().map_err(|e| format!("pipe: {e}"))?;
    let mut c = std::process::Command::new(cmd);
    c.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(w.try_clone().map_err(|e| format!("pipe: {e}"))?)
        .stderr(w);
    #[cfg(unix)]
    c.env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8")
        .env("LANGUAGE", "");
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().map_err(|e| format!("{cmd}: {e}"))?;
    drop(c); // close our copies of the write end, or the read below never sees EOF
    let mut buf = Vec::new();
    let _ = r.read_to_end(&mut buf);
    let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
    Ok((code, String::from_utf8_lossy(&buf).into_owned()))
}

/// Last `n` non-empty lines.
pub fn tail(text: &str, n: usize) -> Vec<String> {
    let v: Vec<&str> = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    v[v.len().saturating_sub(n)..]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// The JSON document a PowerShell script printed last. Anything a cmdlet wrote on stdout before
/// it (warnings like "Waiting for service … to stop", progress, a BOM) is ignored; the scripts
/// always end with one compressed `ConvertTo-Json` line.
pub fn json_payload(out: &str) -> &str {
    let out = out.trim_start_matches('\u{feff}').trim();
    // candidate starts: beginnings of lines that open an object, last first; the first one from
    // which the rest of the output parses is the document (works for one-line and pretty JSON)
    let mut starts: Vec<usize> = Vec::new();
    let mut pos = 0;
    for line in out.split_inclusive('\n') {
        let lead = line.len()
            - line
                .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .len();
        if line[lead..].starts_with('{') {
            starts.push(pos + lead);
        }
        pos += line.len();
    }
    starts
        .into_iter()
        .rev()
        .map(|i| out[i..].trim())
        .find(|c| serde_json::from_str::<serde_json::Value>(c).is_ok())
        .unwrap_or(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_payload() {
        let out = "AVVISO: In attesa dell'arresto del servizio 'Windows Update (wuauserv)'...\r\nAVVISO: In attesa...\r\n{\"steps\":[]}\r\n";
        assert_eq!(super::json_payload(out), "{\"steps\":[]}");
        assert_eq!(super::json_payload("\u{feff}{\"a\":1}"), "{\"a\":1}");
        assert_eq!(super::json_payload("garbage"), "garbage");
        let pretty = "WARNING: x\n{\n  \"a\": [\n    {\"b\": 1},\n    {\"c\": 2}\n  ]\n}\n";
        assert_eq!(
            super::json_payload(pretty),
            "{\n  \"a\": [\n    {\"b\": 1},\n    {\"c\": 2}\n  ]\n}"
        );
    }
}
