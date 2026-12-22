//! Spawns a plugin process, waits for it to connect back over the hub, runs one action,
//! enforces timeout / output limits, then shuts it down.

use crate::config::Config;
use crate::ipc::Hub;
use crate::registry::LoadedPlugin;
use crate::util::random_hex;
use chrono::Utc;
use qh_protocol::framing::{FrameError, read_frame, write_frame};
use qh_protocol::ipc::{
    HelloResult, LogLevel, LogParams, ProgressParams, RunParams, RunResult, method,
};
use qh_protocol::manifest::Privilege;
use qh_protocol::report::{LogLine, ResultStatus};
use qh_protocol::rpc::{Kind, RpcMessage};
use serde_json::Value;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_LOG_LINES: usize = 2000;
const MAX_LOG_LINE: usize = 4096;
const STDERR_CAP: usize = 64 * 1024;

pub struct Outcome {
    pub status: ResultStatus,
    pub output: Value,
    pub error: Option<String>,
    pub logs: Vec<LogLine>,
}

impl Outcome {
    fn fail(status: ResultStatus, err: impl Into<String>, logs: Vec<LogLine>) -> Self {
        Self {
            status,
            output: Value::Null,
            error: Some(err.into()),
            logs,
        }
    }
}

fn push_log(logs: &mut Vec<LogLine>, level: LogLevel, mut message: String) {
    if logs.len() >= MAX_LOG_LINES {
        return;
    }
    if message.len() > MAX_LOG_LINE {
        let mut cut = MAX_LOG_LINE;
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
        message.push('…');
    }
    logs.push(LogLine {
        time: Utc::now(),
        level,
        message,
    });
}

/// Minimal environment for the child: nothing inherited except what an OS process needs.
fn base_env(cmd: &mut Command) {
    cmd.env_clear();
    #[cfg(windows)]
    let keep: &[&str] = &[
        "SystemRoot",
        "SystemDrive",
        "windir",
        "PATH",
        "PATHEXT",
        "TEMP",
        "TMP",
        "ComSpec",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    #[cfg(not(windows))]
    let keep: &[&str] = &[];
    for k in keep {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    #[cfg(not(windows))]
    {
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        cmd.env("LANG", "C.UTF-8");
        cmd.env("LC_ALL", "C.UTF-8");
    }
}

#[cfg(unix)]
fn apply_privilege(
    cmd: &mut Command,
    cfg: &Config,
    lp: &LoadedPlugin,
) -> anyhow::Result<Option<u32>> {
    let am_root = nix::unistd::geteuid().is_root();
    match lp.manifest.privilege {
        Privilege::Elevated => Ok(None),
        Privilege::User if !am_root => Ok(None),
        Privilege::User => {
            let uname = cfg.plugins.unprivileged_user.as_deref().ok_or_else(|| {
                anyhow::anyhow!("plugin requires privilege=user but plugins.unprivileged_user is not configured (refusing to run it as root)")
            })?;
            let u = nix::unistd::User::from_name(uname)?
                .ok_or_else(|| anyhow::anyhow!("user '{uname}' not found"))?;
            anyhow::ensure!(u.uid.as_raw() != 0, "unprivileged_user resolves to uid 0");
            // std drops supplementary groups (setgroups(0)) when uid is set from root.
            cmd.uid(u.uid.as_raw());
            cmd.gid(u.gid.as_raw());
            cmd.current_dir("/");
            Ok(Some(u.uid.as_raw()))
        }
    }
}

#[cfg(windows)]
fn apply_privilege(
    cmd: &mut Command,
    _cfg: &Config,
    lp: &LoadedPlugin,
) -> anyhow::Result<Option<u32>> {
    // TODO(v0.2): run privilege=user plugins with a restricted token (CreateRestrictedToken) or a
    // virtual service account. For now they run as the agent's account; this is logged.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
    if lp.manifest.privilege == Privilege::User {
        tracing::debug!(
            "windows: privilege drop not implemented, '{}' runs as agent account",
            lp.manifest.name
        );
    }
    Ok(None)
}

pub async fn invoke(
    cfg: &Config,
    hub: &Hub,
    agent_id: &str,
    lp: &LoadedPlugin,
    action: &str,
    params: Value,
    timeout: Duration,
) -> Outcome {
    let mut logs = Vec::new();
    if let Err(e) = lp.verify_binary() {
        return Outcome::fail(ResultStatus::Rejected, format!("integrity: {e:#}"), logs);
    }

    let token = random_hex(32);
    let name = lp.manifest.name.clone();
    let rx = hub.register(&token, &name);

    let mut cmd = Command::new(&lp.binary_path);
    base_env(&mut cmd);
    cmd.env(qh_protocol::env::IPC_NAME, &hub.name)
        .env(qh_protocol::env::IPC_KIND, hub.kind)
        .env(qh_protocol::env::TOKEN, &token)
        .env(qh_protocol::env::PLUGIN, &name)
        .env(qh_protocol::env::CONFIG_DIR, &cfg.config_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Err(e) = apply_privilege(&mut cmd, cfg, lp) {
        hub.unregister(&token);
        return Outcome::fail(ResultStatus::Rejected, format!("{e:#}"), logs);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            hub.unregister(&token);
            return Outcome::fail(
                ResultStatus::Failed,
                format!("spawn {}: {e}", lp.binary_path.display()),
                logs,
            );
        }
    };

    // Capture stdout+stderr (bounded) for diagnostics.
    let mut se = child.stderr.take();
    let mut so = child.stdout.take();
    // Drain both pipes concurrently (a full pipe would block the plugin); keep only the first
    // STDERR_CAP bytes of each, discard the rest.
    async fn drain<R: tokio::io::AsyncRead + Unpin>(s: Option<&mut R>) -> Vec<u8> {
        let Some(s) = s else { return Vec::new() };
        let mut kept = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = STDERR_CAP.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
        kept
    }
    let diag = tokio::spawn(async move {
        let (e, o) = tokio::join!(drain(se.as_mut()), drain(so.as_mut()));
        let mut out = e;
        out.extend_from_slice(&o);
        String::from_utf8_lossy(&out).to_string()
    });

    // Wait for the plugin to connect (or die).
    let accepted = tokio::select! {
        r = tokio::time::timeout(cfg.plugins.hello_timeout, rx) => match r {
            Ok(Ok(a)) => a,
            _ => {
                hub.unregister(&token);
                let _ = child.kill().await;
                let d = diag.await.unwrap_or_default();
                if !d.is_empty() { push_log(&mut logs, LogLevel::Error, d); }
                return Outcome::fail(ResultStatus::Failed, "plugin did not connect (hello timeout)", logs);
            }
        },
        st = child.wait() => {
            hub.unregister(&token);
            let d = diag.await.unwrap_or_default();
            if !d.is_empty() { push_log(&mut logs, LogLevel::Error, d); }
            return Outcome::fail(ResultStatus::Failed, format!("plugin exited before connecting: {:?}", st.ok()), logs);
        }
    };

    let stream = accepted.stream;
    let mut r = &stream;
    let mut w = &stream;
    let session_id = random_hex(8);
    tracing::debug!(plugin = %name, pid = accepted.hello.pid, version = %accepted.hello.version, "plugin connected");

    let hello_ok = RpcMessage::ok(
        accepted.hello_id,
        HelloResult {
            protocol: qh_protocol::IPC_PROTOCOL_VERSION,
            agent_id: agent_id.to_string(),
            session_id: session_id.clone(),
        },
    );
    let task_id = uuid::Uuid::new_v4().to_string();
    let run = RpcMessage::request(
        1,
        method::RUN,
        RunParams {
            task_id,
            action: action.to_string(),
            params,
        },
    );
    if write_frame(&mut w, &hello_ok).await.is_err() || write_frame(&mut w, &run).await.is_err() {
        let _ = child.kill().await;
        return Outcome::fail(ResultStatus::Failed, "ipc write failed", logs);
    }

    let max = cfg.plugins.max_output_bytes;
    let conversation = async {
        loop {
            let m = match read_frame(&mut r, max).await {
                Ok(m) => m,
                Err(FrameError::Closed) => {
                    return Err("plugin closed the connection without answering".to_string());
                }
                Err(e) => return Err(format!("ipc: {e}")),
            };
            match m.kind() {
                Kind::Notification { method } if method == method::LOG => {
                    if let Ok(p) = m.params_as::<LogParams>() {
                        tracing::debug!(plugin = %name, "{:?}: {}", p.level, p.message);
                        push_log(&mut logs, p.level, p.message);
                    }
                }
                Kind::Notification { method } if method == method::PROGRESS => {
                    if let Ok(p) = m.params_as::<ProgressParams>() {
                        tracing::debug!(plugin = %name, "progress {}% {}", p.percent, p.message);
                    }
                }
                Kind::Response { id } if id.as_i64() == Some(1) => {
                    if let Some(e) = m.error {
                        return Err(format!("plugin error {}: {}", e.code, e.message));
                    }
                    let rr: RunResult = serde_json::from_value(m.result.unwrap_or(Value::Null))
                        .map_err(|e| format!("bad run result: {e}"))?;
                    return Ok(rr.output);
                }
                _ => {}
            }
        }
    };

    // The conversation future borrows `logs`; once it completes (or times out and is dropped)
    // the borrow ends and the collected lines are ours again.
    let result = tokio::time::timeout(timeout, conversation).await;
    let logs = std::mem::take(&mut logs);
    let outcome = match result {
        Ok(Ok(output)) => Outcome {
            status: ResultStatus::Ok,
            output,
            error: None,
            logs,
        },
        Ok(Err(e)) => Outcome::fail(ResultStatus::Failed, e, logs),
        Err(_) => Outcome::fail(
            ResultStatus::Timeout,
            format!("timeout after {}s", timeout.as_secs()),
            logs,
        ),
    };
    if outcome.status == ResultStatus::Timeout {
        // A plugin past its deadline gets no grace period.
        let _ = child.kill().await;
    }
    let _ = write_frame(
        &mut w,
        &RpcMessage::notification(method::SHUTDOWN, Value::Null),
    )
    .await;
    drop(stream);
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            let _ = child.kill().await;
        }
    }
    let d = diag.await.unwrap_or_default();
    let mut outcome = outcome;
    if !d.trim().is_empty() {
        push_log(
            &mut outcome.logs,
            LogLevel::Debug,
            format!("plugin stdout/stderr: {}", d.trim()),
        );
    }
    outcome
}
