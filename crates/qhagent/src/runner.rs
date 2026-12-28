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
use std::ffi::OsString;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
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
fn base_env() -> Vec<(String, OsString)> {
    #[cfg(windows)]
    let env = [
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
    ]
    .into_iter()
    .filter_map(|k| Some((k.to_string(), std::env::var_os(k)?)))
    // Windows' own PowerShell modules only: faster (nothing else to analyse) and predictable
    .chain(std::env::var("SystemRoot").map(|r| ("PSModulePath".to_string(), format!(r"{r}\System32\WindowsPowerShell\v1.0\Modules").into())))
    .collect();
    #[cfg(not(windows))]
    let env = [
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.into()))
    .collect();
    env
}

/// The plugin process, however it was started.
enum Child {
    Plain(tokio::process::Child),
    #[cfg(windows)]
    Restricted(crate::win::proc::Child),
}
type Output = Option<Box<dyn AsyncRead + Unpin + Send>>;

impl Child {
    /// (stderr, stdout)
    fn take_output(&mut self) -> (Output, Output) {
        fn b<R: AsyncRead + Unpin + Send + 'static>(r: Option<R>) -> Output {
            r.map(|r| Box::new(r) as _)
        }
        match self {
            Child::Plain(c) => (b(c.stderr.take()), b(c.stdout.take())),
            #[cfg(windows)]
            Child::Restricted(c) => (b(c.stderr.take()), b(c.stdout.take())),
        }
    }
    async fn wait(&mut self) -> std::io::Result<String> {
        match self {
            Child::Plain(c) => c.wait().await.map(|s| s.to_string()),
            #[cfg(windows)]
            Child::Restricted(c) => c.wait().await.map(|s| format!("exit code: {s:#x}")),
        }
    }
    async fn kill(&mut self) -> std::io::Result<()> {
        match self {
            Child::Plain(c) => c.kill().await,
            #[cfg(windows)]
            Child::Restricted(c) => c.kill().await,
        }
    }
}

/// Start the plugin with the privilege its (signed) manifest declares.
fn start(cfg: &Config, lp: &LoadedPlugin, env: Vec<(String, OsString)>) -> anyhow::Result<Child> {
    #[cfg(windows)]
    if lp.manifest.privilege == Privilege::User {
        return Ok(Child::Restricted(crate::win::proc::spawn(&lp.binary_path, "", env, &cfg.state_dir.join("tmp"))?));
    }
    let mut cmd = Command::new(&lp.binary_path);
    cmd.env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    apply_privilege(&mut cmd, cfg, lp)?;
    Ok(Child::Plain(cmd.spawn()?))
}

#[cfg(unix)]
fn apply_privilege(
    cmd: &mut Command,
    cfg: &Config,
    lp: &LoadedPlugin,
) -> anyhow::Result<()> {
    let am_root = nix::unistd::geteuid().is_root();
    match lp.manifest.privilege {
        Privilege::Elevated => Ok(()),
        Privilege::User if !am_root => Ok(()),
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
            Ok(())
        }
    }
}

#[cfg(windows)]
fn apply_privilege(cmd: &mut Command, _cfg: &Config, _lp: &LoadedPlugin) -> anyhow::Result<()> {
    // elevated plugins only (see `start`): the agent's own account
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
    Ok(())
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

    let mut env = base_env();
    env.extend(
        [
            (qh_protocol::env::IPC_NAME, hub.name.as_str().into()),
            (qh_protocol::env::IPC_KIND, hub.kind.into()),
            (qh_protocol::env::TOKEN, token.as_str().into()),
            (qh_protocol::env::PLUGIN, name.as_str().into()),
            (qh_protocol::env::CONFIG_DIR, cfg.config_dir.clone().into()),
        ]
        .map(|(k, v): (&str, OsString)| (k.to_string(), v)),
    );
    let mut child = match start(cfg, lp, env) {
        Ok(c) => c,
        Err(e) => {
            hub.unregister(&token);
            // Rejected: the required privilege cannot be applied; Failed: the process did not start
            let status = if e.is::<std::io::Error>() { ResultStatus::Failed } else { ResultStatus::Rejected };
            return Outcome::fail(status, format!("starting {}: {e:#}", lp.binary_path.display()), logs);
        }
    };

    // Capture stdout+stderr (bounded) for diagnostics.
    let (mut se, mut so) = child.take_output();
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
    if outcome.status == ResultStatus::Failed
        && !lp.binary_path.try_exists().unwrap_or(true)
        && let Some(e) = &mut outcome.error
    {
        e.push_str(crate::registry::MISSING); // stopped and removed while it was running
    }
    if !d.trim().is_empty() {
        push_log(
            &mut outcome.logs,
            LogLevel::Debug,
            format!("plugin stdout/stderr: {}", d.trim()),
        );
    }
    outcome
}
