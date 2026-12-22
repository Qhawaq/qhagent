//! qh-plugin-sdk — write a qhagent plugin as a plain executable.
//!
//! ```ignore
//! struct Hello;
//! impl qh_plugin_sdk::Plugin for Hello {
//!     const NAME: &'static str = "hello";
//!     const VERSION: &'static str = env!("CARGO_PKG_VERSION");
//!     fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> { ... }
//! }
//! fn main() { qh_plugin_sdk::main(Hello) }
//! ```
//!
//! Two modes:
//! * **managed** (spawned by the core): env `QHAGENT_IPC`/`QHAGENT_TOKEN` present → connects
//!   back to the core over a local socket (Unix) / named pipe (Windows) and serves `run` requests.
//! * **standalone** (development/debug): `plugin --run <action> [params-json]` → runs the action
//!   once, prints the JSON output on stdout, logs on stderr.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use qh_protocol::framing::{FrameError, read_frame, write_frame};
use qh_protocol::ipc::{
    HelloParams, HelloResult, LogLevel, LogParams, ProgressParams, RunParams, RunResult, method,
};
use qh_protocol::rpc::{Kind, RpcMessage, code};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub use qh_protocol;
pub use serde_json;

/// Maximum size of a frame coming from the core.
const MAX_INBOUND: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PluginError {
    pub code: i64,
    pub message: String,
}

impl PluginError {
    pub fn unknown_action(a: &str) -> Self {
        Self {
            code: code::UNKNOWN_ACTION,
            message: format!("unknown action '{a}'"),
        }
    }
    pub fn invalid_params(m: impl Into<String>) -> Self {
        Self {
            code: code::INVALID_PARAMS,
            message: m.into(),
        }
    }
    pub fn unsupported_os() -> Self {
        Self {
            code: code::UNSUPPORTED_OS,
            message: format!("not supported on {}", std::env::consts::OS),
        }
    }
    pub fn failed(m: impl Into<String>) -> Self {
        Self {
            code: code::ACTION_FAILED,
            message: m.into(),
        }
    }
}

impl<E: std::fmt::Display> From<E> for PluginError {
    fn from(e: E) -> Self {
        Self::failed(e.to_string())
    }
}

/// Context given to an action: logging and progress go back to the core in real time.
pub struct Ctx {
    tx: Option<mpsc::UnboundedSender<RpcMessage>>,
    pub agent_id: String,
    pub task_id: String,
}

impl Ctx {
    /// A context not connected to a core: logs and progress go to stderr (tests, `--run`).
    pub fn standalone() -> Self {
        Self {
            tx: None,
            agent_id: "standalone".into(),
            task_id: "standalone".into(),
        }
    }
    pub fn log(&self, level: LogLevel, message: impl Into<String>) {
        let message = message.into();
        match &self.tx {
            Some(tx) => {
                let _ = tx.send(RpcMessage::notification(
                    method::LOG,
                    LogParams { level, message },
                ));
            }
            None => eprintln!("[{level:?}] {message}"),
        }
    }
    pub fn debug(&self, m: impl Into<String>) {
        self.log(LogLevel::Debug, m)
    }
    pub fn info(&self, m: impl Into<String>) {
        self.log(LogLevel::Info, m)
    }
    pub fn warn(&self, m: impl Into<String>) {
        self.log(LogLevel::Warn, m)
    }
    pub fn error(&self, m: impl Into<String>) {
        self.log(LogLevel::Error, m)
    }
    pub fn progress(&self, percent: u8, message: impl Into<String>) {
        let p = ProgressParams {
            percent: percent.min(100),
            message: message.into(),
        };
        match &self.tx {
            Some(tx) => {
                let _ = tx.send(RpcMessage::notification(method::PROGRESS, p));
            }
            None => eprintln!("[progress {}%] {}", p.percent, p.message),
        }
    }
}

pub trait Plugin: Send + 'static {
    const NAME: &'static str;
    const VERSION: &'static str;
    /// Run one action. Blocking code is fine: this runs on a blocking thread.
    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError>;
}

/// Entry point: call from `main()`. Never returns.
pub fn main<P: Plugin>(plugin: P) -> ! {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--run") {
        std::process::exit(standalone(plugin, &args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("{} {}", P::NAME, P::VERSION);
        std::process::exit(0);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = match rt.block_on(serve(plugin)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}: fatal: {e:#}", P::NAME);
            2
        }
    };
    std::process::exit(code)
}

fn standalone<P: Plugin>(mut plugin: P, rest: &[String]) -> i32 {
    let Some(action) = rest.first() else {
        eprintln!("usage: {} --run <action> [params-json]", P::NAME);
        return 64;
    };
    let params = match rest.get(1) {
        Some(s) => match serde_json::from_str(s) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid params json: {e}");
                return 64;
            }
        },
        None => Value::Null,
    };
    let ctx = Ctx {
        tx: None,
        agent_id: "standalone".into(),
        task_id: "standalone".into(),
    };
    match plugin.run(&ctx, action, params) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("error {}: {}", e.code, e.message);
            1
        }
    }
}

fn ipc_name(kind: &str, name: &str) -> std::io::Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ToFsName, ToNsName};
    let owned = name.to_string();
    if kind == "ns" {
        owned.to_ns_name::<GenericNamespaced>()
    } else {
        owned.to_fs_name::<GenericFilePath>()
    }
}

async fn serve<P: Plugin>(plugin: P) -> anyhow::Result<()> {
    use anyhow::Context;
    use interprocess::local_socket::tokio::{Stream, prelude::*};
    use qh_protocol::env;

    let ipc = std::env::var(env::IPC_NAME)
        .context("QHAGENT_IPC not set (run with --run <action> for standalone mode)")?;
    let kind = std::env::var(env::IPC_KIND).unwrap_or_else(|_| "fs".into());
    let token = std::env::var(env::TOKEN).context("QHAGENT_TOKEN not set")?;
    // Do not leak the token to anything the plugin may spawn.
    // SAFETY: called before any other thread of ours reads the environment.
    unsafe {
        std::env::remove_var(env::TOKEN);
    }

    let stream = Stream::connect(ipc_name(&kind, &ipc)?)
        .await
        .context("connect to core")?;
    let stream = Arc::new(stream);

    // Writer task: everything outbound goes through one channel → ordered, no interleaving.
    let (tx, mut rx) = mpsc::unbounded_channel::<RpcMessage>();
    let ws = stream.clone();
    let writer = tokio::spawn(async move {
        let mut w = &*ws;
        while let Some(m) = rx.recv().await {
            if write_frame(&mut w, &m).await.is_err() {
                break;
            }
        }
    });

    let mut r = &*stream;

    // hello
    tx.send(RpcMessage::request(
        0,
        method::HELLO,
        HelloParams {
            protocol: qh_protocol::IPC_PROTOCOL_VERSION,
            token,
            plugin: P::NAME.into(),
            version: P::VERSION.into(),
            pid: std::process::id(),
        },
    ))?;
    let resp = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut r, MAX_INBOUND))
        .await
        .context("hello timeout")??;
    if let Some(e) = resp.error {
        anyhow::bail!("core rejected hello: {} ({})", e.message, e.code);
    }
    let hello: HelloResult =
        serde_json::from_value(resp.result.unwrap_or(Value::Null)).context("bad hello result")?;
    let agent_id = hello.agent_id;

    let plugin = Arc::new(Mutex::new(plugin));

    loop {
        let msg = match read_frame(&mut r, MAX_INBOUND).await {
            Ok(m) => m,
            Err(FrameError::Closed) => break,
            Err(e) => return Err(e.into()),
        };
        match msg.kind() {
            Kind::Notification { method } if method == method::SHUTDOWN => break,
            Kind::Request { id, method } if method == method::RUN => {
                let id = id.clone();
                let rp: RunParams = match msg.params_as() {
                    Ok(p) => p,
                    Err(e) => {
                        tx.send(RpcMessage::err(
                            id,
                            code::INVALID_PARAMS,
                            e.to_string(),
                            None,
                        ))?;
                        continue;
                    }
                };
                let ctx = Ctx {
                    tx: Some(tx.clone()),
                    agent_id: agent_id.clone(),
                    task_id: rp.task_id.clone(),
                };
                let p = plugin.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut g = p.lock().unwrap_or_else(|e| e.into_inner());
                    g.run(&ctx, &rp.action, rp.params)
                })
                .await;
                let reply = match res {
                    Ok(Ok(output)) => RpcMessage::ok(id, RunResult { output }),
                    Ok(Err(e)) => RpcMessage::err(id, e.code, e.message, None),
                    Err(join) => RpcMessage::err(
                        id,
                        code::INTERNAL_ERROR,
                        format!("plugin panicked: {join}"),
                        None,
                    ),
                };
                tx.send(reply)?;
            }
            Kind::Request { id, method } => {
                tx.send(RpcMessage::err(
                    id.clone(),
                    code::METHOD_NOT_FOUND,
                    format!("unknown method {method}"),
                    None,
                ))?;
            }
            _ => {}
        }
    }
    drop(tx);
    let _ = writer.await;
    Ok(())
}
