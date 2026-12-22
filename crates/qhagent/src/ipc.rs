//! IPC hub: one local socket (Unix) / named pipe (Windows) per agent run, with a random name.
//! Plugins connect back and authenticate with a one-time 256-bit token handed to them via env.
//! Any connection that does not present a pending token is rejected and dropped.

use crate::util::random_hex;
use interprocess::local_socket::tokio::{Stream, prelude::*};
use interprocess::local_socket::{ListenerOptions, Name};
use qh_protocol::framing::{read_frame, write_frame};
use qh_protocol::ipc::{HelloParams, method};
use qh_protocol::rpc::{Kind, RpcMessage, code};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

pub struct Accepted {
    pub stream: Stream,
    pub hello: HelloParams,
    pub hello_id: Value,
}

struct Pending {
    plugin: String,
    tx: oneshot::Sender<Accepted>,
}

#[derive(Clone)]
pub struct Hub {
    pub name: String,
    pub kind: &'static str,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
}

fn to_name(kind: &str, name: &str) -> std::io::Result<Name<'static>> {
    use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ToFsName, ToNsName};
    if kind == "ns" {
        name.to_string().to_ns_name::<GenericNamespaced>()
    } else {
        name.to_string().to_fs_name::<GenericFilePath>()
    }
}

impl Hub {
    pub fn start(run_dir: &Path) -> anyhow::Result<Self> {
        let rand = random_hex(8);
        #[cfg(unix)]
        let (kind, name, opts) = {
            use interprocess::os::unix::local_socket::ListenerOptionsExt;
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(run_dir)?;
            // 0711: plugins running as another uid can reach the socket by exact path, not list the dir.
            std::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o711))?;
            // remove stale sockets of previous runs
            if let Ok(rd) = std::fs::read_dir(run_dir) {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().ends_with(".sock") {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            let path = run_dir
                .join(format!("agent-{rand}.sock"))
                .to_string_lossy()
                .to_string();
            // 0666 is required for dropped-privilege plugins; authentication is the token.
            let opts = ListenerOptions::new()
                .name(to_name("fs", &path)?)
                .mode(0o666);
            ("fs", path, opts)
        };
        #[cfg(windows)]
        let (kind, name, opts) = {
            let _ = run_dir;
            let n = format!("qhagent-{rand}");
            // SYSTEM, Administrators and the agent's account; write-restricted plugins also need the
            // S-1-5-33 entry to write. Remote clients are refused by the library's default.
            // Authentication is the token, as on Unix.
            use interprocess::os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor};
            let me = qh_winsec::current_user_sid()?;
            let sddl = widestring::U16CString::from_str(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{me})(A;;GRGW;;;S-1-5-33)"))?;
            let opts = ListenerOptions::new().name(to_name("ns", &n)?).security_descriptor(SecurityDescriptor::deserialize(&sddl)?);
            ("ns", n, opts)
        };

        let listener = opts.create_tokio()?;
        // The pre-bind fchmod is subject to the umask: set the final mode explicitly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&name, std::fs::Permissions::from_mode(0o666))?;
        }
        let hub = Hub {
            name,
            kind,
            pending: Arc::new(Mutex::new(HashMap::new())),
        };
        let h = hub.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(stream) => {
                        let h = h.clone();
                        tokio::spawn(async move { h.handshake(stream).await });
                    }
                    Err(e) => {
                        tracing::error!("ipc accept: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });
        tracing::debug!("ipc hub listening on {} ({})", hub.name, hub.kind);
        Ok(hub)
    }

    /// Reserve a token for a plugin about to be spawned.
    pub fn register(&self, token: &str, plugin: &str) -> oneshot::Receiver<Accepted> {
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                token.to_string(),
                Pending {
                    plugin: plugin.to_string(),
                    tx,
                },
            );
        rx
    }

    pub fn unregister(&self, token: &str) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
    }

    async fn handshake(&self, stream: Stream) {
        let mut r = &stream;
        let first = match tokio::time::timeout(
            Duration::from_secs(10),
            read_frame(&mut r, 64 * 1024),
        )
        .await
        {
            Ok(Ok(m)) => m,
            _ => return,
        };
        let (id, ok_method) = match first.kind() {
            Kind::Request { id, method } => (id.clone(), method == method::HELLO),
            _ => return,
        };
        let reject = |msg: &str| RpcMessage::err(id.clone(), code::UNAUTHORIZED, msg, None);
        let mut w = &stream;
        if !ok_method {
            let _ = write_frame(&mut w, &reject("expected hello")).await;
            return;
        }
        let hello: HelloParams = match first.params_as() {
            Ok(h) => h,
            Err(_) => {
                let _ = write_frame(&mut w, &reject("bad hello params")).await;
                return;
            }
        };
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hello.token);
        let Some(p) = pending else {
            tracing::warn!(
                "ipc: rejected connection with unknown token (claimed plugin '{}')",
                hello.plugin
            );
            let _ = write_frame(&mut w, &reject("unknown token")).await;
            return;
        };
        if p.plugin != hello.plugin || hello.protocol != qh_protocol::IPC_PROTOCOL_VERSION {
            tracing::warn!(
                "ipc: plugin identity/protocol mismatch: expected '{}', got '{}' v{}",
                p.plugin,
                hello.plugin,
                hello.protocol
            );
            let _ = write_frame(&mut w, &reject("plugin name or protocol mismatch")).await;
            return;
        }
        let _ = p.tx.send(Accepted {
            stream,
            hello,
            hello_id: id,
        });
    }
}
