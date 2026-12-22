# Protocol

## Core and plugin

Each message is a big-endian `u32` length followed by UTF-8 JSON (JSON-RPC 2.0), over a Unix socket
or a Windows named pipe with a random name. The core starts one process per invocation.

```
core   spawns the plugin with QHAGENT_IPC, QHAGENT_IPC_KIND, QHAGENT_TOKEN, QHAGENT_PLUGIN,
       QHAGENT_CONFIG_DIR
plugin → hello {protocol, token, plugin, version, pid}
core   ← {protocol, agent_id, session_id}
core   → run {task_id, action, params}
plugin → log {level, message} / progress {percent, message}    (any number)
plugin ← {output}  or  error {code, message}
core   → shutdown
```

The manifest `<name>.manifest.json` is signed in `<name>.manifest.sig`:

```json
{ "name": "hello", "version": "0.1.0", "binary": "qh-plugin-hello{exe}",
  "binary_sha256": { "linux": "…", "windows": "…" },
  "os": ["linux", "windows"], "privilege": "user", "capabilities": [],
  "actions": [ { "name": "ping", "mutating": false, "output": "json", "timeout_secs": 30 } ] }
```

## Agent and server

HTTPS with mutual TLS, always started by the agent, under `/api/v1/agent/`. The server must reject a
request whose certificate CN differs from `agent_id`.

| Method | Path | Body or response |
|---|---|---|
| POST | `heartbeat` | `Heartbeat` |
| GET | `jobs?agent_id=…` | list of `SignedJob` |
| POST | `results` | `ResultEnvelope`, idempotent on `result_id` |

The types are in `crates/qh-protocol/src/report.rs` and `job.rs`. `tests/mockserver.py` is a minimal
server used by the tests.

## Signed configuration

A `qh-agent-config/1` document is addressed to one host, carries an increasing generation number and
is signed with a dedicated configuration key. It can set `allow_mutating`, the job keys, the enabled
plugins, the capabilities, the schedules and the package policy. It can **never** change the server
address, the CA, the plugin keys or the configuration keys. A new configuration is applied on trial
and rolled back if no heartbeat succeeds within `confirm_window`.

## Writing a plugin

```rust
use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::{Value, json};

struct Example;

impl Plugin for Example {
    const NAME: &'static str = "example";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");
    fn run(&mut self, ctx: &Ctx, action: &str, _params: Value) -> Result<Value, PluginError> {
        match action {
            "collect" => {
                ctx.progress(10, "reading");
                Ok(json!({ "answer": 42 }))
            }
            other => Err(PluginError::unknown_action(other)),
        }
    }
}

fn main() {
    qh_plugin_sdk::main(Example)
}
```

`qh-plugin-hello` is a complete example. Run a plugin without the core with
`qh-plugin-example --run collect '{"param":1}'`.
