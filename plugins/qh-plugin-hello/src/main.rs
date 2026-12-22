//! hello — diagnostic plugin: proves the core <-> plugin path end to end.
use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::{Value, json};

struct Hello;

impl Plugin for Hello {
    const NAME: &'static str = "hello";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        match action {
            "ping" => {
                ctx.info("pong");
                Ok(json!({
                    "pong": true,
                    "agent_id": ctx.agent_id,
                    "hostname": gethostname::gethostname().to_string_lossy(),
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "pid": std::process::id(),
                    "uid": current_uid(),
                }))
            }
            "echo" => Ok(params),
            "sleep" => {
                let secs = params.get("secs").and_then(Value::as_u64).unwrap_or(5);
                for i in 0..secs {
                    ctx.progress(((i * 100) / secs.max(1)) as u8, format!("{i}/{secs}"));
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                Ok(json!({"slept": secs}))
            }
            other => Err(PluginError::unknown_action(other)),
        }
    }
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
}
#[cfg(not(unix))]
fn current_uid() -> Option<u32> {
    None
}

fn main() {
    qh_plugin_sdk::main(Hello)
}
