//! pkg — install and remove application software (apt, dnf/dnf5, Windows MSI/EXE).
//!
//! Privilege `elevated`; both actions are `mutating`: the core runs them only from a signed job
//! on a host with `allow_mutating = true`. Output `qh-pkg-result/1`.
//!
//! `install`
//!   {"packages": ["htop", {"name": "nginx", "version": "1.24.0-2ubuntu7.1", "arch": "amd64"}],
//!    "source": "internal"|"public",          // public = emergency, this transaction only
//!    "refresh": true, "upgrade": false,      // upgrade: installed → candidate
//!    "allow_downgrade": false, "install_recommends": null,
//!    "max_extra_removals": 0, "allow_removals": [],
//!    "reboot": "never"|"if-required", "reboot_delay_secs": 300, "busy_wait_secs": 600,
//!    "dry_run": false}
//! `remove`
//!   {"packages": ["htop"], "purge": false, "autoremove": false,
//!    "ignore_dependents": false,             // Windows: remove although other software uses it
//!    "max_extra_removals": 0, "allow_removals": [], "reboot": …, "busy_wait_secs": 600,
//!    "dry_run": false}
//!
//! Host policy: `pkg-policy.toml` next to agent.toml (see `policy.rs`).
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

#[cfg(unix)]
mod linux;
mod params;
mod plan;
mod policy;
mod run;
// the Windows backend's pure parts are unit-tested on every OS
#[cfg_attr(not(windows), allow(dead_code))]
mod win;
#[cfg(windows)]
mod winapi;

use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::Value;

struct Pkg;

impl Plugin for Pkg {
    const NAME: &'static str = "pkg";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        let action = match action {
            "install" => params::Action::Install,
            "remove" => params::Action::Remove,
            other => return Err(PluginError::unknown_action(other)),
        };
        let req = params::parse(action, &params)?;
        #[cfg(unix)]
        {
            let mut b = linux::Linux::new(req.busy_wait_secs).map_err(PluginError::failed)?;
            let pol = policy::Policy::load(&policy::config_dir());
            let host = qh_patch::hostname();
            let r = run::run(ctx, &mut b, &req, pol, (&host, &ctx.agent_id))?;
            serde_json::to_value(r).map_err(|e| PluginError::failed(e.to_string()))
        }
        #[cfg(windows)]
        {
            let mut b = win::live::Windows::new(&req);
            let pol = policy::Policy::load(&policy::config_dir());
            let host = qh_patch::hostname();
            let r = run::run(ctx, &mut b, &req, pol, (&host, &ctx.agent_id))?;
            serde_json::to_value(r).map_err(|e| PluginError::failed(e.to_string()))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (ctx, req);
            Err(PluginError::unsupported_os())
        }
    }
}

fn main() {
    qh_plugin_sdk::main(Pkg)
}
