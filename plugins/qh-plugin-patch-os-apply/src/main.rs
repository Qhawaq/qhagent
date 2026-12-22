//! patch-os-apply — the mutating half of patch management, kept in its own binary so the daily
//! scan (`patch-os`) never runs elevated and never contains install code.
//!
//! Privilege `elevated`; both actions are `mutating`: the core runs them only from a signed
//! job on a host with `allow_mutating = true`.
//!
//! `install` → `qh-patch-install/1`
//!   {"select": "security"|"all"|"list", "names": [...],          // list: packages or KB/update ids
//!    "include_drivers": false, "include_optional": false,         // Windows
//!    "allow_remove": false,                                       // apt: dist-upgrade instead of upgrade
//!    "reboot": "never"|"if-required", "reboot_delay_secs": 300,
//!    "auto_repair_max_level": 2,                                  // 0..3, repair before / after a failure
//!    "busy_wait_secs": 600}
//! `repair` → `qh-patch-repair/1`
//!   {"max_level": 2, "start_level": 1,                            // 1..4, escalates only while broken
//!    "reboot": "never"|"if-required", "reboot_delay_secs": 300, "force": false,
//!    "busy_wait_secs": 600, "search_timeout_secs": 600,
//!    "dism_source": "\\\\server\\share\\Windows",                 // Windows level 3, optional
//!    "iso": {"path": "\\\\server\\iso\\win.iso", "sha256": "…"}}  // Windows level 4, required for it
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

mod install;
#[cfg(unix)]
mod linux;
mod params;
mod repair;
#[cfg_attr(not(windows), allow(dead_code))] // scripts and parsers are unit-tested on every OS
mod windows;

use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::Value;

#[cfg(unix)]
fn backend(busy_wait_secs: u64) -> Result<linux::Linux, PluginError> {
    linux::Linux::new(busy_wait_secs)
}
#[cfg(windows)]
fn backend(_busy_wait_secs: u64) -> Result<windows::live::Windows, PluginError> {
    Ok(windows::live::Windows)
}

struct Apply;

impl Plugin for Apply {
    const NAME: &'static str = "patch-os-apply";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        #[cfg(any(unix, windows))]
        {
            let out = match action {
                "install" => {
                    let p = params::parse_install(&params)?;
                    serde_json::to_value(install::run(ctx, &mut backend(p.busy_wait_secs)?, &p)?)
                }
                "repair" => {
                    let p = params::parse_repair(&params)?;
                    serde_json::to_value(repair::run(ctx, &mut backend(p.busy_wait_secs)?, &p)?)
                }
                other => return Err(PluginError::unknown_action(other)),
            };
            out.map_err(|e| PluginError::failed(e.to_string()))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (ctx, action, params);
            Err(PluginError::unsupported_os())
        }
    }
}

fn main() {
    qh_plugin_sdk::main(Apply)
}
