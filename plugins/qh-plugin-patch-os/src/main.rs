//! patch-os — which OS updates are installable now, which are security updates, whether the
//! host waits for a reboot (`scan`, output `qh-patch-scan/1`), and what blocks the update stack
//! (`diagnose`, output `qh-patch-diagnosis/1`). Read-only, unprivileged. The logic lives in the
//! `qh-patch` crate; installing and repairing are in the separate `patch-os-apply` plugin.
//!
//! `scan` params (all optional):
//!   {"stale_after_hours": 48, "online": true, "server": "default"}   // online/server: Windows
//! `diagnose` params (all optional):
//!   {"stale_after_hours": 48, "online": true}                          // online: Windows search test
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use qh_patch::{diag, parse_scan_params, scan_with};
use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::Value;

struct PatchOs;

impl Plugin for PatchOs {
    const NAME: &'static str = "patch-os";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        let out = match action {
            "scan" => serde_json::to_value(scan_with(ctx, &parse_scan_params(&params)?)?),
            "diagnose" => serde_json::to_value(diag::diagnose(ctx, &diag::parse_params(&params)?)?),
            other => return Err(PluginError::unknown_action(other)),
        };
        out.map_err(|e| PluginError::failed(e.to_string()))
    }
}

fn main() {
    qh_plugin_sdk::main(PatchOs)
}
