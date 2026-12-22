//! inventory-hardware — minimal hardware inventory as a CycloneDX 1.6 BOM.
//!
//! Action `collect` (read-only, no parameters). The machine is `metadata.component` with the
//! same bom-ref as the software BOM (`host:<hostname>`), so the server can join the two.
//! Parts are components tagged `qh:hw:class` = firmware | cpu | memory | disk | nic | tpm.
//!
//! Linux: sysfs/procfs/udev reads only (unprivileged; DMI serial/UUID need root and are
//! listed in `qh:hw:restricted` when unreadable). Windows: one PowerShell/CIM call.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

#[cfg(unix)]
mod linux;
mod model;
#[cfg(windows)]
mod wincollect;
#[cfg_attr(not(windows), allow(dead_code))] // parser is unit-tested on every OS
mod winmodel;

use model::*;
use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::Value;

struct Hardware;

#[cfg(unix)]
fn gather(_ctx: &Ctx) -> HwInfo {
    // QH_HW_ROOT: read a captured sysfs tree instead of "/" (debugging with --run only;
    // the core clears the plugin environment, so it cannot be set in managed mode)
    let root = std::env::var_os("QH_HW_ROOT").unwrap_or_else(|| "/".into());
    linux::collect(std::path::Path::new(&root))
}

#[cfg(windows)]
fn gather(ctx: &Ctx) -> HwInfo {
    ctx.progress(10, "powershell: CIM");
    match wincollect::run_script().and_then(|j| winmodel::parse(&j)) {
        Ok(mut hw) => {
            if hw.tpm.is_none() {
                hw.warnings
                    .push("TPM not found or Win32_Tpm not readable with these privileges".into());
            }
            hw
        }
        Err(e) => HwInfo {
            warnings: vec![format!("hardware query failed: {e}")],
            ..Default::default()
        },
    }
}

fn collect(ctx: &Ctx, params: &Value) -> Result<Value, PluginError> {
    if !params.is_null() && params.as_object().is_none_or(|o| !o.is_empty()) {
        return Err(PluginError::invalid_params("collect takes no parameters"));
    }
    let started = std::time::Instant::now();
    let hw = gather(ctx);
    for w in &hw.warnings {
        ctx.warn(w);
    }
    if hw.system.vendor.is_none() && hw.system.model.is_none() && hw.cpus.is_empty() {
        return Err(PluginError::failed(format!(
            "no hardware information collected: {}",
            hw.warnings.join("; ")
        )));
    }
    let hostname = gethostname::gethostname().to_string_lossy().to_string();
    let bom = to_bom(
        &hw,
        &BomInput {
            hostname: &hostname,
            agent_id: &ctx.agent_id,
            arch: std::env::consts::ARCH,
            os: std::env::consts::OS,
            tool_version: env!("CARGO_PKG_VERSION"),
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            serial_number: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            elapsed_ms: started.elapsed().as_millis(),
        },
    );
    ctx.progress(100, "done");
    ctx.info(format!(
        "{} hardware components in {} ms",
        bom.components.len(),
        started.elapsed().as_millis()
    ));
    serde_json::to_value(&bom).map_err(|e| PluginError::failed(e.to_string()))
}

impl Plugin for Hardware {
    const NAME: &'static str = "inventory-hardware";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        match action {
            "collect" => collect(ctx, &params),
            other => Err(PluginError::unknown_action(other)),
        }
    }
}

fn main() {
    qh_plugin_sdk::main(Hardware)
}
