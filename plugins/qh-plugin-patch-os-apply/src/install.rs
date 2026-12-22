//! Installation orchestration, the same on every OS:
//!
//! 1. wait for a running package manager; diagnose; broken stack → repair first
//!    (up to `auto_repair_max_level`, default 2, never rebooting on its own);
//! 2. refresh the metadata (Linux), scan, install the selection;
//! 3. failure → diagnose and repair, then retry once if the repair fixed something;
//! 4. scan again: an item counts as installed only if it is no longer pending (Linux) or the
//!    installer says so per update (Windows);
//! 5. reboot only if the job allows it and the OS needs it.

use crate::params::{InstallParams, Reboot, RepairParams};
use crate::repair::{self, Backend};
use qh_patch::diag::DiagParams;
use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::patch::{
    INSTALL_SCHEMA, InstallItem, InstallOutcome, InstallReport, ItemResult, PatchScan,
    RepairOutcome, Update,
};
use std::time::Instant;

#[derive(Debug, Default)]
pub struct InstallRun {
    pub items: Vec<InstallItem>,
    pub log: String,
    pub attempted: bool,
    /// The package manager / installer reported a failure.
    pub failed: Option<String>,
    /// Item results are final (Windows: per-update installer result). Linux: decided by rescan.
    pub resolved: bool,
    pub reboot_required: bool,
}

pub trait InstallBackend {
    fn refresh(&mut self) -> Result<(), String>;
    fn install(&mut self, ctx: &Ctx, p: &InstallParams, scan: &PatchScan) -> InstallRun;
    fn rescan(&mut self, ctx: &Ctx) -> Result<PatchScan, PluginError>;
}

pub fn item_from(u: &Update) -> InstallItem {
    InstallItem {
        name: u.name.clone(),
        arch: u.arch.clone(),
        from: u.installed.clone(),
        to: u.available.clone(),
        security: u.security,
        kb: u.kb.clone(),
        update_id: u.update_id.clone(),
        result: ItemResult::Installed,
        code: None,
        detail: None,
    }
}

pub fn not_found(n: &str) -> InstallItem {
    InstallItem {
        name: n.to_string(),
        arch: None,
        from: None,
        to: None,
        security: None,
        kb: Vec::new(),
        update_id: None,
        result: ItemResult::NotFound,
        code: None,
        detail: Some("not among the available updates".into()),
    }
}

/// Linux: an attempted item is installed if, after the run, it is no longer pending or its
/// installed version changed.
pub fn resolve(items: &mut [InstallItem], after: &PatchScan) {
    for it in items
        .iter_mut()
        .filter(|i| i.result == ItemResult::Installed)
    {
        let still = after.updates.iter().find(|u| {
            u.name == it.name && (it.arch.is_none() || u.arch.is_none() || u.arch == it.arch)
        });
        if let Some(u) = still
            && u.installed == it.from
        {
            it.result = ItemResult::Failed;
            it.detail = Some(format!(
                "still at {} after the run",
                u.installed.as_deref().unwrap_or("?")
            ));
        }
    }
}

pub fn outcome(items: &[InstallItem]) -> InstallOutcome {
    let tried: Vec<&InstallItem> = items
        .iter()
        .filter(|i| matches!(i.result, ItemResult::Installed | ItemResult::Failed))
        .collect();
    let ok = tried
        .iter()
        .filter(|i| i.result == ItemResult::Installed)
        .count();
    match (tried.len(), ok) {
        (0, _) => InstallOutcome::NothingToDo,
        (n, k) if k == n => InstallOutcome::Ok,
        (_, 0) => InstallOutcome::Failed,
        _ => InstallOutcome::Partial,
    }
}

pub fn run<B: Backend + InstallBackend>(
    ctx: &Ctx,
    b: &mut B,
    p: &InstallParams,
) -> Result<InstallReport, PluginError> {
    let started = Instant::now();
    let mut warnings = Vec::new();
    let rp = RepairParams {
        max_level: p.auto_repair_max_level.max(1),
        reboot: Reboot::Never,
        busy_wait_secs: p.busy_wait_secs,
        ..Default::default()
    };
    if b.busy() && !repair::wait_busy(ctx, b, p.busy_wait_secs) {
        return Err(PluginError::failed(format!(
            "another package manager is still running after {} s: nothing installed",
            p.busy_wait_secs
        )));
    }
    // 1. broken stack → repair before trying
    ctx.progress(5, "diagnosis");
    let mut repair_report = None;
    let pre = b.diagnose(
        ctx,
        &DiagParams {
            online: false,
            ..Default::default()
        },
    )?;
    if p.auto_repair_max_level > 0 && pre.recommended_level > 0 && !repair::repaired(&pre) {
        ctx.info("update stack needs repair before installing");
        repair_report = Some(repair::run(ctx, b, &rp)?);
    }
    // 2. refresh, scan, install
    ctx.progress(20, "refreshing package metadata");
    if let Err(e) = b.refresh() {
        warnings.push(format!(
            "metadata refresh failed, using the cached lists: {e}"
        ));
    }
    let before = b.rescan(ctx)?;
    let mut run = b.install(ctx, p, &before);
    // 3. failure → repair → one retry
    if run.failed.is_some() && p.auto_repair_max_level > 0 && repair_report.is_none() {
        warnings.push(format!(
            "installation failed ({}): diagnosing",
            run.failed.as_deref().unwrap_or("")
        ));
        let r = repair::run(ctx, b, &rp)?;
        let fixed = r.outcome == RepairOutcome::Fixed;
        repair_report = Some(r);
        if fixed {
            ctx.info("repair fixed the update stack: retrying the installation once");
            let scan = b.rescan(ctx)?;
            let mut retry = b.install(ctx, p, &scan);
            retry.log = format!("{}\n--- retry after repair ---\n{}", run.log, retry.log);
            run = retry;
        }
    }
    // 4. verify
    ctx.progress(90, "verifying");
    let after = match b.rescan(ctx) {
        Ok(s) => Some(s),
        Err(e) => {
            warnings.push(format!("scan after installation failed: {}", e.message));
            None
        }
    };
    if !run.resolved {
        match &after {
            Some(a) => resolve(&mut run.items, a),
            None if run.failed.is_some() => run
                .items
                .iter_mut()
                .filter(|i| i.result == ItemResult::Installed)
                .for_each(|i| i.result = ItemResult::Failed),
            None => {}
        }
    }
    if let Some(f) = &run.failed {
        warnings.push(f.clone());
    }
    let reboot_required = run.reboot_required || after.as_ref().is_some_and(|a| a.reboot.required);
    let mut report = InstallReport {
        schema: INSTALL_SCHEMA.into(),
        bom_ref: before.bom_ref.clone(),
        hostname: before.hostname.clone(),
        agent_id: before.agent_id.clone(),
        os: before.os.clone(),
        manager: before.manager.clone(),
        timestamp: qh_patch::now(),
        selection: p.select.as_str().into(),
        outcome: outcome(&run.items),
        items: run.items,
        before: before.summary.clone(),
        after: after.map(|a| a.summary),
        repair: repair_report,
        reboot_required,
        reboot_scheduled: None,
        log_tail: qh_patch::common::tail(&run.log, 40),
        warnings,
        duration_ms: 0,
    };
    // 5. reboot
    if reboot_required
        && p.reboot == Reboot::IfRequired
        && report.outcome != InstallOutcome::NothingToDo
    {
        match b.schedule_reboot(p.reboot_delay_secs, "updates installed") {
            Ok(t) => report.reboot_scheduled = Some(t),
            Err(e) => report.warnings.push(format!("reboot: {e}")),
        }
    }
    report.duration_ms = started.elapsed().as_millis() as u64;
    ctx.info(format!(
        "install {:?}: {} installed, {} failed, {} skipped; reboot required {}",
        report.outcome,
        report
            .items
            .iter()
            .filter(|i| i.result == ItemResult::Installed)
            .count(),
        report
            .items
            .iter()
            .filter(|i| i.result == ItemResult::Failed)
            .count(),
        report
            .items
            .iter()
            .filter(|i| matches!(i.result, ItemResult::Skipped | ItemResult::NotFound))
            .count(),
        report.reboot_required
    ));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qh_protocol::patch::UpdateAction;

    fn upd(name: &str, inst: &str, avail: &str) -> Update {
        let mut u = Update::new(name, UpdateAction::Upgrade);
        u.arch = Some("amd64".into());
        u.installed = Some(inst.into());
        u.available = Some(avail.into());
        u
    }

    #[test]
    fn resolve_and_outcome() {
        let mut items = vec![
            item_from(&upd("tar", "1", "2")),
            item_from(&upd("libc6", "1", "2")),
            not_found("nope"),
        ];
        let after = PatchScan {
            updates: vec![upd("libc6", "1", "2")],
            ..Default::default()
        };
        resolve(&mut items, &after);
        assert_eq!(items[0].result, ItemResult::Installed);
        assert_eq!(items[1].result, ItemResult::Failed);
        assert_eq!(outcome(&items), InstallOutcome::Partial);
        assert_eq!(outcome(&items[..1]), InstallOutcome::Ok);
        assert_eq!(outcome(&items[1..]), InstallOutcome::Failed);
        assert_eq!(outcome(&items[2..]), InstallOutcome::NothingToDo);
        // a newer candidate appeared meanwhile, but the installed version changed: installed
        let mut it = vec![item_from(&upd("dbus", "1", "2"))];
        resolve(
            &mut it,
            &PatchScan {
                updates: vec![upd("dbus", "2", "3")],
                ..Default::default()
            },
        );
        assert_eq!(it[0].result, ItemResult::Installed);
    }
}
