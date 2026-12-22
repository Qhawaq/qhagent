//! Repair orchestration, the same on every OS:
//!
//! 1. diagnose; if another package manager is running, wait for it (never kill it);
//! 2. nothing to do → `healthy`; only causes outside the agent (network, disk, antivirus) →
//!    `not-repairable`, nothing touched; reboot pending and allowed → schedule it, stop;
//! 3. run level 1, diagnose again; still broken → level 2, … up to `max_level` (job param,
//!    default 2). Stop as soon as the diagnosis is clean or a reboot became necessary.
//!
//! The OS-specific work is behind `Backend`.

use crate::params::{Reboot, RepairParams};
use qh_patch::diag::DiagParams;
use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::patch::{
    Diagnosis, Fault, REPAIR_SCHEMA, RepairOutcome, RepairReport, RepairStep,
};
use std::time::Instant;

pub trait Backend {
    /// Highest level this OS implements.
    fn max_level(&self) -> u8;
    /// Run one level. `diag` is the latest diagnosis (some steps only apply to some faults).
    fn level(
        &mut self,
        ctx: &Ctx,
        level: u8,
        diag: &Diagnosis,
        p: &RepairParams,
    ) -> Vec<RepairStep>;
    fn diagnose(&mut self, ctx: &Ctx, p: &DiagParams) -> Result<Diagnosis, PluginError> {
        qh_patch::diag::diagnose(ctx, p)
    }
    /// Another package manager / installer is running right now.
    fn busy(&self) -> bool;
    /// Schedule a reboot; returns the RFC 3339 time.
    fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String>;
}

/// Time a step.
pub fn step(
    level: u8,
    action: &str,
    f: impl FnOnce() -> Result<(String, Option<String>), String>,
) -> RepairStep {
    let t = Instant::now();
    let (ok, detail, backup) = match f() {
        Ok((d, b)) => (true, d, b),
        Err(e) => (false, e, None),
    };
    RepairStep {
        level,
        action: action.to_string(),
        ok,
        detail,
        backup,
        duration_ms: t.elapsed().as_millis() as u64,
    }
}

/// Clean enough: nothing repairable left and no blocker except a pending reboot.
pub fn repaired(d: &Diagnosis) -> bool {
    d.findings.iter().all(|f| f.level == 0)
        && d.blockers().iter().all(|f| f.fault == Fault::PendingReboot)
}

pub fn wait_busy(ctx: &Ctx, b: &dyn Backend, secs: u64) -> bool {
    let t = Instant::now();
    let mut said = false;
    while b.busy() {
        if t.elapsed().as_secs() >= secs {
            return false;
        }
        if !said {
            ctx.info(format!(
                "another package manager is running: waiting up to {secs} s"
            ));
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
    true
}

pub fn run(ctx: &Ctx, b: &mut dyn Backend, p: &RepairParams) -> Result<RepairReport, PluginError> {
    let started = Instant::now();
    let dp = DiagParams {
        search_timeout_secs: p.search_timeout_secs,
        ..Default::default()
    };
    ctx.progress(2, "diagnosis");
    let mut before = b.diagnose(ctx, &dp)?;
    if before.has(Fault::Busy) && wait_busy(ctx, b, p.busy_wait_secs) {
        before = b.diagnose(ctx, &dp)?;
    }
    let mut r = RepairReport {
        schema: REPAIR_SCHEMA.into(),
        bom_ref: before.bom_ref.clone(),
        hostname: before.hostname.clone(),
        agent_id: before.agent_id.clone(),
        os: before.os.clone(),
        manager: before.manager.clone(),
        timestamp: qh_patch::now(),
        max_level: p.max_level,
        outcome: RepairOutcome::Healthy,
        next_level: None,
        levels_run: Vec::new(),
        steps: Vec::new(),
        before: before.clone(),
        after: None,
        reboot_required: before.has(Fault::PendingReboot),
        reboot_scheduled: None,
        warnings: Vec::new(),
        duration_ms: 0,
    };
    let finish = |mut r: RepairReport| {
        r.duration_ms = started.elapsed().as_millis() as u64;
        ctx.info(format!(
            "repair: {:?}, levels {:?}, reboot required {}",
            r.outcome, r.levels_run, r.reboot_required
        ));
        Ok(r)
    };

    if before.has(Fault::Busy) {
        r.outcome = RepairOutcome::NotRepairable;
        r.warnings.push(format!(
            "package manager still running after {} s: nothing touched",
            p.busy_wait_secs
        ));
        return finish(r);
    }
    if before.healthy && !p.force {
        return finish(r);
    }
    if before.has(Fault::PendingReboot) {
        if p.reboot == Reboot::IfRequired {
            match b.schedule_reboot(p.reboot_delay_secs, "pending servicing before repair") {
                Ok(t) => r.reboot_scheduled = Some(t),
                Err(e) => r.warnings.push(format!("reboot: {e}")),
            }
            r.outcome = RepairOutcome::NeedsReboot;
            return finish(r);
        }
        r.warnings.push("reboot pending and not allowed by the job (reboot=never): repairing anyway, results may be partial".into());
    }
    if before.recommended_level == 0 && !p.force {
        r.outcome = if before.has(Fault::PendingReboot) && before.blockers().len() == 1 {
            RepairOutcome::NeedsReboot
        } else {
            RepairOutcome::NotRepairable
        };
        return finish(r);
    }

    let top = p.max_level.min(b.max_level());
    let mut cur = before.clone();
    let mut decided = None;
    for level in p.start_level.min(top)..=top {
        ctx.progress((10 + level * 20).min(95), format!("repair level {level}"));
        let steps = b.level(ctx, level, &cur, p);
        for s in &steps {
            let m = format!(
                "L{} {}: {} {}",
                s.level,
                s.action,
                if s.ok { "ok" } else { "FAILED" },
                s.detail
            );
            if s.ok { ctx.info(m) } else { ctx.warn(m) }
        }
        r.steps.extend(steps);
        r.levels_run.push(level);
        cur = match b.diagnose(ctx, &dp) {
            Ok(d) => d,
            Err(e) => {
                r.warnings.push(format!(
                    "diagnosis after level {level} failed: {}",
                    e.message
                ));
                decided = Some(RepairOutcome::NotFixed);
                break;
            }
        };
        // a reboot that this repair made necessary (DISM/SFC): the fix completes at restart
        if cur.has(Fault::PendingReboot) && !before.has(Fault::PendingReboot) {
            decided = Some(RepairOutcome::NeedsReboot);
            break;
        }
        if repaired(&cur) {
            decided = Some(RepairOutcome::Fixed);
            break;
        }
    }
    r.reboot_required = cur.has(Fault::PendingReboot);
    r.outcome = decided.unwrap_or(if cur.recommended_level > top {
        r.next_level = Some(cur.recommended_level);
        RepairOutcome::NeedsHigherLevel
    } else {
        RepairOutcome::NotFixed
    });
    if r.reboot_required && p.reboot == Reboot::IfRequired && r.reboot_scheduled.is_none() {
        match b.schedule_reboot(p.reboot_delay_secs, "repair of the update stack") {
            Ok(t) => r.reboot_scheduled = Some(t),
            Err(e) => r.warnings.push(format!("reboot: {e}")),
        }
    }
    r.after = Some(cur);
    finish(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qh_protocol::patch::Finding;

    /// Scripted backend: each diagnosis pops the next list of findings.
    struct Fake {
        diags: Vec<Vec<(Fault, u8)>>,
        levels: Vec<u8>,
        reboots: u32,
    }
    impl Backend for Fake {
        fn max_level(&self) -> u8 {
            3
        }
        fn level(
            &mut self,
            _: &Ctx,
            level: u8,
            _: &Diagnosis,
            _: &RepairParams,
        ) -> Vec<RepairStep> {
            self.levels.push(level);
            vec![step(level, "x", || Ok(("done".into(), None)))]
        }
        fn diagnose(&mut self, _: &Ctx, _: &DiagParams) -> Result<Diagnosis, PluginError> {
            let f = if self.diags.len() > 1 {
                self.diags.remove(0)
            } else {
                self.diags[0].clone()
            };
            let mut d = Diagnosis {
                findings: f
                    .into_iter()
                    .map(|(fault, level)| Finding {
                        fault,
                        level,
                        evidence: String::new(),
                        code: None,
                        hint: None,
                    })
                    .collect(),
                ..Default::default()
            };
            d.conclude();
            Ok(d)
        }
        fn busy(&self) -> bool {
            false
        }
        fn schedule_reboot(&mut self, _: u64, _: &str) -> Result<String, String> {
            self.reboots += 1;
            Ok("t".into())
        }
    }
    fn ctx() -> Ctx {
        qh_plugin_sdk::Ctx::standalone()
    }
    fn go(diags: Vec<Vec<(Fault, u8)>>, p: RepairParams) -> (RepairReport, Fake) {
        let mut b = Fake {
            diags,
            levels: vec![],
            reboots: 0,
        };
        let r = run(&ctx(), &mut b, &p).unwrap();
        (r, b)
    }

    #[test]
    fn escalation() {
        use Fault::*;
        let d = RepairParams::default;
        let (r, b) = go(vec![vec![]], d());
        assert_eq!((r.outcome, b.levels.len()), (RepairOutcome::Healthy, 0));
        // fixed at level 1
        let (r, b) = go(vec![vec![(Interrupted, 1)], vec![]], d());
        assert_eq!(
            (r.outcome, b.levels.clone()),
            (RepairOutcome::Fixed, vec![1])
        );
        // escalates to 2, fixed there
        let (r, b) = go(vec![vec![(Cache, 2)], vec![(Cache, 2)], vec![]], d());
        assert_eq!(
            (r.outcome, b.levels.clone()),
            (RepairOutcome::Fixed, vec![1, 2])
        );
        // needs 3 but the job allows 2 (default): stops and says which level
        let (r, b) = go(vec![vec![(ComponentStore, 3)]], d());
        assert_eq!(
            (r.outcome, r.next_level, b.levels.clone()),
            (RepairOutcome::NeedsHigherLevel, Some(3), vec![1, 2])
        );
        // allowed 3: DISM leaves a reboot pending → stop, schedule if allowed
        let p = RepairParams {
            max_level: 3,
            reboot: Reboot::IfRequired,
            ..d()
        };
        let (r, b) = go(
            vec![
                vec![(ComponentStore, 3)],
                vec![(ComponentStore, 3)],
                vec![(ComponentStore, 3)],
                vec![(PendingReboot, 0)],
            ],
            p,
        );
        assert_eq!(
            (r.outcome, b.levels.clone(), b.reboots),
            (RepairOutcome::NeedsReboot, vec![1, 2, 3], 1)
        );
        assert!(r.reboot_scheduled.is_some());
        // network only: nothing touched
        let (r, b) = go(vec![vec![(Network, 0)]], d());
        assert_eq!(
            (r.outcome, b.levels.len()),
            (RepairOutcome::NotRepairable, 0)
        );
        // pending reboot first, reboot allowed: only the reboot
        let p = RepairParams {
            reboot: Reboot::IfRequired,
            ..d()
        };
        let (r, b) = go(vec![vec![(PendingReboot, 0), (Cache, 2)]], p);
        assert_eq!(
            (r.outcome, b.levels.len(), b.reboots),
            (RepairOutcome::NeedsReboot, 0, 1)
        );
        // not fixable within the allowed levels and nothing higher suggested
        let (r, _) = go(vec![vec![(BrokenDeps, 1)]], d());
        assert_eq!(r.outcome, RepairOutcome::NotFixed);
        // force on a healthy host runs the levels
        let (r, b) = go(
            vec![vec![]],
            RepairParams {
                force: true,
                max_level: 1,
                ..d()
            },
        );
        assert_eq!(
            (r.outcome, b.levels.clone()),
            (RepairOutcome::Fixed, vec![1])
        );
        // operator asks for a components reset directly
        let (r, b) = go(
            vec![vec![]],
            RepairParams {
                force: true,
                start_level: 2,
                max_level: 2,
                ..d()
            },
        );
        assert_eq!(
            (r.outcome, b.levels.clone()),
            (RepairOutcome::Fixed, vec![2])
        );
    }
}
