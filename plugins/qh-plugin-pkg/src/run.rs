//! Orchestration, the same for every backend:
//!
//! 1. host policy (install: required, fail closed); wait for a running package manager;
//! 2. state before (not readable → the job fails, nothing changed); requests already satisfied are dropped (`already-installed` / `not-installed`);
//! 3. public source → enabled for this transaction only; refresh metadata (install);
//! 4. simulate → plan with origins and reasons → check against the policy. Any violation →
//!    `rejected`, nothing changed. `dry_run` → `planned`;
//! 5. execute exactly the planned request; state after; every plan entry verified;
//! 6. reboot only if the job allows it and the OS needs it.

use crate::params::{Action, Reboot, Request};
use crate::plan::{self, Facts, Kind, State};
use crate::policy::Policy;
use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::pkg::{
    ItemResult, Outcome, PackageSpec, PkgItem, PkgReport, PlanEntry, RESULT_SCHEMA, Rule, Source,
    Violation,
};
use std::collections::BTreeSet;
use std::time::Instant;

#[derive(Debug, Default)]
pub struct SimError {
    pub not_found: Vec<String>,
    pub message: String,
    /// Rule to report when not a not-found (default: unresolvable).
    pub rule: Option<Rule>,
}

pub trait Backend {
    fn manager(&self) -> String;
    /// What the plan's origins are (apt URIs, dnf repository ids, Windows installer locations).
    fn kind(&self) -> Kind;
    /// Install: is the request already satisfied by what is installed? Default: installed
    /// version equal to the requested one, or any version without `upgrade`.
    fn satisfied(&self, s: &PackageSpec, inst: Option<&String>, upgrade: bool) -> bool {
        match (inst, &s.version) {
            (Some(v), Some(want)) => want == v,
            (Some(_), None) => !upgrade,
            (None, _) => false,
        }
    }
    /// After the run: is this plan entry in the planned state?
    fn entry_ok(&self, e: &PlanEntry, now: Option<&String>) -> bool {
        if e.op.removes() {
            now.is_none()
        } else {
            match &e.to {
                Some(to) => now == Some(to),
                None => now.is_some(),
            }
        }
    }
    fn busy(&self) -> bool;
    /// Enable the public sources for this transaction (undone when the backend is dropped).
    fn enable_public(&mut self, policy: &Policy) -> Result<(), String>;
    fn refresh(&mut self) -> Result<String, String>;
    /// What is installed. An error is "could not look": never an empty state.
    fn state(&mut self, names: &[String]) -> Result<State, String>;
    fn simulate(
        &mut self,
        req: &Request,
        targets: &[PackageSpec],
        autoremove: bool,
        allowed: &[String],
        before: &State,
    ) -> Result<Vec<PlanEntry>, SimError>;
    fn facts(&mut self, plan: &[PlanEntry]) -> Facts;
    /// apt: packages already unused (what `apt-get autoremove` would remove now).
    fn orphans(&mut self) -> BTreeSet<String> {
        BTreeSet::new()
    }
    /// Run the transaction; (success, full output).
    fn execute(&mut self, req: &Request, targets: &[PackageSpec]) -> (bool, String);
    fn reboot_required(&self) -> bool;
    fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String>;
}

fn rejected(rule: Rule, package: Option<&str>, detail: impl Into<String>) -> Violation {
    Violation {
        rule,
        package: package.map(String::from),
        detail: detail.into(),
    }
}

fn item(spec: &PackageSpec, before: Option<&String>, result: ItemResult) -> PkgItem {
    PkgItem {
        name: spec.name.clone(),
        arch: spec.arch.clone(),
        requested_version: spec.version.clone(),
        before: before.cloned(),
        after: None,
        result,
        origin: None,
        detail: None,
    }
}

pub fn run(
    ctx: &Ctx,
    b: &mut dyn Backend,
    req: &Request,
    policy: Result<Option<Policy>, String>,
    host: (&str, &str),
) -> Result<PkgReport, PluginError> {
    let started = Instant::now();
    let mut r = PkgReport {
        schema: RESULT_SCHEMA.into(),
        bom_ref: format!("host:{}", host.0),
        hostname: host.0.into(),
        agent_id: host.1.into(),
        os: std::env::consts::OS.into(),
        manager: b.manager(),
        timestamp: qh_patch::now(),
        action: req.action.as_str().into(),
        source: req.source,
        emergency: req.source == Source::Public,
        dry_run: req.dry_run,
        outcome: Outcome::NothingToDo,
        items: Vec::new(),
        plan: Vec::new(),
        violations: Vec::new(),
        findings: Vec::new(),
        reboot_required: false,
        reboot_scheduled: None,
        log_tail: Vec::new(),
        warnings: Vec::new(),
        duration_ms: 0,
    };
    let finish = |mut r: PkgReport| {
        r.duration_ms = started.elapsed().as_millis() as u64;
        ctx.info(format!(
            "pkg {} ({:?}{}): {:?}, {} plan entries, {} violations",
            r.action,
            r.source,
            if r.dry_run { ", dry run" } else { "" },
            r.outcome,
            r.plan.len(),
            r.violations.len()
        ));
        Ok(r)
    };
    let reject_all = |r: &mut PkgReport, before: &State| {
        r.outcome = Outcome::Rejected;
        r.items = req
            .packages
            .iter()
            .map(|s| {
                item(
                    s,
                    plan::installed(before, &s.name, s.arch.as_deref()),
                    ItemResult::Rejected,
                )
            })
            .collect();
    };

    // 1. policy
    let policy = match policy {
        Ok(p) => p,
        Err(e) => {
            r.violations.push(rejected(Rule::Policy, None, e));
            reject_all(&mut r, &State::new());
            return finish(r);
        }
    };
    if req.action == Action::Install {
        let what = if req.source == Source::Public {
            "public"
        } else {
            "internal"
        };
        let configured = policy.as_ref().is_some_and(|p| {
            let o = if req.source == Source::Public {
                &p.public
            } else {
                &p.internal
            };
            o.as_ref().is_some_and(|o| match b.kind() {
                Kind::Apt => !o.apt_uris.is_empty(),
                Kind::Dnf => !o.dnf_repos.is_empty(),
                Kind::Win => !o.win_sources.is_empty(),
            })
        });
        if !configured {
            let file = crate::policy::config_dir().join(crate::policy::FILE);
            r.violations.push(rejected(
                Rule::Policy,
                None,
                format!(
                    "no allowed origins for source '{what}' in {}: nothing is installed without a host policy",
                    file.display()
                ),
            ));
            reject_all(&mut r, &State::new());
            return finish(r);
        }
    }
    if b.busy() && !wait_busy(ctx, b, req.busy_wait_secs) {
        return Err(PluginError::failed(format!(
            "another package manager is still running after {} s: nothing changed",
            req.busy_wait_secs
        )));
    }

    // 2. state before; drop what is already satisfied
    ctx.progress(5, "state before");
    let names: Vec<String> = req.packages.iter().map(|s| s.name.clone()).collect();
    let before = b.state(&names).map_err(|e| {
        PluginError::failed(format!("cannot tell what is installed: {e}: nothing changed"))
    })?;
    let mut targets: Vec<PackageSpec> = Vec::new();
    for s in &req.packages {
        let inst = plan::installed(&before, &s.name, s.arch.as_deref());
        let satisfied = match req.action {
            Action::Install => b.satisfied(s, inst, req.upgrade),
            Action::Remove => inst.is_none(),
        };
        if satisfied {
            let res = if req.action == Action::Install {
                ItemResult::AlreadyInstalled
            } else {
                ItemResult::NotInstalled
            };
            r.items.push(item(s, inst, res));
        } else {
            targets.push(s.clone());
        }
    }
    if targets.is_empty() {
        return finish(r);
    }

    // 3. sources and metadata
    if req.source == Source::Public {
        ctx.progress(10, "enabling the public sources for this transaction");
        if let Err(e) = b.enable_public(policy.as_ref().expect("checked above")) {
            r.violations.push(rejected(Rule::Policy, None, e));
            reject_all(&mut r, &before);
            return finish(r);
        }
    }
    if req.action == Action::Install && req.refresh {
        ctx.progress(15, "refreshing package metadata");
        match b.refresh() {
            Ok(w) if !w.is_empty() => r.warnings.push(w),
            Ok(_) => {}
            Err(e) => r.warnings.push(format!(
                "metadata refresh failed, using the cached lists: {e}"
            )),
        }
    }

    // 4. plan and policy
    ctx.progress(30, "simulating");
    let allowed = plan::allowed(policy.as_ref(), req.source, b.kind());
    let sim = b.simulate(req, &targets, false, &allowed, &before);
    let mut planned = match sim {
        Ok(p) => p,
        Err(e) => {
            for n in &e.not_found {
                r.violations.push(rejected(
                    Rule::NotFound,
                    Some(n),
                    format!("{n}: not available from the enabled sources (or not in the requested version)"),
                ));
            }
            if e.not_found.is_empty() {
                r.violations.push(rejected(
                    e.rule.unwrap_or(Rule::Unresolvable),
                    None,
                    e.message.clone(),
                ));
            }
            r.log_tail = qh_patch::common::tail(&e.message, 20);
            reject_all(&mut r, &before);
            return finish(r);
        }
    };
    // what the real run removes besides the request: apt's --autoremove would take every orphan
    // on the host, including ones that have nothing to do with this job. Only the packages this
    // removal leaves orphaned are added, by name; orphans that were already there stay.
    let mut autoremoved = BTreeSet::new();
    let mut exec_targets = targets.clone();
    if req.action == Action::Remove && req.autoremove && b.kind() == Kind::Apt {
        let without: BTreeSet<String> = planned.iter().map(|e| e.name.clone()).collect();
        let orphans_before = b.orphans();
        match b.simulate(req, &targets, true, &allowed, &before) {
            Ok(with) => {
                let newly: Vec<&PlanEntry> =
                    with.iter().filter(|e| !without.contains(&e.name)).collect();
                let left: Vec<String> = newly
                    .iter()
                    .filter(|e| orphans_before.contains(&e.name))
                    .map(|e| e.name.clone())
                    .collect();
                if !left.is_empty() {
                    r.warnings.push(format!(
                        "already unused before this job, left installed: {}",
                        left.join(", ")
                    ));
                }
                for e in newly.iter().filter(|e| !orphans_before.contains(&e.name)) {
                    autoremoved.insert(e.name.clone());
                    exec_targets.push(PackageSpec {
                        name: e.name.clone(),
                        arch: e.arch.clone().filter(|a| a != "all"),
                        ..Default::default()
                    });
                }
            }
            Err(e) => r
                .warnings
                .push(format!("autoremove simulation failed: {}", e.message)),
        }
        if !autoremoved.is_empty() {
            match b.simulate(req, &exec_targets, false, &allowed, &before) {
                Ok(p) => planned = p,
                Err(e) => {
                    r.violations
                        .push(rejected(Rule::Unresolvable, None, e.message.clone()));
                    r.log_tail = qh_patch::common::tail(&e.message, 20);
                    reject_all(&mut r, &before);
                    return finish(r);
                }
            }
        }
    }
    plan::assign_reasons(&mut planned, &req.packages, req.action, &autoremoved);
    let facts = b.facts(&planned);
    r.violations = plan::check(&planned, req, policy.as_ref(), &facts, b.kind());
    // requested packages the plan does not touch (apt: "already the newest version")
    for s in &targets {
        if !planned.iter().any(|e| plan::matches(s, e)) && req.action == Action::Install {
            r.warnings.push(format!(
                "{}: not changed by the transaction (already in the candidate version?)",
                s.name
            ));
        }
    }
    r.plan = planned;
    if !r.violations.is_empty() {
        reject_all(&mut r, &before);
        return finish(r);
    }
    if req.dry_run {
        r.outcome = Outcome::Planned;
        for s in &targets {
            let mut it = item(
                s,
                plan::installed(&before, &s.name, s.arch.as_deref()),
                ItemResult::Planned,
            );
            if let Some(e) = r.plan.iter().find(|e| plan::matches(s, e)) {
                it.after = e.to.clone();
                it.origin = e.origin.clone();
            }
            r.items.push(it);
        }
        return finish(r);
    }

    // 5. execute and verify
    ctx.progress(
        50,
        format!("{} {} package(s)", req.action.as_str(), targets.len()),
    );
    let (ok, log) = b.execute(req, &exec_targets);
    r.log_tail = qh_patch::common::tail(&log, 40);
    if !ok {
        r.warnings.push(format!("{} reported a failure", r.manager));
    }
    ctx.progress(90, "verifying");
    let all: Vec<String> = r.plan.iter().map(|e| e.name.clone()).chain(names).collect();
    let (after, unverified) = match b.state(&all) {
        Ok(s) => (s, None),
        Err(e) => (State::new(), Some(e)),
    };
    if let Some(e) = &unverified {
        r.warnings.push(format!(
            "{} ran, but the result could not be verified: {e}",
            req.action.as_str()
        ));
    }
    let mut failed_entries = Vec::new();
    let mut in_place = BTreeSet::new();
    for e in &r.plan {
        let now = plan::installed(&after, &e.name, e.arch.as_deref());
        // no state to compare with: nothing is confirmed, not even a removal
        if unverified.is_some() {
            continue;
        }
        if b.entry_ok(e, now) {
            in_place.insert(e.name.clone());
        } else {
            failed_entries.push(format!(
                "{} {:?}: expected {}, found {}",
                e.name,
                e.op,
                if e.op.removes() {
                    "not installed".into()
                } else {
                    e.to.clone().unwrap_or_default()
                },
                now.cloned().unwrap_or_else(|| "not installed".into())
            ));
        }
    }
    if !failed_entries.is_empty() {
        r.warnings.push(format!(
            "state after the run differs from the plan: {}",
            failed_entries.join("; ")
        ));
    }
    for s in &targets {
        let b4 = plan::installed(&before, &s.name, s.arch.as_deref());
        let now = plan::installed(&after, &s.name, s.arch.as_deref());
        let entry = r.plan.iter().find(|e| plan::matches(s, e));
        let mut it = item(s, b4, ItemResult::Failed);
        it.after = now.cloned();
        it.origin = entry.and_then(|e| e.origin.clone());
        let good = match entry {
            Some(e) => b.entry_ok(e, now),
            None => match req.action {
                Action::Install => b.satisfied(s, now, false),
                Action::Remove => now.is_none(),
            },
        };
        it.result = match (req.action, good && unverified.is_none()) {
            (_, false) => ItemResult::Failed,
            (Action::Install, true) => ItemResult::Installed,
            (Action::Remove, true) => ItemResult::Removed,
        };
        if it.result == ItemResult::Failed {
            it.detail = Some(match &unverified {
                Some(_) => "state after the run: unknown".into(),
                None => format!(
                    "state after the run: {}",
                    now.map_or("not installed".to_string(), |v| v.clone())
                ),
            });
        }
        r.items.push(it);
    }
    let done: Vec<&PkgItem> = r
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.result,
                ItemResult::Installed | ItemResult::Removed | ItemResult::Failed
            )
        })
        .collect();
    let bad = done
        .iter()
        .filter(|i| i.result == ItemResult::Failed)
        .count();
    r.outcome = match (done.len(), bad) {
        (0, _) => Outcome::NothingToDo,
        (_, 0) if failed_entries.is_empty() => Outcome::Ok,
        (_, 0) => Outcome::Partial, // requested ones fine, some dependency not as planned
        (n, k) if k == n => Outcome::Failed,
        _ => Outcome::Partial,
    };
    // packages that came from the public source will not follow the internal repository
    if req.source == Source::Public {
        let kind = b.kind();
        let internal = plan::allowed(policy.as_ref(), Source::Internal, kind);
        let from_public: Vec<String> = r
            .plan
            .iter()
            .filter(|e| !e.op.removes() && in_place.contains(&e.name))
            .filter(|e| {
                e.origin
                    .as_ref()
                    .is_some_and(|o| !plan::origin_ok(o, &internal, kind))
            })
            .map(|e| format!("{} {}", e.name, e.to.as_deref().unwrap_or("")))
            .collect();
        if !from_public.is_empty() {
            r.findings.push(format!(
                "installed from the public (emergency) source: {}. They will not receive updates unless the internal repository publishes a newer version",
                from_public.join(", ")
            ));
        }
    }

    // 6. reboot
    r.reboot_required = b.reboot_required();
    if r.reboot_required
        && req.reboot == Reboot::IfRequired
        && matches!(r.outcome, Outcome::Ok | Outcome::Partial)
    {
        match b.schedule_reboot(req.reboot_delay_secs, "packages changed") {
            Ok(t) => r.reboot_scheduled = Some(t),
            Err(e) => r.warnings.push(format!("reboot: {e}")),
        }
    }
    finish(r)
}

fn wait_busy(ctx: &Ctx, b: &dyn Backend, secs: u64) -> bool {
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
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    true
}

// Linux-style package specs: on Windows every spec also needs detect/installer (win.rs tests)
#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use crate::params::parse;
    use qh_protocol::pkg::{Op, Reason};
    use serde_json::json;

    /// In-memory package manager: a repository of (name, version, origin) and an installed set.
    struct Fake {
        repo: Vec<(&'static str, &'static str, &'static str)>,
        st: State,
        executed: bool,
        public_enabled: bool,
        /// The nth look at the state fails (1 = before the run, 2 = after).
        blind_at: usize,
        looks: usize,
        /// The installer says it is fine and installs nothing.
        noop: bool,
    }

    impl Backend for Fake {
        fn manager(&self) -> String {
            "fake".into()
        }
        fn kind(&self) -> Kind {
            Kind::Apt
        }
        fn busy(&self) -> bool {
            false
        }
        fn enable_public(&mut self, _: &Policy) -> Result<(), String> {
            self.public_enabled = true;
            Ok(())
        }
        fn refresh(&mut self) -> Result<String, String> {
            Ok(String::new())
        }
        fn state(&mut self, _: &[String]) -> Result<State, String> {
            self.looks += 1;
            if self.looks == self.blind_at {
                return Err("blocked".into());
            }
            Ok(self.st.clone())
        }
        fn simulate(
            &mut self,
            req: &Request,
            t: &[PackageSpec],
            _: bool,
            _: &[String],
            before: &State,
        ) -> Result<Vec<PlanEntry>, SimError> {
            let mut out = Vec::new();
            for s in t {
                if req.action == Action::Remove {
                    out.push(PlanEntry {
                        name: s.name.clone(),
                        arch: Some("amd64".into()),
                        from: plan::installed(before, &s.name, None).cloned(),
                        to: None,
                        op: Op::Remove,
                        reason: Reason::Dependency,
                        origin: None,
                    });
                    continue;
                }
                let Some((n, v, o)) = self
                    .repo
                    .iter()
                    .find(|(n, v, _)| *n == s.name && s.version.as_deref().is_none_or(|x| x == *v))
                else {
                    return Err(SimError {
                        not_found: vec![s.name.clone()],
                        message: "E: Unable to locate package".into(),
                        rule: None,
                    });
                };
                out.push(PlanEntry {
                    name: n.to_string(),
                    arch: Some("amd64".into()),
                    from: plan::installed(before, n, None).cloned(),
                    to: Some(v.to_string()),
                    op: Op::Install,
                    reason: Reason::Dependency,
                    origin: Some(o.to_string()),
                });
            }
            Ok(out)
        }
        fn facts(&mut self, _: &[PlanEntry]) -> Facts {
            Facts::default()
        }
        fn execute(&mut self, req: &Request, t: &[PackageSpec]) -> (bool, String) {
            self.executed = true;
            if self.noop {
                return (true, "done".into());
            }
            for s in t {
                if req.action == Action::Remove {
                    self.st.retain(|(n, _), _| n != &s.name);
                } else if let Some((n, v, _)) = self.repo.iter().find(|(n, _, _)| *n == s.name) {
                    self.st
                        .insert((n.to_string(), "amd64".into()), v.to_string());
                }
            }
            (true, "done".into())
        }
        fn reboot_required(&self) -> bool {
            false
        }
        fn schedule_reboot(&mut self, _: u64, _: &str) -> Result<String, String> {
            Err("no".into())
        }
    }

    fn fake() -> Fake {
        let mut st = State::new();
        st.insert(("htop".into(), "amd64".into()), "3.0".into());
        Fake {
            repo: vec![("app", "1.1", "http://i/r"), ("pub", "2.0", "http://p/u")],
            st,
            executed: false,
            public_enabled: false,
            blind_at: 0,
            looks: 0,
            noop: false,
        }
    }

    fn pol() -> Result<Option<Policy>, String> {
        Ok(Some(Policy::parse("[internal]\napt_uris = [\"http://i/r\"]\n[public]\napt_uris = [\"http://p/u\"]\napt_sources = \"/x.sources\"\n").unwrap()))
    }

    #[test]
    fn unknown_state_and_failed_install() {
        let ctx = Ctx::standalone();
        let req = |v| parse(Action::Install, &v).unwrap();
        // state before not readable: nothing planned, downloaded or run, not even in a dry run
        for dry in [true, false] {
            let mut b = Fake { blind_at: 1, ..fake() };
            let e = run(&ctx, &mut b, &req(json!({"packages": ["app"], "dry_run": dry})), pol(), ("h", "a")).unwrap_err();
            assert!(e.message.contains("nothing changed") && !b.executed, "{}", e.message);
        }
        // state after not readable: neither an installation nor a removal is confirmed
        let mut b = Fake { blind_at: 2, ..fake() };
        let r = run(&ctx, &mut b, &req(json!({"packages": ["app"]})), pol(), ("h", "a")).unwrap();
        assert_eq!((r.outcome, r.items[0].detail.as_deref()), (Outcome::Failed, Some("state after the run: unknown")));
        assert!(r.warnings[0].contains("could not be verified"));
        let mut b = Fake { blind_at: 2, ..fake() };
        let rm = parse(Action::Remove, &json!({"packages": ["htop"]})).unwrap();
        assert_eq!(run(&ctx, &mut b, &rm, pol(), ("h", "a")).unwrap().outcome, Outcome::Failed);
        // exit code 0 but nothing installed: failed, and no "installed from the public source"
        let mut b = Fake { noop: true, ..fake() };
        let r = run(&ctx, &mut b, &req(json!({"packages": ["pub"], "source": "public"})), pol(), ("h", "a")).unwrap();
        assert_eq!((r.outcome, r.findings.len()), (Outcome::Failed, 0));
    }

    #[test]
    fn flows() {
        let ctx = Ctx::standalone();
        let h = ("h", "a");
        // install from internal, htop already there
        let mut b = fake();
        let req = parse(Action::Install, &json!({"packages": ["app", "htop"]})).unwrap();
        let r = run(&ctx, &mut b, &req, pol(), h).unwrap();
        assert_eq!(r.outcome, Outcome::Ok, "{r:#?}");
        assert_eq!(
            r.items.iter().map(|i| i.result).collect::<Vec<_>>(),
            vec![ItemResult::AlreadyInstalled, ItemResult::Installed]
        );
        // public-only package with source internal → rejected, nothing executed
        let mut b = fake();
        let req = parse(Action::Install, &json!({"packages": ["pub"]})).unwrap();
        let r = run(&ctx, &mut b, &req, pol(), h).unwrap();
        assert_eq!((r.outcome, b.executed), (Outcome::Rejected, false));
        assert_eq!(r.violations[0].rule, Rule::OriginNotAllowed);
        // same with source public → installed, emergency finding
        let req = parse(
            Action::Install,
            &json!({"packages": ["pub"], "source": "public"}),
        )
        .unwrap();
        let r = run(&ctx, &mut b, &req, pol(), h).unwrap();
        assert_eq!(
            (r.outcome, r.emergency, b.public_enabled),
            (Outcome::Ok, true, true)
        );
        assert!(r.findings[0].contains("pub 2.0"));
        // dry run
        let mut b = fake();
        let req = parse(
            Action::Install,
            &json!({"packages": ["app"], "dry_run": true}),
        )
        .unwrap();
        let r = run(&ctx, &mut b, &req, pol(), h).unwrap();
        assert_eq!(
            (r.outcome, b.executed, r.items[0].result),
            (Outcome::Planned, false, ItemResult::Planned)
        );
        // not found
        let req = parse(Action::Install, &json!({"packages": ["nope"]})).unwrap();
        let r = run(&ctx, &mut b, &req, pol(), h).unwrap();
        assert_eq!(
            (r.outcome, r.violations[0].rule),
            (Outcome::Rejected, Rule::NotFound)
        );
        // no policy → install refused, remove allowed
        let req = parse(Action::Install, &json!({"packages": ["app"]})).unwrap();
        let r = run(&ctx, &mut b, &req, Ok(None), h).unwrap();
        assert_eq!(
            (r.outcome, r.violations[0].rule),
            (Outcome::Rejected, Rule::Policy)
        );
        let req = parse(Action::Remove, &json!({"packages": ["htop", "ghost"]})).unwrap();
        let r = run(&ctx, &mut b, &req, Ok(None), h).unwrap();
        assert_eq!(r.outcome, Outcome::Ok, "{r:#?}");
        assert_eq!(
            r.items.iter().map(|i| i.result).collect::<Vec<_>>(),
            vec![ItemResult::NotInstalled, ItemResult::Removed]
        );
        // insecure policy file → rejected
        let r = run(&ctx, &mut b, &req, Err("writable by others".into()), h).unwrap();
        assert_eq!(r.violations[0].rule, Rule::Policy);
    }
}
