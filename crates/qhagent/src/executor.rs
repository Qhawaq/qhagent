//! Policy enforcement + execution. Every path that runs a plugin goes through here.
//!
//! Rules:
//! * plugin must be loaded (signed, enabled, allowed capabilities) and the action declared;
//! * mutating actions: only from a verified signed job AND only if `allow_mutating = true`;
//! * schedules and local CLI invocations may only run non-mutating actions;
//! * one invocation per plugin at a time, at most MAX_CONCURRENT overall;
//! * output format is validated against what the manifest declares.

use crate::audit::Audit;
use crate::config::Config;
use crate::ipc::Hub;
use crate::registry::Registry;
use crate::replay::ReplayStore;
use crate::runner;
use crate::spool::Spool;
use chrono::Utc;
use qh_protocol::job::SignedJob;
use qh_protocol::keys::TrustStore;
use qh_protocol::report::{Origin, ResultEnvelope, ResultStatus};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};

const MAX_CONCURRENT: usize = 2;

pub struct Agent {
    pub cfg: Config,
    pub registry: Registry,
    pub hub: Hub,
    pub audit: Audit,
    pub spool: Spool,
    pub replay: ReplayStore,
    pub job_trust: TrustStore,
    /// Signed configuration in use (core v0.2).
    pub managed: std::sync::Mutex<crate::managed::Managed>,
    plugin_locks: HashMap<String, Arc<AsyncMutex<()>>>,
    global: Semaphore,
    /// Signalled whenever a result is spooled (wakes the uploader).
    pub spooled: Notify,
}

impl Agent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: Config,
        registry: Registry,
        hub: Hub,
        audit: Audit,
        spool: Spool,
        replay: ReplayStore,
        job_trust: TrustStore,
        managed: crate::managed::Managed,
    ) -> Self {
        let plugin_locks = registry
            .plugins
            .keys()
            .map(|k| (k.clone(), Arc::new(AsyncMutex::new(()))))
            .collect();
        Self {
            cfg,
            registry,
            hub,
            audit,
            spool,
            replay,
            job_trust,
            managed: std::sync::Mutex::new(managed),
            plugin_locks,
            global: Semaphore::new(MAX_CONCURRENT),
            spooled: Notify::new(),
        }
    }

    fn rejected(
        &self,
        origin: Origin,
        job_id: Option<uuid::Uuid>,
        plugin: &str,
        action: &str,
        why: String,
    ) -> ResultEnvelope {
        self.audit.record("task.rejected", json!({"origin": origin, "job_id": job_id, "plugin": plugin, "action": action, "reason": why}));
        let now = Utc::now();
        ResultEnvelope {
            result_id: uuid::Uuid::new_v4(),
            agent_id: self.cfg.agent_id.clone(),
            origin,
            job_id,
            plugin: plugin.to_string(),
            plugin_version: String::new(),
            action: action.to_string(),
            started_at: now,
            finished_at: now,
            status: ResultStatus::Rejected,
            error: Some(why),
            output_format: String::new(),
            output: Value::Null,
            logs: vec![],
        }
    }

    /// Run an action after policy checks. `job_verified` must only be true when the caller
    /// verified a signed job (signature, window, target, replay).
    pub async fn execute(
        &self,
        origin: Origin,
        job_id: Option<uuid::Uuid>,
        plugin: &str,
        action: &str,
        params: Value,
    ) -> ResultEnvelope {
        let Some(lp) = self.registry.get(plugin) else {
            return self.rejected(
                origin,
                job_id,
                plugin,
                action,
                match self.registry.refused.get(plugin) {
                    Some(why) => format!("plugin '{plugin}' not loaded: {why}"),
                    None => format!("plugin '{plugin}' not loaded"),
                },
            );
        };
        let Some(spec) = lp.manifest.action(action) else {
            return self.rejected(
                origin,
                job_id,
                plugin,
                action,
                format!("action '{action}' not declared by plugin"),
            );
        };
        if spec.mutating {
            if origin != Origin::Job {
                return self.rejected(
                    origin,
                    job_id,
                    plugin,
                    action,
                    "mutating action requires a signed job".into(),
                );
            }
            if !self.cfg.allow_mutating {
                return self.rejected(
                    origin,
                    job_id,
                    plugin,
                    action,
                    "mutating actions disabled by host policy (allow_mutating=false)".into(),
                );
            }
        }
        let timeout = spec
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(self.cfg.plugins.default_timeout);
        let output_format = spec.output.clone();

        let _g = self.global.acquire().await.expect("semaphore closed");
        let lock = self
            .plugin_locks
            .get(plugin)
            .cloned()
            .expect("lock for loaded plugin");
        let _pl = lock.lock().await;

        self.audit.record(
            "task.start",
            json!({"origin": origin, "job_id": job_id, "plugin": plugin, "version": lp.manifest.version, "action": action,
                   "mutating": spec.mutating, "params_sha256": qh_protocol::keys::sha256_hex(params.to_string().as_bytes())}),
        );
        let started_at = Utc::now();
        let mut out = runner::invoke(
            &self.cfg,
            &self.hub,
            &self.cfg.agent_id,
            lp,
            action,
            params,
            timeout,
        )
        .await;
        let finished_at = Utc::now();

        if out.status == ResultStatus::Ok
            && let Err(e) = validate_output(&output_format, &out.output)
        {
            out.status = ResultStatus::Failed;
            out.error = Some(format!("output validation: {e}"));
            out.output = Value::Null;
        }
        // the plugin did its part, the change did not succeed: the job must not look fine
        if out.status == ResultStatus::Ok
            && spec.mutating
            && let Some((status, e)) = bad_outcome(&out.output)
        {
            out.status = status;
            out.error = Some(e);
        }
        self.audit.record(
            "task.end",
            json!({"origin": origin, "job_id": job_id, "plugin": plugin, "action": action, "status": out.status,
                   "error": out.error, "duration_ms": (finished_at - started_at).num_milliseconds()}),
        );
        ResultEnvelope {
            result_id: uuid::Uuid::new_v4(),
            agent_id: self.cfg.agent_id.clone(),
            origin,
            job_id,
            plugin: plugin.to_string(),
            plugin_version: lp.manifest.version.clone(),
            action: action.to_string(),
            started_at,
            finished_at,
            status: out.status,
            error: out.error,
            output_format,
            output: out.output,
            logs: out.logs,
        }
    }

    /// Full path for a signed job: verify → replay check → execute.
    pub async fn handle_job(&self, sj: &SignedJob) -> ResultEnvelope {
        let spec = match sj.verify(&self.job_trust, &self.cfg.agent_id, Utc::now()) {
            Ok(s) => s,
            Err(e) => {
                // The payload is not trusted, but naming the job in the refusal lets the server close
                // it ("rejected", with the reason) instead of re-delivering it until expiry. Harmless:
                // an agent can always refuse a job; nothing of the payload is acted upon.
                let claimed = unverified_job(sj);
                return self.rejected(
                    Origin::Job,
                    claimed.as_ref().map(|c| c.0),
                    claimed.as_ref().map(|c| c.1.as_str()).unwrap_or(""),
                    claimed.as_ref().map(|c| c.2.as_str()).unwrap_or(""),
                    format!("job verification failed (key {}): {e}", sj.key_id),
                );
            }
        };
        match self.replay.check_and_insert(spec.job_id, spec.expires_at) {
            Ok(true) => {}
            Ok(false) => {
                return self.rejected(
                    Origin::Job,
                    Some(spec.job_id),
                    &spec.plugin,
                    &spec.action,
                    "replay: job already executed".into(),
                );
            }
            Err(e) => {
                return self.rejected(
                    Origin::Job,
                    Some(spec.job_id),
                    &spec.plugin,
                    &spec.action,
                    format!("replay store: {e}"),
                );
            }
        }
        self.audit.record("job.accepted", json!({"job_id": spec.job_id, "key_id": sj.key_id, "approved_by": spec.approved_by, "plugin": spec.plugin, "action": spec.action}));
        self.execute(
            Origin::Job,
            Some(spec.job_id),
            &spec.plugin,
            &spec.action,
            spec.params,
        )
        .await
    }

    pub fn spool_result(&self, env: &ResultEnvelope) {
        match self.spool.put(env) {
            Ok(p) => {
                tracing::debug!("spooled {}", p.display());
                self.spooled.notify_one();
            }
            Err(e) => tracing::error!("spool write failed: {e:#}"),
        }
    }
}

/// Report of an action that changes the system with `"outcome": "failed"`, `"partial"` or `"rejected"` (dry runs
/// included: a refused trial must not count as a good one): status and error to show. The report
/// itself is kept.
fn bad_outcome(o: &Value) -> Option<(ResultStatus, String)> {
    let outcome = o.get("outcome").and_then(Value::as_str)?;
    let status = match outcome {
        "failed" | "partial" => ResultStatus::Failed,
        "rejected" => ResultStatus::Rejected,
        _ => return None,
    };
    let list = |k: &str, field: Option<&str>| -> Vec<String> {
        let text = |v: &Value| field.map_or(v, |f| &v[f]).as_str().map(String::from);
        o[k].as_array().into_iter().flatten().filter_map(text).collect()
    };
    let why = [list("violations", Some("detail")), list("warnings", None), list("items", Some("detail"))];
    let why = why.into_iter().find(|w| !w.is_empty()).unwrap_or_default();
    let mut e = format!("outcome: {outcome}");
    if !why.is_empty() {
        e.push_str(&format!(" ({})", why.join("; ")));
    }
    Some((status, e.chars().take(1000).collect()))
}

fn validate_output(format: &str, v: &Value) -> Result<(), String> {
    if let Some(ver) = format.strip_prefix("cyclonedx-") {
        if v.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
            return Err("missing bomFormat=CycloneDX".into());
        }
        let sv = v
            .get("specVersion")
            .and_then(Value::as_str)
            .ok_or("missing specVersion")?;
        if sv != ver {
            return Err(format!("specVersion {sv} != declared {ver}"));
        }
        if !v.get("components").is_none_or(Value::is_array) {
            return Err("components must be an array".into());
        }
    }
    Ok(())
}

/// job_id, plugin and action as the (unverified) payload claims them: for refusal reports only.
fn unverified_job(sj: &SignedJob) -> Option<(uuid::Uuid, String, String)> {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.decode(sj.payload.trim()).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    let id = v.get("job_id")?.as_str()?.parse().ok()?;
    let short = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect()).unwrap_or_default();
    Some((id, short("plugin"), short("action")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_changes_are_failures() {
        let f = ResultStatus::Failed;
        let e = |v| bad_outcome(&v).unwrap();
        assert_eq!(e(json!({"outcome": "failed", "warnings": ["a", "b"]})), (f, "outcome: failed (a; b)".into()));
        assert_eq!(e(json!({"outcome": "failed", "items": [{"detail": "x"}, {}]})), (f, "outcome: failed (x)".into()));
        assert_eq!(e(json!({"outcome": "failed"})), (f, "outcome: failed".into()));
        assert_eq!(e(json!({"outcome": "partial", "warnings": ["b not installed"]})), (f, "outcome: partial (b not installed)".into()));
        let r = json!({"outcome": "rejected", "violations": [{"rule": "policy", "detail": "no policy"}], "warnings": ["w"]});
        assert_eq!(e(r), (ResultStatus::Rejected, "outcome: rejected (no policy)".into()));
        for o in [json!({"outcome": "ok"}), json!({"outcome": "planned"}), json!({"pong": true}), Value::Null] {
            assert!(bad_outcome(&o).is_none());
        }
    }
}
