//! Long-running loops: schedules, server polling (heartbeat + jobs), spool uploader.

use crate::executor::Agent;
use crate::managed;
use crate::status::{self, State};
use crate::transport::Server;
use crate::util::jitter;
use chrono::Utc;
use qh_protocol::report::{Heartbeat, Origin};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub async fn run(agent: Arc<Agent>) -> anyhow::Result<()> {
    let (generation, trial, load_error) = {
        let m = agent.managed.lock().expect("managed");
        (m.generation, m.trial.clone(), m.load_error.clone())
    };
    agent.audit.record("agent.start", serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "plugins": agent.registry.plugins.keys().collect::<Vec<_>>(),
        "allow_mutating": agent.cfg.allow_mutating, "config_generation": generation, "trial": trial.as_ref().map(|t| &t.kind)}));
    if let Some(e) = load_error {
        agent.audit.record("config.load_error", serde_json::json!({"error": e}));
    }
    // a change in trial: confirmed by the first successful heartbeat, or undone at the deadline
    if let (Some(t), Some(sc)) = (trial, agent.cfg.server.clone()) {
        let deadline = t.started_at + chrono::Duration::from_std(sc.confirm_window)?;
        let left = (deadline - Utc::now()).to_std().unwrap_or_default();
        let a = agent.clone();
        tokio::spawn(async move {
            tokio::time::sleep(left).await;
            let still = a.managed.lock().expect("managed").trial.is_some();
            if still {
                let why = format!("no successful heartbeat within {} s of the change", sc.confirm_window.as_secs());
                tracing::error!(kind = %t.kind, generation = t.generation, "{why}: restoring the previous state");
                a.audit.record("config.rolled_back", serde_json::json!({"kind": t.kind, "generation": t.generation, "reason": why}));
                if let Err(e) = managed::rollback(&a.cfg, &t, &why) {
                    tracing::error!("rollback failed: {e:#}");
                    a.audit.record("config.rollback_failed", serde_json::json!({"error": format!("{e:#}")}));
                    return;
                }
                managed::restart().await;
            }
        });
    }

    for (i, e) in agent.cfg.schedule.clone().into_iter().enumerate() {
        let a = agent.clone();
        tokio::spawn(async move {
            let first = if e.run_at_start {
                Duration::from_secs(5 + i as u64 * 3)
                    + jitter(e.jitter.min(Duration::from_secs(60)))
            } else {
                e.every + jitter(e.jitter)
            };
            tokio::time::sleep(first).await;
            loop {
                let r = a
                    .execute(
                        Origin::Schedule,
                        None,
                        &e.plugin,
                        &e.action,
                        e.params.clone(),
                    )
                    .await;
                tracing::info!(plugin = %e.plugin, action = %e.action, status = ?r.status, "scheduled task done");
                a.spool_result(&r);
                tokio::time::sleep(e.every + jitter(e.jitter)).await;
            }
        });
    }

    let server = match &agent.cfg.server {
        Some(sc) => Some(Arc::new(Server::new(sc)?)),
        None => {
            status::set(State::Local, None);
            tracing::warn!(
                "no [server] configured: offline mode, results stay in {}",
                agent.cfg.spool_dir().display()
            );
            None
        }
    };

    if let Some(srv) = server.clone() {
        // uploader
        let a = agent.clone();
        let s = srv.clone();
        tokio::spawn(async move {
            loop {
                flush_spool(&a, &s).await;
                tokio::select! {
                    _ = a.spooled.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                }
            }
        });
        // poller
        let a = agent.clone();
        tokio::spawn(async move {
            let sc = a.cfg.server.clone().expect("server config");
            let mut last_hb: Option<Instant> = None;
            let mut skew_warned: Option<Instant> = None;
            loop {
                if last_hb.is_none_or(|t| t.elapsed() >= sc.heartbeat_interval) {
                    match srv.heartbeat(&heartbeat(&a)).await {
                        Ok(server_time) => {
                            last_hb = Some(Instant::now());
                            status::set(State::Active, None);
                            check_skew(&a, server_time, &mut skew_warned);
                            // first successful heartbeat after a change: keep it, and say so at once
                            let t = a.managed.lock().expect("managed").trial.take();
                            if let Some(t) = t {
                                managed::confirm(&a.cfg, &t);
                                tracing::info!(kind = %t.kind, generation = t.generation, "change confirmed by a successful heartbeat");
                                a.audit.record("config.confirmed", serde_json::json!({"kind": t.kind, "generation": t.generation}));
                                if let Err(e) = srv.heartbeat(&heartbeat(&a)).await {
                                    tracing::warn!("heartbeat: {e:#}");
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!("heartbeat: {e:#}");
                            let s = if e.is::<crate::transport::Refused>() { State::Refused } else { State::Offline };
                            status::set(s, Some(format!("{e:#}")));
                        }
                    }
                }
                match srv.jobs(&a.cfg.agent_id).await {
                    Ok(jobs) => {
                        for sj in jobs {
                            let a2 = a.clone();
                            tokio::spawn(async move {
                                let r = a2.handle_job(&sj).await;
                                tracing::info!(job = ?r.job_id, status = ?r.status, "job done");
                                a2.spool_result(&r);
                            });
                        }
                    }
                    Err(e) => tracing::warn!("fetch jobs: {e:#}"),
                }
                if fetch_config(&a, &srv).await {
                    last_hb = None; // a refused configuration is reported with the next round
                }
                tokio::time::sleep(sc.poll_interval + jitter(sc.poll_jitter)).await;
            }
        });
    }

    if let Some(srv) = server.clone() {
        let a = agent.clone();
        tokio::spawn(async move { renewal_loop(a, srv).await });
    }

    shutdown_signal().await;
    agent.audit.record("agent.stop", serde_json::json!({}));
    Ok(())
}

async fn flush_spool(a: &Agent, s: &Server) {
    for p in a.spool.list() {
        let env = match a.spool.read(&p) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!("corrupt spool file {}: {e:#} (removed)", p.display());
                a.spool.remove(&p);
                continue;
            }
        };
        match s.upload(&env).await {
            Ok(()) => a.spool.remove(&p),
            Err(e) => {
                tracing::warn!("upload failed, will retry: {e:#}");
                return;
            }
        }
    }
}

/// A signed configuration newer than ours: verify, install in trial, restart.
/// Returns true when there is something to report at once (a refusal).
async fn fetch_config(a: &Agent, srv: &Server) -> bool {
    let (have, in_trial) = {
        let m = a.managed.lock().expect("managed");
        (m.generation, m.trial.is_some())
    };
    if in_trial || a.cfg.trust.config_keys.is_empty() {
        return false;
    }
    let sc = match srv.config(&a.cfg.agent_id, have).await {
        Ok(Some(c)) => c,
        Ok(None) => return false,
        Err(e) => {
            tracing::warn!("fetch configuration: {e:#}");
            return false;
        }
    };
    let snapshot = a.managed.lock().expect("managed").clone();
    match managed::accept(&a.cfg, &snapshot, &sc) {
        Ok(true) => {
            let g = sc.decode_unverified().map(|s| s.generation).unwrap_or(0);
            tracing::info!(generation = g, "new signed configuration installed in trial");
            a.audit.record("config.applying", serde_json::json!({"generation": g, "key_id": sc.key_id}));
            managed::restart().await;
        }
        Ok(false) => false,
        Err(e) => {
            tracing::error!("signed configuration refused: {e:#}");
            a.audit.record("config.refused", serde_json::json!({"key_id": sc.key_id, "error": format!("{e:#}")}));
            // the refusal goes to the server with the next heartbeat
            let mut m = a.managed.lock().expect("managed");
            let mut fresh = a.cfg.clone();
            *m = crate::managed::Managed { last_rejected: crate::managed::load(&mut fresh).last_rejected, ..m.clone() };
            true
        }
    }
}

/// Certificate renewal: checked at start and every 6 h; while a request waits for the operator,
/// every `enroll_poll`.
async fn renewal_loop(a: Arc<Agent>, srv: Arc<Server>) {
    let sc = a.cfg.server.clone().expect("server");
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        let pending = crate::managed::next(&sc.client_key).exists();
        if a.managed.lock().expect("managed").trial.is_none() {
            match crate::enroll::renew_step(&a.cfg, &srv).await {
                Ok(true) => {
                    a.audit.record("cert.renewed", serde_json::json!({"cert": sc.client_cert}));
                    match managed::start_cert_trial(&a.cfg) {
                        Ok(()) => managed::restart().await,
                        Err(e) => tracing::error!("switching to the renewed certificate: {e:#}"),
                    }
                }
                Ok(false) => {}
                Err(e) => tracing::warn!("certificate renewal: {e:#}"),
            }
        }
        let wait = if pending || crate::managed::next(&sc.client_key).exists() { sc.enroll_poll } else { Duration::from_secs(6 * 3600) };
        tokio::time::sleep(wait).await;
    }
}

/// The host clock against the server's (Date header): logged and audited at most once an hour.
fn check_skew(a: &Agent, server_time: Option<chrono::DateTime<Utc>>, warned: &mut Option<Instant>) {
    let Some(st) = server_time else { return };
    let skew = (Utc::now() - st).num_seconds();
    if skew.abs() > 120 && warned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
        *warned = Some(Instant::now());
        tracing::warn!(skew_secs = skew, "host clock differs from the server's: jobs and configurations have validity windows (check NTP)");
        a.audit.record("clock.skew", serde_json::json!({"skew_secs": skew}));
    }
}

pub fn heartbeat(a: &Agent) -> Heartbeat {
    Heartbeat {
        agent_id: a.cfg.agent_id.clone(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        hostname: gethostname::gethostname().to_string_lossy().to_string(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        time: Utc::now(),
        plugins: a.registry.info(),
        allow_mutating: a.cfg.allow_mutating,
        job_key_ids: Some(a.job_trust.ids()),
        config_key_ids: qh_protocol::keys::TrustStore::from_b64_list(&a.cfg.trust.config_keys).ok().map(|t| t.ids()),
        config: Some(a.managed.lock().expect("managed").report()),
        cert_not_after: a.cfg.server.as_ref().and_then(|s| std::fs::read(&s.client_cert).ok()).and_then(|b| crate::enroll::cert_info(&b).ok()).map(|c| c.not_after),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutting down");
}
