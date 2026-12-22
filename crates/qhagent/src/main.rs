//! qhagent — universal endpoint agent (core).
//!
//! The core contains no domain logic: identity, mTLS transport, signed-job verification,
//! plugin supervision, audit. Everything else (inventory, patching, packages) is a plugin.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

mod audit;
mod config;
mod daemon;
mod enroll;
mod executor;
mod ipc;
mod managed;
mod registry;
mod replay;
mod runner;
mod spool;
mod transport;
mod util;

use anyhow::Context;
use clap::{Parser, Subcommand};
use qh_protocol::keys::TrustStore;
use qh_protocol::report::Origin;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "qhagent", version, about = "Universal endpoint agent (core)")]
struct Cli {
    /// Configuration file
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent (schedules, server polling, uploads)
    Run,
    /// List plugins and their load status
    Plugins,
    /// Run a NON-mutating action locally and print the result
    Invoke {
        plugin: String,
        action: String,
        /// JSON params
        #[arg(long, default_value = "null")]
        params: String,
        /// Also put the result in the spool for upload
        #[arg(long)]
        spool: bool,
    },
    /// Execute a signed job from a file (air-gapped hosts / testing). Full verification applies.
    ApplyJob { file: PathBuf },
    /// Verify the hash chain of the audit log
    AuditVerify,
    /// Print the heartbeat this agent would send
    Heartbeat,
    /// Print an example configuration
    ExampleConfig,
    /// Enroll this host: generate its key, send the certificate request with the one-time token,
    /// wait for the operator to sign it (core v0.2)
    Enroll {
        #[arg(long, conflicts_with = "token_file")]
        token: Option<String>,
        /// File holding the token (default: server.enroll_token_file)
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Send the request and return at once (run again later to collect the certificate)
        #[arg(long)]
        no_wait: bool,
    },
    /// Signed configuration in use, trial, last refusal (core v0.2)
    ConfigStatus,
}

fn init_tracing(level: Option<&str>) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("QHAGENT_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level.unwrap_or("info")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

async fn build_agent(cfg: config::Config, managed: managed::Managed) -> anyhow::Result<Arc<executor::Agent>> {
    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("creating {}", cfg.state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o711))?;
    }
    let audit = audit::Audit::open(&cfg.audit_path())?;
    let plugin_trust =
        TrustStore::from_b64_list(&cfg.trust.plugin_keys).context("trust.plugin_keys")?;
    let job_trust = TrustStore::from_b64_list(&cfg.trust.job_keys).context("trust.job_keys")?;
    let registry = registry::Registry::load(&cfg, &plugin_trust, &audit);
    let hub = ipc::Hub::start(&cfg.run_dir())?;
    let spool = spool::Spool::open(&cfg.spool_dir())?;
    let replay = replay::ReplayStore::open(&cfg.replay_path());
    Ok(Arc::new(executor::Agent::new(
        cfg, registry, hub, audit, spool, replay, job_trust, managed,
    )))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Cmd::ExampleConfig = cli.cmd {
        print!("{}", config::EXAMPLE);
        return Ok(());
    }
    let path = cli.config.unwrap_or_else(config::default_config_path);
    let mut cfg = config::Config::load(&path)?;
    init_tracing(cfg.log_level.as_deref());
    // the signed configuration (if any) lies over agent.toml for every command
    let managed = managed::load(&mut cfg);

    match cli.cmd {
        Cmd::AuditVerify => {
            let n = audit::verify(&cfg.audit_path())?;
            println!("audit chain OK: {n} entries");
        }
        Cmd::Plugins => {
            let agent = build_agent(cfg, managed).await?;
            for (name, p) in &agent.registry.plugins {
                println!(
                    "{name} {} [{:?}] caps={:?} actions={:?}",
                    p.manifest.version,
                    p.manifest.privilege,
                    p.manifest.capabilities,
                    p.manifest
                        .actions
                        .iter()
                        .map(|a| if a.mutating {
                            format!("{}*", a.name)
                        } else {
                            a.name.clone()
                        })
                        .collect::<Vec<_>>()
                );
            }
            let missing: Vec<_> = agent
                .cfg
                .plugins
                .enabled
                .iter()
                .filter(|n| !agent.registry.plugins.contains_key(*n))
                .collect();
            if !missing.is_empty() {
                println!("not loaded (see log / audit): {missing:?}");
            }
        }
        Cmd::Invoke {
            plugin,
            action,
            params,
            spool,
        } => {
            let params = serde_json::from_str(&params).context("--params is not valid JSON")?;
            let agent = build_agent(cfg, managed).await?;
            let r = agent
                .execute(Origin::Local, None, &plugin, &action, params)
                .await;
            if spool {
                agent.spool_result(&r);
            }
            println!("{}", serde_json::to_string_pretty(&r)?);
            if r.status != qh_protocol::report::ResultStatus::Ok {
                std::process::exit(1);
            }
        }
        Cmd::ApplyJob { file } => {
            let sj =
                serde_json::from_slice(&std::fs::read(&file)?).context("parsing signed job")?;
            let agent = build_agent(cfg, managed).await?;
            let r = agent.handle_job(&sj).await;
            agent.spool_result(&r);
            println!("{}", serde_json::to_string_pretty(&r)?);
            if r.status != qh_protocol::report::ResultStatus::Ok {
                std::process::exit(1);
            }
        }
        Cmd::Heartbeat => {
            let agent = build_agent(cfg, managed).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&daemon::heartbeat(&agent))?
            );
        }
        Cmd::Run => {
            // first start of a host installed with an enrollment token: get the certificate first
            if let Some(sc) = cfg.server.clone()
                && !enroll::enrolled(&sc, &cfg.agent_id)?
            {
                let tf = sc.enroll_token_file.clone().context("no client certificate yet and no server.enroll_token_file: run qhagent enroll --token …")?;
                let token = std::fs::read_to_string(&tf).with_context(|| format!("no client certificate yet; reading {}", tf.display()))?;
                tracing::info!("no client certificate yet: enrolling with {}", tf.display());
                loop {
                    match enroll::enroll(&cfg, &token, true).await {
                        Ok(_) => break,
                        Err(e) if e.downcast_ref::<enroll::Final>().is_some() => return Err(e.context("enrollment")),
                        Err(e) => {
                            tracing::warn!("enrollment: {e:#} (retrying)");
                            tokio::time::sleep(sc.enroll_poll.max(std::time::Duration::from_secs(5))).await;
                        }
                    }
                }
                let _ = std::fs::remove_file(&tf);
                tracing::info!("enrolled: the agent starts now");
            }
            let agent = build_agent(cfg, managed).await?;
            daemon::run(agent).await?;
        }
        Cmd::Enroll { token, token_file, no_wait } => {
            let token = match (token, token_file.or_else(|| cfg.server.as_ref().and_then(|s| s.enroll_token_file.clone()))) {
                (Some(t), _) => t,
                (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?,
                (None, None) => anyhow::bail!("give --token or --token-file (or set server.enroll_token_file)"),
            };
            if enroll::enroll(&cfg, &token, !no_wait).await? {
                println!("enrolled: start or restart the agent (systemctl restart qhagent)");
            }
        }
        Cmd::ConfigStatus => {
            println!("generation in use: {}{}", managed.generation, if managed.generation == 0 { " (agent.toml only)" } else { "" });
            if let Some(s) = &managed.spec {
                println!("signed by {} (key {}), issued {}\nsettings: {}", s.approved_by,
                    std::fs::read(cfg.state_dir.join("managed.json")).ok().and_then(|b| serde_json::from_slice::<qh_protocol::config::SignedConfig>(&b).ok()).map(|c| c.key_id).unwrap_or_default(),
                    s.issued_at, serde_json::to_string_pretty(&s.settings)?);
            }
            if let Some(t) = &managed.trial {
                println!("in trial: {} since {} (confirmed by the first successful heartbeat)", t.kind, t.started_at);
            }
            if let Some(r) = &managed.last_rejected {
                println!("last refused: generation {} at {}: {}", r.generation, r.at, r.reason);
            }
            if let Some(e) = &managed.load_error {
                println!("ERROR: {e}");
            }
            println!("job keys: {:?}\nconfig keys: {:?}", TrustStore::from_b64_list(&cfg.trust.job_keys)?.ids(), TrustStore::from_b64_list(&cfg.trust.config_keys)?.ids());
        }
        Cmd::ExampleConfig => unreachable!(),
    }
    Ok(())
}
