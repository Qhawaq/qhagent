//! qhagent — universal endpoint agent (core).
//!
//! The core contains no domain logic: identity, mTLS transport, signed-job verification,
//! plugin supervision, audit. Everything else (inventory, patching, packages) is a plugin.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

mod activate;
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
mod status;
mod transport;
mod util;
#[cfg(windows)]
mod win;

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
    /// Configure a new host with the activation code given by the administrator
    Activate {
        /// File holding the code, or - for standard input
        #[arg(long, conflicts_with = "code")]
        code_file: Option<PathBuf>,
        #[arg(long)]
        code: Option<String>,
        /// Only check the code: print the computer name and the server it carries, change nothing
        #[arg(long)]
        check: bool,
        /// Register again a computer that is already configured
        #[arg(long)]
        replace: bool,
        /// Proxy to reach the server, e.g. http://proxy.lan:3128
        #[arg(long)]
        proxy: Option<String>,
    },
    /// What the agent is doing, in plain words (no administrator rights needed)
    Status {
        #[arg(long)]
        json: bool,
        /// en or it (default: language of the system)
        #[arg(long)]
        lang: Option<status::Lang>,
        /// Wait up to this many seconds for the first contact with the server
        #[arg(long, default_value_t = 0)]
        wait: u64,
        /// Write the text to a file (UTF-8 with BOM) instead of the screen
        #[arg(long)]
        out: Option<PathBuf>,
        /// Show a window (Start menu)
        #[cfg(windows)]
        #[arg(long)]
        window: bool,
    },
    /// Signed configuration in use, trial, last refusal (core v0.2)
    ConfigStatus,
    /// Windows service (administrator prompt)
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
}

#[cfg(windows)]
#[derive(Subcommand)]
enum ServiceCmd {
    /// Create or update the service (automatic start, account SYSTEM) and protect the
    /// configuration directory
    Install {
        /// Start it at once
        #[arg(long)]
        start: bool,
    },
    /// Stop and remove the service; configuration, key and logs stay
    Uninstall {
        /// Also delete configuration, key, certificate, state and logs
        #[arg(long)]
        purge: bool,
        /// With --purge: keep the logs
        #[arg(long, requires = "purge")]
        keep_logs: bool,
    },
    Start,
    Stop,
    Status,
    /// Entry point of the service manager
    #[command(hide = true)]
    Run,
}

#[cfg(windows)]
type LogFile = &'static win::log::RotatingLog;
#[cfg(not(windows))]
type LogFile = std::convert::Infallible;

/// Log to stderr, or to a file for the Windows service.
fn init_tracing(level: Option<&str>, file: Option<LogFile>) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("QHAGENT_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level.unwrap_or("info")));
    let b = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    match file {
        #[cfg(windows)]
        Some(f) => b.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        _ => b.with_writer(std::io::stderr).init(),
    }
}

/// Load the configuration (with the signed one over it) and run the agent until it is told to stop.
async fn run_agent(path: &std::path::Path) -> anyhow::Result<()> {
    let mut cfg = config::Config::load(path)?;
    let managed = managed::load(&mut cfg);
    status::init(&cfg);
    let r = run_loaded(cfg, managed).await;
    status::set(status::State::Stopped, r.as_ref().err().map(|e| format!("{e:#}")));
    r
}

async fn run_loaded(cfg: config::Config, managed: managed::Managed) -> anyhow::Result<()> {
    prepare_state(&cfg)?; // before the enrollment, which can wait for days
    enroll_first(&cfg).await?;
    // temporary directories left by plugins killed with the agent
    #[cfg(windows)]
    let _ = std::fs::remove_dir_all(cfg.state_dir.join("tmp"));
    let agent = build_agent(cfg, managed).await?;
    daemon::run(agent).await
}

/// Run the agent until `stop` completes. A change in trial (configuration, certificate) starts it
/// again from scratch in this same process: on Unix the process is replaced instead.
#[cfg(windows)]
fn run_until(path: &std::path::Path, stop: impl Future<Output = ()>) -> anyhow::Result<()> {
    let mut stop = std::pin::pin!(stop);
    loop {
        let rt = tokio::runtime::Runtime::new()?;
        let again = rt.block_on(async {
            tokio::select! {
                r = run_agent(path) => r.map(|()| false),
                () = managed::restart_requested() => Ok(true),
                () = &mut stop => Ok(false),
            }
        });
        if matches!(again, Ok(false)) {
            status::set(status::State::Stopped, None);
        }
        // running plugins are killed with their tasks; nothing of the old run may survive
        rt.shutdown_timeout(std::time::Duration::from_secs(10));
        if !again? {
            tracing::info!("agent stopped");
            return Ok(());
        }
        tracing::info!("starting again with the new state");
    }
}

/// First start of a host installed with an enrollment token: get the certificate first.
async fn enroll_first(cfg: &config::Config) -> anyhow::Result<()> {
    let Some(sc) = cfg.server.clone() else { return Ok(()) };
    if enroll::enrolled(&sc, &cfg.agent_id)? {
        return Ok(());
    }
    let tf = sc.enroll_token_file.clone().context("no client certificate yet and no server.enroll_token_file: run qhagent enroll --token …")?;
    let token = std::fs::read_to_string(&tf).with_context(|| format!("no client certificate yet; reading {}", tf.display()))?;
    tracing::info!("no client certificate yet: enrolling with {}", tf.display());
    loop {
        let wait = match enroll::enroll(cfg, &token, true).await {
            Ok(_) => break,
            Err(e) if e.downcast_ref::<enroll::Final>().is_some() => {
                // a new code is needed: stay alive to say so, and ask again now and then in case the
                // refusal was a mistake on the server
                tracing::error!("enrollment refused: {e:#}");
                status::set(status::State::ActivationRefused, Some(format!("{e:#}")));
                std::time::Duration::from_secs(900)
            }
            Err(e) => {
                tracing::warn!("enrollment: {e:#} (retrying)");
                status::set(status::State::Connecting, Some(format!("{e:#}")));
                sc.enroll_poll.max(std::time::Duration::from_secs(5))
            }
        };
        tokio::time::sleep(wait).await;
    }
    let _ = std::fs::remove_file(&tf);
    tracing::info!("enrolled: the agent starts now");
    Ok(())
}

/// A mistyped `state_dir` (`C:\ProgramData`, a shared folder) must not have its permissions replaced.
#[cfg(windows)]
fn is_state_dir(d: &std::path::Path) -> bool {
    d.join("audit.jsonl").exists() || std::fs::read_dir(d).is_ok_and(|mut r| r.next().is_none())
}

/// Create the state directory and close it to everyone but the administrators.
fn prepare_state(cfg: &config::Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("creating {}", cfg.state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o711))?;
    }
    // results, audit and seen jobs: for administrators only
    #[cfg(windows)]
    anyhow::ensure!(is_state_dir(&cfg.state_dir), "state_dir {} already holds other files: use an empty directory", cfg.state_dir.display());
    #[cfg(windows)]
    qh_winsec::protect_dir(&cfg.state_dir, "").with_context(|| format!("protecting {}", cfg.state_dir.display()))?;
    Ok(())
}

async fn build_agent(cfg: config::Config, managed: managed::Managed) -> anyhow::Result<Arc<executor::Agent>> {
    prepare_state(&cfg)?;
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

fn show_status(config: &std::path::Path, json: bool, lang: Option<status::Lang>, wait: u64, out: Option<PathBuf>, window: bool) -> anyhow::Result<()> {
    // an ordinary user cannot read agent.toml: the default place then
    let state_dir = config::Config::load(config).ok().map(|c| c.state_dir);
    let p = status::path(config, state_dir.as_deref());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    let mut st = status::read(&p);
    while std::time::Instant::now() < end && !st.as_ref().is_ok_and(|s| s.settled()) {
        std::thread::sleep(std::time::Duration::from_millis(500));
        st = status::read(&p);
    }
    let lang = lang.unwrap_or_else(status::Lang::system);
    let (title, text) = match st {
        #[cfg_attr(not(windows), allow(unused_mut))]
        Ok(mut s) => {
            #[cfg(windows)]
            if win::service::is_stopped() {
                s.state = status::State::Stopped; // killed, or stopped before it could write
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
                return Ok(());
            }
            s.describe(lang)
        }
        Err(e) if window || out.is_some() => ("qhagent".to_string(), format!("{e:#}")),
        Err(e) => return Err(e),
    };
    if let Some(o) = out {
        // BOM and CRLF: read by the installer and by Notepad
        std::fs::write(&o, format!("\u{feff}{title}\n\n{text}\n").replace('\n', "\r\n")).with_context(|| o.display().to_string())?;
    } else if window {
        #[cfg(windows)]
        win::message_box(&format!("qhagent - {title}"), &text);
    } else {
        println!("{title}\n\n{text}");
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Cmd::ExampleConfig = cli.cmd {
        print!("{}", config::example());
        return Ok(());
    }
    let path = cli.config.unwrap_or_else(config::default_config_path);
    let cmd = match cli.cmd {
        Cmd::Activate { code_file, code, check, replace, proxy } => {
            let a = activate::read_code(code, code_file)?;
            println!("agent_id={}\nserver={}", a.agent_id, a.server());
            if !check {
                activate::activate(&a, &path, &activate::Options { replace, proxy })?;
                println!("configuration written to {}: start the agent to complete the activation", path.display());
            }
            return Ok(());
        }
        #[cfg(windows)]
        Cmd::Status { json, lang, wait, out, window } => return show_status(&path, json, lang, wait, out, window),
        #[cfg(not(windows))]
        Cmd::Status { json, lang, wait, out } => return show_status(&path, json, lang, wait, out, false),
        c => c,
    };
    #[cfg(windows)]
    if let Cmd::Service { cmd } = &cmd {
        return match cmd {
            ServiceCmd::Install { start } => win::service::install(&path, *start),
            ServiceCmd::Uninstall { purge, keep_logs } => win::service::uninstall(&path, *purge, *keep_logs),
            ServiceCmd::Start => win::service::start(),
            ServiceCmd::Stop => win::service::stop(),
            ServiceCmd::Status => win::service::print_status(&path),
            ServiceCmd::Run => win::service::run(path),
        };
    }
    let cfg = config::Config::load(&path)?;
    init_tracing(cfg.log_level.as_deref(), None);
    #[cfg(windows)]
    if let Cmd::Run = cmd {
        return run_until(&path, async {
            let _ = tokio::signal::ctrl_c().await;
        });
    }
    tokio::runtime::Runtime::new()?.block_on(run_command(cmd, cfg, &path))
}

async fn run_command(cmd: Cmd, mut cfg: config::Config, path: &std::path::Path) -> anyhow::Result<()> {
    // the signed configuration (if any) lies over agent.toml for every command
    let managed = managed::load(&mut cfg);

    match cmd {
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
        Cmd::Run => run_agent(path).await?,
        Cmd::Enroll { token, token_file, no_wait } => {
            let token = match (token, token_file.or_else(|| cfg.server.as_ref().and_then(|s| s.enroll_token_file.clone()))) {
                (Some(t), _) => t,
                (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?,
                (None, None) => anyhow::bail!("give --token or --token-file (or set server.enroll_token_file)"),
            };
            if enroll::enroll(&cfg, &token, !no_wait).await? {
                println!("enrolled: start or restart the agent ({})", if cfg!(windows) { "qhagent service start" } else { "systemctl restart qhagent" });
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
        Cmd::ExampleConfig | Cmd::Activate { .. } | Cmd::Status { .. } => unreachable!(),
        #[cfg(windows)]
        Cmd::Service { .. } => unreachable!(),
    }
    Ok(())
}
