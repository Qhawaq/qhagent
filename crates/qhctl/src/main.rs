//! qhctl — operator tool. Runs on the approver's workstation, NOT on the server:
//! the signing keys never leave it.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

mod operator;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use qh_protocol::job::{JobSpec, JobTargets, SignedJob};
use qh_protocol::keys::{self, sha256_hex};
use qh_protocol::manifest::{DetachedSig, PluginManifest};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "qhctl", version, about = "qhagent operator tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an Ed25519 key pair: <out>.key (secret, 0600) and <out>.pub
    Keygen { out: PathBuf },
    /// Print the key id of a public key file
    KeyId { pubkey: PathBuf },
    /// Fill binary hashes into a manifest and sign it (writes <name>.manifest.json + .sig in --dir)
    SignPlugin {
        #[arg(long)]
        key: PathBuf,
        /// Manifest template (JSON)
        #[arg(long)]
        manifest: PathBuf,
        /// Binary per OS, e.g. --binary linux=target/release/qh-plugin-hello --binary windows=...exe
        #[arg(long = "binary", value_parser = parse_kv)]
        binaries: Vec<(String, PathBuf)>,
        /// Output directory (the agent's plugin_dir or a staging dir)
        #[arg(long)]
        dir: PathBuf,
    },
    /// Create a signed job
    SignJob {
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "agent", required = true)]
        agents: Vec<String>,
        #[arg(long)]
        plugin: String,
        #[arg(long)]
        action: String,
        /// JSON, or @file to read it from a file (avoids shell quoting of paths on Windows)
        #[arg(long, default_value = "null")]
        params: String,
        /// Validity, e.g. "2h", "1d" (max 7d)
        #[arg(long, default_value = "4h")]
        ttl: humantime::Duration,
        #[arg(long, default_value = "")]
        approved_by: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Decode and verify a signed job against a public key
    VerifyJob {
        #[arg(long)]
        pubkey: PathBuf,
        file: PathBuf,
    },
    /// Build an activation code from its parts (normally the server does it)
    ActivationCode {
        /// https://server[:port]
        #[arg(long)]
        url: String,
        #[arg(long)]
        agent: String,
        /// File holding the one-time enrollment token
        #[arg(long)]
        token_file: PathBuf,
        /// CA of the server's certificate (PEM)
        #[arg(long)]
        ca: PathBuf,
        /// Public key files
        #[arg(long = "plugin-key", required = true)]
        plugin_keys: Vec<PathBuf>,
        #[arg(long = "job-key")]
        job_keys: Vec<PathBuf>,
        #[arg(long = "config-key")]
        config_keys: Vec<PathBuf>,
    },
    /// Log in to the server's operator API (device authorization grant, MFA in the browser)
    Login {
        /// Console address, e.g. https://qh-console.example.tech:8443
        #[arg(long)]
        server: String,
        /// Extra CA bundle (PEM) for the server and the identity provider
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Try to open the address in the default browser
        #[arg(long)]
        open: bool,
    },
    /// Forget the local session
    Logout,
    /// Who the server sees
    Whoami,
    /// Job drafts on the server: list, pull, sign, push
    #[command(subcommand)]
    Jobs(JobsCmd),
    /// Signed agent configurations (security-officer, configuration key): pull, sign, push
    #[command(subcommand)]
    Config(ConfigCmd),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show the next configuration of an agent and write it to config-<agent>-g<N>.unsigned.json
    Pull {
        agent: String,
        /// Acceptance window in hours (the agent applies it only within it)
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign an unsigned configuration file (offline)
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Send a signed configuration to the server
    Push { file: PathBuf },
    /// Pull, show, confirm, sign and push in one step
    Approve {
        agent: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long)]
        yes: bool,
    },
    /// Configurations of an agent and what it reports
    History { agent: String },
}

#[derive(Subcommand)]
enum JobsCmd {
    /// Open drafts visible to you
    List,
    /// Show a draft and write the exact unsigned job to draft-<id>.unsigned.json
    Pull {
        id: i64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign an unsigned job file (offline: no network)
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Send a signed job to the server
    Push { file: PathBuf },
    /// Pull, show, confirm, sign and push in one step
    Approve {
        id: i64,
        #[arg(long)]
        key: PathBuf,
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
    },
    /// Per-host state of a job: give the job id (UUID) or the draft number
    Status { job: String },
}

fn parse_kv(s: &str) -> Result<(String, PathBuf), String> {
    let (k, v) = s.split_once('=').ok_or("expected os=path")?;
    Ok((k.to_string(), PathBuf::from(v)))
}

fn read_signing_key(p: &Path) -> Result<SigningKey> {
    Ok(keys::parse_signing_key(
        &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
    )?)
}

fn write_secret(p: &Path, data: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
            .with_context(|| format!("creating {} (refusing to overwrite)", p.display()))?;
        f.write_all(data.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        anyhow::ensure!(
            !p.exists(),
            "{} exists (refusing to overwrite)",
            p.display()
        );
        std::fs::write(p, data)?;
        Ok(())
    }
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { out } => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key();
            let kpath = out.with_extension("key");
            let ppath = out.with_extension("pub");
            write_secret(&kpath, &(keys::encode_signing_key(&sk) + "\n"))?;
            std::fs::write(&ppath, keys::encode_verifying_key(&pk) + "\n")?;
            println!(
                "secret: {}\npublic: {}\nkey_id: {}\npublic (for agent.toml): {}",
                kpath.display(),
                ppath.display(),
                keys::key_id(&pk),
                keys::encode_verifying_key(&pk)
            );
        }
        Cmd::KeyId { pubkey } => {
            let pk = keys::parse_verifying_key(&std::fs::read_to_string(&pubkey)?)?;
            println!("{}", keys::key_id(&pk));
        }
        Cmd::SignPlugin {
            key,
            manifest,
            binaries,
            dir,
        } => {
            let sk = read_signing_key(&key)?;
            let mut m: PluginManifest =
                serde_json::from_slice(&std::fs::read(&manifest)?).context("manifest template")?;
            anyhow::ensure!(
                !binaries.is_empty(),
                "at least one --binary os=path is required"
            );
            for (os, path) in &binaries {
                anyhow::ensure!(m.os.contains(os), "os '{os}' not listed in manifest.os");
                let h = sha256_hex(
                    &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
                );
                m.binary_sha256.insert(os.clone(), h);
            }
            std::fs::create_dir_all(&dir)?;
            let bytes = serde_json::to_vec_pretty(&m)?;
            let sig = DetachedSig {
                key_id: keys::key_id(&sk.verifying_key()),
                sig: keys::sign_b64(&sk, &bytes),
            };
            let mp = dir.join(format!("{}.manifest.json", m.name));
            let sp = dir.join(format!("{}.manifest.sig", m.name));
            std::fs::write(&mp, &bytes)?;
            std::fs::write(&sp, serde_json::to_vec_pretty(&sig)?)?;
            println!(
                "signed {} {} (key {}) -> {}",
                m.name,
                m.version,
                sig.key_id,
                mp.display()
            );
            for (os, h) in &m.binary_sha256 {
                println!("  {os}: {h}");
            }
        }
        Cmd::SignJob {
            key,
            agents,
            plugin,
            action,
            params,
            ttl,
            approved_by,
            out,
        } => {
            let sk = read_signing_key(&key)?;
            let now = Utc::now();
            let ttl = chrono::Duration::from_std(*ttl)?;
            anyhow::ensure!(
                ttl.num_seconds() <= qh_protocol::job::MAX_JOB_WINDOW_SECS,
                "ttl exceeds 7 days"
            );
            let spec = JobSpec {
                job_id: uuid::Uuid::new_v4(),
                issued_at: now,
                not_before: now,
                expires_at: now + ttl,
                targets: JobTargets { agent_ids: agents },
                plugin,
                action,
                params: {
                    let text = match params.strip_prefix('@') {
                        Some(f) => std::fs::read_to_string(f)
                            .with_context(|| format!("reading --params file {f}"))?,
                        None => params,
                    };
                    serde_json::from_str(text.trim_start_matches('\u{feff}'))
                        .context("--params is not valid JSON")?
                },
                approved_by,
            };
            let sj = SignedJob::sign(&spec, &sk)?;
            let s = serde_json::to_string_pretty(&sj)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, &s)?;
                    eprintln!("job {} -> {}", spec.job_id, p.display());
                }
                None => println!("{s}"),
            }
        }
        Cmd::ActivationCode { url, agent, token_file, ca, plugin_keys, job_keys, config_keys } => {
            use qh_protocol::activation::Activation;
            let read = |p: &Path| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()));
            let keys = |l: &[PathBuf]| l.iter().map(|p| Ok(read(p)?.trim().to_string())).collect::<Result<Vec<_>>>();
            let a = Activation {
                url,
                agent_id: agent,
                token: read(&token_file)?.trim().to_string(),
                ca: Activation::ca_from_pem(&read(&ca)?),
                plugin_keys: keys(&plugin_keys)?,
                job_keys: keys(&job_keys)?,
                config_keys: keys(&config_keys)?,
            };
            println!("{}", a.encode()?);
        }
        Cmd::Login { server, ca, open } => operator::login(&server, ca, open)?,
        Cmd::Logout => operator::logout()?,
        Cmd::Whoami => operator::whoami()?,
        Cmd::Jobs(c) => match c {
            JobsCmd::List => operator::list()?,
            JobsCmd::Pull { id, out } => operator::pull(id, out)?,
            JobsCmd::Sign { file, key, out } => operator::sign(&file, &key, out)?,
            JobsCmd::Push { file } => operator::push(&file)?,
            JobsCmd::Approve { id, key, yes } => operator::approve(id, &key, yes)?,
            JobsCmd::Status { job } => operator::status(&job)?,
        },
        Cmd::Config(c) => match c {
            ConfigCmd::Pull { agent, hours, out } => operator::config_pull(&agent, hours, out)?,
            ConfigCmd::Sign { file, key, out } => operator::config_sign(&file, &key, out)?,
            ConfigCmd::Push { file } => operator::config_push(&file)?,
            ConfigCmd::Approve { agent, key, hours, yes } => operator::config_approve(&agent, &key, hours, yes)?,
            ConfigCmd::History { agent } => operator::config_history(&agent)?,
        },
        Cmd::VerifyJob { pubkey, file } => {
            let pk = std::fs::read_to_string(&pubkey)?;
            let trust = keys::TrustStore::from_b64_list(&[pk])?;
            let sj: SignedJob = serde_json::from_slice(&std::fs::read(&file)?)?;
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD.decode(sj.payload.trim())?;
            trust.verify(&sj.key_id, &bytes, &sj.sig)?;
            let spec: JobSpec = serde_json::from_slice(&bytes)?;
            println!(
                "signature OK (key {})\n{}",
                sj.key_id,
                serde_json::to_string_pretty(&spec)?
            );
        }
    }
    Ok(())
}
