//! qhctl ↔ operator API of qh-server (S3c): login with the OAuth 2.0 device authorization grant,
//! list and pull job drafts, sign them here, push them back. The private key never leaves this
//! machine; the server only ever sees the signed job.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use qh_protocol::job::{JobSpec, SignedJob};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    pub issuer: String,
    pub client_id: String,
    pub token_endpoint: String,
    pub id_token: String,
    pub refresh_token: Option<String>,
    /// Extra CA bundle (PEM) used for the server and the provider, if any.
    pub ca: Option<PathBuf>,
}

pub fn session_path() -> PathBuf {
    if let Ok(p) = std::env::var("QHCTL_SESSION") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    let base = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."));
    #[cfg(not(windows))]
    let base = std::env::var("HOME").map(|h| PathBuf::from(h).join(".config")).unwrap_or_else(|_| PathBuf::from("."));
    base.join("qhctl").join("session.json")
}

fn save(s: &Session) -> Result<()> {
    let p = session_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = open_private(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(s)?)?;
    }
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

fn open_private(p: &Path) -> Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p).with_context(|| format!("creating {}", p.display()))
}

fn load() -> Result<Session> {
    let p = session_path();
    let t = std::fs::read(&p).map_err(|_| anyhow::anyhow!("not logged in: run qhctl login --server https://<console>:8443"))?;
    serde_json::from_slice(&t).with_context(|| p.display().to_string())
}

fn loopback_http(u: &str) -> bool {
    u.starts_with("http://127.0.0.1:") || u.starts_with("http://localhost:") || u.starts_with("http://[::1]:")
}

fn client(ca: Option<&Path>) -> Result<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("qhctl/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = ca {
        let pem = std::fs::read(p).with_context(|| format!("--ca {}", p.display()))?;
        for c in reqwest::Certificate::from_pem_bundle(&pem).context("--ca")? {
            b = b.add_root_certificate(c);
        }
    }
    Ok(b.build()?)
}

fn check_url(u: &str, what: &str) -> Result<()> {
    anyhow::ensure!(u.starts_with("https://") || loopback_http(u), "{what} must be https:// ({u})");
    Ok(())
}

/// Claims of a JWT, without verification: only to know when to refresh (the server verifies).
fn claims(jwt: &str) -> Option<Value> {
    let p = jwt.split('.').nth(1)?;
    serde_json::from_slice(&B64U.decode(p).ok()?).ok()
}

#[derive(Deserialize)]
struct TokenResp {
    id_token: Option<String>,
    refresh_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub fn login(server: &str, ca: Option<PathBuf>, open: bool) -> Result<()> {
    let server = server.trim_end_matches('/').to_string();
    check_url(&server, "--server")?;
    let http = client(ca.as_deref())?;
    let cfg: Value = http.get(format!("{server}/api/v1/operator/config")).send().context("server unreachable")?
        .error_for_status().context("operator API (is [console.qhctl] configured on the server?)")?.json()?;
    let issuer = cfg["issuer"].as_str().context("config: issuer")?.to_string();
    let client_id = cfg["client_id"].as_str().context("config: client_id")?.to_string();
    let acr = cfg["acr_values"].as_str().unwrap_or("mfa").to_string();
    check_url(&issuer, "issuer")?;
    let disc: Value = http.get(format!("{issuer}/.well-known/openid-configuration")).send().context("identity provider unreachable")?.error_for_status()?.json()?;
    anyhow::ensure!(disc["issuer"].as_str() == Some(issuer.as_str()), "provider metadata names another issuer");
    let dev_ep = disc["device_authorization_endpoint"].as_str().context("the provider has no device authorization endpoint")?;
    let token_ep = disc["token_endpoint"].as_str().context("provider metadata: token_endpoint")?.to_string();
    check_url(dev_ep, "device endpoint")?;
    check_url(&token_ep, "token endpoint")?;
    let d: Value = http.post(dev_ep).form(&[("client_id", client_id.as_str()), ("scope", "openid"), ("acr_values", acr.as_str())]).send()?.json()?;
    if let Some(e) = d["error"].as_str() {
        anyhow::bail!("device authorization refused: {e} {} (is the device grant enabled on client {client_id}?)", d["error_description"].as_str().unwrap_or(""));
    }
    let device_code = d["device_code"].as_str().context("device_code")?;
    let user_code = d["user_code"].as_str().unwrap_or("?");
    let uri = d["verification_uri_complete"].as_str().or(d["verification_uri"].as_str()).context("verification_uri")?;
    let mut interval = d["interval"].as_u64().unwrap_or(5).max(1);
    let deadline = Instant::now() + Duration::from_secs(d["expires_in"].as_u64().unwrap_or(600));
    eprintln!("Open this address in a browser and complete the login with the second factor:\n\n  {uri}\n\nCode: {user_code}\n");
    if open {
        open_browser(uri);
    }
    let tok = loop {
        anyhow::ensure!(Instant::now() < deadline, "login not completed in time");
        std::thread::sleep(Duration::from_secs(interval));
        let t: TokenResp = http.post(&token_ep)
            .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("device_code", device_code), ("client_id", client_id.as_str())])
            .send()?.json()?;
        match t.error.as_deref() {
            None => break t,
            Some("authorization_pending") => continue,
            Some("slow_down") => interval += 5,
            Some(e) => anyhow::bail!("login failed: {e} {}", t.error_description.unwrap_or_default()),
        }
    };
    let id_token = tok.id_token.context("the provider returned no ID token (scope openid)")?;
    let s = Session { server, issuer, client_id, token_endpoint: token_ep, id_token, refresh_token: tok.refresh_token, ca };
    save(&s)?;
    let me = call(&s, "GET", "/api/v1/operator/whoami", None)?;
    println!("logged in as {} (acr {}) — {}", me["username"].as_str().unwrap_or("?"), me["acr"].as_str().unwrap_or("-"), me["roles"].as_str().unwrap_or(""));
    Ok(())
}

fn open_browser(uri: &str) {
    #[cfg(target_os = "linux")]
    let r = std::process::Command::new("xdg-open").arg(uri).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(uri).spawn();
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", uri]).spawn();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let r: std::io::Result<()> = Ok(());
    let _ = r;
}

pub fn logout() -> Result<()> {
    match std::fs::remove_file(session_path()) {
        Ok(()) => println!("session removed"),
        Err(_) => println!("no session"),
    }
    Ok(())
}

/// Refresh the ID token when it is about to expire (the refreshed token keeps the original auth_time:
/// the server decides how long a login lasts).
fn fresh(mut s: Session) -> Result<Session> {
    let exp = claims(&s.id_token).and_then(|c| c["exp"].as_i64()).unwrap_or(0);
    if exp - chrono::Utc::now().timestamp() > 60 {
        return Ok(s);
    }
    let rt = s.refresh_token.clone().ok_or_else(|| anyhow::anyhow!("session expired: run qhctl login"))?;
    let http = client(s.ca.as_deref())?;
    let t: TokenResp = http.post(&s.token_endpoint)
        .form(&[("grant_type", "refresh_token"), ("refresh_token", rt.as_str()), ("client_id", s.client_id.as_str()), ("scope", "openid")])
        .send()?.json()?;
    if let Some(e) = t.error {
        anyhow::bail!("session expired ({e}): run qhctl login");
    }
    s.id_token = t.id_token.context("refresh: no ID token")?;
    if t.refresh_token.is_some() {
        s.refresh_token = t.refresh_token;
    }
    save(&s)?;
    Ok(s)
}

fn call(s: &Session, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
    let http = client(s.ca.as_deref())?;
    let url = format!("{}{path}", s.server);
    let mut rq = match method {
        "POST" => http.post(&url),
        _ => http.get(&url),
    }.bearer_auth(&s.id_token);
    if let Some(b) = body {
        rq = rq.header("content-type", "application/json").body(b);
    }
    let r = rq.send().with_context(|| format!("{url}: server unreachable"))?;
    let status = r.status();
    let text = r.text().unwrap_or_default();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if !status.is_success() {
        let msg = v["error"].as_str().map(String::from).unwrap_or_else(|| text.trim().chars().take(300).collect());
        anyhow::bail!("{status}: {}", if msg.is_empty() { "no details" } else { &msg });
    }
    Ok(v)
}

fn api(method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
    let s = fresh(load()?)?;
    call(&s, method, path, body)
}

pub fn whoami() -> Result<()> {
    let me = api("GET", "/api/v1/operator/whoami", None)?;
    let at = me["auth_time"].as_i64().unwrap_or(0);
    println!("{} — {} (acr {}, authenticated {} min ago)", me["username"].as_str().unwrap_or("?"), me["roles"].as_str().unwrap_or(""),
        me["acr"].as_str().unwrap_or("-"), (chrono::Utc::now().timestamp() - at) / 60);
    Ok(())
}

pub fn list() -> Result<()> {
    let v = api("GET", "/api/v1/operator/drafts", None)?;
    let l = v["drafts"].as_array().cloned().unwrap_or_default();
    if l.is_empty() {
        println!("no drafts to sign");
        return Ok(());
    }
    println!("{:>5} {:<9} {:<28} {:>5} {:<7} {:<22} TITLE", "ID", "CLASS", "PLUGIN/ACTION", "HOSTS", "SIGN?", "CREATED BY");
    for d in l {
        println!("{:>5} {:<9} {:<28} {:>5} {:<7} {:<22} {}", d["id"].as_i64().unwrap_or(0), d["class"].as_str().unwrap_or(""),
            format!("{}/{}", d["plugin"].as_str().unwrap_or(""), d["action"].as_str().unwrap_or("")),
            d["targets"].as_array().map(|a| a.len()).unwrap_or(0), if d["signable"].as_bool() == Some(true) { "yes" } else { "no" },
            d["created_by"].as_str().unwrap_or(""), d["title"].as_str().unwrap_or(""));
    }
    Ok(())
}

fn show_draft(d: &Value) {
    println!("draft #{} — {}/{} ({}){}", d["id"], d["plugin"].as_str().unwrap_or(""), d["action"].as_str().unwrap_or(""), d["class"].as_str().unwrap_or(""),
        d["title"].as_str().filter(|t| !t.is_empty()).map(|t| format!(" — {t}")).unwrap_or_default());
    println!("created {} by {}", d["created_at"].as_str().unwrap_or(""), d["created_by"].as_str().unwrap_or(""));
    let t: Vec<&str> = d["targets"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    println!("targets ({}): {}", t.len(), t.join(", "));
    println!("params: {}", serde_json::to_string_pretty(&d["params"]).unwrap_or_default());
    if let Some(p) = d.get("prerequisite").filter(|p| !p.is_null()) {
        match p["problem"].as_str() {
            None => println!("prerequisite {}: ok on every target", p["job_id"].as_str().unwrap_or("")),
            Some(e) => println!("prerequisite {}: NOT SATISFIED: {e}", p["job_id"].as_str().unwrap_or("")),
        }
    }
    for w in d["warnings"].as_array().into_iter().flatten() {
        println!("warning: {}", w.as_str().unwrap_or(""));
    }
    if d["signable"].as_bool() != Some(true) {
        println!("you cannot sign it: {}", d["not_signable_because"].as_str().unwrap_or("?"));
    }
}

fn pull_draft(id: i64) -> Result<(Value, JobSpec)> {
    let d = api("GET", &format!("/api/v1/operator/drafts/{id}"), None)?;
    anyhow::ensure!(d["state"].as_str() == Some("open"), "draft #{id} is {}", d["state"].as_str().unwrap_or("?"));
    let spec: JobSpec = serde_json::from_value(d["unsigned_job"].clone()).context("unsigned job")?;
    anyhow::ensure!(spec.job_id.to_string() == d["job_id"].as_str().unwrap_or(""), "server answer inconsistent (job_id)");
    Ok((d, spec))
}

pub fn pull(id: i64, out: Option<PathBuf>) -> Result<()> {
    let (d, spec) = pull_draft(id)?;
    show_draft(&d);
    let p = out.unwrap_or_else(|| PathBuf::from(format!("draft-{id}.unsigned.json")));
    std::fs::write(&p, serde_json::to_vec_pretty(&spec)?)?;
    println!("\nunsigned job written to {} — review it, then: qhctl jobs sign {} --key <key>", p.display(), p.display());
    Ok(())
}

fn sign_spec(spec: &JobSpec, key: &Path) -> Result<SignedJob> {
    anyhow::ensure!(spec.expires_at > chrono::Utc::now(), "the job expired at {}: pull it again", spec.expires_at);
    let sk = qh_protocol::keys::parse_signing_key(&std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?)?;
    Ok(SignedJob::sign(spec, &sk)?)
}

fn summary(spec: &JobSpec) {
    println!("job {}: {}/{} on {} host(s): {}\nparams: {}\nvalid {} → {}, approved_by {}",
        spec.job_id, spec.plugin, spec.action, spec.targets.agent_ids.len(), spec.targets.agent_ids.join(", "),
        serde_json::to_string(&spec.params).unwrap_or_default(), spec.not_before, spec.expires_at, spec.approved_by);
}

pub fn sign(file: &Path, key: &Path, out: Option<PathBuf>) -> Result<()> {
    let spec: JobSpec = serde_json::from_slice(&std::fs::read(file)?).context("not an unsigned job")?;
    summary(&spec);
    let sj = sign_spec(&spec, key)?;
    let out = out.unwrap_or_else(|| {
        let n = file.to_string_lossy();
        PathBuf::from(n.strip_suffix(".unsigned.json").map(|b| format!("{b}.signed.json")).unwrap_or_else(|| format!("{n}.signed")))
    });
    std::fs::write(&out, serde_json::to_vec_pretty(&sj)?)?;
    println!("signed with key {} → {}", sj.key_id, out.display());
    Ok(())
}

fn push_signed(sj: &SignedJob) -> Result<()> {
    let r = api("POST", "/api/v1/operator/jobs", Some(serde_json::to_vec(sj)?))?;
    for w in r["warnings"].as_array().into_iter().flatten() {
        eprintln!("warning: {}", w.as_str().unwrap_or(""));
    }
    println!("job {} queued for {} host(s)", r["job_id"].as_str().unwrap_or("?"), r["targets"]);
    Ok(())
}

pub fn push(file: &Path) -> Result<()> {
    let sj: SignedJob = serde_json::from_slice(&std::fs::read(file)?).context("not a signed job")?;
    push_signed(&sj)
}

/// Pull, show, confirm, sign and push in one go.
pub fn approve(id: i64, key: &Path, yes: bool) -> Result<()> {
    let (d, spec) = pull_draft(id)?;
    show_draft(&d);
    anyhow::ensure!(d["signable"].as_bool() == Some(true), "the server would refuse your signature");
    println!("\nexact job to sign:\n{}", serde_json::to_string_pretty(&spec)?);
    if !yes {
        eprint!("\nSign and queue it? Type yes: ");
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        anyhow::ensure!(a.trim() == "yes", "not signed");
    }
    let sj = sign_spec(&spec, key)?;
    push_signed(&sj)
}

/// State of a job, by job_id (UUID) or by the number of the draft it came from.
pub fn status(what: &str) -> Result<()> {
    let job_id = if let Ok(n) = what.parse::<i64>() {
        let d = api("GET", &format!("/api/v1/operator/drafts/{n}"), None)?;
        anyhow::ensure!(d["state"].as_str() == Some("pushed"), "draft #{n} is {}: no job yet", d["state"].as_str().unwrap_or("?"));
        d["job_id"].as_str().context("draft without job_id")?.to_string()
    } else {
        what.parse::<uuid::Uuid>().map_err(|_| anyhow::anyhow!("{what:?} is neither a draft number nor a job id (UUID)"))?.to_string()
    };
    println!("job {job_id}");
    let v = api("GET", &format!("/api/v1/operator/jobs/{job_id}"), None)?;
    println!("{:<32} {:<10} {:>10} {:<22} DONE", "AGENT", "STATE", "DELIVERIES", "OUTCOME");
    for t in v["targets"].as_array().into_iter().flatten() {
        println!("{:<32} {:<10} {:>10} {:<22} {}", t["agent_id"].as_str().unwrap_or(""), t["state"].as_str().unwrap_or(""), t["deliveries"],
            t["result_status"].as_str().unwrap_or("-"), t["done_at"].as_str().unwrap_or("-"));
    }
    Ok(())
}

// ---------- signed agent configurations (security-officer, configuration key) ----------

use qh_protocol::config::{AgentConfigSpec, SignedConfig};

fn show_config_template(t: &Value, spec: &AgentConfigSpec) {
    println!("configuration for {} — generation {} (the host has {})", spec.agent_id, spec.generation,
        t["host_config_generation"].as_i64().map(|g| g.to_string()).unwrap_or_else(|| "none".into()));
    println!("settings:\n{}", serde_json::to_string_pretty(&spec.settings).unwrap_or_default());
    let ids = |k: &str| t[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    println!("job keys now on the host: {}", ids("host_job_key_ids"));
    let ak: Vec<String> = t["approver_keys"].as_array().into_iter().flatten().map(|k| format!("{} ({})", k["key_id"].as_str().unwrap_or(""), k["username"].as_str().unwrap_or(""))).collect();
    println!("approvers of its groups with a registered key: {}", if ak.is_empty() { "none".into() } else { ak.join(", ") });
    if !ids("job_keys_added").is_empty() {
        println!("job keys ADDED by this configuration: {}", ids("job_keys_added"));
    }
    if !ids("job_keys_removed").is_empty() {
        println!("job keys REMOVED from the host by this configuration: {}", ids("job_keys_removed"));
    }
    for n in t["notes"].as_array().into_iter().flatten() {
        println!("note: {}", n.as_str().unwrap_or(""));
    }
}

fn pull_config(agent: &str, hours: i64) -> Result<(Value, AgentConfigSpec)> {
    let t = api("GET", &format!("/api/v1/operator/configs/{agent}/template?hours={hours}"), None)?;
    let spec: AgentConfigSpec = serde_json::from_value(t["unsigned_config"].clone()).context("unsigned configuration")?;
    anyhow::ensure!(spec.agent_id == agent, "server answer inconsistent (agent id)");
    Ok((t, spec))
}

pub fn config_pull(agent: &str, hours: i64, out: Option<PathBuf>) -> Result<()> {
    let (t, spec) = pull_config(agent, hours)?;
    show_config_template(&t, &spec);
    let p = out.unwrap_or_else(|| PathBuf::from(format!("config-{agent}-g{}.unsigned.json", spec.generation)));
    std::fs::write(&p, serde_json::to_vec_pretty(&spec)?)?;
    println!("\nunsigned configuration written to {} — you may edit \"settings\" (absent field = the host keeps its agent.toml value),\nthen: qhctl config sign {} --key <configuration key>", p.display(), p.display());
    Ok(())
}

fn sign_config_spec(spec: &AgentConfigSpec, key: &Path) -> Result<SignedConfig> {
    anyhow::ensure!(spec.expires_at > chrono::Utc::now(), "the configuration expired at {}: pull it again", spec.expires_at);
    spec.settings.validate().map_err(|e| anyhow::anyhow!("settings: {e}"))?;
    let sk = qh_protocol::keys::parse_signing_key(&std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?)?;
    SignedConfig::sign(spec, &sk).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn config_sign(file: &Path, key: &Path, out: Option<PathBuf>) -> Result<()> {
    let spec: AgentConfigSpec = serde_json::from_slice(&std::fs::read(file)?).context("not an unsigned configuration (or an unknown setting)")?;
    println!("configuration {} generation {} for {}\n{}", spec.config_id, spec.generation, spec.agent_id, serde_json::to_string_pretty(&spec.settings)?);
    let sc = sign_config_spec(&spec, key)?;
    let out = out.unwrap_or_else(|| {
        let n = file.to_string_lossy();
        PathBuf::from(n.strip_suffix(".unsigned.json").map(|b| format!("{b}.signed.json")).unwrap_or_else(|| format!("{n}.signed")))
    });
    std::fs::write(&out, serde_json::to_vec_pretty(&sc)?)?;
    println!("signed with key {} → {}", sc.key_id, out.display());
    Ok(())
}

fn push_config_signed(sc: &SignedConfig) -> Result<()> {
    let r = api("POST", "/api/v1/operator/configs", Some(serde_json::to_vec(sc)?))?;
    for w in r["warnings"].as_array().into_iter().flatten() {
        eprintln!("warning: {}", w.as_str().unwrap_or(""));
    }
    println!("configuration generation {} queued: the agent applies it at its next poll and confirms it with a heartbeat", r["generation"]);
    Ok(())
}

pub fn config_push(file: &Path) -> Result<()> {
    let sc: SignedConfig = serde_json::from_slice(&std::fs::read(file)?).context("not a signed configuration")?;
    push_config_signed(&sc)
}

pub fn config_approve(agent: &str, key: &Path, hours: i64, yes: bool) -> Result<()> {
    let (t, spec) = pull_config(agent, hours)?;
    show_config_template(&t, &spec);
    println!("\nexact configuration to sign:\n{}", serde_json::to_string_pretty(&spec)?);
    if !yes {
        eprint!("\nSign and queue it? Type yes: ");
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        anyhow::ensure!(a.trim() == "yes", "not signed");
    }
    push_config_signed(&sign_config_spec(&spec, key)?)
}

pub fn config_history(agent: &str) -> Result<()> {
    let v = api("GET", &format!("/api/v1/operator/configs/{agent}"), None)?;
    let r = &v["reported"];
    println!("{agent}: generation in use {} ({}), job keys {}", r["generation"], r["state"].as_str().unwrap_or("-"),
        r["job_key_ids"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "-".into()));
    for c in v["configs"].as_array().into_iter().flatten() {
        println!("  generation {:>3}  {:<10} signed by {:<20} pushed {}{}", c["generation"].as_i64().unwrap_or(0), c["state"].as_str().unwrap_or(""), c["approved_by"].as_str().unwrap_or(""),
            c["pushed_at"].as_str().unwrap_or(""), c["detail"].as_str().map(|d| format!("  ({d})")).unwrap_or_default());
    }
    Ok(())
}
