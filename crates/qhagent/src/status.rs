//! What the agent is doing, in a small file every user of the computer can read, and in words a
//! person who is not a technician understands (`qhagent status`, the Start menu on Windows).
//! It holds no secret: names, state, fingerprint of the public key.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Starting,
    /// Not enrolled yet and the server does not answer.
    Connecting,
    /// Certificate request sent: an operator must approve this computer.
    WaitingApproval,
    /// The server refused the activation code or the request.
    ActivationRefused,
    Active,
    /// Enrolled, but the server does not answer now.
    Offline,
    /// Enrolled, but the server refuses this computer.
    Refused,
    /// No server configured.
    Local,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub agent_id: String,
    #[serde(default)]
    pub server: Option<String>,
    /// Last error, for the technician.
    #[serde(default)]
    pub detail: Option<String>,
    /// SHA-256 of the public key (SPKI), to compare before approving.
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    /// When this state began, and when it was last confirmed.
    pub since: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: String,
}

/// Windows: `<config dir>\public\status.json`, the only part of that directory users can read.
/// Unix: `<state dir>/status.json` (the directory is 0711).
pub fn path(config: &Path, state_dir: Option<&Path>) -> PathBuf {
    if cfg!(windows) {
        config.parent().unwrap_or(Path::new(".")).join("public").join("status.json")
    } else {
        state_dir.unwrap_or(Path::new("/var/lib/qhagent")).join("status.json")
    }
}

static CURRENT: Mutex<Option<(PathBuf, Status)>> = Mutex::new(None);

/// Begin to publish the state of this process. Never called by the one-shot commands.
pub fn init(cfg: &crate::config::Config) {
    let p = path(&cfg.config_path, Some(&cfg.state_dir));
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
        #[cfg(windows)]
        if let Err(e) = qh_winsec::protect_dir(d, "(A;OICI;0x1200a9;;;BU)") {
            tracing::warn!("status directory: {e}");
        }
    }
    let now = Utc::now();
    let s = Status {
        state: State::Starting,
        agent_id: cfg.agent_id.clone(),
        server: cfg.server.as_ref().map(|s| s.url.trim_start_matches("https://").trim_end_matches('/').to_string()),
        detail: None,
        key_fingerprint: None,
        since: now,
        updated_at: now,
        version: env!("CARGO_PKG_VERSION").into(),
    };
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some((p, s));
    set(State::Starting, None);
}

pub fn set_fingerprint(f: &str) {
    if let Some((_, s)) = CURRENT.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        s.key_fingerprint = Some(f.to_string());
    }
}

/// Best effort: a full disk must not stop the agent.
pub fn set(state: State, detail: Option<String>) {
    let mut g = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    let Some((p, s)) = g.as_mut() else { return };
    let now = Utc::now();
    if s.state != state {
        s.state = state;
        s.since = now;
    }
    s.detail = detail;
    s.updated_at = now;
    let write = || -> std::io::Result<()> {
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&*s)?)?;
        #[cfg(unix)]
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
        std::fs::rename(&tmp, &*p)
    };
    if let Err(e) = write() {
        tracing::debug!("status file {}: {e}", p.display());
    }
}

pub fn read(p: &Path) -> anyhow::Result<Status> {
    use anyhow::Context;
    let b = std::fs::read(p).with_context(|| format!("no state at {}: the agent has never run here", p.display()))?;
    Ok(serde_json::from_slice(&b)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Lang {
    En,
    It,
}

impl Lang {
    /// Language of the user's interface.
    pub fn system() -> Self {
        #[cfg(windows)]
        // SAFETY: no argument, returns a number; the low 10 bits are the language, 0x10 = Italian.
        let it = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3ff == 0x10;
        #[cfg(not(windows))]
        let it = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|k| std::env::var(k).ok()).find(|v| !v.is_empty()).is_some_and(|v| v.starts_with("it"));
        if it { Lang::It } else { Lang::En }
    }
}

/// `AB12CD34…` in groups that can be read aloud.
fn grouped(f: &str) -> String {
    let g: Vec<_> = f.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_uppercase()).collect();
    g.chunks(8).map(|l| l.join(" ")).collect::<Vec<_>>().join("\n")
}

impl Status {
    /// Title and text for a person.
    pub fn describe(&self, lang: Lang) -> (String, String) {
        let it = lang == Lang::It;
        let pick = |i: &'static str, e: &'static str| if it { i } else { e };
        let srv = self.server.as_deref().unwrap_or("-");
        let (title, mut text) = match self.state {
            State::Starting => (pick("Avvio in corso", "Starting"), pick("L'agent si sta avviando.", "The agent is starting.").to_string()),
            State::Connecting => (
                pick("Server non ancora raggiungibile", "Server not reachable yet"),
                format!(
                    "{} {srv}. {}",
                    pick("Questo computer non riesce ancora a contattare", "This computer cannot reach"),
                    pick("Riproverà da solo: controlla che sia collegato a Internet.", "It will keep trying: check that it is connected to the Internet.")
                ),
            ),
            State::WaitingApproval => (
                pick("In attesa di approvazione", "Waiting for approval"),
                pick(
                    "Tutto a posto: la richiesta è arrivata al server. L'amministratore deve approvare questo computer, poi si attiverà da solo. Non serve fare altro.",
                    "All good: the request has reached the server. The administrator must approve this computer, then it will activate by itself. There is nothing else to do.",
                )
                .to_string(),
            ),
            State::ActivationRefused => (
                pick("Codice di attivazione rifiutato", "Activation code refused"),
                pick(
                    "Il server non ha accettato il codice: può essere scaduto o già usato. Chiedi un nuovo codice all'amministratore e avvia di nuovo l'installazione.",
                    "The server did not accept the code: it may have expired or been used already. Ask the administrator for a new code and run the setup again.",
                )
                .to_string(),
            ),
            State::Active => (pick("Attivo", "Active"), format!("{} {srv}.", pick("Questo computer è collegato a", "This computer is connected to"))),
            State::Offline => (
                pick("Server non raggiungibile", "Server not reachable"),
                format!(
                    "{srv} {}",
                    pick("non risponde in questo momento. L'agent continua a lavorare e invierà i dati quando tornerà raggiungibile.", "does not answer now. The agent keeps working and will send its data when it is reachable again.")
                ),
            ),
            State::Refused => (
                pick("Computer non accettato dal server", "Computer refused by the server"),
                pick("Il server non accetta più questo computer. Avvisa l'amministratore.", "The server no longer accepts this computer. Tell the administrator.").to_string(),
            ),
            State::Local => (pick("Attivo senza server", "Active without a server"), pick("Nessun server configurato: i risultati restano su questo computer.", "No server configured: results stay on this computer.").to_string()),
            State::Stopped => (pick("Agent fermo", "Agent stopped"), pick("Il servizio qhagent non è in esecuzione.", "The qhagent service is not running.").to_string()),
        };
        text.push_str(&format!("\n\n{}: {}", pick("Nome del computer sul server", "Name of this computer on the server"), self.agent_id));
        if let (Some(f), State::WaitingApproval) = (&self.key_fingerprint, self.state) {
            text.push_str(&format!("\n\n{}:\n{}", pick("Impronta da comunicare all'amministratore, se la chiede", "Fingerprint to give to the administrator, if asked"), grouped(f)));
        }
        if let (Some(d), false) = (&self.detail, self.state == State::Active) {
            let d: String = d.chars().take(300).collect();
            text.push_str(&format!("\n\n{}: {d}", pick("Dettaglio tecnico", "Technical detail")));
        }
        (title.to_string(), text)
    }

    /// States worth waiting for after an installation: nothing more happens without a person.
    pub fn settled(&self) -> bool {
        !matches!(self.state, State::Starting | State::Connecting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_has_words_in_both_languages() {
        let all = [State::Starting, State::Connecting, State::WaitingApproval, State::ActivationRefused, State::Active, State::Offline, State::Refused, State::Local, State::Stopped];
        for state in all {
            let s = Status { state, agent_id: "pc07.site1".into(), server: Some("qh.example.org".into()), detail: Some("boom".into()), key_fingerprint: Some("ab12".repeat(16)), since: Utc::now(), updated_at: Utc::now(), version: "0".into() };
            let (it, en) = (s.describe(Lang::It), s.describe(Lang::En));
            assert_ne!(it.0, en.0);
            for (_, t) in [&it, &en] {
                assert!(t.contains("pc07.site1"));
                assert_eq!(t.contains("AB12 AB12"), state == State::WaitingApproval);
                assert_eq!(t.contains("boom"), state != State::Active);
            }
            let back: Status = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
            assert_eq!(back.state, state);
        }
    }
}
