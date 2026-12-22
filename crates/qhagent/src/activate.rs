//! `qhagent activate`: turns an activation code into the configuration of a new host. The
//! enrollment itself (key, request, wait for the approval) is done by the agent when it runs.

use crate::managed::write_atomic;
use anyhow::Context;
use qh_protocol::activation::Activation;
use std::path::{Path, PathBuf};

pub struct Options {
    pub replace: bool,
    pub proxy: Option<String>,
}

pub fn read_code(code: Option<String>, file: Option<PathBuf>) -> anyhow::Result<Activation> {
    let text = match (code, file) {
        (Some(c), _) => c,
        (None, Some(f)) if f.as_os_str() == "-" => std::io::read_to_string(std::io::stdin())?,
        (None, Some(f)) => {
            let b = std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
            // Notepad may save UTF-16
            if b.starts_with(&[0xff, 0xfe]) {
                String::from_utf16_lossy(&b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            } else {
                String::from_utf8_lossy(&b).into_owned()
            }
        }
        (None, None) => anyhow::bail!("give --code-file FILE (or - for standard input) or --code CODE"),
    };
    Ok(Activation::decode(&text)?)
}

/// The agent.toml of a new host: read-only until a signed configuration says otherwise.
fn agent_toml(a: &Activation, dir: &Path, proxy: Option<&str>) -> String {
    let list = |v: &[String]| v.iter().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(", ");
    let f = |n: &str| format!("'{}'", dir.join(n).display()); // literal string: backslashes as they are
    let mut t = format!(
        "# Written by 'qhagent activate'. Settings are normally changed from the server, with a signed\n# configuration; server address, CA and trusted keys only here.\nagent_id = \"{}\"\nallow_mutating = false\n\n[server]\nurl = \"{}\"\nca_cert = {}\nclient_cert = {}\nclient_key = {}\nenroll_token_file = {}\n",
        a.agent_id,
        a.url,
        f("ca.pem"),
        f("agent.pem"),
        f("agent.key"),
        f("enroll.token")
    );
    if Some(dir) != crate::config::default_config_path().parent() {
        // a second installation (tests) must not share the state of the real one
        t = t.replacen("allow_mutating", &format!("state_dir = {}\nallow_mutating", f("state")), 1);
    }
    if let Some(p) = proxy {
        t.push_str(&format!("proxy = \"{p}\"\n"));
    }
    t.push_str(&format!(
        "\n[trust]\nplugin_keys = [{}]\njob_keys = [{}]\nconfig_keys = [{}]\n\n[plugins]\nenabled = [\"inventory-software\", \"inventory-hardware\", \"patch-os\"]\n",
        list(&a.plugin_keys),
        list(&a.job_keys),
        list(&a.config_keys)
    ));
    if cfg!(unix) {
        t.push_str("unprivileged_user = \"qhagent-plugin\"\n");
    }
    for (p, act) in [("inventory-software", "collect"), ("inventory-hardware", "collect"), ("patch-os", "scan")] {
        t.push_str(&format!("\n[[schedule]]\nplugin = \"{p}\"\naction = \"{act}\"\nevery = \"6h\"\njitter = \"30m\"\n"));
    }
    t
}

fn valid_proxy(p: &str) -> bool {
    (p.starts_with("http://") || p.starts_with("https://")) && p.len() < 256 && p.chars().all(|c| c.is_ascii_graphic() && !"\"\\'".contains(c))
}

/// Files that tie the host to a server, removed by a new activation and by the removal of the agent.
pub fn identity_files(dir: &Path) -> Vec<PathBuf> {
    ["agent.pem", "agent.key"]
        .iter()
        .flat_map(|n| ["", ".next", ".old", ".tmp"].map(|s| dir.join(format!("{n}{s}"))))
        .chain(["agent.tmp", "enroll.token", "enroll.tmp", "ca.pem"].iter().map(|n| dir.join(n)))
        .collect()
}

pub fn activate(a: &Activation, config: &Path, o: &Options) -> anyhow::Result<()> {
    let config = std::path::absolute(config)?;
    let dir = config.parent().filter(|d| d.parent().is_some()).context("the configuration must be in a directory of its own")?;
    if let Some(p) = &o.proxy {
        anyhow::ensure!(valid_proxy(p), "the proxy must be http://name:port");
    }
    let known = dir.join("agent.pem").exists() || config.exists();
    anyhow::ensure!(!known || o.replace, "this computer is already configured ({}): add --replace to register it again with a new code", config.display());
    let text = agent_toml(a, dir, o.proxy.as_deref());
    let parsed: crate::config::Config = toml::from_str(&text).context("internal error: generated configuration")?;
    parsed.validate()?;

    #[cfg(windows)]
    crate::win::service::prepare_config_dir(dir)?;
    #[cfg(unix)]
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    if known {
        for f in identity_files(dir) {
            match std::fs::remove_file(&f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(|| format!("removing {}", f.display())),
                _ => {}
            }
        }
        // configuration and results of the previous registration; the audit log stays
        for n in ["managed.json", "managed.prev.json", "managed-trial.json", "managed-rejected.json"] {
            let _ = std::fs::remove_file(parsed.state_dir.join(n));
        }
        for n in ["managed", "spool"] {
            let _ = std::fs::remove_dir_all(parsed.state_dir.join(n));
        }
    }
    write_atomic(&dir.join("ca.pem"), a.ca_pem().as_bytes(), 0o644)?;
    write_atomic(&dir.join("enroll.token"), a.token.as_bytes(), 0o600)?;
    write_atomic(&config, text.as_bytes(), 0o600)?; // last: with it the host counts as configured
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code() -> Activation {
        let k = qh_protocol::keys::encode_verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key());
        Activation { url: "https://qh.example.org".into(), agent_id: "pc07.site1".into(), token: "qhe_abcdefghijklmnop".into(), ca: vec!["QUFB".repeat(50)], plugin_keys: vec![k.clone()], job_keys: vec![k.clone()], config_keys: vec![k] }
    }

    #[test]
    fn writes_a_configuration_the_agent_accepts() {
        let d = std::env::temp_dir().join(format!("qhagent-act-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let c = d.join("agent.toml");
        let a = code();
        let o = Options { replace: false, proxy: Some("http://proxy.lan:3128".into()) };
        activate(&a, &c, &o).unwrap();
        let cfg = crate::config::Config::load(&c).unwrap();
        assert_eq!((cfg.agent_id.as_str(), cfg.allow_mutating, cfg.schedule.len()), ("pc07.site1", false, 3));
        let s = cfg.server.unwrap();
        assert_eq!(s.proxy.as_deref(), Some("http://proxy.lan:3128"));
        assert_eq!(std::fs::read_to_string(s.enroll_token_file.unwrap()).unwrap(), a.token);
        assert_eq!(Activation::ca_from_pem(&std::fs::read_to_string(&s.ca_cert).unwrap()), a.ca);
        #[cfg(unix)]
        for f in ["agent.toml", "enroll.token"] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(d.join(f)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(cfg.state_dir, d.join("state"));
        // twice only on request, and then nothing of the old identity is left
        std::fs::write(d.join("agent.key"), "old").unwrap();
        assert!(activate(&a, &c, &o).unwrap_err().to_string().contains("--replace"));
        activate(&a, &c, &Options { replace: true, proxy: None }).unwrap();
        assert!(!d.join("agent.key").exists());
        for p in ["proxy:3128", "http://a\"b", "http://a\nb"] {
            assert!(activate(&a, &c, &Options { replace: true, proxy: Some(p.into()) }).is_err(), "{p}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
