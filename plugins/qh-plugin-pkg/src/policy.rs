//! Host policy `pkg-policy.toml`, next to `agent.toml` (`QHAGENT_CONFIG_DIR`, default
//! `/etc/qhagent`). It is the host's own say on what the plugin may do, on top of the signed job
//! (defence in depth, like `allowed_capabilities`): which package origins are acceptable for
//! each source, and which packages must never be removed.
//!
//! ```toml
//! [internal]                       # source = "internal" (default)
//! apt_uris  = ["https://repo.example.lan/ubuntu"]
//! dnf_repos = ["qh-internal"]
//!
//! [public]                         # source = "public": emergency, this transaction only
//! apt_sources = "/etc/qhagent/pkg-public.sources"   # deb822 or one-line format, NOT in sources.list.d
//! apt_uris  = ["http://archive.ubuntu.com/ubuntu", "http://security.ubuntu.com/ubuntu"]
//! dnf_repos = ["fedora", "updates"]                 # defined with enabled=0
//!
//! protected = ["haproxy", "wireguard-tools"]        # never removed, besides the built-in list
//! ```
//!
//! The file must be owned by root and not writable by group or others, or nothing is installed.
//! Missing file → installation refused (fail closed); removal still works with the built-in
//! protections.

use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const FILE: &str = "pkg-policy.toml";

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Origins {
    #[serde(default)]
    pub apt_uris: Vec<String>,
    #[serde(default)]
    pub dnf_repos: Vec<String>,
    /// Windows: allowed installer locations, prefixes of `https://` URLs or of absolute paths
    /// (`\\\\fs01\\software\\`, `C:\\qh\\repo\\`).
    #[serde(default)]
    pub win_sources: Vec<String>,
    /// apt only, `[public]` only: sources file enabled for emergency transactions.
    #[serde(default)]
    pub apt_sources: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub internal: Option<Origins>,
    #[serde(default)]
    pub public: Option<Origins>,
    #[serde(default)]
    pub protected: Vec<String>,
    /// Where it was read from (for messages); None = no file.
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

/// Packages never removed, whatever the job says (besides Essential/required and the running
/// kernel, detected at run time).
pub const BUILTIN_PROTECTED: &[&str] = &[
    "qhagent",
    "apt",
    "dpkg",
    "libc6",
    "libc-bin",
    "dnf",
    "dnf5",
    "rpm",
    "glibc",
    "yum",
    "systemd",
    "systemd-sysv",
    "sudo",
    "openssh-server",
    "init",
    "base-files",
    "coreutils",
    "bash",
];

pub fn config_dir() -> PathBuf {
    match std::env::var_os(qh_protocol::env::CONFIG_DIR) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ if cfg!(windows) => PathBuf::from(r"C:\ProgramData\qhagent"),
        _ => PathBuf::from("/etc/qhagent"),
    }
}

/// Owned by root, not writable by group/others (Unix). The policy widens what an elevated plugin
/// accepts: a file anyone can edit would make it worthless.
#[cfg(unix)]
pub fn check_secure(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    // root-owned unless running unprivileged (tests, --run as a user): then our own uid
    let me = euid();
    if m.uid() != 0 && m.uid() != me {
        return Err(format!(
            "{}: owned by uid {}, must be root",
            p.display(),
            m.uid()
        ));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "{}: writable by group or others (mode {:o})",
            p.display(),
            m.mode() & 0o7777
        ));
    }
    Ok(())
}
#[cfg(not(unix))]
pub fn check_secure(p: &Path) -> Result<(), String> {
    #[cfg(windows)]
    qh_winsec::check_secure(p, true)?;
    #[cfg(not(windows))]
    let _ = p;
    Ok(())
}

#[cfg(unix)]
fn euid() -> u32 {
    // /proc/self/status "Uid: real effective saved fs" — avoids a libc dependency
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|u| u.parse().ok())
        })
        .unwrap_or(0)
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, String> {
        let p: Policy = toml::from_str(text).map_err(|e| e.to_string())?;
        for o in [&p.internal, &p.public].into_iter().flatten() {
            for u in &o.apt_uris {
                if !(u.starts_with("http://")
                    || u.starts_with("https://")
                    || u.starts_with("file:"))
                    || u.contains(char::is_whitespace)
                {
                    return Err(format!("apt_uris: {u:?} is not an http(s):// or file: URI"));
                }
            }
            for w in &o.win_sources {
                if !(w.starts_with("https://") || is_abs_win_path(w))
                    || w.chars().any(char::is_control)
                {
                    return Err(format!(
                        "win_sources: {w:?} is not an https:// URL or an absolute Windows path"
                    ));
                }
            }
            for r in &o.dnf_repos {
                if r.is_empty()
                    || !r
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
                {
                    return Err(format!("dnf_repos: invalid repository id {r:?}"));
                }
            }
        }
        if p.internal.as_ref().is_some_and(|o| o.apt_sources.is_some()) {
            return Err("apt_sources belongs to [public] only".into());
        }
        // A Unix path whatever the system reading it: `Path::is_absolute` is false for `/etc/...` on
        // Windows, where the same policy file must still be accepted (the field is not used there).
        if let Some(s) = p.public.as_ref().and_then(|o| o.apt_sources.as_ref())
            && !s.to_string_lossy().starts_with('/')
        {
            return Err("public.apt_sources must be an absolute path".into());
        }
        Ok(p)
    }

    /// Read the policy. Ok(None) = no file.
    pub fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join(FILE);
        if !path.exists() {
            return Ok(None);
        }
        check_secure(&path)?;
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut p = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        p.path = Some(path);
        Ok(Some(p))
    }

    pub fn is_protected(&self, name: &str) -> bool {
        BUILTIN_PROTECTED.contains(&name) || self.protected.iter().any(|p| p == name)
    }
}

fn norm(u: &str) -> &str {
    u.trim_end_matches('/')
}

/// `uri` is `prefix` or below it (path-segment aware: `…/ubuntu` does not match `…/ubuntu-ports`).
pub fn uri_allowed(uri: &str, allowed: &[String]) -> bool {
    let u = norm(uri);
    allowed.iter().any(|a| {
        let a = norm(a);
        u == a || u.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
    })
}

/// `C:\\…` or `\\\\server\\share\\…`.
pub fn is_abs_win_path(p: &str) -> bool {
    let b = p.as_bytes();
    (p.starts_with(r"\\") && p.len() > 2)
        || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
}

/// Windows installer location allowed: https URLs as `uri_allowed`; paths case-insensitively,
/// with a separator boundary (`\\\\fs01\\soft` does not allow `\\\\fs01\\software`).
pub fn win_source_allowed(src: &str, allowed: &[String]) -> bool {
    if src.starts_with("https://") {
        return uri_allowed(
            src,
            &allowed
                .iter()
                .filter(|a| a.starts_with("https://"))
                .cloned()
                .collect::<Vec<_>>(),
        );
    }
    let n = |x: &str| x.replace('/', "\\").to_ascii_lowercase();
    let s = n(src);
    if s.split('\\').any(|seg| seg == "..") {
        return false;
    }
    allowed.iter().filter(|a| is_abs_win_path(a)).any(|a| {
        let a = n(a);
        let a = a.trim_end_matches('\\');
        s == a || s.strip_prefix(a).is_some_and(|r| r.starts_with('\\'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_match() {
        let p = Policy::parse(
            r#"
            protected = ["haproxy"]
            [internal]
            apt_uris = ["https://repo.lan/ubuntu/"]
            dnf_repos = ["qh-internal"]
            [public]
            apt_sources = "/etc/qhagent/pkg-public.sources"
            apt_uris = ["http://archive.ubuntu.com/ubuntu"]
            "#,
        )
        .unwrap();
        let int = &p.internal.as_ref().unwrap().apt_uris;
        assert!(uri_allowed("https://repo.lan/ubuntu", int));
        assert!(uri_allowed("https://repo.lan/ubuntu/pool", int));
        assert!(!uri_allowed("https://repo.lan/ubuntu-evil", int));
        assert!(!uri_allowed("https://repo.lan.evil.com/ubuntu", int));
        assert!(!uri_allowed("http://archive.ubuntu.com/ubuntu", int));
        assert!(
            p.is_protected("haproxy")
                && p.is_protected("openssh-server")
                && !p.is_protected("htop")
        );
        for bad in [
            "[internal]\napt_uris = [\"ftp://x\"]",
            "[internal]\napt_uris = [\"http://a b\"]",
            "[internal]\ndnf_repos = [\"a;b\"]",
            "[internal]\napt_sources = \"/x\"",
            "[public]\napt_sources = \"rel/x\"",
            "[internal]\nnope = 1",
            "unknown = 1",
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn example_policy_parses() {
        let p = Policy::parse(include_str!("../../../examples/pkg-policy.toml")).unwrap();
        assert_eq!(p.internal.unwrap().win_sources.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn insecure_file_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("qhpkg-pol-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join(FILE);
        std::fs::write(&f, "[internal]\napt_uris = [\"https://r/x\"]\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Policy::load(&d).unwrap().is_some());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Policy::load(&d).unwrap_err().contains("writable"));
        std::fs::remove_dir_all(&d).unwrap();
        assert!(Policy::load(&d).unwrap().is_none());
    }
}
