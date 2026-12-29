//! Diagnosis of the update stack: what stops this host from updating, and which repair level
//! addresses it (see `qh_protocol::patch::Fault`). Read-only: used by `patch-os diagnose`
//! (unprivileged) and by `patch-os-apply` before and after every repair level.
//!
//! Levels: 1 soft (finish interrupted work, fix dependencies, refresh metadata, re-enable
//! services), 2 reset caches (apt lists, rpmdb rebuild, Windows Update datastore/catroot2),
//! 3 deep (reinstall broken packages, remove duplicates; Windows component store via DISM/SFC),
//! 4 in-place reinstall from verified media (Windows). 0 = not for the agent: network, disk,
//! antivirus, another package manager running.

use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::patch::{DIAG_SCHEMA, Diagnosis, Fault, Finding};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct DiagParams {
    pub stale_after_hours: u64,
    /// Windows: run a live search against the update service (bounded by `search_timeout_secs`).
    pub online: bool,
    pub search_timeout_secs: u64,
}

impl Default for DiagParams {
    fn default() -> Self {
        Self {
            stale_after_hours: 48,
            online: true,
            search_timeout_secs: 600,
        }
    }
}

pub fn parse_params(v: &Value) -> Result<DiagParams, PluginError> {
    let mut p = DiagParams::default();
    let obj = match v {
        Value::Null => return Ok(p),
        Value::Object(o) => o,
        _ => return Err(PluginError::invalid_params("params must be an object")),
    };
    for (k, val) in obj {
        match k.as_str() {
            "stale_after_hours" => {
                p.stale_after_hours =
                    val.as_u64()
                        .filter(|h| (1..=8760).contains(h))
                        .ok_or_else(|| {
                            PluginError::invalid_params("stale_after_hours: integer 1..8760")
                        })?
            }
            "online" => {
                p.online = val
                    .as_bool()
                    .ok_or_else(|| PluginError::invalid_params("online: boolean"))?
            }
            "search_timeout_secs" => {
                p.search_timeout_secs = val
                    .as_u64()
                    .filter(|s| (30..=3600).contains(s))
                    .ok_or_else(|| {
                        PluginError::invalid_params("search_timeout_secs: integer 30..3600")
                    })?
            }
            other => {
                return Err(PluginError::invalid_params(format!(
                    "unknown parameter '{other}'"
                )));
            }
        }
    }
    Ok(p)
}

pub fn finding(fault: Fault, level: u8, evidence: impl Into<String>) -> Finding {
    Finding {
        fault,
        level,
        evidence: evidence.into(),
        code: None,
        hint: None,
    }
}

trait FindingExt {
    fn code(self, c: impl Into<String>) -> Self;
    fn hint(self, h: impl Into<String>) -> Self;
}
impl FindingExt for Finding {
    fn code(mut self, c: impl Into<String>) -> Self {
        self.code = Some(c.into());
        self
    }
    fn hint(mut self, h: impl Into<String>) -> Self {
        self.hint = Some(h.into());
        self
    }
}

/// What a collector found.
#[derive(Debug, Default)]
pub struct Found {
    pub manager: String,
    pub findings: Vec<Finding>,
    pub checks: BTreeMap<String, String>,
    /// Checks that could not run.
    pub unverified: Vec<String>,
    pub warnings: Vec<String>,
}

impl Found {
    pub fn add(&mut self, f: Finding) {
        if !self
            .findings
            .iter()
            .any(|x| x.fault == f.fault && x.evidence == f.evidence)
        {
            self.findings.push(f);
        }
    }
    pub fn check(&mut self, k: &str, v: impl Into<String>) {
        self.checks.insert(k.to_string(), v.into());
    }
}

// ------------------------------------------------------------------ Windows Update error codes

/// HRESULT → (fault, level). Sources: Microsoft Learn "Windows Update common errors and
/// mitigation" and "Fix Windows Update corruptions and installation failures".
pub fn classify_hresult(hr: u32) -> (Fault, u8, &'static str) {
    match hr {
        // network / proxy / TLS: nothing to reset on the host
        0x8007_2EE2 | 0x8007_2EE7 | 0x8007_2EFD | 0x8007_2EFE | 0x8007_2F78 | 0x8024_4022
        | 0x8024_402C | 0x80D0_2002 | 0x8020_0053 | 0x8024_4018 => (
            Fault::Network,
            0,
            "update source unreachable: check firewall/proxy rules towards Windows Update or WSUS",
        ),
        0x8024_401B => (
            Fault::Network,
            0,
            "proxy authentication required (HTTP 407): WinHTTP proxy must not need user auth",
        ),
        0x8007_2F8F => (
            Fault::Network,
            0,
            "TLS negotiation failed: check TLS 1.2 and the system clock",
        ),
        // service disabled
        0x8007_0422 => (
            Fault::ServiceDisabled,
            1,
            "a Windows Update service is disabled",
        ),
        // datastore / download cache / catroot2
        0x8024_2006 | 0x8024_8007 | 0x8007_000D | 0x8024_6008 | 0x8024_200D | 0x8007_0002
        | 0x8007_0003 | 0x8024_000E | 0x8024_6007 => (
            Fault::Cache,
            2,
            "Windows Update cache or datastore damaged: reset components",
        ),
        // component store
        0x800F_081F | 0x800F_0831 | 0x8007_0570 | 0x8007_3701 | 0x8007_371B | 0x800F_0825
        | 0x800F_0982 | 0x800F_0922 | 0x800F_0988 | 0x800F_0900 | 0x8007_3712 | 0x800F_0915 => (
            Fault::ComponentStore,
            3,
            "component store corruption: DISM RestoreHealth + SFC",
        ),
        // reboot pending
        0x8024_2014 | 0x8007_0BC9 | 0x8024_0030 => (
            Fault::PendingReboot,
            0,
            "restart the device to finish pending servicing",
        ),
        // servicing timeout
        0x800F_0821 | 0x800F_0920 => (
            Fault::Resources,
            0,
            "servicing timeout: device overloaded or too slow (VM: add CPU/RAM)",
        ),
        // outside the update stack
        0x8007_0005 | 0x8007_0020 | 0x8024_0022 => (
            Fault::External,
            0,
            "blocked from outside (antivirus, permissions, sharing violation): see CBS.log",
        ),
        0x8007_0070 | 0x8007_0027 => (Fault::DiskSpace, 0, "not enough disk space"),
        // unknown: resetting the components is the documented, low-risk first step
        _ => (Fault::Unknown, 2, "unrecognised Windows Update error"),
    }
}

pub fn parse_hresult(s: &str) -> Option<u32> {
    let t = s.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    u32::from_str_radix(t, 16).ok()
}

pub fn hresult_finding(hr: u32, evidence: impl Into<String>) -> Finding {
    let (fault, level, hint) = classify_hresult(hr);
    finding(fault, level, evidence)
        .code(format!("0x{hr:08X}"))
        .hint(hint)
}

// ------------------------------------------------------------------ Linux parsers (pure)

/// `df -Pk <paths>` → (mount point, available bytes), unique by mount point.
pub fn parse_df(text: &str) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for l in text.lines().skip(1) {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() < 6 {
            continue;
        }
        let Ok(avail) = t[3].parse::<u64>() else {
            continue;
        };
        let mount = t[5..].join(" ");
        if !out.iter().any(|(m, _)| *m == mount) {
            out.push((mount, avail * 1024));
        }
    }
    out
}

/// `dpkg --audit` → packages in a broken state (half-installed, unpacked, triggers pending…).
pub fn parse_dpkg_audit(text: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in text.lines() {
        if l.starts_with(' ')
            && let Some(name) = l.split_whitespace().next()
            && !v.iter().any(|x| x == name)
        {
            v.push(name.to_string());
        }
    }
    v
}

/// apt error text → fault and level.
pub fn classify_apt_error(text: &str) -> (Fault, u8) {
    let t = text.to_lowercase();
    if t.contains("dpkg was interrupted") {
        (Fault::Interrupted, 1)
    } else if t.contains("could not get lock") || t.contains("is another process using it") {
        (Fault::Busy, 0)
    } else if t.contains("unmet dependencies")
        || t.contains("broken packages")
        || t.contains("--fix-broken")
    {
        (Fault::BrokenDeps, 1)
    } else if t.contains("package lists")
        || t.contains("could not be parsed")
        || t.contains("problem with mergelist")
        || t.contains("/var/lib/apt/lists")
        || t.contains("encountered a section with no package")
    {
        (Fault::Metadata, 2)
    } else if t.contains("no space left") {
        (Fault::DiskSpace, 0)
    } else {
        (Fault::Unknown, 1)
    }
}

/// `dnf check` → (duplicates, other problems).
pub fn parse_dnf_check(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut dup, mut other) = (Vec::new(), Vec::new());
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if l.contains("is a duplicate with") {
            dup.push(l.to_string());
        } else if l.contains("missing requires")
            || l.contains("has installed conflict")
            || l.contains("obsoleted by")
        {
            other.push(l.to_string());
        }
    }
    (dup, other)
}

pub fn is_rpmdb_error(text: &str) -> bool {
    let t = text.to_lowercase();
    [
        "rpmdb",
        "db_runrecovery",
        "berkeley",
        "cannot open packages",
        "bdb",
        "error: db",
        "sqlite",
    ]
    .iter()
    .any(|k| t.contains(k))
}

/// Lock files the package managers hold (fcntl) while they work. Being *busy* means one of
/// them is locked right now: process names are not enough (Ubuntu keeps an idle
/// `unattended-upgrade-shutdown` daemon running all the time).
pub const LOCKS: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
    "/var/lib/rpm/.rpm.lock",
    "/usr/lib/sysimage/rpm/.rpm.lock",
];

/// `/proc/locks` → (pid, major, minor, inode) of every lock *held* (blocked waiters skipped).
/// Line: `1: POSIX  ADVISORY  WRITE 1234 fe:00:11059 0 EOF` (major/minor hex, inode decimal).
pub fn parse_proc_locks(text: &str) -> Vec<(i64, u64, u64, u64)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() < 6 || t[1] == "->" {
            continue;
        }
        let Ok(pid) = t[4].parse::<i64>() else {
            continue;
        };
        let f: Vec<&str> = t[5].split(':').collect();
        if f.len() != 3 {
            continue;
        }
        if let (Ok(ma), Ok(mi), Ok(ino)) = (
            u64::from_str_radix(f[0], 16),
            u64::from_str_radix(f[1], 16),
            f[2].parse::<u64>(),
        ) {
            out.push((pid, ma, mi, ino));
        }
    }
    out
}

/// Linux `dev_t` → (major, minor), glibc encoding.
pub fn dev_split(dev: u64) -> (u64, u64) {
    (
        ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff),
        (dev & 0xff) | ((dev >> 12) & !0xff),
    )
}

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

// ------------------------------------------------------------------ live collection

#[cfg(unix)]
pub mod linux {
    use super::*;
    use crate::common::{mtime_rfc3339, run, run_codes};
    use std::path::Path;

    /// Processes holding a package-manager lock right now: (pid, command, lock file).
    pub fn busy() -> Vec<(i64, String, String)> {
        use std::os::unix::fs::MetadataExt;
        let held = parse_proc_locks(&std::fs::read_to_string("/proc/locks").unwrap_or_default());
        let mut out: Vec<(i64, String, String)> = Vec::new();
        for path in LOCKS {
            let Ok(m) = std::fs::metadata(path) else {
                continue;
            };
            let (ma, mi) = dev_split(m.dev());
            for (pid, ..) in held
                .iter()
                .filter(|(_, a, b, i)| (*a, *b, *i) == (ma, mi, m.ino()))
            {
                if out.iter().any(|(p, ..)| p == pid) {
                    continue;
                }
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|c| c.trim().to_string())
                    .unwrap_or_else(|_| "?".into());
                out.push((*pid, comm, path.to_string()));
            }
        }
        out
    }

    fn disk(f: &mut Found, apt: bool) {
        let paths: Vec<&str> = ["/", "/var", "/boot"]
            .into_iter()
            .filter(|p| Path::new(p).exists())
            .collect();
        let mut args = vec!["-Pk"];
        args.extend(&paths);
        match run("/bin/df", &args).or_else(|_| run("/usr/bin/df", &args)) {
            Ok(t) => {
                for (m, avail) in parse_df(&t) {
                    f.check(&format!("free:{m}"), avail.to_string());
                    if m == "/boot" && avail < 100 * MIB {
                        // old kernels fill /boot: apt autoremove is the standard fix
                        let lvl = if apt { 2 } else { 0 };
                        f.add(finding(Fault::DiskSpace, lvl, format!("/boot has {} MiB free", avail / MIB))
                            .hint("remove old kernels (apt: autoremove --purge; dnf: lower installonly_limit)"));
                    } else if m != "/boot" && avail < GIB {
                        f.add(
                            finding(
                                Fault::DiskSpace,
                                0,
                                format!("{m} has {} MiB free", avail / MIB),
                            )
                            .hint("free disk space: package downloads and unpacking need room"),
                        );
                    }
                }
            }
            Err(e) => f.warnings.push(format!("df: {e}")),
        }
    }

    fn metadata_age(f: &mut Found, p: &DiagParams, paths: &[&str]) -> Option<i64> {
        let newest = paths
            .iter()
            .filter_map(|p| mtime_rfc3339(Path::new(p)))
            .max()?;
        let dt = chrono::DateTime::parse_from_rfc3339(&newest).ok()?;
        let age = (chrono::Utc::now() - dt.with_timezone(&chrono::Utc)).num_seconds();
        f.check("metadata-refreshed", newest);
        if age > (p.stale_after_hours * 3600) as i64 {
            f.add(
                finding(
                    Fault::MetadataStale,
                    1,
                    format!("package metadata {} h old", age / 3600),
                )
                .hint("the periodic refresh (apt-daily / dnf-makecache timer) is not running"),
            );
        }
        Some(age)
    }

    pub fn apt(f: &mut Found, p: &DiagParams) {
        f.manager = "apt".into();
        let journal = std::fs::read_dir("/var/lib/dpkg/updates")
            .map(|d| {
                d.flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .bytes()
                            .all(|c| c.is_ascii_digit())
                    })
                    .count()
            })
            .unwrap_or(0);
        f.check("dpkg-journal-entries", journal.to_string());
        if journal > 0 {
            f.add(
                finding(
                    Fault::Interrupted,
                    1,
                    format!("dpkg journal not empty ({journal} entries in /var/lib/dpkg/updates)"),
                )
                .hint("dpkg --configure -a"),
            );
        }
        match run("/usr/bin/dpkg", &["--audit"]) {
            Ok(t) => {
                let pk = parse_dpkg_audit(&t);
                f.check("dpkg-audit", pk.join(" "));
                if !pk.is_empty() {
                    f.add(
                        finding(
                            Fault::Interrupted,
                            1,
                            format!("dpkg --audit: {}", pk.join(", ")),
                        )
                        .hint("dpkg --configure -a; if it keeps failing, reinstall these packages"),
                    );
                }
            }
            Err(e) => {
                let (fault, lvl) = classify_apt_error(&e);
                f.add(finding(fault, lvl, e));
            }
        }
        match run_codes(
            "/usr/bin/apt-get",
            &["-s", "-o", "Debug::NoLocking=1", "check"],
            &[0],
        ) {
            Ok(_) => {
                f.check("apt-get-check", "ok");
            }
            Err(e) => {
                let (fault, lvl) = classify_apt_error(&e);
                f.check("apt-get-check", "failed");
                f.add(finding(fault, lvl, e).code("apt-get check"));
            }
        }
        metadata_age(
            f,
            p,
            &[
                "/var/lib/apt/periodic/update-success-stamp",
                "/var/lib/apt/lists/partial",
            ],
        );
        disk(f, true);
    }

    pub fn dnf(f: &mut Found, p: &DiagParams) {
        f.manager = "dnf".into();
        match run_codes("/usr/bin/rpm", &["-q", "rpm"], &[0]) {
            Ok(_) => f.check("rpmdb", "ok"),
            Err(e) => {
                f.check("rpmdb", "error");
                let lvl = if is_rpmdb_error(&e) { 2 } else { 1 };
                f.add(
                    finding(
                        if lvl == 2 {
                            Fault::RpmDb
                        } else {
                            Fault::Unknown
                        },
                        lvl,
                        e,
                    )
                    .hint("rpm --rebuilddb"),
                );
            }
        }
        match run_codes("/usr/bin/dnf", &["-C", "-q", "check"], &[0, 1]) {
            Ok((_, out)) => {
                let (dup, other) = parse_dnf_check(&out);
                f.check(
                    "dnf-check",
                    format!("{} duplicates, {} other problems", dup.len(), other.len()),
                );
                if !dup.is_empty() {
                    f.add(
                        finding(Fault::BrokenDeps, 3, dup.join("; "))
                            .hint("dnf remove --duplicates"),
                    );
                }
                if !other.is_empty() {
                    f.add(
                        finding(Fault::BrokenDeps, 0, other.join("; "))
                            .hint("dependency problems need a human: dnf check / dnf distro-sync"),
                    );
                }
            }
            Err(e) => {
                if is_rpmdb_error(&e) {
                    f.add(finding(Fault::RpmDb, 2, e).hint("rpm --rebuilddb"));
                } else {
                    f.warnings.push(format!("dnf check: {e}"));
                }
            }
        }
        let repomd: Vec<String> = ["/var/cache/dnf", "/var/cache/libdnf5"]
            .iter()
            .flat_map(|b| std::fs::read_dir(b).into_iter().flatten().flatten())
            .map(|e| {
                e.path()
                    .join("repodata/repomd.xml")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let refs: Vec<&str> = repomd.iter().map(String::as_str).collect();
        if metadata_age(f, p, &refs).is_none() {
            f.add(
                finding(
                    Fault::Metadata,
                    1,
                    "no repository metadata in the dnf cache",
                )
                .hint("dnf makecache"),
            );
        }
        disk(f, false);
    }

    pub fn collect(f: &mut Found, p: &DiagParams) -> Result<(), String> {
        let b = busy();
        f.check(
            "busy",
            b.iter()
                .map(|(p, c, l)| format!("{c}[{p}] holds {l}"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        if !b.is_empty() {
            f.add(finding(Fault::Busy, 0, format!("package manager running: {}", f.checks["busy"]))
                .hint("wait for it to finish (unattended-upgrades, apt-daily, dnf-automatic); never kill it mid-transaction"));
        }
        if crate::apt::live::available() {
            apt(f, p);
        } else if crate::dnf::live::available() {
            dnf(f, p);
        } else {
            return Err("no supported package manager found (apt-get + dpkg, or dnf + rpm)".into());
        }
        let k = crate::kernel::check(Path::new("/"));
        f.check("reboot-reasons", k.reasons.join(","));
        Ok(())
    }
}

pub fn diagnose(ctx: &Ctx, p: &DiagParams) -> Result<Diagnosis, PluginError> {
    let started = std::time::Instant::now();
    let mut f = Found::default();
    #[cfg(unix)]
    linux::collect(&mut f, p).map_err(PluginError::failed)?;
    #[cfg(windows)]
    {
        ctx.progress(
            10,
            "Windows Update: services, history, component store, search test",
        );
        let out =
            crate::wincollect::run_script(&crate::windiag::script(p.online, p.search_timeout_secs))
                .map_err(PluginError::failed)?;
        crate::windiag::classify(&out, &mut f).map_err(PluginError::failed)?;
    }
    #[cfg(not(any(unix, windows)))]
    return Err(PluginError::unsupported_os());
    let host = crate::hostname();
    let mut d = Diagnosis {
        schema: DIAG_SCHEMA.into(),
        bom_ref: format!("host:{host}"),
        hostname: host,
        agent_id: ctx.agent_id.clone(),
        os: std::env::consts::OS.into(),
        manager: f.manager,
        timestamp: crate::now(),
        findings: f.findings,
        checks: f.checks,
        unverified: f.unverified,
        warnings: f.warnings,
        collection_ms: started.elapsed().as_millis() as u64,
        ..Default::default()
    };
    d.conclude();
    for w in &d.warnings {
        ctx.warn(w);
    }
    ctx.info(format!(
        "diagnosis: healthy={}{} recommended_level={} findings={}",
        d.healthy,
        if d.unverified.is_empty() { String::new() } else { format!(" (not verified: {})", d.unverified.join(", ")) },
        d.recommended_level,
        d.findings
            .iter()
            .map(|x| format!("{:?}@{}", x.fault, x.level))
            .collect::<Vec<_>>()
            .join(",")
    ));
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hresults() {
        assert_eq!(classify_hresult(0x800F081F).0, Fault::ComponentStore);
        assert_eq!(classify_hresult(0x800F081F).1, 3);
        assert_eq!(classify_hresult(0x80242006).1, 2);
        assert_eq!(
            classify_hresult(0x80070422),
            (
                Fault::ServiceDisabled,
                1,
                "a Windows Update service is disabled"
            )
        );
        assert_eq!(classify_hresult(0x8024401B).0, Fault::Network);
        assert_eq!(classify_hresult(0x80070020).0, Fault::External);
        assert_eq!(
            classify_hresult(0x12345678).1,
            2,
            "unknown → reset components"
        );
        assert_eq!(parse_hresult("0x800f081f"), Some(0x800F081F));
        assert_eq!(parse_hresult("800F0922"), Some(0x800F0922));
        let f = hresult_finding(0x80070570, "KB5099999 failed");
        assert_eq!((f.code.as_deref(), f.level), (Some("0x80070570"), 3));
    }

    #[test]
    fn linux_parsers() {
        let df = "Filesystem     1024-blocks     Used Available Capacity Mounted on\n/dev/sda2         98831908 41234567  52528824      44% /\n/dev/sda2         98831908 41234567  52528824      44% /\n/dev/sda1           999320   934520     65112      94% /boot\n";
        assert_eq!(
            parse_df(df),
            vec![
                ("/".into(), 52528824 * 1024),
                ("/boot".into(), 65112 * 1024)
            ]
        );
        let audit = "The following packages are only half configured, probably due to problems\nconfiguring them the first time.  The configuration should be retried using\ndpkg --configure <package> or the configure menu option in dselect:\n hello                example package based on GNU hello\n libfoo1:amd64        foo\n";
        assert_eq!(parse_dpkg_audit(audit), vec!["hello", "libfoo1:amd64"]);
        assert_eq!(parse_dpkg_audit(""), Vec::<String>::new());
        assert_eq!(
            classify_apt_error(
                "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
            ),
            (Fault::Interrupted, 1)
        );
        assert_eq!(
            classify_apt_error(
                "E: Unmet dependencies. Try 'apt --fix-broken install' with no packages"
            ),
            (Fault::BrokenDeps, 1)
        );
        assert_eq!(
            classify_apt_error(
                "E: The package lists or status file could not be parsed or opened."
            ),
            (Fault::Metadata, 2)
        );
        assert_eq!(
            classify_apt_error("E: Could not get lock /var/lib/dpkg/lock-frontend"),
            (Fault::Busy, 0)
        );
        let chk = "openssl-1:3.0.7-27.el9.x86_64 is a duplicate with openssl-1:3.0.7-28.el9.x86_64\nfoo-1-1.x86_64 has missing requires of libbar.so.2()(64bit)\n";
        let (d, o) = parse_dnf_check(chk);
        assert_eq!((d.len(), o.len()), (1, 1));
        assert!(is_rpmdb_error(
            "error: rpmdb: BDB0113 Thread/process 1234 failed: BDB1507 Thread died in Berkeley DB library"
        ));
        assert!(!is_rpmdb_error("package rpm is not installed"));
    }

    #[test]
    fn proc_locks() {
        let t = "1: POSIX  ADVISORY  WRITE 4321 fe:00:11059 0 EOF\n1: -> POSIX  ADVISORY  WRITE 999 fe:00:11059 0 EOF\n2: FLOCK  ADVISORY  WRITE 372 103:02:1236996 0 EOF\n3: OFDLCK ADVISORY  READ  -1 00:2d:77 0 EOF\n";
        assert_eq!(
            parse_proc_locks(t),
            vec![
                (4321, 0xfe, 0, 11059),
                (372, 0x103, 2, 1236996),
                (-1, 0, 0x2d, 77)
            ]
        );
        assert_eq!(dev_split(65024), (0xfe, 0));
        assert_eq!(dev_split(0x10302), (0x103, 2));
    }

    #[test]
    fn params() {
        assert_eq!(parse_params(&Value::Null).unwrap(), DiagParams::default());
        assert!(parse_params(&serde_json::json!({"search_timeout_secs": 5})).is_err());
        assert!(parse_params(&serde_json::json!({"x": 1})).is_err());
    }
}
