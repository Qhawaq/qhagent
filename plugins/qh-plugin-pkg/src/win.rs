//! Windows backend of `pkg`: MSI and EXE installers from the internal repository (https URL or
//! UNC/local path) or, with `source: public`, from the vendor's URL.
//!
//! * The installer is identified by the SHA-256 in the signed job. It is copied/downloaded into
//!   `%ProgramData%\qhagent\pkg-cache` (ACL reset to SYSTEM + Administrators only), hashed when
//!   planning and hashed again right before it runs.
//! * Windows has no dependency resolver to simulate: the plan is the request itself plus the state
//!   found by the job's detection rule (MSI ProductCode, Uninstall entry, file version). The
//!   origin check applies to the installer location (`win_sources` in `pkg-policy.toml`).
//! * Silent runs: `msiexec /i <msi> /qn /norestart /l*v <log> PROP=value…`, EXE with the job's
//!   arguments. Removal: `msiexec /x {ProductCode}` when known, otherwise the entry's
//!   QuietUninstallString, otherwise its UninstallString + `installer.uninstall_args`.
//! * Exit codes: success codes (default 0), reboot codes (default 3010, 1641), 1618 (another
//!   installation running) → wait 30 s and retry within `busy_wait_secs`; 1605 on removal =
//!   already absent. The result is decided by detecting again, not by the exit code alone.
//! * Detection and download use the Windows API (`winapi.rs`), not PowerShell. If the state cannot
//!   be read the job stops before anything is downloaded or run.
//! * MSIX: in the contract, not supported in this version (rejected).
//!
//! Everything but the `live` module is pure and unit-tested on every OS.

use crate::params::Action;
use crate::policy::is_abs_win_path;
use qh_protocol::pkg::{InstallerKind, PackageSpec, WinDetect, WinInstaller};
use std::cmp::Ordering;

pub const DEFAULT_REBOOT_CODES: &[i32] = &[3010, 1641];
pub const BUSY: i32 = 1618;
pub const UNKNOWN_PRODUCT: i32 = 1605;

// ---------------------------------------------------------------- validation

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

fn guid_braced(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && s[1..37].chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Dotted numeric version (`24.09`, `8.7.1.0`): what Windows reports for DisplayVersion / file versions.
pub fn valid_win_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 43
        && s.split('.').count() <= 6
        && s.split('.')
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|c| c.is_ascii_digit()))
}

/// MSI property assignment `NAME=value`: public property names are upper case.
fn valid_msi_property(a: &str) -> bool {
    let Some((n, v)) = a.split_once('=') else {
        return false;
    };
    !n.is_empty()
        && n.len() <= 72
        && n.chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && n.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '.')
        && v.len() <= 1024
        && !v.contains('"')
        && !v.chars().any(char::is_control)
}

fn valid_path(p: &str) -> bool {
    is_abs_win_path(p)
        && printable(p, 260)
        && !p.contains('"')
        && !p.replace('/', "\\").split('\\').any(|seg| seg == "..")
}

fn check_installer(name: &str, i: &WinInstaller) -> Result<(), String> {
    match (&i.url, &i.path) {
        (Some(u), None) => {
            if !(u.starts_with("https://") && printable(u, 2048))
                || u.contains(char::is_whitespace)
                || u.contains(['"', '\''])
            {
                return Err(format!("{name}: installer.url must be an https:// URL"));
            }
        }
        (None, Some(p)) => {
            if !valid_path(p) {
                return Err(format!(
                    "{name}: installer.path must be an absolute path (C:\\… or \\\\server\\share\\…)"
                ));
            }
        }
        _ => {
            return Err(format!(
                "{name}: installer needs exactly one of url and path"
            ));
        }
    }
    if i.sha256.len() != 64 || !i.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{name}: installer.sha256 must be 64 hex digits"));
    }
    if i.kind == InstallerKind::Msix {
        return Err(format!("{name}: MSIX packages are not supported yet"));
    }
    if i.args.len() > 32 || i.uninstall_args.len() > 32 {
        return Err(format!("{name}: at most 32 args / uninstall_args"));
    }
    for a in i.args.iter().chain(&i.uninstall_args) {
        if !printable(a, 1024) {
            return Err(format!("{name}: invalid argument {a:?}"));
        }
    }
    if i.kind == InstallerKind::Msi {
        if let Some(a) = i.args.iter().find(|a| !valid_msi_property(a)) {
            return Err(format!(
                "{name}: MSI args must be public properties NAME=value (no quotes): {a:?}"
            ));
        }
        if !i.uninstall_args.is_empty() {
            return Err(format!(
                "{name}: uninstall_args are for EXE installers (MSI removal uses the ProductCode)"
            ));
        }
    }
    if i.success_codes.len() > 16 || i.reboot_codes.len() > 16 {
        return Err(format!("{name}: at most 16 success_codes / reboot_codes"));
    }
    if i.success_codes
        .iter()
        .chain(&i.reboot_codes)
        .any(|c| *c == BUSY)
    {
        return Err(format!(
            "{name}: 1618 (another installation running) is never a success"
        ));
    }
    Ok(())
}

fn check_detect(name: &str, d: &WinDetect) -> Result<(), String> {
    let ver = |v: &Option<String>| match v {
        Some(v) if !valid_win_version(v) => Err(format!(
            "{name}: detect.version must be a dotted numeric version: {v:?}"
        )),
        _ => Ok(()),
    };
    match d {
        WinDetect::MsiProductCode { code } if !guid_braced(code) => Err(format!(
            "{name}: detect.code must be a braced GUID {{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}}"
        )),
        WinDetect::MsiProductCode { .. } => Ok(()),
        WinDetect::Uninstall {
            display_name,
            version,
        } => {
            if !printable(display_name, 256) {
                return Err(format!(
                    "{name}: detect.display_name: 1..256 printable characters"
                ));
            }
            ver(version)
        }
        WinDetect::File { path, version } => {
            if !valid_path(path) {
                return Err(format!("{name}: detect.path must be an absolute path"));
            }
            ver(version)
        }
    }
}

/// Windows rules for one package of the job (on top of the OS-neutral checks in params.rs).
pub fn validate(s: &PackageSpec, action: Action) -> Result<(), String> {
    let n = &s.name;
    if s.arch.is_some() {
        return Err(format!("{n}: arch is not used on Windows"));
    }
    if let Some(v) = &s.version
        && !valid_win_version(v)
    {
        return Err(format!(
            "{n}: version must be a dotted numeric version on Windows: {v:?}"
        ));
    }
    let d = s
        .detect
        .as_ref()
        .ok_or_else(|| format!("{n}: detect is required on Windows"))?;
    check_detect(n, d)?;
    match (action, &s.installer) {
        (Action::Install, None) => return Err(format!("{n}: installer is required to install")),
        (_, Some(i)) => check_installer(n, i)?,
        _ => {}
    }
    if action == Action::Remove && matches!(d, WinDetect::File { .. }) {
        return Err(format!(
            "{n}: removal needs a detect rule that finds the uninstaller (msi-product-code or uninstall)"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- versions

/// Compare dotted numeric versions (`8.7` = `8.7.0.0` < `8.10`). Non-numeric parts compare as text.
pub fn ver_cmp(a: &str, b: &str) -> Ordering {
    let pa: Vec<&str> = a.trim().split('.').collect();
    let pb: Vec<&str> = b.trim().split('.').collect();
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (
            pa.get(i).copied().unwrap_or("0"),
            pb.get(i).copied().unwrap_or("0"),
        );
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// The version a package must reach: the job's version, else the detection rule's minimum.
pub fn threshold(s: &PackageSpec) -> Option<&str> {
    s.version.as_deref().or(match &s.detect {
        Some(WinDetect::Uninstall { version, .. }) | Some(WinDetect::File { version, .. }) => {
            version.as_deref()
        }
        _ => None,
    })
}

/// Version string reported for a package found without a version.
pub const PRESENT: &str = "present";

/// Installed and at least at the threshold.
pub fn satisfied(s: &PackageSpec, found: Option<&String>) -> bool {
    match (found, threshold(s)) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(v), Some(_)) if v == PRESENT => false,
        (Some(v), Some(t)) => ver_cmp(v, t) != Ordering::Less,
    }
}

// ---------------------------------------------------------------- detection

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Detected {
    pub found: bool,
    pub version: Option<String>,
    pub product_code: Option<String>,
    pub uninstall: Option<String>,
    pub quiet_uninstall: Option<String>,
}

/// One Uninstall entry of the registry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    pub key: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub uninstall: Option<String>,
    pub quiet_uninstall: Option<String>,
    pub msi: bool,
    /// Not shown to users (`SystemComponent`): a part of another product.
    pub hidden: bool,
    /// The entry exists but could not be read, and why.
    pub unreadable: Option<String>,
}

fn is_guid(s: &str) -> bool {
    s.len() == 38
        && s.starts_with('{')
        && s.ends_with('}')
        && s[1..37].bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

/// Apply a detection rule. An error means "could not look", never "not installed".
pub fn detect(
    rule: &WinDetect,
    entries: &[Entry],
    file_version: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<Detected, String> {
    let (e, code) = match rule {
        WinDetect::File { path, .. } => {
            let version = file_version(path)?;
            return Ok(Detected {
                found: version.is_some(),
                version: version.filter(|v| v != PRESENT),
                ..Default::default()
            });
        }
        WinDetect::MsiProductCode { code } => {
            let e = entries.iter().find(|e| e.key.eq_ignore_ascii_case(code));
            if let Some(why) = e.and_then(|e| e.unreadable.as_ref()) {
                return Err(format!("registry entry {code}: {why}"));
            }
            (e, e.map(|_| code.clone()))
        }
        WinDetect::Uninstall { display_name, .. } => {
            let want = display_name.trim().to_lowercase();
            // several entries with the same name: one that users see before the hidden parts of a
            // bundle (same name, other version scheme), then the newest, then the first (64-bit)
            let e = entries
                .iter()
                .filter(|e| e.name.as_ref().is_some_and(|n| n.to_lowercase() == want))
                .reduce(|a, b| {
                    let v = |e: &Entry| e.version.clone().unwrap_or_default();
                    let o = a.hidden.cmp(&b.hidden).then_with(|| ver_cmp(&v(b), &v(a)));
                    if o == Ordering::Greater { b } else { a }
                });
            (e, e.filter(|e| e.msi && is_guid(&e.key)).map(|e| e.key.clone()))
        }
    };
    Ok(e.map_or_else(Detected::default, |e| Detected {
        found: true,
        version: e.version.clone(),
        product_code: code,
        uninstall: e.uninstall.clone(),
        quiet_uninstall: e.quiet_uninstall.clone(),
    }))
}

// ---------------------------------------------------------------- commands

/// Split an UninstallString into executable and arguments: `"C:\P F\u.exe" /x` or
/// `C:\P F\u.exe /x` (unquoted path with spaces: up to the first `.exe`).
pub fn split_command(cmd: &str) -> Option<(String, String)> {
    let c = cmd.trim();
    if let Some(r) = c.strip_prefix('"') {
        let (exe, rest) = r.split_once('"')?;
        return Some((exe.to_string(), rest.trim().to_string()));
    }
    let i = c.to_ascii_lowercase().find(".exe")? + 4;
    Some((c[..i].to_string(), c[i..].trim().to_string()))
}

/// Command line after `msiexec.exe` (built as one raw string: msiexec parses it itself and wants
/// `PROP="value with spaces"`, which normal argument quoting would turn into `"PROP=value…"`).
pub fn msiexec_install_line(msi: &str, log: &str, props: &[String]) -> String {
    let mut l = format!("/i \"{msi}\" /qn /norestart /l*v \"{log}\"");
    for p in props {
        let (n, v) = p.split_once('=').unwrap_or((p, ""));
        if v.contains(' ') {
            l.push_str(&format!(" {n}=\"{v}\""));
        } else {
            l.push_str(&format!(" {n}={v}"));
        }
    }
    l
}

/// `ignore_dependents`: property read by the packages that count who uses them (WiX). Without it they
/// answer 0 and stay installed.
pub fn msiexec_remove_line(code: &str, log: &str, ignore_dependents: bool) -> String {
    let i = if ignore_dependents { " IGNOREDEPENDENCIES=ALL" } else { "" };
    format!("/x {code}{i} /qn /norestart /l*v \"{log}\"")
}

#[derive(Debug, Clone, PartialEq)]
pub enum Exit {
    Ok,
    OkReboot,
    /// 1618: retry later.
    Busy,
    /// 1605 on removal: the product is not installed.
    Absent,
    Failed(String),
}

fn msi_meaning(code: i32) -> &'static str {
    match code {
        1601 => "Windows Installer service could not be accessed",
        1602 => "cancelled",
        1603 => "fatal error during installation",
        1605 => "product not installed",
        1608 | 1609 => "invalid configuration",
        1612 => "installation source not available",
        1619 => "package could not be opened",
        1620 => "invalid package",
        1624 => "error applying transforms",
        1625 => "prohibited by system policy",
        1633 => "platform not supported by this package",
        1638 => "another version of this product is already installed",
        1639 => "invalid command line",
        1642 => "upgrade cannot be installed (no matching product)",
        1643 => "patch prohibited by system policy",
        1644 => "customizations prohibited by system policy",
        _ => "",
    }
}

pub fn classify(code: i32, inst: Option<&WinInstaller>, msi: bool, remove: bool) -> Exit {
    let success: &[i32] = match inst {
        Some(i) if !i.success_codes.is_empty() => &i.success_codes,
        _ => &[0],
    };
    let reboot: &[i32] = match inst {
        Some(i) if !i.reboot_codes.is_empty() => &i.reboot_codes,
        _ => DEFAULT_REBOOT_CODES,
    };
    if success.contains(&code) {
        Exit::Ok
    } else if reboot.contains(&code) {
        Exit::OkReboot
    } else if code == BUSY {
        Exit::Busy
    } else if remove && msi && code == UNKNOWN_PRODUCT {
        Exit::Absent
    } else {
        let m = if msi { msi_meaning(code) } else { "" };
        Exit::Failed(if m.is_empty() {
            format!("exit code {code}")
        } else {
            format!("exit code {code} ({m})")
        })
    }
}

/// MSI verbose logs are UTF-16LE (with BOM) on current Windows, ANSI on older ones.
pub fn decode_log(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let u: Vec<u16> = b[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

/// The useful part of an MSI log: the lines before the first failing action ("Return value 3"),
/// else the last lines.
pub fn msi_log_excerpt(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let end = lines
        .iter()
        .position(|l| l.contains("Return value 3."))
        .map(|i| i + 1)
        .unwrap_or(lines.len());
    lines[end.saturating_sub(12)..end]
        .iter()
        .map(|l| l.chars().take(300).collect())
        .collect()
}

pub fn ext(kind: InstallerKind) -> &'static str {
    match kind {
        InstallerKind::Msi => "msi",
        InstallerKind::Exe => "exe",
        InstallerKind::Msix => "msix",
    }
}

pub fn sha256_file(p: &std::path::Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

// ---------------------------------------------------------------- live backend

#[cfg(windows)]
pub mod live {
    use super::*;
    use crate::params::Request;
    use crate::plan::{Facts, Kind, State};
    use crate::policy::Policy;
    use crate::run::{Backend, SimError};
    use crate::winapi;
    use qh_protocol::pkg::{Op, PlanEntry, Reason, Rule};
    use std::collections::HashMap;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn sys32(exe: &str) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{root}\System32\{exe}")
    }

    pub struct Windows {
        specs: HashMap<String, PackageSpec>,
        detected: HashMap<String, Detected>,
        staged: HashMap<String, PathBuf>,
        cache: PathBuf,
        busy_wait_secs: u64,
        reboot: bool,
    }

    impl Windows {
        pub fn new(req: &Request) -> Self {
            let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
            Self {
                specs: req
                    .packages
                    .iter()
                    .map(|s| (s.name.clone(), s.clone()))
                    .collect(),
                detected: HashMap::new(),
                staged: HashMap::new(),
                cache: PathBuf::from(pd).join("qhagent").join("pkg-cache"),
                busy_wait_secs: req.busy_wait_secs,
                reboot: false,
            }
        }

        /// Cache directory readable and writable by SYSTEM and Administrators only (well-known SIDs:
        /// names are localized). A user able to write there could swap the installer after the hash.
        fn lock_cache(&self) -> Result<(), String> {
            std::fs::create_dir_all(&self.cache)
                .map_err(|e| format!("{}: {e}", self.cache.display()))?;
            let out = std::process::Command::new(sys32("icacls.exe"))
                .arg(&self.cache)
                .args([
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:(OI)(CI)F",
                    "*S-1-5-32-544:(OI)(CI)F",
                    "/q",
                ])
                .output()
                .map_err(|e| format!("icacls: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "icacls on {} failed: {}",
                    self.cache.display(),
                    String::from_utf8_lossy(&out.stdout).trim()
                ));
            }
            Ok(())
        }

        fn stage(&mut self, s: &PackageSpec) -> Result<PathBuf, SimError> {
            let fail = |rule: Rule, m: String| SimError {
                not_found: vec![],
                message: m,
                rule: Some(rule),
            };
            let i = s
                .installer
                .as_ref()
                .ok_or_else(|| fail(Rule::Unresolvable, format!("{}: no installer", s.name)))?;
            self.lock_cache().map_err(|e| fail(Rule::Unresolvable, e))?;
            let want = i.sha256.to_ascii_lowercase();
            let dst = self.cache.join(format!("{want}.{}", ext(i.kind)));
            let _ = std::fs::remove_file(&dst);
            match (&i.url, &i.path) {
                (Some(u), _) => {
                    winapi::download(u, &dst).map_err(|e| {
                        let _ = std::fs::remove_file(&dst);
                        fail(
                            Rule::NotFound,
                            format!("{}: download of {u} failed: {e}", s.name),
                        )
                    })?;
                }
                (_, Some(p)) => {
                    std::fs::copy(p, &dst).map_err(|e| {
                        fail(
                            Rule::NotFound,
                            format!("{}: copy of {p} failed: {e}", s.name),
                        )
                    })?;
                }
                _ => {
                    return Err(fail(
                        Rule::Unresolvable,
                        format!("{}: no installer location", s.name),
                    ));
                }
            }
            let got = sha256_file(&dst)
                .map_err(|e| fail(Rule::Integrity, winapi::file_error(&dst, &e)))?;
            if got != want {
                let _ = std::fs::remove_file(&dst);
                return Err(fail(
                    Rule::Integrity,
                    format!(
                        "{}: SHA-256 mismatch: job says {want}, file is {got}",
                        s.name
                    ),
                ));
            }
            Ok(dst)
        }

        fn run_raw(&self, exe: &str, line: &str) -> Result<i32, String> {
            let st = std::process::Command::new(exe)
                .raw_arg(line)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|e| format!("{exe}: {e}"))?;
            Ok(st.code().unwrap_or(-1))
        }

        /// Run, retrying on 1618 within busy_wait_secs.
        fn run_retry(&self, exe: &str, line: &str, log: &mut String) -> Result<i32, String> {
            let t = Instant::now();
            loop {
                let code = self.run_raw(exe, line)?;
                if code != BUSY || t.elapsed().as_secs() >= self.busy_wait_secs {
                    return Ok(code);
                }
                log.push_str("  1618: another installation is running, retrying in 30 s\n");
                std::thread::sleep(Duration::from_secs(30));
            }
        }

        fn one(&mut self, req: &Request, s: &PackageSpec, log: &mut String) -> bool {
            let ts = chrono::Utc::now().format("%Y%m%d%H%M%S");
            let msilog = self
                .cache
                .join(format!("{}-{ts}.log", s.name))
                .to_string_lossy()
                .to_string();
            let msiexec = sys32("msiexec.exe");
            let inst = s.installer.as_ref();
            let (exe, line, msi) = match req.action {
                Action::Install => {
                    let Some(path) = self.staged.get(&s.name).cloned() else {
                        log.push_str(&format!("{}: installer not staged\n", s.name));
                        return false;
                    };
                    // the file was verified when planning: verify again right before running it
                    let want = inst
                        .map(|i| i.sha256.to_ascii_lowercase())
                        .unwrap_or_default();
                    match sha256_file(&path) {
                        Ok(h) if h == want => {}
                        Ok(h) => {
                            log.push_str(&format!(
                                "{}: installer changed after verification (SHA-256 {h}): not run\n",
                                s.name
                            ));
                            return false;
                        }
                        Err(e) => {
                            log.push_str(&format!(
                                "{}: installer not run: {}\n",
                                s.name,
                                winapi::file_error(&path, &e)
                            ));
                            return false;
                        }
                    }
                    let p = path.to_string_lossy().to_string();
                    match inst.map(|i| i.kind) {
                        Some(InstallerKind::Msi) => (
                            msiexec.clone(),
                            msiexec_install_line(
                                &p,
                                &msilog,
                                &inst.map(|i| i.args.clone()).unwrap_or_default(),
                            ),
                            true,
                        ),
                        _ => (p, inst.map(|i| i.args.join(" ")).unwrap_or_default(), false),
                    }
                }
                Action::Remove => {
                    let d = self.detected.get(&s.name).cloned().unwrap_or_default();
                    if let Some(code) = &d.product_code {
                        (msiexec.clone(), msiexec_remove_line(code, &msilog, req.ignore_dependents), true)
                    } else if let Some(args) =
                        inst.map(|i| &i.uninstall_args).filter(|a| !a.is_empty())
                    {
                        match d.uninstall.as_deref().and_then(split_command) {
                            Some((exe, _)) => (exe, args.join(" "), false),
                            None => {
                                log.push_str(&format!(
                                    "{}: no UninstallString for uninstall_args\n",
                                    s.name
                                ));
                                return false;
                            }
                        }
                    } else if let Some((exe, rest)) =
                        d.quiet_uninstall.as_deref().and_then(split_command)
                    {
                        (exe, rest, false)
                    } else {
                        log.push_str(&format!(
                            "{}: no silent uninstall known (give installer.uninstall_args)\n",
                            s.name
                        ));
                        return false;
                    }
                }
            };
            log.push_str(&format!("{}: {} {}\n", s.name, exe, line));
            let code = match self.run_retry(&exe, &line, log) {
                Ok(c) => c,
                Err(e) => {
                    log.push_str(&format!("  {e}\n"));
                    return false;
                }
            };
            let res = classify(code, inst, msi, req.action == Action::Remove);
            log.push_str(&format!("  exit {code}: {res:?}\n"));
            if msi
                && matches!(res, Exit::Failed(_))
                && let Ok(b) = std::fs::read(&msilog)
            {
                for l in msi_log_excerpt(&decode_log(&b)) {
                    log.push_str(&format!("  | {l}\n"));
                }
            }
            match res {
                Exit::Ok | Exit::Absent => true,
                Exit::OkReboot => {
                    self.reboot = true;
                    true
                }
                Exit::Busy | Exit::Failed(_) => false,
            }
        }
    }

    impl Drop for Windows {
        fn drop(&mut self) {
            for p in self.staged.values() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    impl Backend for Windows {
        fn manager(&self) -> String {
            "windows".into()
        }
        fn kind(&self) -> Kind {
            Kind::Win
        }
        fn satisfied(&self, s: &PackageSpec, inst: Option<&String>, _upgrade: bool) -> bool {
            super::satisfied(s, inst)
        }
        fn entry_ok(&self, e: &PlanEntry, now: Option<&String>) -> bool {
            if e.op.removes() {
                return now.is_none();
            }
            self.specs
                .get(&e.name)
                .is_some_and(|s| super::satisfied(s, now))
        }
        fn busy(&self) -> bool {
            winapi::msi_busy()
        }
        fn enable_public(&mut self, _policy: &Policy) -> Result<(), String> {
            Ok(()) // the installer location comes from the job; the policy decides if it is allowed
        }
        fn refresh(&mut self) -> Result<String, String> {
            Ok(String::new())
        }
        fn state(&mut self, names: &[String]) -> Result<State, String> {
            let mut st = State::new();
            let entries = winapi::uninstall_entries()?;
            for s in self.specs.values().filter(|s| names.contains(&s.name)) {
                let Some(rule) = &s.detect else { continue };
                let d = detect(rule, &entries, &winapi::file_version)
                    .map_err(|e| format!("{}: {e}", s.name))?;
                if d.found {
                    st.insert(
                        (s.name.clone(), String::new()),
                        d.version.clone().unwrap_or_else(|| PRESENT.into()),
                    );
                }
                self.detected.insert(s.name.clone(), d);
            }
            Ok(st)
        }
        fn simulate(
            &mut self,
            req: &Request,
            t: &[PackageSpec],
            _autoremove: bool,
            allowed: &[String],
            before: &State,
        ) -> Result<Vec<PlanEntry>, SimError> {
            let mut plan = Vec::new();
            for s in t {
                let from = crate::plan::installed(before, &s.name, None).cloned();
                match req.action {
                    Action::Install => {
                        // never fetch from a location the policy does not allow: the plan entry
                        // carries the origin and the policy check rejects it
                        let origin = s
                            .installer
                            .as_ref()
                            .and_then(|i| i.url.clone().or_else(|| i.path.clone()));
                        if origin
                            .as_deref()
                            .is_some_and(|o| crate::policy::win_source_allowed(o, allowed))
                        {
                            let path = self.stage(s)?;
                            self.staged.insert(s.name.clone(), path);
                        }
                        let to = threshold(s).map(String::from);
                        let op = match (&from, &to) {
                            (None, _) => Op::Install,
                            (Some(f), Some(t)) if f != PRESENT => match ver_cmp(t, f) {
                                Ordering::Greater => Op::Upgrade,
                                Ordering::Less => Op::Downgrade,
                                Ordering::Equal => Op::Reinstall,
                            },
                            _ => Op::Reinstall,
                        };
                        let i = s.installer.as_ref();
                        plan.push(PlanEntry {
                            name: s.name.clone(),
                            arch: None,
                            from,
                            to,
                            op,
                            reason: Reason::Dependency,
                            origin: i.and_then(|i| i.url.clone().or_else(|| i.path.clone())),
                        });
                    }
                    Action::Remove => {
                        let d = self.detected.get(&s.name).cloned().unwrap_or_default();
                        let can = d.product_code.is_some()
                            || d.quiet_uninstall.is_some()
                            || (s
                                .installer
                                .as_ref()
                                .is_some_and(|i| !i.uninstall_args.is_empty())
                                && d.uninstall.is_some());
                        if !can {
                            return Err(SimError {
                                not_found: vec![],
                                message: format!(
                                    "{}: no silent uninstall known: not an MSI, no QuietUninstallString, no installer.uninstall_args",
                                    s.name
                                ),
                                rule: Some(Rule::Unresolvable),
                            });
                        }
                        if let Some(code) = d.product_code.as_ref().filter(|_| !req.ignore_dependents) {
                            let err = |message| SimError {
                                not_found: vec![],
                                message,
                                rule: Some(Rule::Unresolvable),
                            };
                            let users = winapi::dependents(code).map_err(err)?;
                            if !users.is_empty() {
                                return Err(err(format!(
                                    "{}: used by {}: remove it from there, or set ignore_dependents if that software is gone",
                                    s.name,
                                    users.join(", ")
                                )));
                            }
                        }
                        plan.push(PlanEntry {
                            name: s.name.clone(),
                            arch: None,
                            from,
                            to: None,
                            op: Op::Remove,
                            reason: Reason::Dependency,
                            origin: None,
                        });
                    }
                }
            }
            Ok(plan)
        }
        fn facts(&mut self, _plan: &[PlanEntry]) -> Facts {
            Facts::default()
        }
        fn execute(&mut self, req: &Request, t: &[PackageSpec]) -> (bool, String) {
            let mut log = String::new();
            let mut all = true;
            for s in t {
                all &= self.one(req, s, &mut log);
            }
            (all, log)
        }
        fn reboot_required(&self) -> bool {
            self.reboot
        }
        fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String> {
            let out = std::process::Command::new(sys32("shutdown.exe"))
                .args([
                    "/r",
                    "/t",
                    &delay_secs.to_string(),
                    "/d",
                    "p:0:0",
                    "/c",
                    &format!("qhagent: {reason}"),
                ])
                .output()
                .map_err(|e| format!("shutdown: {e}"))?;
            if !out.status.success() {
                return Err(format!("shutdown exit {}", out.status));
            }
            Ok(
                (chrono::Utc::now() + chrono::Duration::seconds(delay_secs as i64))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn spec(v: serde_json::Value) -> PackageSpec {
        serde_json::from_value(v).unwrap()
    }
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn validation() {
        let ok = spec(json!({"name": "7zip", "version": "24.09",
            "installer": {"url": "https://repo.lan/win/7z2409-x64.msi", "sha256": SHA, "kind": "msi", "args": ["INSTALLDIR=C:\\Program Files\\7-Zip"]},
            "detect": {"type": "msi-product-code", "code": "{23170F69-40C1-2702-2409-000001000000}"}}));
        assert!(validate(&ok, Action::Install).is_ok());
        let unc = spec(
            json!({"name": "npp", "installer": {"path": "\\\\fs01\\software\\npp.exe", "sha256": SHA, "kind": "exe", "args": ["/S"], "uninstall_args": ["/S"]},
            "detect": {"type": "uninstall", "display_name": "Notepad++ (64-bit x64)", "version": "8.7"}}),
        );
        assert!(validate(&unc, Action::Install).is_ok() && validate(&unc, Action::Remove).is_ok());
        let bad = |v: serde_json::Value, a| validate(&spec(v), a).unwrap_err();
        assert!(bad(json!({"name": "x", "installer": {"url": "https://r/x.msi", "sha256": SHA, "kind": "msi"}}), Action::Install).contains("detect is required"));
        let d =
            json!({"type": "msi-product-code", "code": "{23170F69-40C1-2702-2409-000001000000}"});
        for (inst, why) in [
            (
                json!({"url": "http://r/x.msi", "sha256": SHA, "kind": "msi"}),
                "https",
            ),
            (
                json!({"url": "https://r/x.msi", "path": "C:\\x.msi", "sha256": SHA, "kind": "msi"}),
                "exactly one",
            ),
            (
                json!({"path": "relative\\x.msi", "sha256": SHA, "kind": "msi"}),
                "absolute",
            ),
            (
                json!({"path": "\\\\fs\\s\\..\\x.msi", "sha256": SHA, "kind": "msi"}),
                "absolute",
            ),
            (
                json!({"url": "https://r/x.msi", "sha256": "abc", "kind": "msi"}),
                "64 hex",
            ),
            (
                json!({"url": "https://r/x.msix", "sha256": SHA, "kind": "msix"}),
                "MSIX",
            ),
            (
                json!({"url": "https://r/x.msi", "sha256": SHA, "kind": "msi", "args": ["/quiet"]}),
                "public properties",
            ),
            (
                json!({"url": "https://r/x.msi", "sha256": SHA, "kind": "msi", "args": ["A=\"x\""]}),
                "public properties",
            ),
            (
                json!({"url": "https://r/x.msi", "sha256": SHA, "kind": "msi", "uninstall_args": ["/S"]}),
                "EXE",
            ),
            (
                json!({"url": "https://r/x.exe", "sha256": SHA, "kind": "exe", "success_codes": [0, 1618]}),
                "1618",
            ),
            (
                json!({"url": "https://r/x.exe", "sha256": SHA, "kind": "exe", "args": ["/S\n"]}),
                "invalid argument",
            ),
        ] {
            let e = bad(
                json!({"name": "x", "installer": inst, "detect": d}),
                Action::Install,
            );
            assert!(e.contains(why), "{e} / {why}");
        }
        assert!(bad(json!({"name": "x", "detect": {"type": "msi-product-code", "code": "23170F69"}, "installer": {"url": "https://r/x.msi", "sha256": SHA, "kind": "msi"}}), Action::Install).contains("GUID"));
        assert!(
            bad(
                json!({"name": "x", "detect": {"type": "file", "path": "C:\\x.exe"}}),
                Action::Remove
            )
            .contains("removal")
        );
        assert!(
            bad(
                json!({"name": "x", "arch": "x64", "detect": d}),
                Action::Remove
            )
            .contains("arch")
        );
        assert!(
            bad(
                json!({"name": "x", "version": "1.0-beta", "detect": d}),
                Action::Remove
            )
            .contains("dotted")
        );
        assert!(validate(&spec(json!({"name": "x", "detect": d})), Action::Remove).is_ok());
    }

    #[test]
    fn versions_and_satisfied() {
        assert_eq!(ver_cmp("8.7", "8.7.0.0"), Ordering::Equal);
        assert_eq!(ver_cmp("8.10", "8.7"), Ordering::Greater);
        assert_eq!(ver_cmp("24.09", "24.08.1"), Ordering::Greater);
        let s = spec(
            json!({"name": "x", "detect": {"type": "uninstall", "display_name": "X", "version": "8.7"}}),
        );
        assert!(satisfied(&s, Some(&"8.7.1".into())));
        assert!(!satisfied(&s, Some(&"8.6.9".into())));
        assert!(!satisfied(&s, Some(&PRESENT.into())));
        assert!(!satisfied(&s, None));
        let s = spec(
            json!({"name": "x", "version": "9.0", "detect": {"type": "uninstall", "display_name": "X", "version": "8.7"}}),
        );
        assert!(
            !satisfied(&s, Some(&"8.7.1".into())),
            "the job's version wins over the rule minimum"
        );
        let s = spec(
            json!({"name": "x", "detect": {"type": "msi-product-code", "code": "{23170F69-40C1-2702-2409-000001000000}"}}),
        );
        assert!(satisfied(&s, Some(&PRESENT.into())));
    }

    #[test]
    fn detection() {
        let code = "{23170F69-40C1-2702-2409-000001000000}";
        let e = |key: &str, name: &str, version: &str, msi| Entry {
            key: key.into(),
            name: Some(name.into()),
            version: Some(version.into()),
            uninstall: Some("u.exe".into()),
            msi,
            ..Default::default()
        };
        let list = [
            e("app", "My App", "9.0", false),
            e("app2", "my app", "10.0", false),
            e(&code.to_lowercase(), "7-Zip 24.09 (x64 edition)", "24.09.00.0", true),
            Entry { key: "{LOCKED}".into(), unreadable: Some("denied".into()), ..Default::default() },
        ];
        let rule = |v: Value| serde_json::from_value::<WinDetect>(v).unwrap();
        let none = |_: &str| Ok(None);
        let d = detect(&rule(json!({"type": "msi-product-code", "code": code})), &list, &none).unwrap();
        assert_eq!((d.version.as_deref(), d.product_code.as_deref()), (Some("24.09.00.0"), Some(code)));
        // by name: any case, the newest entry; the product code only for MSI
        let by_name = |n: &str| detect(&rule(json!({"type": "uninstall", "display_name": n})), &list, &none).unwrap();
        assert_eq!((by_name("MY APP").version.as_deref(), by_name("MY APP").product_code), (Some("10.0"), None));
        assert!(by_name("7-zip 24.09 (x64 edition)").product_code.is_some());
        assert!(!by_name("My").found);
        // .NET Core 2.1: the bundle and its hidden MSI have the same name, the MSI a higher version
        let mut two = vec![
            Entry { hidden: true, ..e("{0AF1B4C5-0000-0000-0000-000000000000}", "Runtime", "16.120.30411", true) },
            e("{bundle}", "Runtime", "2.1.30.30411", false),
        ];
        for _ in 0..2 {
            let d = detect(&rule(json!({"type": "uninstall", "display_name": "Runtime"})), &two, &none).unwrap();
            assert_eq!((d.version.as_deref(), d.product_code), (Some("2.1.30.30411"), None));
            two.reverse();
        }
        // could not look is not "not installed"
        assert!(detect(&rule(json!({"type": "msi-product-code", "code": "{LOCKED}"})), &list, &none).unwrap_err().contains("denied"));
        let file = rule(json!({"type": "file", "path": "C:\\a.exe"}));
        assert!(detect(&file, &[], &|_| Err("denied".into())).is_err());
        assert!(!detect(&file, &[], &none).unwrap().found);
        assert_eq!(detect(&file, &[], &|_| Ok(Some("26.6.0.0".into()))).unwrap().version.as_deref(), Some("26.6.0.0"));
        let plain = detect(&file, &[], &|_| Ok(Some(PRESENT.into()))).unwrap();
        assert!(plain.found && plain.version.is_none());
        // 7-Zip: "26.06" in the job, 26.6.0.0 in the file
        assert_eq!(ver_cmp("26.6.0.0", "26.06"), Ordering::Equal);
    }

    #[test]
    fn commands_and_codes() {
        assert_eq!(
            split_command("\"C:\\Program Files\\Notepad++\\uninstall.exe\""),
            Some((
                "C:\\Program Files\\Notepad++\\uninstall.exe".into(),
                "".into()
            ))
        );
        assert_eq!(
            split_command("C:\\Program Files\\App\\unins000.exe /SILENT"),
            Some((
                "C:\\Program Files\\App\\unins000.exe".into(),
                "/SILENT".into()
            ))
        );
        assert_eq!(split_command("garbage"), None);
        let l = msiexec_install_line(
            "C:\\ProgramData\\qhagent\\pkg-cache\\a.msi",
            "C:\\l.log",
            &[
                "INSTALLDIR=C:\\Program Files\\7-Zip".into(),
                "ALLUSERS=1".into(),
            ],
        );
        assert_eq!(
            l,
            "/i \"C:\\ProgramData\\qhagent\\pkg-cache\\a.msi\" /qn /norestart /l*v \"C:\\l.log\" INSTALLDIR=\"C:\\Program Files\\7-Zip\" ALLUSERS=1"
        );
        assert_eq!(
            msiexec_remove_line("{A}", "C:\\l.log", false),
            "/x {A} /qn /norestart /l*v \"C:\\l.log\""
        );
        assert_eq!(classify(0, None, true, false), Exit::Ok);
        assert_eq!(classify(3010, None, true, false), Exit::OkReboot);
        assert_eq!(classify(1618, None, true, false), Exit::Busy);
        assert_eq!(classify(1605, None, true, true), Exit::Absent);
        assert_eq!(
            classify(1605, None, true, false),
            Exit::Failed("exit code 1605 (product not installed)".into())
        );
        assert_eq!(
            classify(1603, None, true, false),
            Exit::Failed("exit code 1603 (fatal error during installation)".into())
        );
        let i: WinInstaller = serde_json::from_value(json!({"url": "https://r/x.exe", "sha256": SHA, "kind": "exe", "success_codes": [0, 1], "reboot_codes": [194]})).unwrap();
        assert_eq!(classify(1, Some(&i), false, false), Exit::Ok);
        assert_eq!(classify(194, Some(&i), false, false), Exit::OkReboot);
        assert_eq!(
            classify(3010, Some(&i), false, false),
            Exit::Failed("exit code 3010".into())
        );
    }

    #[test]
    fn msi_log() {
        let text = "=== Verbose logging started ===\r\nAction start 10:00:00: InstallInitialize.\r\nCustomAction X returned actual error code 1603\r\nAction ended 10:00:01: InstallFinalize. Return value 3.\r\nMSI (s) more\r\n";
        let mut b = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        let d = decode_log(&b);
        assert!(d.contains("Return value 3."));
        let ex = msi_log_excerpt(&d);
        assert_eq!(
            ex.last().unwrap(),
            "Action ended 10:00:01: InstallFinalize. Return value 3."
        );
        assert_eq!(ex.len(), 4);
        assert_eq!(msi_log_excerpt("a\nb\n").len(), 2);
    }

    #[test]
    fn hashing() {
        let p = std::env::temp_dir().join(format!("qhpkg-sha-{}", std::process::id()));
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(&p).unwrap();
    }
}
