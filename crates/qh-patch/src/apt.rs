//! Debian/Ubuntu (apt). Read-only, works unprivileged, no network, no lock:
//!
//! 1. `apt-get -s dist-upgrade`: the exact plan a full upgrade would execute now
//!    (`Inst`/`Remv` lines carry installed version, candidate and its archives), plus the
//!    "kept back" and "deferred due to phasing" lists.
//! 2. `apt-cache policy` (no args): archive → release fields (`o=Ubuntu,a=noble-security,…`).
//! 3. `apt-cache policy <pkgs>`: version tables for kept-back/phased packages and for
//!    upgrades whose candidate is not in a security pocket. A candidate from `-updates`
//!    can supersede a security version published in between: that upgrade *is* a security
//!    fix (unattended-upgrades applies the same rule).
//! 4. `/var/lib/dpkg/status`: source package (CVE aggregation key) and holds.
//!
//! Security = an archive whose name ends in `-security` (Ubuntu `noble-security`,
//! `noble-{infra,apps}-security` ESM, Debian `bookworm-security`). Distro archives that are
//! not security pockets → `false`; any other origin (PPA, Docker, Proxmox…) → `None`.

use crate::vercmp::deb_cmp;
use qh_protocol::patch::{Update, UpdateAction, UpdateState};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Release labels of the distributions whose archives follow the `-security` convention.
const DISTRO_LABELS: &[&str] = &[
    "Ubuntu",
    "UbuntuESM",
    "UbuntuESMApps",
    "Debian",
    "Debian-Security",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Origin {
    pub label: String,
    pub archive: String,
    pub text: String,
}

impl Origin {
    /// apt `RelStr()` element: `Label:Version/Archive`, `Version/Archive`, `Archive`, or a host.
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let archive = s.rsplit('/').next().unwrap_or(s).to_string();
        let head = s.rsplit_once('/').map(|(h, _)| h).unwrap_or("");
        let label = head
            .split_once(':')
            .map(|(l, _)| l)
            .unwrap_or("")
            .to_string();
        Self {
            label,
            archive,
            text: s.to_string(),
        }
    }
    fn is_security(&self) -> bool {
        self.archive.ends_with("-security")
    }
    fn is_distro(&self) -> bool {
        DISTRO_LABELS.contains(&self.label.as_str())
    }
}

/// Some(true) if any origin is a security pocket, Some(false) if all origins are distro
/// archives, None otherwise.
pub fn classify(origins: &[Origin]) -> Option<bool> {
    if origins.iter().any(Origin::is_security) {
        Some(true)
    } else if !origins.is_empty() && origins.iter().all(Origin::is_distro) {
        Some(false)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SimItem {
    pub action: UpdateAction,
    pub name: String,
    /// Name as apt prints it (`libssl3:i386` for foreign architectures): the policy key.
    pub query: String,
    pub arch: Option<String>,
    pub installed: Option<String>,
    pub available: Option<String>,
    pub origins: Vec<Origin>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Sim {
    pub items: Vec<SimItem>,
    pub kept_back: Vec<String>,
    pub phased: Vec<String>,
}

/// "libc6:i386" → ("libc6", Some("i386"))
fn split_arch(n: &str) -> (String, Option<String>) {
    match n.split_once(':') {
        Some((a, b)) => (a.to_string(), Some(b.to_string())),
        None => (n.to_string(), None),
    }
}

fn parse_inst(rest: &str) -> Option<SimItem> {
    // NAME [OLD] (NEW ORIGIN, ORIGIN [ARCH]) [broken-deps]
    let (query, mut rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let (name, name_arch) = split_arch(query);
    let mut installed = None;
    if let Some(r) = rest.strip_prefix('[') {
        let (old, r) = r.split_once(']')?;
        installed = Some(old.to_string());
        rest = r.trim_start();
    }
    let inner = rest.strip_prefix('(')?;
    // the parenthesis closes at the first ')' followed by end or " ["; labels have no ')'
    let close = inner.find(')')?;
    let inner = &inner[..close];
    let (ver, origins) = inner.split_once(' ').unwrap_or((inner, ""));
    let (origins, arch) = match origins.rsplit_once(" [") {
        Some((o, a)) => (o, a.strip_suffix(']').map(str::to_string)),
        None => (origins, None),
    };
    Some(SimItem {
        action: if installed.is_some() {
            UpdateAction::Upgrade
        } else {
            UpdateAction::Install
        },
        name,
        query: query.to_string(),
        arch: arch.or(name_arch),
        installed,
        available: Some(ver.to_string()),
        origins: origins
            .split(", ")
            .filter(|s| !s.trim().is_empty())
            .map(Origin::parse)
            .collect(),
    })
}

pub fn parse_sim(text: &str) -> Sim {
    let mut sim = Sim::default();
    let mut section: Option<&mut Vec<String>> = None;
    for line in text.lines() {
        if let Some(list) = section.as_mut()
            && line.starts_with("  ")
        {
            list.extend(line.split_whitespace().map(str::to_string));
            continue;
        }
        section = None;
        if line.starts_with("The following packages have been kept back") {
            section = Some(&mut sim.kept_back);
        } else if line.starts_with("The following upgrades have been deferred due to phasing") {
            section = Some(&mut sim.phased);
        } else if let Some(rest) = line.strip_prefix("Inst ") {
            if let Some(it) = parse_inst(rest) {
                sim.items.push(it);
            }
        } else if let Some(rest) = line.strip_prefix("Remv ") {
            let (query, rest) = rest.split_once(' ').unwrap_or((rest, ""));
            let (name, arch) = split_arch(query);
            let installed = rest
                .strip_prefix('[')
                .and_then(|r| r.split_once(']'))
                .map(|(v, _)| v.to_string());
            sim.items.push(SimItem {
                action: UpdateAction::Remove,
                name,
                query: query.to_string(),
                arch,
                installed,
                available: None,
                origins: Vec::new(),
            });
        }
    }
    sim
}

/// `apt-cache policy` without arguments: "URL SUITE/COMP ARCH Packages" → (label, archive, version)
pub fn parse_release_map(text: &str) -> HashMap<String, Origin> {
    let mut map = HashMap::new();
    let mut last: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rel) = t.strip_prefix("release ") {
            if let Some(key) = last.take() {
                let f: HashMap<&str, &str> =
                    rel.split(',').filter_map(|kv| kv.split_once('=')).collect();
                let (l, v, a) = (
                    f.get("l").copied().unwrap_or(""),
                    f.get("v").copied().unwrap_or(""),
                    f.get("a").copied().unwrap_or(""),
                );
                if !a.is_empty() && a != "now" {
                    let text = match (l.is_empty(), v.is_empty()) {
                        (false, false) => format!("{l}:{v}/{a}"),
                        (false, true) => format!("{l}:{a}"),
                        _ => a.to_string(),
                    };
                    map.insert(
                        key,
                        Origin {
                            label: l.to_string(),
                            archive: a.to_string(),
                            text,
                        },
                    );
                }
            }
        } else if line.starts_with(' ') && !line.starts_with("     ") {
            // " 500 http://… noble-security/main amd64 Packages"
            last = t.split_once(' ').map(|(_, rest)| rest.trim().to_string());
        } else {
            last = None;
        }
    }
    map
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Policy {
    pub installed: Option<String>,
    pub candidate: Option<String>,
    /// version → package-file keys (same format as the release map keys)
    pub versions: Vec<(String, Vec<String>)>,
}

pub fn parse_policy(text: &str) -> HashMap<String, Policy> {
    let mut out = HashMap::new();
    let mut cur: Option<(String, Policy)> = None;
    let none = |v: &str| (v != "(none)").then(|| v.to_string());
    for line in text.lines() {
        if !line.starts_with(' ') && line.ends_with(':') {
            if let Some((n, p)) = cur.take() {
                out.insert(n, p);
            }
            cur = Some((line.trim_end_matches(':').to_string(), Policy::default()));
            continue;
        }
        let Some((_, p)) = cur.as_mut() else { continue };
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Installed: ") {
            p.installed = none(v);
        } else if let Some(v) = t.strip_prefix("Candidate: ") {
            p.candidate = none(v);
        } else if line.starts_with("     ") && !line.starts_with("        ")
            || line.starts_with(" *** ")
        {
            // "     2.39-0ubuntu8.13 500" / " *** 2.39-0ubuntu8.12 100"
            let t = t.trim_start_matches("***").trim();
            if let Some(v) = t.split_whitespace().next() {
                p.versions.push((v.to_string(), Vec::new()));
            }
        } else if line.starts_with("        ") {
            // "        500 http://… noble-updates/main amd64 Packages"
            if let (Some(last), Some((_, key))) = (p.versions.last_mut(), t.split_once(' ')) {
                last.1.push(key.trim().to_string());
            }
        }
    }
    if let Some((n, p)) = cur {
        out.insert(n, p);
    }
    out
}

fn origins_of(files: &[String], rel: &HashMap<String, Origin>) -> Vec<Origin> {
    files.iter().filter_map(|f| rel.get(f).cloned()).collect()
}

/// A security version V with installed < V ≤ candidate exists (the candidate supersedes it).
pub fn superseded_security(p: &Policy, rel: &HashMap<String, Origin>) -> bool {
    let (Some(inst), Some(cand)) = (&p.installed, &p.candidate) else {
        return false;
    };
    p.versions.iter().any(|(v, files)| {
        deb_cmp(v, inst) == Ordering::Greater
            && deb_cmp(v, cand) != Ordering::Greater
            && origins_of(files, rel).iter().any(Origin::is_security)
    })
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct DpkgPkg {
    pub source: Option<String>,
    pub hold: bool,
}

/// (name, arch) → source package and hold flag, for installed packages.
pub fn parse_dpkg_status(text: &str) -> HashMap<(String, String), DpkgPkg> {
    let mut out = HashMap::new();
    for para in text.split("\n\n") {
        let (mut name, mut arch, mut src, mut status) = ("", "", None, "");
        for l in para.lines() {
            if let Some(v) = l.strip_prefix("Package: ") {
                name = v.trim();
            } else if let Some(v) = l.strip_prefix("Architecture: ") {
                arch = v.trim();
            } else if let Some(v) = l.strip_prefix("Source: ") {
                src = v.split_whitespace().next();
            } else if let Some(v) = l.strip_prefix("Status: ") {
                status = v.trim();
            }
        }
        if name.is_empty() || !status.ends_with(" installed") {
            continue;
        }
        out.insert(
            (name.to_string(), arch.to_string()),
            DpkgPkg {
                source: Some(src.unwrap_or(name).to_string()),
                hold: status.starts_with("hold "),
            },
        );
    }
    out
}

fn dpkg_lookup<'a>(
    db: &'a HashMap<(String, String), DpkgPkg>,
    name: &str,
    arch: Option<&str>,
) -> Option<&'a DpkgPkg> {
    if let Some(a) = arch
        && let Some(p) = db.get(&(name.to_string(), a.to_string()))
    {
        return Some(p);
    }
    db.iter().find(|((n, _), _)| n == name).map(|(_, p)| p)
}

/// `apt-config dump` → automatic upgrades configured?
pub fn auto_update(
    config_dump: &str,
    unattended_installed: bool,
) -> (Option<bool>, BTreeMap<String, String>) {
    let mut detail = BTreeMap::new();
    for line in config_dump.lines() {
        if let Some((k, v)) = line.split_once(' ')
            && k.starts_with("APT::Periodic::")
        {
            let v = v.trim().trim_end_matches(';').trim_matches('"');
            if matches!(
                k,
                "APT::Periodic::Enable"
                    | "APT::Periodic::Update-Package-Lists"
                    | "APT::Periodic::Unattended-Upgrade"
            ) {
                detail.insert(k.to_string(), v.to_string());
            }
        }
    }
    detail.insert(
        "unattended-upgrades".into(),
        if unattended_installed {
            "installed"
        } else {
            "absent"
        }
        .into(),
    );
    let on = |k: &str| detail.get(k).is_some_and(|v| !v.is_empty() && v != "0");
    let enabled = unattended_installed
        && detail.get("APT::Periodic::Enable").is_none_or(|v| v != "0")
        && on("APT::Periodic::Unattended-Upgrade");
    (Some(enabled), detail)
}

/// Build the update list. `rel` = release map, `pol` = per-package policy, `db` = dpkg status.
pub fn build_updates(
    sim: &Sim,
    rel: &HashMap<String, Origin>,
    pol: &HashMap<String, Policy>,
    db: &HashMap<(String, String), DpkgPkg>,
) -> Vec<Update> {
    let mut out = Vec::new();
    for it in &sim.items {
        let mut u = Update::new(&it.name, it.action);
        u.arch = it.arch.clone();
        u.installed = it.installed.clone();
        u.available = it.available.clone();
        u.origins = it.origins.iter().map(|o| o.text.clone()).collect();
        if it.action != UpdateAction::Remove {
            u.security = classify(&it.origins);
            if u.security == Some(true) {
                u.security_basis = Some("pocket".into());
            } else if let Some(p) = pol.get(&it.query).or_else(|| pol.get(&it.name))
                && superseded_security(p, rel)
            {
                u.security = Some(true);
                u.security_basis = Some("superseded".into());
            }
        }
        u.source_package =
            dpkg_lookup(db, &it.name, it.arch.as_deref()).and_then(|p| p.source.clone());
        out.push(u);
    }
    for (list, state) in [
        (&sim.kept_back, UpdateState::KeptBack),
        (&sim.phased, UpdateState::Phased),
    ] {
        for full in list {
            let (name, arch) = split_arch(full);
            let mut u = Update::new(&name, UpdateAction::Upgrade);
            u.arch = arch.clone();
            let dp = dpkg_lookup(db, &name, arch.as_deref());
            u.source_package = dp.and_then(|p| p.source.clone());
            u.state = if dp.is_some_and(|p| p.hold) {
                UpdateState::Held
            } else {
                state
            };
            if let Some(p) = pol.get(full.as_str()).or_else(|| pol.get(&name)) {
                u.installed = p.installed.clone();
                u.available = p.candidate.clone();
                let cand = p
                    .versions
                    .iter()
                    .find(|(v, _)| Some(v) == p.candidate.as_ref())
                    .map(|(_, f)| origins_of(f, rel))
                    .unwrap_or_default();
                u.origins = cand.iter().map(|o| o.text.clone()).collect();
                u.security = classify(&cand);
                if u.security == Some(true) {
                    u.security_basis = Some("pocket".into());
                } else if superseded_security(p, rel) {
                    u.security = Some(true);
                    u.security_basis = Some("superseded".into());
                }
            }
            out.push(u);
        }
    }
    out
}

/// Packages that need a per-package policy lookup.
pub fn policy_targets(sim: &Sim) -> Vec<String> {
    let mut set = BTreeSet::new();
    for it in &sim.items {
        if it.action == UpdateAction::Upgrade && classify(&it.origins) != Some(true) {
            set.insert(it.query.clone());
        }
    }
    set.extend(sim.kept_back.iter().cloned());
    set.extend(sim.phased.iter().cloned());
    set.into_iter().collect()
}

// ------------------------------------------------------------------ live collection

#[cfg(unix)]
pub mod live {
    use super::*;
    use crate::common::{Collected, mtime_rfc3339, run};
    use qh_plugin_sdk::Ctx;
    use std::path::Path;

    const APT_GET: &[&str] = &[
        "-s",
        "-o",
        "Debug::NoLocking=1",
        "-o",
        "APT::Get::Show-User-Simulation-Note=false",
        "dist-upgrade",
    ];

    pub fn available() -> bool {
        Path::new("/usr/bin/apt-get").is_file() && Path::new("/var/lib/dpkg/status").is_file()
    }

    pub fn collect(ctx: &Ctx, c: &mut Collected) -> Result<(), String> {
        c.manager = "apt".into();
        ctx.progress(10, "apt-get -s dist-upgrade");
        let sim_text = run("/usr/bin/apt-get", APT_GET)?;
        let sim = parse_sim(&sim_text);

        ctx.progress(40, "apt-cache policy");
        let rel = match run("/usr/bin/apt-cache", &["policy"]) {
            Ok(t) => parse_release_map(&t),
            Err(e) => {
                c.partial(ctx, format!("apt-cache policy: {e}"));
                HashMap::new()
            }
        };
        let targets = policy_targets(&sim);
        let pol = if targets.is_empty() {
            HashMap::new()
        } else {
            let mut args = vec!["policy"];
            args.extend(targets.iter().map(String::as_str));
            match run("/usr/bin/apt-cache", &args) {
                Ok(t) => parse_policy(&t),
                Err(e) => {
                    c.partial(ctx, format!("apt-cache policy <pkgs>: {e}"));
                    HashMap::new()
                }
            }
        };
        let db = std::fs::read_to_string("/var/lib/dpkg/status")
            .map(|t| parse_dpkg_status(&t))
            .unwrap_or_else(|e| {
                c.warn(ctx, format!("dpkg status: {e}"));
                HashMap::new()
            });
        c.updates = build_updates(&sim, &rel, &pol, &db);

        // metadata freshness: the newest of the update-notifier stamp and lists/partial.
        // (InRelease files keep the server's Last-Modified time, not the refresh time.)
        let cands = [
            (
                "update-success-stamp",
                "/var/lib/apt/periodic/update-success-stamp",
            ),
            ("lists-partial", "/var/lib/apt/lists/partial"),
        ];
        c.metadata_time = cands
            .iter()
            .filter_map(|(m, p)| mtime_rfc3339(Path::new(p)).map(|t| (t, m.to_string())))
            .max();

        let ua = db.keys().any(|(n, _)| n == "unattended-upgrades");
        match run("/usr/bin/apt-config", &["dump"]) {
            Ok(t) => {
                let (en, detail) = auto_update(&t, ua);
                c.auto.enabled = en;
                c.auto.mechanism = Some("unattended-upgrades".into());
                c.auto.detail = detail;
            }
            Err(e) => c.warn(ctx, format!("apt-config: {e}")),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured on Ubuntu 24.04 (sandbox), trimmed.
    const SIM: &str = "Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages have been kept back:
  fonts-crosextra-caladea
The following upgrades have been deferred due to phasing:
  libfoo1 libbar2:i386
The following packages will be upgraded:
  gpgv libc6-dev tar
3 upgraded, 1 newly installed, 1 to remove and 3 not upgraded.
Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [amd64])
Inst libc6-dev [2.39-0ubuntu8.12] (2.39-0ubuntu8.13 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []
Inst gpgv [2.4.4-2ubuntu17.6] (2.4.4-2ubuntu17.7 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-155-generic (6.8.0-155.155 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst docker-ce [5:24.0.7-1~ubuntu.22.04~jammy] (5:25.0.0-1~ubuntu.22.04~jammy Docker CE:jammy/jammy [amd64]) [containerd.io:amd64 ]
Inst libssl3:i386 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [i386])
Remv oldpkg:i386 [1.0-1]
Conf tar (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [amd64])
";

    const RELMAP: &str = "Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64
     origin security.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages
     release v=24.04,o=Ubuntu,a=noble,n=noble,l=Ubuntu,c=universe,b=amd64
     origin archive.ubuntu.com
 500 http://security.ubuntu.com/ubuntu noble-security/main i386 Packages
     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=i386
     origin security.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu noble-updates/main i386 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=i386
     origin archive.ubuntu.com
Pinned packages:
";

    const POLICY: &str = "gpgv:
  Installed: 2.4.4-2ubuntu17.6
  Candidate: 2.4.4-2ubuntu17.7
  Version table:
     2.4.4-2ubuntu17.7 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 2.4.4-2ubuntu17.6 100
        100 /var/lib/dpkg/status
libssl3:i386:
  Installed: 3.0.13-0ubuntu3.4
  Candidate: 3.0.13-0ubuntu3.5
  Version table:
     3.0.13-0ubuntu3.5 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main i386 Packages
     3.0.13-0ubuntu3.4.1 500
        500 http://security.ubuntu.com/ubuntu noble-security/main i386 Packages
 *** 3.0.13-0ubuntu3.4 100
        100 /var/lib/dpkg/status
fonts-crosextra-caladea:
  Installed: 20130214-2.1
  Candidate: 20200211-2
  Version table:
     20200211-2 500
        500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages
 *** 20130214-2.1 100
        100 /var/lib/dpkg/status
libfoo1:
  Installed: 1.0-1
  Candidate: 1.0-2
  Version table:
     1.0-2 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 1.0-1 100
        100 /var/lib/dpkg/status
";

    const DPKG: &str = "Package: tar
Status: install ok installed
Architecture: amd64
Version: 1.35+dfsg-3ubuntu0.4

Package: libc6-dev
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.39-0ubuntu8.12

Package: libssl3
Status: install ok installed
Architecture: i386
Source: openssl (3.0.13-0ubuntu3.4)
Version: 3.0.13-0ubuntu3.4

Package: fonts-crosextra-caladea
Status: hold ok installed
Architecture: all
Version: 20130214-2.1

Package: removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1
";

    #[test]
    fn sim_parse() {
        let s = parse_sim(SIM);
        assert_eq!(s.kept_back, vec!["fonts-crosextra-caladea"]);
        assert_eq!(s.phased, vec!["libfoo1", "libbar2:i386"]);
        assert_eq!(s.items.len(), 7);
        let tar = &s.items[0];
        assert_eq!(
            (
                tar.name.as_str(),
                tar.arch.as_deref(),
                tar.installed.as_deref(),
                tar.available.as_deref()
            ),
            (
                "tar",
                Some("amd64"),
                Some("1.35+dfsg-3ubuntu0.4"),
                Some("1.35+dfsg-3ubuntu0.5")
            )
        );
        assert_eq!(s.items[1].origins.len(), 2);
        assert_eq!(s.items[3].action, UpdateAction::Install);
        let d = &s.items[4];
        assert_eq!(d.origins[0].label, "Docker CE");
        assert_eq!(
            d.available.as_deref(),
            Some("5:25.0.0-1~ubuntu.22.04~jammy")
        );
        assert_eq!(
            (s.items[5].name.as_str(), s.items[5].arch.as_deref()),
            ("libssl3", Some("i386"))
        );
        assert_eq!(s.items[6].action, UpdateAction::Remove);
        assert_eq!(
            (s.items[6].name.as_str(), s.items[6].arch.as_deref()),
            ("oldpkg", Some("i386"))
        );
        assert_eq!(s.items[6].installed.as_deref(), Some("1.0-1"));
    }

    #[test]
    fn origins_and_classification() {
        let o = Origin::parse("Ubuntu:24.04/noble-security");
        assert_eq!(
            (o.label.as_str(), o.archive.as_str()),
            ("Ubuntu", "noble-security")
        );
        assert_eq!(
            classify(&[Origin::parse("UbuntuESMApps:24.04/noble-apps-security")]),
            Some(true)
        );
        assert_eq!(
            classify(&[Origin::parse("Debian-Security:12/stable-security")]),
            Some(true)
        );
        assert_eq!(
            classify(&[Origin::parse("Debian:12.8/stable")]),
            Some(false)
        );
        assert_eq!(classify(&[Origin::parse("Proxmox:bookworm/stable")]), None);
        assert_eq!(classify(&[Origin::parse("localhost")]), None);
        assert_eq!(classify(&[]), None);
    }

    #[test]
    fn full_build() {
        let sim = parse_sim(SIM);
        assert_eq!(
            policy_targets(&sim),
            vec![
                "docker-ce",
                "fonts-crosextra-caladea",
                "gpgv",
                "libbar2:i386",
                "libfoo1",
                "libssl3:i386"
            ]
        );
        let rel = parse_release_map(RELMAP);
        assert_eq!(rel.len(), 5);
        assert_eq!(
            rel["http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages"].text,
            "Ubuntu:24.04/noble-security"
        );
        let pol = parse_policy(POLICY);
        assert_eq!(pol["libssl3:i386"].versions.len(), 3);
        assert_eq!(pol["gpgv"].installed.as_deref(), Some("2.4.4-2ubuntu17.6"));
        let db = parse_dpkg_status(DPKG);
        assert_eq!(db.len(), 4, "config-files only packages are not installed");
        let u = build_updates(&sim, &rel, &pol, &db);
        let by = |n: &str| u.iter().find(|x| x.name == n).unwrap();
        assert_eq!(
            (by("tar").security, by("tar").security_basis.as_deref()),
            (Some(true), Some("pocket"))
        );
        assert_eq!(by("libc6-dev").source_package.as_deref(), Some("glibc"));
        assert_eq!(by("gpgv").security, Some(false));
        assert_eq!(by("docker-ce").security, None);
        // -updates candidate superseding a -security version → security fix
        let ssl = by("libssl3");
        assert_eq!(
            (ssl.security, ssl.security_basis.as_deref()),
            (Some(true), Some("superseded"))
        );
        assert_eq!(ssl.source_package.as_deref(), Some("openssl"));
        let f = by("fonts-crosextra-caladea");
        assert_eq!(f.state, UpdateState::Held, "dpkg hold wins over kept back");
        assert_eq!(
            (f.available.as_deref(), f.security),
            (Some("20200211-2"), Some(false))
        );
        let foo = by("libfoo1");
        assert_eq!(
            (foo.state, foo.security),
            (UpdateState::Phased, Some(false))
        );
        assert_eq!(by("libbar2").state, UpdateState::Phased);
        assert_eq!(
            by("libbar2").installed,
            None,
            "no policy data → versions unknown"
        );
        assert_eq!(by("oldpkg").security, None);
        assert_eq!(u.len(), 10);
    }

    #[test]
    fn auto_update_config() {
        let dump = "APT::Periodic \"\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert_eq!(auto_update(dump, true).0, Some(true));
        assert_eq!(auto_update(dump, false).0, Some(false));
        let off = "APT::Periodic::Enable \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert_eq!(auto_update(off, true).0, Some(false));
        let (_, d) = auto_update(dump, true);
        assert_eq!(d["APT::Periodic::Unattended-Upgrade"], "1");
    }
}
