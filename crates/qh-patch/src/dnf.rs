//! RHEL-like / Fedora (dnf 4 and dnf5). Read-only, unprivileged, no network:
//! every dnf call uses `-C` (cache only: a regular user reads the *system* cache).
//!
//! 1. `dnf repoquery --upgrades --latest-limit 1`: newest available version per name.arch.
//! 2. `rpm -qa`: installed versions and SOURCERPM (CVE aggregation key).
//! 3. `dnf updateinfo list --updates` and `… --with-cve`: advisories (RHSA/ALSA/RLSA/FEDORA)
//!    with type, severity and CVEs for every package that has a newer version. An update is a
//!    security update if *any* advisory between installed and available is `Sec.` — the
//!    newest version supersedes the older advisories, like the apt "superseded" rule.
//! 4. `dnf needs-restarting -r` (dnf-plugins-core) + running vs installed kernel.
//!
//! Packages without any advisory → `security = None` (third-party repos without updateinfo).
//! Packages excluded by versionlock do not appear (not reported as held).

use crate::vercmp::deb_cmp;
use qh_protocol::patch::{Update, UpdateAction};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

const ARCHES: &[&str] = &[
    "x86_64", "noarch", "i686", "i386", "aarch64", "ppc64le", "s390x", "armv7hl", "riscv64",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Nevra {
    pub name: String,
    pub epoch: Option<String>,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl Nevra {
    /// `name-[epoch:]version-release.arch`
    pub fn parse(s: &str) -> Option<Self> {
        let (rest, arch) = s.rsplit_once('.')?;
        if !ARCHES.contains(&arch) {
            return None;
        }
        let (rest, release) = rest.rsplit_once('-')?;
        let (name, ev) = rest.rsplit_once('-')?;
        let (epoch, version) = match ev.split_once(':') {
            Some((e, v)) => (Some(e.to_string()), v.to_string()),
            None => (None, ev.to_string()),
        };
        (!name.is_empty() && !version.is_empty()).then(|| Self {
            name: name.to_string(),
            epoch,
            version,
            release: release.to_string(),
            arch: arch.to_string(),
        })
    }
}

/// "[epoch:]version-release", epoch omitted when 0/absent (rpm convention).
pub fn evr(epoch: &str, version: &str, release: &str) -> String {
    match epoch {
        "" | "0" | "(none)" => format!("{version}-{release}"),
        e => format!("{e}:{version}-{release}"),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub name: String,
    pub arch: String,
    pub evr: String,
    pub repo: String,
}

/// repoquery `%{name}|%{epoch}|%{version}|%{release}|%{arch}|%{repoid}` lines.
pub fn parse_repoquery(text: &str) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_end_matches("\\n");
        let f: Vec<&str> = line.split('|').collect();
        if f.len() != 6 || f[0].is_empty() {
            continue;
        }
        let c = Candidate {
            name: f[0].into(),
            arch: f[4].into(),
            evr: evr(f[1], f[2], f[3]),
            repo: f[5].into(),
        };
        // --latest-limit 1 already; keep the newest if a repo still yields two lines
        match out
            .iter_mut()
            .find(|x| x.name == c.name && x.arch == c.arch)
        {
            Some(x) if deb_cmp(&c.evr, &x.evr) == Ordering::Greater => *x = c,
            Some(_) => {}
            None => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct Installed {
    pub evr: String,
    pub source: Option<String>,
}

/// "openssl-3.0.7-27.el9.src.rpm" → "openssl"
pub fn srpm_name(s: &str) -> Option<String> {
    let s = s
        .strip_suffix(".src.rpm")
        .or_else(|| s.strip_suffix(".nosrc.rpm"))?;
    let (rest, _rel) = s.rsplit_once('-')?;
    let (name, _ver) = rest.rsplit_once('-')?;
    Some(name.to_string())
}

/// rpm -qa `%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}`; highest per name.arch.
pub fn parse_rpm(text: &str) -> HashMap<(String, String), Installed> {
    let mut out: HashMap<(String, String), Installed> = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.trim().split('|').collect();
        if f.len() != 6 || f[0] == "gpg-pubkey" {
            continue;
        }
        let i = Installed {
            evr: evr(f[1], f[2], f[3]),
            source: srpm_name(f[5]),
        };
        let k = (f[0].to_string(), f[4].to_string());
        match out.get(&k) {
            Some(x) if deb_cmp(&x.evr, &i.evr) != Ordering::Less => {}
            _ => {
                out.insert(k, i);
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AdvInfo {
    pub ids: Vec<String>,
    pub cves: Vec<String>,
    pub types: Vec<String>,
    pub security: bool,
    pub severity: Option<String>,
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "Critical" => 4,
        "Important" => 3,
        "Moderate" => 2,
        "Low" => 1,
        _ => 0,
    }
}

fn is_cve(t: &str) -> bool {
    t.strip_prefix("CVE-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| {
            y.len() == 4 && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())
        })
}

/// dnf4 `updateinfo list` ("ID  Severity/Sec.|bugfix|…  NEVRA") and dnf5 `advisory list`
/// ("ID  type  severity  NEVRA  date time"), with or without `--with-cve`.
/// Merged into `map` keyed by (name, arch).
pub fn parse_updateinfo(text: &str, map: &mut HashMap<(String, String), AdvInfo>) {
    for line in text.lines() {
        let tok: Vec<&str> = line.split_whitespace().collect();
        if tok.len() < 3 || tok[0] == "Name" {
            continue;
        }
        let Some(nv) = tok.iter().find_map(|t| Nevra::parse(t)) else {
            continue;
        };
        let e = map.entry((nv.name.clone(), nv.arch.clone())).or_default();
        let id = tok[0];
        if is_cve(id) {
            crate::common::push_uniq(&mut e.cves, id);
        } else {
            crate::common::push_uniq(&mut e.ids, id);
        }
        for t in &tok[1..] {
            let t: &str = t;
            let (sev, ty): (Option<&str>, Option<&str>) = match t.split_once('/') {
                Some((s, "Sec.")) => (Some(s), Some("security")),
                _ => match t {
                    "Sec." | "security" => (None, Some("security")),
                    "bugfix" | "enhancement" | "newpackage" => (None, Some(t)),
                    "Critical" | "Important" | "Moderate" | "Low" => (Some(t), None),
                    _ => (None, None),
                },
            };
            if let Some(ty) = ty {
                crate::common::push_uniq(&mut e.types, ty);
                e.security |= ty == "security";
            }
            if let Some(s) = sev
                && e.severity
                    .as_deref()
                    .is_none_or(|cur| sev_rank(s) > sev_rank(cur))
            {
                e.severity = Some(s.to_string());
            }
        }
    }
    // severity only means something for security advisories
    for e in map.values_mut() {
        if !e.security {
            e.severity = None;
        }
    }
}

pub fn build_updates(
    cands: &[Candidate],
    inst: &HashMap<(String, String), Installed>,
    adv: Option<&HashMap<(String, String), AdvInfo>>,
) -> Vec<Update> {
    cands
        .iter()
        .map(|c| {
            let k = (c.name.clone(), c.arch.clone());
            let i = inst.get(&k);
            let mut u = Update::new(
                &c.name,
                if i.is_some() {
                    UpdateAction::Upgrade
                } else {
                    UpdateAction::Install
                },
            );
            u.arch = Some(c.arch.clone());
            u.installed = i.map(|i| i.evr.clone());
            u.available = Some(c.evr.clone());
            u.origins = vec![c.repo.clone()];
            u.source_package = i.and_then(|i| i.source.clone());
            if let Some(a) = adv.and_then(|m| m.get(&k)) {
                u.security = Some(a.security);
                u.security_basis = Some("advisory".into());
                u.severity = a.severity.clone();
                u.classification = a.types.clone();
                u.advisories = a.ids.clone();
                u.cves = a.cves.clone();
            }
            u
        })
        .collect()
}

/// `needs-restarting -r` stdout → Some(packages) when a reboot is required, Some([]) when not,
/// None when the output is not recognised (plugin missing).
pub fn parse_needs_restarting(text: &str) -> Option<(bool, Vec<String>)> {
    let pk: Vec<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("* "))
        .map(str::to_string)
        .collect();
    if text.contains("Reboot is required") {
        Some((true, pk))
    } else if text.contains("Reboot should not be necessary") {
        Some((false, Vec::new()))
    } else {
        None
    }
}

/// dnf-automatic: timers enabled + `apply_updates` in automatic.conf.
pub fn auto_update(timers: &[String], conf: &str) -> (Option<bool>, BTreeMap<String, String>) {
    let mut d = BTreeMap::new();
    let mut section = "";
    for l in conf.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            section = l.trim_matches(['[', ']']);
        } else if section == "commands"
            && let Some((k, v)) = l.split_once('=')
        {
            let k = k.trim();
            if matches!(k, "apply_updates" | "upgrade_type") {
                d.insert(format!("automatic.conf:{k}"), v.trim().to_string());
            }
        }
    }
    d.insert("timers".into(), timers.join(","));
    let apply = d
        .get("automatic.conf:apply_updates")
        .is_some_and(|v| matches!(v.as_str(), "yes" | "true" | "1" | "on"));
    let enabled = timers.iter().any(|t| t.contains("-install"))
        || (timers
            .iter()
            .any(|t| t == "dnf-automatic.timer" || t == "dnf5-automatic.timer")
            && apply);
    (Some(enabled), d)
}

// ------------------------------------------------------------------ live collection

#[cfg(unix)]
pub mod live {
    use super::*;
    use crate::common::{Collected, mtime_rfc3339, run, run_codes};
    use qh_plugin_sdk::Ctx;
    use std::path::Path;

    const DNF: &str = "/usr/bin/dnf";
    const QF: &str = "%{name}|%{epoch}|%{version}|%{release}|%{arch}|%{repoid}\\n";

    pub fn available() -> bool {
        Path::new(DNF).is_file() && Path::new("/usr/bin/rpm").is_file()
    }

    fn is_dnf5() -> bool {
        std::fs::canonicalize(DNF)
            .ok()
            .and_then(|p| {
                p.file_name()
                    .map(|f| f.to_string_lossy().starts_with("dnf5"))
            })
            .unwrap_or(false)
    }

    fn newest_repomd() -> Option<(String, String)> {
        let mut best: Option<(String, String)> = None;
        for base in ["/var/cache/dnf", "/var/cache/libdnf5"] {
            for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
                if let Some(t) = mtime_rfc3339(&e.path().join("repodata/repomd.xml"))
                    && best.as_ref().is_none_or(|(b, _)| &t > b)
                {
                    best = Some((t, "repomd.xml".into()));
                }
            }
        }
        best
    }

    pub fn collect(ctx: &Ctx, c: &mut Collected) -> Result<(), String> {
        let dnf5 = is_dnf5();
        c.manager = if dnf5 { "dnf5" } else { "dnf" }.into();
        ctx.progress(10, "dnf repoquery --upgrades");
        let rq = run(
            DNF,
            &[
                "-C",
                "-q",
                "repoquery",
                "--upgrades",
                "--latest-limit",
                "1",
                "--qf",
                QF,
            ],
        )?;
        let cands = parse_repoquery(&rq);
        ctx.progress(30, "rpm -qa");
        let inst = parse_rpm(&run(
            "/usr/bin/rpm",
            &[
                "-qa",
                "--qf",
                "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}\\n",
            ],
        )?);

        ctx.progress(50, "dnf updateinfo");
        let sub = if dnf5 { "advisory" } else { "updateinfo" };
        let mut adv = HashMap::new();
        let mut adv_ok = true;
        for extra in [None, Some("--with-cve")] {
            let mut args = vec!["-C", "-q", sub, "list", "--updates"];
            args.extend(extra);
            match run(DNF, &args) {
                Ok(t) => parse_updateinfo(&t, &mut adv),
                Err(e) => {
                    adv_ok = false;
                    c.partial(ctx, format!("dnf {sub} list {}: {e}", extra.unwrap_or("")));
                }
            }
        }
        c.updates = build_updates(&cands, &inst, adv_ok.then_some(&adv));
        c.metadata_time = newest_repomd();

        ctx.progress(80, "needs-restarting");
        match run_codes(DNF, &["-C", "needs-restarting", "-r"], &[0, 1]) {
            Ok((_, out)) => match parse_needs_restarting(&out) {
                Some((true, pk)) => {
                    c.reboot_reasons.push("needs-restarting".into());
                    c.reboot_packages = pk;
                }
                Some((false, _)) => {}
                None => c.warn(
                    ctx,
                    "needs-restarting unavailable (dnf-plugins-core / dnf-utils not installed?)"
                        .into(),
                ),
            },
            Err(e) => c.warn(ctx, format!("needs-restarting: {e}")),
        }

        let timers: Vec<String> = std::fs::read_dir("/etc/systemd/system/timers.target.wants")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.starts_with("dnf-automatic") || n.starts_with("dnf5-automatic"))
            .collect();
        let conf = [
            "/etc/dnf/automatic.conf",
            "/etc/dnf/dnf5-plugins/automatic.conf",
        ]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
        let (en, d) = auto_update(&timers, &conf);
        c.auto.enabled = en;
        c.auto.mechanism = Some("dnf-automatic".into());
        c.auto.detail = d;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RQ: &str = "openssl|1|3.0.7|28.el9_4|x86_64|baseos\n\
kernel|0|5.14.0|503.11.1.el9_5|x86_64|baseos\n\
NetworkManager|1|1.46.0|8.el9_4|x86_64|baseos\\n\n\
\n\
docker-ce|3|27.3.1|1.el9|x86_64|docker-ce-stable\n";

    const RPM: &str = "openssl|1|3.0.7|27.el9|x86_64|openssl-3.0.7-27.el9.src.rpm\n\
kernel|0|5.14.0|427.13.1.el9_4|x86_64|kernel-5.14.0-427.13.1.el9_4.src.rpm\n\
kernel|0|5.14.0|362.8.1.el9_3|x86_64|kernel-5.14.0-362.8.1.el9_3.src.rpm\n\
NetworkManager|1|1.46.0|7.el9|x86_64|NetworkManager-1.46.0-7.el9.src.rpm\n\
docker-ce|3|27.1.0|1.el9|x86_64|docker-ce-27.1.0-1.el9.src.rpm\n\
gpg-pubkey|0|fd431d51|4ae0493b|(none)|(none)\n";

    // dnf4 (RHEL 9) format
    const UI4: &str = "RHSA-2024:3306 Moderate/Sec.  openssl-1:3.0.7-28.el9_4.x86_64
RHSA-2024:9999 Important/Sec. openssl-1:3.0.7-27.el9_4.1.x86_64
RHBA-2024:3315 bugfix         NetworkManager-1:1.46.0-8.el9_4.x86_64
RHSA-2024:8856 Important/Sec. kernel-5.14.0-503.11.1.el9_5.x86_64
";
    const UI4_CVE: &str = "CVE-2024-5535  Moderate/Sec.  openssl-1:3.0.7-28.el9_4.x86_64
CVE-2024-6119  Important/Sec. openssl-1:3.0.7-27.el9_4.1.x86_64
CVE-2024-41009 Important/Sec. kernel-5.14.0-503.11.1.el9_5.x86_64
";
    // dnf5 (Fedora 41) format
    const UI5: &str = "Name                    Type        Severity                     Package              Issued
FEDORA-2024-5a0c0c1e37 security    Moderate   python3-3.12.7-1.fc41.x86_64 2024-10-12 02:11:18
FEDORA-2024-1111111111 bugfix      None       vim-common-2:9.1.785-1.fc41.x86_64 2024-10-20 01:00:00
";

    #[test]
    fn nevra() {
        let n = Nevra::parse("NetworkManager-1:1.46.0-8.el9_4.x86_64").unwrap();
        assert_eq!(
            (
                n.name.as_str(),
                n.epoch.as_deref(),
                n.version.as_str(),
                n.release.as_str(),
                n.arch.as_str()
            ),
            ("NetworkManager", Some("1"), "1.46.0", "8.el9_4", "x86_64")
        );
        assert_eq!(
            Nevra::parse("vim-common-2:9.1.785-1.fc41.x86_64")
                .unwrap()
                .name,
            "vim-common"
        );
        assert!(Nevra::parse("Moderate/Sec.").is_none());
        assert!(Nevra::parse("2024-10-12").is_none());
        assert_eq!(
            srpm_name("openssl-3.0.7-27.el9.src.rpm").as_deref(),
            Some("openssl")
        );
        assert_eq!(srpm_name("(none)"), None);
    }

    #[test]
    fn rhel_build() {
        let c = parse_repoquery(RQ);
        assert_eq!(c.len(), 4);
        assert_eq!(c[2].repo, "baseos", "literal \\n left by dnf4 is stripped");
        let i = parse_rpm(RPM);
        assert_eq!(
            i[&("kernel".into(), "x86_64".into())].evr,
            "5.14.0-427.13.1.el9_4"
        );
        assert_eq!(i.len(), 4);
        let mut adv = HashMap::new();
        parse_updateinfo(UI4, &mut adv);
        parse_updateinfo(UI4_CVE, &mut adv);
        let u = build_updates(&c, &i, Some(&adv));
        let by = |n: &str| u.iter().find(|x| x.name == n).unwrap();
        let o = by("openssl");
        assert_eq!(
            (o.installed.as_deref(), o.available.as_deref()),
            (Some("1:3.0.7-27.el9"), Some("1:3.0.7-28.el9_4"))
        );
        assert_eq!(
            (o.security, o.severity.as_deref()),
            (Some(true), Some("Important")),
            "max severity across superseded advisories"
        );
        assert_eq!(o.advisories, vec!["RHSA-2024:3306", "RHSA-2024:9999"]);
        assert_eq!(o.cves, vec!["CVE-2024-5535", "CVE-2024-6119"]);
        assert_eq!(o.source_package.as_deref(), Some("openssl"));
        let nm = by("NetworkManager");
        assert_eq!((nm.security, nm.severity.as_deref()), (Some(false), None));
        assert_eq!(nm.classification, vec!["bugfix"]);
        assert_eq!(by("kernel").cves, vec!["CVE-2024-41009"]);
        assert_eq!(by("docker-ce").security, None, "no advisory → unclassified");
        // advisories unavailable → everything unclassified, nothing guessed
        assert!(
            build_updates(&c, &i, None)
                .iter()
                .all(|u| u.security.is_none())
        );
    }

    #[test]
    fn dnf5_format() {
        let mut adv = HashMap::new();
        parse_updateinfo(UI5, &mut adv);
        let p = &adv[&("python3".into(), "x86_64".into())];
        assert_eq!(
            (p.security, p.severity.as_deref()),
            (true, Some("Moderate"))
        );
        let v = &adv[&("vim-common".into(), "x86_64".into())];
        assert_eq!((v.security, v.severity.as_deref()), (false, None));
        assert_eq!(adv.len(), 2, "header skipped");
    }

    #[test]
    fn reboot_and_auto() {
        let yes = "Core libraries or services have been updated since boot-up:\n  * kernel\n  * glibc\n\nReboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n";
        assert_eq!(
            parse_needs_restarting(yes),
            Some((true, vec!["kernel".into(), "glibc".into()]))
        );
        let no = "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n";
        assert_eq!(parse_needs_restarting(no), Some((false, vec![])));
        assert_eq!(
            parse_needs_restarting("No such command: needs-restarting."),
            None
        );
        let conf = "[commands]\nupgrade_type = security\napply_updates = yes\n[emitters]\napply_updates = no\n";
        assert_eq!(
            auto_update(&["dnf-automatic.timer".into()], conf).0,
            Some(true)
        );
        assert_eq!(
            auto_update(&["dnf-automatic-notifyonly.timer".into()], conf).0,
            Some(false)
        );
        assert_eq!(
            auto_update(&["dnf-automatic-install.timer".into()], "").0,
            Some(true)
        );
        assert_eq!(auto_update(&[], conf).0, Some(false));
        assert_eq!(
            auto_update(&[], conf).1["automatic.conf:upgrade_type"],
            "security"
        );
    }
}
