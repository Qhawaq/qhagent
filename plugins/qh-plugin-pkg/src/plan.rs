//! Pure functions: parse what apt / dnf / dpkg / rpm print, build the plan, check it against the
//! policy. No I/O here, everything is unit-tested on real or reconstructed output.

use crate::params::{Action, Request};
use crate::policy::{Policy, uri_allowed};
use qh_protocol::pkg::{Op, PackageSpec, PlanEntry, Reason, Rule, Source, Violation};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};

/// Installed packages: (name, arch) → version.
pub type State = HashMap<(String, String), String>;

/// Version installed for a spec (any arch if the spec has none).
pub fn installed<'a>(st: &'a State, name: &str, arch: Option<&str>) -> Option<&'a String> {
    let mut hits: Vec<(&(String, String), &String)> = st
        .iter()
        .filter(|((n, a), _)| n == name && arch.is_none_or(|x| x == a))
        .collect();
    hits.sort(); // deterministic
    hits.first().map(|(_, v)| *v)
}

// ---------------------------------------------------------------- dpkg / rpm state

/// `dpkg-query -W -f='${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n'`
/// Only packages whose status is "installed" (second letter `i`): `rc` (config files left) is
/// not installed.
pub fn parse_dpkg_query(text: &str) -> State {
    let mut st = State::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() >= 4 && f[3].as_bytes().get(1) == Some(&b'i') && !f[2].is_empty() {
            st.insert((f[0].to_string(), f[1].to_string()), f[2].to_string());
        }
    }
    st
}

/// `rpm -q --qf '%{NAME}\t%{ARCH}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n'`;
/// "package x is not installed" lines are skipped.
pub fn parse_rpm_query(text: &str) -> State {
    let mut st = State::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() == 3 && !f[2].is_empty() {
            st.insert((f[0].to_string(), f[1].to_string()), f[2].to_string());
        }
    }
    st
}

/// `dpkg-query -W -f='${Package}\t${Essential}\t${Priority}\n'` → names that are Essential or
/// of Priority required.
pub fn parse_dpkg_essential(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f.len() >= 3 && (f[1] == "yes" || f[2] == "required")).then(|| f[0].to_string())
        })
        .collect()
}

/// Is this plan entry the running kernel (or one of its module packages)?
/// apt: the package name carries the release (`linux-image-6.8.0-45-generic`).
/// rpm: `kernel*` whose `version.arch` (epoch dropped) is the release (`6.5.6-300.fc39.x86_64`).
pub fn is_running_kernel(e: &PlanEntry, uname_r: &str) -> bool {
    if uname_r.is_empty() {
        return false;
    }
    if e.name.starts_with("linux-") && e.name.ends_with(uname_r) {
        return true;
    }
    let ver = e.from.as_deref().unwrap_or("");
    let ver = ver.split_once(':').map_or(ver, |(_, v)| v);
    e.name.starts_with("kernel")
        && e.arch
            .as_deref()
            .is_some_and(|a| format!("{ver}.{a}") == uname_r)
}

// ---------------------------------------------------------------- apt

/// `apt-cache policy` → package → version → URIs (first token of each package-file line;
/// `/var/lib/dpkg/status` for the installed copy).
pub fn apt_origins(policy_text: &str) -> HashMap<String, Vec<(String, Vec<String>)>> {
    qh_patch::apt::parse_policy(policy_text)
        .into_iter()
        .map(|(n, p)| {
            let v = p
                .versions
                .into_iter()
                .map(|(ver, files)| {
                    let uris = files
                        .iter()
                        .filter_map(|f| f.split_whitespace().next().map(String::from))
                        .collect();
                    (ver, uris)
                })
                .collect();
            (n, v)
        })
        .collect()
}

fn op_for(from: Option<&str>, to: &str, cmp: fn(&str, &str) -> Ordering) -> Op {
    match from {
        None => Op::Install,
        Some(f) => match cmp(to, f) {
            Ordering::Greater => Op::Upgrade,
            Ordering::Less => Op::Downgrade,
            Ordering::Equal => Op::Reinstall,
        },
    }
}

/// `apt-get -s` output → plan entries (origin and reason filled later).
pub fn parse_apt_sim(text: &str, purge: bool) -> Vec<PlanEntry> {
    // qh-patch's parser knows Inst/Remv; Purg is a Remv with --purge
    let purged: BTreeSet<String> = text
        .lines()
        .filter_map(|l| l.strip_prefix("Purg "))
        .filter_map(|r| r.split_whitespace().next().map(String::from))
        .collect();
    let norm = text.replace("\nPurg ", "\nRemv ");
    let norm = norm
        .strip_prefix("Purg ")
        .map_or(norm.clone(), |r| format!("Remv {r}"));
    qh_patch::apt::parse_sim(&norm)
        .items
        .into_iter()
        .map(|it| {
            let removes = it.available.is_none();
            let op = if removes {
                if purge || purged.contains(&it.query) {
                    Op::Purge
                } else {
                    Op::Remove
                }
            } else {
                op_for(
                    it.installed.as_deref(),
                    it.available.as_deref().unwrap_or(""),
                    qh_patch::vercmp::deb_cmp,
                )
            };
            PlanEntry {
                name: it.name,
                arch: it.arch,
                from: it.installed,
                to: it.available,
                op,
                reason: Reason::Dependency,
                origin: None,
            }
        })
        .collect()
}

/// The URI the planned version comes from, if the policy output lists it. With several URIs
/// (same version in two repositories) an allowed one is preferred.
pub fn pick_origin(
    origins: &HashMap<String, Vec<(String, Vec<String>)>>,
    query: &str,
    version: &str,
    allowed: &[String],
) -> Option<String> {
    let uris: Vec<&String> = origins
        .get(query)?
        .iter()
        .filter(|(v, _)| v == version)
        .flat_map(|(_, u)| u.iter())
        .filter(|u| !u.starts_with("/var/lib/dpkg/status"))
        .collect();
    uris.iter()
        .find(|u| uri_allowed(u, allowed))
        .or(uris.first())
        .map(|u| u.to_string())
}

/// apt errors that name a package the sources do not have.
pub fn apt_not_found(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        let name = if let Some(r) = l.strip_prefix("E: Unable to locate package ") {
            Some(r.trim())
        } else if let Some(r) = l.strip_prefix("E: Version '") {
            // E: Version '9.9' for 'qh-test-app' was not found
            r.split("' for '").nth(1).and_then(|x| x.split('\'').next())
        } else if let Some(r) = l.strip_prefix("E: Package '") {
            // E: Package 'x' has no installation candidate
            r.split('\'')
                .next()
                .filter(|_| l.contains("has no installation candidate"))
        } else {
            None
        };
        if let Some(n) = name {
            let n = n.split(['=', ':']).next().unwrap_or(n).to_string();
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

// ---------------------------------------------------------------- dnf

#[derive(Debug, Clone, PartialEq)]
pub struct DnfRow {
    pub op: Op,
    pub reason: Option<Reason>,
    pub name: String,
    pub arch: String,
    pub version: String,
    pub repo: String,
    /// dnf5 "replacing" line: the version being replaced.
    pub replacing: Option<String>,
}

fn dnf_section(h: &str) -> Option<(Op, Option<Reason>)> {
    let h = h.trim().trim_end_matches(':').to_ascii_lowercase();
    Some(match h.as_str() {
        "installing" | "installing weak dependencies" => (Op::Install, None),
        "installing dependencies" => (Op::Install, Some(Reason::Dependency)),
        "upgrading" => (Op::Upgrade, None),
        "downgrading" => (Op::Downgrade, None),
        "reinstalling" => (Op::Reinstall, None),
        "removing" => (Op::Remove, None),
        "removing dependent packages" => (Op::Remove, Some(Reason::Extra)),
        "removing unused dependencies" => (Op::Remove, Some(Reason::Autoremove)),
        _ => return None,
    })
}

/// Transaction table of `dnf --assumeno` (dnf4 and dnf5). Columns: Package Arch Version
/// Repository Size; dnf4 wraps a long name onto its own line.
pub fn parse_dnf_table(text: &str) -> Vec<DnfRow> {
    let mut rows: Vec<DnfRow> = Vec::new();
    let mut section: Option<(Op, Option<Reason>)> = None;
    let mut pending: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("===") || t.starts_with("---") {
            continue;
        }
        if t.starts_with("Transaction Summary") || t.starts_with("Transaction summary") {
            break;
        }
        if t.ends_with(':') && !line.starts_with("  ") {
            section = dnf_section(t);
            pending = None;
            continue;
        }
        let Some((op, reason)) = section else {
            continue;
        };
        let mut tok: Vec<&str> = t.split_whitespace().collect();
        if tok.first() == Some(&"Package") {
            continue;
        }
        if tok.first() == Some(&"replacing") {
            if let (Some(last), Some(v)) = (rows.last_mut(), tok.get(3)) {
                last.replacing = Some(v.to_string());
            }
            continue;
        }
        let joined;
        if let Some(p) = pending.take() {
            joined = format!("{p} {t}");
            tok = joined.split_whitespace().collect();
        }
        if tok.len() == 1 {
            pending = Some(tok[0].to_string());
            continue;
        }
        if tok.len() < 4 {
            continue;
        }
        rows.push(DnfRow {
            op,
            reason,
            name: tok[0].to_string(),
            arch: tok[1].to_string(),
            version: tok[2].to_string(),
            repo: tok[3].to_string(),
            replacing: None,
        });
    }
    rows
}

pub fn dnf_plan(rows: Vec<DnfRow>, before: &State) -> Vec<PlanEntry> {
    rows.into_iter()
        .map(|r| {
            let removes = r.op.removes();
            let from = if removes {
                Some(r.version.clone())
            } else {
                r.replacing
                    .clone()
                    .or_else(|| installed(before, &r.name, Some(&r.arch)).cloned())
            };
            PlanEntry {
                op: r.op,
                reason: r.reason.unwrap_or(Reason::Dependency),
                origin: (!removes).then_some(r.repo),
                to: (!removes).then_some(r.version),
                from,
                name: r.name,
                arch: Some(r.arch),
            }
        })
        .collect()
}

/// dnf: names it could not find.
pub fn dnf_not_found(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        if let Some(r) = l.trim().strip_prefix("No match for argument: ") {
            let n = r.trim().to_string();
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// "Nothing to do." — the request is already satisfied.
pub fn dnf_nothing(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "Nothing to do.")
}

// ---------------------------------------------------------------- plan and policy

pub fn matches(spec: &PackageSpec, e: &PlanEntry) -> bool {
    spec.name == e.name
        && spec
            .arch
            .as_ref()
            .is_none_or(|a| e.arch.as_ref() == Some(a))
}

/// Set reasons: requested, dependency, extra removal (not asked for), autoremove.
pub fn assign_reasons(
    plan: &mut [PlanEntry],
    req: &[PackageSpec],
    action: Action,
    autoremoved: &BTreeSet<String>,
) {
    for e in plan.iter_mut() {
        let asked = req.iter().any(|s| matches(s, e));
        e.reason = match (asked, e.op.removes(), action) {
            (true, false, Action::Install) | (true, true, Action::Remove) => Reason::Requested,
            (_, true, _) if autoremoved.contains(&e.name) => Reason::Autoremove,
            (_, true, _) if e.reason == Reason::Autoremove => Reason::Autoremove,
            (_, true, _) => Reason::Extra,
            (_, false, _) => Reason::Dependency,
        };
    }
}

/// Facts about the host the backend collected for the check.
#[derive(Debug, Default)]
pub struct Facts {
    /// Essential / required / dnf-protected packages among the removals.
    pub essential: BTreeSet<String>,
    pub uname_r: String,
}

/// Kind of origin a backend reports: apt source URI, dnf repository id, Windows installer location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Apt,
    Dnf,
    #[cfg_attr(not(windows), allow(dead_code))]
    Win,
}

/// Origins allowed for the request's source.
pub fn allowed(policy: Option<&Policy>, source: Source, kind: Kind) -> Vec<String> {
    let Some(p) = policy else { return Vec::new() };
    let mut out = Vec::new();
    let mut add = |o: &Option<crate::policy::Origins>| {
        if let Some(o) = o {
            out.extend(match kind {
                Kind::Apt => o.apt_uris.clone(),
                Kind::Dnf => o.dnf_repos.clone(),
                Kind::Win => o.win_sources.clone(),
            });
        }
    };
    add(&p.internal);
    if source == Source::Public {
        add(&p.public);
    }
    out
}

pub fn origin_ok(origin: &str, allowed: &[String], kind: Kind) -> bool {
    match kind {
        Kind::Apt => uri_allowed(origin, allowed),
        Kind::Dnf => allowed.iter().any(|a| a == origin),
        Kind::Win => crate::policy::win_source_allowed(origin, allowed),
    }
}

/// Every rule the plan breaks. Empty = the plan may run.
pub fn check(
    plan: &[PlanEntry],
    req: &Request,
    policy: Option<&Policy>,
    facts: &Facts,
    kind: Kind,
) -> Vec<Violation> {
    let mut v = Vec::new();
    let allowed = allowed(policy, req.source, kind);
    let protected = |name: &str| {
        policy.map_or(crate::policy::BUILTIN_PROTECTED.contains(&name), |p| {
            p.is_protected(name)
        }) || facts.essential.contains(name)
    };
    for e in plan {
        if e.op.removes() {
            if protected(&e.name) || is_running_kernel(e, &facts.uname_r) {
                v.push(Violation {
                    rule: Rule::Protected,
                    package: Some(e.name.clone()),
                    detail: format!(
                        "{} would be removed ({:?}): protected package",
                        e.name, e.reason
                    ),
                });
            }
            continue;
        }
        match &e.origin {
            Some(o) if origin_ok(o, &allowed, kind) => {}
            o => v.push(Violation {
                rule: Rule::OriginNotAllowed,
                package: Some(e.name.clone()),
                detail: format!(
                    "{} {} from {}: not an allowed origin for source '{}'",
                    e.name,
                    e.to.as_deref().unwrap_or("?"),
                    o.as_deref().unwrap_or("an unknown origin"),
                    serde_json::to_value(req.source)
                        .ok()
                        .and_then(|x| x.as_str().map(String::from))
                        .unwrap_or_default()
                ),
            }),
        }
        if e.op == Op::Downgrade && !req.allow_downgrade {
            v.push(Violation {
                rule: Rule::Downgrade,
                package: Some(e.name.clone()),
                detail: format!(
                    "{} {} → {}: downgrade without allow_downgrade",
                    e.name,
                    e.from.as_deref().unwrap_or("?"),
                    e.to.as_deref().unwrap_or("?")
                ),
            });
        }
    }
    // the same package removed in one architecture and installed in another
    for e in plan.iter().filter(|e| !e.op.removes()) {
        if let Some(r) = plan
            .iter()
            .find(|r| r.op.removes() && r.name == e.name && r.arch != e.arch)
        {
            v.push(Violation {
                rule: Rule::Crossgrade,
                package: Some(e.name.clone()),
                detail: format!(
                    "{} would change architecture: {} removed, {} installed",
                    e.name,
                    r.arch.as_deref().unwrap_or("?"),
                    e.arch.as_deref().unwrap_or("?")
                ),
            });
        }
    }
    if req.action == crate::params::Action::Remove {
        let installs: Vec<String> = plan
            .iter()
            .filter(|e| !e.op.removes())
            .map(|e| match &e.arch {
                Some(a) => format!("{}:{a} {}", e.name, e.to.as_deref().unwrap_or("")),
                None => format!("{} {}", e.name, e.to.as_deref().unwrap_or("")),
            })
            .collect();
        if !installs.is_empty() {
            v.push(Violation {
                rule: Rule::InstallOnRemove,
                package: None,
                detail: format!("the removal would also install: {}", installs.join(", ")),
            });
        }
    }
    let extra: Vec<&str> = plan
        .iter()
        .filter(|e| e.reason == Reason::Extra && !req.allow_removals.contains(&e.name))
        .map(|e| e.name.as_str())
        .collect();
    if extra.len() > req.max_extra_removals {
        v.push(Violation {
            rule: Rule::ExtraRemoval,
            package: None,
            detail: format!(
                "the transaction would also remove {} package(s) not asked for: {} (max_extra_removals = {}; list them in allow_removals to accept)",
                extra.len(),
                extra.join(", "),
                req.max_extra_removals
            ),
        });
    }
    v
}

// Linux-style package specs: on Windows every spec also needs detect/installer (win.rs tests)
#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use crate::params::parse;
    use serde_json::json;

    const APT_SIM: &str = "NOTE: This is only a simulation!\n\
Reading package lists...\n\
Inst qh-test-lib (1.0 Qhawaq:stable [all])\n\
Inst qh-test-app [1.0] (1.1 Qhawaq:stable [amd64])\n\
Remv qh-test-old [0.9]\n\
Inst libfoo:i386 (2.0-1 Ubuntu:24.04/noble [i386]) []\n\
Conf qh-test-lib (1.0 Qhawaq:stable [all])\n";

    const APT_POLICY: &str = "qh-test-app:\n  Installed: 1.0\n  Candidate: 1.1\n  Version table:\n     1.1 500\n        500 http://127.0.0.1:18080/internal stable/main amd64 Packages\n        500 http://127.0.0.1:18081/public stable/main amd64 Packages\n *** 1.0 100\n        100 /var/lib/dpkg/status\nqh-test-lib:\n  Installed: (none)\n  Candidate: 1.0\n  Version table:\n     1.0 500\n        500 http://127.0.0.1:18081/public stable/main amd64 Packages\n";

    #[test]
    fn apt_plan_and_origins() {
        let plan = parse_apt_sim(APT_SIM, false);
        assert_eq!(plan.len(), 4);
        assert_eq!(
            (plan[0].op, plan[0].arch.as_deref()),
            (Op::Install, Some("all"))
        );
        assert_eq!(
            (plan[1].op, plan[1].from.as_deref(), plan[1].to.as_deref()),
            (Op::Upgrade, Some("1.0"), Some("1.1"))
        );
        assert_eq!(
            (plan[2].op, plan[2].from.as_deref()),
            (Op::Remove, Some("0.9"))
        );
        assert_eq!(
            (plan[3].name.as_str(), plan[3].arch.as_deref()),
            ("libfoo", Some("i386"))
        );
        let purge = parse_apt_sim("Purg nano [7.2-2ubuntu0.2]\n", false);
        assert_eq!(purge[0].op, Op::Purge);
        let down = parse_apt_sim(
            "Inst nano [7.2-2ubuntu0.2] (7.2-2 Ubuntu:24.04/noble [amd64])\n",
            false,
        );
        assert_eq!(down[0].op, Op::Downgrade);
        let o = apt_origins(APT_POLICY);
        let int = vec!["http://127.0.0.1:18080/internal".to_string()];
        assert_eq!(
            pick_origin(&o, "qh-test-app", "1.1", &int).unwrap(),
            "http://127.0.0.1:18080/internal"
        );
        assert_eq!(
            pick_origin(&o, "qh-test-lib", "1.0", &int).unwrap(),
            "http://127.0.0.1:18081/public"
        );
        assert_eq!(
            pick_origin(&o, "qh-test-app", "1.0", &int),
            None,
            "dpkg status is not an origin"
        );
    }

    #[test]
    fn apt_errors() {
        let t = "E: Unable to locate package nope\nE: Version '9.9' for 'qh-test-app' was not found\nE: Package 'ghost' has no installation candidate\n";
        assert_eq!(apt_not_found(t), vec!["nope", "qh-test-app", "ghost"]);
    }

    #[test]
    fn states() {
        let st = parse_dpkg_query(
            "htop\tamd64\t3.3.0-4build1\tii \nnano\tamd64\t7.2-2\trc \nlibc6\ti386\t2.39-0ubuntu8\tii \n",
        );
        assert_eq!(installed(&st, "htop", None).unwrap(), "3.3.0-4build1");
        assert!(installed(&st, "nano", None).is_none());
        assert!(installed(&st, "libc6", Some("amd64")).is_none());
        let r = parse_rpm_query(
            "htop\tx86_64\t3.3.0-1.fc39\npackage nope is not installed\nopenssl\tx86_64\t1:3.1.1-4.fc39\n",
        );
        assert_eq!(installed(&r, "openssl", None).unwrap(), "1:3.1.1-4.fc39");
        assert_eq!(r.len(), 2);
        let e = parse_dpkg_essential("bash\tyes\trequired\nhtop\t\toptional\nmount\t\trequired\n");
        assert!(e.contains("bash") && e.contains("mount") && !e.contains("htop"));
    }

    const DNF4: &str = "Last metadata expiration check: 0:10:12 ago.\n\
Dependencies resolved.\n\
================================================================================\n\
 Package                  Architecture  Version                Repository  Size\n\
================================================================================\n\
Installing:\n\
 htop                     x86_64        3.3.0-1.fc39           updates    200 k\n\
Installing dependencies:\n\
 hwloc-libs               x86_64        2.10.0-1.fc39          updates    2.1 M\n\
 a-very-long-package-name-that-wraps-the-column\n\
                          noarch        1:4.2-3.fc39           qh-internal 12 k\n\
Upgrading:\n\
 openssl-libs             x86_64        1:3.1.4-1.fc39         updates    2.2 M\n\
Removing dependent packages:\n\
 old-thing                x86_64        1.0-1.fc39             @System     10 k\n\
\n\
Transaction Summary\n\
================================================================================\n\
Install  3 Packages\n\
Operation aborted.\n";

    const DNF5: &str = "Updating and loading repositories:\n\
Repositories loaded.\n\
Package                    Arch    Version             Repository       Size\n\
Installing:\n\
 htop                      x86_64  3.3.0-2.fc40        fedora      460.4 KiB\n\
Upgrading:\n\
 curl                      x86_64  8.6.0-10.fc40       updates     793.1 KiB\n\
   replacing curl          x86_64  8.6.0-8.fc40        updates     790.0 KiB\n\
Removing:\n\
 nano                      x86_64  7.2-6.fc40          <unknown>     2.9 MiB\n\
Removing unused dependencies:\n\
 nano-default-editor       noarch  7.2-6.fc40          <unknown>   498.0   B\n\
\n\
Transaction Summary:\n\
 Installing:         1 package\n";

    #[test]
    fn dnf_tables() {
        let r = parse_dnf_table(DNF4);
        assert_eq!(r.len(), 5, "{r:#?}");
        assert_eq!(
            (
                r[2].name.as_str(),
                r[2].version.as_str(),
                r[2].repo.as_str()
            ),
            (
                "a-very-long-package-name-that-wraps-the-column",
                "1:4.2-3.fc39",
                "qh-internal"
            )
        );
        assert_eq!((r[4].op, r[4].reason), (Op::Remove, Some(Reason::Extra)));
        let mut before = State::new();
        before.insert(
            ("openssl-libs".into(), "x86_64".into()),
            "1:3.1.1-4.fc39".into(),
        );
        let p = dnf_plan(r, &before);
        assert_eq!(p[3].from.as_deref(), Some("1:3.1.1-4.fc39"));
        assert_eq!(
            (p[4].origin.as_deref(), p[4].from.as_deref()),
            (None, Some("1.0-1.fc39"))
        );
        let r5 = parse_dnf_table(DNF5);
        assert_eq!(r5.len(), 4, "{r5:#?}");
        assert_eq!(r5[1].replacing.as_deref(), Some("8.6.0-8.fc40"));
        assert_eq!(r5[3].reason, Some(Reason::Autoremove));
        assert_eq!(
            dnf_not_found("No match for argument: nope\nError: Unable to find a match: nope\n"),
            vec!["nope"]
        );
        assert!(dnf_nothing(
            "Dependencies resolved.\nNothing to do.\nComplete!\n"
        ));
    }

    fn entry(name: &str, op: Op, origin: Option<&str>) -> PlanEntry {
        PlanEntry {
            name: name.into(),
            arch: Some("amd64".into()),
            from: op.removes().then(|| "1".to_string()),
            to: (!op.removes()).then(|| "2".to_string()),
            op,
            reason: Reason::Dependency,
            origin: origin.map(String::from),
        }
    }

    #[test]
    fn policy_check() {
        let pol = Policy::parse(
            "protected = [\"haproxy\"]\n[internal]\napt_uris = [\"http://i/repo\"]\n[public]\napt_uris = [\"http://p/ubuntu\"]\n",
        )
        .unwrap();
        let req = parse(Action::Install, &json!({"packages": ["app"]})).unwrap();
        let mut plan = vec![
            entry("app", Op::Install, Some("http://i/repo")),
            entry("lib", Op::Install, Some("http://p/ubuntu")),
            entry("conflicting", Op::Remove, None),
        ];
        assign_reasons(&mut plan, &req.packages, Action::Install, &BTreeSet::new());
        assert_eq!(
            plan.iter().map(|e| e.reason).collect::<Vec<_>>(),
            vec![Reason::Requested, Reason::Dependency, Reason::Extra]
        );
        let f = Facts::default();
        let v = check(&plan, &req, Some(&pol), &f, Kind::Apt);
        assert_eq!(
            v.iter().map(|x| x.rule).collect::<Vec<_>>(),
            vec![Rule::OriginNotAllowed, Rule::ExtraRemoval]
        );
        // public source: lib allowed; accept the extra removal explicitly
        let req = parse(
            Action::Install,
            &json!({"packages": ["app"], "source": "public", "max_extra_removals": 1}),
        )
        .unwrap();
        assert!(check(&plan, &req, Some(&pol), &f, Kind::Apt).is_empty());
        // no policy → nothing allowed
        assert_eq!(
            check(&plan[..1], &req, None, &f, Kind::Apt)[0].rule,
            Rule::OriginNotAllowed
        );
        // removal of protected / essential / running kernel
        let req = parse(
            Action::Remove,
            &json!({"packages": ["haproxy"], "max_extra_removals": 5}),
        )
        .unwrap();
        let mut plan = vec![
            entry("haproxy", Op::Remove, None),
            entry("bash", Op::Remove, None),
            entry("linux-image-6.8.0-45-generic", Op::Remove, None),
            entry("htop", Op::Remove, None),
        ];
        assign_reasons(&mut plan, &req.packages, Action::Remove, &BTreeSet::new());
        let f = Facts {
            essential: ["bash".to_string()].into(),
            uname_r: "6.8.0-45-generic".into(),
        };
        let v = check(&plan, &req, Some(&pol), &f, Kind::Apt);
        assert_eq!(v.iter().filter(|x| x.rule == Rule::Protected).count(), 3);
        assert!(v.iter().all(|x| x.package.as_deref() != Some("htop")));
        // downgrade
        let req = parse(
            Action::Install,
            &json!({"packages": [{"name": "app", "version": "1"}]}),
        )
        .unwrap();
        let mut d = entry("app", Op::Downgrade, Some("http://i/repo"));
        d.reason = Reason::Requested;
        assert_eq!(
            check(&[d.clone()], &req, Some(&pol), &Facts::default(), Kind::Apt)[0].rule,
            Rule::Downgrade
        );
        let req = parse(
            Action::Install,
            &json!({"packages": [{"name": "app", "version": "1"}], "allow_downgrade": true}),
        )
        .unwrap();
        assert!(check(&[d], &req, Some(&pol), &Facts::default(), Kind::Apt).is_empty());
    }

    #[test]
    fn crossgrade_on_remove() {
        // apt 3, Ubuntu 26.04 with i386 enabled, 2026-12-15
        let sim = "Remv bash [5.3-2ubuntu1] [gdm3:amd64 appimagelauncher:amd64 ]\n\
Inst bash:i386 (5.3-2ubuntu1 Ubuntu:26.04/resolute [i386])\n";
        let mut plan = parse_apt_sim(sim, false);
        assert_eq!(plan.len(), 2);
        assert_eq!(
            (plan[0].op, plan[0].from.as_deref()),
            (Op::Remove, Some("5.3-2ubuntu1"))
        );
        assert_eq!(
            (plan[1].op, plan[1].arch.as_deref()),
            (Op::Install, Some("i386"))
        );
        let req = parse(
            Action::Remove,
            &json!({"packages": ["bash"], "dry_run": true}),
        )
        .unwrap();
        assign_reasons(&mut plan, &req.packages, Action::Remove, &BTreeSet::new());
        plan[1].origin = Some("http://it.archive.ubuntu.com/ubuntu".into());
        let pol =
            Policy::parse("[internal]\napt_uris = [\"http://it.archive.ubuntu.com/ubuntu\"]\n")
                .unwrap();
        // origin allowed and protection lifted: the two new rules still reject it
        let mut pol2 = pol.clone();
        pol2.protected.clear();
        let rules: Vec<Rule> = check(&plan, &req, Some(&pol2), &Facts::default(), Kind::Apt)
            .iter()
            .map(|v| v.rule)
            .collect();
        assert!(
            rules.contains(&Rule::Protected),
            "bash is built-in protected: {rules:?}"
        );
        assert!(
            rules.contains(&Rule::Crossgrade) && rules.contains(&Rule::InstallOnRemove),
            "{rules:?}"
        );
        // a non-protected package crossgraded by an install job
        let mut p = vec![
            entry("libfoo", Op::Remove, None),
            entry(
                "libfoo",
                Op::Install,
                Some("http://it.archive.ubuntu.com/ubuntu"),
            ),
        ];
        p[1].arch = Some("i386".into());
        let req = parse(
            Action::Install,
            &json!({"packages": ["app"], "max_extra_removals": 5}),
        )
        .unwrap();
        assign_reasons(&mut p, &req.packages, Action::Install, &BTreeSet::new());
        let rules: Vec<Rule> = check(&p, &req, Some(&pol), &Facts::default(), Kind::Apt)
            .iter()
            .map(|v| v.rule)
            .collect();
        assert_eq!(rules, vec![Rule::Crossgrade]);
    }

    #[test]
    fn rpm_kernel() {
        let mut e = entry("kernel-core", Op::Remove, None);
        e.arch = Some("x86_64".into());
        e.from = Some("6.5.6-300.fc39".into());
        assert!(is_running_kernel(&e, "6.5.6-300.fc39.x86_64"));
        assert!(!is_running_kernel(&e, "6.5.7-300.fc39.x86_64"));
    }
}
