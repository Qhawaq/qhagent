//! Linux backend: apt (Debian/Ubuntu) and dnf/dnf5 (RHEL-like, Fedora).
//!
//! apt calls are non-interactive, keep existing configuration files, wait for the dpkg lock and
//! suspend needrestart, like patch-os-apply. Never passed to a real run: --allow-remove-essential,
//! --allow-change-held-packages, --allow-unauthenticated (an unsigned or untrusted source fails).
//!
//! Public (emergency) source, apt: a private copy of the apt configuration for this transaction
//! only — the host's source parts plus `public.apt_sources`, and package lists hard-linked from
//! /var/lib/apt/lists into a temporary directory. The host's own lists and caches are never
//! touched; everything is removed when the transaction ends. dnf: `--enablerepo=<id>` for the
//! repositories listed in `public.dnf_repos` (defined on the host with enabled=0).

use crate::params::{Action, Request};
use crate::plan::{self, Facts, Kind, State};
use crate::policy::{self, Policy};
use crate::run::{Backend, SimError};
use qh_patch::common::run_combined;
use qh_protocol::pkg::{PackageSpec, PlanEntry};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const APT_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("NEEDRESTART_SUSPEND", "1"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("UCF_FORCE_CONFFOLD", "1"),
];
const APT_GET: &str = "/usr/bin/apt-get";
const APT_CACHE: &str = "/usr/bin/apt-cache";
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const RPM: &str = "/usr/bin/rpm";
const TMP_BASE: &str = "/var/lib/qhagent";
const TMP_PREFIX: &str = "pkg-public-";

#[derive(Clone, Copy, PartialEq)]
enum Mgr {
    Apt,
    Dnf(&'static str),
}

/// Temporary apt configuration for an emergency transaction; removed on drop.
struct AptOverlay {
    dir: PathBuf,
    opts: Vec<String>,
}

impl Drop for AptOverlay {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct Linux {
    mgr: Mgr,
    lock_timeout: String,
    overlay: Option<AptOverlay>,
    enable_repos: Vec<String>,
}

impl Linux {
    pub fn new(busy_wait_secs: u64) -> Result<Self, String> {
        let mgr = if qh_patch::apt::live::available() {
            Mgr::Apt
        } else if Path::new("/usr/bin/dnf5").exists() && Path::new(RPM).exists() {
            Mgr::Dnf("/usr/bin/dnf5")
        } else if qh_patch::dnf::live::available() {
            Mgr::Dnf("/usr/bin/dnf")
        } else {
            return Err("no supported package manager found (apt-get + dpkg, or dnf + rpm)".into());
        };
        Ok(Self {
            mgr,
            lock_timeout: format!("DPkg::Lock::Timeout={}", busy_wait_secs.max(60)),
            overlay: None,
            enable_repos: Vec::new(),
        })
    }

    fn apt_base(&self) -> Vec<String> {
        let mut a: Vec<String> = [
            "-q",
            "-y",
            "-o",
            &self.lock_timeout,
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ]
        .map(String::from)
        .to_vec();
        if let Some(o) = &self.overlay {
            a.extend(o.opts.iter().cloned());
        }
        a
    }

    fn dnf_base(&self, req: &Request, autoremove: bool) -> Vec<String> {
        let mut a = vec![format!(
            "--setopt=clean_requirements_on_remove={}",
            if autoremove { "True" } else { "False" }
        )];
        if let Some(r) = req.install_recommends {
            a.push(format!(
                "--setopt=install_weak_deps={}",
                if r { "True" } else { "False" }
            ));
        }
        for r in &self.enable_repos {
            a.push(format!("--enablerepo={r}"));
        }
        a
    }

    fn apt_targets(&self, req: &Request, t: &[PackageSpec]) -> Vec<String> {
        t.iter()
            .map(|s| {
                let mut q = s.name.clone();
                if let Some(a) = &s.arch {
                    q = format!("{q}:{a}");
                }
                if req.action == Action::Install
                    && let Some(v) = &s.version
                {
                    q = format!("{q}={v}");
                }
                q
            })
            .collect()
    }

    fn dnf_targets(&self, req: &Request, t: &[PackageSpec]) -> Vec<String> {
        t.iter()
            .map(|s| {
                let mut q = s.name.clone();
                if req.action == Action::Install
                    && let Some(v) = &s.version
                {
                    q = format!("{q}-{v}");
                }
                if let Some(a) = &s.arch {
                    q = format!("{q}.{a}");
                }
                q
            })
            .collect()
    }

    fn apt_cmd(
        &self,
        req: &Request,
        t: &[PackageSpec],
        autoremove: bool,
        simulate: bool,
    ) -> Vec<String> {
        let mut a = self.apt_base();
        if simulate {
            // Simulation only (-s never changes the system): let apt show downgrades and
            // essential removals instead of refusing, so the policy check reports them with
            // its own rule. The real run never gets --allow-remove-essential, and gets
            // --allow-downgrades only with allow_downgrade.
            a.extend(["-s", "--allow-downgrades", "--allow-remove-essential"].map(String::from));
        }
        match req.action {
            Action::Install => {
                a.push("install".into());
                match req.install_recommends {
                    Some(true) => a.push("--install-recommends".into()),
                    Some(false) => a.push("--no-install-recommends".into()),
                    None => {}
                }
                if req.allow_downgrade && !simulate {
                    a.push("--allow-downgrades".into());
                }
            }
            Action::Remove => {
                a.push(if req.purge { "purge" } else { "remove" }.into());
                if autoremove {
                    a.push("--autoremove".into());
                }
            }
        }
        a.extend(self.apt_targets(req, t));
        a
    }
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn uname_r() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Remove leftovers of emergency transactions interrupted more than a day ago.
fn prune_overlays() {
    let Ok(rd) = std::fs::read_dir(TMP_BASE) else {
        return;
    };
    for e in rd.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|d| d.as_secs() > 86400);
        if e.file_name().to_string_lossy().starts_with(TMP_PREFIX) && old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Copy a directory of package lists by hard links (same filesystem) or by copy.
fn link_lists(from: &Path, to: &Path) -> Result<usize, String> {
    std::fs::create_dir_all(to.join("partial")).map_err(|e| format!("{}: {e}", to.display()))?;
    let mut n = 0;
    for e in std::fs::read_dir(from)
        .map_err(|e| format!("{}: {e}", from.display()))?
        .flatten()
    {
        let name = e.file_name();
        let ft = e.file_type().map_err(|e| e.to_string())?;
        if !ft.is_file() || name == "lock" {
            continue;
        }
        let dst = to.join(&name);
        if std::fs::hard_link(e.path(), &dst).is_err() {
            std::fs::copy(e.path(), &dst)
                .map_err(|err| format!("copy {}: {err}", e.path().display()))?;
        }
        n += 1;
    }
    Ok(n)
}

impl Backend for Linux {
    fn manager(&self) -> String {
        match self.mgr {
            Mgr::Apt => "apt".into(),
            Mgr::Dnf(p) => Path::new(p)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into(),
        }
    }

    fn kind(&self) -> Kind {
        if self.mgr == Mgr::Apt {
            Kind::Apt
        } else {
            Kind::Dnf
        }
    }

    fn busy(&self) -> bool {
        !qh_patch::diag::linux::busy().is_empty()
    }

    fn enable_public(&mut self, policy: &Policy) -> Result<(), String> {
        let public = policy
            .public
            .as_ref()
            .ok_or("no [public] section in the host policy")?;
        if let Mgr::Dnf(_) = self.mgr {
            if public.dnf_repos.is_empty() {
                return Err("public.dnf_repos is empty".into());
            }
            self.enable_repos = public.dnf_repos.clone();
            return Ok(());
        }
        let src = public
            .apt_sources
            .as_ref()
            .ok_or("public.apt_sources is not set: no public apt source defined on this host")?;
        policy::check_secure(src)?;
        let ext = if src.extension().is_some_and(|e| e == "sources") {
            "sources"
        } else {
            "list"
        };
        prune_overlays();
        let dir = PathBuf::from(TMP_BASE).join(format!(
            "{TMP_PREFIX}{}-{}",
            chrono::Utc::now().format("%Y%m%d%H%M%S"),
            std::process::id()
        ));
        let parts = dir.join("sources.list.d");
        let lists = dir.join("lists");
        std::fs::create_dir_all(&parts).map_err(|e| format!("{}: {e}", parts.display()))?;
        let mut ov = AptOverlay {
            dir: dir.clone(),
            opts: Vec::new(),
        };
        // the host's own source parts, as they are
        if let Ok(rd) = std::fs::read_dir("/etc/apt/sources.list.d") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.ends_with(".list") || n.ends_with(".sources") {
                    std::os::unix::fs::symlink(e.path(), parts.join(&n))
                        .map_err(|err| err.to_string())?;
                }
            }
        }
        std::os::unix::fs::symlink(src, parts.join(format!("zz-qhagent-public.{ext}")))
            .map_err(|e| e.to_string())?;
        link_lists(Path::new("/var/lib/apt/lists"), &lists)?;
        ov.opts = vec![
            "-o".into(),
            format!("Dir::Etc::sourceparts={}", parts.display()),
            "-o".into(),
            format!("Dir::State::lists={}", lists.display()),
            "-o".into(),
            "Dir::Cache::pkgcache=".into(),
            "-o".into(),
            "Dir::Cache::srcpkgcache=".into(),
        ];
        self.overlay = Some(ov);
        Ok(())
    }

    fn refresh(&mut self) -> Result<String, String> {
        let (cmd, args): (&str, Vec<String>) = match self.mgr {
            Mgr::Apt => (APT_GET, [self.apt_base(), vec!["update".into()]].concat()),
            Mgr::Dnf(p) => (
                p,
                [
                    vec!["-y".into(), "makecache".into()],
                    self.enable_repos
                        .iter()
                        .map(|r| format!("--enablerepo={r}"))
                        .collect(),
                ]
                .concat(),
            ),
        };
        let env = if self.mgr == Mgr::Apt { APT_ENV } else { &[] };
        let (code, out) = run_combined(cmd, &refs(&args), env)?;
        if code != 0 {
            return Err(format!(
                "exit {code}: {}",
                qh_patch::common::tail(&out, 6).join(" | ")
            ));
        }
        // apt-get update exits 0 when some sources fail ("W: Failed to fetch", "E: … not signed")
        let problems: Vec<String> = out
            .lines()
            .filter(|l| {
                l.starts_with("W: Failed to fetch")
                    || l.starts_with("E: ")
                    || l.contains("Some index files failed")
            })
            .map(|l| l.chars().take(240).collect())
            .collect();
        Ok(if problems.is_empty() {
            String::new()
        } else {
            format!("metadata refresh incomplete: {}", problems.join(" | "))
        })
    }

    fn state(&mut self, names: &[String]) -> Result<State, String> {
        if names.is_empty() {
            return Ok(State::new());
        }
        let mut uniq: Vec<&str> = names.iter().map(String::as_str).collect();
        uniq.sort();
        uniq.dedup();
        match self.mgr {
            Mgr::Apt => {
                let mut a = vec![
                    "-W",
                    "-f",
                    "${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n",
                ];
                a.extend(uniq);
                // exit 1 when some names are unknown: the known ones are still printed
                match run_combined(DPKG_QUERY, &a, &[])? {
                    (0 | 1, o) => Ok(plan::parse_dpkg_query(&o)),
                    (c, o) => Err(format!("dpkg-query exit {c}: {}", o.trim())),
                }
            }
            Mgr::Dnf(_) => {
                let mut a = vec![
                    "-q",
                    "--qf",
                    "%{NAME}\t%{ARCH}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n",
                ];
                a.extend(uniq);
                run_combined(RPM, &a, &[]).map(|(_, o)| plan::parse_rpm_query(&o))
            }
        }
    }

    fn simulate(
        &mut self,
        req: &Request,
        t: &[PackageSpec],
        autoremove: bool,
        allowed: &[String],
        before: &State,
    ) -> Result<Vec<PlanEntry>, SimError> {
        match self.mgr {
            Mgr::Apt => {
                let args = self.apt_cmd(req, t, autoremove, true);
                let (code, out) =
                    run_combined(APT_GET, &refs(&args), APT_ENV).map_err(|e| SimError {
                        not_found: vec![],
                        message: e,
                        rule: None,
                    })?;
                if code != 0 {
                    return Err(SimError {
                        not_found: plan::apt_not_found(&out),
                        message: out,
                        rule: None,
                    });
                }
                let mut p = plan::parse_apt_sim(&out, req.purge);
                // origins of every version to be installed, in one apt-cache call
                let queries: Vec<String> = p
                    .iter()
                    .filter(|e| !e.op.removes())
                    .map(|e| match &e.arch {
                        Some(a) if a != "all" && out.contains(&format!("Inst {}:{a} ", e.name)) => {
                            format!("{}:{a}", e.name)
                        }
                        _ => e.name.clone(),
                    })
                    .collect();
                if !queries.is_empty() {
                    let mut a = self
                        .overlay
                        .as_ref()
                        .map(|o| o.opts.clone())
                        .unwrap_or_default();
                    a.push("policy".into());
                    a.extend(queries.iter().cloned());
                    let pol = run_combined(APT_CACHE, &refs(&a), &[])
                        .map(|(_, o)| o)
                        .unwrap_or_default();
                    let origins = plan::apt_origins(&pol);
                    for (e, q) in p.iter_mut().filter(|e| !e.op.removes()).zip(queries.iter()) {
                        e.origin =
                            e.to.as_deref()
                                .and_then(|v| plan::pick_origin(&origins, q, v, allowed));
                    }
                }
                Ok(p)
            }
            Mgr::Dnf(dnf) => {
                let mut args = vec!["--assumeno".to_string()];
                args.extend(self.dnf_base(req, autoremove || req.autoremove));
                args.push(match req.action {
                    Action::Install => "install".into(),
                    Action::Remove => "remove".into(),
                });
                args.extend(self.dnf_targets(req, t));
                let (_, out) = run_combined(dnf, &refs(&args), &[]).map_err(|e| SimError {
                    not_found: vec![],
                    message: e,
                    rule: None,
                })?;
                let nf = plan::dnf_not_found(&out);
                if !nf.is_empty() {
                    return Err(SimError {
                        not_found: nf,
                        message: out,
                        rule: None,
                    });
                }
                let rows = plan::parse_dnf_table(&out);
                if rows.is_empty() && !plan::dnf_nothing(&out) {
                    return Err(SimError {
                        not_found: vec![],
                        message: out,
                        rule: None,
                    });
                }
                Ok(plan::dnf_plan(rows, before))
            }
        }
    }

    fn facts(&mut self, p: &[PlanEntry]) -> Facts {
        let mut f = Facts {
            uname_r: uname_r(),
            ..Default::default()
        };
        let removed: Vec<&str> = p
            .iter()
            .filter(|e| e.op.removes())
            .map(|e| e.name.as_str())
            .collect();
        if removed.is_empty() {
            return f;
        }
        match self.mgr {
            Mgr::Apt => {
                let mut a = vec!["-W", "-f", "${Package}\t${Essential}\t${Priority}\n"];
                a.extend(removed);
                if let Ok((_, o)) = run_combined(DPKG_QUERY, &a, &[]) {
                    f.essential = plan::parse_dpkg_essential(&o);
                }
            }
            Mgr::Dnf(_) => {
                // dnf's own protected list (/etc/dnf/protected.d/*.conf)
                for e in std::fs::read_dir("/etc/dnf/protected.d")
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    for l in std::fs::read_to_string(e.path())
                        .unwrap_or_default()
                        .lines()
                    {
                        let l = l.trim();
                        if !l.is_empty() && !l.starts_with('#') {
                            f.essential.insert(l.to_string());
                        }
                    }
                }
            }
        }
        f
    }

    fn execute(&mut self, req: &Request, t: &[PackageSpec]) -> (bool, String) {
        let r = match self.mgr {
            Mgr::Apt => {
                // never --autoremove in a real run: the orphans of this removal are already
                // among the targets (run.rs), the host's older orphans are not touched
                let args = self.apt_cmd(req, t, false, false);
                run_combined(APT_GET, &refs(&args), APT_ENV)
            }
            Mgr::Dnf(dnf) => {
                let mut args = vec!["-y".to_string()];
                args.extend(self.dnf_base(req, req.autoremove));
                args.push(match req.action {
                    Action::Install => "install".into(),
                    Action::Remove => "remove".into(),
                });
                args.extend(self.dnf_targets(req, t));
                run_combined(dnf, &refs(&args), &[])
            }
        };
        match r {
            Ok((code, out)) => (code == 0, out),
            Err(e) => (false, e),
        }
    }

    fn orphans(&mut self) -> BTreeSet<String> {
        if self.mgr != Mgr::Apt {
            return BTreeSet::new();
        }
        let mut a = self.apt_base();
        a.extend(["-s".to_string(), "autoremove".to_string()]);
        run_combined(APT_GET, &refs(&a), APT_ENV)
            .map(|(_, o)| {
                plan::parse_apt_sim(&o, false)
                    .into_iter()
                    .map(|e| e.name)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn reboot_required(&self) -> bool {
        !qh_patch::kernel::check(Path::new("/")).reasons.is_empty()
    }

    fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String> {
        let mins = delay_secs.div_ceil(60).max(1);
        let sd = ["/usr/sbin/shutdown", "/sbin/shutdown"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .ok_or("shutdown not found")?;
        let (code, out) = run_combined(
            sd,
            &["-r", &format!("+{mins}"), &format!("qhagent: {reason}")],
            &[],
        )?;
        if code != 0 {
            return Err(format!("shutdown exit {code}: {}", out.trim()));
        }
        Ok(
            (chrono::Utc::now() + chrono::Duration::minutes(mins as i64))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::parse;
    use serde_json::json;

    #[test]
    fn command_lines() {
        let l = Linux {
            mgr: Mgr::Apt,
            lock_timeout: "DPkg::Lock::Timeout=600".into(),
            overlay: None,
            enable_repos: vec![],
        };
        let req = parse(
            Action::Remove,
            &json!({"packages": ["bash"], "purge": true}),
        )
        .unwrap();
        let real = l.apt_cmd(&req, &req.packages, false, false);
        assert!(
            !real.iter().any(|a| a.starts_with("--allow") || a == "-s"),
            "{real:?}"
        );
        assert_eq!(&real[real.len() - 2..], ["purge", "bash"]);
        let sim = l.apt_cmd(&req, &req.packages, true, true);
        assert!(sim.contains(&"-s".to_string()) && sim.contains(&"--autoremove".to_string()));
        let req = parse(Action::Install, &json!({"packages": [{"name": "nginx", "version": "1.24.0-2", "arch": "amd64"}], "allow_downgrade": true, "install_recommends": false})).unwrap();
        let real = l.apt_cmd(&req, &req.packages, false, false);
        assert!(
            real.contains(&"--allow-downgrades".to_string())
                && real.contains(&"--no-install-recommends".to_string())
        );
        assert_eq!(real.last().unwrap(), "nginx:amd64=1.24.0-2");
        let d = Linux {
            mgr: Mgr::Dnf("/usr/bin/dnf"),
            enable_repos: vec!["fedora".into()],
            ..l
        };
        assert_eq!(
            d.dnf_targets(&req, &req.packages),
            vec!["nginx-1.24.0-2.amd64"]
        );
        let b = d.dnf_base(&req, false);
        assert!(
            b.contains(&"--enablerepo=fedora".to_string())
                && b.contains(&"--setopt=clean_requirements_on_remove=False".to_string())
        );
    }
}
