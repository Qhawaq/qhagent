//! Linux backend: repair levels and installation for apt and dnf.
//!
//! apt  L1 dpkg --configure -a, apt-get -f install, apt-get clean, apt-get update
//!      L2 package lists moved aside and downloaded again (restored if the download fails),
//!         binary caches dropped; /boot full → apt-get autoremove --purge
//!      L3 reinstall the packages dpkg --audit reports broken, then dpkg --configure -a
//! dnf  L1 dnf clean all, dnf makecache
//!      L2 rpm database copied aside, rpm --rebuilddb
//!      L3 dnf remove --duplicates (only if dnf check reports duplicates)
//!
//! Nothing is deleted that was not a cache: previous state goes to `*.qh-bak-<timestamp>`
//! (the 3 newest kept). Every apt/dpkg call is non-interactive, keeps existing config files,
//! waits for the dpkg lock instead of failing, and asks needrestart not to restart services.

use crate::install::{InstallBackend, InstallRun};
use crate::params::{InstallParams, RepairParams, Select};
use crate::repair::{Backend, step};
use qh_patch::common::{run_combined, tail};
use qh_patch::diag::{DiagParams, parse_dnf_check, parse_dpkg_audit};
use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::patch::{
    Diagnosis, Fault, ItemResult, PatchScan, RepairStep, UpdateAction, UpdateState,
};
use std::path::Path;

const APT_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("NEEDRESTART_SUSPEND", "1"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("UCF_FORCE_CONFFOLD", "1"),
];
const APT_GET: &str = "/usr/bin/apt-get";
const DPKG: &str = "/usr/bin/dpkg";
const DNF: &str = "/usr/bin/dnf";
const RPM: &str = "/usr/bin/rpm";
const KEEP_BACKUPS: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum Mgr {
    Apt,
    Dnf,
}

pub struct Linux {
    mgr: Mgr,
    lock_timeout: String,
}

impl Linux {
    pub fn new(busy_wait_secs: u64) -> Result<Self, PluginError> {
        let mgr = if qh_patch::apt::live::available() {
            Mgr::Apt
        } else if qh_patch::dnf::live::available() {
            Mgr::Dnf
        } else {
            return Err(PluginError::failed(
                "no supported package manager found (apt-get + dpkg, or dnf + rpm)",
            ));
        };
        Ok(Self {
            mgr,
            lock_timeout: format!("DPkg::Lock::Timeout={}", busy_wait_secs.max(60)),
        })
    }

    fn apt(&self, args: &[&str]) -> Result<String, String> {
        let mut a = vec![
            "-y",
            "-q",
            "-o",
            &self.lock_timeout,
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ];
        a.extend(args);
        ok(APT_GET, &a, APT_ENV)
    }
}

/// Run; Ok(output tail) on exit 0, Err(exit code + tail) otherwise.
fn ok(cmd: &str, args: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
    let (code, out) = run_combined(cmd, args, env)?;
    let t = tail(&out, 8).join(" | ");
    if code == 0 {
        Ok(t)
    } else {
        Err(format!("exit {code}: {t}"))
    }
}

fn ts() -> String {
    chrono::Utc::now().format("%Y%m%d%H%M%S").to_string()
}

/// Remove all but the newest `KEEP_BACKUPS` `<base>.qh-bak-*` siblings (they are ours).
fn prune(base: &Path) {
    let (Some(dir), Some(name)) = (base.parent(), base.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let prefix = format!("{name}.qh-bak-");
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    v.sort();
    let n = v.len().saturating_sub(KEEP_BACKUPS);
    for old in v.into_iter().take(n) {
        let _ = std::fs::remove_dir_all(&old);
    }
}

/// Package index files in a lists directory (`*_Packages`, possibly compressed).
fn count_indexes(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("_Packages"))
        .count()
}

fn apt_reset_lists(l: &Linux) -> Result<(String, Option<String>), String> {
    let lists = Path::new("/var/lib/apt/lists");
    let had = count_indexes(lists);
    let bak = format!("/var/lib/apt/lists.qh-bak-{}", ts());
    std::fs::rename(lists, &bak).map_err(|e| format!("move lists aside: {e}"))?;
    let restore = |why: String| {
        let _ = std::fs::remove_dir_all(lists);
        let _ = std::fs::rename(&bak, lists);
        Err(format!("{why} (previous lists restored)"))
    };
    if let Err(e) = std::fs::create_dir_all(lists.join("partial")) {
        return restore(format!("create lists: {e}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            lists.join("partial"),
            std::fs::Permissions::from_mode(0o700),
        );
    }
    for c in [
        "/var/cache/apt/pkgcache.bin",
        "/var/cache/apt/srcpkgcache.bin",
    ] {
        let _ = std::fs::remove_file(c);
    }
    // apt-get update exits 0 even when sources fail to download ("W: Some index files failed"):
    // never leave the host with fewer package indexes than it had
    match l.apt(&["update"]) {
        Ok(t) => {
            let got = count_indexes(lists);
            if got < had {
                return restore(format!(
                    "download incomplete: {got} of {had} package indexes ({t})"
                ));
            }
            prune(lists);
            Ok((format!("{got} package indexes downloaded: {t}"), Some(bak)))
        }
        Err(e) => restore(format!("apt-get update failed: {e}")),
    }
}

impl Backend for Linux {
    fn max_level(&self) -> u8 {
        3
    }

    fn level(
        &mut self,
        _ctx: &Ctx,
        level: u8,
        diag: &Diagnosis,
        _p: &RepairParams,
    ) -> Vec<RepairStep> {
        let mut s = Vec::new();
        match (self.mgr, level) {
            (Mgr::Apt, 1) => {
                s.push(step(1, "dpkg --configure -a", || {
                    ok(
                        DPKG,
                        &["--configure", "-a", "--force-confdef", "--force-confold"],
                        APT_ENV,
                    )
                    .map(|t| (t, None))
                }));
                s.push(step(1, "apt-get -f install", || {
                    self.apt(&["-f", "install"]).map(|t| (t, None))
                }));
                s.push(step(1, "apt-get clean", || {
                    self.apt(&["clean"]).map(|t| (t, None))
                }));
                s.push(step(1, "apt-get update", || {
                    self.apt(&["update"]).map(|t| (t, None))
                }));
            }
            (Mgr::Apt, 2) => {
                s.push(step(2, "reset package lists", || apt_reset_lists(self)));
                let boot_full = diag
                    .findings
                    .iter()
                    .any(|f| f.fault == Fault::DiskSpace && f.evidence.starts_with("/boot"));
                if boot_full {
                    s.push(step(2, "apt-get autoremove --purge (/boot full)", || {
                        self.apt(&["autoremove", "--purge"]).map(|t| (t, None))
                    }));
                }
            }
            (Mgr::Apt, 3) => {
                let broken = qh_patch::common::run_combined(DPKG, &["--audit"], &[])
                    .map(|(_, o)| parse_dpkg_audit(&o))
                    .unwrap_or_default();
                if broken.is_empty() {
                    s.push(step(3, "reinstall broken packages", || {
                        Ok(("dpkg --audit reports nothing to reinstall".into(), None))
                    }));
                } else {
                    let mut args = vec!["install", "--reinstall"];
                    args.extend(broken.iter().map(String::as_str));
                    s.push(step(
                        3,
                        &format!("apt-get install --reinstall {}", broken.join(" ")),
                        || self.apt(&args).map(|t| (t, None)),
                    ));
                }
                s.push(step(3, "dpkg --configure -a", || {
                    ok(
                        DPKG,
                        &["--configure", "-a", "--force-confdef", "--force-confold"],
                        APT_ENV,
                    )
                    .map(|t| (t, None))
                }));
            }
            (Mgr::Dnf, 1) => {
                s.push(step(1, "dnf clean all", || {
                    ok(DNF, &["-y", "clean", "all"], &[]).map(|t| (t, None))
                }));
                s.push(step(1, "dnf makecache", || {
                    ok(DNF, &["-y", "makecache"], &[]).map(|t| (t, None))
                }));
            }
            (Mgr::Dnf, 2) => {
                s.push(step(2, "rpm --rebuilddb", || {
                    let bak = format!("/var/lib/rpm.qh-bak-{}", ts());
                    ok("/bin/cp", &["-a", "/var/lib/rpm", &bak], &[])
                        .map_err(|e| format!("backup of /var/lib/rpm: {e}"))?;
                    prune(Path::new("/var/lib/rpm"));
                    ok(RPM, &["--rebuilddb"], &[]).map(|t| (t, Some(bak)))
                }));
            }
            (Mgr::Dnf, 3) => {
                let (dups, _) = qh_patch::common::run_combined(DNF, &["-C", "-q", "check"], &[])
                    .map(|(_, o)| parse_dnf_check(&o))
                    .unwrap_or_default();
                if dups.is_empty() {
                    s.push(step(3, "dnf remove --duplicates", || {
                        Ok(("no duplicates reported by dnf check".into(), None))
                    }));
                } else {
                    s.push(step(3, "dnf remove --duplicates", || {
                        ok(DNF, &["-y", "remove", "--duplicates"], &[]).map(|t| (t, None))
                    }));
                }
            }
            _ => {}
        }
        s
    }

    fn diagnose(&mut self, ctx: &Ctx, p: &DiagParams) -> Result<Diagnosis, PluginError> {
        qh_patch::diag::diagnose(ctx, p)
    }

    fn busy(&self) -> bool {
        !qh_patch::diag::linux::busy().is_empty()
    }

    fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String> {
        let mins = delay_secs.div_ceil(60).max(1);
        let when = format!("+{mins}");
        let msg = format!("qhagent: {reason}");
        let sd = ["/usr/sbin/shutdown", "/sbin/shutdown"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .ok_or("shutdown not found")?;
        ok(sd, &["-r", &when, &msg], &[])?;
        Ok(
            (chrono::Utc::now() + chrono::Duration::minutes(mins as i64))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
    }
}

impl InstallBackend for Linux {
    fn refresh(&mut self) -> Result<(), String> {
        match self.mgr {
            Mgr::Apt => self.apt(&["update"]).map(|_| ()),
            Mgr::Dnf => ok(DNF, &["-y", "makecache"], &[]).map(|_| ()),
        }
    }

    fn install(&mut self, ctx: &Ctx, p: &InstallParams, scan: &PatchScan) -> InstallRun {
        let mut run = InstallRun::default();
        let native = ok(DPKG, &["--print-architecture"], &[]).unwrap_or_default();
        // what will be attempted, what is skipped and why
        let mut targets: Vec<String> = Vec::new();
        for u in &scan.updates {
            let wanted = match p.select {
                Select::Security => u.security == Some(true),
                Select::All => true,
                Select::List => p.names.iter().any(|n| {
                    n == &u.name
                        || u.arch
                            .as_ref()
                            .is_some_and(|a| *n == format!("{}:{a}", u.name))
                }),
            };
            if !wanted || u.action == UpdateAction::Install {
                continue; // new packages come in as dependencies of the upgrades
            }
            let skip = match (u.action, u.state) {
                (UpdateAction::Remove, _) => Some("removal: only with allow_remove and select=all"),
                (_, UpdateState::Held) => Some("package on hold"),
                (_, UpdateState::Phased) => Some("phased update not yet offered to this host"),
                _ => None,
            };
            let mut item = crate::install::item_from(u);
            if let Some(why) = skip {
                item.result = ItemResult::Skipped;
                item.detail = Some(why.into());
            } else {
                let q = match (&u.arch, self.mgr) {
                    (Some(a), Mgr::Apt) if a != &native && a != "all" => format!("{}:{a}", u.name),
                    _ => u.name.clone(),
                };
                if !targets.contains(&q) {
                    targets.push(q);
                }
            }
            run.items.push(item);
        }
        if p.select == Select::List {
            for n in &p.names {
                let base = n.split(':').next().unwrap_or(n);
                if !scan.updates.iter().any(|u| u.name == base) {
                    run.items.push(crate::install::not_found(n));
                }
            }
        }
        if targets.is_empty() {
            return run;
        }
        ctx.progress(50, format!("installing {} packages", targets.len()));
        let (cmd, args): (&str, Vec<String>) = match (self.mgr, p.select) {
            (Mgr::Apt, Select::All) => (
                APT_GET,
                if p.allow_remove {
                    vec!["dist-upgrade".into()]
                } else {
                    vec!["upgrade".into(), "--with-new-pkgs".into()]
                },
            ),
            (Mgr::Apt, _) => (
                APT_GET,
                [
                    vec!["install".into(), "--only-upgrade".into()],
                    targets.clone(),
                ]
                .concat(),
            ),
            (Mgr::Dnf, Select::All) => (DNF, vec!["-y".into(), "upgrade".into()]),
            (Mgr::Dnf, Select::Security) => (
                DNF,
                vec!["-y".into(), "upgrade".into(), "--security".into()],
            ),
            (Mgr::Dnf, Select::List) => (
                DNF,
                [vec!["-y".into(), "upgrade".into()], targets.clone()].concat(),
            ),
        };
        let mut full: Vec<String> = Vec::new();
        if self.mgr == Mgr::Apt {
            full.extend(
                [
                    "-y",
                    "-q",
                    "-o",
                    &self.lock_timeout,
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                ]
                .map(String::from),
            );
        }
        full.extend(args);
        let refs: Vec<&str> = full.iter().map(String::as_str).collect();
        let env: &[(&str, &str)] = if self.mgr == Mgr::Apt { APT_ENV } else { &[] };
        match run_combined(cmd, &refs, env) {
            Ok((code, out)) => {
                run.log = out;
                run.attempted = true;
                if code != 0 {
                    run.failed = Some(format!(
                        "{} exited with {code}",
                        Path::new(cmd)
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                    ));
                }
            }
            Err(e) => run.failed = Some(e),
        }
        run
    }

    fn rescan(&mut self, ctx: &Ctx) -> Result<PatchScan, PluginError> {
        qh_patch::scan_with(ctx, &qh_patch::ScanParams::default())
    }
}
