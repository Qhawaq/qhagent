//! Output of the `patch-os` plugin, action `scan` (format `qh-patch-scan/1`, manifest output "json").
//!
//! One document per host and package manager: which OS updates are installable *now* from the
//! sources the host is configured with, which of them are security updates, and whether the host
//! is waiting for a reboot. It is a point-in-time state, not an inventory: the server joins it
//! with the software BOM on `bom_ref` (`host:<hostname>`) and on (name, arch).
//!
//! Classification is never guessed: `security = None` means "the source does not say"
//! (third-party repository, repository without advisories), not "not a security update".
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "qh-patch-scan/1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    /// Scan complete, package metadata fresh (or online search).
    #[default]
    Ok,
    /// Scan complete but the local package metadata is older than the threshold: updates
    /// published since then are missing. "0 updates" from a stale scan means nothing.
    Stale,
    /// Scan complete but a secondary query failed (e.g. advisories): classification incomplete.
    Partial,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateAction {
    /// A newer version replaces the installed one.
    Upgrade,
    /// A package not installed yet, pulled in by an upgrade (e.g. a new kernel ABI).
    Install,
    /// A package the upgrade would remove.
    Remove,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateState {
    /// Installed by a normal full upgrade.
    Ready,
    /// The package is on hold (dpkg hold / versionlock): the upgrade will skip it.
    Held,
    /// Upgradable but the resolver keeps it back (dependency conflict).
    KeptBack,
    /// Ubuntu phased update not yet offered to this host.
    Phased,
    /// Windows: optional update, offered only on request (BrowseOnly).
    Optional,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Metadata {
    /// When the package metadata was last refreshed (RFC 3339), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_secs: Option<i64>,
    /// How `refreshed` was obtained (e.g. "update-success-stamp", "repomd.xml", "wua-last-search").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Older than the stale threshold (or unknown age on an offline scan).
    pub stale: bool,
    /// Windows: online search against the update service (true) or local cache (false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// Windows: update service searched ("windows-update", "microsoft-update", "wsus", ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Windows: last successful installation reported by the agent (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_install_success: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AutoUpdate {
    /// Automatic installation of updates is configured. None = cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// "unattended-upgrades", "dnf-automatic", "windows-update", ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    /// Raw settings the decision is based on (config keys, policy values).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub detail: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Reboot {
    pub required: bool,
    /// Machine-readable reasons: "kernel", "reboot-required-file", "needs-restarting",
    /// "wua", "cbs".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    /// Packages that asked for the reboot, when the OS says (Debian/Ubuntu, RHEL).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_kernel: Option<String>,
    /// Newest installed kernel of the same flavour as the running one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_kernel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Summary {
    pub total: u32,
    /// `security == Some(true)`.
    pub security: u32,
    /// `security == None`: the source does not classify these.
    pub unclassified: u32,
    /// Updates a normal upgrade would not install now (held, kept back, phased, optional).
    pub deferred: u32,
    /// Vendor severity → count, security updates only (e.g. "Critical": 2, "Important": 5).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_severity: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Update {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Installed version (None for `install`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
    /// Version the update brings (None for `remove`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<String>,
    pub action: UpdateAction,
    pub state: UpdateState,
    /// Some(true) security, Some(false) not security, None the source does not say.
    pub security: Option<bool>,
    /// Vendor severity as published ("Critical", "Important", "Moderate", "Low").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Vendor classification: "security", "bugfix", "enhancement" (dnf); "security",
    /// "critical", "definition", "driver", "feature-pack", "update-rollup", "update",
    /// "upgrade", "tool", "service-pack" (Windows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classification: Vec<String>,
    /// Why `security` has its value: "pocket" (apt suite *-security), "superseded" (apt: a
    /// security version between installed and available), "advisory" (dnf updateinfo),
    /// "msrc" (Windows category/severity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_basis: Option<String>,
    /// Advisory ids: RHSA/ALSA/RLSA/FEDORA-…, MSRC bulletins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    /// Where the available version comes from ("Ubuntu:24.04/noble-security", repo id).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    /// Source package (Debian `Source:`, rpm SOURCERPM name): the CVE aggregation key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_required: Option<bool>,
    // --- Windows Update ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kb: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u32>,
    /// Publication date (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloaded: Option<bool>,
}

impl Update {
    pub fn new(name: impl Into<String>, action: UpdateAction) -> Self {
        Self {
            name: name.into(),
            arch: None,
            installed: None,
            available: None,
            action,
            state: UpdateState::Ready,
            security: None,
            severity: None,
            classification: Vec::new(),
            security_basis: None,
            advisories: Vec::new(),
            cves: Vec::new(),
            origins: Vec::new(),
            source_package: None,
            reboot_required: None,
            title: None,
            kb: Vec::new(),
            update_id: None,
            revision: None,
            released: None,
            size_bytes: None,
            downloaded: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PatchScan {
    pub schema: String,
    /// Same key as `metadata.component.bom-ref` of the inventory BOMs.
    pub bom_ref: String,
    pub hostname: String,
    pub agent_id: String,
    pub os: String,
    pub arch: String,
    pub timestamp: String,
    /// "apt", "dnf", "dnf5", "wua".
    pub manager: String,
    pub status: ScanStatus,
    pub metadata: Metadata,
    pub auto_update: AutoUpdate,
    pub reboot: Reboot,
    pub summary: Summary,
    pub updates: Vec<Update>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub collection_ms: u64,
}

impl PatchScan {
    /// Recompute `summary` from `updates`.
    pub fn summarize(&mut self) {
        let mut s = Summary::default();
        for u in &self.updates {
            s.total += 1;
            match u.security {
                Some(true) => {
                    s.security += 1;
                    let sev = u.severity.clone().unwrap_or_else(|| "unspecified".into());
                    *s.by_severity.entry(sev).or_default() += 1;
                }
                None => s.unclassified += 1,
                Some(false) => {}
            }
            if u.state != UpdateState::Ready {
                s.deferred += 1;
            }
        }
        self.summary = s;
    }
}

// ====================================================================== diagnosis

pub const DIAG_SCHEMA: &str = "qh-patch-diagnosis/1";
pub const REPAIR_SCHEMA: &str = "qh-patch-repair/1";
pub const INSTALL_SCHEMA: &str = "qh-patch-install/1";

/// Highest repair level. 1 soft, 2 reset caches/components, 3 component store / package db,
/// 4 in-place reinstall from verified media (Windows only).
pub const MAX_LEVEL: u8 = 4;

/// What blocks updates on this host. Each category maps to the repair level that addresses it;
/// level 0 = the agent cannot fix it (network, disk, antivirus, another package manager running).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    /// Another package manager / installer is running (wait, never kill).
    Busy,
    /// dpkg interrupted, packages unpacked but not configured.
    Interrupted,
    /// Unmet dependencies / broken packages.
    BrokenDeps,
    /// Package lists / repository metadata corrupt or missing.
    Metadata,
    /// Package metadata older than the threshold (refresh not running).
    MetadataStale,
    /// RPM database damaged.
    RpmDb,
    /// Windows Update related service disabled.
    ServiceDisabled,
    /// Windows Update datastore / download cache / catroot2 damaged, or the search hangs.
    Cache,
    /// Windows component store (WinSxS/CBS) corrupt.
    ComponentStore,
    /// A reboot is pending and blocks servicing.
    PendingReboot,
    /// Update source unreachable, proxy, TLS.
    Network,
    /// Not enough free disk space.
    DiskSpace,
    /// Something outside the update stack blocks it (antivirus, permissions, sharing violation).
    External,
    /// Servicing timeout: device too slow / overloaded.
    Resources,
    /// Failure without a known signature.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub fault: Fault,
    /// Repair level that addresses it (0 = not repairable by the agent).
    pub level: u8,
    /// What was observed (command output, error code, file).
    pub evidence: String,
    /// Error code when there is one (HRESULT "0x800F081F", exit code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// What a human should do when the agent cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Diagnosis {
    pub schema: String,
    pub bom_ref: String,
    pub hostname: String,
    pub agent_id: String,
    pub os: String,
    pub manager: String,
    pub timestamp: String,
    /// No finding with level > 0 and no blocking level-0 finding.
    pub healthy: bool,
    /// Highest level among repairable findings (0 = nothing the agent can repair).
    pub recommended_level: u8,
    pub findings: Vec<Finding>,
    /// Checks that could not run, e.g. `component-store`: `healthy` says nothing about them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Raw facts the findings are based on (service states, free space, last errors…).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub collection_ms: u64,
}

impl Diagnosis {
    /// Recompute `healthy` and `recommended_level` from the findings.
    pub fn conclude(&mut self) {
        self.findings
            .sort_by_key(|f| (std::cmp::Reverse(f.level), f.fault));
        self.recommended_level = self.findings.iter().map(|f| f.level).max().unwrap_or(0);
        self.healthy = self
            .findings
            .iter()
            .all(|f| f.level == 0 && !f.fault.blocking());
    }
    pub fn has(&self, f: Fault) -> bool {
        self.findings.iter().any(|x| x.fault == f)
    }
    /// Findings the agent cannot repair and that block updates.
    pub fn blockers(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.level == 0 && f.fault.blocking())
            .collect()
    }
}

impl Fault {
    /// Level-0 faults that stop updates (as opposed to informational ones).
    pub fn blocking(self) -> bool {
        matches!(
            self,
            Fault::Busy
                | Fault::Network
                | Fault::DiskSpace
                | Fault::External
                | Fault::PendingReboot
                | Fault::Resources
        )
    }
}

// ====================================================================== repair

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RepairOutcome {
    /// Nothing to repair.
    Healthy,
    /// Problems found before, none after.
    Fixed,
    /// Levels exhausted (up to the allowed maximum) and problems remain.
    NotFixed,
    /// Only causes the agent cannot fix (network, disk, antivirus…): nothing was touched.
    NotRepairable,
    /// A reboot is needed to continue (scheduled if the job allowed it).
    NeedsReboot,
    /// The diagnosis asks for a level above the one the job allows: see `next_level`.
    NeedsHigherLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepairStep {
    pub level: u8,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// Where the previous state was moved (never deleted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepairReport {
    pub schema: String,
    pub bom_ref: String,
    pub hostname: String,
    pub agent_id: String,
    pub os: String,
    pub manager: String,
    pub timestamp: String,
    pub max_level: u8,
    pub outcome: RepairOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_level: Option<u8>,
    pub levels_run: Vec<u8>,
    pub steps: Vec<RepairStep>,
    pub before: Diagnosis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Diagnosis>,
    pub reboot_required: bool,
    /// RFC 3339 time of the scheduled reboot, if the job allowed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_scheduled: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

// ====================================================================== install

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ItemResult {
    Installed,
    Failed,
    /// Not attempted (held, phased, optional, driver… or excluded by the selection).
    Skipped,
    /// Requested by name/KB but not among the available updates.
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kb: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    pub result: ItemResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum InstallOutcome {
    NothingToDo,
    Ok,
    /// Some items installed, some failed.
    Partial,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallReport {
    pub schema: String,
    pub bom_ref: String,
    pub hostname: String,
    pub agent_id: String,
    pub os: String,
    pub manager: String,
    pub timestamp: String,
    /// "security", "all" or "list".
    pub selection: String,
    pub outcome: InstallOutcome,
    pub items: Vec<InstallItem>,
    /// Summary of the scan before and after the installation.
    pub before: Summary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Summary>,
    /// Automatic repair run because the update stack was broken (before or after a failure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<RepairReport>,
    pub reboot_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_scheduled: Option<String>,
    /// Last lines of the package manager output (failures are explained here).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_tail: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_summary() {
        let mut s = PatchScan {
            schema: SCHEMA.into(),
            manager: "apt".into(),
            ..Default::default()
        };
        let mut a = Update::new("libc6", UpdateAction::Upgrade);
        a.security = Some(true);
        let mut b = Update::new("tmux", UpdateAction::Upgrade);
        b.security = Some(false);
        b.state = UpdateState::Phased;
        let c = Update::new("docker-ce", UpdateAction::Upgrade);
        s.updates = vec![a, b, c];
        s.summarize();
        assert_eq!(
            (
                s.summary.total,
                s.summary.security,
                s.summary.unclassified,
                s.summary.deferred
            ),
            (3, 1, 1, 1)
        );
        assert_eq!(s.summary.by_severity["unspecified"], 1);
        let j = serde_json::to_value(&s).unwrap();
        assert_eq!(j["updates"][1]["state"], "phased");
        assert_eq!(j["updates"][2]["security"], serde_json::Value::Null);
        assert!(
            j["updates"][0].get("kb").is_none(),
            "empty fields are omitted"
        );
        let back: PatchScan = serde_json::from_value(j).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn diagnosis_conclusion() {
        let f = |fault, level| Finding {
            fault,
            level,
            evidence: String::new(),
            code: None,
            hint: None,
        };
        let mut d = Diagnosis {
            findings: vec![f(Fault::MetadataStale, 1)],
            ..Default::default()
        };
        d.conclude();
        assert_eq!((d.healthy, d.recommended_level), (false, 1));
        d.findings = vec![f(Fault::PendingReboot, 0)];
        d.conclude();
        assert_eq!(
            (d.healthy, d.recommended_level),
            (false, 0),
            "pending reboot blocks"
        );
        assert_eq!(d.blockers().len(), 1);
        d.findings = vec![
            f(Fault::Cache, 2),
            f(Fault::ComponentStore, 3),
            f(Fault::Network, 0),
        ];
        d.conclude();
        assert_eq!(
            (d.recommended_level, d.findings[0].fault),
            (3, Fault::ComponentStore)
        );
        assert_eq!(
            serde_json::to_value(Fault::ComponentStore).unwrap(),
            "component-store"
        );
        d.findings.clear();
        d.conclude();
        assert!(d.healthy);
    }
}
