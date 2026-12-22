//! Contract of the `pkg` plugin (application software install / remove), format `qh-pkg-result/1`.
//!
//! * Jobs carry a list of [`PackageSpec`]. On Linux only `name`, `version`, `arch` are used; the
//!   Windows fields (`installer`, `detect`) are fixed here so the server can build jobs for both
//!   OSes with one type. Installer files are identified by SHA-256 *inside the signed job*: a
//!   compromised server or share cannot swap them.
//! * The plugin always simulates first, checks the plan against the host policy, and only then
//!   executes exactly that plan. The [`PkgReport`] carries the plan, what the policy rejected and
//!   the verified per-package result.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use serde::{Deserialize, Serialize};

pub const RESULT_SCHEMA: &str = "qh-pkg-result/1";

/// One package asked for by the job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    /// Linux: package name (`htop`, `libssl3`). Windows: catalogue id of the package.
    pub name: String,
    /// Exact version. Linux: Debian/RPM version (`3.3.0-4`, `1:2.3-1.el9`). Absent = candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Linux multiarch (`i386`, `x86_64`…). Absent = native.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Windows only: the installer to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<WinInstaller>,
    /// Windows only: how to tell that the package is installed (before and after).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect: Option<WinDetect>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InstallerKind {
    Msi,
    Exe,
    Msix,
}

/// Windows installer. Exactly one of `url` (internal repository or, for `source: public`, the
/// vendor) and `path` (UNC share) is set; the file is checked against `sha256` before running.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WinInstaller {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub sha256: String,
    pub kind: InstallerKind,
    /// Extra arguments (MSI: properties `NAME=value`; EXE: the vendor's silent switches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// EXE only: command line of the silent uninstaller (MSI uses the product code).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninstall_args: Vec<String>,
    /// Exit codes meaning success. Default: 0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success_codes: Vec<i32>,
    /// Exit codes meaning success, reboot required. Default: 3010, 1641.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reboot_codes: Vec<i32>,
}

/// Windows detection rule, evaluated before (already installed?) and after (did it work?).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", tag = "type", deny_unknown_fields)]
pub enum WinDetect {
    /// MSI product code `{GUID}` registered with Windows Installer.
    MsiProductCode { code: String },
    /// Uninstall registry entry: DisplayName equal (case-insensitive), DisplayVersion ≥ version.
    Uninstall {
        display_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// File present, file version ≥ version.
    File {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The sources configured on the host (the internal repository), restricted to the origins
    /// allowed by the host policy.
    #[default]
    Internal,
    /// Emergency: the public sources defined on the host (disabled), enabled for this
    /// transaction only, in addition to the internal ones.
    Public,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Install,
    Upgrade,
    Downgrade,
    Reinstall,
    Remove,
    Purge,
}

impl Op {
    pub fn removes(self) -> bool {
        matches!(self, Op::Remove | Op::Purge)
    }
}

/// Why a package is in the plan.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Asked for by the job.
    Requested,
    /// Pulled in to satisfy a dependency.
    Dependency,
    /// Removed because it depends on a package being removed, or conflicts with one being
    /// installed: the removals the job did not ask for.
    Extra,
    /// No longer needed by anything (only with `autoremove`).
    Autoremove,
}

/// One change the package manager will make.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub op: Op,
    pub reason: Reason,
    /// Where the new version comes from: apt source URI, dnf repository id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Rule {
    /// The package is not available from the sources (or not in the requested version).
    NotFound,
    /// The new version comes from an origin the host policy does not allow for this source.
    OriginNotAllowed,
    /// Essential / required / running kernel / package manager / qhagent / host list.
    Protected,
    /// Removal of packages the job did not ask for, beyond `max_extra_removals`.
    ExtraRemoval,
    /// A version older than the installed one, without `allow_downgrade`.
    Downgrade,
    /// The package manager refused the request (broken dependencies, conflicts…).
    Unresolvable,
    /// A package would change architecture (removed in one, installed in another: apt
    /// multiarch replacing `bash:amd64` with `bash:i386`).
    Crossgrade,
    /// A removal job whose transaction would install packages.
    InstallOnRemove,
    /// Windows: the installer file does not match the SHA-256 of the signed job.
    Integrity,
    /// Missing or unsafe host policy (`pkg-policy.toml`).
    Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Violation {
    pub rule: Rule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ItemResult {
    /// Installed (or upgraded/downgraded) to the planned version, verified afterwards.
    Installed,
    /// Already installed (in the requested version, if any): nothing done.
    AlreadyInstalled,
    /// Removed, verified afterwards.
    Removed,
    /// Removal asked for a package that is not installed: nothing done.
    NotInstalled,
    /// `dry_run`: would be changed as the plan says.
    Planned,
    /// The plan was rejected (see `violations`): nothing done for any package.
    Rejected,
    /// Attempted, but the state afterwards is not the planned one.
    Failed,
}

/// Result for one package of the job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PkgItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_version: Option<String>,
    /// Installed version before / after (None = not installed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    pub result: ItemResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Everything asked for was already in the requested state.
    NothingToDo,
    /// `dry_run`: plan accepted by the policy, nothing changed.
    Planned,
    /// Plan rejected by the policy or by the package manager: nothing changed.
    Rejected,
    Ok,
    /// Some packages in the planned state, some not.
    Partial,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PkgReport {
    pub schema: String,
    pub bom_ref: String,
    pub hostname: String,
    pub agent_id: String,
    pub os: String,
    /// "apt", "dnf", "dnf5", "windows".
    pub manager: String,
    pub timestamp: String,
    /// "install" or "remove".
    pub action: String,
    pub source: Source,
    /// Public (emergency) sources were enabled for this transaction.
    pub emergency: bool,
    pub dry_run: bool,
    pub outcome: Outcome,
    pub items: Vec<PkgItem>,
    /// Every change of the transaction, including dependencies and removals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plan: Vec<PlanEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<Violation>,
    /// Things the operator / report should know (e.g. packages that will not get updates from
    /// the internal repository).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    pub reboot_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_scheduled: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_tail: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spec_contract() {
        let s: PackageSpec =
            serde_json::from_value(json!({"name": "htop", "version": "3.3.0-4"})).unwrap();
        assert_eq!(s.version.as_deref(), Some("3.3.0-4"));
        let w: PackageSpec = serde_json::from_value(json!({
            "name": "7zip",
            "installer": {"url": "https://repo.lan/win/7z2409-x64.msi", "sha256": "ab".repeat(32), "kind": "msi"},
            "detect": {"type": "msi-product-code", "code": "{23170F69-40C1-2702-2409-000001000000}"}
        }))
        .unwrap();
        assert_eq!(w.installer.unwrap().kind, InstallerKind::Msi);
        assert!(matches!(w.detect, Some(WinDetect::MsiProductCode { .. })));
        assert!(serde_json::from_value::<PackageSpec>(json!({"name": "x", "evil": 1})).is_err());
        let d: WinDetect = serde_json::from_value(
            json!({"type": "uninstall", "display_name": "Notepad++ (64-bit x64)", "version": "8.7"}),
        )
        .unwrap();
        assert!(matches!(d, WinDetect::Uninstall { .. }));
        assert_eq!(
            serde_json::to_value(Source::Public).unwrap(),
            json!("public")
        );
        assert_eq!(
            serde_json::to_value(Rule::OriginNotAllowed).unwrap(),
            json!("origin-not-allowed")
        );
    }
}
