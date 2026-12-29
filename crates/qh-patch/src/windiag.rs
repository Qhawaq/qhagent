//! Windows Update diagnosis: one PowerShell 5.1 call collects facts, `classify` (pure,
//! unit-tested on every OS) turns them into findings.
//!
//! Facts: start type and state of the update services, free space on the system drive, the
//! pending-reboot markers, WUA installation history (HRESULT of recent failures), component
//! store health (`Repair-WindowsImage -CheckHealth`: language-independent enum), last CBS.log
//! errors, and a live search run in a child process with a time limit: a search that never
//! returns is the classic "Windows Update stuck" symptom (damaged datastore).

use crate::diag::{Found, finding, hresult_finding, parse_hresult};
use qh_protocol::patch::Fault;
use serde_json::Value;

pub const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
# keep stdout for the JSON result: warnings ("Waiting for service … to stop") and progress would precede it
$WarningPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'; $InformationPreference = 'SilentlyContinue'
$online = __ONLINE__
$timeout = __TIMEOUT__
$r = [ordered]@{ errors = @() }
function D($d) {
  if ($null -eq $d -or $d -is [DBNull]) { return $null }
  try { $u = ([datetime]$d).ToUniversalTime(); if ($u.Year -lt 1990) { return $null }; return $u.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}
$svc = [ordered]@{}
foreach ($n in 'wuauserv','bits','cryptsvc','trustedinstaller','msiserver','usosvc','waasmedicsvc') {
  try {
    $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    $svc[$n] = [ordered]@{ start = [int]$k.Start; status = $(if ($s) { [string]$s.Status } else { 'missing' }) }
  } catch { $svc[$n] = [ordered]@{ start = -1; status = 'missing' } }
}
$r.services = $svc
try { $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"; $r.free_bytes = [int64]$d.FreeSpace } catch { $r.errors += "disk: $($_.Exception.Message)" }
$r.reboot_cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$r.reboot_wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
try { $r.reboot_wua = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { $r.errors += "SystemInfo: $($_.Exception.Message)" }
$r.pending_xml = Test-Path "$env:SystemRoot\WinSxS\pending.xml"
try {
  $au = New-Object -ComObject Microsoft.Update.AutoUpdate
  $r.last_search = D $au.Results.LastSearchSuccessDate
  $r.last_install = D $au.Results.LastInstallationSuccessDate
} catch { $r.errors += "AutoUpdate: $($_.Exception.Message)" }
try {
  $q = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $q.GetTotalHistoryCount()
  $h = New-Object System.Collections.ArrayList
  if ($n -gt 0) {
    foreach ($e in $q.QueryHistory(0, [Math]::Min($n, 50))) {
      [void]$h.Add([ordered]@{ date = D $e.Date; op = [int]$e.Operation; rc = [int]$e.ResultCode; hr = ('0x{0:X8}' -f $e.HResult); title = [string]$e.Title })
    }
  }
  $r.history = @($h)
} catch { $r.errors += "history: $($_.Exception.Message)" }
try { $r.image_health = [string](Repair-WindowsImage -Online -CheckHealth).ImageHealthState } catch { $r.errors += "CheckHealth: $($_.Exception.Message)" }
try {
  $cbs = "$env:SystemRoot\Logs\CBS\CBS.log"
  if (Test-Path $cbs) { $r.cbs_errors = @(Get-Content $cbs -Tail 4000 | Select-String -SimpleMatch ', Error ' | Select-Object -Last 5 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length)) }) }
} catch { $r.errors += "CBS.log: $($_.Exception.Message)" }
if ($online) {
  $job = Start-Job -ScriptBlock {
    try {
      $s = New-Object -ComObject Microsoft.Update.Session; $s.ClientApplicationID = 'qhagent'
      $q = $s.CreateUpdateSearcher(); $q.Online = $true
      $res = $q.Search('IsInstalled=0 and IsHidden=0')
      [ordered]@{ ok = $true; rc = [int]$res.ResultCode; count = [int]$res.Updates.Count } | ConvertTo-Json -Compress
    } catch { [ordered]@{ ok = $false; hr = ('0x{0:X8}' -f $_.Exception.HResult); msg = [string]$_.Exception.Message } | ConvertTo-Json -Compress }
  }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  if (Wait-Job $job -Timeout $timeout) { $r.search = [string](Receive-Job $job) } else { Stop-Job $job; $r.search = '{"ok":false,"hang":true}' }
  $r.search_secs = [int]$sw.Elapsed.TotalSeconds
  Remove-Job $job -Force
}
$r | ConvertTo-Json -Compress -Depth 5
"#;

pub fn script(online: bool, timeout_secs: u64) -> String {
    PS_SCRIPT
        .replace("__ONLINE__", if online { "$true" } else { "$false" })
        .replace("__TIMEOUT__", &timeout_secs.to_string())
}

/// Default start type of the services the update stack needs (2 auto, 3 manual); 4 = disabled.
pub const SERVICES: &[(&str, u8)] = &[
    ("wuauserv", 3),
    ("bits", 3),
    ("cryptsvc", 2),
    ("trustedinstaller", 3),
    ("msiserver", 3),
];

const GIB: i64 = 1024 * 1024 * 1024;
/// Monthly cumulative updates stage several GB in WinSxS and SoftwareDistribution.
pub const MIN_FREE: i64 = 10 * GIB;

fn list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(x) => vec![x],
    }
}
fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn classify(json: &str, f: &mut Found) -> Result<(), String> {
    let v: Value = serde_json::from_str(crate::common::json_payload(json))
        .map_err(|e| format!("diagnosis script output is not JSON: {e}"))?;
    f.manager = "wua".into();
    for e in list(v.get("errors")) {
        if let Some(e) = e.as_str() {
            f.warnings.push(e.to_string());
        }
    }
    // services
    if let Some(svcs) = v.get("services").and_then(Value::as_object) {
        for (name, st) in svcs {
            let start = st.get("start").and_then(Value::as_i64).unwrap_or(-1);
            let status = s(st, "status").unwrap_or("?");
            f.check(
                &format!("service:{name}"),
                format!("start={start} status={status}"),
            );
            let needed = SERVICES.iter().any(|(n, _)| n == name);
            if needed && start == 4 {
                f.add(
                    finding(
                        Fault::ServiceDisabled,
                        1,
                        format!("service {name} is disabled (Start=4)"),
                    )
                    .hint_text(
                        "re-enable it (if a GPO disables it, the GPO wins and must be changed)",
                    ),
                );
            } else if needed && start == -1 && name != "msiserver" {
                f.add(
                    finding(
                        Fault::Unknown,
                        4,
                        format!("service {name} is missing from the registry"),
                    )
                    .hint_text("the OS installation is damaged: in-place repair (level 4)"),
                );
            }
        }
    }
    // disk
    if let Some(free) = v.get("free_bytes").and_then(Value::as_i64) {
        f.check("free:system-drive", free.to_string());
        if free < MIN_FREE {
            f.add(
                finding(
                    Fault::DiskSpace,
                    0,
                    format!("system drive has {} GiB free", free / GIB),
                )
                .hint_text("at least 10 GiB are needed to stage a cumulative update"),
            );
        }
    }
    // reboot
    let reboot: Vec<&str> = [
        ("reboot_cbs", "cbs"),
        ("reboot_wu", "wu"),
        ("reboot_wua", "wua"),
    ]
    .iter()
    .filter(|(k, _)| v.get(*k).and_then(Value::as_bool) == Some(true))
    .map(|(_, n)| *n)
    .collect();
    f.check("reboot-pending", reboot.join(","));
    if !reboot.is_empty() {
        f.add(finding(Fault::PendingReboot, 0, format!("reboot pending ({})", reboot.join(", ")))
            .hint_text("restart before installing or repairing (repair can schedule it: reboot=if-required)"));
    }
    if v.get("pending_xml").and_then(Value::as_bool) == Some(true) {
        f.check("pending.xml", "present");
    }
    let last_install = s(&v, "last_install").map(str::to_string);
    for (k, key) in [
        ("last_search", "last-search-success"),
        ("last_install", "last-install-success"),
    ] {
        if let Some(t) = s(&v, k) {
            f.check(key, t);
        }
    }
    // failures after the last successful installation (older ones were evidently overcome)
    let now = chrono::Utc::now();
    let mut seen = std::collections::BTreeSet::new();
    for e in list(v.get("history")) {
        let rc = e.get("rc").and_then(Value::as_i64).unwrap_or(0);
        let op = e.get("op").and_then(Value::as_i64).unwrap_or(0);
        let date = s(e, "date").unwrap_or("");
        if op != 1 || !(rc == 4 || rc == 5) {
            continue; // install operations that failed (4) or were aborted (5)
        }
        if last_install.as_deref().is_some_and(|li| date <= li) {
            continue;
        }
        if chrono::DateTime::parse_from_rfc3339(date)
            .is_ok_and(|d| (now - d.with_timezone(&chrono::Utc)).num_days() > 30)
        {
            continue;
        }
        let Some(hr) = s(e, "hr").and_then(parse_hresult) else {
            continue;
        };
        if hr == 0 || !seen.insert(hr) {
            continue;
        }
        f.add(hresult_finding(
            hr,
            format!("{} failed on {date}", s(e, "title").unwrap_or("update")),
        ));
    }
    // component store
    if let Some(h) = s(&v, "image_health") {
        f.check("image-health", h);
        match h {
            "Repairable" => f.add(
                finding(
                    Fault::ComponentStore,
                    3,
                    "component store corrupt (CheckHealth: Repairable)",
                )
                .hint_text("DISM /RestoreHealth + SFC"),
            ),
            "NonRepairable" => f.add(
                finding(
                    Fault::ComponentStore,
                    4,
                    "component store corrupt beyond DISM repair (CheckHealth: NonRepairable)",
                )
                .hint_text("in-place repair from matching installation media (level 4)"),
            ),
            _ => {}
        }
    } else {
        // DISM does not start with the reduced token of a read-only plugin
        f.check("image-health", "not verified");
        f.unverified.push("component-store".into());
    }
    let cbs: Vec<String> = list(v.get("cbs_errors"))
        .iter()
        .filter_map(|x| x.as_str())
        .map(str::to_string)
        .collect();
    if !cbs.is_empty() {
        f.check("cbs-last-errors", cbs.join(" | "));
    }
    // live search
    if let Some(raw) = s(&v, "search") {
        let secs = v.get("search_secs").and_then(Value::as_i64).unwrap_or(0);
        let sr: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
        if sr.get("hang").and_then(Value::as_bool) == Some(true) {
            f.check("search", format!("no answer after {secs} s"));
            f.add(
                finding(
                    Fault::Cache,
                    2,
                    format!("update search did not finish in {secs} s"),
                )
                .hint_text(
                    "a search that hangs usually means a damaged datastore: reset components",
                ),
            );
        } else if sr.get("ok").and_then(Value::as_bool) == Some(true) {
            f.check(
                "search",
                format!(
                    "ok ({} updates, {secs} s)",
                    sr.get("count").and_then(Value::as_i64).unwrap_or(0)
                ),
            );
        } else {
            let hr = s(&sr, "hr").and_then(parse_hresult).unwrap_or(0);
            f.check("search", format!("failed {}", s(&sr, "hr").unwrap_or("?")));
            f.add(hresult_finding(
                hr,
                format!("update search failed: {}", s(&sr, "msg").unwrap_or("")),
            ));
        }
    }
    Ok(())
}

trait HintText {
    fn hint_text(self, h: &str) -> Self;
}
impl HintText for qh_protocol::patch::Finding {
    fn hint_text(mut self, h: &str) -> Self {
        self.hint = Some(h.to_string());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qh_protocol::patch::Diagnosis;

    fn diag(json: &str) -> Diagnosis {
        let mut f = Found::default();
        classify(json, &mut f).unwrap();
        let mut d = Diagnosis {
            findings: f.findings,
            checks: f.checks,
            unverified: f.unverified,
            ..Default::default()
        };
        d.conclude();
        d
    }

    const HEALTHY: &str = r#"{"errors":[],"services":{"wuauserv":{"start":3,"status":"Running"},"bits":{"start":3,"status":"Stopped"},"cryptsvc":{"start":2,"status":"Running"},"trustedinstaller":{"start":3,"status":"Stopped"},"msiserver":{"start":3,"status":"Stopped"},"usosvc":{"start":2,"status":"Running"},"waasmedicsvc":{"start":3,"status":"Stopped"}},"free_bytes":85899345920,"reboot_cbs":false,"reboot_wu":false,"reboot_wua":false,"pending_xml":false,"last_search":"2026-12-15T07:00:00Z","last_install":"2026-12-10T19:40:11Z","history":[{"date":"2026-12-10T19:40:11Z","op":1,"rc":2,"hr":"0x00000000","title":"KB5099999"}],"image_health":"Healthy","search":"{\"ok\":true,\"rc\":2,\"count\":3}","search_secs":41}"#;

    #[test]
    fn healthy_host() {
        let d = diag(HEALTHY);
        assert!(d.healthy && d.unverified.is_empty(), "{:?}", d.findings);
        // CheckHealth did not run: no fault, but not a clean bill either
        let d2 = diag(&HEALTHY.replace(r#""image_health":"Healthy""#, r#""image_health":null"#));
        assert_eq!((d2.healthy, d2.unverified, d2.checks["image-health"].as_str()), (true, vec!["component-store".to_string()], "not verified"));
        assert_eq!(d.checks["search"], "ok (3 updates, 41 s)");
        assert_eq!(d.checks["service:wuauserv"], "start=3 status=Running");
    }

    #[test]
    fn broken_host() {
        let today = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let j = HEALTHY
            .replace(r#""wuauserv":{"start":3"#, r#""wuauserv":{"start":4"#)
            .replace(r#""free_bytes":85899345920"#, r#""free_bytes":4294967296"#)
            .replace(r#""reboot_cbs":false"#, r#""reboot_cbs":true"#)
            .replace(r#""image_health":"Healthy""#, r#""image_health":"Repairable""#)
            .replace(
                r#""history":[{"date":"2026-12-10T19:40:11Z","op":1,"rc":2,"hr":"0x00000000","title":"KB5099999"}]"#,
                &format!(r#""history":[{{"date":"{today}","op":1,"rc":4,"hr":"0x800F081F","title":"KB5100000"}},{{"date":"{today}","op":1,"rc":4,"hr":"0x800F081F","title":"KB5100000"}},{{"date":"2026-11-01T00:00:00Z","op":1,"rc":4,"hr":"0x80070002","title":"old, superseded by a later success"}}]"#),
            )
            .replace(r#""search":"{\"ok\":true,\"rc\":2,\"count\":3}""#, r#""search":"{\"ok\":false,\"hang\":true}""#);
        let d = diag(&j);
        assert!(!d.healthy);
        assert_eq!(d.recommended_level, 3);
        let faults: Vec<Fault> = d.findings.iter().map(|f| f.fault).collect();
        for x in [
            Fault::ServiceDisabled,
            Fault::DiskSpace,
            Fault::PendingReboot,
            Fault::ComponentStore,
            Fault::Cache,
        ] {
            assert!(faults.contains(&x), "{x:?} missing in {faults:?}");
        }
        assert_eq!(
            faults
                .iter()
                .filter(|x| **x == Fault::ComponentStore)
                .count(),
            2,
            "history 0x800F081F (deduped) + CheckHealth"
        );
        assert!(
            !d.findings
                .iter()
                .any(|f| f.code.as_deref() == Some("0x80070002")),
            "failure before the last success ignored"
        );
    }

    #[test]
    fn search_error_and_shapes() {
        let j = r#"{"errors":"CheckHealth: access denied","services":null,"history":{"date":"x","op":1,"rc":2,"hr":"0x0"},"search":"{\"ok\":false,\"hr\":\"0x8024402C\",\"msg\":\"name not resolved\"}","search_secs":3}"#;
        let mut f = Found::default();
        classify(j, &mut f).unwrap();
        assert_eq!(f.warnings, vec!["CheckHealth: access denied"]);
        assert_eq!(
            (f.findings[0].fault, f.findings[0].level),
            (Fault::Network, 0)
        );
        assert!(classify("garbage", &mut Found::default()).is_err());
    }

    #[test]
    fn script_substitution() {
        let s = script(true, 300);
        assert!(s.contains("$online = $true") && s.contains("$timeout = 300") && !s.contains("__"));
    }
}
