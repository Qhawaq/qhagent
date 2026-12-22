//! Windows backend: installation through the Windows Update Agent COM API and the repair
//! levels, each one PowerShell 5.1 call that prints JSON. Parsers are pure and unit-tested
//! on every OS; the scripts get only validated values (enums, KB/GUID lists, checked paths).
//!
//! L1  re-enable disabled update services (sc config, documented defaults), start them, drop
//!     Windows Update BITS jobs.
//! L2  Microsoft's documented reset: stop BITS / wuauserv / UsoSvc / CryptSvc (a stuck
//!     wuauserv is killed only if its svchost hosts nothing else), rename
//!     SoftwareDistribution\DataStore, \Download and System32\catroot2 to
//!     `<name>.qh-bak-<timestamp>` (3 newest kept), start the services again.
//! L3  Repair-WindowsImage -RestoreHealth (Windows Update or a given source) + sfc /scannow.
//! L4  in-place repair from installation media: SHA-256 from the signed job, edition, build,
//!     installation type and language must match the host; `setup /auto upgrade` keeps
//!     apps, files and settings. Never deleted: pending.xml, the COMPONENTS hive, service ACLs.

use crate::install::InstallRun;
use crate::params::{InstallParams, Select};
use qh_protocol::patch::{InstallItem, ItemResult, RepairStep};
use serde_json::Value;

const STEP_FN: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
# keep stdout for the JSON result: warnings ("Waiting for service … to stop") and progress would precede it
$WarningPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'; $InformationPreference = 'SilentlyContinue'
$steps = New-Object System.Collections.ArrayList
$sw = [Diagnostics.Stopwatch]::StartNew()
function Step($a, $ok, $d, $b) { [void]$steps.Add([ordered]@{ action = $a; ok = [bool]$ok; detail = [string]$d; backup = $b; ms = $sw.ElapsedMilliseconds }); $sw.Restart() }
function Out { [ordered]@{ steps = @($steps) } | ConvertTo-Json -Compress -Depth 4 }
$sc = "$env:SystemRoot\System32\sc.exe"
"#;

const L1: &str = r#"
$defaults = [ordered]@{ wuauserv = 'demand'; bits = 'demand'; cryptsvc = 'auto'; trustedinstaller = 'demand'; msiserver = 'demand' }
# record what was found: Windows Update Medic Service may have re-enabled a service before us
$seen = @(foreach ($n in $defaults.Keys) { try { "$n=$((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n").Start)" } catch { "$n=missing" } })
Step 'service start types found (2 auto, 3 manual, 4 disabled)' $true ($seen -join ' ') $null
foreach ($n in $defaults.Keys) {
  try {
    $start = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n").Start
    if ($start -eq 4) { $o = & $sc config $n start= $($defaults[$n]) | Out-String; Step "enable service $n ($($defaults[$n]))" ($LASTEXITCODE -eq 0) $o.Trim() $null }
  } catch { Step "enable service $n" $false $_.Exception.Message $null }
}
foreach ($n in 'cryptsvc','bits','wuauserv') {
  try { Start-Service -Name $n; Step "start $n" $true '' $null } catch { Step "start $n" $false $_.Exception.Message $null }
}
try {
  Import-Module BitsTransfer
  $j = @(Get-BitsTransfer -AllUsers | Where-Object { $_.DisplayName -like 'WU Client*' -or $_.DisplayName -like '*Windows Update*' })
  if ($j.Count) { $j | Remove-BitsTransfer }
  Step 'clear Windows Update BITS jobs' $true "$($j.Count) removed" $null
} catch { Step 'clear Windows Update BITS jobs' $false $_.Exception.Message $null }
Out
"#;

const L2: &str = r#"
$ts = Get-Date -Format 'yyyyMMddHHmmss'
function StopSvc($n) {
  $s = Get-Service -Name $n -ErrorAction SilentlyContinue
  if (-not $s -or $s.Status -eq 'Stopped') { return $true }
  try { Stop-Service -Name $n } catch {}
  $t = 0; while ((Get-Service $n).Status -ne 'Stopped' -and $t -lt 60) { Start-Sleep 2; $t += 2 }
  if ((Get-Service $n).Status -eq 'Stopped') { return $true }
  $p = (Get-CimInstance Win32_Service -Filter "Name='$n'").ProcessId
  if ($p -and @(Get-CimInstance Win32_Service -Filter "ProcessId=$p").Count -eq 1) {
    Stop-Process -Id $p -Force; Start-Sleep 3; return ((Get-Service $n).Status -eq 'Stopped')
  }
  return $false
}
$stopped = @{}
foreach ($n in 'bits','wuauserv','usosvc','cryptsvc') { $ok = StopSvc $n; $stopped[$n] = $ok; Step "stop $n" $ok '' $null }
$targets = @(@("$env:SystemRoot\SoftwareDistribution\DataStore", 'wuauserv'), @("$env:SystemRoot\SoftwareDistribution\Download", 'wuauserv'), @("$env:SystemRoot\System32\catroot2", 'cryptsvc'))
foreach ($t in $targets) {
  $path = $t[0]; $leaf = Split-Path $path -Leaf; $bak = "$path.qh-bak-$ts"
  if (-not (Test-Path $path)) { Step "rename $leaf" $true 'not present' $null; continue }
  if (-not $stopped[$t[1]]) { Step "rename $leaf" $false "$($t[1]) could not be stopped" $null; continue }
  try { Rename-Item -Path $path -NewName (Split-Path $bak -Leaf); Step "rename $leaf" $true '' $bak } catch { Step "rename $leaf" $false $_.Exception.Message $null }
  try { Get-ChildItem -Path (Split-Path $path) -Directory -Filter "$leaf.qh-bak-*" | Sort-Object Name -Descending | Select-Object -Skip 3 | Remove-Item -Recurse -Force } catch {}
}
foreach ($n in 'cryptsvc','bits','wuauserv','usosvc') {
  try { Start-Service -Name $n; Step "start $n" $true '' $null } catch { Step "start $n" $false $_.Exception.Message $null }
}
Out
"#;

const L3: &str = r#"
$src = '__SOURCE__'
try {
  $h = if ($src) { Repair-WindowsImage -Online -RestoreHealth -Source $src -LimitAccess -NoRestart } else { Repair-WindowsImage -Online -RestoreHealth -NoRestart }
  Step $(if ($src) { "DISM RestoreHealth (source $src)" } else { 'DISM RestoreHealth (Windows Update)' }) ([string]$h.ImageHealthState -eq 'Healthy') "ImageHealthState=$($h.ImageHealthState) RestartNeeded=$($h.RestartNeeded)" $null
} catch { Step 'DISM RestoreHealth' $false ('0x{0:X8} {1}' -f $_.Exception.HResult, $_.Exception.Message) $null }
try {
  $p = Start-Process -FilePath "$env:SystemRoot\System32\sfc.exe" -ArgumentList '/scannow' -Wait -PassThru -WindowStyle Hidden
  Step 'sfc /scannow' ($p.ExitCode -eq 0) "exit code $($p.ExitCode)" "$env:SystemRoot\Logs\CBS\CBS.log"
} catch { Step 'sfc /scannow' $false $_.Exception.Message $null }
Out
"#;

const L4: &str = r#"
$iso = '__ISO__'; $sha = '__SHA__'; $mounted = $false
try {
  $h = (Get-FileHash -Path $iso -Algorithm SHA256).Hash
  if ($h -ne $sha) { Step 'verify media SHA-256' $false "expected $sha, got $h" $null; Out; exit }
  Step 'verify media SHA-256' $true $h $null
  $img = Mount-DiskImage -ImagePath $iso -PassThru; $mounted = $true
  $root = "$(($img | Get-Volume).DriveLetter):\"
  $wim = @("${root}sources\install.wim", "${root}sources\install.esd") | Where-Object { Test-Path $_ } | Select-Object -First 1
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $lang = [Globalization.CultureInfo]::GetCultureInfo([Convert]::ToInt32((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language').InstallLanguage, 16)).Name
  $match = $null; $avail = @()
  foreach ($i in Get-WindowsImage -ImagePath $wim) {
    $d = Get-WindowsImage -ImagePath $wim -Index $i.ImageIndex
    $avail += "$($i.ImageIndex):$($d.EditionId):$($d.InstallationType):$($d.Version):$($d.Languages -join '+')"
    if (([version]$d.Version).Build -eq [int]$cv.CurrentBuild -and $d.EditionId -eq $cv.EditionID -and $d.InstallationType -eq $cv.InstallationType -and ($d.Languages -contains $lang)) { $match = $i.ImageIndex }
  }
  if ($null -eq $match) {
    Step 'match edition/build/type/language' $false "host $($cv.EditionID) $($cv.InstallationType) build $($cv.CurrentBuild) $lang; media: $($avail -join ', ')" $null
  } else {
    Step 'match edition/build/type/language' $true "image index $match" $null
    $logs = "$env:ProgramData\qhagent\setup-logs"; New-Item -ItemType Directory -Force $logs | Out-Null
    $p = Start-Process -FilePath "${root}setup.exe" -ArgumentList '/auto','upgrade','/quiet','/eula','accept','/dynamicupdate','disable','/compat','ignorewarning','/noreboot','/imageindex',"$match",'/copylogs',$logs -Wait -PassThru
    Step 'setup /auto upgrade (in-place repair, keeps apps and data)' ($p.ExitCode -eq 0) ('exit code 0x{0:X8}' -f $p.ExitCode) $logs
  }
} catch { Step 'in-place repair' $false $_.Exception.Message $null }
finally { if ($mounted) { try { Dismount-DiskImage -ImagePath $iso | Out-Null } catch {} } }
Out
"#;

/// Single-quoted PowerShell literal content (values are validated before; this is belt and braces).
fn psq(s: &str) -> String {
    s.replace('\'', "''")
}

pub fn repair_script(level: u8, source: Option<&str>, iso: Option<(&str, &str)>) -> Option<String> {
    let body = match level {
        1 => L1.to_string(),
        2 => L2.to_string(),
        3 => L3.replace("__SOURCE__", &psq(source.unwrap_or(""))),
        4 => {
            let (path, sha) = iso?;
            L4.replace("__ISO__", &psq(path))
                .replace("__SHA__", &psq(sha))
        }
        _ => return None,
    };
    Some(format!("{STEP_FN}{body}"))
}

pub const INSTALL: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
# keep stdout for the JSON result: warnings ("Waiting for service … to stop") and progress would precede it
$WarningPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'; $InformationPreference = 'SilentlyContinue'
$sel = '__SEL__'; $names = @(__NAMES__); $drv = __DRV__; $opt = __OPT__
$r = [ordered]@{ missing = @(); reboot = $false }
$SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441'; $DRVG = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'; $UPG = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'
try {
  $s = New-Object -ComObject Microsoft.Update.Session; $s.ClientApplicationID = 'qhagent'
  $res = $s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
} catch { $r.search_error = $_.Exception.Message; $r.hr = ('0x{0:X8}' -f $_.Exception.HResult); $r | ConvertTo-Json -Compress -Depth 5; exit }
$list = New-Object System.Collections.ArrayList
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
$found = @{}
foreach ($u in $res.Updates) {
  $cats = @($u.Categories | ForEach-Object { ([string]$_.CategoryID).ToLower() })
  $kb = @($u.KBArticleIDs | ForEach-Object { 'KB' + [string]$_ })
  $id = [string]$u.Identity.UpdateID
  $sec = ($cats -contains $SEC) -or [bool]$u.MsrcSeverity -or (@($u.CveIDs).Count -gt 0)
  $want = $false
  if ($sel -eq 'security') { $want = $sec } elseif ($sel -eq 'all') { $want = $true } else {
    $m = @($names | Where-Object { $kb -contains $_ -or $_ -eq $id }); foreach ($x in $m) { $found[$x] = 1 }; $want = $m.Count -gt 0 }
  if (-not $want) { continue }
  $skip = $null
  if ($sel -ne 'list') {
    if ($u.BrowseOnly -and -not $opt) { $skip = 'optional update (include_optional=false)' }
    elseif (($u.Type -eq 2 -or $cats -contains $DRVG) -and -not $drv) { $skip = 'driver (include_drivers=false)' }
    elseif ($cats -contains $UPG) { $skip = 'feature update: only by explicit list' }
  }
  $it = [ordered]@{ id = $id; kb = $kb; title = [string]$u.Title; sec = $sec; sev = [string]$u.MsrcSeverity; skip = $skip; idx = $null }
  if (-not $skip) { if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }; $it.idx = $coll.Add($u) }
  [void]$list.Add($it)
}
if ($sel -eq 'list') { $r.missing = @($names | Where-Object { -not $found.ContainsKey($_) }) }
if ($coll.Count -gt 0) {
  try {
    $d = $s.CreateUpdateDownloader(); $d.Updates = $coll; $dr = $d.Download()
    foreach ($it in $list) { if ($null -ne $it.idx) { $x = $dr.GetUpdateResult($it.idx); $it.dl_rc = [int]$x.ResultCode; $it.dl_hr = ('0x{0:X8}' -f $x.HResult) } }
  } catch { $r.dl_error = $_.Exception.Message; $r.dl_hr = ('0x{0:X8}' -f $_.Exception.HResult) }
  $ic = New-Object -ComObject Microsoft.Update.UpdateColl; $map = @{}
  foreach ($it in $list) { if ($null -ne $it.idx -and $coll.Item($it.idx).IsDownloaded) { $map[$it.idx] = $ic.Add($coll.Item($it.idx)) } }
  if ($ic.Count -gt 0) {
    try {
      $in = $s.CreateUpdateInstaller(); $in.Updates = $ic; $in.AllowSourcePrompts = $false
      try { $in.ForceQuiet = $true } catch {}
      $ir = $in.Install(); $r.reboot = [bool]$ir.RebootRequired; $r.in_rc = [int]$ir.ResultCode
      foreach ($it in $list) { if ($null -ne $it.idx -and $map.ContainsKey($it.idx)) { $x = $ir.GetUpdateResult($map[$it.idx]); $it.in_rc = [int]$x.ResultCode; $it.in_hr = ('0x{0:X8}' -f $x.HResult) } }
    } catch { $r.in_error = $_.Exception.Message; $r.in_hr = ('0x{0:X8}' -f $_.Exception.HResult) }
  }
}
$r.items = @($list)
$r | ConvertTo-Json -Compress -Depth 5
"#;

pub fn install_script(p: &InstallParams) -> String {
    let names = p
        .names
        .iter()
        .map(|n| format!("'{}'", psq(n)))
        .collect::<Vec<_>>()
        .join(",");
    let b = |x: bool| if x { "$true" } else { "$false" };
    INSTALL
        .replace("__SEL__", p.select.as_str())
        .replace("__NAMES__", &names)
        .replace("__DRV__", b(p.include_drivers))
        .replace("__OPT__", b(p.include_optional))
}

fn list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(x) => vec![x],
    }
}
fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
fn json(out: &str) -> Result<Value, String> {
    serde_json::from_str(qh_patch::common::json_payload(out))
        .map_err(|e| format!("script output is not JSON: {e}"))
}

pub fn parse_steps(level: u8, out: &str) -> Vec<RepairStep> {
    match json(out) {
        Ok(v) => list(v.get("steps"))
            .into_iter()
            .map(|x| RepairStep {
                level,
                action: s(x, "action").unwrap_or_default(),
                ok: x.get("ok").and_then(Value::as_bool).unwrap_or(false),
                detail: s(x, "detail").unwrap_or_default(),
                backup: s(x, "backup"),
                duration_ms: x.get("ms").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect(),
        Err(e) => vec![RepairStep {
            level,
            action: format!("level {level} script"),
            ok: false,
            detail: e,
            backup: None,
            duration_ms: 0,
        }],
    }
}

const RC: [&str; 6] = [
    "not started",
    "in progress",
    "succeeded",
    "succeeded with errors",
    "failed",
    "aborted",
];

pub fn parse_install(out: &str) -> InstallRun {
    let mut run = InstallRun {
        resolved: true,
        ..Default::default()
    };
    let v = match json(out) {
        Ok(v) => v,
        Err(e) => {
            run.failed = Some(e);
            return run;
        }
    };
    if let Some(e) = s(&v, "search_error") {
        run.failed = Some(format!(
            "search failed ({}): {e}",
            s(&v, "hr").unwrap_or_default()
        ));
        return run;
    }
    for (k, h) in [("dl_error", "dl_hr"), ("in_error", "in_hr")] {
        if let Some(e) = s(&v, k) {
            run.failed = Some(format!(
                "{} ({}): {e}",
                if k == "dl_error" {
                    "download"
                } else {
                    "install"
                },
                s(&v, h).unwrap_or_default()
            ));
        }
    }
    run.reboot_required = v.get("reboot").and_then(Value::as_bool).unwrap_or(false);
    for x in list(v.get("items")) {
        let kb: Vec<String> = list(x.get("kb"))
            .iter()
            .filter_map(|k| k.as_str())
            .map(str::to_string)
            .collect();
        let title = s(x, "title");
        let rc = |k: &str| x.get(k).and_then(Value::as_i64);
        let mut it = InstallItem {
            name: kb
                .first()
                .cloned()
                .or(title.clone())
                .unwrap_or_else(|| "update".into()),
            arch: None,
            from: None,
            to: None,
            security: x.get("sec").and_then(Value::as_bool),
            kb,
            update_id: s(x, "id"),
            result: ItemResult::Failed,
            code: None,
            detail: title,
        };
        if let Some(why) = s(x, "skip") {
            it.result = ItemResult::Skipped;
            it.detail = Some(why);
        } else if matches!(rc("in_rc"), Some(2) | Some(3)) {
            it.result = ItemResult::Installed;
            if rc("in_rc") == Some(3) {
                it.code = s(x, "in_hr");
            }
        } else if let Some(r) = rc("in_rc") {
            it.code = s(x, "in_hr");
            it.detail = Some(format!("install {}", RC.get(r as usize).unwrap_or(&"?")));
        } else if let Some(r) = rc("dl_rc").filter(|r| *r != 2 && *r != 3) {
            it.code = s(x, "dl_hr");
            it.detail = Some(format!("download {}", RC.get(r as usize).unwrap_or(&"?")));
        } else {
            it.code = s(&v, "in_hr").or(s(&v, "dl_hr"));
            it.detail = Some("not installed".into());
        }
        run.items.push(it);
    }
    for m in list(v.get("missing")).iter().filter_map(|m| m.as_str()) {
        run.items.push(crate::install::not_found(m));
    }
    run.attempted = run
        .items
        .iter()
        .any(|i| i.result != ItemResult::Skipped && i.result != ItemResult::NotFound);
    if run.failed.is_none() && run.items.iter().any(|i| i.result == ItemResult::Failed) {
        run.failed = Some("one or more updates failed".into());
    }
    run
}

pub fn select_ok(p: &InstallParams) -> bool {
    p.select != Select::List || p.names.iter().all(|n| crate::params::valid_win_id(n))
}

#[cfg(windows)]
pub mod live {
    use super::*;
    use crate::install::InstallBackend;
    use crate::params::RepairParams;
    use crate::repair::Backend;
    use qh_plugin_sdk::{Ctx, PluginError};
    use qh_protocol::patch::{Diagnosis, PatchScan};

    pub struct Windows;

    fn ps(script: &str) -> Result<String, String> {
        qh_patch::wincollect::run_script(script)
    }

    impl Backend for Windows {
        fn max_level(&self) -> u8 {
            4
        }
        fn level(
            &mut self,
            _ctx: &Ctx,
            level: u8,
            _diag: &Diagnosis,
            p: &RepairParams,
        ) -> Vec<RepairStep> {
            let iso = p.iso.as_ref().map(|i| (i.path.as_str(), i.sha256.as_str()));
            let Some(script) = repair_script(level, p.dism_source.as_deref(), iso) else {
                return vec![crate::repair::step(
                    level,
                    &format!("level {level}"),
                    || Err("not available (level 4 needs iso)".into()),
                )];
            };
            match ps(&script) {
                Ok(out) => parse_steps(level, &out),
                Err(e) => vec![crate::repair::step(
                    level,
                    &format!("level {level} script"),
                    || Err(e),
                )],
            }
        }
        fn busy(&self) -> bool {
            ps("[Console]::OutputEncoding=[Text.Encoding]::UTF8; [bool](New-Object -ComObject Microsoft.Update.Installer).IsBusy")
                .map(|o| o.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false)
        }
        fn schedule_reboot(&mut self, delay_secs: u64, reason: &str) -> Result<String, String> {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let out = std::process::Command::new(format!(r"{root}\System32\shutdown.exe"))
                .args([
                    "/r",
                    "/t",
                    &delay_secs.to_string(),
                    "/d",
                    "p:2:17",
                    "/c",
                    &format!("qhagent: {reason}"),
                ])
                .output()
                .map_err(|e| format!("shutdown.exe: {e}"))?;
            if !out.status.success() {
                return Err(format!("shutdown.exe exited with {}", out.status));
            }
            Ok(
                (chrono::Utc::now() + chrono::Duration::seconds(delay_secs as i64))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            )
        }
    }

    impl InstallBackend for Windows {
        fn refresh(&mut self) -> Result<(), String> {
            Ok(()) // the installer runs its own online search
        }
        fn install(&mut self, ctx: &Ctx, p: &InstallParams, _scan: &PatchScan) -> InstallRun {
            if !select_ok(p) {
                return InstallRun {
                    failed: Some("names: KB numbers or update ids expected on Windows".into()),
                    resolved: true,
                    ..Default::default()
                };
            }
            ctx.progress(40, "Windows Update: search, download, install");
            match ps(&install_script(p)) {
                Ok(out) => parse_install(&out),
                Err(e) => InstallRun {
                    failed: Some(e),
                    resolved: true,
                    ..Default::default()
                },
            }
        }
        fn rescan(&mut self, ctx: &Ctx) -> Result<PatchScan, PluginError> {
            let mut sp = qh_patch::ScanParams::default();
            sp.online = false;
            qh_patch::scan_with(ctx, &sp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts() {
        assert!(repair_script(4, None, None).is_none());
        let s = repair_script(3, Some(r"\\nas\it's\Windows"), None).unwrap();
        assert!(s.contains(r"$src = '\\nas\it''s\Windows'") && s.contains("function Step"));
        assert!(repair_script(3, None, None).unwrap().contains("$src = ''"));
        let s = repair_script(4, None, Some((r"\\nas\iso\w.iso", "AB"))).unwrap();
        assert!(s.contains(r"$iso = '\\nas\iso\w.iso'; $sha = 'AB'"));
        for l in 1..=4 {
            assert!(
                !repair_script(l, Some("x"), Some(("y", "z")))
                    .unwrap()
                    .contains("__")
            );
        }
        let p = InstallParams {
            select: Select::List,
            names: vec![
                "KB5034441".into(),
                "6f1a2b3c-0000-4000-8000-000000000001".into(),
            ],
            ..Default::default()
        };
        let s = install_script(&p);
        assert!(s.contains("$sel = 'list'; $names = @('KB5034441','6f1a2b3c-0000-4000-8000-000000000001'); $drv = $false"));
        assert!(!s.contains("__"));
        assert!(select_ok(&p));
        assert!(!select_ok(&InstallParams {
            select: Select::List,
            names: vec!["openssl".into()],
            ..Default::default()
        }));
    }

    #[test]
    fn steps() {
        let out = r#"{"steps":[{"action":"stop bits","ok":true,"detail":"","backup":null,"ms":120},{"action":"rename DataStore","ok":true,"detail":"","backup":"C:\\Windows\\SoftwareDistribution\\DataStore.qh-bak-20261215101010","ms":40}]}"#;
        let s = parse_steps(2, out);
        assert_eq!(s.len(), 2);
        assert_eq!(
            s[1].backup.as_deref(),
            Some(r"C:\Windows\SoftwareDistribution\DataStore.qh-bak-20261215101010")
        );
        assert_eq!((s[0].level, s[0].duration_ms), (2, 120));
        let one = r#"{"steps":{"action":"DISM RestoreHealth","ok":false,"detail":"0x800F081F source missing","backup":null,"ms":5}}"#;
        assert_eq!(parse_steps(3, one)[0].detail, "0x800F081F source missing");
        let warned = "AVVISO: In attesa dell'arresto del servizio 'Windows Update (wuauserv)'...\r\n{\"steps\":[{\"action\":\"stop wuauserv\",\"ok\":true,\"detail\":\"\",\"backup\":null,\"ms\":8000}]}\r\n";
        assert_eq!(
            parse_steps(2, warned)[0].action,
            "stop wuauserv",
            "warnings before the JSON are ignored"
        );
        let bad = parse_steps(1, "WARNING: something");
        assert!(!bad[0].ok);
    }

    #[test]
    fn install_results() {
        let out = r#"{"missing":["KB999"],"reboot":true,"in_rc":3,"items":[
          {"id":"a","kb":["KB5099999"],"title":"2026-12 CU","sec":true,"sev":"Critical","skip":null,"idx":0,"dl_rc":2,"dl_hr":"0x00000000","in_rc":2,"in_hr":"0x00000000"},
          {"id":"b","kb":"KB5100001","title":".NET","sec":true,"sev":"Important","skip":null,"idx":1,"dl_rc":2,"dl_hr":"0x00000000","in_rc":4,"in_hr":"0x800F0922"},
          {"id":"c","kb":[],"title":"Intel - Display","sec":false,"sev":"","skip":"driver (include_drivers=false)","idx":null},
          {"id":"d","kb":["KB5100002"],"title":"x","sec":true,"sev":"","skip":null,"idx":2,"dl_rc":4,"dl_hr":"0x80246008"}]}"#;
        let r = parse_install(out);
        assert!(r.resolved && r.reboot_required && r.attempted);
        let res: Vec<ItemResult> = r.items.iter().map(|i| i.result).collect();
        assert_eq!(
            res,
            vec![
                ItemResult::Installed,
                ItemResult::Failed,
                ItemResult::Skipped,
                ItemResult::Failed,
                ItemResult::NotFound
            ]
        );
        assert_eq!(r.items[1].code.as_deref(), Some("0x800F0922"));
        assert_eq!(
            r.items[1].name, "KB5100001",
            "single KB serialized as string"
        );
        assert_eq!(r.items[3].detail.as_deref(), Some("download failed"));
        assert_eq!(r.failed.as_deref(), Some("one or more updates failed"));
        let e = parse_install(r#"{"search_error":"no network","hr":"0x8024402C"}"#);
        assert!(e.failed.unwrap().contains("0x8024402C"));
    }
}
