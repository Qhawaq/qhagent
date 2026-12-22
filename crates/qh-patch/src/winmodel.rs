//! Windows Update Agent (WUA) through its COM API, from one Windows PowerShell 5.1 call:
//! `Microsoft.Update.Session` → `IUpdateSearcher.Search("IsInstalled=0 and IsHidden=0")`.
//! The search is read-only (no download, no install). `online=false` reads the result of the
//! last scan from the local datastore (fast, no network): its age is reported.
//!
//! Classification uses the update-classification **GUIDs** (category names are localized).
//! The parser is pure and unit-tested on every OS.

use crate::common::Collected;
use qh_protocol::patch::{Update, UpdateAction, UpdateState};
use serde_json::Value;

/// `__ONLINE__` → `$true`/`$false`, `__SEL__` → 0 (default service), 2 (Windows Update),
/// 3 (Microsoft Update). Both are substituted from validated enums only.
pub const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
# keep stdout for the JSON result: warnings ("Waiting for service … to stop") and progress would precede it
$WarningPreference = 'SilentlyContinue'; $ProgressPreference = 'SilentlyContinue'; $InformationPreference = 'SilentlyContinue'
$online = __ONLINE__
$sel = __SEL__
$r = [ordered]@{ errors = @() }
function D($d) {
  if ($null -eq $d -or $d -is [DBNull]) { return $null }
  try { $u = ([datetime]$d).ToUniversalTime(); if ($u.Year -lt 1990) { return $null }; return $u.ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}
try {
  $au = New-Object -ComObject Microsoft.Update.AutoUpdate
  $r.au_service_enabled = [bool]$au.ServiceEnabled
  $r.last_search = D $au.Results.LastSearchSuccessDate
  $r.last_install = D $au.Results.LastInstallationSuccessDate
} catch { $r.errors += "AutoUpdate: $($_.Exception.Message)" }
try {
  $sm = New-Object -ComObject Microsoft.Update.ServiceManager
  $r.default_service = @($sm.Services | Where-Object { $_.IsDefaultAUService } | ForEach-Object { [string]$_.ServiceID })[0]
  $r.services = @($sm.Services | ForEach-Object { [string]$_.ServiceID })
} catch { $r.errors += "ServiceManager: $($_.Exception.Message)" }
try { $r.reboot_wua = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { $r.errors += "SystemInfo: $($_.Exception.Message)" }
$r.reboot_cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$r.reboot_wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
$pau = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
$r.policy = [ordered]@{ WUServer = [string]$pol.WUServer; UseWUServer = [string]$pau.UseWUServer; NoAutoUpdate = [string]$pau.NoAutoUpdate; AUOptions = [string]$pau.AUOptions; DoNotConnectToWindowsUpdateInternetLocations = [string]$pol.DoNotConnectToWindowsUpdateInternetLocations }
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $s.ClientApplicationID = 'qhagent'
  $q = $s.CreateUpdateSearcher()
  $q.Online = $online
  if ($sel -eq 3) { $q.ServerSelection = 3; $q.ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d' } elseif ($sel -eq 2) { $q.ServerSelection = 2 }
  $res = $q.Search('IsInstalled=0 and IsHidden=0')
  $r.result_code = [int]$res.ResultCode
  $list = New-Object System.Collections.ArrayList
  foreach ($u in $res.Updates) {
    [void]$list.Add([ordered]@{
      title = [string]$u.Title; id = [string]$u.Identity.UpdateID; rev = [int]$u.Identity.RevisionNumber
      kb = @($u.KBArticleIDs | ForEach-Object { [string]$_ }); sev = [string]$u.MsrcSeverity
      cves = @($u.CveIDs | ForEach-Object { [string]$_ }); bulletins = @($u.SecurityBulletinIDs | ForEach-Object { [string]$_ })
      cat = @($u.Categories | ForEach-Object { [string]$_.CategoryID })
      type = [int]$u.Type; dl = [bool]$u.IsDownloaded; browse = [bool]$u.BrowseOnly
      reboot = [int]$u.InstallationBehavior.RebootBehavior
      released = D $u.LastDeploymentChangeTime; size = [int64]$u.MaxDownloadSize
    })
  }
  $r.updates = @($list)
} catch { $r.search_error = $_.Exception.Message; $r.search_hresult = '0x{0:X8}' -f $_.Exception.HResult }
$r | ConvertTo-Json -Compress -Depth 6
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Server {
    Default,
    WindowsUpdate,
    MicrosoftUpdate,
}

impl Server {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "default" => Some(Self::Default),
            "windows-update" => Some(Self::WindowsUpdate),
            "microsoft-update" => Some(Self::MicrosoftUpdate),
            _ => None,
        }
    }
}

pub fn script(online: bool, server: Server) -> String {
    let sel = match server {
        Server::Default => "0",
        Server::WindowsUpdate => "2",
        Server::MicrosoftUpdate => "3",
    };
    PS_SCRIPT
        .replace("__ONLINE__", if online { "$true" } else { "$false" })
        .replace("__SEL__", sel)
}

/// Update classification GUIDs (WSUS/WUA, language independent).
const CLASSES: &[(&str, &str)] = &[
    ("0fa1201d-4330-4fa8-8ae9-b877473b6441", "security"),
    ("e6cf1350-c01b-414d-a61f-263d14d133b4", "critical"),
    ("e0789628-ce08-4437-be74-2495b842f43b", "definition"),
    ("ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0", "driver"),
    ("b54e7d24-7add-428f-8b75-90a396fa584f", "feature-pack"),
    ("68c5b0a3-d1a6-4553-ae49-01d3a7827828", "service-pack"),
    ("b4832bd8-e735-4761-8daf-37f882276dab", "tool"),
    ("28bc880e-0592-4cbf-8f95-c79b17911d5f", "update-rollup"),
    ("cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83", "update"),
    ("3689bdc8-b205-4af4-8d4a-a63924c5e9d5", "upgrade"),
];

pub fn service_name(id: &str) -> String {
    match id.to_ascii_lowercase().as_str() {
        "9482f4b4-e343-43b6-b170-9a65bc822c77" => "windows-update".into(),
        "7971f918-a847-4430-9279-4a52d1efe18d" => "microsoft-update".into(),
        "3da21691-e39d-4da6-8a4b-b43877bcb1b7" => "wsus".into(),
        "855e8a7c-ecb4-4ca3-b045-1dfa50104289" => "windows-store".into(),
        other => other.to_string(),
    }
}

/// PowerShell 5.1 turns a 1-element array into an object and an empty one into null.
fn list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(x) => vec![x],
    }
}
fn strs(v: Option<&Value>) -> Vec<String> {
    list(v)
        .into_iter()
        .filter_map(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}
fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
fn b(v: &Value, k: &str) -> Option<bool> {
    v.get(k).and_then(Value::as_bool)
}

pub fn parse_update(u: &Value) -> Update {
    let kb: Vec<String> = strs(u.get("kb"))
        .into_iter()
        .map(|k| {
            if k.starts_with("KB") {
                k
            } else {
                format!("KB{k}")
            }
        })
        .collect();
    let title = s(u, "title");
    let name = kb
        .first()
        .cloned()
        .or_else(|| title.clone())
        .unwrap_or_else(|| "unknown".into());
    let mut x = Update::new(name, UpdateAction::Install);
    let cats: Vec<String> = strs(u.get("cat"))
        .into_iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    x.classification = CLASSES
        .iter()
        .filter(|(g, _)| cats.iter().any(|c| c == g))
        .map(|(_, n)| n.to_string())
        .collect();
    if u.get("type").and_then(Value::as_i64) == Some(2)
        && !x.classification.iter().any(|c| c == "driver")
    {
        x.classification.push("driver".into());
    }
    x.severity = s(u, "sev");
    x.cves = strs(u.get("cves"));
    x.advisories = strs(u.get("bulletins"));
    x.security = Some(
        x.classification.iter().any(|c| c == "security")
            || x.severity.is_some()
            || !x.cves.is_empty(),
    );
    x.security_basis = Some("msrc".into());
    x.state = if b(u, "browse") == Some(true) {
        UpdateState::Optional
    } else {
        UpdateState::Ready
    };
    x.reboot_required = match u.get("reboot").and_then(Value::as_i64) {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None, // 2 = can request a reboot: decided at install time
    };
    x.title = title;
    x.kb = kb;
    x.update_id = s(u, "id");
    x.revision = u.get("rev").and_then(Value::as_u64).map(|r| r as u32);
    x.released = s(u, "released");
    x.size_bytes = u.get("size").and_then(Value::as_u64).filter(|s| *s > 0);
    x.downloaded = b(u, "dl");
    x
}

/// Fill `c` from the script output. `now` = scan time (RFC 3339) used as refresh time of an
/// online search. Errors: the search itself failed (no partial list is invented).
pub fn parse(
    json: &str,
    online: bool,
    server: Server,
    now: &str,
    c: &mut Collected,
) -> Result<(), String> {
    let v: Value = serde_json::from_str(crate::common::json_payload(json))
        .map_err(|e| format!("WUA script output is not JSON: {e}"))?;
    c.manager = "wua".into();
    c.warnings.extend(strs(v.get("errors")));
    if let Some(e) = s(&v, "search_error") {
        let hr = s(&v, "search_hresult").unwrap_or_default();
        // WU_E_DS_UNKNOWNSERVICE on an offline search: there is no earlier search to read from. The
        // system gives only the number, which says nothing to who reads the report.
        if !online && hr.eq_ignore_ascii_case("0x80248014") {
            return Err(format!("Windows Update has never searched for updates on this host ({hr}): run an online scan first"));
        }
        return Err(format!("Windows Update search failed ({hr}): {e}"));
    }
    match v.get("result_code").and_then(Value::as_i64) {
        Some(2) => {}
        Some(3) => {
            c.partial = true;
            c.warnings
                .push("WUA search succeeded with errors (result code 3)".into());
        }
        other => return Err(format!("WUA search result code {other:?}")),
    }
    c.updates = list(v.get("updates"))
        .into_iter()
        .map(parse_update)
        .collect();

    let pol = v.get("policy").cloned().unwrap_or(Value::Null);
    let p = |k: &str| s(&pol, k);
    let wsus = p("UseWUServer").as_deref() == Some("1") && p("WUServer").is_some();
    c.online = Some(online);
    c.service = Some(match server {
        Server::WindowsUpdate => "windows-update".into(),
        Server::MicrosoftUpdate => "microsoft-update".into(),
        Server::Default if wsus => "wsus".into(),
        Server::Default => s(&v, "default_service")
            .map(|id| service_name(&id))
            .unwrap_or_else(|| "default".into()),
    });
    c.metadata_time = if online {
        Some((now.to_string(), "wua-online".into()))
    } else {
        s(&v, "last_search").map(|t| (t, "wua-last-search".into()))
    };
    c.last_install_success = s(&v, "last_install");

    for (k, reason) in [
        ("reboot_wua", "wua"),
        ("reboot_cbs", "cbs"),
        ("reboot_wu", "wu-registry"),
    ] {
        if b(&v, k) == Some(true) {
            c.reboot_reasons.push(reason.into());
        }
    }

    // automatic installation: service on, not disabled by policy, AUOptions 4 (auto download
    // and schedule install) or unset (Windows 10/11 default: automatic).
    let mut d = std::collections::BTreeMap::new();
    for k in [
        "WUServer",
        "UseWUServer",
        "NoAutoUpdate",
        "AUOptions",
        "DoNotConnectToWindowsUpdateInternetLocations",
    ] {
        if let Some(val) = p(k) {
            d.insert(format!("policy:{k}"), val);
        }
    }
    let svc = b(&v, "au_service_enabled");
    if let Some(e) = svc {
        d.insert("au-service-enabled".into(), e.to_string());
    }
    c.auto.mechanism = Some(if wsus { "wsus" } else { "windows-update" }.into());
    c.auto.enabled = svc.map(|on| {
        on && p("NoAutoUpdate").as_deref() != Some("1")
            && matches!(p("AUOptions").as_deref(), None | Some("4"))
    });
    c.auto.detail = d;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shape of the script output (PowerShell 5.1 ConvertTo-Json), one update of each kind.
    const OUT: &str = r#"{"errors":[],"au_service_enabled":true,"last_search":"2026-12-14T07:12:03Z","last_install":"2026-12-10T19:40:11Z","default_service":"9482F4B4-E343-43B6-B170-9A65BC822C77","services":["9482f4b4-e343-43b6-b170-9a65bc822c77","855e8a7c-ecb4-4ca3-b045-1dfa50104289"],"reboot_wua":true,"reboot_cbs":false,"reboot_wu":true,"policy":{"WUServer":"","UseWUServer":"","NoAutoUpdate":"","AUOptions":"","DoNotConnectToWindowsUpdateInternetLocations":""},"result_code":2,"updates":[
 {"title":"2026-12 Aggiornamento cumulativo per Windows 11 Version 26H2 per sistemi basati su x64 (KB5099999)","id":"6f1a2b3c-0000-4000-8000-000000000001","rev":1,"kb":["5099999"],"sev":"Critical","cves":["CVE-2026-21001","CVE-2026-21002"],"bulletins":[],"cat":["0FA1201D-4330-4FA8-8AE9-B877473B6441","72e7624a-5b00-45d2-b92f-e561c0a6a160"],"type":1,"dl":false,"browse":false,"reboot":2,"released":"2026-12-09T00:00:00Z","size":812345678},
 {"title":"Aggiornamento dell'intelligence di sicurezza per Microsoft Defender Antivirus - KB2267602 (versione 1.421.1.0)","id":"6f1a2b3c-0000-4000-8000-000000000002","rev":200,"kb":"2267602","sev":"","cves":null,"bulletins":null,"cat":["E0789628-CE08-4437-BE74-2495B842F43B"],"type":1,"dl":true,"browse":false,"reboot":0,"released":"2026-12-14T00:00:00Z","size":0},
 {"title":"Intel - Display - 31.0.101.5000","id":"6f1a2b3c-0000-4000-8000-000000000003","rev":1,"kb":[],"sev":"","cves":[],"bulletins":[],"cat":["ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"],"type":2,"dl":false,"browse":true,"reboot":1,"released":null,"size":1000}
]}"#;

    #[test]
    fn parse_wua() {
        let mut c = Collected::default();
        parse(OUT, true, Server::Default, "2026-12-15T08:00:00Z", &mut c).unwrap();
        assert_eq!(c.updates.len(), 3);
        let cu = &c.updates[0];
        assert_eq!(cu.name, "KB5099999");
        assert_eq!(
            (cu.security, cu.severity.as_deref()),
            (Some(true), Some("Critical"))
        );
        assert_eq!(
            cu.classification,
            vec!["security"],
            "GUIDs compared case-insensitively"
        );
        assert_eq!(cu.cves.len(), 2);
        assert_eq!(
            (cu.reboot_required, cu.downloaded, cu.size_bytes),
            (None, Some(false), Some(812345678))
        );
        let def = &c.updates[1];
        assert_eq!(
            def.kb,
            vec!["KB2267602"],
            "a single KB serialized as a string is accepted"
        );
        assert_eq!(
            (def.security, def.classification[0].as_str()),
            (Some(false), "definition")
        );
        assert_eq!((def.severity.as_deref(), def.size_bytes), (None, None));
        let drv = &c.updates[2];
        assert_eq!(
            (drv.name.as_str(), drv.state),
            ("Intel - Display - 31.0.101.5000", UpdateState::Optional)
        );
        assert_eq!(
            (drv.reboot_required, drv.released.as_deref()),
            (Some(true), None)
        );
        assert_eq!(c.service.as_deref(), Some("windows-update"));
        assert_eq!(
            c.metadata_time,
            Some(("2026-12-15T08:00:00Z".into(), "wua-online".into()))
        );
        assert_eq!(c.reboot_reasons, vec!["wua", "wu-registry"]);
        assert_eq!(c.auto.enabled, Some(true));
        assert_eq!(
            c.last_install_success.as_deref(),
            Some("2026-12-10T19:40:11Z")
        );
    }

    #[test]
    fn offline_wsus_and_policy() {
        let out = OUT
            .replace(r#""WUServer":"""#, r#""WUServer":"http://wsus.lan:8530""#)
            .replace(r#""UseWUServer":"""#, r#""UseWUServer":"1""#)
            .replace(r#""AUOptions":"""#, r#""AUOptions":"3""#);
        let mut c = Collected::default();
        parse(&out, false, Server::Default, "x", &mut c).unwrap();
        assert_eq!(c.service.as_deref(), Some("wsus"));
        assert_eq!(
            c.metadata_time,
            Some(("2026-12-14T07:12:03Z".into(), "wua-last-search".into()))
        );
        assert_eq!(c.auto.enabled, Some(false), "AUOptions 3 = download only");
        assert_eq!(c.auto.detail["policy:WUServer"], "http://wsus.lan:8530");
    }

    #[test]
    fn errors_and_shapes() {
        let mut c = Collected::default();
        let e = parse(r#"{"errors":"AutoUpdate: x","search_error":"no network","search_hresult":"0x8024402C"}"#, true, Server::Default, "x", &mut c).unwrap_err();
        assert!(e.contains("0x8024402C"), "{e}");
        let never = r#"{"search_error":"Exception from HRESULT: 0x80248014","search_hresult":"0x80248014"}"#;
        assert!(parse(never, false, Server::Default, "x", &mut c).unwrap_err().contains("never searched"));
        assert!(parse(never, true, Server::Default, "x", &mut c).unwrap_err().contains("search failed (0x80248014)"));
        assert_eq!(c.warnings, vec!["AutoUpdate: x"]);
        let mut c = Collected::default();
        parse(
            "\u{feff}{\"result_code\":2,\"updates\":null}",
            true,
            Server::WindowsUpdate,
            "x",
            &mut c,
        )
        .unwrap();
        assert!(c.updates.is_empty());
        assert_eq!(c.service.as_deref(), Some("windows-update"));
        let one = r#"{"result_code":2,"updates":{"title":"t","kb":["1"],"cat":"0fa1201d-4330-4fa8-8ae9-b877473b6441"}}"#;
        let mut c = Collected::default();
        parse(one, true, Server::Default, "x", &mut c).unwrap();
        assert_eq!((c.updates.len(), c.updates[0].security), (1, Some(true)));
        assert!(
            parse(
                r#"{"result_code":4}"#,
                true,
                Server::Default,
                "x",
                &mut Collected::default()
            )
            .is_err()
        );
    }

    #[test]
    fn script_substitution() {
        let s = script(false, Server::MicrosoftUpdate);
        assert!(s.contains("$online = $false") && s.contains("$sel = 3"));
        assert!(!s.contains("__"));
    }
}
