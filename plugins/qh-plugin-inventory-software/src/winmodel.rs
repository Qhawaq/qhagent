//! Windows inventory model: raw registry/PowerShell data -> CycloneDX components.
//! Platform-independent on purpose: all the logic is unit-tested on Linux; only the
//! thin reader in `wincollect.rs` needs Windows.

use crate::bom::{Component, Property, prop};
use crate::cpe;
use crate::purl;
use serde_json::Value;
use std::collections::BTreeMap;

/// One subkey of ...\CurrentVersion\Uninstall.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntry {
    /// "hklm64", "hklm32", or "user:<SID>"
    pub scope: String,
    /// Subkey name (MSI ProductCode GUID for Windows Installer packages)
    pub key: String,
    pub display_name: String,
    pub display_version: String,
    pub publisher: String,
    pub install_date: String,
    pub install_location: String,
    pub system_component: bool,
    pub windows_installer: bool,
    pub parent_key_name: String,
    pub release_type: String,
}

impl UninstallEntry {
    /// Entries that are not standalone software: patches/updates of another product.
    fn is_update(&self) -> bool {
        !self.parent_key_name.is_empty()
            || matches!(
                self.release_type.to_ascii_lowercase().as_str(),
                "update" | "hotfix" | "security update" | "service pack"
            )
            || self.display_name.starts_with("Security Update for")
            || self.display_name.starts_with("Update for")
            || self.display_name.starts_with("Hotfix for")
    }
}

fn norm_date(d: &str) -> Option<String> {
    let d = d.trim();
    if d.len() == 8 && d.chars().all(|c| c.is_ascii_digit()) {
        return Some(format!("{}-{}-{}", &d[..4], &d[4..6], &d[6..]));
    }
    None
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars() {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub struct WinComponents {
    pub components: Vec<Component>,
    pub skipped_updates: usize,
    pub duplicates: usize,
}

/// Convert entries to components. Rules:
/// * skip entries without DisplayName and updates/patches (those are reported as hotfixes);
/// * de-duplicate on (name, version, arch-scope) — the same MSI often appears as bundle + component;
///   SystemComponent=1 entries are kept (they are real software, e.g. runtimes) but flagged.
pub fn entries_to_components(entries: &[UninstallEntry]) -> WinComponents {
    let mut skipped_updates = 0;
    let mut duplicates = 0;
    // key: (lower name, version, machine|user) -> component
    let mut map: BTreeMap<(String, String, String), Component> = BTreeMap::new();
    for e in entries {
        if e.display_name.trim().is_empty() {
            continue;
        }
        if e.is_update() {
            skipped_updates += 1;
            continue;
        }
        let name = e.display_name.trim().to_string();
        let version = e.display_version.trim().to_string();
        let scope_class = if e.scope.starts_with("user:") {
            e.scope.clone()
        } else {
            "machine".to_string()
        };
        let k = (name.to_lowercase(), version.clone(), scope_class);
        if let Some(existing) = map.get_mut(&k) {
            duplicates += 1;
            // prefer the non-SystemComponent view; just record the extra registry location
            existing
                .properties
                .push(prop("qh:registry-key", format!("{}\\{}", e.scope, e.key)));
            continue;
        }

        let vendor_ns = slug(&e.publisher);
        let purl = purl::build(
            "generic",
            Some(if vendor_ns.is_empty() {
                "windows"
            } else {
                &vendor_ns
            }),
            &name,
            (!version.is_empty()).then_some(version.as_str()),
            &[(
                "arch",
                match e.scope.as_str() {
                    "hklm32" => "x86".to_string(),
                    "hklm64" => "x64".to_string(),
                    _ => String::new(),
                },
            )],
        );
        let bom_ref = format!("win:{}:{}", e.scope, e.key);
        let mut c = Component::new("application", bom_ref, name.clone());
        c.version = (!version.is_empty()).then(|| version.clone());
        c.publisher = (!e.publisher.trim().is_empty()).then(|| e.publisher.trim().to_string());
        c.purl = Some(purl);

        let mut props: Vec<Property> = vec![
            prop("qh:source", "registry"),
            prop("qh:scope", &e.scope),
            prop("qh:registry-key", format!("{}\\{}", e.scope, e.key)),
        ];
        match cpe::windows_rule(&name, &version) {
            Some((cpe, product_version)) => {
                c.cpe = Some(cpe);
                if product_version != version {
                    props.push(prop("qh:cpe-version", product_version));
                }
                props.push(prop("qh:cpe-confidence", "high"));
            }
            None => {
                if let Some(cand) = cpe::windows_candidate(&name, &version, &e.publisher) {
                    props.push(prop("qh:cpe-candidate", cand));
                    props.push(prop("qh:cpe-confidence", "low"));
                }
            }
        }
        if e.windows_installer {
            props.push(prop("qh:installer", "msi"));
            if e.key.starts_with('{') {
                props.push(prop("qh:msi-product-code", &e.key));
            }
        }
        if e.system_component {
            props.push(prop("qh:system-component", "true"));
        }
        if let Some(d) = norm_date(&e.install_date) {
            props.push(prop("qh:install-date", d));
        }
        if !e.install_location.trim().is_empty() {
            props.push(prop("qh:install-location", e.install_location.trim()));
        }
        c.properties = props;
        map.insert(k, c);
    }
    WinComponents {
        components: map.into_values().collect(),
        skipped_updates,
        duplicates,
    }
}

// ------------------------------------------------------------------ PowerShell extras

/// Single PowerShell invocation returning hotfixes and (on Server) installed roles/features.
/// Output forced to UTF-8 so non-ASCII names (localized feature names) survive.
pub const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$h = @(Get-HotFix | ForEach-Object {
  $d = $null; try { if ($_.InstalledOn) { $d = ([datetime]$_.InstalledOn).ToString('yyyy-MM-dd') } } catch {}
  [pscustomobject]@{ id = $_.HotFixID; desc = $_.Description; installed = $d } })
$f = @(Get-CimInstance -ClassName Win32_ServerFeature | ForEach-Object {
  [pscustomobject]@{ id = $_.ID; name = $_.Name; parent = $_.ParentID } })
[pscustomobject]@{ hotfixes = $h; features = $f } | ConvertTo-Json -Compress -Depth 4
"#;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Hotfix {
    pub id: String,
    pub description: String,
    pub installed: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Feature {
    pub id: u64,
    pub name: String,
    pub parent: u64,
}

/// PowerShell serializes a 1-element array as an object and an empty one as null: accept all.
fn as_list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(o @ Value::Object(_)) => vec![o],
        _ => vec![],
    }
}

pub fn parse_ps_extras(json: &str) -> Result<(Vec<Hotfix>, Vec<Feature>), String> {
    let v: Value = serde_json::from_str(json.trim().trim_start_matches('\u{feff}'))
        .map_err(|e| format!("powershell json: {e}"))?;
    let s = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let n = |x: &Value, k: &str| x.get(k).and_then(Value::as_u64).unwrap_or(0);
    let hot = as_list(v.get("hotfixes"))
        .into_iter()
        .map(|x| Hotfix {
            id: s(x, "id"),
            description: s(x, "desc"),
            installed: x
                .get("installed")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
        .filter(|h| !h.id.is_empty())
        .collect();
    let feat = as_list(v.get("features"))
        .into_iter()
        .map(|x| Feature {
            id: n(x, "id"),
            name: s(x, "name"),
            parent: n(x, "parent"),
        })
        .filter(|f| !f.name.is_empty())
        .collect();
    Ok((hot, feat))
}

/// Server roles/features as components: many CVEs target a role (IIS, DNS, AD CS, RDS...),
/// not an "installed program". Version = OS build, since roles are serviced with the OS.
pub fn feature_components(features: &[Feature], os_version: &str) -> Vec<Component> {
    features
        .iter()
        .map(|f| {
            let mut c = Component::new(
                "application",
                format!("win:feature:{}", f.id),
                f.name.clone(),
            );
            c.version = Some(os_version.to_string());
            c.publisher = Some("Microsoft Corporation".into());
            c.properties = vec![
                prop("qh:source", "windows-feature"),
                prop("qh:feature-id", f.id.to_string()),
            ];
            if f.parent != 0 {
                c.properties
                    .push(prop("qh:feature-parent", f.parent.to_string()));
            }
            // IIS: NVD tracks it as internet_information_services, versioned 10.0 on 2016+
            if f.id == 2 {
                c.cpe = Some(cpe::format(
                    'a',
                    "microsoft",
                    "internet_information_services",
                    "10.0",
                    "*",
                    "*",
                ));
                c.properties.push(prop("qh:cpe-confidence", "high"));
            }
            c
        })
        .collect()
}

pub fn hotfix_properties(h: &[Hotfix]) -> Vec<Property> {
    let mut v: Vec<Property> = h
        .iter()
        .map(|x| {
            prop(
                "qh:windows:hotfix",
                match &x.installed {
                    Some(d) => format!("{} {} {}", x.id, d, x.description),
                    None => format!("{} - {}", x.id, x.description),
                }
                .trim()
                .to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(scope: &str, key: &str, name: &str, ver: &str, publisher: &str) -> UninstallEntry {
        UninstallEntry {
            scope: scope.into(),
            key: key.into(),
            display_name: name.into(),
            display_version: ver.into(),
            publisher: publisher.into(),
            install_date: "20241105".into(),
            ..Default::default()
        }
    }

    #[test]
    fn dedupe_filter_and_cpe() {
        let mut upd = e(
            "hklm64",
            "KB123",
            "Security Update for Microsoft Office",
            "",
            "Microsoft",
        );
        upd.parent_key_name = "Office16".into();
        let mut sys = e(
            "hklm64",
            "{AAA-BBB}",
            "7-Zip 24.08 (x64)",
            "24.08.00.0",
            "Igor Pavlov",
        );
        sys.windows_installer = true;
        sys.system_component = true;
        let entries = vec![
            e(
                "hklm64",
                "7-Zip",
                "7-Zip 24.08 (x64)",
                "24.08.00.0",
                "Igor Pavlov",
            ),
            sys,
            upd,
            e(
                "hklm32",
                "Mozilla Firefox 133.0.3 (x86 it)",
                "Mozilla Firefox (x86 it)",
                "133.0.3",
                "Mozilla",
            ),
            e(
                "user:S-1-5-21-1-2-3-1001",
                "AcmeTool",
                "Acme Tool 2.1",
                "2.1.0",
                "Acme Software, Inc.",
            ),
            e("hklm64", "nameless", "", "1.0", "x"),
        ];
        let r = entries_to_components(&entries);
        assert_eq!(r.skipped_updates, 1);
        assert_eq!(r.duplicates, 1);
        assert_eq!(r.components.len(), 3);
        let zip = r
            .components
            .iter()
            .find(|c| c.name.starts_with("7-Zip"))
            .unwrap();
        assert_eq!(
            zip.cpe.as_deref(),
            Some("cpe:2.3:a:7-zip:7-zip:24.08:*:*:*:*:*:*:*")
        );
        assert!(
            zip.properties
                .iter()
                .any(|p| p.name == "qh:install-date" && p.value == "2024-11-05")
        );
        let ff = r
            .components
            .iter()
            .find(|c| c.name.starts_with("Mozilla"))
            .unwrap();
        assert_eq!(
            ff.purl.as_deref(),
            Some("pkg:generic/mozilla/Mozilla%20Firefox%20%28x86%20it%29@133.0.3?arch=x86")
        );
        let acme = r
            .components
            .iter()
            .find(|c| c.name.starts_with("Acme"))
            .unwrap();
        assert!(acme.cpe.is_none());
        assert!(acme.properties.iter().any(|p| p.name == "qh:cpe-candidate"));
    }

    #[test]
    fn ps_json_shapes() {
        // normal arrays
        let (h, f) = parse_ps_extras(r#"{"hotfixes":[{"id":"KB5048654","desc":"Security Update","installed":"2024-12-10"},{"id":"KB5012170","desc":"Security Update","installed":null}],"features":[{"id":2,"name":"Web Server (IIS)","parent":0}]}"#).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(f[0].name, "Web Server (IIS)");
        // single element serialized as object, features null (client OS), BOM prefix
        let (h, f) = parse_ps_extras("\u{feff}{\"hotfixes\":{\"id\":\"KB1\",\"desc\":\"Update\",\"installed\":null},\"features\":null}").unwrap();
        assert_eq!(h.len(), 1);
        assert!(f.is_empty());
        let fc = feature_components(
            &[Feature {
                id: 2,
                name: "Web Server (IIS)".into(),
                parent: 0,
            }],
            "10.0.20348.2966",
        );
        assert_eq!(
            fc[0].cpe.as_deref(),
            Some("cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*")
        );
    }
}
