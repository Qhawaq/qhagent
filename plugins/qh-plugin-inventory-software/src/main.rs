//! inventory-software — installed software inventory as a CycloneDX 1.6 BOM.
//!
//! Action `collect` (read-only). Params (all optional):
//!   {"sources": ["dpkg","rpm","snap","flatpak","registry","hotfix","features"],
//!    "include_user_scope": true}
//! Default: every source applicable to the running OS.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

mod bom;
#[cfg_attr(not(windows), allow(dead_code))] // Windows rules are unit-tested on every OS
mod cpe;
mod linux;
mod osinfo;
mod purl;
#[cfg(windows)]
mod wincollect;
#[cfg_attr(not(windows), allow(dead_code))]
mod winmodel;

use bom::{Bom, Component, Metadata, Org, Property, Tools, prop};
use qh_plugin_sdk::{Ctx, Plugin, PluginError};
use serde_json::Value;

const NAME: &str = "inventory-software";

struct Inventory;

#[derive(Default)]
struct Collected {
    host: Option<Component>,
    components: Vec<Component>,
    meta: Vec<Property>,
}

impl Collected {
    fn stat(&mut self, source: &str, status: &str, count: usize) {
        self.meta.push(prop(
            &format!("qh:source:{source}"),
            format!("{status}:{count}"),
        ));
    }
    fn warn(&mut self, ctx: &Ctx, msg: String) {
        ctx.warn(&msg);
        self.meta.push(prop("qh:warning", msg));
    }
}

fn wants(sources: &Option<Vec<String>>, s: &str) -> bool {
    sources.as_ref().is_none_or(|v| v.iter().any(|x| x == s))
}

const KNOWN_SOURCES: &[&str] = &[
    "dpkg", "rpm", "snap", "flatpak", "registry", "hotfix", "features",
];

#[cfg(not(windows))]
fn collect_os(ctx: &Ctx, sources: &Option<Vec<String>>, c: &mut Collected) {
    use linux::*;
    use osinfo::OsRelease;
    let os = OsRelease::parse(
        &std::fs::read_to_string("/etc/os-release")
            .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
            .unwrap_or_default(),
    );

    // host component
    let mut host = Component::new(
        "operating-system",
        format!("os:{}", os.distro_qualifier()),
        os.id().to_string(),
    );
    host.version = Some(os.version_id().to_string()).filter(|s| !s.is_empty());
    host.description = os.get("PRETTY_NAME").map(str::to_string);
    if let Some((cpe, conf)) = os.cpe() {
        host.cpe = Some(cpe);
        host.properties.push(prop("qh:cpe-confidence", conf));
    }
    if let Some(k) = running_kernel() {
        host.properties.push(prop("qh:kernel-running", k));
    }
    if let Some(l) = os.get("ID_LIKE") {
        host.properties.push(prop("qh:os-like", l));
    }
    if let Some(cn) = os.get("VERSION_CODENAME") {
        host.properties.push(prop("qh:os-codename", cn));
    }
    // Same property names Syft emits: Grype/Syft read the distro from these to pick the
    // right security tracker (without them deb/rpm packages are not matched at all).
    for (k, f) in [
        ("id", "ID"),
        ("versionID", "VERSION_ID"),
        ("name", "NAME"),
        ("version", "VERSION"),
        ("prettyName", "PRETTY_NAME"),
        ("versionCodename", "VERSION_CODENAME"),
    ] {
        if let Some(v) = os.get(f) {
            host.properties.push(prop(&format!("syft:distro:{k}"), v));
        }
    }
    for (i, like) in os
        .get("ID_LIKE")
        .unwrap_or("")
        .split_whitespace()
        .enumerate()
    {
        host.properties
            .push(prop(&format!("syft:distro:idLike:{i}"), like));
    }
    c.host = Some(host);

    if wants(sources, "dpkg") {
        ctx.progress(10, "dpkg");
        match std::fs::read_to_string(DPKG_STATUS) {
            Ok(t) => {
                let pk = parse_dpkg_status(&t);
                c.stat("dpkg", "ok", pk.len());
                c.components
                    .extend(pk.iter().map(|p| deb_component(p, &os)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => c.stat("dpkg", "absent", 0),
            Err(e) => c.warn(ctx, format!("dpkg: {e}")),
        }
    }
    if wants(sources, "rpm") {
        ctx.progress(40, "rpm");
        if tool_exists("rpm") {
            match run_tool("rpm", &["-qa", "--queryformat", RPM_QUERYFORMAT]) {
                Ok(t) => {
                    let pk = parse_rpm_qa(&t);
                    c.stat("rpm", "ok", pk.len());
                    c.components
                        .extend(pk.iter().map(|p| rpm_component(p, &os)));
                }
                Err(e) => c.warn(ctx, format!("rpm: {e}")),
            }
        } else {
            c.stat("rpm", "absent", 0);
        }
    }
    if wants(sources, "snap") {
        ctx.progress(70, "snap");
        if tool_exists("snap") {
            match run_tool("snap", &["list", "--unicode=never", "--color=never"]) {
                Ok(t) => {
                    let pk = parse_snap_list(&t);
                    c.stat("snap", "ok", pk.len());
                    c.components
                        .extend(pk.iter().map(|p| app_component("snap", p)));
                }
                // "No snaps are installed yet" exits non-zero on some versions
                Err(e) if e.contains("No snaps") => c.stat("snap", "ok", 0),
                Err(e) => c.warn(ctx, format!("snap: {e}")),
            }
        } else {
            c.stat("snap", "absent", 0);
        }
    }
    if wants(sources, "flatpak") {
        ctx.progress(85, "flatpak");
        if tool_exists("flatpak") {
            match run_tool(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--app",
                    "--columns=application,version,branch,origin",
                ],
            ) {
                Ok(t) => {
                    let pk = parse_flatpak_list(&t);
                    c.stat("flatpak", "ok", pk.len());
                    c.components
                        .extend(pk.iter().map(|p| app_component("flatpak", p)));
                }
                Err(e) => c.warn(ctx, format!("flatpak: {e}")),
            }
        } else {
            c.stat("flatpak", "absent", 0);
        }
    }
}

#[cfg(windows)]
fn collect_os(ctx: &Ctx, sources: &Option<Vec<String>>, c: &mut Collected, include_users: bool) {
    let os = wincollect::os_info();
    let full = os.full_version();
    let mut host = Component::new(
        "operating-system",
        format!("os:windows:{full}"),
        os.friendly_name(),
    );
    host.version = Some(full.clone());
    host.publisher = Some("Microsoft Corporation".into());
    host.description = Some(
        format!("{} {}", os.friendly_name(), os.display_version)
            .trim()
            .to_string(),
    );
    match os.cpe() {
        Some((cpe, conf)) => {
            host.cpe = Some(cpe);
            host.properties.push(prop("qh:cpe-confidence", conf));
        }
        None => c.warn(
            ctx,
            format!(
                "no NVD product mapping for Windows build {} ({})",
                os.current_build, os.display_version
            ),
        ),
    }
    for (k, v) in [
        ("qh:windows:edition", &os.edition_id),
        ("qh:windows:installation-type", &os.installation_type),
        ("qh:windows:display-version", &os.display_version),
    ] {
        if !v.is_empty() {
            host.properties.push(prop(k, v.as_str()));
        }
    }

    if wants(sources, "registry") {
        ctx.progress(10, "registry");
        let (entries, warns) = wincollect::uninstall_entries(include_users);
        for w in warns {
            c.warn(ctx, format!("registry: {w}"));
        }
        let r = winmodel::entries_to_components(&entries);
        c.stat("registry", "ok", r.components.len());
        c.meta.push(prop(
            "qh:registry:skipped-updates",
            r.skipped_updates.to_string(),
        ));
        c.meta
            .push(prop("qh:registry:duplicates", r.duplicates.to_string()));
        c.components.extend(r.components);
        if include_users {
            c.meta
                .push(prop("qh:registry:user-scope", "loaded-hives-only"));
        }
    }
    if wants(sources, "hotfix") || (wants(sources, "features") && os.is_server()) {
        ctx.progress(60, "powershell: hotfix / features");
        match wincollect::powershell_extras().and_then(|j| winmodel::parse_ps_extras(&j)) {
            Ok((hot, feat)) => {
                if wants(sources, "hotfix") {
                    c.stat("hotfix", "ok", hot.len());
                    host.properties.extend(winmodel::hotfix_properties(&hot));
                }
                if wants(sources, "features") && os.is_server() {
                    c.stat("features", "ok", feat.len());
                    c.components
                        .extend(winmodel::feature_components(&feat, &full));
                }
            }
            Err(e) => c.warn(ctx, format!("powershell extras: {e}")),
        }
    }
    c.host = Some(host);
}

fn collect(ctx: &Ctx, params: &Value) -> Result<Value, PluginError> {
    let sources: Option<Vec<String>> = match params.get("sources") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            serde_json::from_value(v.clone())
                .map_err(|e| PluginError::invalid_params(format!("sources: {e}")))?,
        ),
    };
    if let Some(s) = &sources
        && let Some(bad) = s.iter().find(|x| !KNOWN_SOURCES.contains(&x.as_str()))
    {
        return Err(PluginError::invalid_params(format!(
            "unknown source '{bad}' (known: {KNOWN_SOURCES:?})"
        )));
    }
    #[cfg_attr(not(windows), allow(unused_variables))]
    let include_users = params
        .get("include_user_scope")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let started = std::time::Instant::now();
    let mut c = Collected::default();
    #[cfg(windows)]
    collect_os(ctx, &sources, &mut c, include_users);
    #[cfg(not(windows))]
    collect_os(ctx, &sources, &mut c);

    // stable output: sort by bom-ref, drop exact bom-ref duplicates (keeps the BOM valid)
    c.components.sort_by(|a, b| a.bom_ref.cmp(&b.bom_ref));
    let before = c.components.len();
    c.components.dedup_by(|a, b| a.bom_ref == b.bom_ref);
    if c.components.len() != before {
        c.warn(
            ctx,
            format!("{} duplicate bom-refs dropped", before - c.components.len()),
        );
    }

    // The OS goes into `components` (where Grype/Syft look for it); metadata.component is the
    // machine itself.
    let hostname = gethostname::gethostname().to_string_lossy().to_string();
    let os_comp = c.host.take().unwrap_or_else(|| {
        Component::new(
            "operating-system",
            "os:unknown".into(),
            std::env::consts::OS.into(),
        )
    });
    let mut device = Component::new("device", format!("host:{hostname}"), hostname.clone());
    device.properties = vec![
        prop("qh:hostname", &hostname),
        prop("qh:arch", std::env::consts::ARCH),
        prop("qh:os", &os_comp.bom_ref),
    ];
    c.components.insert(0, os_comp);

    let mut meta = c.meta;
    meta.push(prop("qh:agent-id", &ctx.agent_id));
    meta.push(prop("qh:component-count", c.components.len().to_string()));
    meta.push(prop(
        "qh:collection-ms",
        started.elapsed().as_millis().to_string(),
    ));

    let mut tool = Component::new(
        "application",
        "tool:qh-inventory-software".into(),
        "qh-plugin-inventory-software".into(),
    );
    tool.version = Some(env!("CARGO_PKG_VERSION").into());
    tool.supplier = Some(Org {
        name: "Qhawaq".into(),
    });

    let bom = Bom {
        bom_format: "CycloneDX",
        spec_version: bom::SPEC_VERSION,
        serial_number: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        version: 1,
        metadata: Metadata {
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            tools: Tools {
                components: vec![tool],
            },
            component: device,
            properties: meta,
        },
        components: c.components,
    };
    ctx.progress(100, "done");
    ctx.info(format!(
        "{} components in {} ms",
        bom.components.len(),
        started.elapsed().as_millis()
    ));
    serde_json::to_value(&bom).map_err(|e| PluginError::failed(e.to_string()))
}

impl Plugin for Inventory {
    const NAME: &'static str = NAME;
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(&mut self, ctx: &Ctx, action: &str, params: Value) -> Result<Value, PluginError> {
        match action {
            "collect" => collect(ctx, &params),
            other => Err(PluginError::unknown_action(other)),
        }
    }
}

fn main() {
    qh_plugin_sdk::main(Inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use winmodel::*;

    /// Builds a realistic Windows Server BOM through the real model code and writes it to
    /// $TMPDIR/qh-windows-sample-bom.json, so it can be validated against the CycloneDX schema
    /// on any OS (scripts/validate-bom.py).
    #[test]
    fn windows_sample_bom() {
        let os = osinfo::WinOs {
            product_name: "Windows Server 2022 Standard".into(),
            display_version: "21H2".into(),
            current_build: "20348".into(),
            ubr: Some(2966),
            edition_id: "ServerStandard".into(),
            installation_type: "Server".into(),
            arch: "x86_64".into(),
        };
        let e = |scope: &str, key: &str, n: &str, v: &str, p: &str| UninstallEntry {
            scope: scope.into(),
            key: key.into(),
            display_name: n.into(),
            display_version: v.into(),
            publisher: p.into(),
            install_date: "20241201".into(),
            ..Default::default()
        };
        let entries = vec![
            e(
                "hklm64",
                "Notepad++",
                "Notepad++ (64-bit x64)",
                "8.7.1",
                "Notepad++ Team",
            ),
            e(
                "hklm64",
                "{1D8E6291-B0D5-35EC-8441-6616F567A0F7}",
                "Microsoft .NET Runtime - 8.0.11 (x64)",
                "64.44.40245",
                "Microsoft Corporation",
            ),
            e(
                "hklm32",
                "Mozilla Firefox",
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
            e(
                "hklm64",
                "Strange",
                "Ünïcødé Tööl™ (x64)",
                "1.0",
                "Société Générale d'Outils",
            ),
        ];
        let r = entries_to_components(&entries);
        let mut comps = r.components;
        comps.extend(feature_components(
            &[
                Feature {
                    id: 2,
                    name: "Web Server (IIS)".into(),
                    parent: 0,
                },
                Feature {
                    id: 13,
                    name: "Server DNS".into(),
                    parent: 0,
                },
            ],
            &os.full_version(),
        ));
        let mut host = Component::new(
            "operating-system",
            format!("os:windows:{}", os.full_version()),
            os.friendly_name(),
        );
        host.version = Some(os.full_version());
        host.cpe = os.cpe().map(|c| c.0);
        host.properties = hotfix_properties(&[Hotfix {
            id: "KB5048654".into(),
            description: "Security Update".into(),
            installed: Some("2024-12-10".into()),
        }]);
        comps.sort_by(|a, b| a.bom_ref.cmp(&b.bom_ref));
        comps.insert(0, host);
        let device = Component::new("device", "host:srv01".into(), "srv01".into());
        let bom = Bom {
            bom_format: "CycloneDX",
            spec_version: bom::SPEC_VERSION,
            serial_number: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            version: 1,
            metadata: Metadata {
                timestamp: "2026-12-14T10:00:00Z".into(),
                tools: Tools { components: vec![] },
                component: device,
                properties: vec![],
            },
            components: comps,
        };
        let p = std::env::temp_dir().join("qh-windows-sample-bom.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&bom).unwrap()).unwrap();
        assert_eq!(bom.components.len(), 8);
    }
}
