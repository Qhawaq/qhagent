//! qh-patch — OS update logic shared by the `patch-os` (read-only, unprivileged) and
//! `patch-os-apply` (mutating, elevated) plugins: scan, diagnosis, host identity.
//! Installation and repair live only in the `patch-os-apply` binary.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

#![cfg_attr(not(unix), allow(dead_code))]

pub mod apt;
pub mod common;
pub mod diag;
pub mod dnf;
pub mod kernel;
pub mod vercmp;
#[cfg(windows)]
pub mod wincollect;
pub mod windiag;
pub mod winmodel;

use common::Collected;
use qh_plugin_sdk::{Ctx, PluginError};
use qh_protocol::patch::{Metadata, PatchScan, Reboot, SCHEMA, ScanStatus};
use serde_json::Value;

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().to_string()
}

#[derive(Debug, PartialEq)]
pub struct ScanParams {
    pub stale_after_hours: u64,
    pub online: bool,
    pub server: winmodel::Server,
}

impl Default for ScanParams {
    fn default() -> Self {
        Self {
            stale_after_hours: 48,
            online: true,
            server: winmodel::Server::Default,
        }
    }
}

pub fn parse_scan_params(v: &Value) -> Result<ScanParams, PluginError> {
    let mut p = ScanParams::default();
    let obj = match v {
        Value::Null => return Ok(p),
        Value::Object(o) => o,
        _ => return Err(PluginError::invalid_params("params must be an object")),
    };
    for (k, val) in obj {
        match k.as_str() {
            "stale_after_hours" => {
                p.stale_after_hours =
                    val.as_u64()
                        .filter(|h| (1..=8760).contains(h))
                        .ok_or_else(|| {
                            PluginError::invalid_params("stale_after_hours: integer 1..8760")
                        })?
            }
            "online" => {
                p.online = val
                    .as_bool()
                    .ok_or_else(|| PluginError::invalid_params("online: boolean"))?
            }
            "server" => {
                p.server = val
                    .as_str()
                    .and_then(winmodel::Server::parse)
                    .ok_or_else(|| {
                        PluginError::invalid_params(
                            "server: \"default\", \"windows-update\" or \"microsoft-update\"",
                        )
                    })?
            }
            other => {
                return Err(PluginError::invalid_params(format!(
                    "unknown parameter '{other}'"
                )));
            }
        }
    }
    Ok(p)
}

#[cfg(unix)]
pub fn gather(ctx: &Ctx, _p: &ScanParams, c: &mut Collected) -> Result<(), PluginError> {
    let r = if apt::live::available() {
        apt::live::collect(ctx, c)
    } else if dnf::live::available() {
        dnf::live::collect(ctx, c)
    } else {
        return Err(PluginError::failed(
            "no supported package manager found (apt-get + dpkg, or dnf + rpm)",
        ));
    };
    r.map_err(PluginError::failed)?;
    ctx.progress(90, "reboot");
    let k = kernel::check(std::path::Path::new("/"));
    for x in k.reasons {
        common::push_uniq(&mut c.reboot_reasons, x);
    }
    for x in k.packages {
        common::push_uniq(&mut c.reboot_packages, x);
    }
    c.running_kernel = k.running;
    c.latest_kernel = k.latest;
    Ok(())
}

#[cfg(windows)]
pub fn gather(ctx: &Ctx, p: &ScanParams, c: &mut Collected) -> Result<(), PluginError> {
    ctx.progress(
        10,
        if p.online {
            "Windows Update: online search"
        } else {
            "Windows Update: last scan"
        },
    );
    let out = wincollect::run_script(&winmodel::script(p.online, p.server))
        .map_err(PluginError::failed)?;
    winmodel::parse(&out, p.online, p.server, &now(), c).map_err(PluginError::failed)?;
    for w in &c.warnings {
        ctx.warn(w);
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn gather(_: &Ctx, _: &ScanParams, _: &mut Collected) -> Result<(), PluginError> {
    Err(PluginError::unsupported_os())
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Turn what a backend collected into the output document.
pub fn assemble(
    mut c: Collected,
    p: &ScanParams,
    host: (&str, &str),
    now: chrono::DateTime<chrono::Utc>,
    ms: u64,
) -> PatchScan {
    let mut md = Metadata {
        online: c.online,
        service: c.service.take(),
        last_install_success: c.last_install_success.take(),
        ..Default::default()
    };
    if let Some((t, m)) = c.metadata_time.take() {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&t) {
            md.age_secs = Some((now - dt.with_timezone(&chrono::Utc)).num_seconds().max(0));
        }
        md.refreshed = Some(t);
        md.method = Some(m);
    }
    md.stale = md
        .age_secs
        .is_none_or(|a| a > (p.stale_after_hours * 3600) as i64);
    if md.stale {
        c.warnings.push(match md.age_secs {
            Some(a) => format!(
                "package metadata is {} h old (threshold {} h): updates published since then are missing",
                a / 3600,
                p.stale_after_hours
            ),
            None => "age of the package metadata is unknown: the list of updates may be outdated".into(),
        });
    }
    let status = if c.partial {
        ScanStatus::Partial
    } else if md.stale {
        ScanStatus::Stale
    } else {
        ScanStatus::Ok
    };
    c.updates
        .sort_by(|a, b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    let mut scan = PatchScan {
        schema: SCHEMA.into(),
        bom_ref: format!("host:{}", host.0),
        hostname: host.0.into(),
        agent_id: host.1.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        timestamp: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        manager: c.manager,
        status,
        metadata: md,
        auto_update: c.auto,
        reboot: Reboot {
            required: !c.reboot_reasons.is_empty(),
            reasons: c.reboot_reasons,
            packages: c.reboot_packages,
            running_kernel: c.running_kernel,
            latest_kernel: c.latest_kernel,
        },
        updates: c.updates,
        warnings: c.warnings,
        collection_ms: ms,
        ..Default::default()
    };
    scan.summarize();
    scan
}

/// Full scan (used by `patch-os scan` and by `patch-os-apply` before/after installing).
pub fn scan_with(ctx: &Ctx, p: &ScanParams) -> Result<PatchScan, PluginError> {
    let started = std::time::Instant::now();
    let mut c = Collected::default();
    gather(ctx, p, &mut c)?;
    let hostname = hostname();
    let scan = assemble(
        c,
        p,
        (&hostname, &ctx.agent_id),
        chrono::Utc::now(),
        started.elapsed().as_millis() as u64,
    );
    ctx.progress(100, "done");
    ctx.info(format!(
        "{}: {} updates ({} security, {} unclassified), reboot required: {}, status {:?}, {} ms",
        scan.manager,
        scan.summary.total,
        scan.summary.security,
        scan.summary.unclassified,
        scan.reboot.required,
        scan.status,
        scan.collection_ms
    ));
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qh_protocol::patch::{Update, UpdateAction};
    use serde_json::json;

    #[test]
    fn params() {
        assert_eq!(
            parse_scan_params(&Value::Null).unwrap().stale_after_hours,
            48
        );
        let p = parse_scan_params(
            &json!({"online": false, "server": "microsoft-update", "stale_after_hours": 24}),
        )
        .unwrap();
        assert_eq!(
            (p.online, p.server, p.stale_after_hours),
            (false, winmodel::Server::MicrosoftUpdate, 24)
        );
        for bad in [
            json!({"x": 1}),
            json!({"online": "yes"}),
            json!({"server": "evil; rm"}),
            json!({"stale_after_hours": 0}),
            json!([1]),
        ] {
            assert!(parse_scan_params(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn assemble_status() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let p = parse_scan_params(&Value::Null).unwrap();
        let mk = |t: Option<&str>, partial: bool| {
            let mut c = Collected {
                manager: "apt".into(),
                metadata_time: t.map(|t| (t.to_string(), "lists-partial".to_string())),
                partial,
                reboot_reasons: vec!["kernel".into()],
                ..Default::default()
            };
            let mut u = Update::new("b", UpdateAction::Upgrade);
            u.security = Some(true);
            c.updates = vec![u, Update::new("a", UpdateAction::Upgrade)];
            assemble(c, &p, ("srv01", "srv01.site1"), now, 5)
        };
        let s = mk(Some("2026-12-15T03:00:00Z"), false);
        assert_eq!(
            (s.status, s.metadata.age_secs, s.metadata.stale),
            (ScanStatus::Ok, Some(9 * 3600), false)
        );
        assert_eq!(
            (s.bom_ref.as_str(), s.updates[0].name.as_str()),
            ("host:srv01", "a")
        );
        assert_eq!(
            (s.summary.total, s.summary.security, s.summary.unclassified),
            (2, 1, 1)
        );
        assert!(s.reboot.required);
        let s = mk(Some("2026-12-10T12:00:00Z"), false);
        assert_eq!(s.status, ScanStatus::Stale);
        assert!(s.warnings[0].contains("120 h old"));
        assert_eq!(mk(None, false).status, ScanStatus::Stale);
        assert_eq!(
            mk(Some("2026-12-15T03:00:00Z"), true).status,
            ScanStatus::Partial
        );
    }
}
