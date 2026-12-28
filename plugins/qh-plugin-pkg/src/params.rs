//! Job parameters. Every value ends up on a command line run as root, so validation is strict
//! even though jobs are signed: unknown keys rejected, names and versions whitelisted.

use qh_plugin_sdk::PluginError;
use qh_protocol::pkg::{PackageSpec, Source};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Install,
    Remove,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Install => "install",
            Action::Remove => "remove",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reboot {
    Never,
    IfRequired,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub action: Action,
    pub packages: Vec<PackageSpec>,
    pub source: Source,
    /// Refresh the package metadata before planning (install only). Default true.
    pub refresh: bool,
    /// Install: already installed without a requested version → upgrade to the candidate.
    /// Default false ("present" semantics: an installed package is left alone).
    pub upgrade: bool,
    pub allow_downgrade: bool,
    /// apt: `--install-recommends` / `--no-install-recommends`; None = the host's setting.
    pub install_recommends: Option<bool>,
    /// Remove: purge configuration files too.
    pub purge: bool,
    /// Remove: also remove dependencies nothing else needs any more.
    pub autoremove: bool,
    /// Removals the job did not ask for (dependents, conflicts) accepted beyond `allow_removals`.
    pub max_extra_removals: usize,
    /// Packages the job accepts to see removed although it did not ask for them.
    pub allow_removals: Vec<String>,
    /// Remove, Windows: go on although other software declares that it uses the package.
    pub ignore_dependents: bool,
    pub reboot: Reboot,
    pub reboot_delay_secs: u64,
    pub busy_wait_secs: u64,
    pub dry_run: bool,
}

impl Request {
    fn new(action: Action) -> Self {
        Self {
            action,
            packages: Vec::new(),
            source: Source::Internal,
            refresh: true,
            upgrade: false,
            allow_downgrade: false,
            install_recommends: None,
            purge: false,
            autoremove: false,
            max_extra_removals: 0,
            allow_removals: Vec::new(),
            ignore_dependents: false,
            reboot: Reboot::Never,
            reboot_delay_secs: 300,
            busy_wait_secs: 600,
            dry_run: false,
        }
    }
}

fn bad(m: impl Into<String>) -> PluginError {
    PluginError::invalid_params(m)
}
fn uint(v: &Value, k: &str, lo: u64, hi: u64) -> Result<u64, PluginError> {
    v.as_u64()
        .filter(|x| (lo..=hi).contains(x))
        .ok_or_else(|| bad(format!("{k}: integer {lo}..{hi}")))
}
fn boolean(v: &Value, k: &str) -> Result<bool, PluginError> {
    v.as_bool().ok_or_else(|| bad(format!("{k}: boolean")))
}

/// Debian / RPM package name (no `:arch`, that goes in `arch`).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-._".contains(c))
}

/// Debian (`1:2.3+dfsg-1ubuntu0.1~24.04`) or RPM (`1:2.3-4.el9_4`) version.
pub fn valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().next().is_some_and(|c| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.:~_^".contains(c))
}

pub fn valid_arch(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn names(v: &Value, k: &str) -> Result<Vec<String>, PluginError> {
    let a = v
        .as_array()
        .ok_or_else(|| bad(format!("{k}: array of package names")))?;
    if a.len() > 500 {
        return Err(bad(format!("{k}: at most 500")));
    }
    a.iter()
        .map(|n| {
            n.as_str()
                .filter(|s| valid_name(s))
                .map(String::from)
                .ok_or_else(|| bad(format!("{k}: invalid package name {n}")))
        })
        .collect()
}

fn packages(v: &Value, action: Action) -> Result<Vec<PackageSpec>, PluginError> {
    let a = v
        .as_array()
        .ok_or_else(|| bad("packages: array of {name, version?, arch?}"))?;
    if a.is_empty() || a.len() > 200 {
        return Err(bad("packages: 1..200 entries"));
    }
    let mut out: Vec<PackageSpec> = Vec::new();
    for e in a {
        // a bare string is accepted as {"name": ...}
        let spec: PackageSpec = match e {
            Value::String(s) => PackageSpec {
                name: s.clone(),
                ..Default::default()
            },
            _ => {
                serde_json::from_value(e.clone()).map_err(|err| bad(format!("packages: {err}")))?
            }
        };
        if !valid_name(&spec.name) {
            return Err(bad(format!("packages: invalid name {:?}", spec.name)));
        }
        if let Some(v) = &spec.version {
            if !valid_version(v) {
                return Err(bad(format!("packages: invalid version {v:?}")));
            }
            if action == Action::Remove {
                return Err(bad(
                    "packages: version is not accepted for remove (the installed one is removed)",
                ));
            }
        }
        if let Some(a) = &spec.arch
            && !valid_arch(a)
        {
            return Err(bad(format!("packages: invalid arch {a:?}")));
        }
        if cfg!(not(windows)) && (spec.installer.is_some() || spec.detect.is_some()) {
            return Err(bad(format!(
                "packages: {}: installer/detect are Windows-only fields",
                spec.name
            )));
        }
        #[cfg(windows)]
        crate::win::validate(&spec, action).map_err(|e| bad(format!("packages: {e}")))?;
        if out
            .iter()
            .any(|o| o.name == spec.name && o.arch == spec.arch)
        {
            return Err(bad(format!("packages: {} listed twice", spec.name)));
        }
        out.push(spec);
    }
    Ok(out)
}

pub fn parse(action: Action, v: &Value) -> Result<Request, PluginError> {
    let mut r = Request::new(action);
    let o: &Map<String, Value> = v
        .as_object()
        .ok_or_else(|| bad("params must be an object with \"packages\""))?;
    let mut have_packages = false;
    for (k, val) in o {
        let install_only = matches!(
            k.as_str(),
            "source" | "refresh" | "upgrade" | "allow_downgrade" | "install_recommends"
        );
        let remove_only = matches!(k.as_str(), "purge" | "autoremove" | "ignore_dependents");
        if (install_only && action != Action::Install) || (remove_only && action != Action::Remove)
        {
            return Err(bad(format!("{k}: not a parameter of {}", action.as_str())));
        }
        match k.as_str() {
            "packages" => {
                r.packages = packages(val, action)?;
                have_packages = true;
            }
            "source" => {
                r.source = match val.as_str() {
                    Some("internal") => Source::Internal,
                    Some("public") => Source::Public,
                    _ => return Err(bad("source: \"internal\" or \"public\"")),
                }
            }
            "refresh" => r.refresh = boolean(val, k)?,
            "upgrade" => r.upgrade = boolean(val, k)?,
            "allow_downgrade" => r.allow_downgrade = boolean(val, k)?,
            "install_recommends" => r.install_recommends = Some(boolean(val, k)?),
            "purge" => r.purge = boolean(val, k)?,
            "autoremove" => r.autoremove = boolean(val, k)?,
            "ignore_dependents" if cfg!(windows) => r.ignore_dependents = boolean(val, k)?,
            "ignore_dependents" => return Err(bad("ignore_dependents: Windows only (allow_removals here)")),
            "max_extra_removals" => r.max_extra_removals = uint(val, k, 0, 100)? as usize,
            "allow_removals" => r.allow_removals = names(val, k)?,
            "reboot" => {
                r.reboot = match val.as_str() {
                    Some("never") => Reboot::Never,
                    Some("if-required") => Reboot::IfRequired,
                    _ => return Err(bad("reboot: \"never\" or \"if-required\"")),
                }
            }
            "reboot_delay_secs" => r.reboot_delay_secs = uint(val, k, 60, 86400)?,
            "busy_wait_secs" => r.busy_wait_secs = uint(val, k, 0, 7200)?,
            "dry_run" => r.dry_run = boolean(val, k)?,
            other => return Err(bad(format!("unknown parameter '{other}'"))),
        }
    }
    if !have_packages {
        return Err(bad("packages is required"));
    }
    Ok(r)
}

// Linux-style package specs: on Windows every spec also needs detect/installer (win.rs tests)
#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn install() {
        let r = parse(
            Action::Install,
            &json!({"packages": ["htop", {"name": "libssl3", "arch": "i386"}, {"name": "nginx", "version": "1.24.0-2ubuntu7.1"}],
                    "source": "public", "dry_run": true}),
        )
        .unwrap();
        assert_eq!(r.packages.len(), 3);
        assert_eq!(
            (r.source, r.dry_run, r.refresh, r.upgrade),
            (Source::Public, true, true, false)
        );
        assert_eq!(r.max_extra_removals, 0);
        for b in [
            json!({}),
            json!({"packages": []}),
            json!({"packages": ["-o APT::x"]}),
            json!({"packages": ["a;b"]}),
            json!({"packages": [{"name": "a", "version": "1.0; rm -rf /"}]}),
            json!({"packages": [{"name": "a", "version": "--force"}]}),
            json!({"packages": [{"name": "a", "arch": "amd64 x"}]}),
            json!({"packages": ["a", "a"]}),
            json!({"packages": ["a"], "source": "anywhere"}),
            json!({"packages": ["a"], "purge": true}),
            json!({"packages": ["a"], "nope": 1}),
            json!({"packages": [{"name": "a", "evil": 1}]}),
        ] {
            assert!(parse(Action::Install, &b).is_err(), "{b}");
        }
        // Windows-only fields are refused elsewhere
        let win = json!({"packages": [{"name": "a", "detect": {"type": "file", "path": "C:\\x"}}]});
        assert_eq!(parse(Action::Install, &win).is_err(), cfg!(not(windows)));
        assert!(valid_version("1:2.3+dfsg-1ubuntu0.1~24.04") && valid_version("2.3-4.el9_4"));
        assert!(!valid_version("1 2") && !valid_name("-x") && !valid_name(".x"));
    }

    #[test]
    fn remove() {
        let r = parse(
            Action::Remove,
            &json!({"packages": ["htop"], "purge": true, "autoremove": true, "max_extra_removals": 2, "allow_removals": ["htop-doc"]}),
        )
        .unwrap();
        assert!(r.purge && r.autoremove);
        assert_eq!((r.max_extra_removals, r.allow_removals.len()), (2, 1));
        for b in [
            json!({"packages": [{"name": "htop", "version": "1"}]}),
            json!({"packages": ["htop"], "source": "public"}),
            json!({"packages": ["htop"], "upgrade": true}),
            json!({"packages": ["htop"], "ignore_dependents": true}),
            json!({"packages": ["htop"], "allow_removals": ["x y"]}),
            json!({"packages": ["htop"], "max_extra_removals": 1000}),
        ] {
            assert!(parse(Action::Remove, &b).is_err(), "{b}");
        }
    }
}
