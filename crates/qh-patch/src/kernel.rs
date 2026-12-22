//! Linux: is the host waiting for a reboot?
//!
//! * Debian/Ubuntu: `/run/reboot-required` (+ `.pkgs`), written by package postinst hooks.
//! * Everywhere: the running kernel vs the newest installed kernel *of the same flavour*
//!   (`generic` vs `lowlatency`, `pve`, `amd64` vs `cloud-amd64`, `x86_64` vs `x86_64+debug`):
//!   comparing across flavours would report a reboot that would not change the kernel.

use crate::vercmp::str_cmp;
use std::cmp::Ordering;
use std::path::Path;

/// Flavour of a kernel release string.
/// Debian-style `6.8.0-51-generic` → "generic", `6.1.0-28-cloud-amd64` → "cloud-amd64",
/// `6.8.12-4-pve` → "pve"; RPM-style `5.14.0-427.13.1.el9_4.x86_64` → "x86_64".
pub fn flavour(release: &str) -> String {
    let b = release.as_bytes();
    // skip "<digits/dots>-<digits/dots>"
    let mut i = 0;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
        i += 1;
    }
    if b.get(i) == Some(&b'-') {
        i += 1;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
            i += 1;
        }
    }
    let rest = &release[i..];
    // "-generic", "-pve"; Raspberry Pi OS "6.6.31+rpt-rpi-v8" → "rpt-rpi-v8"
    if let Some(f) = rest.strip_prefix('-').or_else(|| rest.strip_prefix('+')) {
        return f.to_string();
    }
    // RPM style: ".el9_4.x86_64" / "el9.x86_64+debug" → last dotted segment
    release.rsplit('.').next().unwrap_or("").to_string()
}

/// Kernel releases installed, from `/boot/vmlinuz-*` (fallback `/usr/lib/modules/*/vmlinuz`).
pub fn installed_kernels(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(root.join("boot"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_prefix("vmlinuz-")
                .map(str::to_string)
        })
        .filter(|r| {
            !r.starts_with("0-rescue") && r.as_bytes().first().is_some_and(u8::is_ascii_digit)
        })
        .collect();
    if out.is_empty() {
        out = std::fs::read_dir(root.join("usr/lib/modules"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("vmlinuz").is_file())
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .collect();
    }
    out
}

/// Newest installed kernel with the same flavour as `running`.
pub fn latest_same_flavour(running: &str, installed: &[String]) -> Option<String> {
    let f = flavour(running);
    installed
        .iter()
        .filter(|k| flavour(k) == f)
        .max_by(|a, b| str_cmp(a, b))
        .cloned()
}

#[derive(Debug, Default, PartialEq)]
pub struct RebootInfo {
    pub reasons: Vec<String>,
    pub packages: Vec<String>,
    pub running: Option<String>,
    pub latest: Option<String>,
}

pub fn check(root: &Path) -> RebootInfo {
    let mut r = RebootInfo::default();
    for dir in ["run", "var/run"] {
        let f = root.join(dir).join("reboot-required");
        if f.exists() {
            r.reasons.push("reboot-required-file".into());
            if let Ok(t) = std::fs::read_to_string(root.join(dir).join("reboot-required.pkgs")) {
                let mut seen = std::collections::BTreeSet::new();
                r.packages = t
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && seen.insert(l.to_string()))
                    .map(str::to_string)
                    .collect();
            }
            break;
        }
    }
    r.running = std::fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
        .ok()
        .map(|s| s.trim().to_string());
    if let Some(run) = &r.running {
        let inst = installed_kernels(root);
        r.latest = latest_same_flavour(run, &inst);
        if let Some(l) = &r.latest
            && str_cmp(l, run) == Ordering::Greater
        {
            r.reasons.push("kernel".into());
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flavours() {
        assert_eq!(flavour("6.8.0-51-generic"), "generic");
        assert_eq!(flavour("6.8.0-51-lowlatency"), "lowlatency");
        assert_eq!(flavour("6.1.0-28-cloud-amd64"), "cloud-amd64");
        assert_eq!(flavour("6.8.12-4-pve"), "pve");
        assert_eq!(flavour("5.14.0-427.13.1.el9_4.x86_64"), "x86_64");
        assert_eq!(
            flavour("5.14.0-427.13.1.el9_4.x86_64+debug"),
            "x86_64+debug"
        );
        assert_eq!(flavour("6.11.4-301.fc41.x86_64"), "x86_64");
        assert_eq!(flavour("6.6.31+rpt-rpi-v8"), "rpt-rpi-v8");
    }

    #[test]
    fn latest_ignores_other_flavours() {
        let inst: Vec<String> = [
            "6.8.0-49-generic",
            "6.8.0-52-generic",
            "6.8.0-60-lowlatency",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            latest_same_flavour("6.8.0-49-generic", &inst).as_deref(),
            Some("6.8.0-52-generic")
        );
        assert_eq!(
            latest_same_flavour("6.8.0-60-lowlatency", &inst).as_deref(),
            Some("6.8.0-60-lowlatency")
        );
        let rh: Vec<String> = [
            "5.14.0-427.13.1.el9_4.x86_64",
            "5.14.0-503.11.1.el9_5.x86_64",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            latest_same_flavour("5.14.0-427.13.1.el9_4.x86_64", &rh).as_deref(),
            Some("5.14.0-503.11.1.el9_5.x86_64")
        );
    }

    #[test]
    fn check_on_fake_root() {
        let d = std::env::temp_dir().join(format!("qh-patch-kernel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for p in ["boot", "run", "proc/sys/kernel"] {
            std::fs::create_dir_all(d.join(p)).unwrap();
        }
        std::fs::write(d.join("proc/sys/kernel/osrelease"), "6.8.0-49-generic\n").unwrap();
        for k in ["6.8.0-49-generic", "6.8.0-52-generic", "0-rescue-abc"] {
            std::fs::write(d.join("boot").join(format!("vmlinuz-{k}")), "").unwrap();
        }
        std::fs::write(d.join("run/reboot-required"), "").unwrap();
        std::fs::write(
            d.join("run/reboot-required.pkgs"),
            "linux-image-6.8.0-52-generic\nlibc6\nlibc6\n",
        )
        .unwrap();
        let r = check(&d);
        assert_eq!(r.reasons, vec!["reboot-required-file", "kernel"]);
        assert_eq!(r.packages, vec!["linux-image-6.8.0-52-generic", "libc6"]);
        assert_eq!(r.latest.as_deref(), Some("6.8.0-52-generic"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
