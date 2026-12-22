//! Linux package sources. Parsers are pure functions over text (unit-tested with fixtures);
//! collectors read the real files / run the real tools.

use crate::bom::{Component, Org, prop, short};
use crate::osinfo::OsRelease;
use crate::purl;
use std::process::Command;

// ------------------------------------------------------------------ dpkg

#[derive(Debug, Default, Clone)]
pub struct DebPkg {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub status: String,
    pub source: Option<String>,
    pub source_version: Option<String>,
    pub maintainer: Option<String>,
    pub homepage: Option<String>,
    pub description: Option<String>,
    pub installed_size_kib: Option<u64>,
    pub section: Option<String>,
}

/// Parse /var/lib/dpkg/status. Keeps only packages whose state is "installed"
/// (want = install or hold): config-files-only ("rc") and half-installed entries are skipped.
pub fn parse_dpkg_status(text: &str) -> Vec<DebPkg> {
    let mut out = Vec::new();
    for para in text.split("\n\n") {
        let mut p = DebPkg::default();
        for line in para.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue; // continuation (Description body, Conffiles...)
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let v = v.trim();
            match k {
                "Package" => p.name = v.to_string(),
                "Version" => p.version = v.to_string(),
                "Architecture" => p.arch = v.to_string(),
                "Status" => p.status = v.to_string(),
                "Maintainer" => p.maintainer = Some(v.to_string()),
                "Homepage" => p.homepage = Some(v.to_string()),
                "Description" => p.description = Some(v.to_string()),
                "Section" => p.section = Some(v.to_string()),
                "Installed-Size" => p.installed_size_kib = v.parse().ok(),
                "Source" => {
                    // "Source: glibc" or "Source: glibc (2.39-0ubuntu8.3)"
                    match v.split_once(' ') {
                        Some((n, rest)) => {
                            p.source = Some(n.to_string());
                            p.source_version = Some(
                                rest.trim()
                                    .trim_start_matches('(')
                                    .trim_end_matches(')')
                                    .to_string(),
                            );
                        }
                        None => p.source = Some(v.to_string()),
                    }
                }
                _ => {}
            }
        }
        if p.name.is_empty() || p.version.is_empty() {
            continue;
        }
        let st: Vec<&str> = p.status.split_whitespace().collect();
        let installed =
            st.len() == 3 && matches!(st[0], "install" | "hold") && st[2] == "installed";
        if installed {
            out.push(p);
        }
    }
    out
}

pub fn deb_component(p: &DebPkg, os: &OsRelease) -> Component {
    let mut q = vec![("arch", p.arch.clone()), ("distro", os.distro_qualifier())];
    // Same rule as Syft: upstream = source, or source@source-version when dpkg records a
    // source version (it does only when it differs from the binary version). Grype matches
    // the source's advisories against that version: without it, a binary with its own
    // version scheme (libldb2 2:2.11.0+samba4.23.6 from samba 2:4.23.6) or a transitional
    // package (telnet 0.17+2.7 from inetutils 2:2.7) looks older than the fix.
    if let Some(src) = &p.source {
        match &p.source_version {
            Some(sv) if !sv.is_empty() && sv != &p.version => q.push(("upstream", format!("{src}@{sv}"))),
            _ if src != &p.name => q.push(("upstream", src.clone())),
            _ => {}
        }
    }
    let purl = purl::build(
        "deb",
        Some(&os.purl_namespace()),
        &p.name,
        Some(&p.version),
        &q,
    );
    let mut c = Component::new("library", purl.clone(), p.name.clone());
    c.version = Some(p.version.clone());
    c.purl = Some(purl);
    c.description = p.description.as_deref().map(|d| short(d, 160));
    if let Some(m) = &p.maintainer {
        c.supplier = Some(Org { name: m.clone() });
    }
    c.properties.push(prop("qh:source", "dpkg"));
    c.properties.push(prop("qh:arch", &p.arch));
    if let Some(s) = &p.source {
        c.properties.push(prop("qh:source-package", s));
    }
    if let Some(v) = &p.source_version {
        c.properties.push(prop("qh:source-version", v));
    }
    if p.status.starts_with("hold") {
        c.properties.push(prop("qh:held", "true"));
    }
    if let Some(s) = &p.section {
        c.properties.push(prop("qh:section", s));
    }
    if let Some(sz) = p.installed_size_kib {
        c.properties
            .push(prop("qh:installed-size-kib", sz.to_string()));
    }
    c
}

pub const DPKG_STATUS: &str = "/var/lib/dpkg/status";

// ------------------------------------------------------------------ rpm

pub const RPM_QUERYFORMAT: &str = "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t%{SOURCERPM}\\t%{INSTALLTIME}\\t%{SUMMARY}\\n";

#[derive(Debug, Clone)]
pub struct RpmPkg {
    pub name: String,
    pub epoch: u64,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub vendor: Option<String>,
    pub source_rpm: Option<String>,
    pub install_time: Option<i64>,
    pub summary: Option<String>,
}

fn none_if_unset(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s != "(none)").then(|| s.to_string())
}

pub fn parse_rpm_qa(text: &str) -> Vec<RpmPkg> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 9 || f[0] == "gpg-pubkey" {
                return None; // gpg-pubkey entries are imported signing keys, not software
            }
            Some(RpmPkg {
                name: f[0].to_string(),
                epoch: f[1].trim().parse().unwrap_or(0),
                version: f[2].to_string(),
                release: f[3].to_string(),
                arch: f[4].to_string(),
                vendor: none_if_unset(f[5]),
                source_rpm: none_if_unset(f[6]),
                install_time: f[7].trim().parse().ok(),
                summary: none_if_unset(f[8]),
            })
        })
        .collect()
}

pub fn rpm_component(p: &RpmPkg, os: &OsRelease) -> Component {
    let ver = format!("{}-{}", p.version, p.release);
    let mut q = vec![("arch", p.arch.clone()), ("distro", os.distro_qualifier())];
    if p.epoch > 0 {
        q.push(("epoch", p.epoch.to_string()));
    }
    if let Some(s) = &p.source_rpm {
        q.push(("upstream", s.clone()));
    }
    let purl = purl::build("rpm", Some(&os.purl_namespace()), &p.name, Some(&ver), &q);
    let mut c = Component::new("library", purl.clone(), p.name.clone());
    c.version = Some(if p.epoch > 0 {
        format!("{}:{ver}", p.epoch)
    } else {
        ver
    });
    c.purl = Some(purl);
    c.description = p.summary.as_deref().map(|d| short(d, 160));
    if let Some(v) = &p.vendor {
        c.supplier = Some(Org { name: v.clone() });
    }
    c.properties.push(prop("qh:source", "rpm"));
    c.properties.push(prop("qh:arch", &p.arch));
    if let Some(s) = &p.source_rpm {
        c.properties.push(prop("qh:source-package", s));
    }
    if let Some(t) = p
        .install_time
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
    {
        c.properties
            .push(prop("qh:install-date", t.format("%Y-%m-%d").to_string()));
    }
    c
}

// ------------------------------------------------------------------ snap / flatpak

#[derive(Debug, Clone)]
pub struct AppPkg {
    pub name: String,
    pub version: String,
    pub publisher: Option<String>,
    pub extra: Vec<(String, String)>,
}

/// `snap list --unicode=never --color=never`:
/// Name  Version  Rev  Tracking  Publisher  Notes
pub fn parse_snap_list(text: &str) -> Vec<AppPkg> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 5 {
                return None;
            }
            let publisher = f[4].trim_end_matches('*').trim_end_matches('✓').to_string();
            Some(AppPkg {
                name: f[0].to_string(),
                version: f[1].to_string(),
                publisher: (publisher != "-").then_some(publisher),
                extra: vec![
                    ("qh:snap-revision".into(), f[2].into()),
                    ("qh:snap-channel".into(), f[3].into()),
                ],
            })
        })
        .collect()
}

/// `flatpak list --system --app --columns=application,version,branch,origin` (tab separated)
pub fn parse_flatpak_list(text: &str) -> Vec<AppPkg> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.is_empty() || f[0].trim().is_empty() {
                return None;
            }
            let get = |i: usize| f.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
            Some(AppPkg {
                name: get(0),
                version: get(1),
                publisher: None,
                extra: vec![
                    ("qh:flatpak-branch".into(), get(2)),
                    ("qh:flatpak-origin".into(), get(3)),
                ],
            })
        })
        .collect()
}

pub fn app_component(kind: &str, p: &AppPkg) -> Component {
    let ver = (!p.version.is_empty()).then(|| p.version.clone());
    let purl = purl::build("generic", Some(kind), &p.name, ver.as_deref(), &[]);
    let mut c = Component::new("application", purl.clone(), p.name.clone());
    c.version = ver;
    c.purl = Some(purl);
    c.publisher = p.publisher.clone();
    c.properties.push(prop("qh:source", kind));
    if let Some((cpe, v)) = crate::cpe::linux_app_rule(&p.name, &p.version) {
        c.cpe = Some(cpe);
        c.properties.push(prop("qh:cpe-confidence", "high"));
        if v != p.version {
            c.properties.push(prop("qh:cpe-version", v));
        }
    }
    for (k, v) in &p.extra {
        if !v.is_empty() {
            c.properties.push(prop(k, v));
        }
    }
    c
}

// ------------------------------------------------------------------ collectors

pub fn run_tool(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{cmd} exited with {}: {}",
            out.status,
            short(&String::from_utf8_lossy(&out.stderr), 300)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn tool_exists(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
}

pub fn running_kernel() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DPKG: &str = "Package: openssl
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 1885
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 3.0.13-0ubuntu3.18
Description: Secure Sockets Layer toolkit - cryptographic utility
 This package is part of the OpenSSL project's implementation.
Conffiles:
 /etc/ssl/openssl.cnf 953fe829df1b6f2b1b39c7742ab6d0b8

Package: libc6
Status: hold ok installed
Architecture: amd64
Source: glibc (2.39-0ubuntu8.3)
Version: 2.39-0ubuntu8.4
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>

Package: qemu-utils
Status: install ok installed
Architecture: amd64
Source: qemu
Version: 1:8.2.2+ds-0ubuntu1.4

Package: libldb2
Status: install ok installed
Architecture: amd64
Source: samba (2:4.23.6+dfsg-1ubuntu2.4)
Version: 2:2.11.0+samba4.23.6+dfsg-1ubuntu2.4

Package: telnet
Status: install ok installed
Architecture: all
Source: inetutils (2:2.7-2ubuntu1.1)
Version: 0.17+2.7-2ubuntu1.1

Package: coreutils
Status: install ok installed
Architecture: all
Source: coreutils-from (0.0.0~ubuntu25)
Version: 9.5-1ubuntu2+0.0.0~ubuntu25

Package: foo
Status: install ok installed
Architecture: amd64
Source: foo (1.0-1)
Version: 1.0-1+b1

Package: old-removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: broken
Status: install reinstreq half-installed
Architecture: amd64
Version: 2.0
";

    fn os() -> OsRelease {
        OsRelease::parse("ID=ubuntu\nVERSION_ID=\"24.04\"\n")
    }

    #[test]
    fn dpkg_states_and_fields() {
        let v = parse_dpkg_status(DPKG);
        let names: Vec<_> = v.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["openssl", "libc6", "qemu-utils", "libldb2", "telnet", "coreutils", "foo"]);
        assert_eq!(v[1].source.as_deref(), Some("glibc"));
        assert_eq!(v[1].source_version.as_deref(), Some("2.39-0ubuntu8.3"));
        assert_eq!(
            v[0].description.as_deref(),
            Some("Secure Sockets Layer toolkit - cryptographic utility")
        );
    }

    #[test]
    fn deb_purls() {
        let v = parse_dpkg_status(DPKG);
        let o = os();
        assert_eq!(
            deb_component(&v[0], &o).purl.unwrap(),
            "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.18?arch=amd64&distro=ubuntu-24.04"
        );
        assert_eq!(
            deb_component(&v[1], &o).purl.unwrap(),
            "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.4?arch=amd64&distro=ubuntu-24.04&upstream=glibc%402.39-0ubuntu8.3"
        );
        let c = deb_component(&v[2], &o);
        assert_eq!(
            c.purl.unwrap(),
            "pkg:deb/ubuntu/qemu-utils@1%3A8.2.2%2Bds-0ubuntu1.4?arch=amd64&distro=ubuntu-24.04&upstream=qemu"
        );
        assert!(
            deb_component(&v[1], &o)
                .properties
                .iter()
                .any(|p| p.name == "qh:held")
        );
        // source version recorded by dpkg (differs from the binary): in the purl, like Syft
        let purl = |n: &str| deb_component(v.iter().find(|p| p.name == n).unwrap(), &o).purl.unwrap();
        assert_eq!(
            purl("libldb2"),
            "pkg:deb/ubuntu/libldb2@2%3A2.11.0%2Bsamba4.23.6%2Bdfsg-1ubuntu2.4?arch=amd64&distro=ubuntu-24.04&upstream=samba%402%3A4.23.6%2Bdfsg-1ubuntu2.4"
        );
        assert!(purl("telnet").ends_with("&upstream=inetutils%402%3A2.7-2ubuntu1.1"));
        assert!(purl("coreutils").ends_with("&upstream=coreutils-from%400.0.0~ubuntu25"));
        assert!(purl("foo").ends_with("&upstream=foo%401.0-1"), "binNMU: same name, other version");
    }

    #[test]
    fn rpm_parse_and_purl() {
        let txt = "openssl\t1\t3.0.7\t27.el9\tx86_64\tRed Hat, Inc.\topenssl-3.0.7-27.el9.src.rpm\t1712000000\tUtilities from the general purpose cryptography library\n\
                   gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)\t(none)\t1712000000\tgpg(Red Hat)\n\
                   bash\t0\t5.1.8\t9.el9\tx86_64\tRed Hat, Inc.\tbash-5.1.8-9.el9.src.rpm\t1712000000\tThe GNU Bourne Again shell\n";
        let v = parse_rpm_qa(txt);
        assert_eq!(v.len(), 2);
        let o = OsRelease::parse("ID=\"rhel\"\nVERSION_ID=\"9.4\"\n");
        let c = rpm_component(&v[0], &o);
        assert_eq!(
            c.purl.as_deref().unwrap(),
            "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64&distro=rhel-9.4&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm"
        );
        assert_eq!(c.version.as_deref(), Some("1:3.0.7-27.el9"));
        assert_eq!(
            rpm_component(&v[1], &o).version.as_deref(),
            Some("5.1.8-9.el9")
        );
    }

    #[test]
    fn snap_and_flatpak() {
        let s = parse_snap_list(
            "Name      Version        Rev    Tracking       Publisher   Notes\ncore22    20241001       1663   latest/stable  canonical*  base\nfirefox   133.0.3-1      5437   latest/stable  mozilla*    -\n",
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].publisher.as_deref(), Some("mozilla"));
        assert_eq!(
            app_component("snap", &s[1]).purl.unwrap(),
            "pkg:generic/snap/firefox@133.0.3-1"
        );
        let f = parse_flatpak_list("org.mozilla.firefox\t133.0.3\tstable\tflathub\n");
        assert_eq!(
            app_component("flatpak", &f[0]).purl.unwrap(),
            "pkg:generic/flatpak/org.mozilla.firefox@133.0.3"
        );
    }
}
