//! Operating system identification (Linux os-release, Windows registry data) and OS CPE.

use crate::cpe;
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct OsRelease {
    pub fields: HashMap<String, String>,
}

impl OsRelease {
    /// Parse os-release(5): KEY=value, value optionally single/double quoted.
    pub fn parse(text: &str) -> Self {
        let mut fields = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                let v = if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
                    || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
                {
                    &v[1..v.len() - 1]
                } else {
                    v
                };
                let v = v
                    .replace("\\\"", "\"")
                    .replace("\\$", "$")
                    .replace("\\\\", "\\");
                fields.insert(k.trim().to_string(), v);
            }
        }
        Self { fields }
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields
            .get(k)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }
    pub fn id(&self) -> &str {
        self.get("ID").unwrap_or("linux")
    }
    pub fn version_id(&self) -> &str {
        self.get("VERSION_ID").unwrap_or("")
    }
    /// purl distro qualifier, e.g. "ubuntu-24.04" (same convention as Syft/Grype).
    pub fn distro_qualifier(&self) -> String {
        match self.get("VERSION_ID") {
            Some(v) => format!("{}-{}", self.id(), v),
            None => self.id().to_string(),
        }
    }
    /// purl namespace for OS packages.
    pub fn purl_namespace(&self) -> String {
        match self.id() {
            "rhel" => "redhat".into(),
            other => other.into(),
        }
    }

    /// OS CPE 2.3: from CPE_NAME when the distro provides it, else a mapping for common distros.
    /// Returns (cpe, confidence).
    pub fn cpe(&self) -> Option<(String, &'static str)> {
        if let Some(c) = self.get("CPE_NAME").and_then(cpe::from_cpe22_uri) {
            return Some((c, "high"));
        }
        let v = self.version_id();
        let lts = self.get("VERSION").is_some_and(|s| s.contains("LTS"));
        match self.id() {
            "ubuntu" => Some((
                cpe::format(
                    'o',
                    "canonical",
                    "ubuntu_linux",
                    v,
                    if lts { "lts" } else { "*" },
                    "*",
                ),
                "high",
            )),
            "debian" => {
                let v = if v.contains('.') || v.is_empty() {
                    v.to_string()
                } else {
                    format!("{v}.0")
                };
                Some((
                    cpe::format('o', "debian", "debian_linux", &v, "*", "*"),
                    "high",
                ))
            }
            _ => None,
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Raw Windows OS data as read from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
#[derive(Debug, Clone, Default)]
pub struct WinOs {
    pub product_name: String,
    pub display_version: String,
    pub current_build: String,
    pub ubr: Option<u32>,
    pub edition_id: String,
    pub installation_type: String,
    pub arch: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl WinOs {
    pub fn is_server(&self) -> bool {
        self.installation_type
            .to_ascii_lowercase()
            .starts_with("server")
            || self.product_name.contains("Server")
    }
    pub fn build_num(&self) -> u32 {
        self.current_build.trim().parse().unwrap_or(0)
    }
    /// Full build, e.g. "10.0.20348.2340" — this is what NVD uses in version ranges.
    pub fn full_version(&self) -> String {
        match self.ubr {
            Some(u) => format!("10.0.{}.{}", self.current_build.trim(), u),
            None => format!("10.0.{}", self.current_build.trim()),
        }
    }
    /// Windows 11 still reports "Windows 10 ..." in ProductName: fix it from the build number.
    pub fn friendly_name(&self) -> String {
        if !self.is_server()
            && self.build_num() >= 22000
            && self.product_name.starts_with("Windows 10")
        {
            self.product_name.replacen("Windows 10", "Windows 11", 1)
        } else {
            self.product_name.clone()
        }
    }
    /// NVD product name and confidence. Known builds come from a table (high); otherwise the
    /// name is derived from DisplayVersion following NVD's convention ("windows_11_26h2"), so
    /// future feature updates still get a CPE (medium). Servers have no such convention: table only.
    pub fn nvd_product(&self) -> Option<(String, &'static str)> {
        let b = self.build_num();
        let known = if self.is_server() {
            match b {
                14393 => Some("windows_server_2016"),
                17763 => Some("windows_server_2019"),
                20348 => Some("windows_server_2022"),
                25398 => Some("windows_server_23h2"),
                26100 => Some("windows_server_2025"),
                _ => None,
            }
        } else {
            match b {
                14393 => Some("windows_10_1607"),
                17763 => Some("windows_10_1809"),
                19044 => Some("windows_10_21h2"),
                19045 => Some("windows_10_22h2"),
                22621 => Some("windows_11_22h2"),
                22631 => Some("windows_11_23h2"),
                26100 => Some("windows_11_24h2"),
                26200 => Some("windows_11_25h2"),
                26300 => Some("windows_11_26h2"),
                _ => None,
            }
        };
        if let Some(k) = known {
            return Some((k.to_string(), "high"));
        }
        if self.is_server() {
            return None;
        }
        let dv = self.display_version.trim().to_ascii_lowercase();
        let valid = dv.len() == 4
            && dv.as_bytes()[2] == b'h'
            && dv[..2].bytes().all(|c| c.is_ascii_digit())
            && dv.as_bytes()[3].is_ascii_digit();
        if !valid {
            return None;
        }
        let family = if b >= 22000 {
            "windows_11"
        } else if b >= 19041 {
            "windows_10"
        } else {
            return None;
        };
        Some((format!("{family}_{dv}"), "medium"))
    }
    pub fn cpe(&self) -> Option<(String, &'static str)> {
        let arch = match self.arch.as_str() {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            "x86" => "x86",
            _ => "*",
        };
        self.nvd_product().map(|(p, conf)| {
            (
                cpe::format_full(
                    'o',
                    "microsoft",
                    &p,
                    &self.full_version(),
                    "*",
                    "*",
                    "*",
                    "*",
                    arch,
                ),
                conf,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ubuntu_os_release() {
        let o = OsRelease::parse(
            "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.5 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n",
        );
        assert_eq!(o.distro_qualifier(), "ubuntu-24.04");
        assert_eq!(
            o.cpe().unwrap().0,
            "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*"
        );
    }

    #[test]
    fn rhel_cpe_name() {
        let o = OsRelease::parse(
            "ID=\"rhel\"\nVERSION_ID=\"9.4\"\nCPE_NAME=\"cpe:/o:redhat:enterprise_linux:9::baseos\"\n",
        );
        assert_eq!(o.purl_namespace(), "redhat");
        assert_eq!(
            o.cpe().unwrap().0,
            "cpe:2.3:o:redhat:enterprise_linux:9:*:baseos:*:*:*:*:*"
        );
    }

    #[test]
    fn debian_major_only() {
        let o = OsRelease::parse("ID=debian\nVERSION_ID=\"12\"\n");
        assert_eq!(
            o.cpe().unwrap().0,
            "cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn windows_server_2022_and_win11() {
        let s = WinOs {
            product_name: "Windows Server 2022 Standard".into(),
            current_build: "20348".into(),
            ubr: Some(2340),
            installation_type: "Server".into(),
            arch: "x86_64".into(),
            ..Default::default()
        };
        assert_eq!(
            s.cpe().unwrap().0,
            "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.2340:*:*:*:*:*:x64:*"
        );
        let c = WinOs {
            product_name: "Windows 10 Pro".into(),
            current_build: "22631".into(),
            ubr: Some(4602),
            installation_type: "Client".into(),
            arch: "x86_64".into(),
            ..Default::default()
        };
        assert_eq!(c.friendly_name(), "Windows 11 Pro");
        assert_eq!(
            c.nvd_product(),
            Some(("windows_11_23h2".to_string(), "high"))
        );
        // the build that failed on a real machine: Windows 11 26H2
        let m = WinOs {
            product_name: "Windows 10 Pro".into(),
            display_version: "26H2".into(),
            current_build: "26300".into(),
            ubr: Some(10075),
            installation_type: "Client".into(),
            arch: "x86_64".into(),
            ..Default::default()
        };
        assert_eq!(
            m.cpe().unwrap(),
            (
                "cpe:2.3:o:microsoft:windows_11_26h2:10.0.26300.10075:*:*:*:*:*:x64:*".to_string(),
                "high"
            )
        );
        // an unknown future build: derived from DisplayVersion
        let f = WinOs {
            product_name: "Windows 10 Pro".into(),
            display_version: "27H2".into(),
            current_build: "26500".into(),
            ubr: Some(1),
            installation_type: "Client".into(),
            arch: "x86_64".into(),
            ..Default::default()
        };
        assert_eq!(
            f.nvd_product(),
            Some(("windows_11_27h2".to_string(), "medium"))
        );
        // unknown server build: no guess
        let us = WinOs {
            product_name: "Windows Server 2028".into(),
            display_version: "28H1".into(),
            current_build: "29000".into(),
            installation_type: "Server".into(),
            ..Default::default()
        };
        assert!(us.nvd_product().is_none());
    }
}
