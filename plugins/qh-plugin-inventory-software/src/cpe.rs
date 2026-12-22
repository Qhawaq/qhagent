//! CPE 2.3 formatted strings + Windows product identification.
//!
//! Policy: a CPE goes into the component's `cpe` field only when it comes from a curated rule
//! (high confidence). Anything derived generically goes into the `qh:cpe-candidate` property:
//! the server normalizes it later. A wrong CPE in `cpe` produces false vulnerability matches,
//! a missing one only a gap that the server can fill.

/// Escape a CPE 2.3 formatted-string component: everything except [A-Za-z0-9_-.] gets a backslash.
pub fn escape(s: &str) -> String {
    if s.is_empty() {
        return "*".into();
    }
    if s == "*" || s == "-" {
        return s.into();
    }
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
            out.push(c.to_ascii_lowercase());
        } else if c == ' ' {
            out.push('_');
        } else {
            out.push('\\');
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

pub fn format(
    part: char,
    vendor: &str,
    product: &str,
    version: &str,
    sw_edition: &str,
    target_hw: &str,
) -> String {
    format_full(
        part, vendor, product, version, "*", "*", "*", sw_edition, target_hw,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn format_full(
    part: char,
    vendor: &str,
    product: &str,
    version: &str,
    update: &str,
    edition: &str,
    language: &str,
    sw_edition: &str,
    target_hw: &str,
) -> String {
    format!(
        "cpe:2.3:{part}:{}:{}:{}:{}:{}:{}:{}:*:{}:*",
        escape(vendor),
        escape(product),
        escape(version),
        escape(update),
        escape(edition),
        escape(language),
        escape(sw_edition),
        escape(target_hw)
    )
}

/// Convert a CPE 2.2 URI ("cpe:/o:redhat:enterprise_linux:9::baseos") to a 2.3 formatted string.
pub fn from_cpe22_uri(uri: &str) -> Option<String> {
    let rest = uri.trim().strip_prefix("cpe:/")?;
    let f: Vec<&str> = rest.split(':').collect();
    let part = f.first()?.chars().next()?;
    if !matches!(part, 'a' | 'o' | 'h') {
        return None;
    }
    let g = |i: usize| f.get(i).copied().filter(|s| !s.is_empty()).unwrap_or("*");
    Some(format_full(
        part,
        g(1),
        g(2),
        g(3),
        g(4),
        g(5),
        g(6),
        "*",
        "*",
    ))
}

// ---------------------------------------------------------------- Windows products

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VersionFrom {
    /// DisplayVersion as is
    Display,
    /// DisplayVersion truncated to N dot-separated components
    DisplayTrunc(usize),
    /// First "x.y[.z]" found in DisplayName (installers whose DisplayVersion is an internal build)
    Name,
}

pub struct Rule {
    /// All of these lowercase substrings must appear in the lowercase DisplayName
    pub name_all: &'static [&'static str],
    /// None of these may appear
    pub name_none: &'static [&'static str],
    pub vendor: &'static str,
    pub product: &'static str,
    pub version: VersionFrom,
}

use VersionFrom::*;

/// Curated rules, checked in order. Only products whose registry version maps reliably
/// onto the NVD version scheme are listed here.
pub const RULES: &[Rule] = &[
    Rule {
        name_all: &["mozilla firefox"],
        name_none: &[],
        vendor: "mozilla",
        product: "firefox",
        version: Display,
    },
    Rule {
        name_all: &["mozilla thunderbird"],
        name_none: &[],
        vendor: "mozilla",
        product: "thunderbird",
        version: Display,
    },
    Rule {
        name_all: &["google chrome"],
        name_none: &[],
        vendor: "google",
        product: "chrome",
        version: Display,
    },
    Rule {
        name_all: &["microsoft edge"],
        name_none: &["webview", "update"],
        vendor: "microsoft",
        product: "edge_chromium",
        version: Display,
    },
    Rule {
        name_all: &["7-zip"],
        name_none: &[],
        vendor: "7-zip",
        product: "7-zip",
        version: DisplayTrunc(2),
    },
    Rule {
        name_all: &["notepad++"],
        name_none: &[],
        vendor: "notepad-plus-plus",
        product: "notepad++",
        version: Display,
    },
    Rule {
        name_all: &["git"],
        name_none: &[
            "github",
            "gitlab",
            "gitkraken",
            "tortoisegit",
            "git lfs",
            "digit",
            "legit",
        ],
        vendor: "git-scm",
        product: "git",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["python 3"],
        name_none: &[
            "launcher",
            "documentation",
            "test suite",
            "pip",
            "tcl",
            "utility",
            "add to path",
            "executables",
            "core interpreter",
            "standard library",
            "development libraries",
            "debug",
            "conda", // "Miniconda3 py314_26.10.0-0 (Python 3.14.10 64-bit)": the first number is conda's
        ],
        vendor: "python",
        product: "python",
        version: Name,
    },
    Rule {
        name_all: &["putty"],
        name_none: &[],
        vendor: "putty",
        product: "putty",
        version: DisplayTrunc(2),
    },
    Rule {
        name_all: &["winscp"],
        name_none: &[],
        vendor: "winscp",
        product: "winscp",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["wireshark"],
        name_none: &[],
        vendor: "wireshark",
        product: "wireshark",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["vlc media player"],
        name_none: &[],
        vendor: "videolan",
        product: "vlc_media_player",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["filezilla"],
        name_none: &["server"],
        vendor: "filezilla-project",
        product: "filezilla_client",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["keepass password safe"],
        name_none: &[],
        vendor: "keepass",
        product: "keepass",
        version: DisplayTrunc(2),
    },
    Rule {
        name_all: &["keepassxc"],
        name_none: &[],
        vendor: "keepassxc",
        product: "keepassxc",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["libreoffice"],
        name_none: &["help pack"],
        vendor: "libreoffice",
        product: "libreoffice",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["oracle vm virtualbox"],
        name_none: &["extension pack"],
        vendor: "oracle",
        product: "vm_virtualbox",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["docker desktop"],
        name_none: &[],
        vendor: "docker",
        product: "desktop",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["vmware tools"],
        name_none: &[],
        vendor: "vmware",
        product: "tools",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["vmware workstation"],
        name_none: &[],
        vendor: "vmware",
        product: "workstation",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["winrar"],
        name_none: &[],
        vendor: "rarlab",
        product: "winrar",
        version: DisplayTrunc(2),
    },
    Rule {
        name_all: &["node.js"],
        name_none: &[],
        vendor: "nodejs",
        product: "node.js",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["teamviewer"],
        name_none: &["meeting", "outlook"],
        vendor: "teamviewer",
        product: "teamviewer",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["anydesk"],
        name_none: &[],
        vendor: "anydesk",
        product: "anydesk",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["wireguard"],
        name_none: &[],
        vendor: "wireguard",
        product: "wireguard",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["microsoft .net runtime"],
        name_none: &["targeting pack"],
        vendor: "microsoft",
        product: ".net",
        version: Name,
    },
    Rule {
        name_all: &["microsoft windows desktop runtime"],
        name_none: &[],
        vendor: "microsoft",
        product: ".net",
        version: Name,
    },
    Rule {
        name_all: &["microsoft asp.net core"],
        name_none: &["module", "targeting pack"],
        vendor: "microsoft",
        product: "asp.net_core",
        version: Name,
    },
    Rule {
        name_all: &["powershell 7"],
        name_none: &[],
        vendor: "microsoft",
        product: "powershell",
        version: DisplayTrunc(3),
    },
    Rule {
        name_all: &["openssl"],
        name_none: &["shining light"],
        vendor: "openssl",
        product: "openssl",
        version: DisplayTrunc(3),
    },
];

/// First dotted version in a string: "Python 3.12.1 (64-bit)" -> "3.12.1".
pub fn version_in(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            let cand = s[start..i].trim_end_matches('.');
            if cand.contains('.') {
                return Some(cand.to_string());
            }
        }
        i += 1;
    }
    None
}

pub fn truncate_version(v: &str, n: usize) -> String {
    v.split('.').take(n).collect::<Vec<_>>().join(".")
}

/// Whole-word containment for short needles like "git" (avoid matching "digital").
fn contains_word(hay: &str, needle: &str) -> bool {
    if needle.contains(' ')
        || needle.contains('.')
        || needle.contains('-')
        || needle.contains('+')
        || needle.len() > 4
    {
        return hay.contains(needle);
    }
    hay.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == needle)
}

/// Returns (cpe, product-version) when a curated rule matches.
pub fn windows_rule(display_name: &str, display_version: &str) -> Option<(String, String)> {
    let n = display_name.to_lowercase();
    for r in RULES {
        if r.name_all.iter().all(|w| contains_word(&n, w))
            && !r.name_none.iter().any(|w| n.contains(w))
        {
            let ver = match r.version {
                Display => Some(display_version.trim().to_string()),
                DisplayTrunc(k) => Some(truncate_version(display_version.trim(), k)),
                Name => version_in(display_name),
            }
            .filter(|v| !v.is_empty())?;
            return Some((format('a', r.vendor, r.product, &ver, "*", "*"), ver));
        }
    }
    None
}

const CORP_SUFFIXES: &[&str] = &[
    "inc",
    "inc.",
    "llc",
    "ltd",
    "ltd.",
    "limited",
    "gmbh",
    "corporation",
    "corp",
    "corp.",
    "co",
    "co.",
    "company",
    "s.r.l.",
    "srl",
    "s.p.a.",
    "spa",
    "b.v.",
    "bv",
    "ag",
    "sa",
    "s.a.",
    "ab",
    "oy",
    "plc",
    "foundation",
    "team",
    "project",
    "software",
    "technologies",
    "systems",
];

/// Generic, low-confidence candidate: vendor from the publisher, product from the cleaned name.
pub fn windows_candidate(
    display_name: &str,
    display_version: &str,
    publisher: &str,
) -> Option<String> {
    if display_version.trim().is_empty() {
        return None;
    }
    let vendor_words: Vec<String> = publisher
        .to_lowercase()
        .replace(',', " ")
        .split_whitespace()
        .filter(|w| !CORP_SUFFIXES.contains(w))
        .map(|w| {
            w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .to_string()
        })
        .filter(|w| !w.is_empty())
        .collect();
    let vendor = vendor_words.first()?.clone();
    let product = clean_product_name(display_name);
    if product.is_empty() {
        return None;
    }
    Some(format(
        'a',
        &vendor,
        &product,
        display_version.trim(),
        "*",
        "*",
    ))
}

/// "Foo Bar 1.2.3 (x64 en-US)" -> "foo_bar"
pub fn clean_product_name(name: &str) -> String {
    let mut s = name.to_lowercase();
    // drop bracketed parts: (x64), [64-bit], (en-US) ...
    for (o, c) in [('(', ')'), ('[', ']')] {
        while let (Some(a), Some(b)) = (s.find(o), s.find(c)) {
            if b > a {
                s.replace_range(a..=b, " ");
            } else {
                break;
            }
        }
    }
    let words: Vec<&str> = s
        .split_whitespace()
        .filter(|w| {
            let w = w.trim_matches(|c: char| c == '-' || c == ',');
            !(w.is_empty()
                || w.chars().next().is_some_and(|c| c.is_ascii_digit())
                || matches!(
                    w,
                    "x64"
                        | "x86"
                        | "64-bit"
                        | "32-bit"
                        | "64bit"
                        | "32bit"
                        | "amd64"
                        | "arm64"
                        | "win64"
                        | "win32"
                        | "version"
                        | "-"
                )
                || (w.len() == 5
                    && w.as_bytes()[2] == b'-'
                    && w[..2].chars().all(|c| c.is_ascii_alphabetic())))
        })
        .collect();
    words.join("_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(escape("notepad++"), "notepad\\+\\+");
        assert_eq!(escape("Node.js"), "node.js");
        assert_eq!(escape(""), "*");
        assert_eq!(
            format('a', "7-zip", "7-zip", "24.08", "*", "*"),
            "cpe:2.3:a:7-zip:7-zip:24.08:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn cpe22_conversion() {
        assert_eq!(
            from_cpe22_uri("cpe:/o:fedoraproject:fedora:40").unwrap(),
            "cpe:2.3:o:fedoraproject:fedora:40:*:*:*:*:*:*:*"
        );
        assert!(from_cpe22_uri("garbage").is_none());
    }

    #[test]
    fn rules() {
        let t = |n: &str, v: &str| windows_rule(n, v).map(|x| x.0);
        assert_eq!(
            t("Mozilla Firefox (x64 it)", "133.0.3").unwrap(),
            "cpe:2.3:a:mozilla:firefox:133.0.3:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("7-Zip 24.08 (x64)", "24.08.00.0").unwrap(),
            "cpe:2.3:a:7-zip:7-zip:24.08:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("Notepad++ (64-bit x64)", "8.7.1").unwrap(),
            "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.7.1:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("Git", "2.47.1").unwrap(),
            "cpe:2.3:a:git-scm:git:2.47.1:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("Python 3.12.1 (64-bit)", "3.12.1150.0").unwrap(),
            "cpe:2.3:a:python:python:3.12.1:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("Microsoft .NET Runtime - 8.0.11 (x64)", "64.44.40245").unwrap(),
            "cpe:2.3:a:microsoft:.net:8.0.11:*:*:*:*:*:*:*"
        );
        assert_eq!(
            t("PuTTY release 0.81 (64-bit)", "0.81.0.0").unwrap(),
            "cpe:2.3:a:putty:putty:0.81:*:*:*:*:*:*:*"
        );
        // must NOT match
        assert!(t("GitHub Desktop", "3.4.9").is_none());
        assert!(t("Digital Camera Utility", "1.0").is_none());
        assert!(t("Python Launcher", "3.12.1150.0").is_none());
        assert!(t("Miniconda3 py314_26.10.0-0 (Python 3.14.10 64-bit)", "py314_26.10.0-0").is_none());
        // reference assemblies / SDK version scheme must not produce runtime CPEs
        assert!(
            t(
                "Microsoft ASP.NET Core 8.0.34 Targeting Pack (x64)",
                "8.0.34.0"
            )
            .is_none()
        );
        assert!(t("Microsoft .NET SDK 10.0.204 (x64)", "10.2.426.0").is_none());
        assert!(
            t(
                "Microsoft ASP.NET Core 8.0.34 - Shared Framework (x64)",
                "8.0.34.0"
            )
            .is_some()
        );
        // reference assemblies / SDK version scheme must not produce runtime CPEs
        assert!(
            t(
                "Microsoft ASP.NET Core 8.0.34 Targeting Pack (x64)",
                "8.0.34.0"
            )
            .is_none()
        );
        assert!(t("Microsoft .NET SDK 10.0.204 (x64)", "10.2.426.0").is_none());
        assert!(
            t(
                "Microsoft ASP.NET Core 8.0.34 - Shared Framework (x64)",
                "8.0.34.0"
            )
            .is_some()
        );
        assert!(t("Microsoft Edge WebView2 Runtime", "131.0.2903.112").is_none());
    }

    #[test]
    fn candidates() {
        assert_eq!(
            clean_product_name("Foo Bar Pro 1.2.3 (x64 en-US)"),
            "foo_bar_pro"
        );
        assert_eq!(
            windows_candidate("Acme Widget 2.1 (64-bit)", "2.1.0", "Acme Software, Inc.").unwrap(),
            "cpe:2.3:a:acme:acme_widget:2.1.0:*:*:*:*:*:*:*"
        );
        assert!(windows_candidate("X", "", "Y").is_none());
    }
}

// ---------------------------------------------------------------- Linux sandboxed apps

/// Snap names / Flatpak application ids (lowercase) of apps with CVEs tracked in NVD by CPE.
/// Distro packages don't need this (matched by purl + distro security tracker), but snaps and
/// flatpaks ship their own builds outside the distro tracker: CPE is the only matching path.
const LINUX_APPS: &[(&[&str], &str, &str, Option<usize>)] = &[
    (
        &["firefox", "org.mozilla.firefox"],
        "mozilla",
        "firefox",
        None,
    ),
    (
        &["thunderbird", "org.mozilla.thunderbird"],
        "mozilla",
        "thunderbird",
        None,
    ),
    (
        &["chromium", "org.chromium.chromium"],
        "google",
        "chrome",
        None,
    ),
    (
        &["com.google.chrome", "google-chrome"],
        "google",
        "chrome",
        None,
    ),
    (
        &["code", "com.visualstudio.code"],
        "microsoft",
        "visual_studio_code",
        Some(3),
    ),
    (&["gimp", "org.gimp.gimp"], "gimp", "gimp", Some(3)),
    (
        &["telegram-desktop", "org.telegram.desktop"],
        "telegram",
        "telegram_desktop",
        Some(3),
    ),
    (
        &["vlc", "org.videolan.vlc"],
        "videolan",
        "vlc_media_player",
        Some(3),
    ),
    (
        &["libreoffice", "org.libreoffice.libreoffice"],
        "libreoffice",
        "libreoffice",
        Some(3),
    ),
    (
        &["inkscape", "org.inkscape.inkscape"],
        "inkscape",
        "inkscape",
        Some(3),
    ),
    (
        &["blender", "org.blender.blender"],
        "blender",
        "blender",
        Some(3),
    ),
    (
        &["keepassxc", "org.keepassxc.keepassxc"],
        "keepassxc",
        "keepassxc",
        Some(3),
    ),
    (
        &["remmina", "org.remmina.remmina"],
        "remmina",
        "remmina",
        Some(3),
    ),
    (
        &["obs-studio", "com.obsproject.studio"],
        "obsproject",
        "obs_studio",
        Some(3),
    ),
    (&["node"], "nodejs", "node.js", Some(3)),
];

/// Leading numeric dotted version: "133.0.3-1" -> "133.0.3", "128.5.2esr-1" -> "128.5.2".
pub fn leading_version(v: &str) -> String {
    let s: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    s.trim_end_matches('.').to_string()
}

/// Returns (cpe, normalized-version) for a snap name or flatpak app id.
pub fn linux_app_rule(name: &str, version: &str) -> Option<(String, String)> {
    let n = name.to_lowercase();
    let (_, vendor, product, trunc) = LINUX_APPS
        .iter()
        .find(|(keys, ..)| keys.contains(&n.as_str()))?;
    let mut v = leading_version(version);
    if let Some(k) = trunc {
        v = truncate_version(&v, *k);
    }
    if v.is_empty() {
        return None;
    }
    Some((format('a', vendor, product, &v, "*", "*"), v))
}

#[cfg(test)]
mod linux_app_tests {
    use super::*;
    #[test]
    fn snaps_and_flatpaks() {
        assert_eq!(
            linux_app_rule("firefox", "133.0.3-1").unwrap().0,
            "cpe:2.3:a:mozilla:firefox:133.0.3:*:*:*:*:*:*:*"
        );
        assert_eq!(
            linux_app_rule("thunderbird", "128.5.2esr-1").unwrap().1,
            "128.5.2"
        );
        assert_eq!(
            linux_app_rule("org.mozilla.Thunderbird", "128.5.2")
                .unwrap()
                .1,
            "128.5.2"
        );
        assert_eq!(
            linux_app_rule("code", "1.96.2-1734607745").unwrap().0,
            "cpe:2.3:a:microsoft:visual_studio_code:1.96.2:*:*:*:*:*:*:*"
        );
        assert_eq!(
            linux_app_rule("libreoffice", "24.8.3.2").unwrap().1,
            "24.8.3"
        );
        assert!(linux_app_rule("core22", "20241001").is_none());
        assert!(linux_app_rule("spotify", "1.2.50").is_none());
    }
}
