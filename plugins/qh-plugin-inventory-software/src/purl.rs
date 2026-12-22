//! Package URL (purl) builder — https://github.com/package-url/purl-spec (ECMA-427).
//!
//! Canonical form: every segment is percent-encoded except the unreserved characters
//! `A-Z a-z 0-9 . - _ ~`; qualifiers are sorted by key and empty values are dropped.
//! Strict encoding means e.g. `1:2.3+dfsg` becomes `1%3A2.3%2Bdfsg`: any compliant parser
//! decodes it back, and the string is stable for de-duplication on the server.

pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn build(
    ty: &str,
    namespace: Option<&str>,
    name: &str,
    version: Option<&str>,
    qualifiers: &[(&str, String)],
) -> String {
    let mut p = format!("pkg:{}/", ty.to_ascii_lowercase());
    if let Some(ns) = namespace.filter(|n| !n.is_empty()) {
        for seg in ns.split('/').filter(|s| !s.is_empty()) {
            p.push_str(&encode(seg));
            p.push('/');
        }
    }
    p.push_str(&encode(name));
    if let Some(v) = version.filter(|v| !v.is_empty()) {
        p.push('@');
        p.push_str(&encode(v));
    }
    let mut q: Vec<&(&str, String)> = qualifiers.iter().filter(|(_, v)| !v.is_empty()).collect();
    q.sort_by(|a, b| a.0.cmp(b.0));
    if !q.is_empty() {
        p.push('?');
        let parts: Vec<String> = q
            .iter()
            .map(|(k, v)| format!("{}={}", k.to_ascii_lowercase(), encode(v)))
            .collect();
        p.push_str(&parts.join("&"));
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_with_epoch_and_plus() {
        let p = build(
            "deb",
            Some("ubuntu"),
            "qemu-utils",
            Some("1:8.2.2+ds-0ubuntu1.4"),
            &[
                ("distro", "ubuntu-24.04".into()),
                ("arch", "amd64".into()),
                ("upstream", "qemu".into()),
            ],
        );
        assert_eq!(
            p,
            "pkg:deb/ubuntu/qemu-utils@1%3A8.2.2%2Bds-0ubuntu1.4?arch=amd64&distro=ubuntu-24.04&upstream=qemu"
        );
    }

    #[test]
    fn empty_qualifiers_dropped_and_no_namespace() {
        assert_eq!(
            build(
                "generic",
                None,
                "my tool",
                Some("1.0"),
                &[("x", String::new())]
            ),
            "pkg:generic/my%20tool@1.0"
        );
    }
}
