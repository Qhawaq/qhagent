//! Debian version comparison (dpkg `verrevcmp`), also used for kernel release strings.
//! Verified against `dpkg --compare-versions` on every version of a real dpkg database.

use std::cmp::Ordering;

fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(b'~') => -1,
        Some(c) => c as i32 + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> i32 {
    let (mut i, mut j) = (0, 0);
    let digit = |s: &[u8], k: usize| s.get(k).is_some_and(|c| c.is_ascii_digit());
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac - bc;
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = 0i32;
        while digit(a, i) && digit(b, j) {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return 1;
        }
        if digit(b, j) {
            return -1;
        }
        if first_diff != 0 {
            return first_diff;
        }
    }
    0
}

fn split(v: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) => {
            (e.parse().unwrap_or(0), r)
        }
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((u, r)) => (epoch, u, r),
        None => (epoch, rest, ""),
    }
}

pub fn deb_cmp(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua.as_bytes(), ub.as_bytes()).cmp(&0))
        .then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes()).cmp(&0))
}

/// Plain `verrevcmp` on the whole string (no epoch/revision split): kernel releases.
pub fn str_cmp(a: &str, b: &str) -> Ordering {
    verrevcmp(a.as_bytes(), b.as_bytes()).cmp(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn dpkg_cases() {
        for (a, b, o) in [
            ("1.0", "1.0", Equal),
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0+b1", Less),
            ("1:0.1", "2.0", Greater),
            ("2.39-0ubuntu8.12", "2.39-0ubuntu8.13", Less),
            ("13.3.0-6ubuntu2~24.04.1", "13.3.0-6ubuntu2~24.04.2", Less),
            ("1.35+dfsg-3ubuntu0.4", "1.35+dfsg-3ubuntu0.5", Less),
            ("6.8.0-151.151", "6.8.0-155.155", Less),
            ("1.0-1", "1.0-1~bpo1", Greater),
            ("1.0a", "1.0", Greater),
            ("1.0.0", "1.0", Greater),
            ("1.01", "1.1", Equal),
            ("20130214-2.1", "20200211-2", Less),
            (
                "5:25.0.0-1~ubuntu.22.04~jammy",
                "5:24.0.7-1~ubuntu.22.04~jammy",
                Greater,
            ),
        ] {
            assert_eq!(deb_cmp(a, b), o, "{a} vs {b}");
            assert_eq!(deb_cmp(b, a), o.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn kernel_releases() {
        assert_eq!(str_cmp("6.8.0-52-generic", "6.8.0-51-generic"), Greater);
        assert_eq!(str_cmp("6.8.0-100-generic", "6.8.0-99-generic"), Greater);
        assert_eq!(
            str_cmp(
                "5.14.0-503.11.1.el9_5.x86_64",
                "5.14.0-427.13.1.el9_4.x86_64"
            ),
            Greater
        );
        assert_eq!(str_cmp("6.8.12-4-pve", "6.8.12-10-pve"), Less);
    }
}
