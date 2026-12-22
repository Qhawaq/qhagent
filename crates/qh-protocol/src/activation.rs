//! Activation code: everything a new host needs to reach its server for the first time, in one
//! piece of text a person can paste in the installer.
//!
//! `QHA1.<base64url of the JSON>.<first 8 hex digits of its SHA-256>`. The digits only detect a code
//! copied in part; they are not a protection. The code is a secret until it is used: it carries the
//! one-time enrollment token. It also carries the roots of trust of the host (server CA, keys of
//! plugins, jobs and configurations), so whoever pastes a code decides who manages the computer.
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use crate::keys;
use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PREFIX: &str = "QHA1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    /// `https://server[:port]`
    pub url: String,
    pub agent_id: String,
    /// One-time enrollment token.
    pub token: String,
    /// CA certificates that sign the server's certificate (base64 DER).
    pub ca: Vec<String>,
    pub plugin_keys: Vec<String>,
    #[serde(default)]
    pub job_keys: Vec<String>,
    #[serde(default)]
    pub config_keys: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ActivationError {
    #[error("this is not an activation code (it must begin with {PREFIX}.)")]
    NotACode,
    #[error("the activation code is incomplete or altered: copy it again, from {PREFIX} to the end")]
    Incomplete,
    #[error("activation code: {0}")]
    Invalid(String),
}
use ActivationError::*;

impl Activation {
    /// Host (and port) of the server, to show to the person before accepting the code.
    pub fn server(&self) -> &str {
        self.url.trim_start_matches("https://").trim_end_matches('/')
    }

    pub fn ca_pem(&self) -> String {
        let mut o = String::new();
        for c in &self.ca {
            o.push_str("-----BEGIN CERTIFICATE-----\n");
            for l in c.as_bytes().chunks(64) {
                o.push_str(std::str::from_utf8(l).unwrap_or_default());
                o.push('\n');
            }
            o.push_str("-----END CERTIFICATE-----\n");
        }
        o
    }

    /// Certificates of a PEM file, in the form of the `ca` field.
    pub fn ca_from_pem(pem: &str) -> Vec<String> {
        let mut out = Vec::new();
        for part in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
            if let Some((b, _)) = part.split_once("-----END CERTIFICATE-----") {
                out.push(b.chars().filter(|c| !c.is_whitespace()).collect());
            }
        }
        out
    }

    pub fn validate(&self) -> Result<(), ActivationError> {
        let bad = |m: &str| Err(Invalid(m.to_string()));
        let host = self.server();
        // the address goes into a TOML file and on the screen: only what a host name can hold
        if !self.url.starts_with("https://") || host.is_empty() || host.len() > 255 || !host.chars().all(|c| c.is_ascii_alphanumeric() || "-.:[]".contains(c)) {
            return bad("the server address must be https://name[:port]");
        }
        if self.agent_id.is_empty() || self.agent_id.len() > 128 || !self.agent_id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return bad("invalid agent id");
        }
        if self.token.len() < 16 || self.token.len() > 256 || !self.token.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
            return bad("invalid token");
        }
        if self.ca.is_empty() || !self.ca.iter().all(|c| STANDARD.decode(c).is_ok_and(|d| d.len() > 64)) {
            return bad("no usable CA certificate");
        }
        if self.plugin_keys.is_empty() {
            return bad("no plugin key");
        }
        for k in self.plugin_keys.iter().chain(&self.job_keys).chain(&self.config_keys) {
            if keys::parse_verifying_key(k).is_err() {
                return bad("invalid public key");
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, ActivationError> {
        self.validate()?;
        let j = serde_json::to_vec(self).map_err(|e| Invalid(e.to_string()))?;
        Ok(format!("{PREFIX}.{}.{}", URL_SAFE_NO_PAD.encode(&j), &hex::encode(Sha256::digest(&j))[..8]))
    }

    /// Accepts what mail programs do to a long line: spaces and line ends anywhere, quotes around.
    pub fn decode(text: &str) -> Result<Self, ActivationError> {
        let t: String = text.chars().filter(|c| c.is_ascii_graphic() && !"\"'<>`".contains(*c)).collect();
        let Some(rest) = t.strip_prefix(PREFIX).and_then(|r| r.strip_prefix('.')) else {
            return Err(if t.is_empty() || !t.starts_with("QHA") { NotACode } else { Incomplete });
        };
        let (body, sum) = rest.split_once('.').ok_or(Incomplete)?;
        let j = URL_SAFE_NO_PAD.decode(body).map_err(|_| Incomplete)?;
        if sum != &hex::encode(Sha256::digest(&j))[..8] {
            return Err(Incomplete);
        }
        let a: Activation = serde_json::from_slice(&j).map_err(|e| Invalid(e.to_string()))?;
        a.validate()?;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Activation {
        let k = keys::encode_verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key());
        Activation {
            url: "https://qh.example.org:8443".into(),
            agent_id: "pc07.site1".into(),
            token: "qhe_abcdefghijklmnopqrstuvwxyz".into(),
            ca: vec![STANDARD.encode([5u8; 400])],
            plugin_keys: vec![k.clone()],
            job_keys: vec![],
            config_keys: vec![k],
        }
    }

    #[test]
    fn roundtrip_and_what_mail_does_to_it() {
        let a = sample();
        let c = a.encode().unwrap();
        assert_eq!(Activation::decode(&c).unwrap(), a);
        let wrapped: String = c.as_bytes().chunks(60).map(|l| format!("  {}\r\n", std::str::from_utf8(l).unwrap())).collect();
        assert_eq!(Activation::decode(&format!("\"{wrapped}\"\u{a0}")).unwrap(), a);
        assert_eq!(Activation::ca_from_pem(&a.ca_pem()), a.ca);
        assert_eq!(a.server(), "qh.example.org:8443");
    }

    #[test]
    fn refusals() {
        let c = sample().encode().unwrap();
        assert_eq!(Activation::decode("hello"), Err(NotACode));
        assert_eq!(Activation::decode(""), Err(NotACode));
        for n in [5, 40, c.len() - 9, c.len() - 1] {
            assert_eq!(Activation::decode(&c[..n]), Err(Incomplete), "cut at {n}");
        }
        assert_eq!(Activation::decode(&c.replacen('A', "B", 2)), Err(NotACode));
        let bad = |f: fn(&mut Activation)| {
            let mut a = sample();
            f(&mut a);
            assert!(matches!(a.encode(), Err(Invalid(_))), "{a:?}");
        };
        bad(|a| a.url = "http://x".into());
        bad(|a| a.url = "https://x\"\ny".into());
        bad(|a| a.url = "https://x/path".into());
        bad(|a| a.agent_id = "a b".into());
        bad(|a| a.token = "short".into());
        bad(|a| a.ca.clear());
        bad(|a| a.plugin_keys.clear());
        bad(|a| a.job_keys = vec!["zz".into()]);
    }
}
