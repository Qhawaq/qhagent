//! Enrollment and certificate renewal on the agent side (core v0.2a).
//!
//! The private key is generated here (EC P-256) and never leaves the host: the server receives only
//! a certificate request, which the operator signs offline. The SHA-256 of the public key is printed
//! so the person installing the host can compare it with what the operator sees (`qh-server enroll
//! pending`).
//!
//! Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

use crate::config::{Config, ServerConfig};
use crate::managed::{next, write_atomic};
use anyhow::Context;
use qh_protocol::config::{EnrollRequest, EnrollStatus, EnrollStatusRequest, RenewRequest};
use sha2::{Digest, Sha256};
use std::path::Path;

/// A refusal that retrying will not fix (bad or used token, rejected request, wrong key).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Final(pub String);

pub fn new_key() -> anyhow::Result<rcgen::KeyPair> {
    Ok(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?)
}

pub fn load_key(path: &Path) -> anyhow::Result<rcgen::KeyPair> {
    let pem = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    rcgen::KeyPair::from_pem(&pem).with_context(|| format!("{}: not a usable private key", path.display()))
}

pub fn spki_sha256(key: &rcgen::KeyPair) -> String {
    // SubjectPublicKeyInfo (DER), as in the CSR and in the certificate
    hex::encode(Sha256::digest(key.public_key_der()))
}

pub fn csr_pem(key: &rcgen::KeyPair, agent_id: &str) -> anyhow::Result<String> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, agent_id);
    Ok(params.serialize_request(key)?.pem()?)
}

/// Facts about the first certificate of a PEM chain.
pub struct CertInfo {
    pub cn: String,
    pub spki_sha256: String,
    pub not_after: chrono::DateTime<chrono::Utc>,
}

pub fn cert_info(pem: &[u8]) -> anyhow::Result<CertInfo> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem).map_err(|e| anyhow::anyhow!("not a PEM certificate: {e}"))?;
    let (_, c) = x509_parser::parse_x509_certificate(&p.contents).map_err(|e| anyhow::anyhow!("certificate: {e}"))?;
    Ok(CertInfo {
        cn: c.subject().iter_common_name().next().and_then(|x| x.as_str().ok()).unwrap_or("").to_string(),
        spki_sha256: hex::encode(Sha256::digest(c.public_key().raw)),
        not_after: chrono::DateTime::from_timestamp(c.validity().not_after.timestamp(), 0).context("not_after")?,
    })
}

/// Is the agent's certificate there and does it belong to its key?
pub fn enrolled(sc: &ServerConfig, agent_id: &str) -> anyhow::Result<bool> {
    if !sc.client_cert.exists() {
        return Ok(false);
    }
    anyhow::ensure!(sc.client_key.exists(), "{} exists but {} does not", sc.client_cert.display(), sc.client_key.display());
    let ci = cert_info(&std::fs::read(&sc.client_cert)?)?;
    let k = load_key(&sc.client_key)?;
    anyhow::ensure!(ci.spki_sha256 == spki_sha256(&k), "{} does not belong to {}", sc.client_cert.display(), sc.client_key.display());
    anyhow::ensure!(ci.cn == agent_id, "{}: CN {:?} differs from agent_id {agent_id:?}", sc.client_cert.display(), ci.cn);
    Ok(true)
}

/// HTTPS client for the routes without a client certificate: only the configured CA is trusted.
fn plain_client(sc: &ServerConfig) -> anyhow::Result<reqwest::Client> {
    let ca = std::fs::read(&sc.ca_cert).with_context(|| format!("reading {}", sc.ca_cert.display()))?;
    let mut b = reqwest::Client::builder()
        .pool_idle_timeout(crate::transport::IDLE)
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).context("ca_cert")?)
        .https_only(true)
        .timeout(sc.request_timeout)
        .user_agent(concat!("qhagent/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = &sc.proxy {
        b = b.proxy(reqwest::Proxy::all(p).context("server.proxy")?);
    }
    Ok(b.build()?)
}

async fn post<T: serde::Serialize>(c: &reqwest::Client, url: &str, body: &T) -> anyhow::Result<EnrollStatus> {
    let r = c.post(url).json(body).send().await.with_context(|| format!("{url}: server unreachable"))?;
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    if !status.is_success() {
        let msg = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or(text);
        // 429 and 5xx: try again later; any other refusal is final
        if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(Final(format!("{status}: {msg}")).into());
        }
        anyhow::bail!("{status}: {msg}");
    }
    serde_json::from_str(&text).context("server answer")
}

fn write_cert(sc: &ServerConfig, pem: &str, key: &rcgen::KeyPair, agent_id: &str) -> anyhow::Result<()> {
    let ci = cert_info(pem.as_bytes())?;
    anyhow::ensure!(ci.spki_sha256 == spki_sha256(key), "the certificate received is not for this host's key");
    anyhow::ensure!(ci.cn == agent_id, "the certificate received names {:?}, not {agent_id:?}", ci.cn);
    write_atomic(&sc.client_cert, pem.as_bytes(), 0o644)
}

/// Enroll with a one-time token: key (kept if it exists from an earlier attempt), request, then wait
/// for the operator to sign it. Safe to interrupt and run again.
pub async fn enroll(cfg: &Config, token: &str, wait: bool) -> anyhow::Result<bool> {
    let sc = cfg.server.as_ref().context("[server] is required to enroll")?;
    if enrolled(sc, &cfg.agent_id)? {
        println!("already enrolled: {} belongs to this host's key", sc.client_cert.display());
        return Ok(true);
    }
    let key = if sc.client_key.exists() {
        load_key(&sc.client_key)?
    } else {
        if let Some(d) = sc.client_key.parent() {
            std::fs::create_dir_all(d)?;
        }
        let k = new_key()?;
        write_atomic(&sc.client_key, k.serialize_pem().as_bytes(), 0o600)?;
        k
    };
    let c = plain_client(sc)?;
    let base = sc.url.trim_end_matches('/');
    let req = EnrollRequest {
        agent_id: cfg.agent_id.clone(),
        token: token.trim().to_string(),
        csr_pem: csr_pem(&key, &cfg.agent_id)?,
        hostname: gethostname::gethostname().to_string_lossy().to_string(),
        os: std::env::consts::OS.into(),
    };
    let mut st = post(&c, &format!("{base}/api/v1/enroll"), &req).await?;
    let mine = spki_sha256(&key);
    if st.spki_sha256 != mine {
        return Err(Final(format!("the server holds another key for this token ({}): token already used by someone else?", st.spki_sha256)).into());
    }
    crate::status::set_fingerprint(&mine);
    tracing::info!(request = st.request_id, fingerprint = %mine, "certificate request received by the server ({})", st.state);
    println!("request #{} sent for {}.\nkey fingerprint (SPKI SHA-256): {mine}\ncompare it with `qh-server enroll pending` before signing.", st.request_id, cfg.agent_id);
    let mut told = false;
    loop {
        match st.state.as_str() {
            "issued" => {
                write_cert(sc, st.cert_pem.as_deref().context("issued without certificate")?, &key, &cfg.agent_id)?;
                println!("certificate received: {}", sc.client_cert.display());
                return Ok(true);
            }
            "rejected" => return Err(Final(format!("request rejected: {}", st.reason.unwrap_or_default())).into()),
            _ if !wait => {
                println!("waiting for the operator to sign it: run the same command again later");
                return Ok(false);
            }
            _ => {
                crate::status::set(crate::status::State::WaitingApproval, None);
                if !told {
                    println!("waiting for the operator to sign it (Ctrl-C is safe: run again to resume)…");
                    told = true;
                }
                tokio::time::sleep(sc.enroll_poll).await;
                match post(&c, &format!("{base}/api/v1/enroll/status"), &EnrollStatusRequest { agent_id: cfg.agent_id.clone(), token: token.trim().into() }).await {
                    Ok(s) => st = s,
                    Err(e) if e.downcast_ref::<Final>().is_some() => return Err(e),
                    Err(e) => tracing::warn!("enrollment status: {e:#} (retrying)"),
                }
            }
        }
    }
}

/// Renewal step, run periodically by the daemon. Returns true when a renewed certificate is ready in
/// `<cert>.next` / `<key>.next` (the caller switches to it in trial and restarts).
pub async fn renew_step(cfg: &Config, srv: &crate::transport::Server) -> anyhow::Result<bool> {
    let sc = cfg.server.as_ref().context("server")?;
    let ci = cert_info(&std::fs::read(&sc.client_cert)?)?;
    let left = ci.not_after - chrono::Utc::now();
    if left > chrono::Duration::from_std(sc.renew_before)? {
        return Ok(false);
    }
    let kn = next(&sc.client_key);
    let key = if kn.exists() {
        load_key(&kn)?
    } else {
        let k = new_key()?;
        write_atomic(&kn, k.serialize_pem().as_bytes(), 0o600)?;
        tracing::info!(not_after = %ci.not_after, "client certificate expires soon: new key generated, renewal requested");
        k
    };
    let mine = spki_sha256(&key);
    let st = match srv.renew_status(&cfg.agent_id).await? {
        Some(s) if s.spki_sha256 == mine => s,
        _ => srv.renew_submit(&RenewRequest { agent_id: cfg.agent_id.clone(), csr_pem: csr_pem(&key, &cfg.agent_id)? }).await?,
    };
    match st.state.as_str() {
        "issued" => {
            let pem = st.cert_pem.context("issued without certificate")?;
            let ci2 = cert_info(pem.as_bytes())?;
            anyhow::ensure!(ci2.spki_sha256 == mine && ci2.cn == cfg.agent_id, "renewed certificate does not match the new key");
            write_atomic(&next(&sc.client_cert), pem.as_bytes(), 0o644)?;
            Ok(true)
        }
        "rejected" => {
            // a new key and request at the next round
            let _ = std::fs::remove_file(&kn);
            anyhow::bail!("renewal request rejected: {}", st.reason.unwrap_or_default())
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_csr_and_fingerprint_agree() {
        let k = new_key().unwrap();
        let pem = csr_pem(&k, "pc01.site1").unwrap();
        let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(&p.contents).unwrap();
        // the server computes the fingerprint from the CSR, the agent from its key: they must match
        assert_eq!(hex::encode(Sha256::digest(csr.certification_request_info.subject_pki.raw)), spki_sha256(&k));
        let cn = csr.certification_request_info.subject.iter_common_name().next().unwrap().as_str().unwrap().to_string();
        assert_eq!(cn, "pc01.site1");
        // the key survives a round trip through its PEM file
        let k2 = rcgen::KeyPair::from_pem(&k.serialize_pem()).unwrap();
        assert_eq!(spki_sha256(&k2), spki_sha256(&k));
    }
    use x509_parser::prelude::FromDer;
}
