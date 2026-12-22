//! HTTPS client with mutual TLS. Outbound only: the agent never listens on the network.
//! Only the configured CA is trusted (no system roots): a public CA cannot impersonate the server.

use crate::config::ServerConfig;
use anyhow::Context;
use qh_protocol::config::{EnrollStatus, RenewRequest, SignedConfig};
use qh_protocol::job::SignedJob;
use qh_protocol::report::{Heartbeat, ResultEnvelope};

/// How long an idle connection to the server is kept for reuse.
pub const IDLE: std::time::Duration = std::time::Duration::from_secs(20);

pub struct Server {
    client: reqwest::Client,
    base: String,
}

/// Refused by the server (403): certificate not pinned, agent revoked, CN mismatch.
#[derive(Debug, thiserror::Error)]
#[error("refused by the server (403)")]
pub struct Refused;

impl Server {
    pub fn new(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let ca = std::fs::read(&cfg.ca_cert)
            .with_context(|| format!("reading {}", cfg.ca_cert.display()))?;
        let mut ident = std::fs::read(&cfg.client_cert)
            .with_context(|| format!("reading {}", cfg.client_cert.display()))?;
        ident.push(b'\n');
        ident.extend(
            std::fs::read(&cfg.client_key)
                .with_context(|| format!("reading {}", cfg.client_key.display()))?,
        );
        let mut b = reqwest::Client::builder();
        if let Some(p) = &cfg.proxy {
            b = b.proxy(reqwest::Proxy::all(p).context("server.proxy")?);
        }
        let client = b
            // shorter than the server's idle limit (30 s): a pooled connection is never reused after
            // the server has closed it ("peer closed connection without sending TLS close_notify",
            // seen live on the first enrolled host, r34)
            .pool_idle_timeout(IDLE)
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&ca).context("ca_cert")?)
            .identity(reqwest::Identity::from_pem(&ident).context("client_cert/client_key")?)
            .https_only(true)
            .timeout(cfg.request_timeout)
            .user_agent(concat!("qhagent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            client,
            base: format!(
                "{}/api/{}/agent",
                cfg.url.trim_end_matches('/'),
                qh_protocol::API_VERSION
            ),
        })
    }

    /// Returns the server's clock (Date header), to spot a drifting host clock.
    pub async fn heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<Option<chrono::DateTime<chrono::Utc>>> {
        let r = self
            .client
            .post(format!("{}/heartbeat", self.base))
            .json(hb)
            .send()
            .await?;
        if r.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(Refused.into());
        }
        let r = r.error_for_status()?;
        Ok(r.headers()
            .get(reqwest::header::DATE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| chrono::DateTime::parse_from_rfc2822(v).ok())
            .map(|d| d.with_timezone(&chrono::Utc)))
    }

    /// A signed configuration newer than `have`, if the server has one.
    pub async fn config(&self, agent_id: &str, have: u64) -> anyhow::Result<Option<SignedConfig>> {
        let r = self
            .client
            .get(format!("{}/config", self.base))
            .query(&[("agent_id", agent_id), ("have", &have.to_string())])
            .send()
            .await?
            .error_for_status()?;
        if r.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(r.json().await?))
    }

    pub async fn renew_submit(&self, req: &RenewRequest) -> anyhow::Result<EnrollStatus> {
        let r = self.client.post(format!("{}/renew", self.base)).json(req).send().await?;
        let st = r.status();
        if !st.is_success() {
            anyhow::bail!("renewal request: {st}: {}", r.text().await.unwrap_or_default());
        }
        Ok(r.json().await?)
    }

    pub async fn renew_status(&self, agent_id: &str) -> anyhow::Result<Option<EnrollStatus>> {
        let r = self.client.get(format!("{}/renew", self.base)).query(&[("agent_id", agent_id)]).send().await?.error_for_status()?;
        if r.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(r.json().await?))
    }

    pub async fn jobs(&self, agent_id: &str) -> anyhow::Result<Vec<SignedJob>> {
        let r = self
            .client
            .get(format!("{}/jobs", self.base))
            .query(&[("agent_id", agent_id)])
            .send()
            .await?
            .error_for_status()?;
        Ok(r.json().await?)
    }

    pub async fn upload(&self, env: &ResultEnvelope) -> anyhow::Result<()> {
        self.client
            .post(format!("{}/results", self.base))
            .json(env)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}
