//! Signed jobs.
//!
//! The signature covers the exact payload bytes (carried base64-encoded), so there is no
//! JSON canonicalisation problem: what is verified is exactly what was signed.
//! The private key lives with the approver (operator workstation / token), never on the server:
//! a compromised server cannot forge jobs.

use crate::keys::{self, KeyError, TrustStore};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobTargets {
    /// Explicit agent ids. (Group targeting is resolved server-side into ids before signing.)
    pub agent_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSpec {
    pub job_id: uuid::Uuid,
    pub issued_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub targets: JobTargets,
    pub plugin: String,
    pub action: String,
    #[serde(default)]
    pub params: Value,
    /// Who approved it (free text, recorded in the audit log).
    #[serde(default)]
    pub approved_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedJob {
    pub key_id: String,
    /// base64(JSON bytes of JobSpec)
    pub payload: String,
    /// base64(Ed25519 signature over the decoded payload bytes)
    pub sig: String,
}

#[derive(Debug, thiserror::Error)]
pub enum JobError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("invalid payload encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid payload json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("job not yet valid (not_before {0})")]
    NotYetValid(DateTime<Utc>),
    #[error("job expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("job not addressed to this agent")]
    WrongTarget,
    #[error("job validity window too long ({0} s, max {1} s)")]
    WindowTooLong(i64, i64),
}

/// Maximum accepted validity window of a job (protects against long-lived replayable jobs).
pub const MAX_JOB_WINDOW_SECS: i64 = 7 * 24 * 3600;
/// Clock skew tolerated when checking `not_before`.
pub const CLOCK_SKEW_SECS: i64 = 300;

impl SignedJob {
    pub fn sign(spec: &JobSpec, key: &SigningKey) -> Result<Self, JobError> {
        let bytes = serde_json::to_vec(spec)?;
        Ok(Self {
            key_id: keys::key_id(&key.verifying_key()),
            payload: B64.encode(&bytes),
            sig: keys::sign_b64(key, &bytes),
        })
    }

    /// Verify signature, time window and target. Replay protection is the caller's job
    /// (it needs persistent state): see `job_id`.
    pub fn verify(
        &self,
        trust: &TrustStore,
        agent_id: &str,
        now: DateTime<Utc>,
    ) -> Result<JobSpec, JobError> {
        let bytes = B64.decode(self.payload.trim())?;
        trust.verify(&self.key_id, &bytes, &self.sig)?;
        let spec: JobSpec = serde_json::from_slice(&bytes)?;
        let window = (spec.expires_at - spec.not_before).num_seconds();
        if window > MAX_JOB_WINDOW_SECS {
            return Err(JobError::WindowTooLong(window, MAX_JOB_WINDOW_SECS));
        }
        if now + chrono::Duration::seconds(CLOCK_SKEW_SECS) < spec.not_before {
            return Err(JobError::NotYetValid(spec.not_before));
        }
        if now > spec.expires_at {
            return Err(JobError::Expired(spec.expires_at));
        }
        if !spec.targets.agent_ids.iter().any(|a| a == agent_id) {
            return Err(JobError::WrongTarget);
        }
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn spec(agent: &str) -> JobSpec {
        let now = Utc::now();
        JobSpec {
            job_id: uuid::Uuid::new_v4(),
            issued_at: now,
            not_before: now,
            expires_at: now + chrono::Duration::hours(1),
            targets: JobTargets {
                agent_ids: vec![agent.into()],
            },
            plugin: "hello".into(),
            action: "ping".into(),
            params: Value::Null,
            approved_by: "test".into(),
        }
    }

    #[test]
    fn sign_verify_and_reject_tamper() {
        let k = key();
        let trust =
            TrustStore::from_b64_list(&[keys::encode_verifying_key(&k.verifying_key())]).unwrap();
        let sj = SignedJob::sign(&spec("a1"), &k).unwrap();
        assert!(sj.verify(&trust, "a1", Utc::now()).is_ok());
        assert!(matches!(
            sj.verify(&trust, "a2", Utc::now()),
            Err(JobError::WrongTarget)
        ));

        // tamper with payload
        let mut s2 = spec("a1");
        s2.action = "rm-rf".into();
        let forged = SignedJob {
            payload: B64.encode(serde_json::to_vec(&s2).unwrap()),
            ..sj.clone()
        };
        assert!(forged.verify(&trust, "a1", Utc::now()).is_err());

        // expired
        assert!(matches!(
            sj.verify(&trust, "a1", Utc::now() + chrono::Duration::hours(2)),
            Err(JobError::Expired(_))
        ));
    }
}
