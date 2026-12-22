//! Ed25519 key helpers. Keys are exchanged as standard base64 of the raw 32 bytes.
//! A key id is the first 8 bytes of SHA-256(public key), hex encoded.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("expected 32-byte key, got {0} bytes")]
    Length(usize),
    #[error("invalid public key: {0}")]
    Invalid(#[from] ed25519_dalek::SignatureError),
    #[error("expected 64-byte signature, got {0} bytes")]
    SigLength(usize),
    #[error("signature verification failed")]
    BadSignature,
    #[error("no trusted key with id {0}")]
    UnknownKey(String),
}

fn to32(v: &[u8]) -> Result<[u8; 32], KeyError> {
    v.try_into().map_err(|_| KeyError::Length(v.len()))
}

pub fn parse_verifying_key(b64: &str) -> Result<VerifyingKey, KeyError> {
    let raw = B64.decode(b64.trim())?;
    Ok(VerifyingKey::from_bytes(&to32(&raw)?)?)
}

pub fn parse_signing_key(b64: &str) -> Result<SigningKey, KeyError> {
    let raw = B64.decode(b64.trim())?;
    Ok(SigningKey::from_bytes(&to32(&raw)?))
}

pub fn encode_verifying_key(k: &VerifyingKey) -> String {
    B64.encode(k.as_bytes())
}

pub fn encode_signing_key(k: &SigningKey) -> String {
    B64.encode(k.to_bytes())
}

pub fn key_id(k: &VerifyingKey) -> String {
    let d = Sha256::digest(k.as_bytes());
    hex::encode(&d[..8])
}

pub fn sign_b64(k: &SigningKey, msg: &[u8]) -> String {
    B64.encode(k.sign(msg).to_bytes())
}

pub fn verify_b64(k: &VerifyingKey, msg: &[u8], sig_b64: &str) -> Result<(), KeyError> {
    let raw = B64.decode(sig_b64.trim())?;
    let arr: [u8; 64] = raw
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::SigLength(raw.len()))?;
    k.verify(msg, &Signature::from_bytes(&arr))
        .map_err(|_| KeyError::BadSignature)
}

/// A set of trusted public keys, indexed by key id.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    keys: Vec<(String, VerifyingKey)>,
}

impl TrustStore {
    pub fn from_b64_list<S: AsRef<str>>(list: &[S]) -> Result<Self, KeyError> {
        let mut keys = Vec::new();
        for s in list {
            let k = parse_verifying_key(s.as_ref())?;
            keys.push((key_id(&k), k));
        }
        Ok(Self { keys })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn ids(&self) -> Vec<String> {
        self.keys.iter().map(|(id, _)| id.clone()).collect()
    }

    /// Verify `sig_b64` over `msg` with the key named `kid`.
    pub fn verify(&self, kid: &str, msg: &[u8], sig_b64: &str) -> Result<(), KeyError> {
        let (_, k) = self
            .keys
            .iter()
            .find(|(id, _)| id == kid)
            .ok_or_else(|| KeyError::UnknownKey(kid.to_string()))?;
        verify_b64(k, msg, sig_b64)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
