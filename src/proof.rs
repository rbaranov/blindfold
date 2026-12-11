//! The owner's approval as a signature. Where the vault is held by another process (a Windows
//! service, a server), that process cannot ask Touch ID itself: the owner's device signs, and the
//! holder checks the signature with the public key it was given at installation.
//!
//! What is signed is built by the holder from its own one-time challenge and the exact operation
//! it is about to carry out, so a signature cannot be kept for later or moved to another
//! operation. A key whose private half lies in a file approves without the owner; the holder
//! refuses to be installed with one outside the test mode.

use crate::Res;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;

/// How long a challenge may wait for its signature.
pub const CHALLENGE_SECS: i64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Alg {
    /// A Windows Hello key: RSA, PKCS#1 v1.5 with SHA-256. The public half is an RSAPublicKey
    /// (PKCS#1) in DER.
    RsaPkcs1Sha256,
    /// ECDSA P-256 with SHA-256, the signature in ASN.1 DER; the public half is the uncompressed
    /// point. Passkeys sign this way; the test holder uses a key made by the test.
    EcdsaP256Sha256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerKey {
    pub alg: Alg,
    /// Base64 of the public half.
    pub public: String,
}

impl OwnerKey {
    /// A Windows Hello key: RSA, its public half as a PKCS#1 `RSAPublicKey`.
    pub fn rsa(public_der: &[u8]) -> OwnerKey {
        OwnerKey {
            alg: Alg::RsaPkcs1Sha256,
            public: b64().encode(public_der),
        }
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl OwnerKey {
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> bool {
        use ring::signature::{
            ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
        };
        let Ok(public) = b64().decode(&self.public) else {
            return false;
        };
        match self.alg {
            Alg::RsaPkcs1Sha256 => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
                .verify(msg, signature)
                .is_ok(),
            Alg::EcdsaP256Sha256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
                .verify(msg, signature)
                .is_ok(),
        }
    }
}

/// The bytes the owner signs. `args` is the operation as the holder parsed it; `serde_json`
/// writes object keys in sorted order, so both sides produce the same text.
pub fn signed_bytes(challenge: &str, name: &str, args: &Value) -> Vec<u8> {
    format!("blindfold-owner-approval-v1\n{challenge}\n{name}\n{args}").into_bytes()
}

/// A signature over `signed_bytes`, sent with the operation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub challenge: String,
    /// Base64.
    pub signature: String,
}

impl Proof {
    pub fn new(challenge: &str, signature: &[u8]) -> Proof {
        Proof {
            challenge: challenge.to_string(),
            signature: b64().encode(signature),
        }
    }
    pub fn signature(&self) -> Vec<u8> {
        b64().decode(&self.signature).unwrap_or_default()
    }
}

/// Challenges the holder issued and that are not used yet. Each one is taken once.
#[derive(Default)]
pub struct Challenges {
    open: Mutex<HashMap<String, i64>>,
}

impl Challenges {
    pub fn issue(&self) -> Res<String> {
        let c = crate::random_id("ch")?;
        let now = crate::now();
        let mut open = self
            .open
            .lock()
            .map_err(|_| "the challenge list is broken")?;
        open.retain(|_, t| now - *t < CHALLENGE_SECS);
        open.insert(c.clone(), now);
        Ok(c)
    }

    /// True if the challenge was issued here, is fresh, and was not taken before. It is gone
    /// after this call whatever the answer.
    pub fn take(&self, c: &str) -> bool {
        let Ok(mut open) = self.open.lock() else {
            return false;
        };
        open.remove(c)
            .is_some_and(|t| crate::now() - t < CHALLENGE_SECS)
    }
}

/// What signs on the owner's side: Windows Hello, a phone, or a test key.
pub trait Signer {
    fn sign(&self, msg: &[u8]) -> Res<Vec<u8>>;
}

/// An ECDSA P-256 key in PKCS#8. Its private half lies in memory or a file, so it stands for the
/// owner only in tests.
pub struct EcdsaSigner {
    pub pkcs8: Vec<u8>,
}

impl EcdsaSigner {
    pub fn generate() -> Res<(EcdsaSigner, OwnerKey)> {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "a test key was not made")?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng)
            .map_err(|_| "a test key was not made")?;
        let key = OwnerKey {
            alg: Alg::EcdsaP256Sha256,
            public: b64().encode(pair.public_key().as_ref()),
        };
        Ok((
            EcdsaSigner {
                pkcs8: doc.as_ref().to_vec(),
            },
            key,
        ))
    }
}

impl EcdsaSigner {
    /// A test key's private half, in a file only its owner reads.
    pub fn save(&self, path: &std::path::Path) -> Res<()> {
        crate::keys::write_private(path, b64().encode(&self.pkcs8).as_bytes())
    }

    pub fn load(path: &std::path::Path) -> Res<EcdsaSigner> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        Ok(EcdsaSigner {
            pkcs8: b64()
                .decode(text.trim())
                .map_err(|_| "the test key is malformed")?,
        })
    }
}

impl Signer for EcdsaSigner {
    fn sign(&self, msg: &[u8]) -> Res<Vec<u8>> {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.pkcs8, &rng)
            .map_err(|_| "the test key is broken")?;
        pair.sign(&rng, msg)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| "the test key did not sign".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_signature_fits_only_its_challenge_and_operation() {
        let (signer, key) = EcdsaSigner::generate().unwrap();
        let args = json!({"ids": ["rq-1"], "days": 30});
        let msg = signed_bytes("ch-1", "approve", &args);
        let sig = signer.sign(&msg).unwrap();
        assert!(key.verify(&msg, &sig));
        assert!(!key.verify(&signed_bytes("ch-2", "approve", &args), &sig));
        assert!(!key.verify(&signed_bytes("ch-1", "revoke", &args), &sig));
        assert!(!key.verify(
            &signed_bytes("ch-1", "approve", &json!({"ids": ["rq-2"], "days": 30})),
            &sig
        ));
        let (_, other) = EcdsaSigner::generate().unwrap();
        assert!(!other.verify(&msg, &sig));
    }

    #[test]
    fn a_challenge_is_taken_once() {
        let c = Challenges::default();
        let id = c.issue().unwrap();
        assert!(c.take(&id));
        assert!(!c.take(&id));
        assert!(!c.take("ch-never-issued"));
    }

    #[test]
    fn the_signed_text_does_not_depend_on_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(signed_bytes("c", "n", &a), signed_bytes("c", "n", &b));
    }
}
