//! Cold-root seal-key delegations, `chio.seal.key-delegation.v1` (card f1-seal).
//!
//! The pinned SLH-DSA cold root seals this statement over its own wrapper v2
//! to delegate, or revoke, one seal key for exactly the scope set of the
//! key's class. The statement has no role and no ML-DSA signer: only a
//! cold-root seal authenticates it. This module checks the statement's shape
//! and the cold root's seal. What a verified delegation permits (the log it
//! binds, the positions it covers, its revocation) is decided by the
//! verifier of the sealed subject.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize};

use super::{sha256_hex, verify_sealed, SealPublicKey, SealSignature, SigningWrapper};
use crate::canonical::CanonicalBytes;
use crate::error::{Error, Result};

/// Wrapper schema id of a seal-key delegation. No role signs it.
pub const CHIO_SEAL_KEY_DELEGATION_SCHEMA: &str = "chio.seal.key-delegation.v1";

/// The exact scope set of a checkpoint-seal key, in canonical order
/// (MASTER-PLAN 5.1 item 2).
pub const CHECKPOINT_SEAL_SCOPES: [&str; 2] =
    ["chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1"];

/// The exact scope set of a release-seal key (MASTER-PLAN 5.6).
pub const RELEASE_SEAL_SCOPES: [&str; 1] = ["chio.release-manifest.v1"];

/// Largest integer a body may carry: 2^53 - 1.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Whether a statement grants a seal key or ends a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealDelegationAction {
    Delegate,
    Revoke,
}

/// The class of a delegated seal key. There is no cold-root class: the cold
/// root is pinned, never delegated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealKeyClass {
    /// Seals receipt-log and key-log checkpoint heads of one log.
    CheckpointSeal,
    /// Seals release manifests.
    ReleaseSeal,
}

impl SealKeyClass {
    /// The exact scope set of this class.
    #[must_use]
    pub fn scopes(self) -> &'static [&'static str] {
        match self {
            Self::CheckpointSeal => &CHECKPOINT_SEAL_SCOPES,
            Self::ReleaseSeal => &RELEASE_SEAL_SCOPES,
        }
    }
}

/// Body of `chio.seal.key-delegation.v1`. A checkpoint-seal statement binds
/// one key-log `log_id` and an `effective_position`; a release-seal
/// statement carries neither. A revoke names the delegation it ends by
/// `delegation_body_digest`, and only a revoke carries one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealDelegationBody {
    pub schema: String,
    pub action: SealDelegationAction,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub delegation_body_digest: Option<String>,
    pub key_class: SealKeyClass,
    pub seal_key: SealPublicKey,
    pub scopes: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub log_id: Option<String>,
    /// Delegate: the first key-log position (tree size) whose heads the key
    /// may seal. Revoke: heads at or after this position are refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub effective_position: Option<u64>,
    pub issued_at: u64,
}

/// An optional member is absent or a value, never `null`.
fn present<'de, D, T>(deserializer: D) -> core::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn refused(reason: &str) -> Error {
    Error::CanonicalJson(format!("invalid seal-key delegation: {reason}"))
}

/// `0x` followed by 64 lowercase hex digits.
fn is_digest_text(text: &str) -> bool {
    text.strip_prefix("0x").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

impl SealDelegationBody {
    /// The checks the frozen schema makes, made again here: the Rust check
    /// is the authority.
    pub fn validate(&self) -> Result<()> {
        if self.schema != CHIO_SEAL_KEY_DELEGATION_SCHEMA {
            return Err(refused("schema"));
        }
        let revoke = self.action == SealDelegationAction::Revoke;
        match &self.delegation_body_digest {
            Some(digest) if !revoke || !is_digest_text(digest) => {
                return Err(refused("delegation_body_digest"));
            }
            None if revoke => return Err(refused("a revoke names its delegation")),
            _ => {}
        }
        if !self
            .scopes
            .iter()
            .map(String::as_str)
            .eq(self.key_class.scopes().iter().copied())
        {
            return Err(refused("scope set is not exactly the key class's set"));
        }
        match self.key_class {
            SealKeyClass::CheckpointSeal => {
                if !self.log_id.as_deref().is_some_and(is_digest_text) {
                    return Err(refused("a checkpoint seal binds one log_id"));
                }
                if !self
                    .effective_position
                    .is_some_and(|position| (1..=MAX_SAFE_INTEGER).contains(&position))
                {
                    return Err(refused("a checkpoint seal carries a positive position"));
                }
            }
            SealKeyClass::ReleaseSeal => {
                if self.log_id.is_some() || self.effective_position.is_some() {
                    return Err(refused("a release seal has no log_id or position"));
                }
            }
        }
        if self.issued_at > MAX_SAFE_INTEGER {
            return Err(refused("issued_at"));
        }
        Ok(())
    }

    /// The 152-byte wrapper the cold root seals.
    pub fn wrapper(&self) -> Result<SigningWrapper> {
        self.validate()?;
        SigningWrapper::new(
            CHIO_SEAL_KEY_DELEGATION_SCHEMA,
            &CanonicalBytes::from_serializable(self)?,
        )
    }

    /// The statement's identity: `0x` and the lowercase hex SHA-256 of its
    /// wrapper. Body-derived, never over seal bytes. For a delegate body this
    /// is the `delegation_body_digest` a revoke of it must carry.
    pub fn digest(&self) -> Result<String> {
        let wrapper = self.wrapper()?;
        let mut text = String::from("0x");
        text.push_str(&sha256_hex(wrapper.as_bytes()));
        Ok(text)
    }
}

/// A seal-key delegation statement and the cold root's seal over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSealDelegation {
    pub body: SealDelegationBody,
    /// SLH-DSA-SHA2-256s by the pinned cold root over the body's wrapper.
    pub seal: SealSignature,
}

impl SignedSealDelegation {
    /// Checks the body's shape and the pinned cold root's seal over it. The
    /// cold root never delegates itself.
    pub fn verify(&self, cold_root: &SealPublicKey) -> Result<VerifiedSealDelegation> {
        self.body.validate()?;
        if self.body.seal_key == *cold_root {
            return Err(Error::InvalidPublicKey(
                "the cold root is pinned, never delegated".to_string(),
            ));
        }
        verify_sealed(
            cold_root,
            CHIO_SEAL_KEY_DELEGATION_SCHEMA,
            &self.body,
            &self.seal,
        )?;
        Ok(VerifiedSealDelegation {
            digest: self.body.digest()?,
            body: self.body.clone(),
        })
    }
}

/// A delegation or revocation whose cold-root seal verified. Built only by
/// [`SignedSealDelegation::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSealDelegation {
    body: SealDelegationBody,
    digest: String,
}

impl VerifiedSealDelegation {
    #[must_use]
    pub fn body(&self) -> &SealDelegationBody {
        &self.body
    }

    /// [`SealDelegationBody::digest`] of the verified body.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}
