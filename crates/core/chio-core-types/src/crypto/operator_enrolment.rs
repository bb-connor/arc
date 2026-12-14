//! Cold-root operator-key enrolments, `chio.seal.operator-enrolment.v1`
//! (card f1-seal 5.3, w2a B2).
//!
//! The pinned SLH-DSA cold root seals this statement out of log to enrol,
//! or revoke, the bootstrap key of one derived key-log id. The statement has
//! no role, no tree position and no log leaf: only a cold-root seal
//! authenticates it. This module checks the statement's shape and the cold
//! root's seal. Which pair it admits is decided by the key-log verifier.

use alloc::format;
use alloc::string::String;

use serde::{Deserialize, Serialize};

use super::{verify_sealed, PublicKey, SealPublicKey, SealSignature, SigningWrapper};
use crate::canonical::CanonicalBytes;
use crate::error::{Error, Result};

/// Wrapper schema id of an operator-key enrolment. No role signs it.
pub const CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA: &str = "chio.seal.operator-enrolment.v1";

/// Largest integer a body may carry: 2^53 - 1.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Whether a statement enrols the pair or ends its enrolment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorEnrolmentAction {
    Enrol,
    Revoke,
}

/// Body of `chio.seal.operator-enrolment.v1`: one derived key-log id and
/// the bootstrap key enrolled for it (binding `key_log_bootstrap`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEnrolmentBody {
    pub schema: String,
    pub action: OperatorEnrolmentAction,
    /// The f1-key-log derived id: `0x` and 64 lowercase hex digits.
    pub log_id: String,
    pub operator_key: PublicKey,
    pub issued_at: u64,
}

fn refused(reason: &str) -> Error {
    Error::CanonicalJson(format!("invalid operator enrolment: {reason}"))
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

impl OperatorEnrolmentBody {
    /// The checks the frozen schema makes, made again here: the Rust check
    /// is the authority.
    pub fn validate(&self) -> Result<()> {
        if self.schema != CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA {
            return Err(refused("schema"));
        }
        if !is_digest_text(&self.log_id) {
            return Err(refused("log_id is not a derived key-log id"));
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
            CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA,
            &CanonicalBytes::from_serializable(self)?,
        )
    }
}

/// An operator-key enrolment statement and the cold root's seal over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOperatorEnrolment {
    pub body: OperatorEnrolmentBody,
    /// SLH-DSA-SHA2-256s by the pinned cold root over the body's wrapper.
    pub seal: SealSignature,
}

impl SignedOperatorEnrolment {
    /// Checks the body's shape and the pinned cold root's seal over it.
    pub fn verify(&self, cold_root: &SealPublicKey) -> Result<VerifiedOperatorEnrolment> {
        self.body.validate()?;
        verify_sealed(
            cold_root,
            CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA,
            &self.body,
            &self.seal,
        )?;
        Ok(VerifiedOperatorEnrolment {
            body: self.body.clone(),
        })
    }
}

/// An enrolment or revocation whose cold-root seal verified. Built only by
/// [`SignedOperatorEnrolment::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOperatorEnrolment {
    body: OperatorEnrolmentBody,
}

impl VerifiedOperatorEnrolment {
    #[must_use]
    pub fn body(&self) -> &OperatorEnrolmentBody {
        &self.body
    }
}
