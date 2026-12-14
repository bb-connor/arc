//! The durable proof domain is explicit and signed. It cannot be inferred from
//! a local cache, a caller-selected label, or a decoded migration snapshot.
//! These types describe a profile; constructing them does not activate it.

use chio_core::crypto::{sha256_hex, RoleKeyResolver};
use serde::{Deserialize, Serialize};

use super::proof::{validate_body, verify_bindings_at};
use super::{
    canonical_json_bytes, CapabilityToken, DpopConfig, DpopError, DpopProof, KernelError,
    ProofReplayAuthority,
};
use crate::admission_operation::{AdmissionDigest, AdmissionIdentifier};

pub const MAX_DURABLE_DPOP_TTL_SECS: u64 = 3600;
pub const MAX_DURABLE_DPOP_CLOCK_SKEW_SECS: u64 = 300;
const MAX_UNIX_SECS: u64 = 9_007_199_254_740;

/// Independently pinned destination, source generation and immutable freshness
/// policy. All fields are included in the agent's proof signature. This bounded
/// wire value is not an activation credential or a replay-store handle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "DpopReplayAuthorityInput")]
pub struct DpopReplayAuthority {
    destination_store_uuid: AdmissionIdentifier,
    dpop_authority_id: AdmissionIdentifier,
    expectation_id: AdmissionDigest,
    proof_ttl_secs: u64,
    max_clock_skew_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopReplayAuthorityInput {
    pub destination_store_uuid: AdmissionIdentifier,
    pub dpop_authority_id: AdmissionIdentifier,
    pub expectation_id: AdmissionDigest,
    pub proof_ttl_secs: u64,
    pub max_clock_skew_secs: u64,
}

impl TryFrom<DpopReplayAuthorityInput> for DpopReplayAuthority {
    type Error = KernelError;
    fn try_from(input: DpopReplayAuthorityInput) -> Result<Self, Self::Error> {
        Self::new(input)
    }
}

impl DpopReplayAuthority {
    pub fn new(input: DpopReplayAuthorityInput) -> Result<Self, KernelError> {
        let value = Self {
            destination_store_uuid: input.destination_store_uuid,
            dpop_authority_id: input.dpop_authority_id,
            expectation_id: input.expectation_id,
            proof_ttl_secs: input.proof_ttl_secs,
            max_clock_skew_secs: input.max_clock_skew_secs,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), KernelError> {
        let store = uuid::Uuid::parse_str(self.destination_store_uuid.as_str())
            .map_err(|_| invalid("destination store UUID is invalid"))?;
        if store.is_nil() || store.to_string() != self.destination_store_uuid.as_str() {
            return Err(invalid("destination store UUID is not canonical"));
        }
        if !(1..=MAX_DURABLE_DPOP_TTL_SECS).contains(&self.proof_ttl_secs)
            || self.max_clock_skew_secs > MAX_DURABLE_DPOP_CLOCK_SKEW_SECS
        {
            return Err(invalid("durable freshness policy exceeds its bounds"));
        }
        Ok(())
    }

    pub fn destination_store_uuid(&self) -> &AdmissionIdentifier {
        &self.destination_store_uuid
    }
    pub fn dpop_authority_id(&self) -> &AdmissionIdentifier {
        &self.dpop_authority_id
    }
    pub fn expectation_id(&self) -> &AdmissionDigest {
        &self.expectation_id
    }
    pub fn proof_ttl_secs(&self) -> u64 {
        self.proof_ttl_secs
    }
    pub fn max_clock_skew_secs(&self) -> u64 {
        self.max_clock_skew_secs
    }

    /// Copy only the five signed fields into the portable wire record.
    /// The record cannot activate or select a local replay store.
    #[must_use]
    pub fn proof_authority(&self) -> ProofReplayAuthority {
        ProofReplayAuthority {
            destination_store_uuid: self.destination_store_uuid.as_str().to_owned(),
            dpop_authority_id: self.dpop_authority_id.as_str().to_owned(),
            expectation_id: self.expectation_id.as_str().to_owned(),
            proof_ttl_secs: self.proof_ttl_secs,
            max_clock_skew_secs: self.max_clock_skew_secs,
        }
    }

    // Signing checks the domain's syntax. Only verification compares the
    // signed values with a separately activated domain.
    pub(super) fn validate_proof_domain(domain: &ProofReplayAuthority) -> Result<(), KernelError> {
        Self::new(DpopReplayAuthorityInput {
            destination_store_uuid: AdmissionIdentifier::try_new(
                "destination_store_uuid",
                &domain.destination_store_uuid,
            )
            .map_err(invalid)?,
            dpop_authority_id: AdmissionIdentifier::try_new(
                "dpop_authority_id",
                &domain.dpop_authority_id,
            )
            .map_err(invalid)?,
            expectation_id: AdmissionDigest::try_new("expectation_id", &domain.expectation_id)
                .map_err(invalid)?,
            proof_ttl_secs: domain.proof_ttl_secs,
            max_clock_skew_secs: domain.max_clock_skew_secs,
        })?;
        Ok(())
    }

    fn verification_config(&self) -> DpopConfig {
        DpopConfig {
            proof_ttl_secs: self.proof_ttl_secs,
            max_clock_skew_secs: self.max_clock_skew_secs,
            // The shared stateless verifier does not inspect replay capacity.
            // Physical capacity is enforced by the owning durable participant.
            nonce_store_capacity: 0,
        }
    }
}

/// Non-consuming cryptographic verification output. It cannot be decoded,
/// cloned or used as a dispatch permit. Current configured capability, policy,
/// revocation and operation-fenced replay custody are still required.
pub struct VerifiedDpopReplayProof {
    authority: DpopReplayAuthority,
    capability_id: String,
    nonce: String,
    proof_digest: AdmissionDigest,
    invocation_digest: AdmissionDigest,
    issued_at_unix_secs: u64,
    valid_through_unix_secs: u64,
}

impl VerifiedDpopReplayProof {
    pub fn authority(&self) -> &DpopReplayAuthority {
        &self.authority
    }
    pub fn capability_id(&self) -> &str {
        &self.capability_id
    }
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
    pub fn proof_digest(&self) -> &AdmissionDigest {
        &self.proof_digest
    }
    pub fn invocation_digest(&self) -> &AdmissionDigest {
        &self.invocation_digest
    }
    pub fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }
    pub fn valid_through_unix_secs(&self) -> u64 {
        self.valid_through_unix_secs
    }
}

impl std::fmt::Debug for VerifiedDpopReplayProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedDpopReplayProof")
            .field("proof_digest", &self.proof_digest)
            .finish_non_exhaustive()
    }
}

/// The invocation and role pins supplied by the verifier, independently of
/// the proof. A successful proof check never authenticates the capability.
pub struct DpopInvocation<'a> {
    pub capability: &'a CapabilityToken,
    pub subject_keys: &'a dyn RoleKeyResolver,
    pub tool_server: &'a str,
    pub tool_name: &'a str,
    pub action_hash: &'a str,
}

/// Verify the signed proof against independently selected durable
/// authority and a trusted observed clock. Never select authority from the proof
/// itself. This operation does not establish activation or reserve a nonce.
pub fn verify_dpop_proof_stateless(
    proof: &DpopProof,
    expected: DpopInvocation<'_>,
    expected_authority: &DpopReplayAuthority,
    authority_now_unix_secs: u64,
) -> Result<VerifiedDpopReplayProof, KernelError> {
    validate_body(&proof.body)?;
    expected_authority.validate()?;
    if proof.body.replay_authority != expected_authority.proof_authority() {
        return Err(DpopError::AuthorityMismatch.into());
    }
    let valid_through = proof
        .body
        .issued_at
        .checked_add(expected_authority.proof_ttl_secs)
        .filter(|deadline| *deadline <= MAX_UNIX_SECS)
        .ok_or(DpopError::WindowOverflow)?;
    if authority_now_unix_secs > MAX_UNIX_SECS {
        return Err(invalid("authority clock exceeds the durable clock range"));
    }
    verify_bindings_at(
        proof,
        &expected,
        &expected_authority.verification_config(),
        authority_now_unix_secs,
    )?;
    let bytes = canonical_json_bytes(proof).map_err(|_| invalid("proof encoding failed"))?;
    Ok(VerifiedDpopReplayProof {
        authority: expected_authority.clone(),
        capability_id: proof.body.capability_id.clone(),
        nonce: proof.body.nonce.clone(),
        proof_digest: AdmissionDigest::try_new("dpop_proof", sha256_hex(&bytes))
            .map_err(invalid)?,
        invocation_digest: invocation_binding_digest(
            expected.capability,
            expected.tool_server,
            expected.tool_name,
            expected.action_hash,
        )?,
        issued_at_unix_secs: proof.body.issued_at,
        valid_through_unix_secs: valid_through,
    })
}

/// Non-executable commitment to the proof's sender and invocation fields.
/// Used to compare verified evidence with a credential-redacted retained request.
/// The caller must still verify the capability and the proof's signature.
pub fn invocation_binding_digest(
    capability: &CapabilityToken,
    tool_server: &str,
    tool_name: &str,
    action_hash: &str,
) -> Result<AdmissionDigest, KernelError> {
    let bytes = canonical_json_bytes(&(
        "chio.dpop-invocation-binding.v1",
        &capability.id,
        &capability.subject,
        tool_server,
        tool_name,
        action_hash,
    ))
    .map_err(|_| invalid("invocation binding encoding failed"))?;
    AdmissionDigest::try_new("dpop_invocation", sha256_hex(&bytes)).map_err(invalid)
}

fn invalid(detail: impl std::fmt::Display) -> KernelError {
    KernelError::DpopVerificationFailed(format!("durable DPoP profile: {detail}"))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests;
