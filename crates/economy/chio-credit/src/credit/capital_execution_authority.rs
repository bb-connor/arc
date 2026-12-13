use super::*;
use crate::crypto::{
    ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleKeyResolver, RoleSigner, Signer,
};
use crate::receipt::lineage::SignedBodyRef;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapitalExecutionAuthorityStepProofBody {
    pub schema: String,
    pub role: CapitalExecutionRole,
    pub principal_id: KeyId,
    pub approved_at: u64,
    pub expires_at: u64,
}

pub type SignedCapitalExecutionAuthorityStepProof =
    SignedExportEnvelope<CapitalExecutionAuthorityStepProofBody>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapitalExecutionAuthorityStep {
    pub role: CapitalExecutionRole,
    #[serde(
        serialize_with = "serialize_principal_hex",
        deserialize_with = "deserialize_principal_hex"
    )]
    pub principal_id: String,
    pub approved_at: u64,
    pub expires_at: u64,
    pub authority_proof: SignedCapitalExecutionAuthorityStepProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn serialize_principal_hex<S: serde::Serializer>(
    value: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    KeyId::from_hex(value)
        .map_err(<S::Error as serde::ser::Error>::custom)?
        .serialize(serializer)
}

fn deserialize_principal_hex<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    KeyId::deserialize(deserializer).map(|id| id.to_hex())
}

impl CapitalExecutionAuthorityStep {
    /// The principal is selected by the caller's policy before invoking custody.
    pub fn signed(
        role: CapitalExecutionRole,
        principal_id: &KeyId,
        principal: &RoleSigner,
        approved_at: u64,
        expires_at: u64,
        note: Option<String>,
    ) -> Result<Self, String> {
        if approved_at > expires_at {
            return Err(
                "capital execution authorityChain requires approvedAt <= expiresAt".to_string(),
            );
        }
        ensure_schema_role(
            CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,
            AuthorityRole::Subject,
        )
        .map_err(|error| error.to_string())?;
        if principal.role() != AuthorityRole::Subject {
            return Err("capital authority proofs require a Subject signer".to_string());
        }
        let selected = principal.public_key().map_err(|error| error.to_string())?;
        if selected.id() != *principal_id {
            return Err("signer must match principalId".to_string());
        }
        let body = CapitalExecutionAuthorityStepProofBody {
            schema: CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA.to_string(),
            role,
            principal_id: *principal_id,
            approved_at,
            expires_at,
        };
        let authority_proof = SignedCapitalExecutionAuthorityStepProof::sign(body, principal)
            .map_err(|error| error.to_string())?;
        if authority_proof.signer != *principal_id {
            return Err("signer must match principalId".to_string());
        }
        Ok(Self {
            role,
            principal_id: principal_id.to_hex(),
            approved_at,
            expires_at,
            authority_proof,
            note,
        })
    }

    // Structural consistency only. Membership and authentication require an
    // independently configured TrustedCapitalAuthority.
    pub(super) fn validate_principal_id(&self) -> Result<(), String> {
        let principal = KeyId::from_hex(&self.principal_id)
            .map_err(|_| "signer must match principalId".to_string())?;
        if principal != self.authority_proof.signer
            || principal != self.authority_proof.body.principal_id
        {
            return Err("signer must match principalId".to_string());
        }
        Ok(())
    }
}

/// Refusal reasons for capital execution authority steps checked against the
/// operator-configured trust set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapitalAuthorityTrustError {
    #[error("capital execution authority trust is not configured: issuance requires at least one --capital-authority-key")]
    Unconfigured,
    #[error("capital execution authority step `{principal_id}` is signed by a key outside the trusted capital authority set")]
    UntrustedSigner { principal_id: String },
    #[error("capital execution authority proof is invalid: {0}")]
    InvalidProof(String),
}

// Keep this resolver private. A capital authority pin is scoped to step
// verification, not an authorization for every Subject artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrincipalPins(Vec<PublicKey>);

impl RoleKeyResolver for PrincipalPins {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Subject {
            return None;
        }
        self.0.iter().find(|key| key.id() == *id).cloned()
    }
}

/// Operator-configured capital execution authority keys, unique by key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedCapitalAuthority {
    pins: PrincipalPins,
}

impl TrustedCapitalAuthority {
    pub fn new(keys: Vec<PublicKey>) -> Result<Self, CapitalAuthorityTrustError> {
        if keys.is_empty() {
            return Err(CapitalAuthorityTrustError::Unconfigured);
        }
        let mut ids = BTreeSet::new();
        if keys.iter().any(|key| !ids.insert(key.id())) {
            return Err(CapitalAuthorityTrustError::InvalidProof(
                "duplicate trusted capital authority key".to_string(),
            ));
        }
        Ok(Self {
            pins: PrincipalPins(keys),
        })
    }

    pub fn keys(&self) -> &[PublicKey] {
        &self.pins.0
    }

    /// Authenticate the principal, role and full validity interval, returning
    /// the signed statement reference independently of signature randomness.
    pub fn verified_step_ref(
        &self,
        step: &CapitalExecutionAuthorityStep,
    ) -> Result<SignedBodyRef, CapitalAuthorityTrustError> {
        use CapitalAuthorityTrustError::{InvalidProof, UntrustedSigner};
        ensure_schema_role(
            CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,
            AuthorityRole::Subject,
        )
        .map_err(|error| InvalidProof(error.to_string()))?;
        if step.authority_proof.body.schema != CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA {
            return Err(InvalidProof(format!(
                "schema must be {CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA}"
            )));
        }
        step.validate_principal_id().map_err(InvalidProof)?;
        let verified =
            step.authority_proof
                .clone()
                .verify(&self.pins)
                .map_err(|error| match error {
                    chio_core_types::Error::UnresolvedSigner { .. } => UntrustedSigner {
                        principal_id: step.principal_id.clone(),
                    },
                    _ => InvalidProof("signature verification failed".to_string()),
                })?;
        let proof = verified.body();
        if proof.role != step.role
            || proof.approved_at != step.approved_at
            || proof.expires_at != step.expires_at
            || proof.approved_at > proof.expires_at
        {
            return Err(InvalidProof(
                "body must match authorityChain step".to_string(),
            ));
        }
        Ok(verified.body_ref())
    }

    pub fn verify_step(
        &self,
        step: &CapitalExecutionAuthorityStep,
    ) -> Result<(), CapitalAuthorityTrustError> {
        self.verified_step_ref(step).map(|_| ())
    }

    pub fn verify_chain(
        &self,
        authority_chain: &[CapitalExecutionAuthorityStep],
    ) -> Result<(), CapitalAuthorityTrustError> {
        if authority_chain.is_empty() {
            return Err(CapitalAuthorityTrustError::InvalidProof(
                "capital execution requires at least one authorityChain step".to_string(),
            ));
        }
        authority_chain
            .iter()
            .try_for_each(|step| self.verify_step(step))
    }
}

impl chio_core_types::receipt::lineage::SignedExportPayload
    for CapitalExecutionAuthorityStepProofBody
{
    const SCHEMA_ID: &'static str = crate::CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA;
}
