const FINANCIAL_CREDENTIAL_ID_DOMAIN: &[u8] = b"chio.fincred.credential-id.v1\0";

const MAX_FINANCIAL_SOURCE_ARTIFACTS: usize = 256;
const MAX_FINANCIAL_BOUNDARY_PROOFS: usize = 32;
const MAX_FINANCIAL_POSITIONS: usize = 64;
const MAX_FINANCIAL_IDENTIFIER_BYTES: usize = 512;
const MAX_FINANCIAL_PRESENTATION_BYTES: usize = 16 * 1024 * 1024;
const I_JSON_MAX_SAFE_INTEGER: u64 = MAX_I_JSON_SAFE_INTEGER;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FinancialCredentialEnvelope {
    pub schema: String,
    pub family: FinancialCredentialFamilyV1,
    pub credential_id: String,
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub credential_type: Vec<String>,
    pub issuer: String,
    pub issuer_key_epoch: u64,
    pub issuance_date: String,
    pub expiration_date: String,
    pub credential_subject: FinancialCredentialSubjectV1,
    pub evidence: FinancialCredentialEvidenceV1,
    pub source_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    pub presentation_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    pub proof: CredentialProof,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FinancialCredentialWireV1 {
    schema: String,
    family: FinancialCredentialFamilyV1,
    credential_id: String,
    #[serde(rename = "@context")]
    context: Vec<String>,
    #[serde(rename = "type")]
    credential_type: Vec<String>,
    issuer: String,
    issuer_key_epoch: u64,
    issuance_date: String,
    expiration_date: String,
    credential_subject: FinancialCredentialSubjectV1,
    evidence: FinancialCredentialEvidenceV1,
    source_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    presentation_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    proof: CredentialProof,
}

impl From<FinancialCredentialWireV1> for FinancialCredentialEnvelope {
    fn from(wire: FinancialCredentialWireV1) -> Self {
        Self {
            schema: wire.schema,
            family: wire.family,
            credential_id: wire.credential_id,
            context: wire.context,
            credential_type: wire.credential_type,
            issuer: wire.issuer,
            issuer_key_epoch: wire.issuer_key_epoch,
            issuance_date: wire.issuance_date,
            expiration_date: wire.expiration_date,
            credential_subject: wire.credential_subject,
            evidence: wire.evidence,
            source_evidence_class: wire.source_evidence_class,
            presentation_evidence_class: wire.presentation_evidence_class,
            proof: wire.proof,
        }
    }
}

impl<'de> Deserialize<'de> for FinancialCredentialEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let envelope = Self::from(FinancialCredentialWireV1::deserialize(deserializer)?);
        envelope
            .validate_contract_shape()
            .map_err(serde::de::Error::custom)?;
        Ok(envelope)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FinancialCredentialIdPreimageV1<'a> {
    schema: &'a str,
    family: FinancialCredentialFamilyV1,
    #[serde(rename = "@context")]
    context: &'a [String],
    #[serde(rename = "type")]
    credential_type: &'a [String],
    issuer: &'a str,
    issuer_key_epoch: u64,
    issuance_date: &'a str,
    expiration_date: &'a str,
    credential_subject: &'a FinancialCredentialSubjectV1,
    evidence: &'a FinancialCredentialEvidenceV1,
    source_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    presentation_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FinancialCredentialSigningBodyV1<'a> {
    schema: &'a str,
    family: FinancialCredentialFamilyV1,
    credential_id: &'a str,
    #[serde(rename = "@context")]
    context: &'a [String],
    #[serde(rename = "type")]
    credential_type: &'a [String],
    issuer: &'a str,
    issuer_key_epoch: u64,
    issuance_date: &'a str,
    expiration_date: &'a str,
    credential_subject: &'a FinancialCredentialSubjectV1,
    evidence: &'a FinancialCredentialEvidenceV1,
    source_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
    presentation_evidence_class: chio_core::capability::governance::ProvenanceEvidenceClass,
}

impl FinancialCredentialEnvelope {
    #[must_use]
    pub const fn family(&self) -> FinancialCredentialFamilyV1 {
        self.family
    }

    #[must_use]
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }

    #[must_use]
    pub const fn source_evidence_class(
        &self,
    ) -> chio_core::capability::governance::ProvenanceEvidenceClass {
        self.source_evidence_class
    }

    #[must_use]
    pub const fn presentation_evidence_class(
        &self,
    ) -> chio_core::capability::governance::ProvenanceEvidenceClass {
        self.presentation_evidence_class
    }

    fn id_preimage(&self) -> FinancialCredentialIdPreimageV1<'_> {
        FinancialCredentialIdPreimageV1 {
            schema: &self.schema,
            family: self.family,
            context: &self.context,
            credential_type: &self.credential_type,
            issuer: &self.issuer,
            issuer_key_epoch: self.issuer_key_epoch,
            issuance_date: &self.issuance_date,
            expiration_date: &self.expiration_date,
            credential_subject: &self.credential_subject,
            evidence: &self.evidence,
            source_evidence_class: self.source_evidence_class,
            presentation_evidence_class: self.presentation_evidence_class,
        }
    }

    fn signing_body(&self) -> FinancialCredentialSigningBodyV1<'_> {
        FinancialCredentialSigningBodyV1 {
            schema: &self.schema,
            family: self.family,
            credential_id: &self.credential_id,
            context: &self.context,
            credential_type: &self.credential_type,
            issuer: &self.issuer,
            issuer_key_epoch: self.issuer_key_epoch,
            issuance_date: &self.issuance_date,
            expiration_date: &self.expiration_date,
            credential_subject: &self.credential_subject,
            evidence: &self.evidence,
            source_evidence_class: self.source_evidence_class,
            presentation_evidence_class: self.presentation_evidence_class,
        }
    }

    fn recompute_credential_id(&self) -> Result<String, CredentialError> {
        let canonical = canonical_json_bytes(&self.id_preimage())?;
        let mut preimage =
            Vec::with_capacity(FINANCIAL_CREDENTIAL_ID_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(FINANCIAL_CREDENTIAL_ID_DOMAIN);
        preimage.extend_from_slice(&canonical);
        Ok(sha256_hex(&preimage))
    }

    fn validate_contract_shape(&self) -> Result<(u64, u64), CredentialError> {
        let expected_family =
            FinancialCredentialFamilyV1::from_schema(&self.schema).ok_or_else(|| {
                CredentialError::UnsupportedFinancialCredentialSchema(self.schema.clone())
            })?;
        if expected_family != self.family || self.credential_subject.family() != self.family {
            return Err(CredentialError::FinancialCredentialSchemaFamilyMismatch {
                schema: self.schema.clone(),
                family: self.family.label().to_string(),
            });
        }
        if self.family == FinancialCredentialFamilyV1::SettlementReliability {
            return Err(CredentialError::FinancialReliabilityProofSubstrateUnavailable);
        }
        if self.context
            != [
                VC_CONTEXT_V1.to_string(),
                CHIO_CREDENTIAL_CONTEXT_V1.to_string(),
            ]
            || self.credential_type
                != [
                    VC_TYPE.to_string(),
                    self.family.credential_type().to_string(),
                ]
        {
            return invalid_financial("financial credential VC type binding is invalid");
        }
        validate_text("issuer", &self.issuer)?;
        let issuer = DidChio::from_str(&self.issuer)?;
        if self.issuer_key_epoch == 0 || self.issuer_key_epoch > I_JSON_MAX_SAFE_INTEGER {
            return invalid_financial("issuer key epoch is invalid");
        }
        validate_financial_subject(&self.credential_subject)?;
        let issued_at = unix_from_rfc3339(&self.issuance_date)?;
        let expires_at = unix_from_rfc3339(&self.expiration_date)?;
        validate_time("issuanceDate", issued_at)?;
        validate_time("expirationDate", expires_at)?;
        if issued_at >= expires_at {
            return Err(CredentialError::InvalidCredentialValidityWindow);
        }
        validate_evidence_classes(self)?;
        validate_digest("credentialId", &self.credential_id)?;
        if self.recompute_credential_id()? != self.credential_id {
            return invalid_financial("financial credential ID does not match its body");
        }
        if self.proof.proof_type != PROOF_TYPE {
            return Err(CredentialError::InvalidProofType);
        }
        if self.proof.proof_purpose != PROOF_PURPOSE {
            return Err(CredentialError::InvalidProofPurpose);
        }
        if self.proof.verification_method != issuer.verification_method_id() {
            return Err(CredentialError::IssuerVerificationMethodMismatch);
        }
        if self.proof.created != self.issuance_date {
            return invalid_financial("financial credential proof time does not match issuance");
        }
        Ok((issued_at, expires_at))
    }
}

/// Issue a financial credential from issuance input `chio-credit` has
/// already verified under the source's trust pins. `issuer` signs under the
/// `Subject` role; the credential names it by `did:chio` key id only.
pub fn issue_financial_credential(
    issuer_signer: &RoleSigner,
    issuer_key_epoch: u64,
    input: chio_credit::financial_credentials::VerifiedFinancialCredentialIssuanceV1,
    issued_at: u64,
    expires_at: u64,
) -> Result<FinancialCredentialEnvelope, CredentialError> {
    validate_time("issuedAt", issued_at)?;
    validate_time("expiresAt", expires_at)?;
    if issued_at >= expires_at {
        return Err(CredentialError::InvalidCredentialValidityWindow);
    }
    let (credential_subject, evidence, source_evidence_class, proof_issued_at, proof_expires_at) =
        input.into_validated_parts();
    if issued_at < proof_issued_at || issued_at >= proof_expires_at || expires_at > proof_expires_at
    {
        return Err(CredentialError::InvalidCredentialValidityWindow);
    }
    let family = credential_subject.family();
    let issuer_key = issuer_signer.public_key()?;
    let issuer = DidChio::for_public_key(&issuer_key);
    let mut envelope = FinancialCredentialEnvelope {
        schema: family.schema().to_string(),
        family,
        credential_id: String::new(),
        context: vec![
            VC_CONTEXT_V1.to_string(),
            CHIO_CREDENTIAL_CONTEXT_V1.to_string(),
        ],
        credential_type: vec![VC_TYPE.to_string(), family.credential_type().to_string()],
        issuer: issuer.to_string(),
        issuer_key_epoch,
        issuance_date: rfc3339_from_unix(issued_at)?,
        expiration_date: rfc3339_from_unix(expires_at)?,
        credential_subject,
        evidence,
        source_evidence_class,
        presentation_evidence_class:
            chio_core::capability::governance::ProvenanceEvidenceClass::Asserted,
        proof: CredentialProof {
            proof_type: PROOF_TYPE.to_string(),
            created: rfc3339_from_unix(issued_at)?,
            proof_purpose: PROOF_PURPOSE.to_string(),
            verification_method: issuer.verification_method_id(),
            // Replaced by the issuer signature below, before the envelope
            // leaves this function. The signing body excludes the proof.
            proof_value: Signature::from_bytes(&[0; chio_core::crypto::SIGNATURE_LEN])?,
        },
    };
    envelope.credential_id = envelope.recompute_credential_id()?;
    envelope.validate_contract_shape()?;
    let (outcome, _) = chio_core::crypto::sign_wrapped(
        issuer_signer,
        envelope.family().schema(),
        &envelope.signing_body(),
    )?;
    if outcome.public_key != issuer_key {
        return Err(chio_core::Error::SignerKeyMismatch.into());
    }
    envelope.proof.proof_value = outcome.signature;
    Ok(envelope)
}

/// Verify a financial credential: its shape, its validity at `now`, the
/// issuer signature under the key `keys` enrolls for the `Subject` role with
/// the issuer DID's key id, and its source evidence against the source keys
/// the verifier pins (`source`, and `member` for credit report sources).
pub fn inspect_financial_credential_signature(
    credential: &FinancialCredentialEnvelope,
    keys: &dyn RoleKeyResolver,
    source: &PublicKey,
    member: Option<&PublicKey>,
    now: u64,
) -> Result<(), CredentialError> {
    let (issued_at, expires_at) = credential.validate_contract_shape()?;
    if now < issued_at {
        return Err(CredentialError::CredentialNotYetValid);
    }
    if now >= expires_at {
        return Err(CredentialError::CredentialExpired);
    }
    let issuer = DidChio::from_str(&credential.issuer)?;
    verify_for_role(
        keys,
        AuthorityRole::Subject,
        credential.family().schema(),
        issuer.key_id(),
        &credential.signing_body(),
        &credential.proof.proof_value,
    )
    .map_err(|error| signature_error(error, CredentialError::InvalidCredentialSignature))?;
    validate_financial_evidence(credential, issued_at, expires_at, keys, source, member)
}

pub fn decode_financial_credential(
    bytes: &[u8],
) -> Result<FinancialCredentialEnvelope, CredentialError> {
    let value: serde_json::Value = chio_core::canonical::UntrustedJsonText::from_wire(
        bytes,
        MAX_FINANCIAL_PRESENTATION_BYTES,
    )?
    .decode_signed()?;
    preflight_financial_credential_value(&value)?;
    // Deserialization checks the shape. Source evidence binds only under the
    // verifier's pins, in `inspect_financial_credential_signature`.
    serde_json::from_value(value).map_err(|error| invalid_financial_error(error.to_string()))
}

fn preflight_financial_credential_value(
    value: &serde_json::Value,
) -> Result<FinancialCredentialFamilyV1, CredentialError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_financial_error("financial credential must be an object"))?;
    let schema = object
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid_financial_error("financial credential schema is missing"))?;
    let expected_family = FinancialCredentialFamilyV1::from_schema(schema)
        .ok_or_else(|| CredentialError::UnsupportedFinancialCredentialSchema(schema.to_string()))?;
    let family = object
        .get("family")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid_financial_error("financial credential family is missing"))?;
    if family != expected_family.label() {
        return Err(CredentialError::FinancialCredentialSchemaFamilyMismatch {
            schema: schema.to_string(),
            family: family.to_string(),
        });
    }
    if expected_family == FinancialCredentialFamilyV1::SettlementReliability {
        return Err(CredentialError::FinancialReliabilityProofSubstrateUnavailable);
    }
    Ok(expected_family)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(
    tag = "kind",
    content = "credential",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FinancialPassportCredential {
    Reputation(Box<ReputationCredential>),
    Financial(Box<FinancialCredentialEnvelope>),
}

#[path = "financial/validation.rs"]
mod financial_validation;

use financial_validation::{
    invalid_financial, invalid_financial_error, validate_digest, validate_evidence_classes,
    validate_financial_evidence, validate_financial_subject, validate_text, validate_time,
};

#[cfg(test)]
#[path = "financial/tests.rs"]
mod financial_tests;
