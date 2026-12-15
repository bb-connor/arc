use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

mod wire;

use crate::canonical::CanonicalBytes;
use crate::crypto::{
    canonical_json_bytes, sha256_hex, verify_wrapped, wrapped_verdict, KeyId, PublicKey, Signature,
    Signer,
};
use crate::error::{Error, Result};
use crate::signer_binding::sign_wrapped_for_embedded_key;

use super::decision::{Decision, ToolCallAction};
use super::economics::{
    ChannelReceiptMetadataV1, FinancialBudgetAuthorityReceiptMetadata, FinancialReceiptMetadata,
};
use super::governance::GovernedTransactionReceiptMetadata;
use super::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use super::metadata::{
    ActorRef, DeliveryContract, GuardEvidence, ReceiptSemanticFields,
    BUDGET_AUTHORITY_METADATA_KEY, CHANNEL_METADATA_KEY, DELIVERY_CONTRACT_METADATA_KEY,
    FINANCIAL_METADATA_KEY, GOVERNED_TRANSACTION_METADATA_KEY,
};
use super::signing::{bind_receipt_signing_nonce, ChioReceiptSigningBody, ReceiptSigningHandle};

/// Current signed receipt schema.
pub const CHIO_RECEIPT_SCHEMA: &str = "chio.receipt.v1";

/// Wrapper schema of a finding-pool mutation receipt (CR-6). The body is a
/// receipt body; only the `FindingPool` role signs this id.
pub const CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA: &str =
    "chio.finding.pool-mutation-receipt.v1";

/// `tool_server` of a receipt the kernel itself issues.
pub const CHIO_KERNEL_TOOL_SERVER: &str = "chio-kernel";

/// `tool_name` of a finding-pool mutation receipt.
pub const FINDING_POOL_MUTATION_TOOL_NAME: &str = "finding_pool_mutation";

/// A Chio receipt. Signed proof that a tool call was evaluated by the Kernel.
#[derive(Debug, Clone, Serialize)]
pub struct ChioReceipt {
    /// Content-addressed receipt ID derived from the canonical receipt body.
    pub id: String,
    /// Unix timestamp (seconds) when the receipt was created.
    pub timestamp: u64,
    /// ID of the capability token that was exercised (or presented).
    pub capability_id: String,
    /// Tool server that handled the invocation.
    pub tool_server: String,
    /// Tool that was invoked (or attempted).
    pub tool_name: String,
    /// The action that was evaluated.
    pub action: ToolCallAction,
    /// The Kernel's decision. Present only for mediated decisions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    /// Signed receipt semantic kind.
    pub receipt_kind: ReceiptKind,
    /// Signed runtime boundary class.
    pub boundary_class: BoundaryClass,
    /// Signed observation outcome for trace and advisory records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_outcome: Option<ObservationOutcome>,
    /// Signed tool-origin classification.
    pub tool_origin: ToolOrigin,
    /// Signed redaction mode.
    pub redaction_mode: RedactionMode,
    /// Signed actor attribution chain.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actor_chain: Vec<ActorRef>,
    /// SHA-256 hash of the evaluated content for this receipt.
    pub content_hash: String,
    /// SHA-256 hash of the policy that was applied.
    pub policy_hash: String,
    /// Per-guard evidence collected during evaluation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<GuardEvidence>,
    /// Optional receipt metadata for stream/accounting details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Strength of kernel mediation that produced this receipt.
    pub trust_level: TrustLevel,
    /// Multi-tenant receipt isolation: tenant identifier for
    /// multi-tenant deployments. `None` in single-tenant mode; derived
    /// from the authenticated session's enterprise identity context and
    /// MUST NOT be taken from caller-provided request fields (caller
    /// choice would defeat the isolation intent).
    ///
    /// Serialized only when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Id of the signing key. Resolve independently under the Receipt role.
    pub signer: KeyId,
    /// Subject of the verified effective capability for this operation and tenant.
    /// Omit when no such binding exists. A missing subject precludes presentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<KeyId>,
    /// Signature over the signing wrapper of the canonical
    /// [`ChioReceiptSigningBody`] under `chio.receipt.v1`.
    pub signature: Signature,
}

/// The body of a receipt (everything except the signature), used for signing.
#[derive(Debug, Clone, Serialize)]
pub struct ChioReceiptBody {
    pub id: String,
    pub timestamp: u64,
    pub capability_id: String,
    pub tool_server: String,
    pub tool_name: String,
    pub action: ToolCallAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    pub receipt_kind: ReceiptKind,
    pub boundary_class: BoundaryClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_outcome: Option<ObservationOutcome>,
    pub tool_origin: ToolOrigin,
    pub redaction_mode: RedactionMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actor_chain: Vec<ActorRef>,
    pub content_hash: String,
    pub policy_hash: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<GuardEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub trust_level: TrustLevel,
    /// Tenant id on the canonical signing body. Omitted from canonical JSON
    /// when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Id of the signing key. Resolve independently under the Receipt role.
    pub signer: KeyId,
    /// Subject of the verified effective capability for this operation and tenant.
    /// Omit when no such binding exists. A missing subject precludes presentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<KeyId>,
}

/// The wrapper schema for a receipt with this `tool_server` and `tool_name`.
fn wrapper_schema_for(tool_server: &str, tool_name: &str) -> &'static str {
    if tool_server == CHIO_KERNEL_TOOL_SERVER && tool_name == FINDING_POOL_MUTATION_TOOL_NAME {
        CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA
    } else {
        CHIO_RECEIPT_SCHEMA
    }
}

impl ChioReceiptBody {
    /// The wrapper schema this body is signed under; see
    /// [`ChioReceipt::wrapper_schema`].
    #[must_use]
    pub fn wrapper_schema(&self) -> &'static str {
        wrapper_schema_for(&self.tool_server, &self.tool_name)
    }

    /// Derive v1 receipt semantics for this signing body.
    #[must_use]
    pub fn semantic_fields(&self) -> ReceiptSemanticFields {
        ReceiptSemanticFields {
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.clone(),
            trust_level: self.trust_level,
        }
    }

    /// Validate receipt semantics before signing.
    pub fn validate_signable_semantics(&self) -> Result<()> {
        let semantics = self.semantic_fields();
        semantics.validate_decision(self.decision.as_ref())?;
        let expected_trust = match semantics.receipt_kind {
            ReceiptKind::MediatedDecision => TrustLevel::Mediated,
            ReceiptKind::TraceObservation => TrustLevel::Verified,
            ReceiptKind::AdvisoryEvaluation => TrustLevel::Advisory,
        };
        if self.trust_level != expected_trust {
            return Err(Error::CanonicalJson(format!(
                "{} receipts require trust_level {}",
                semantics.receipt_kind.as_str(),
                expected_trust.as_str()
            )));
        }
        Ok(())
    }
}

/// Receipt fields that define the authoritative receipt id.
#[derive(Debug, Clone, Serialize)]
pub struct ChioReceiptIdInput {
    pub timestamp: u64,
    pub capability_id: String,
    pub tool_server: String,
    pub tool_name: String,
    pub action: ToolCallAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    pub receipt_kind: ReceiptKind,
    pub boundary_class: BoundaryClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_outcome: Option<ObservationOutcome>,
    pub tool_origin: ToolOrigin,
    pub redaction_mode: RedactionMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actor_chain: Vec<ActorRef>,
    pub content_hash: String,
    pub policy_hash: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<GuardEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub trust_level: TrustLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Id of the signing key. Resolve independently under the Receipt role.
    pub signer: KeyId,
    /// Subject of the verified effective capability for this operation and tenant.
    /// Omit when no such binding exists. A missing subject precludes presentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<KeyId>,
}

impl From<&ChioReceiptBody> for ChioReceiptIdInput {
    fn from(body: &ChioReceiptBody) -> Self {
        Self {
            timestamp: body.timestamp,
            capability_id: body.capability_id.clone(),
            tool_server: body.tool_server.clone(),
            tool_name: body.tool_name.clone(),
            action: body.action.clone(),
            decision: body.decision.clone(),
            receipt_kind: body.receipt_kind,
            boundary_class: body.boundary_class,
            observation_outcome: body.observation_outcome,
            tool_origin: body.tool_origin,
            redaction_mode: body.redaction_mode,
            actor_chain: body.actor_chain.clone(),
            content_hash: body.content_hash.clone(),
            policy_hash: body.policy_hash.clone(),
            evidence: body.evidence.clone(),
            metadata: body.metadata.clone(),
            trust_level: body.trust_level,
            tenant_id: body.tenant_id.clone(),
            signer: body.signer,
            subject: body.subject,
        }
    }
}

/// Compute the authoritative receipt id from canonical receipt body fields.
pub fn chio_receipt_id(body: &ChioReceiptBody) -> Result<String> {
    let input = ChioReceiptIdInput::from(body);
    let canonical = canonical_json_bytes(&input)?;
    Ok(sha256_hex(&canonical))
}

/// Validate, bind the caller nonce, and compute the authoritative receipt id.
pub fn prepare_receipt_body_for_signing(mut body: ChioReceiptBody) -> Result<ChioReceiptBody> {
    body.validate_signable_semantics()?;
    bind_receipt_signing_nonce(&mut body);
    body.id = chio_receipt_id(&body)?;
    Ok(body)
}

impl ChioReceipt {
    fn from_signed_body(body: ChioReceiptBody, signature: Signature) -> Self {
        Self {
            id: body.id,
            timestamp: body.timestamp,
            capability_id: body.capability_id,
            tool_server: body.tool_server,
            tool_name: body.tool_name,
            action: body.action,
            decision: body.decision,
            receipt_kind: body.receipt_kind,
            boundary_class: body.boundary_class,
            observation_outcome: body.observation_outcome,
            tool_origin: body.tool_origin,
            redaction_mode: body.redaction_mode,
            actor_chain: body.actor_chain,
            content_hash: body.content_hash,
            policy_hash: body.policy_hash,
            evidence: body.evidence,
            metadata: body.metadata,
            trust_level: body.trust_level,
            tenant_id: body.tenant_id,
            signer: body.signer,
            subject: body.subject,
            signature,
        }
    }

    /// Sign a receipt body.
    ///
    /// The caller supplies the verified capability subject before signing.
    /// Check the requested key id before the operation and verify the atomic
    /// result against that same key, including across signer rotation.
    ///
    /// The body is signed under [`ChioReceiptBody::wrapper_schema`], the same
    /// selection [`Self::wrapper_schema`] gives the verifier. A signer whose
    /// role does not own that schema refuses.
    pub fn sign(body: ChioReceiptBody, signer: &dyn Signer) -> Result<Self> {
        let schema = body.wrapper_schema();
        let selected = signer.public_key()?;
        if selected.id() != body.signer {
            return Err(Error::SignerKeyMismatch);
        }
        let body = prepare_receipt_body_for_signing(body)?;
        let signing_body = ChioReceiptSigningBody::from(&body);
        let canonical = CanonicalBytes::from_serializable(&signing_body)?;
        let outcome = sign_wrapped_for_embedded_key(&selected, signer, schema, &canonical)?;
        Ok(Self::from_signed_body(body, outcome.signature))
    }

    /// WYSIWYS receipt signing: recompute `content_hash` inside the trust
    /// boundary and refuse to sign if the body's claimed hash differs.
    ///
    /// The `handle` is a one-time [`ReceiptSigningHandle`] bound to a specific
    /// evaluated artifact's canonical content. The signer recomputes
    /// `content_hash` over that content and consumes the handle by value, so a
    /// signature produced here corresponds to *that* content -- not to an
    /// arbitrary caller-supplied `content_hash`. This closes the render-A /
    /// sign-B class of forgeries.
    ///
    /// # Errors
    ///
    /// Returns an error (fail-closed) when the body's `content_hash` does not
    /// equal the hash recomputed over the handle's content, when `body.signer`
    /// differs from the signing key id, or when canonical signing fails.
    pub fn sign_with_handle(
        body: ChioReceiptBody,
        signer: &dyn Signer,
        handle: ReceiptSigningHandle,
    ) -> Result<Self> {
        // Recompute-and-refuse FIRST, before any signing work, so a hash
        // mismatch can never produce a signature. `handle` is moved in and not
        // used afterwards, enforcing one-time consumption per signature.
        handle.ensure_body_matches(&body)?;
        Self::sign(body, signer)
    }

    /// The wrapper schema this receipt is signed under. A kernel-issued
    /// finding-pool mutation receipt uses
    /// [`CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA`]; every other receipt uses
    /// [`CHIO_RECEIPT_SCHEMA`]. The signing domain binds the schema, so a body
    /// relabelled to pick another schema does not verify.
    #[must_use]
    pub fn wrapper_schema(&self) -> &'static str {
        wrapper_schema_for(&self.tool_server, &self.tool_name)
    }

    /// Extract the body for re-verification.
    #[must_use]
    pub fn body(&self) -> ChioReceiptBody {
        ChioReceiptBody {
            id: self.id.clone(),
            timestamp: self.timestamp,
            capability_id: self.capability_id.clone(),
            tool_server: self.tool_server.clone(),
            tool_name: self.tool_name.clone(),
            action: self.action.clone(),
            decision: self.decision.clone(),
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.clone(),
            content_hash: self.content_hash.clone(),
            policy_hash: self.policy_hash.clone(),
            evidence: self.evidence.clone(),
            metadata: self.metadata.clone(),
            trust_level: self.trust_level,
            tenant_id: self.tenant_id.clone(),
            signer: self.signer,
            subject: self.subject,
        }
    }

    /// Verify under a key independently resolved for the Receipt role.
    /// Recompute the id from the stored body without binding another nonce.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        self.verify_signature_under(CHIO_RECEIPT_SCHEMA, pinned)
    }

    /// Verify under the wrapper schema this receipt was signed with:
    /// [`CHIO_RECEIPT_SCHEMA`] or [`CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA`].
    /// The caller resolves `pinned` for that schema's role. Any other schema
    /// refuses.
    ///
    /// An authentic receipt whose `action.parameter_hash` is not the hash of
    /// its parameters is refused with [`Error::ReceiptParameterHashMismatch`].
    pub fn verify_signature_under(&self, schema: &str, pinned: &PublicKey) -> Result<bool> {
        if schema != CHIO_RECEIPT_SCHEMA && schema != CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA {
            return Err(Error::RoleRefusedSchema {
                role: crate::registered_wrapper_schema_role(schema)
                    .unwrap_or(crate::crypto::AuthorityRole::Receipt),
            });
        }
        if self.signer != pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        let body = self.body();
        if body.validate_signable_semantics().is_err() {
            return Ok(false);
        }
        if chio_receipt_id(&body)? != self.id {
            return Ok(false);
        }
        let signing_body = ChioReceiptSigningBody::from(&body);
        let authentic = wrapped_verdict(verify_wrapped(
            pinned,
            schema,
            &signing_body,
            &self.signature,
        ))?;
        // The signature binds `parameter_hash`, not the parameters, so an
        // authentic receipt must also carry the parameters its hash names.
        if authentic && !self.action.verify_hash()? {
            return Err(Error::ReceiptParameterHashMismatch);
        }
        Ok(authentic)
    }

    /// Check the receipt signature and its binding to an independently
    /// expected subject. A subjectless record cannot satisfy this check.
    /// A presentation also requires the grant, tenant, holder proof, ordered
    /// receipt set and single-use challenge to be verified by the buyer.
    pub fn verify_signature_for_subject(
        &self,
        pinned: &PublicKey,
        expected_subject: &KeyId,
    ) -> Result<bool> {
        if self.subject.as_ref() != Some(expected_subject) {
            return Ok(false);
        }
        self.verify_signature(pinned)
    }

    /// Derive v1 receipt semantics for display, SIEM, and bridge gates.
    #[must_use]
    pub fn semantic_fields(&self) -> ReceiptSemanticFields {
        ReceiptSemanticFields {
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.clone(),
            trust_level: self.trust_level,
        }
    }

    /// Whether this receipt records an allow decision.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.semantic_fields().is_authorized(self.decision.as_ref())
    }

    /// Whether this receipt records a deny decision.
    #[must_use]
    pub fn is_denied(&self) -> bool {
        matches!(self.decision, Some(Decision::Deny { .. }))
    }

    /// Whether this receipt records a cancelled terminal outcome.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(self.decision, Some(Decision::Cancelled { .. }))
    }

    /// Whether this receipt records an incomplete terminal outcome.
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        matches!(self.decision, Some(Decision::Incomplete { .. }))
    }

    fn typed_metadata<T>(&self, key: &str) -> Option<T>
    where
        T: for<'de> Deserialize<'de>,
    {
        self.metadata
            .as_ref()
            .and_then(|metadata| metadata.get(key))
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
    }

    /// Extract typed financial receipt metadata when present.
    #[must_use]
    pub fn financial_metadata(&self) -> Option<FinancialReceiptMetadata> {
        self.typed_metadata(FINANCIAL_METADATA_KEY)
    }

    #[must_use]
    pub fn governed_transaction_metadata(&self) -> Option<GovernedTransactionReceiptMetadata> {
        self.typed_metadata(GOVERNED_TRANSACTION_METADATA_KEY)
    }

    #[must_use]
    pub fn channel_metadata(&self) -> Option<ChannelReceiptMetadataV1> {
        self.typed_metadata(CHANNEL_METADATA_KEY)
    }

    /// Extract typed budget-authority lineage for monetary receipts when present.
    #[must_use]
    pub fn financial_budget_authority_metadata(
        &self,
    ) -> Option<FinancialBudgetAuthorityReceiptMetadata> {
        self.typed_metadata(BUDGET_AUTHORITY_METADATA_KEY)
    }

    /// Extract the typed delivery-contract evidence block when present.
    ///
    /// Present only on a receipt whose grant carried an output-digest
    /// constraint. The block is authenticated by the enclosing receipt
    /// signature; a reader that needs to trust the digests should also call
    /// [`DeliveryContract::validate`].
    #[must_use]
    pub fn delivery_contract(&self) -> Option<DeliveryContract> {
        self.typed_metadata(DELIVERY_CONTRACT_METADATA_KEY)
    }
}
