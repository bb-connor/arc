use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::CanonicalBytes;
use crate::capability::governance::ProvenanceEvidenceClass;
use crate::crypto::{
    canonical_json_bytes, ensure_schema_role, registered_wrapper_schema_role, sha256_hex,
    sign_wrapped_bytes, verify_wrapped, verify_wrapped_bytes, wrapped_verdict, AuthorityRole,
    KeyId, KeySet, PublicKey, RoleKeyResolver, RoleSigner, Signature, Signer,
};
use crate::error::{Error, Result};
use crate::schema_binding::ensure_schema_matches;
use crate::session::{
    OperationKind, OperationTerminalState, RequestId, SessionAnchorReference, SessionId,
};
use crate::signer_binding::{ensure_signer_matches_embedded_key, sign_wrapped_for_embedded_key};

/// Signing-wrapper schema id of a child-request receipt.
pub const CHIO_CHILD_REQUEST_RECEIPT_SCHEMA: &str = "chio.child-request-receipt.v1";

/// Signed audit record for a nested child request handled under a parent tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildRequestReceipt {
    pub id: String,
    pub timestamp: u64,
    pub session_id: SessionId,
    pub parent_request_id: RequestId,
    pub request_id: RequestId,
    pub operation_kind: OperationKind,
    pub terminal_state: OperationTerminalState,
    pub outcome_hash: String,
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub kernel_key: PublicKey,
    pub signature: Signature,
}

/// The body of a child-request receipt (everything except the signature).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildRequestReceiptBody {
    pub id: String,
    pub timestamp: u64,
    pub session_id: SessionId,
    pub parent_request_id: RequestId,
    pub request_id: RequestId,
    pub operation_kind: OperationKind,
    pub terminal_state: OperationTerminalState,
    pub outcome_hash: String,
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub kernel_key: PublicKey,
}

/// Hybrid logical clock carried by receipts for cross-kernel ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptHybridLogicalClock {
    pub wall_seconds: u64,
    pub logical: u64,
    pub kernel_id: String,
}

impl ReceiptHybridLogicalClock {
    #[must_use]
    pub fn advance_from_parent(
        local_now: u64,
        local_kernel_id: impl Into<String>,
        parent: &Self,
    ) -> Self {
        let wall_seconds = local_now.max(parent.wall_seconds);
        let logical = if wall_seconds == parent.wall_seconds {
            parent.logical.saturating_add(1)
        } else {
            0
        };
        Self {
            wall_seconds,
            logical,
            kernel_id: local_kernel_id.into(),
        }
    }
}

/// Minimal parent descriptor needed to check receipt DAG ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptDagParent {
    pub receipt_id: String,
    pub chain_id: String,
    pub dag_ordinal: u64,
}

/// Canonical sort and dedupe parent receipt IDs before signing.
#[must_use]
pub fn canonical_parent_receipt_ids(mut parent_receipt_ids: Vec<String>) -> Vec<String> {
    parent_receipt_ids.sort();
    parent_receipt_ids.dedup();
    parent_receipt_ids
}

/// Compute `parent_set_hash = H(canonical(sort(parent_receipt_ids)))`.
pub fn parent_set_hash(parent_receipt_ids: &[String]) -> Result<String> {
    let normalized = canonical_parent_receipt_ids(parent_receipt_ids.to_vec());
    parent_set_hash_for_normalized(&normalized)
}

fn parent_set_hash_for_normalized(parent_receipt_ids: &[String]) -> Result<String> {
    let canonical = canonical_json_bytes(&parent_receipt_ids)?;
    Ok(sha256_hex(&canonical))
}

impl ChildRequestReceipt {
    /// Sign a child-request receipt body.
    pub fn sign(body: ChildRequestReceiptBody, signer: &dyn Signer) -> Result<Self> {
        ensure_signer_matches_embedded_key(
            signer,
            &body.kernel_key,
            "child request receipt",
            "kernel_key",
        )?;
        let outcome = sign_wrapped_for_embedded_key(
            &body.kernel_key,
            signer,
            CHIO_CHILD_REQUEST_RECEIPT_SCHEMA,
            &CanonicalBytes::from_serializable(&body)?,
        )?;
        Ok(Self {
            id: body.id,
            timestamp: body.timestamp,
            session_id: body.session_id,
            parent_request_id: body.parent_request_id,
            request_id: body.request_id,
            operation_kind: body.operation_kind,
            terminal_state: body.terminal_state,
            outcome_hash: body.outcome_hash,
            policy_hash: body.policy_hash,
            metadata: body.metadata,
            kernel_key: body.kernel_key,
            signature: outcome.signature,
        })
    }

    #[must_use]
    pub fn body(&self) -> ChildRequestReceiptBody {
        ChildRequestReceiptBody {
            id: self.id.clone(),
            timestamp: self.timestamp,
            session_id: self.session_id.clone(),
            parent_request_id: self.parent_request_id.clone(),
            request_id: self.request_id.clone(),
            operation_kind: self.operation_kind,
            terminal_state: self.terminal_state.clone(),
            outcome_hash: self.outcome_hash.clone(),
            policy_hash: self.policy_hash.clone(),
            metadata: self.metadata.clone(),
            kernel_key: self.kernel_key.clone(),
        }
    }

    /// Verify the signature under `pinned`, a key the caller trusts. A carried
    /// signer key that differs from `pinned` is refused before the signature check.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        crate::crypto::ensure_pinned_signer(&self.kernel_key, pinned)?;
        self.verify_signature_against(pinned)
    }

    /// Verifies integrity under the embedded key; the caller must bind that key
    /// to a trusted source before acting on the result.
    pub fn verify_integrity_embedded_key(&self) -> Result<bool> {
        self.verify_signature(&self.kernel_key)
    }

    fn verify_signature_against(&self, key: &PublicKey) -> Result<bool> {
        wrapped_verdict(verify_wrapped(
            key,
            CHIO_CHILD_REQUEST_RECEIPT_SCHEMA,
            &self.body(),
            &self.signature,
        ))
    }
}

/// Versioned schema identifier for signed receipt-lineage statements.
pub const CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA: &str = "chio.receipt_lineage_statement.v1";

fn default_receipt_lineage_evidence_class() -> ProvenanceEvidenceClass {
    ProvenanceEvidenceClass::Verified
}

/// Relation type carried by a receipt-lineage statement.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptLineageRelationKind {
    LocalChild,
    Continued,
    /// A governed memory-write receipt depends on a verified Finding
    /// delivery receipt. The direction is child write -> parent delivery.
    FindingMemoryWriteToDelivery,
}

/// Signable receipt-lineage statement body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptLineageStatementBody {
    pub schema: String,
    pub id: String,
    pub parent_receipt_id: String,
    pub child_receipt_id: String,
    pub parent_request_id: RequestId,
    pub child_request_id: RequestId,
    pub parent_session_anchor: SessionAnchorReference,
    pub child_session_anchor: SessionAnchorReference,
    pub relation_kind: ReceiptLineageRelationKind,
    #[serde(default = "default_receipt_lineage_evidence_class")]
    pub evidence_class: ProvenanceEvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_token_id: Option<String>,
    pub issued_at: u64,
    pub kernel_key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptLineageEndpoints {
    pub parent_receipt_id: String,
    pub child_receipt_id: String,
    pub parent_request_id: RequestId,
    pub child_request_id: RequestId,
    pub parent_session_anchor: SessionAnchorReference,
    pub child_session_anchor: SessionAnchorReference,
}

impl ReceiptLineageEndpoints {
    #[must_use]
    pub fn new(
        parent_receipt_id: impl Into<String>,
        child_receipt_id: impl Into<String>,
        parent_request_id: RequestId,
        child_request_id: RequestId,
        parent_session_anchor: SessionAnchorReference,
        child_session_anchor: SessionAnchorReference,
    ) -> Self {
        Self {
            parent_receipt_id: parent_receipt_id.into(),
            child_receipt_id: child_receipt_id.into(),
            parent_request_id,
            child_request_id,
            parent_session_anchor,
            child_session_anchor,
        }
    }
}

impl ReceiptLineageStatementBody {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        endpoints: ReceiptLineageEndpoints,
        relation_kind: ReceiptLineageRelationKind,
        issued_at: u64,
        kernel_key: PublicKey,
    ) -> Self {
        Self {
            schema: CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA.to_string(),
            id: id.into(),
            parent_receipt_id: endpoints.parent_receipt_id,
            child_receipt_id: endpoints.child_receipt_id,
            parent_request_id: endpoints.parent_request_id,
            child_request_id: endpoints.child_request_id,
            parent_session_anchor: endpoints.parent_session_anchor,
            child_session_anchor: endpoints.child_session_anchor,
            relation_kind,
            evidence_class: default_receipt_lineage_evidence_class(),
            continuation_token_id: None,
            issued_at,
            kernel_key,
        }
    }

    #[must_use]
    pub fn with_evidence_class(mut self, evidence_class: ProvenanceEvidenceClass) -> Self {
        self.evidence_class = evidence_class;
        self
    }

    #[must_use]
    pub fn with_continuation_token_id(mut self, continuation_token_id: impl Into<String>) -> Self {
        self.continuation_token_id = Some(continuation_token_id.into());
        self
    }
}

/// Signed linkage statement connecting parent and child receipts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptLineageStatement {
    pub schema: String,
    pub id: String,
    pub parent_receipt_id: String,
    pub child_receipt_id: String,
    pub parent_request_id: RequestId,
    pub child_request_id: RequestId,
    pub parent_session_anchor: SessionAnchorReference,
    pub child_session_anchor: SessionAnchorReference,
    pub relation_kind: ReceiptLineageRelationKind,
    pub evidence_class: ProvenanceEvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation_token_id: Option<String>,
    pub issued_at: u64,
    pub kernel_key: PublicKey,
    pub signature: Signature,
}

impl ReceiptLineageStatement {
    pub fn sign(body: ReceiptLineageStatementBody, signer: &dyn Signer) -> Result<Self> {
        ensure_schema_matches(
            &body.schema,
            CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
            "receipt lineage statement",
        )?;
        ensure_signer_matches_embedded_key(
            signer,
            &body.kernel_key,
            "receipt lineage statement",
            "kernel_key",
        )?;
        let signature = sign_wrapped_for_embedded_key(
            &body.kernel_key,
            signer,
            CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
            &CanonicalBytes::from_serializable(&body)?,
        )?
        .signature;
        Ok(Self {
            schema: body.schema,
            id: body.id,
            parent_receipt_id: body.parent_receipt_id,
            child_receipt_id: body.child_receipt_id,
            parent_request_id: body.parent_request_id,
            child_request_id: body.child_request_id,
            parent_session_anchor: body.parent_session_anchor,
            child_session_anchor: body.child_session_anchor,
            relation_kind: body.relation_kind,
            evidence_class: body.evidence_class,
            continuation_token_id: body.continuation_token_id,
            issued_at: body.issued_at,
            kernel_key: body.kernel_key,
            signature,
        })
    }

    #[must_use]
    pub fn body(&self) -> ReceiptLineageStatementBody {
        ReceiptLineageStatementBody {
            schema: self.schema.clone(),
            id: self.id.clone(),
            parent_receipt_id: self.parent_receipt_id.clone(),
            child_receipt_id: self.child_receipt_id.clone(),
            parent_request_id: self.parent_request_id.clone(),
            child_request_id: self.child_request_id.clone(),
            parent_session_anchor: self.parent_session_anchor.clone(),
            child_session_anchor: self.child_session_anchor.clone(),
            relation_kind: self.relation_kind,
            evidence_class: self.evidence_class,
            continuation_token_id: self.continuation_token_id.clone(),
            issued_at: self.issued_at,
            kernel_key: self.kernel_key.clone(),
        }
    }

    /// Verify the signature under `pinned`, a key the caller trusts. A carried
    /// signer key that differs from `pinned` is refused before the signature check.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        crate::crypto::ensure_pinned_signer(&self.kernel_key, pinned)?;
        ensure_schema_matches(
            &self.schema,
            CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
            "receipt lineage statement",
        )?;
        wrapped_verdict(verify_wrapped(
            pinned,
            CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA,
            &self.body(),
            &self.signature,
        ))
    }

    /// Verify under the key `keys` enrolls, for the role the schema table
    /// gives this statement's schema, under the statement's signer id. The
    /// key the statement carries never selects itself.
    ///
    /// Refuses, before any signature check: a schema id with no wrapper row
    /// with [`Error::UnregisteredSchemaId`]; a signer id `keys` does not
    /// resolve for that role with [`Error::UnresolvedSigner`]; a carried key
    /// other than the resolved one with [`Error::SignerKeyMismatch`]. Then a
    /// signature that does not verify with [`Error::SignatureRejected`].
    pub fn verify(&self, keys: &dyn RoleKeyResolver) -> Result<()> {
        let role = registered_role(CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA)?;
        let pinned = keys
            .resolve(role, &self.kernel_key.id())
            .ok_or(Error::UnresolvedSigner { role })?;
        if !self.verify_signature(&pinned)? {
            return Err(Error::SignatureRejected);
        }
        Ok(())
    }

    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.evidence_class == ProvenanceEvidenceClass::Verified
    }
}

/// A payload a [`SignedExportEnvelope`] signs, with its signing-wrapper
/// schema id. The id must have a row in the schema-to-role table: an export
/// is always verified under the key a resolver enrolls for that role.
pub trait SignedExportPayload: Serialize {
    /// Registered schema id the wrapper binds this payload to.
    const SCHEMA_ID: &'static str;
}

/// Domain separator of a [`SignedBodyRef`].
const SIGNED_BODY_REF_DOMAIN: &[u8] = b"chio.signed-body-ref.v1\0";

/// Length of a [`SignedBodyRef`] in lowercase hex.
const SIGNED_BODY_REF_HEX_LEN: usize = 64;

/// The identity of a signed statement: its schema id, its signer's key id
/// and its canonical body.
///
/// `SHA-256("chio.signed-body-ref.v1\0" || SHA-256(schema id) || signer key
/// id || SHA-256(canonical body))`, 64 lowercase hex characters on the wire.
/// It never covers signature bytes: two hedged signings of one body by one
/// key have one reference, and a signing of the same body by another key
/// has another.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignedBodyRef([u8; 32]);

impl SignedBodyRef {
    fn compute(schema_id: &str, signer: &KeyId, canonical_body: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SIGNED_BODY_REF_DOMAIN);
        hasher.update(Sha256::digest(schema_id.as_bytes()));
        hasher.update(signer.as_bytes());
        hasher.update(Sha256::digest(canonical_body));
        Self(hasher.finalize().into())
    }

    /// Reference of a registered export envelope from its raw parts, for a
    /// caller that holds the envelope as JSON and cannot name its body type.
    /// It equals [`SignedExportEnvelope::body_ref`] for the same schema id,
    /// signer and body. Like that method, it never covers signature bytes.
    ///
    /// Refuses a schema id with no wrapper row with
    /// [`Error::UnregisteredSchemaId`], and a body that does not
    /// canonicalize.
    pub fn from_export_parts<B: Serialize>(
        schema_id: &str,
        signer: &KeyId,
        body: &B,
    ) -> Result<Self> {
        registered_role(schema_id)?;
        let canonical = CanonicalBytes::from_serializable(body)?;
        Ok(Self::compute(schema_id, signer, canonical.as_bytes()))
    }

    /// The 32 reference bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse exactly 64 characters of `[0-9a-f]`. No `0x`, no upper case,
    /// no whitespace.
    pub fn from_hex(text: &str) -> Result<Self> {
        if text.len() != SIGNED_BODY_REF_HEX_LEN {
            return Err(Error::InvalidHex(alloc::format!(
                "signed body ref: expected {SIGNED_BODY_REF_HEX_LEN} lowercase hex characters, got {}",
                text.len()
            )));
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::InvalidHex(
                "signed body ref must be lowercase hex".to_string(),
            ));
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(text, &mut bytes)
            .map_err(|error| Error::InvalidHex(error.to_string()))?;
        Ok(Self(bytes))
    }

    /// 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl core::fmt::Debug for SignedBodyRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SignedBodyRef({})", self.to_hex())
    }
}

impl core::fmt::Display for SignedBodyRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for SignedBodyRef {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SignedBodyRef {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        crate::wire_text::deserialize(
            deserializer,
            "a 64-character lowercase hex signed body ref",
            Self::from_hex,
        )
    }
}

/// Signed envelope for stable export and report artifacts.
///
/// The envelope names its signer by key id only. The key is never taken
/// from the envelope: [`Self::verify`] resolves it for the role the schema
/// table gives `T::SCHEMA_ID`, and [`Self::verify_as`] takes it from side
/// keys under an id a verified body names.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedExportEnvelope<T> {
    /// Unsigned export payload.
    pub body: T,
    /// Id of the key that signed the export.
    pub signer: KeyId,
    /// Signature over the signing wrapper of the canonical `body` under
    /// `T::SCHEMA_ID`.
    pub signature: Signature,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for SignedExportEnvelope<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        use crate::canonical::JsonObject;

        // The registered export envelope and its body are both named records.
        // Forward their maps directly to retain duplicate-field detection.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<T> {
            body: JsonObject<T>,
            signer: KeyId,
            signature: Signature,
        }

        let JsonObject(wire) = JsonObject::<Wire<T>>::deserialize(deserializer)?;
        Ok(Self {
            body: wire.body.0,
            signer: wire.signer,
            signature: wire.signature,
        })
    }
}

impl<T> SignedExportEnvelope<T>
where
    T: SignedExportPayload + Clone,
{
    /// Sign an export payload. The role signer refuses a schema outside its
    /// role.
    pub fn sign(body: T, signer: &RoleSigner) -> Result<Self> {
        // Even an any-role custody schema cannot be used as an export.
        registered_role(T::SCHEMA_ID)?;
        let outcome = sign_wrapped_bytes(
            signer,
            T::SCHEMA_ID,
            &CanonicalBytes::from_serializable(&body)?,
        )?;
        Ok(Self {
            body,
            signer: outcome.public_key.id(),
            signature: outcome.signature,
        })
    }

    /// Verify under the key `keys` enrolls for the role the schema table
    /// gives `T::SCHEMA_ID`.
    ///
    /// Refuses, in order: a schema id with no wrapper row (the any-role ids
    /// included) with [`Error::UnregisteredSchemaId`]; a signer id the
    /// resolver does not know for that role, or knows only for another
    /// role, with [`Error::UnresolvedSigner`], before any signature check;
    /// then a signature that does not verify.
    pub fn verify(self, keys: &dyn RoleKeyResolver) -> Result<VerifiedExport<T>> {
        let role = registered_role(T::SCHEMA_ID)?;
        let key = keys
            .resolve(role, &self.signer)
            .ok_or(Error::UnresolvedSigner { role })?;
        self.verify_under(&key)
    }

    /// Verify under a party key named inside an already verified body
    /// (seller, buyer, payer). `expected` is the id that body names;
    /// `side_keys` are the untrusted keys that travel beside the envelope.
    ///
    /// Refuses a schema id with no wrapper row, an envelope signer other
    /// than `expected` with [`Error::SignerKeyMismatch`], and an `expected`
    /// id absent from `side_keys` with [`Error::UnresolvedSigner`], each
    /// before any signature check.
    pub fn verify_as(self, expected: &KeyId, side_keys: &KeySet) -> Result<VerifiedExport<T>> {
        let role = registered_role(T::SCHEMA_ID)?;
        if self.signer != *expected {
            return Err(Error::SignerKeyMismatch);
        }
        let key = side_keys
            .get(expected)
            .ok_or(Error::UnresolvedSigner { role })?;
        self.verify_under(key)
    }

    /// The reference of this envelope's statement. Signature bytes play no
    /// part in it.
    pub fn body_ref(&self) -> Result<SignedBodyRef> {
        let canonical = CanonicalBytes::from_serializable(&self.body)?;
        Ok(SignedBodyRef::compute(
            T::SCHEMA_ID,
            &self.signer,
            canonical.as_bytes(),
        ))
    }

    fn verify_under(self, key: &PublicKey) -> Result<VerifiedExport<T>> {
        if key.id() != self.signer {
            return Err(Error::SignerKeyMismatch);
        }
        let canonical = CanonicalBytes::from_serializable(&self.body)?;
        verify_wrapped_bytes(key, T::SCHEMA_ID, &canonical, &self.signature)?;
        let body_ref = SignedBodyRef::compute(T::SCHEMA_ID, &self.signer, canonical.as_bytes());
        Ok(VerifiedExport {
            body: self.body,
            signer: self.signer,
            body_ref,
        })
    }
}

/// The role an export schema is verified under: its wrapper row. An id with
/// no row, the two any-role key-custody ids included, is refused.
/// The role the schema table registers `schema_id` under.
fn registered_role(schema_id: &str) -> Result<AuthorityRole> {
    let role = registered_wrapper_schema_role(schema_id)
        .ok_or_else(|| Error::UnregisteredSchemaId(schema_id.to_string()))?;
    ensure_schema_role(schema_id, role)?;
    Ok(role)
}

/// An export whose signature verified under a resolved key.
///
/// Built only by [`SignedExportEnvelope::verify`] and
/// [`SignedExportEnvelope::verify_as`]: the fields are private, and there is
/// no `Deserialize` and no `Clone`.
///
/// ```compile_fail
/// use chio_core_types::receipt::lineage::VerifiedExport;
/// fn forge<T>(body: T, signer: chio_core_types::crypto::KeyId, body_ref: chio_core_types::receipt::lineage::SignedBodyRef) -> VerifiedExport<T> {
///     VerifiedExport { body, signer, body_ref }
/// }
/// ```
///
/// ```compile_fail
/// use chio_core_types::receipt::lineage::VerifiedExport;
/// fn decode(text: &str) -> serde_json::Result<VerifiedExport<serde_json::Value>> {
///     serde_json::from_str(text)
/// }
/// ```
///
/// ```compile_fail
/// use chio_core_types::receipt::lineage::VerifiedExport;
/// fn copy(verified: &VerifiedExport<serde_json::Value>) -> VerifiedExport<serde_json::Value> {
///     verified.clone()
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedExport<T> {
    body: T,
    signer: KeyId,
    body_ref: SignedBodyRef,
}

impl<T> VerifiedExport<T> {
    /// The verified payload.
    #[must_use]
    pub fn body(&self) -> &T {
        &self.body
    }

    /// The id of the key the signature verified under.
    #[must_use]
    pub fn signer(&self) -> &KeyId {
        &self.signer
    }

    /// The reference of the verified statement.
    #[must_use]
    pub fn body_ref(&self) -> SignedBodyRef {
        self.body_ref
    }

    /// The verified payload, consuming the verification.
    #[must_use]
    pub fn into_body(self) -> T {
        self.body
    }
}
