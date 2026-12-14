//! Delivery-recovery authorization for a paid-but-lost reveal.
//!
//! A one-shot purchase grant is consumed by its successful reveal, and a
//! signed receipt is evidence rather than invocation authority. A buyer
//! that crashed between the Allow and persisting the payload therefore
//! needs an explicit re-authorization: the seller's recovery service
//! verifies the checkpointed original Allow and the buyer's key binding,
//! then mints a no-charge grant to the original delivery-token subject,
//! bound to the original receipt, the original capability, and the
//! finding. The grant carries the same output-digest commitment, no
//! monetary ceilings, a mandatory proof-of-possession binding, a short
//! expiry, and a bounded retry count.
//!
//! The current delivery metadata contains envelope hashes. It cannot
//! establish the independent signed-body links required for recovery.
//! Until those links and purchase consent are available, no public path
//! produces a recovery authorization.

use base64::Engine as _;
use chio_core_types::canonical::{SharedUntrustedJsonError, UntrustedJsonError, UntrustedJsonText};
use chio_core_types::receipt::body::ChioReceipt;
use chio_core_types::receipt::decision::Decision;
use chio_core_types::receipt::metadata::{
    DeliveryResult, FindingDelivery, FindingMediaTypeCheck, FindingTransformProfile,
    FINDING_DELIVERY_METADATA_KEY,
};
use chio_finding::{
    derive_finding_recovery_id, parse_finding_recovery_context, verify_signed_purchase_record,
    FindingRecoveryContext, SignedFindingPurchaseRecord,
    FINDING_RECOVERY_CONTEXT_MAX_CANONICAL_BYTES,
};

use crate::authority::enrolled_key;
use crate::capability::{
    scope::{ChioScope, Constraint, FindingRecoveryMarkerV1, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use crate::crypto::{AuthorityRole, KeyId, RoleSigner, Signer};
use chio_kernel_core::VerifiedCapability;

/// Typed rejection from full recovery-carrier verification.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryVerificationError {
    #[error("recovery member {member} rejected: {source}")]
    MemberInput {
        member: &'static str,
        #[source]
        source: SharedUntrustedJsonError,
    },
    #[error("recovery context rejected")]
    CarrierInput(#[source] chio_finding::FindingError),
    #[error("recovery carrier is not valid base64 canonical JSON")]
    Carrier,
    #[error("recovery carrier encoding is invalid")]
    CarrierEncoding(#[source] base64::DecodeError),
    #[error("recovery carrier member {0} failed strict parsing")]
    Member(&'static str),
    #[error("original capability signature is invalid")]
    CapabilitySignature,
    #[error("no enrolled Capability key for the original purchase")]
    UnresolvedIssuer,
    #[error("v1 delivery metadata does not bind the signed purchase statements")]
    DeliveryEvidenceUnavailable,
    #[error("original capability is not the purchase authority named by the marker")]
    CapabilityBinding,
    #[error("original capability does not carry the exact purchase delivery profile")]
    CapabilityProfile,
    #[error("original purchase context was rejected")]
    PurchaseContext(#[source] Box<crate::purchase_verification::PurchaseVerificationError>),
    #[error("settled purchase record signature or body is invalid")]
    PurchaseRecord,
    #[error("settled purchase record does not bind the verified purchase")]
    PurchaseRecordBinding,
    #[error("original delivery receipt signature or authority is invalid")]
    DeliveryReceiptSignature,
    #[error("original delivery receipt is not the bound finding Allow")]
    DeliveryReceiptBinding,
    #[error("recovery id is not the deterministic identity of the original artifacts")]
    RecoveryIdentity,
    #[error("recovery capability subject is not the original buyer")]
    SubjectMismatch,
    #[error("recovery capability issuer is not the pinned recovery authority")]
    RecoveryIssuer,
}

/// Pinned authorities required for recovery verification.
#[derive(Clone)]
pub struct RecoveryVerificationAuthorities {
    pub purchase: crate::purchase_verification::PurchaseVerificationAuthorities,
    pub kernel_receipt_authority: KeyId,
    pub recovery_authority: KeyId,
}

/// Pure inputs supplied by the kernel recovery seam.
pub struct RecoveryVerificationInputs<'a> {
    pub marker: &'a FindingRecoveryMarkerV1,
    pub context_b64: &'a str,
    /// The caller supplies the full admission retained for the original
    /// purchase, independently of this recovery carrier.
    pub original_admission: &'a VerifiedCapability,
    /// Subject independently authenticated by the kernel for this request.
    pub recovery_subject: KeyId,
    pub recovery_issuer: KeyId,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub arguments: &'a serde_json::Value,
    pub expected_output_digest: &'a str,
}

/// Fully cross-bound recovery facts.
pub struct RecoveryVerificationOutcome {
    context: FindingRecoveryContext,
    recovery_id: String,
    finding_id: String,
    listing_id: String,
    payload_sha256: String,
    status_feed_id: String,
    original_capability_id: String,
    original_delivery_receipt_id: String,
    purchase_key: String,
    original_subject: KeyId,
    recovery_issuer: KeyId,
    server_id: String,
    tool_name: String,
}

impl RecoveryVerificationOutcome {
    #[must_use]
    pub fn context(&self) -> &FindingRecoveryContext {
        &self.context
    }

    #[must_use]
    pub fn recovery_id(&self) -> &str {
        &self.recovery_id
    }

    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    #[must_use]
    pub fn listing_id(&self) -> &str {
        &self.listing_id
    }

    #[must_use]
    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    #[must_use]
    pub fn status_feed_id(&self) -> &str {
        &self.status_feed_id
    }

    #[must_use]
    pub fn original_capability_id(&self) -> &str {
        &self.original_capability_id
    }

    #[must_use]
    pub fn original_delivery_receipt_id(&self) -> &str {
        &self.original_delivery_receipt_id
    }

    #[must_use]
    pub fn purchase_key(&self) -> &str {
        &self.purchase_key
    }

    #[must_use]
    pub fn original_subject(&self) -> &KeyId {
        &self.original_subject
    }

    #[must_use]
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }
}

fn strict_member<T: serde::de::DeserializeOwned + serde::Serialize>(
    text: &str,
    name: &'static str,
) -> Result<T, RecoveryVerificationError> {
    let decode = || -> Result<T, UntrustedJsonError> {
        let input = UntrustedJsonText::from_wire(
            text.as_bytes(),
            FINDING_RECOVERY_CONTEXT_MAX_CANONICAL_BYTES,
        )?;
        if input.canonicalize()?.as_slice() != text.as_bytes() {
            return Err(UntrustedJsonError::NonCanonical);
        }
        input.decode_canonical()
    };
    decode().map_err(|error| RecoveryVerificationError::MemberInput {
        member: name,
        source: error.into(),
    })
}

/// Verify the complete recovery carrier without clocks or mutable state.
pub fn verify_finding_recovery_context(
    inputs: &RecoveryVerificationInputs<'_>,
    authorities: &RecoveryVerificationAuthorities,
) -> Result<RecoveryVerificationOutcome, RecoveryVerificationError> {
    let keys = authorities.purchase.keys.as_ref();
    if inputs.recovery_issuer != authorities.recovery_authority
        || inputs.recovery_subject == inputs.recovery_issuer
        || enrolled_key(
            keys,
            AuthorityRole::Capability,
            &authorities.recovery_authority,
        )
        .is_err()
    {
        return Err(RecoveryVerificationError::RecoveryIssuer);
    }
    let max_encoded = FINDING_RECOVERY_CONTEXT_MAX_CANONICAL_BYTES
        .saturating_mul(4)
        .saturating_div(3)
        .saturating_add(4);
    if inputs.context_b64.is_empty() || inputs.context_b64.len() > max_encoded {
        return Err(RecoveryVerificationError::Carrier);
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(inputs.context_b64.as_bytes())
        .map_err(RecoveryVerificationError::CarrierEncoding)?;
    let context =
        parse_finding_recovery_context(&raw).map_err(RecoveryVerificationError::CarrierInput)?;
    let original_capability: CapabilityToken = strict_member(
        &context.original_capability_json,
        "original_capability_json",
    )?;
    verify_original_capability(&original_capability, inputs, authorities)?;
    let matching_grants: Vec<_> = original_capability
        .scope
        .grants
        .iter()
        .filter(|grant| {
            grant.server_id == inputs.server_id
                && grant.tool_name == inputs.tool_name
                && grant.constraints.iter().any(|constraint| {
                    matches!(constraint, Constraint::RequireFindingPurchase(marker)
                        if marker.finding_id == inputs.marker.finding_id
                            && marker.listing_id == inputs.marker.listing_id)
                })
                && grant.constraints.iter().any(|constraint| {
                    matches!(constraint, Constraint::OutputDigestSha256(digest)
                        if digest == inputs.expected_output_digest)
                })
        })
        .collect();
    if matching_grants.len() != 1 {
        return Err(RecoveryVerificationError::CapabilityProfile);
    }

    let purchase_record: SignedFindingPurchaseRecord = strict_member(
        &context.purchase_record_envelope_json,
        "purchase_record_envelope_json",
    )?;
    verify_signed_purchase_record(
        &purchase_record,
        &authorities.purchase.purchase_authority.key,
        keys,
    )
    .map_err(|_| RecoveryVerificationError::PurchaseRecord)?;
    let record = &purchase_record.body;
    if record.purchase_key != inputs.marker.purchase_key
        || record.finding_id != inputs.marker.finding_id
        || record.listing_id != inputs.marker.listing_id
        || record.buyer != original_capability.subject
        || record.realized_spend.units == 0
    {
        return Err(RecoveryVerificationError::PurchaseRecordBinding);
    }

    let receipt: ChioReceipt = strict_member(
        &context.original_delivery_receipt_json,
        "original_delivery_receipt_json",
    )?;
    let receipt_key = enrolled_key(
        keys,
        AuthorityRole::Receipt,
        &authorities.kernel_receipt_authority,
    )
    .map_err(|_| RecoveryVerificationError::DeliveryReceiptSignature)?;
    if receipt.signer != authorities.kernel_receipt_authority
        || !matches!(
            receipt.verify_signature_for_subject(&receipt_key, &inputs.recovery_subject),
            Ok(true)
        )
    {
        return Err(RecoveryVerificationError::DeliveryReceiptSignature);
    }
    let delivery: FindingDelivery = receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(FINDING_DELIVERY_METADATA_KEY))
        .cloned()
        .ok_or(RecoveryVerificationError::DeliveryReceiptBinding)
        .and_then(|value| {
            serde_json::from_value(value).map_err(|error| RecoveryVerificationError::MemberInput {
                member: "delivery_metadata",
                source: UntrustedJsonError::Decode(error).into(),
            })
        })?;
    delivery
        .validate()
        .map_err(|_| RecoveryVerificationError::DeliveryReceiptBinding)?;
    if !matches!(receipt.decision, Some(Decision::Allow))
        || !matches!(receipt.action.verify_hash(), Ok(true))
        || receipt
            .action
            .parameters
            .get("finding_id")
            .and_then(serde_json::Value::as_str)
            != Some(record.finding_id.as_str())
        || receipt.id != inputs.marker.original_delivery_receipt_id
        || receipt.id != record.delivery_receipt_id
        || receipt.capability_id != original_capability.id
        || receipt.tool_server != inputs.server_id
        || receipt.tool_name != inputs.tool_name
        || receipt.content_hash != inputs.expected_output_digest
        || delivery.finding_id != record.finding_id
        || delivery.listing_id != inputs.marker.listing_id
        || delivery.transform_profile != FindingTransformProfile::Identity
        || delivery.digest_check != DeliveryResult::Matched
        || delivery.media_type_check != FindingMediaTypeCheck::Matched
        || delivery.purchase_intent_id != record.purchase_intent_id
        || delivery.authoritative_payment_operation_id != record.authoritative_payment_operation_id
    {
        return Err(RecoveryVerificationError::DeliveryReceiptBinding);
    }
    let recovery_id =
        derive_finding_recovery_id(&original_capability.id, &record.purchase_key, &receipt.id);
    if recovery_id != context.recovery_id || recovery_id != inputs.marker.recovery_id {
        return Err(RecoveryVerificationError::RecoveryIdentity);
    }
    let purchase_context_b64 =
        base64::engine::general_purpose::STANDARD.encode(context.purchase_context_json.as_bytes());
    let purchase = crate::purchase_verification::verify_purchase_context_pure(
        &crate::purchase_verification::PurchaseVerificationInputs {
            marker_finding_id: &inputs.marker.finding_id,
            marker_listing_id: &inputs.marker.listing_id,
            expected_output_digest: inputs.expected_output_digest,
            context_b64: &purchase_context_b64,
            caller_subject: inputs.recovery_subject,
            capability: &original_capability,
            server_id: inputs.server_id,
            tool_name: inputs.tool_name,
            arguments: inputs.arguments,
        },
        &authorities.purchase,
    )
    .map_err(|error| RecoveryVerificationError::PurchaseContext(Box::new(error)))?;

    if record.purchase_intent_id != purchase.purchase_intent_id
        || record.authoritative_payment_operation_id != purchase.authoritative_payment_operation_id
        || record.accepted_bid_ref != purchase.accepted_bid_ref
        || record.venue_admission_ref != purchase.venue_admission_ref
        || record.seller_backing_ref != purchase.admission.body.backing_ref
        || record.accepted_price != purchase.accepted_price
        || record.payer != purchase.payer
    {
        return Err(RecoveryVerificationError::PurchaseRecordBinding);
    }
    // The delivery must bind the same signed statements as the record.
    // Two legacy envelope hashes cannot prove these signed-body links.
    Err(RecoveryVerificationError::DeliveryEvidenceUnavailable)
}

fn verify_original_capability(
    token: &CapabilityToken,
    inputs: &RecoveryVerificationInputs<'_>,
    authorities: &RecoveryVerificationAuthorities,
) -> Result<(), RecoveryVerificationError> {
    let keys = authorities.purchase.keys.as_ref();
    let expected = authorities.purchase.seller_capability.issuer;
    let admitted = inputs.original_admission;
    if token.id != inputs.marker.original_capability_id
        || token.issuer != expected
        || admitted.issuer() != expected
        || !admitted.matches_verified_token_body(token)
    {
        return Err(RecoveryVerificationError::CapabilityBinding);
    }
    let pin = enrolled_key(keys, AuthorityRole::Capability, &expected)
        .map_err(|_| RecoveryVerificationError::UnresolvedIssuer)?;
    if !matches!(
        token.verify_signature_at(&pin, admitted.evaluated_at()),
        Ok(true)
    ) {
        return Err(RecoveryVerificationError::CapabilitySignature);
    }
    if admitted.subject() != inputs.recovery_subject
        || token.subject != inputs.recovery_subject
        || enrolled_key(keys, AuthorityRole::Subject, &inputs.recovery_subject).is_err()
    {
        return Err(RecoveryVerificationError::SubjectMismatch);
    }
    Ok(())
}

/// Mint a first-class no-charge recovery capability from already-verified
/// facts. `token_id` may change across re-mints; the marker's deterministic
/// `recovery_id` and the durable issuer store preserve one shared quota.
pub fn mint_verified_finding_recovery_grant(
    verified: &RecoveryVerificationOutcome,
    issuer: &RoleSigner,
    token_id: String,
    max_recoveries: u32,
    issued_at: u64,
    expires_at: u64,
) -> Result<CapabilityToken, RecoveryMintError> {
    if max_recoveries == 0 || max_recoveries > 8 {
        return Err(RecoveryMintError::RetryBudget);
    }
    if expires_at <= issued_at {
        return Err(RecoveryMintError::WindowOutOfBounds);
    }
    if issuer.role() != AuthorityRole::Capability
        || issuer
            .public_key()
            .map_err(|_| RecoveryMintError::Signing)?
            .id()
            != verified.recovery_issuer
    {
        return Err(RecoveryMintError::WrongIssuer);
    }
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: token_id,
            issuer: verified.recovery_issuer,
            subject: verified.original_subject,
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: verified.server_id.clone(),
                    tool_name: verified.tool_name.clone(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![
                        Constraint::OutputDigestSha256(verified.payload_sha256.clone()),
                        Constraint::RequireFindingRecovery(Box::new(FindingRecoveryMarkerV1 {
                            recovery_id: verified.recovery_id.clone(),
                            finding_id: verified.finding_id.clone(),
                            listing_id: verified.listing_id.clone(),
                            original_capability_id: verified.original_capability_id.clone(),
                            original_delivery_receipt_id: verified
                                .original_delivery_receipt_id
                                .clone(),
                            purchase_key: verified.purchase_key.clone(),
                            max_recoveries,
                        })),
                    ],
                    max_invocations: Some(max_recoveries),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: Some(true),
                }],
                resource_grants: Vec::new(),
                prompt_grants: Vec::new(),
            },
            issued_at,
            expires_at,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        issuer,
    )
    .map_err(|_| RecoveryMintError::Signing)?;
    if token.issuer != verified.recovery_issuer {
        return Err(RecoveryMintError::WrongIssuer);
    }
    Ok(token)
}

/// Typed rejections from [`mint_verified_finding_recovery_grant`]. Every
/// variant refuses the recovery authorization.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryMintError {
    #[error("recovery retry budget must be between 1 and 8")]
    RetryBudget,
    #[error("recovery window must end after it begins")]
    WindowOutOfBounds,
    #[error("recovery grant signing failed")]
    Signing,
    #[error("recovery mint requires the originally authorized Capability signer")]
    WrongIssuer,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{attenuation::scope_hash, features::CapabilityNegotiation};
    use crate::crypto::DisjointRoleKeys;
    use crate::purchase_verification::test_support::{signer, Fixture, TestResult};
    use chio_kernel_core::{verify_capability_full, FixedClock, NoopBudgetRegistry};
    use std::sync::Arc;

    fn outcome(subject: KeyId, recovery_issuer: KeyId) -> RecoveryVerificationOutcome {
        RecoveryVerificationOutcome {
            context: FindingRecoveryContext {
                schema: chio_finding::FINDING_RECOVERY_CONTEXT_SCHEMA_V1.to_owned(),
                recovery_id: "a".repeat(64),
                original_capability_json: "{}".to_owned(),
                purchase_context_json: "{}".to_owned(),
                purchase_record_envelope_json: "{}".to_owned(),
                original_delivery_receipt_json: "{}".to_owned(),
            },
            recovery_id: "a".repeat(64),
            finding_id: "b".repeat(64),
            listing_id: "listing-1".to_owned(),
            payload_sha256: "c".repeat(64),
            status_feed_id: "status-feed/test".to_owned(),
            original_capability_id: "capability-original".to_owned(),
            original_delivery_receipt_id: "receipt-original".to_owned(),
            purchase_key: "d".repeat(64),
            original_subject: subject,
            recovery_issuer,
            server_id: "finding-server".to_owned(),
            tool_name: "read_finding".to_owned(),
        }
    }

    #[test]
    fn deterministic_remints_share_first_class_no_charge_authority() -> TestResult {
        let issuer = signer(AuthorityRole::Capability);
        let subject = signer(AuthorityRole::Subject).public_key()?.id();
        let verified = outcome(subject, issuer.public_key()?.id());
        let first = mint_verified_finding_recovery_grant(
            &verified,
            &issuer,
            "recovery-token-1".to_owned(),
            2,
            100,
            200,
        )?;
        let second = mint_verified_finding_recovery_grant(
            &verified,
            &issuer,
            "recovery-token-2".to_owned(),
            2,
            110,
            200,
        )?;
        assert_ne!(first.id, second.id);
        assert_eq!(first.subject, subject);
        for token in [&first, &second] {
            assert!(token.verify_signature(&issuer.public_key()?)?);
            let [grant] = token.scope.grants.as_slice() else {
                return Err("expected one recovery grant".into());
            };
            assert_eq!(grant.max_cost_per_invocation, None);
            assert_eq!(grant.max_total_cost, None);
            assert_eq!(grant.max_invocations, Some(2));
            assert!(grant
                .constraints
                .iter()
                .all(|constraint| !matches!(constraint, Constraint::RequireFindingPurchase(_))));
            let marker = grant.constraints.iter().find_map(|constraint| {
                if let Constraint::RequireFindingRecovery(marker) = constraint {
                    Some(marker.as_ref())
                } else {
                    None
                }
            });
            assert_eq!(
                marker.map(|marker| marker.recovery_id.as_str()),
                Some(verified.recovery_id())
            );
            assert_eq!(marker.map(|marker| marker.max_recoveries), Some(2));
        }
        for other in [
            signer(AuthorityRole::Subject),
            signer(AuthorityRole::Capability),
        ] {
            assert!(matches!(
                mint_verified_finding_recovery_grant(
                    &verified,
                    &other,
                    "wrong-authority".into(),
                    2,
                    110,
                    200
                ),
                Err(RecoveryMintError::WrongIssuer)
            ));
        }
        Ok(())
    }

    struct Original {
        admission: VerifiedCapability,
        token: CapabilityToken,
        authorities: RecoveryVerificationAuthorities,
        marker: FindingRecoveryMarkerV1,
        arguments: serde_json::Value,
        subject: KeyId,
    }

    impl Original {
        fn new() -> TestResult<Self> {
            let fixture = Fixture::new()?;
            let expected = fixture.authorities.seller_capability.issuer;
            let root_scope = scope_hash(&fixture.token_body.scope)?;
            let resolver = |issuer: &KeyId| (*issuer == expected).then(|| root_scope.clone());
            let token = fixture.ask.body.token_offer;
            let admission = verify_capability_full(
                &token,
                fixture.authorities.keys.as_ref(),
                &FixedClock::new(150),
                &CapabilityNegotiation::v1_default(),
                &resolver,
                &mut NoopBudgetRegistry,
            )
            .map_err(|error| format!("fixture admission: {error:?}"))?;
            let authorities = RecoveryVerificationAuthorities {
                purchase: fixture.authorities,
                kernel_receipt_authority: signer(AuthorityRole::Receipt).public_key()?.id(),
                recovery_authority: expected,
            };
            let marker = FindingRecoveryMarkerV1 {
                recovery_id: "a".repeat(64),
                finding_id: "b".repeat(64),
                listing_id: "listing-1".to_owned(),
                original_capability_id: "capability-original".to_owned(),
                original_delivery_receipt_id: "receipt-original".to_owned(),
                purchase_key: "c".repeat(64),
                max_recoveries: 2,
            };
            let arguments = serde_json::json!({"finding_id": marker.finding_id});
            Ok(Self {
                admission,
                token,
                authorities,
                marker,
                arguments,
                subject: fixture.token_body.subject,
            })
        }

        fn inputs(&self) -> RecoveryVerificationInputs<'_> {
            RecoveryVerificationInputs {
                marker: &self.marker,
                context_b64: "unused",
                original_admission: &self.admission,
                recovery_subject: self.subject,
                recovery_issuer: self.authorities.recovery_authority,
                server_id: "finding-server",
                tool_name: "read_finding",
                arguments: &self.arguments,
                expected_output_digest:
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            }
        }
    }

    #[test]
    fn buyer_self_minted_recovery_authority_is_rejected_before_carrier_use() -> TestResult {
        let original = Original::new()?;
        let mut inputs = original.inputs();
        inputs.recovery_issuer = original.subject;
        assert!(matches!(
            verify_finding_recovery_context(&inputs, &original.authorities),
            Err(RecoveryVerificationError::RecoveryIssuer)
        ));
        Ok(())
    }

    #[test]
    fn recovery_capability_from_an_unresolved_issuer_is_refused() -> TestResult {
        let original = Original::new()?;
        let inputs = original.inputs();
        verify_original_capability(&original.token, &inputs, &original.authorities)?;
        let mut missing = original.authorities.clone();
        let subject = enrolled_key(
            missing.purchase.keys.as_ref(),
            AuthorityRole::Subject,
            &original.subject,
        )?;
        missing.purchase.keys = Arc::new(DisjointRoleKeys::from_pins([(
            AuthorityRole::Subject,
            subject,
        )])?);
        assert_eq!(
            verify_original_capability(&original.token, &inputs, &missing),
            Err(RecoveryVerificationError::UnresolvedIssuer)
        );
        assert!(matches!(
            verify_finding_recovery_context(&inputs, &missing),
            Err(RecoveryVerificationError::RecoveryIssuer)
        ));
        Ok(())
    }

    #[test]
    fn original_admission_requires_both_the_body_and_a_valid_signature() -> TestResult {
        let original = Original::new()?;
        let inputs = original.inputs();
        verify_original_capability(&original.token, &inputs, &original.authorities)?;
        let mut other = original.token.clone();
        other.expires_at += 1;
        assert_eq!(
            verify_original_capability(&other, &inputs, &original.authorities),
            Err(RecoveryVerificationError::CapabilityBinding)
        );
        let mut bad_signature = original.token.clone();
        bad_signature.signature = Fixture::new()?.ask.body.token_offer.signature;
        assert_eq!(
            verify_original_capability(&bad_signature, &inputs, &original.authorities),
            Err(RecoveryVerificationError::CapabilitySignature)
        );
        Ok(())
    }
}

#[cfg(test)]
mod original_input_tests {
    use super::*;
    #[test]
    fn original_recovery_member_preserves_external_contract_and_cause() {
        let valid = strict_member::<serde_json::Value>(r#"{"counter":9007199254740991}"#, "test");
        assert!(valid.is_ok());
        for text in [
            r#"{"counter":18446744073709551615}"#,
            r#"{"nested":{"private-marker":1,"private-marker":2}}"#,
        ] {
            let error = match strict_member::<serde_json::Value>(text, "test") {
                Err(error) => error,
                Ok(_) => panic!("invalid external member accepted"),
            };
            assert!(std::error::Error::source(&error).is_some());
            assert!(!format!("{error:?} {error}").contains("private-marker"));
        }
    }
}
