//! Production finding-recovery verifier backed by durable SQLite quota and
//! lineage state.

use super::finding_purchase_verifier::{
    corroborate_key, enrolled_key, trusted_now, OriginalCaller,
};
use base64::Engine as _;
use chio_core_types::canonical::canonical_json_bytes_zeroizing;
use chio_core_types::capability::scope::{Constraint, FindingRecoveryMarkerV1, Operation};
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_kernel::finding_denial::{FindingDenial, FindingDenialCode};
use chio_kernel::finding_purchase::{
    FindingCallerBinding, PurchaseSubjectUse, FINDING_PURCHASE_CONTEXT_KEY,
};
use chio_kernel::finding_recovery::{
    FindingRecoveryAuthority, FindingRecoveryContextView, FindingRecoveryVerifier,
    VerifiedFindingRecovery, FINDING_RECOVERY_CONTEXT_ARGUMENT,
};
use chio_open_market::recovery::{
    mint_verified_finding_recovery_grant, verify_finding_recovery_context, RecoveryMintError,
    RecoveryVerificationAuthorities, RecoveryVerificationError, RecoveryVerificationInputs,
    RecoveryVerificationOutcome,
};
use chio_security_types::clock::Clock;
use chio_store_sqlite::{
    FindingRecoveryIssuanceInput, FindingRecoveryReceiptLineageInput, FindingRecoveryStoreError,
    SqliteFindingRecoveryStore,
};
use std::sync::Arc;

/// Classify a pure recovery-verification rejection into the seam's closed
/// denial vocabulary while retaining the local native cause.
fn recovery_denial(error: RecoveryVerificationError) -> FindingDenial {
    use RecoveryVerificationError as E;
    let code = match &error {
        E::Carrier
        | E::CarrierInput(_)
        | E::CarrierEncoding(_)
        | E::Member(_)
        | E::MemberInput { .. } => FindingDenialCode::CarrierInvalid,
        E::UnresolvedIssuer | E::DeliveryEvidenceUnavailable => FindingDenialCode::Unavailable,
        E::PurchaseContext(error) => super::finding_purchase_verifier::purchase_denial_code(error),
        E::CapabilitySignature
        | E::PurchaseRecord
        | E::DeliveryReceiptSignature
        | E::RecoveryIssuer => FindingDenialCode::AuthorityInvalid,
        E::CapabilityBinding
        | E::CapabilityProfile
        | E::PurchaseRecordBinding
        | E::DeliveryReceiptBinding
        | E::RecoveryIdentity
        | E::SubjectMismatch => FindingDenialCode::BindingMismatch,
    };
    FindingDenial::with_source(code, "recovery context verification failed", error)
}

/// Preserve the native local error without exposing store diagnostics.
fn recovery_store_denial(error: FindingRecoveryStoreError) -> FindingDenial {
    use FindingRecoveryStoreError as E;
    let code = match &error {
        E::QuotaExhausted => FindingDenialCode::QuotaExhausted,
        E::Fenced => FindingDenialCode::AuthorityInvalid,
        E::Conflict(_) => FindingDenialCode::BindingMismatch,
        E::NotFound | E::Unavailable(_) | E::Invariant(_) | E::OutcomeUnknown(_) => {
            FindingDenialCode::Unavailable
        }
    };
    FindingDenial::with_source(code, "recovery quota or lineage operation failed", error)
}

/// Retained, authenticated facts of the original successful delivery. The
/// context is compared with the signed historical evidence and re-verified
/// under the retained issuer and Receipt pins before any new effect.
pub(super) struct OriginalDelivery<'a> {
    pub purchase: OriginalCaller<'a>,
    pub marker: &'a FindingRecoveryMarkerV1,
    pub recovery: &'a VerifiedFindingRecovery,
    pub context_b64: &'a str,
}

/// Current redelivery authority has its own request and durable operation.
pub(super) struct RecoveryRedemption<'a> {
    pub caller: OriginalCaller<'a>,
    pub usage: PurchaseSubjectUse,
}

/// A fresh re-mint may have a new token id and validity window. The
/// delivery marker fixes the shared ceiling across all re-mints.
pub(super) struct RecoveryIssuance<'a> {
    pub token_id: &'a str,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// The operator must install one authenticated selection per operation.
/// The original and redemption are immutable. Missing, ambiguous or
/// unsupported evidence must return a denial. SQLite is never a key source.
pub(super) trait TrustedRecoveryAuthority: Send + Sync {
    fn delivery(&self) -> Result<OriginalDelivery<'_>, FindingDenial>;
    fn redemption(
        &self,
        usage: PurchaseSubjectUse,
    ) -> Result<RecoveryRedemption<'_>, FindingDenial>;
    fn issuance(&self) -> Result<RecoveryIssuance<'_>, FindingDenial>;
    /// The verified terminal receipt identity and its signed timestamp for
    /// this exact redelivery operation. Reject unsigned or unknown lineage.
    fn recovery_receipt(&self) -> Result<(&str, u64), FindingDenial>;
    fn clock(&self) -> &dyn Clock;
}

fn check_marker(
    marker: &FindingRecoveryMarkerV1,
    recovery: &VerifiedFindingRecovery,
    admission_id: &str,
    buyer: &PublicKey,
) -> Result<(), FindingDenial> {
    if !(1..=8).contains(&marker.max_recoveries)
        || marker.original_capability_id != admission_id
        || marker.recovery_id != recovery.recovery_id
        || marker.finding_id != recovery.finding_id
        || marker.listing_id != recovery.listing_id
        || marker.original_capability_id != recovery.original_capability_id
        || marker.original_delivery_receipt_id != recovery.original_delivery_receipt_id
        || marker.purchase_key != recovery.purchase_key
        || recovery.original_subject_key_hex != buyer.to_text()
    {
        return Err(FindingDenial::binding_mismatch(
            "original delivery and recovery marker disagree",
        ));
    }
    Ok(())
}

fn check_redelivery_grant(
    capability: &CapabilityToken,
    marker: &FindingRecoveryMarkerV1,
    server_id: &str,
    tool_name: &str,
    payload_digest: &str,
) -> Result<(), FindingDenial> {
    let [grant] = capability.scope.grants.as_slice() else {
        return Err(FindingDenial::binding_mismatch(
            "recovery must authorize one grant",
        ));
    };
    if !capability.scope.resource_grants.is_empty()
        || !capability.scope.prompt_grants.is_empty()
        || !capability.delegation_chain.is_empty()
        || capability.aggregate_invocation_budget.is_some()
        || grant.server_id != server_id
        || grant.tool_name != tool_name
        || grant.operations.as_slice() != [Operation::Invoke]
        || grant.max_invocations != Some(marker.max_recoveries)
        || grant.max_cost_per_invocation.is_some()
        || grant.max_total_cost.is_some()
        || grant.dpop_required != Some(true)
        || grant.constraints.len() != 2
        || !grant
            .constraints
            .iter()
            .any(|c| matches!(c, Constraint::RequireFindingRecovery(m) if m.as_ref() == marker))
        || !grant
            .constraints
            .iter()
            .any(|c| matches!(c, Constraint::OutputDigestSha256(d) if d == payload_digest))
    {
        return Err(FindingDenial::binding_mismatch(
            "signed redelivery grant differs from the original terms",
        ));
    }
    Ok(())
}

fn project_recovery(
    verified: &RecoveryVerificationOutcome,
    buyer: &PublicKey,
) -> Result<VerifiedFindingRecovery, FindingDenial> {
    if verified.original_subject() != &buyer.id() {
        return Err(FindingDenial::authority_invalid(
            "recovery buyer does not match original Subject",
        ));
    }
    Ok(VerifiedFindingRecovery {
        recovery_id: verified.recovery_id().to_owned(),
        finding_id: verified.finding_id().to_owned(),
        listing_id: verified.listing_id().to_owned(),
        payload_sha256: verified.payload_sha256().to_owned(),
        expected_status_feed_id: verified.status_feed_id().to_owned(),
        original_capability_id: verified.original_capability_id().to_owned(),
        original_delivery_receipt_id: verified.original_delivery_receipt_id().to_owned(),
        purchase_key: verified.purchase_key().to_owned(),
        original_subject_key_hex: buyer.to_text(),
    })
}

pub struct MarketFindingRecoveryVerifier {
    authorities: RecoveryVerificationAuthorities,
    store: SqliteFindingRecoveryStore,
    original: Arc<dyn TrustedRecoveryAuthority>,
}

impl MarketFindingRecoveryVerifier {
    #[cfg(test)]
    #[must_use]
    pub(super) fn new(
        authorities: RecoveryVerificationAuthorities,
        store: SqliteFindingRecoveryStore,
        original: Arc<dyn TrustedRecoveryAuthority>,
    ) -> Self {
        Self {
            authorities,
            store,
            original,
        }
    }

    fn delivery(&self) -> Result<OriginalDelivery<'_>, FindingDenial> {
        let delivery = self.original.delivery()?;
        let authority = &self.authorities.purchase;
        delivery
            .purchase
            .verify(authority.keys.as_ref(), &authority.seller_capability.issuer)?;
        check_marker(
            delivery.marker,
            delivery.recovery,
            delivery.purchase.binding.admission.id(),
            delivery.purchase.buyer,
        )?;
        Ok(delivery)
    }

    fn redemption(
        &self,
        delivery: &OriginalDelivery<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<RecoveryRedemption<'_>, FindingDenial> {
        let redemption = self.original.redemption(usage)?;
        redemption.caller.verify(
            self.authorities.purchase.keys.as_ref(),
            &self.authorities.recovery_authority,
        )?;
        let current = &redemption.caller.binding;
        let paid = &delivery.purchase.binding;
        if redemption.usage != usage
            || current.tenant_id != paid.tenant_id
            || redemption.caller.buyer.as_bytes() != delivery.purchase.buyer.as_bytes()
            || current.request.server_id != paid.request.server_id
            || current.request.tool_name != paid.request.tool_name
            || current
                .request
                .arguments
                .get(FINDING_RECOVERY_CONTEXT_ARGUMENT)
                .and_then(serde_json::Value::as_str)
                != Some(delivery.context_b64)
        {
            return Err(FindingDenial::binding_mismatch(
                "redelivery does not match the original operation",
            ));
        }
        check_redelivery_grant(
            &current.request.capability,
            delivery.marker,
            &paid.request.server_id,
            &paid.request.tool_name,
            &delivery.recovery.payload_sha256,
        )?;
        Ok(redemption)
    }

    // Recheck under this installation even for opaque outcomes produced by
    // another verifier. A matching recovery id is insufficient across pins.
    fn evidence(
        &self,
        delivery: &OriginalDelivery<'_>,
        arguments: &serde_json::Value,
    ) -> Result<RecoveryVerificationOutcome, FindingDenial> {
        let original = &delivery.purchase.binding;
        let request = original.request;
        let outcome = verify_finding_recovery_context(
            &RecoveryVerificationInputs {
                marker: delivery.marker,
                context_b64: delivery.context_b64,
                original_admission: original.admission,
                recovery_subject: delivery.purchase.buyer.id(),
                recovery_issuer: self.authorities.recovery_authority,
                server_id: &request.server_id,
                tool_name: &request.tool_name,
                arguments,
                expected_output_digest: &delivery.recovery.payload_sha256,
            },
            &self.authorities,
        )
        .map_err(recovery_denial)?;
        let signed = canonical_json_bytes_zeroizing(&request.capability)
            .map_err(|_| FindingDenial::unavailable("original capability is unavailable"))?;
        let purchase_context = request
            .governed_intent
            .as_ref()
            .and_then(|intent| intent.context.as_ref())
            .and_then(|context| context.get(FINDING_PURCHASE_CONTEXT_KEY))
            .and_then(serde_json::Value::as_str);
        let paid = base64::engine::general_purpose::STANDARD
            .encode(outcome.context().purchase_context_json.as_bytes());
        if signed.as_slice() != outcome.context().original_capability_json.as_bytes()
            || purchase_context != Some(paid.as_str())
            || &project_recovery(&outcome, delivery.purchase.buyer)? != delivery.recovery
        {
            return Err(FindingDenial::binding_mismatch(
                "redelivery differs from the original evidence",
            ));
        }
        Ok(outcome)
    }

    fn durable_issuance(&self, delivery: &OriginalDelivery<'_>) -> Result<(), FindingDenial> {
        let expected = delivery.recovery;
        let stored = self
            .store
            .get_issuance(&expected.recovery_id)
            .map_err(recovery_store_denial)?
            .ok_or_else(|| FindingDenial::unavailable("original recovery issuance unavailable"))?;
        if stored.recovery_id != expected.recovery_id
            || stored.finding_id != expected.finding_id
            || stored.listing_id != expected.listing_id
            || stored.original_capability_id != expected.original_capability_id
            || stored.original_delivery_receipt_id != expected.original_delivery_receipt_id
            || stored.purchase_key != expected.purchase_key
            || stored.original_subject_key_hex != delivery.purchase.buyer.to_text()
            || stored.max_recoveries != delivery.marker.max_recoveries
        {
            return Err(FindingDenial::binding_mismatch(
                "stored recovery issuance differs from retained delivery",
            ));
        }
        Ok(())
    }

    fn persist_issuance(
        &self,
        verified: &RecoveryVerificationOutcome,
        max_recoveries: u32,
        issued_at: u64,
        grant: &RecoveryIssuance<'_>,
    ) -> Result<RecoveryVerificationOutcome, FindingDenial> {
        let delivery = self.delivery()?;
        let request = delivery.purchase.binding.request;
        if grant.token_id.trim().is_empty()
            || grant.issued_at != issued_at
            || delivery.marker.max_recoveries != max_recoveries
            || verified.server_id() != request.server_id
            || verified.tool_name() != request.tool_name
            || &project_recovery(verified, delivery.purchase.buyer)? != delivery.recovery
        {
            return Err(FindingDenial::binding_mismatch(
                "recovery issuance terms differ from the authenticated grant",
            ));
        }
        let checked = self.evidence(&delivery, &request.arguments)?;
        if checked.context() != verified.context() {
            return Err(FindingDenial::binding_mismatch(
                "recovery issuance context differs from the original",
            ));
        }
        if trusted_now(self.original.clock(), issued_at)? >= grant.expires_at {
            return Err(FindingDenial::stale_or_superseded(
                "recovery grant is no longer live",
            ));
        }
        self.store
            .issue(&FindingRecoveryIssuanceInput {
                recovery_id: checked.recovery_id(),
                finding_id: checked.finding_id(),
                listing_id: checked.listing_id(),
                original_capability_id: checked.original_capability_id(),
                original_delivery_receipt_id: checked.original_delivery_receipt_id(),
                purchase_key: checked.purchase_key(),
                original_subject_key_hex: &delivery.purchase.buyer.to_text(),
                max_recoveries,
                issued_at,
            })
            .map_err(recovery_store_denial)?;
        Ok(checked)
    }

    /// Identical re-mints preserve the original durable retry ceiling.
    pub fn issue_verified(
        &self,
        verified: &RecoveryVerificationOutcome,
        max_recoveries: u32,
        issued_at: u64,
    ) -> Result<(), FindingDenial> {
        let grant = self.original.issuance()?;
        self.persist_issuance(verified, max_recoveries, issued_at, &grant)
            .map(|_| ())
    }

    /// Persist issuance before signing. Check the independently authorized
    /// signer and the requested grant before changing quota state.
    pub fn issue_and_mint(
        &self,
        verified: &RecoveryVerificationOutcome,
        issuer: &RoleSigner,
        token_id: String,
        max_recoveries: u32,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<chio_core::capability::token::CapabilityToken, FindingDenial> {
        let grant = self.original.issuance()?;
        if issuer.role() != AuthorityRole::Capability
            || grant.token_id != token_id
            || grant.expires_at != expires_at
        {
            return Err(FindingDenial::authority_invalid(
                "recovery mint is outside the authorized grant",
            ));
        }
        let key = issuer
            .public_key()
            .map_err(|_| FindingDenial::unavailable("recovery issuer unavailable"))?;
        corroborate_key(
            self.authorities.purchase.keys.as_ref(),
            AuthorityRole::Capability,
            &self.authorities.recovery_authority,
            &key,
        )?;
        let checked = self.persist_issuance(verified, max_recoveries, issued_at, &grant)?;
        mint_verified_finding_recovery_grant(
            &checked,
            issuer,
            token_id,
            max_recoveries,
            issued_at,
            expires_at,
        )
        .map_err(|error| {
            let code = match error {
                RecoveryMintError::WrongIssuer => FindingDenialCode::AuthorityInvalid,
                RecoveryMintError::Signing => FindingDenialCode::Unavailable,
                RecoveryMintError::RetryBudget | RecoveryMintError::WindowOutOfBounds => {
                    FindingDenialCode::BindingMismatch
                }
            };
            FindingDenial::with_source(code, "recovery grant signing failed", error)
        })
    }
}

impl FindingRecoveryVerifier for MarketFindingRecoveryVerifier {
    fn resolve_recovery(
        &self,
        binding: &FindingCallerBinding<'_>,
        marker: &FindingRecoveryMarkerV1,
        usage: PurchaseSubjectUse,
    ) -> Result<FindingRecoveryAuthority, FindingDenial> {
        let delivery = self.delivery()?;
        let redemption = self.redemption(&delivery, usage)?;
        redemption.caller.check_binding(binding, usage)?;
        if marker != delivery.marker {
            return Err(FindingDenial::binding_mismatch(
                "recovery marker differs from the original selection",
            ));
        }
        Ok(FindingRecoveryAuthority {
            buyer: delivery.purchase.buyer.clone(),
            original_admission: delivery.purchase.binding.admission.clone(),
        })
    }

    fn verify_recovery(
        &self,
        view: &FindingRecoveryContextView<'_>,
    ) -> Result<VerifiedFindingRecovery, FindingDenial> {
        let delivery = self.delivery()?;
        let original = &delivery.purchase.binding;
        if view.marker != delivery.marker
            || view.context_b64 != delivery.context_b64
            || view
                .arguments
                .get(FINDING_RECOVERY_CONTEXT_ARGUMENT)
                .and_then(serde_json::Value::as_str)
                != Some(view.context_b64)
            || view.server_id != original.request.server_id
            || view.tool_name != original.request.tool_name
            || view.expected_output_digest != delivery.recovery.payload_sha256
            || view.recovery_subject != delivery.purchase.buyer.id()
            || view.recovery_issuer != self.authorities.recovery_authority
            || view.recovery_capability.subject != view.recovery_subject
            || view.recovery_capability.issuer != view.recovery_issuer
            || !view
                .original_admission
                .same_verified_body(original.admission)
            || view.original_admission.evaluated_at() != original.admission.evaluated_at()
        {
            return Err(FindingDenial::binding_mismatch(
                "recovery inputs differ from the authenticated delivery",
            ));
        }
        check_redelivery_grant(
            view.recovery_capability,
            view.marker,
            view.server_id,
            view.tool_name,
            view.expected_output_digest,
        )?;
        let key = enrolled_key(
            self.authorities.purchase.keys.as_ref(),
            AuthorityRole::Capability,
            &self.authorities.recovery_authority,
        )?;
        if !matches!(view.recovery_capability.verify_signature(&key), Ok(true)) {
            return Err(FindingDenial::authority_invalid(
                "recovery capability signature rejected",
            ));
        }
        let verified = self.evidence(&delivery, view.arguments)?;
        project_recovery(&verified, delivery.purchase.buyer)
    }

    fn reserve_recovery_attempt(
        &self,
        verified: &VerifiedFindingRecovery,
        request_id: &str,
        max_recoveries: u32,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        let delivery = self.delivery()?;
        let redemption = self.redemption(&delivery, PurchaseSubjectUse::Fresh)?;
        let binding = &redemption.caller.binding;
        if verified != delivery.recovery
            || binding.request.request_id != request_id
            || delivery.marker.max_recoveries != max_recoveries
        {
            return Err(FindingDenial::binding_mismatch(
                "recovery attempt differs from the authorized request",
            ));
        }
        self.evidence(&delivery, &binding.request.arguments)?;
        self.durable_issuance(&delivery)?;
        let now = trusted_now(self.original.clock(), now_unix_secs)?;
        if now_unix_secs < binding.admission.issued_at() || now >= binding.admission.expires_at() {
            return Err(FindingDenial::stale_or_superseded(
                "recovery grant is outside its validity window",
            ));
        }
        self.store
            .reserve_attempt(&verified.recovery_id, request_id, max_recoveries, now)
            .map(|_| ())
            .map_err(recovery_store_denial)
    }

    fn record_recovery_receipt(
        &self,
        verified: &VerifiedFindingRecovery,
        recovery_receipt_id: &str,
        recorded_at: u64,
    ) -> Result<(), FindingDenial> {
        let delivery = self.delivery()?;
        let redemption = self.redemption(&delivery, PurchaseSubjectUse::Historical)?;
        if verified != delivery.recovery
            || self.original.recovery_receipt()? != (recovery_receipt_id, recorded_at)
            || recovery_receipt_id.trim().is_empty()
        {
            return Err(FindingDenial::binding_mismatch(
                "recovery receipt differs from the retained lineage",
            ));
        }
        self.evidence(&delivery, &redemption.caller.binding.request.arguments)?;
        self.durable_issuance(&delivery)?;
        trusted_now(self.original.clock(), recorded_at)?;
        self.store
            .record_receipt_lineage(&FindingRecoveryReceiptLineageInput {
                recovery_receipt_id,
                recovery_id: &verified.recovery_id,
                original_delivery_receipt_id: &verified.original_delivery_receipt_id,
                purchase_key: &verified.purchase_key,
                recorded_at,
            })
            .map(|_| ())
            .map_err(recovery_store_denial)
    }
}

#[cfg(test)]
mod economy_input_tests {
    use super::*;
    #[test]
    fn economy_native_input_cause_survives_kernel_denial() {
        let input = chio_core::canonical::UntrustedJsonText::new("private-marker");
        let source = match input.decode_signed::<serde_json::Value>() {
            Err(error) => error,
            Ok(_) => panic!("invalid fixture accepted"),
        };
        let denial = recovery_denial(RecoveryVerificationError::MemberInput {
            member: "test_member",
            source: source.into(),
        })
        .prefixed("admission");
        assert_eq!(denial.code(), FindingDenialCode::CarrierInvalid);
        let mut current = std::error::Error::source(&denial);
        let mut found = false;
        while let Some(source) = current {
            if let Some(input) = source.downcast_ref::<chio_core::canonical::UntrustedJsonError>() {
                assert_eq!(
                    input.code(),
                    "urn:chio:error:attest:signed-json-invalid-input"
                );
                found = true;
                break;
            }
            current = source.source();
        }
        assert!(found, "original input cause lost across denial adapter");
        assert!(!format!("{denial:?} {denial}").contains("private-marker"));
        let clone = denial.clone();
        assert_eq!(clone, denial);
        assert!(std::error::Error::source(&clone).is_some());
    }

    #[test]
    fn recovery_preserves_missing_evidence_and_nested_purchase_failures() {
        use chio_open_market::purchase_verification::PurchaseVerificationError as Purchase;
        use RecoveryVerificationError as E;
        for (error, expected) in [
            (E::UnresolvedIssuer, FindingDenialCode::Unavailable),
            (
                E::DeliveryEvidenceUnavailable,
                FindingDenialCode::Unavailable,
            ),
            (
                E::PurchaseContext(Box::new(Purchase::PurchaseEvidenceUnavailable)),
                FindingDenialCode::Unavailable,
            ),
            (
                E::PurchaseContext(Box::new(Purchase::SignerMismatch("private-marker"))),
                FindingDenialCode::AuthorityInvalid,
            ),
            (E::CapabilitySignature, FindingDenialCode::AuthorityInvalid),
            (E::CapabilityBinding, FindingDenialCode::BindingMismatch),
        ] {
            let denial = recovery_denial(error);
            assert_eq!(denial.code(), expected);
            assert!(std::error::Error::source(&denial).is_some_and(|cause| cause.is::<E>()));
            assert!(!format!("{denial:?} {denial}").contains("private-marker"));
        }
    }

    use chio_core_types::capability::{
        scope::{ChioScope, MonetaryAmount, ToolGrant},
        token::CapabilityTokenBody,
    };
    use chio_core_types::crypto::Keypair;
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn marker() -> FindingRecoveryMarkerV1 {
        FindingRecoveryMarkerV1 {
            recovery_id: "a".repeat(64),
            finding_id: "b".repeat(64),
            listing_id: "listing".into(),
            original_capability_id: "paid".into(),
            original_delivery_receipt_id: "receipt".into(),
            purchase_key: "c".repeat(64),
            max_recoveries: 3,
        }
    }

    #[test]
    fn recovery_retains_original_full_buyer_and_exact_paid_delivery() -> TestResult {
        let buyer = Keypair::generate().public_key();
        let marker = marker();
        let mut recovered = VerifiedFindingRecovery {
            recovery_id: marker.recovery_id.clone(),
            finding_id: marker.finding_id.clone(),
            listing_id: marker.listing_id.clone(),
            payload_sha256: "d".repeat(64),
            expected_status_feed_id: "feed".into(),
            original_capability_id: marker.original_capability_id.clone(),
            original_delivery_receipt_id: marker.original_delivery_receipt_id.clone(),
            purchase_key: marker.purchase_key.clone(),
            original_subject_key_hex: buyer.to_text(),
        };
        check_marker(&marker, &recovered, "paid", &buyer)?;
        assert!(check_marker(&marker, &recovered, "other", &buyer).is_err());
        assert!(check_marker(
            &marker,
            &recovered,
            "paid",
            &Keypair::generate().public_key()
        )
        .is_err());
        recovered.original_subject_key_hex = buyer.id().to_hex();
        assert!(check_marker(&marker, &recovered, "paid", &buyer).is_err());
        recovered.original_subject_key_hex = buyer.to_text();
        recovered.original_delivery_receipt_id = "other".into();
        assert!(check_marker(&marker, &recovered, "paid", &buyer).is_err());
        Ok(())
    }

    #[test]
    fn independently_signed_recovery_grant_refuses_changed_ceiling_or_charge() -> TestResult {
        let marker = marker();
        let digest = "d".repeat(64);
        let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(Keypair::generate()));
        let issuer = signer.public_key()?;
        let buyer = Keypair::generate().public_key();
        let sign = |ceiling, cost| {
            CapabilityToken::sign(
                CapabilityTokenBody {
                    id: "recovery".into(),
                    issuer: issuer.id(),
                    subject: buyer.id(),
                    scope: ChioScope {
                        grants: vec![ToolGrant {
                            server_id: "server".into(),
                            tool_name: "reveal".into(),
                            operations: vec![Operation::Invoke],
                            constraints: vec![
                                Constraint::OutputDigestSha256(digest.clone()),
                                Constraint::RequireFindingRecovery(Box::new(marker.clone())),
                            ],
                            max_invocations: Some(ceiling),
                            max_cost_per_invocation: cost,
                            max_total_cost: None,
                            dpop_required: Some(true),
                        }],
                        ..ChioScope::default()
                    },
                    issued_at: 30,
                    expires_at: 90,
                    delegation_chain: vec![],
                    aggregate_invocation_budget: None,
                },
                &signer,
            )
        };
        let valid = sign(3, None)?;
        assert!(valid.verify_signature(&issuer)?);
        check_redelivery_grant(&valid, &marker, "server", "reveal", &digest)?;
        assert!(check_redelivery_grant(&valid, &marker, "server", "other", &digest).is_err());
        for changed in [
            sign(4, None)?,
            sign(
                3,
                Some(MonetaryAmount {
                    currency: "USD".into(),
                    units: 1,
                }),
            )?,
        ] {
            assert!(changed.verify_signature(&issuer)?);
            assert!(
                matches!(check_redelivery_grant(&changed, &marker, "server", "reveal", &digest),
                Err(denial) if denial.code() == FindingDenialCode::BindingMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn quota_and_store_failures_keep_typed_causes_and_hide_local_details() {
        for (cause, code) in [
            (
                FindingRecoveryStoreError::NotFound,
                FindingDenialCode::Unavailable,
            ),
            (
                FindingRecoveryStoreError::QuotaExhausted,
                FindingDenialCode::QuotaExhausted,
            ),
            (
                FindingRecoveryStoreError::Conflict("private-marker".into()),
                FindingDenialCode::BindingMismatch,
            ),
            (
                FindingRecoveryStoreError::OutcomeUnknown("private-marker".into()),
                FindingDenialCode::Unavailable,
            ),
        ] {
            let denial = recovery_store_denial(cause);
            assert_eq!(denial.code(), code);
            assert!(std::error::Error::source(&denial)
                .is_some_and(|cause| cause.is::<FindingRecoveryStoreError>()));
            assert!(!format!("{denial:?} {denial}").contains("private-marker"));
        }
    }
}
