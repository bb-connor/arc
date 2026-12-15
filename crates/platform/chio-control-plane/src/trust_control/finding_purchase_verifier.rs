//! Kernel-facing purchase verifier over the market verification core.
//!
//! The kernel's injected seam splits verification into a deterministic
//! half and an admission-time half. This adapter delegates the
//! deterministic half to the pure market core and the admission-time
//! half to finding liveness plus an authoritative reservation reader, so
//! the kernel itself never grows a market dependency.

use std::sync::Arc;

use chio_core_types::canonical::canonical_json_bytes_zeroizing;
use chio_core_types::crypto::{sha256_hex, AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_kernel::finding_denial::{FindingDenial, FindingDenialCode};
use chio_kernel::finding_purchase::{
    FindingCallerBinding, FindingPoolFunding, FindingPurchaseContextView, FindingPurchaseVerifier,
    PurchaseSubjectUse, VerifiedFindingPurchase, FINDING_PURCHASE_CONTEXT_KEY,
};
use chio_open_market::purchase_verification::{
    verify_purchase_context_pure, PurchaseVerificationAuthorities, PurchaseVerificationError,
    PurchaseVerificationInputs, PurchaseVerificationOutcome,
};
use chio_security_types::clock::Clock;

#[path = "finding_purchase_verifier/standing.rs"]
mod standing;

pub(super) use self::standing::{
    authorize_purchase_capture, PurchaseAuthority, PurchaseAuthorityPins,
    PurchaseAuthorityStatus, RetainedPurchaseOriginal, StorePurchaseAuthority,
};

/// Classify a pure-verification rejection into the seam's closed denial
/// vocabulary while retaining the local native cause.
pub(super) fn purchase_denial_code(error: &PurchaseVerificationError) -> FindingDenialCode {
    use chio_finding::FindingError;
    use PurchaseVerificationError as E;
    match error {
        E::Carrier(_) | E::Member(_) | E::MemberInput { .. } | E::MediaTypeMissing => {
            FindingDenialCode::CarrierInvalid
        }
        E::PurchaseEvidenceUnavailable
        | E::UnenrolledSigner(_)
        | E::Finding(FindingError::UnresolvedSigner(_))
        | E::Admission(FindingError::UnresolvedSigner(_))
        | E::SellerAuthorization(FindingError::UnresolvedSigner(_)) => {
            FindingDenialCode::Unavailable
        }
        E::Finding(_)
        | E::SignerMismatch(_)
        | E::PurchaseAuthorityMismatch
        | E::EnvelopeSignature(_)
        | E::Admission(_)
        | E::SellerAuthorization(_)
        | E::UnauthorizedIssuer
        | E::ReservationReceipt => FindingDenialCode::AuthorityInvalid,
        E::MarkerMismatch
        | E::PayloadDigestMismatch
        | E::AdmissionBindingMismatch(_)
        | E::SellerAuthorizationScope
        | E::HandshakeBinding(_)
        | E::TokenByteMismatch
        | E::ReservationBinding(_)
        | E::ArgumentMismatch => FindingDenialCode::BindingMismatch,
    }
}

fn purchase_denial(error: PurchaseVerificationError) -> FindingDenial {
    FindingDenial::with_source(
        purchase_denial_code(&error),
        "purchase context verification failed",
        error,
    )
}

/// The exact reservation facts the admission-time check requires the
/// authoritative store to confirm.
pub struct ReservationExpectation<'a> {
    pub reservation_id: &'a str,
    pub purchase_intent_id: &'a str,
    pub authoritative_payment_operation_id: &'a str,
    pub buyer: &'a KeyId,
    pub payer: &'a KeyId,
    pub finding_id: &'a str,
    pub listing_id: &'a str,
    pub bid_request_ref: &'a SignedBodyRef,
    pub accepted_bid_ref: &'a SignedBodyRef,
    pub venue_admission_ref: &'a SignedBodyRef,
    pub amount_units: u64,
    pub currency: &'a str,
}

/// Authoritative reservation state consulted only at admission time.
///
/// Implementations read the coordinator's durable store: the reservation
/// must exist under exactly the expected identities and amounts, be in
/// its slot-reserved state, and be unexpired at `now_unix_secs`. Every
/// error denies the reveal before dispatch.
pub trait PurchaseReservationReader: Send + Sync {
    fn verify_slot_reserved(
        &self,
        expectation: &ReservationExpectation<'_>,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;

    fn mark_capture_pending(
        &self,
        reservation_id: &str,
        authoritative_payment_operation_id: &str,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;
}

/// One independently authenticated request: the kernel's own caller binding
/// and the buyer the retained terms name. A capability, submitted context or
/// row cannot establish this selection.
pub(super) struct OriginalCaller<'a> {
    pub binding: FindingCallerBinding<'a>,
    pub buyer: &'a PublicKey,
}

pub(super) fn enrolled_key(
    keys: &dyn RoleKeyResolver,
    role: AuthorityRole,
    expected: &KeyId,
) -> Result<PublicKey, FindingDenial> {
    let key = keys.resolve(role, expected).ok_or_else(|| {
        FindingDenial::unavailable("original authority has no enrollment for the required role")
    })?;
    if key.id() != *expected {
        return Err(FindingDenial::authority_invalid(
            "original role enrollment returned another key",
        ));
    }
    Ok(key)
}

pub(super) fn corroborate_key(
    keys: &dyn RoleKeyResolver,
    role: AuthorityRole,
    expected: &KeyId,
    original: &PublicKey,
) -> Result<(), FindingDenial> {
    if original.id() != *expected
        || enrolled_key(keys, role, expected)?.as_bytes() != original.as_bytes()
    {
        return Err(FindingDenial::authority_invalid(
            "original authority key mismatch",
        ));
    }
    Ok(())
}

pub(super) fn trusted_now(clock: &dyn Clock, observed: u64) -> Result<u64, FindingDenial> {
    let now = clock
        .unix_millis()
        .map_err(|error| {
            FindingDenial::with_source(
                FindingDenialCode::Unavailable,
                "trusted finding clock unavailable",
                error,
            )
        })?
        .as_secs();
    if now < observed {
        return Err(FindingDenial::stale_or_superseded(
            "trusted finding clock precedes the supplied observation",
        ));
    }
    Ok(now)
}

impl OriginalCaller<'_> {
    /// The retained original must match the kernel's own binding for this
    /// operation. The binding is evidence only; this is the corroboration.
    pub(super) fn check_binding(
        &self,
        candidate: &FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<(), FindingDenial> {
        let expected = &self.binding;
        if expected.tenant_id != candidate.tenant_id
            || expected.durable_operation_id != candidate.durable_operation_id
            || !expected.admission.same_verified_body(candidate.admission)
            || (usage == PurchaseSubjectUse::Historical
                && expected.admission.evaluated_at() != candidate.admission.evaluated_at())
            || !candidate
                .admission
                .matches_verified_token_body(&candidate.request.capability)
        {
            return Err(FindingDenial::binding_mismatch(
                "original finding admission does not match this operation",
            ));
        }
        // Include per-attempt proofs. An attempt identity intentionally drops
        // some fields and cannot corroborate an authenticated request.
        let original = canonical_json_bytes_zeroizing(expected.request)
            .map_err(|_| FindingDenial::unavailable("original finding request unavailable"))?;
        let supplied = canonical_json_bytes_zeroizing(candidate.request)
            .map_err(|_| FindingDenial::carrier_invalid("invalid finding request"))?;
        if original.as_slice() != supplied.as_slice() {
            return Err(FindingDenial::binding_mismatch(
                "original finding request mismatch",
            ));
        }
        Ok(())
    }

    pub(super) fn verify(
        &self,
        keys: &dyn RoleKeyResolver,
        issuer: &KeyId,
    ) -> Result<(), FindingDenial> {
        let admission = self.binding.admission;
        let request = self.binding.request;
        if self.binding.durable_operation_id.trim().is_empty()
            || self
                .binding
                .tenant_id
                .is_some_and(|tenant| tenant.trim().is_empty())
            || request.request_id.trim().is_empty()
            || admission.id().trim().is_empty()
            || admission.issuer() != *issuer
            || admission.subject() == *issuer
            || !admission.matches_verified_token_body(&request.capability)
        {
            return Err(FindingDenial::binding_mismatch(
                "incomplete or mismatched original finding admission",
            ));
        }
        corroborate_key(
            keys,
            AuthorityRole::Subject,
            &admission.subject(),
            self.buyer,
        )?;
        let pin = enrolled_key(keys, AuthorityRole::Capability, issuer)?;
        if !matches!(
            request
                .capability
                .verify_signature_at(&pin, admission.evaluated_at()),
            Ok(true)
        ) {
            return Err(FindingDenial::authority_invalid(
                "original finding capability signature rejected",
            ));
        }
        Ok(())
    }
}

/// The host separately authenticates the debit principal and positive
/// funding mandate, even for a self-funded or non-pool purchase. These
/// terms and signed-body references belong to the exact same operation.
pub(super) struct OriginalPurchase<'a> {
    pub caller: OriginalCaller<'a>,
    pub usage: PurchaseSubjectUse,
    pub purchase: &'a VerifiedFindingPurchase,
    pub payer: &'a PublicKey,
    pub funding: &'a FindingPoolFunding,
    pub bid_request_ref: SignedBodyRef,
    pub accepted_bid_ref: SignedBodyRef,
    pub venue_admission_ref: SignedBodyRef,
}

/// Install per operation alongside the exact frozen role resolver. The
/// selection must be immutable and must refuse absent, ambiguous or
/// unauthorized evidence. Historical lookups never renew an admission.
pub(super) trait TrustedPurchaseAuthority: Send + Sync {
    /// Select the retained terms for exactly `caller.request`. The binding
    /// is the kernel's own; the authority never reconstructs it.
    fn original<'a>(
        &'a self,
        caller: FindingCallerBinding<'a>,
        usage: PurchaseSubjectUse,
    ) -> Result<OriginalPurchase<'a>, FindingDenial>;
    /// Grant only this capture fence under renewed authority. A historical
    /// match alone cannot authorize a new store mutation.
    fn authorize_capture(
        &self,
        original: &OriginalPurchase<'_>,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial>;
    fn clock(&self) -> &dyn Clock;
}

/// Production purchase verifier: pure market verification plus the
/// authoritative reservation gate.
pub struct MarketFindingPurchaseVerifier {
    authorities: PurchaseVerificationAuthorities,
    reservations: Arc<dyn PurchaseReservationReader>,
    original: Arc<dyn TrustedPurchaseAuthority>,
}

impl MarketFindingPurchaseVerifier {
    #[must_use]
    pub(super) fn new(
        authorities: PurchaseVerificationAuthorities,
        reservations: Arc<dyn PurchaseReservationReader>,
        original: Arc<dyn TrustedPurchaseAuthority>,
    ) -> Self {
        Self {
            authorities,
            reservations,
            original,
        }
    }

    fn inputs<'a>(view: &'a FindingPurchaseContextView<'_>) -> PurchaseVerificationInputs<'a> {
        PurchaseVerificationInputs {
            marker_finding_id: &view.marker.finding_id,
            marker_listing_id: &view.marker.listing_id,
            expected_output_digest: view.expected_output_digest,
            context_b64: view.context_b64,
            caller_subject: view.caller_subject,
            capability: view.capability,
            server_id: view.server_id,
            tool_name: view.tool_name,
            arguments: view.arguments,
        }
    }
}

impl OriginalPurchase<'_> {
    fn check_view(&self, view: &FindingPurchaseContextView<'_>) -> Result<(), FindingDenial> {
        let binding = &self.caller.binding;
        let request = binding.request;
        let context = request
            .governed_intent
            .as_ref()
            .and_then(|intent| intent.context.as_ref())
            .and_then(|context| context.get(FINDING_PURCHASE_CONTEXT_KEY))
            .and_then(serde_json::Value::as_str);
        if view.caller_subject != self.caller.buyer.id()
            || !binding
                .admission
                .matches_verified_token_body(view.capability)
            || canonical_json_bytes_zeroizing(view.capability)
                .map_err(|_| FindingDenial::carrier_invalid("invalid purchase capability"))?
                .as_slice()
                != canonical_json_bytes_zeroizing(&request.capability)
                    .map_err(|_| {
                        FindingDenial::unavailable("original purchase capability unavailable")
                    })?
                    .as_slice()
            || context != Some(view.context_b64)
            || view.server_id != request.server_id.as_str()
            || view.tool_name != request.tool_name
            || view.arguments != &request.arguments
            || view.expected_output_digest != self.purchase.payload_sha256
            || view.marker.finding_id != self.purchase.finding_id
            || view.marker.listing_id != self.purchase.listing_id
        {
            return Err(FindingDenial::binding_mismatch(
                "purchase view differs from the authenticated request",
            ));
        }
        Ok(())
    }

    fn check_purchase(&self, candidate: &VerifiedFindingPurchase) -> Result<(), FindingDenial> {
        // The status proof is the kernel's own attachment, checked by its
        // status verifier during dispatch. The host never rebuilds it: every
        // other field must equal the retained terms exactly, and the proof
        // must name the feed the signed finding names.
        let mut expected = self.purchase.clone();
        expected.status_proof.clone_from(&candidate.status_proof);
        if candidate != &expected
            || (self.usage == PurchaseSubjectUse::Historical && candidate.status_proof.is_none())
            || candidate
                .status_proof
                .as_ref()
                .is_some_and(|proof| proof.feed_id != candidate.expected_status_feed_id)
        {
            return Err(FindingDenial::binding_mismatch(
                "purchase differs from the original terms",
            ));
        }
        Ok(())
    }

    fn check_funding(&self, caller: &PublicKey) -> Result<FindingPoolFunding, FindingDenial> {
        let binding = &self.caller.binding;
        if binding.durable_operation_id.trim().is_empty()
            || self.caller.buyer.as_bytes() != caller.as_bytes()
        {
            return Err(FindingDenial::binding_mismatch(
                "funding differs from the original operation",
            ));
        }
        if let FindingPoolFunding::Pool {
            ledger_domain,
            ledger_store_binding_sha256,
            ..
        } = self.funding
        {
            if ledger_domain.trim().is_empty()
                || ledger_store_binding_sha256.len() != 64
                || !ledger_store_binding_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(FindingDenial::binding_mismatch(
                    "invalid original pool funding mandate",
                ));
            }
        }
        Ok(self.funding.clone())
    }

    fn project(
        &self,
        view: &FindingPurchaseContextView<'_>,
        outcome: &PurchaseVerificationOutcome,
    ) -> Result<VerifiedFindingPurchase, FindingDenial> {
        if outcome.payer != self.payer.id()
            || outcome.bid_request_ref != self.bid_request_ref
            || outcome.accepted_bid_ref != self.accepted_bid_ref
            || outcome.venue_admission_ref != self.venue_admission_ref
        {
            return Err(FindingDenial::binding_mismatch(
                "purchase debit or signed statement mismatch",
            ));
        }
        let verified = project_verified_purchase(
            &view.marker.listing_id,
            view.context_b64,
            self.payer,
            outcome,
        )?;
        self.check_purchase(&verified)?;
        Ok(verified)
    }
}

/// The host's pure purchase terms, before the kernel attaches its status
/// proof. Only after market authentication, hash the exact envelope bytes
/// from the same canonical carrier. SignedBodyRef identifies a logical
/// statement and cannot replace these physical evidence digests.
fn project_verified_purchase(
    listing_id: &str,
    context_b64: &str,
    payer: &PublicKey,
    outcome: &PurchaseVerificationOutcome,
) -> Result<VerifiedFindingPurchase, FindingDenial> {
    let context = chio_finding::decode_purchase_context_b64(context_b64)
        .map_err(|error| purchase_denial(PurchaseVerificationError::Carrier(error)))?;
    Ok(VerifiedFindingPurchase {
        finding_id: outcome.finding.finding_id.clone(),
        listing_id: listing_id.to_owned(),
        payload_sha256: outcome.finding.payload_sha256.clone(),
        payload_media_type: outcome.finding.payload_media_type.clone(),
        expected_status_feed_id: outcome.finding.status_feed_ref.clone(),
        accepted_price: outcome.accepted_price.clone(),
        payer_key_hex: payer.to_text(),
        reservation_id: outcome.reservation_id.clone(),
        purchase_intent_id: outcome.purchase_intent_id.clone(),
        authoritative_payment_operation_id: outcome.authoritative_payment_operation_id.clone(),
        accepted_bid_envelope_sha256: sha256_hex(context.accepted_bid_envelope_json.as_bytes()),
        venue_admission_envelope_sha256: sha256_hex(
            context.venue_admission_envelope_json.as_bytes(),
        ),
        status_proof: None,
    })
}

/// The terms the host retains before dispatch, with the statement refs the
/// market core authenticated for them.
pub(super) struct RetainedPurchaseTerms {
    pub purchase: VerifiedFindingPurchase,
    pub bid_request_ref: SignedBodyRef,
    pub accepted_bid_ref: SignedBodyRef,
    pub venue_admission_ref: SignedBodyRef,
}

/// Pure market verification of the exact carrier the host is about to
/// submit. The payer must be the one the market core authenticated.
pub(super) fn retained_purchase_terms(
    inputs: &PurchaseVerificationInputs<'_>,
    authorities: &PurchaseVerificationAuthorities,
    payer: &PublicKey,
) -> Result<RetainedPurchaseTerms, FindingDenial> {
    let outcome = verify_purchase_context_pure(inputs, authorities).map_err(purchase_denial)?;
    if outcome.payer != payer.id() {
        return Err(FindingDenial::binding_mismatch(
            "retained purchase payer differs from the authenticated payer",
        ));
    }
    let purchase =
        project_verified_purchase(inputs.marker_listing_id, inputs.context_b64, payer, &outcome)?;
    Ok(RetainedPurchaseTerms {
        purchase,
        bid_request_ref: outcome.bid_request_ref,
        accepted_bid_ref: outcome.accepted_bid_ref,
        venue_admission_ref: outcome.venue_admission_ref,
    })
}

impl MarketFindingPurchaseVerifier {
    fn original<'a>(
        &'a self,
        caller: &'a FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<OriginalPurchase<'a>, FindingDenial> {
        let original = self.original.original(*caller, usage)?;
        let keys = self.authorities.keys.as_ref();
        if original.usage != usage || original.purchase.payer_key_hex != original.payer.to_text() {
            return Err(FindingDenial::binding_mismatch(
                "original purchase authority mismatch",
            ));
        }
        original
            .caller
            .verify(keys, &self.authorities.seller_capability.issuer)?;
        corroborate_key(
            keys,
            AuthorityRole::Subject,
            &original.payer.id(),
            original.payer,
        )?;
        Ok(original)
    }
}

impl FindingPurchaseVerifier for MarketFindingPurchaseVerifier {
    fn resolve_caller(
        &self,
        caller: &FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        let original = self.original(caller, usage)?;
        Ok(original.caller.buyer.clone())
    }

    fn verify_purchase(
        &self,
        caller: &FindingCallerBinding<'_>,
        view: &FindingPurchaseContextView<'_>,
    ) -> Result<VerifiedFindingPurchase, FindingDenial> {
        let outcome = verify_purchase_context_pure(&Self::inputs(view), &self.authorities)
            .map_err(purchase_denial)?;
        let original = self.original(caller, PurchaseSubjectUse::Fresh)?;
        original.check_view(view)?;
        original.project(view, &outcome)
    }

    fn resolve_purchase_subject(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        let original = self.original(caller, usage)?;
        original.check_purchase(purchase)?;
        if original.caller.buyer.id() != caller.admission.subject() {
            return Err(FindingDenial::binding_mismatch(
                "purchase Subject is outside the authenticated request",
            ));
        }
        Ok(original.caller.buyer.clone())
    }

    fn verify_funding(
        &self,
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        caller_key: &PublicKey,
    ) -> Result<FindingPoolFunding, FindingDenial> {
        let original = self.original(caller, PurchaseSubjectUse::Historical)?;
        original.check_purchase(purchase)?;
        original.check_funding(caller_key)
    }

    fn verify_purchase_admission(
        &self,
        caller: &FindingCallerBinding<'_>,
        view: &FindingPurchaseContextView<'_>,
        verified: &VerifiedFindingPurchase,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        let original = self.original(caller, PurchaseSubjectUse::Fresh)?;
        original.check_view(view)?;
        original.check_purchase(verified)?;
        let outcome = verify_purchase_context_pure(&Self::inputs(view), &self.authorities)
            .map_err(purchase_denial)?;
        let terms = original.project(view, &outcome)?;
        let now = trusted_now(self.original.clock(), now_unix_secs)?;
        for (issued_at, expires_at) in [
            (outcome.finding.issued_at, outcome.finding.expires_at),
            (
                outcome.admission.body.issued_at,
                outcome.admission.body.expires_at,
            ),
            (
                outcome.seller_authorization.body.issued_at,
                outcome.seller_authorization.body.expires_at,
            ),
            (view.capability.issued_at, view.capability.expires_at),
            (
                self.authorities.reservation_authority.valid_from,
                self.authorities.reservation_authority.valid_until,
            ),
            (
                self.authorities.purchase_authority.valid_from,
                self.authorities.purchase_authority.valid_until,
            ),
        ] {
            if now_unix_secs < issued_at || now >= expires_at {
                return Err(FindingDenial::stale_or_superseded(
                    "purchase evidence is outside its validity window",
                ));
            }
        }
        self.reservations.verify_slot_reserved(
            &ReservationExpectation {
                reservation_id: &terms.reservation_id,
                purchase_intent_id: &terms.purchase_intent_id,
                authoritative_payment_operation_id: &terms.authoritative_payment_operation_id,
                buyer: &view.caller_subject,
                payer: &outcome.payer,
                finding_id: &terms.finding_id,
                listing_id: &terms.listing_id,
                bid_request_ref: &outcome.bid_request_ref,
                accepted_bid_ref: &outcome.accepted_bid_ref,
                venue_admission_ref: &outcome.venue_admission_ref,
                amount_units: terms.accepted_price.units,
                currency: &terms.accepted_price.currency,
            },
            now,
        )
    }

    fn mark_capture_pending(
        &self,
        caller: &FindingCallerBinding<'_>,
        verified: &VerifiedFindingPurchase,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        let original = self.original(caller, PurchaseSubjectUse::Historical)?;
        original.check_purchase(verified)?;
        let now = trusted_now(self.original.clock(), now_unix_secs)?;
        self.original.authorize_capture(&original, now)?;
        self.reservations.mark_capture_pending(
            &original.purchase.reservation_id,
            &original.purchase.authoritative_payment_operation_id,
            now,
        )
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
        let denial = purchase_denial(PurchaseVerificationError::MemberInput {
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
    fn purchase_authority_and_unavailable_evidence_have_distinct_denials() {
        use PurchaseVerificationError as E;
        for (error, expected) in [
            (
                E::SignerMismatch("private-marker"),
                FindingDenialCode::AuthorityInvalid,
            ),
            (
                E::PurchaseAuthorityMismatch,
                FindingDenialCode::AuthorityInvalid,
            ),
            (
                E::UnenrolledSigner("private-marker"),
                FindingDenialCode::Unavailable,
            ),
            (
                E::Finding(chio_finding::FindingError::UnresolvedSigner(
                    "private-marker",
                )),
                FindingDenialCode::Unavailable,
            ),
            (
                E::PurchaseEvidenceUnavailable,
                FindingDenialCode::Unavailable,
            ),
        ] {
            let denial = purchase_denial(error);
            assert_eq!(denial.code(), expected);
            assert!(std::error::Error::source(&denial).is_some_and(|cause| cause.is::<E>()));
            assert!(!format!("{denial:?} {denial}").contains("private-marker"));
        }
    }

    use chio_core_types::capability::{
        attenuation::scope_hash,
        features::CapabilityNegotiation,
        scope::{ChioScope, MonetaryAmount, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    };
    use chio_core_types::crypto::{DisjointRoleKeys, Keypair, RoleSigner};
    use chio_kernel::finding_purchase::VerifiedFindingStatusProof;
    use chio_kernel::ToolCallRequest;
    use chio_kernel_core::{verify_capability_full, NoopBudgetRegistry, VerifiedCapability};
    use chio_security_types::clock::FixedClock;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct Call {
        buyer: PublicKey,
        issuer: PublicKey,
        keys: DisjointRoleKeys,
        request: ToolCallRequest,
        admission: VerifiedCapability,
    }
    impl Call {
        fn signed() -> TestResult<Self> {
            let buyer = Keypair::generate().public_key();
            let signer = Arc::new(Keypair::generate());
            let issuer = signer.public_key();
            let keys = DisjointRoleKeys::from_pins([
                (AuthorityRole::Subject, buyer.clone()),
                (AuthorityRole::Capability, issuer.clone()),
            ])?;
            let scope = ChioScope {
                grants: vec![ToolGrant {
                    server_id: "server".into(),
                    tool_name: "reveal".into(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: Some(1),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: Some(true),
                }],
                ..ChioScope::default()
            };
            let root = scope_hash(&scope)?;
            let resolve = |id: &KeyId| (*id == issuer.id()).then(|| root.clone());
            let token = CapabilityToken::sign(
                CapabilityTokenBody {
                    id: "cap".into(),
                    issuer: issuer.id(),
                    subject: buyer.id(),
                    scope,
                    issued_at: 30,
                    expires_at: 90,
                    delegation_chain: vec![],
                    aggregate_invocation_budget: None,
                },
                &RoleSigner::new(AuthorityRole::Capability, signer),
            )?;
            let admission = verify_capability_full(
                &token,
                &keys,
                &FixedClock::new(60),
                &CapabilityNegotiation::v1_default(),
                &resolve,
                &mut NoopBudgetRegistry,
            )
            .map_err(|error| format!("fixture admission: {error:?}"))?;
            let request = serde_json::from_value(serde_json::json!({
                "request_id": "request", "capability": token, "server_id":"server",
                "tool_name":"reveal", "agent_id":buyer.id().to_hex(),
                "arguments": {"finding_id":"finding"},
            }))?;
            Ok(Self {
                buyer,
                issuer,
                keys,
                request,
                admission,
            })
        }

        fn original(&self) -> OriginalCaller<'_> {
            OriginalCaller {
                binding: FindingCallerBinding {
                    request: &self.request,
                    admission: &self.admission,
                    tenant_id: Some("tenant"),
                    durable_operation_id: "operation",
                },
                buyer: &self.buyer,
            }
        }
    }

    #[test]
    fn authenticated_finding_caller_checks_signature_enrollment_and_full_admission(
    ) -> TestResult {
        let call = Call::signed()?;
        let other = Call::signed()?;
        let original = call.original();
        original.verify(&call.keys, &call.issuer.id())?;
        let mismatched = OriginalCaller {
            binding: FindingCallerBinding {
                admission: &other.admission,
                ..call.original().binding
            },
            ..call.original()
        };
        assert!(
            matches!(mismatched.verify(&call.keys, &call.issuer.id()),
            Err(denial) if denial.code() == FindingDenialCode::BindingMismatch)
        );
        let unbound = OriginalCaller {
            binding: FindingCallerBinding {
                durable_operation_id: " ",
                ..call.original().binding
            },
            ..call.original()
        };
        assert!(
            matches!(unbound.verify(&call.keys, &call.issuer.id()),
            Err(denial) if denial.code() == FindingDenialCode::BindingMismatch)
        );
        assert!(original.verify(&other.keys, &call.issuer.id()).is_err());
        let wrong_role = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, call.buyer.clone()),
            (AuthorityRole::Capability, call.issuer.clone()),
        ])?;
        assert!(matches!(original.verify(&wrong_role, &call.issuer.id()),
            Err(denial) if denial.code() == FindingDenialCode::Unavailable));
        let substituted = OriginalCaller {
            buyer: &other.buyer,
            ..call.original()
        };
        assert!(matches!(substituted.verify(&call.keys, &call.issuer.id()),
            Err(denial) if denial.code() == FindingDenialCode::AuthorityInvalid));
        let bad_signature = ToolCallRequest {
            capability: CapabilityToken {
                signature: other.request.capability.signature.clone(),
                ..call.request.capability.clone()
            },
            ..call.request.clone()
        };
        let mut candidate = call.original();
        candidate.binding.request = &bad_signature;
        assert!(matches!(candidate.verify(&call.keys, &call.issuer.id()),
            Err(denial) if denial.code() == FindingDenialCode::AuthorityInvalid));
        Ok(())
    }

    #[test]
    fn authenticated_funding_preserves_exact_terms_and_historical_status() -> TestResult {
        let call = Call::signed()?;
        let payer = Keypair::generate().public_key();
        let purchase = VerifiedFindingPurchase {
            finding_id: "finding".into(),
            listing_id: "listing".into(),
            payload_sha256: "1".repeat(64),
            payload_media_type: "text/plain".into(),
            expected_status_feed_id: "feed".into(),
            accepted_price: MonetaryAmount {
                currency: "USD".into(),
                units: 42,
            },
            payer_key_hex: payer.to_text(),
            reservation_id: "reservation".into(),
            purchase_intent_id: "intent".into(),
            authoritative_payment_operation_id: "payment".into(),
            accepted_bid_envelope_sha256: "2".repeat(64),
            venue_admission_envelope_sha256: "3".repeat(64),
            status_proof: Some(VerifiedFindingStatusProof {
                feed_id: "feed".into(),
                key_domain_nonce: 1,
                map_epoch: 2,
                status_epoch_id: "4".repeat(64),
                status_epoch_artifact_sha256: "5".repeat(64),
                proof_sha256: "6".repeat(64),
                root_hash: "7".repeat(64),
                non_inclusion_checked_at: 60,
                operator_authorization_sha256: "8".repeat(64),
                service_bond_evidence_sha256: "9".repeat(64),
            }),
        };
        let funding = FindingPoolFunding::Pool {
            ledger_domain: "ledger".into(),
            ledger_store_binding_sha256: "a".repeat(64),
            allocation_body_ref: SignedBodyRef::from_hex(&"b".repeat(64))?,
        };
        let non_pool = FindingPoolFunding::NonPool;
        let invalid_funding = FindingPoolFunding::Pool {
            ledger_domain: "ledger".into(),
            ledger_store_binding_sha256: "A".repeat(64),
            allocation_body_ref: SignedBodyRef::from_hex(&"b".repeat(64))?,
        };
        let mut original = OriginalPurchase {
            caller: call.original(),
            usage: PurchaseSubjectUse::Historical,
            purchase: &purchase,
            payer: &payer,
            funding: &funding,
            bid_request_ref: SignedBodyRef::from_hex(&"c".repeat(64))?,
            accepted_bid_ref: SignedBodyRef::from_hex(&"d".repeat(64))?,
            venue_admission_ref: SignedBodyRef::from_hex(&"e".repeat(64))?,
        };
        original.check_purchase(&purchase)?;
        assert_eq!(original.check_funding(&call.buyer)?, funding);
        assert!(original.check_funding(&payer).is_err());
        original.funding = &invalid_funding;
        assert!(original.check_funding(&call.buyer).is_err());
        original.funding = &non_pool;
        assert_eq!(
            original.check_funding(&call.buyer)?,
            FindingPoolFunding::NonPool
        );
        let mut altered = purchase.clone();
        altered.accepted_price.units += 1;
        assert!(original.check_purchase(&altered).is_err());
        let mut changed_status = purchase.clone();
        changed_status
            .status_proof
            .as_mut()
            .ok_or("fixture status unavailable")?
            .map_epoch += 1;
        // The kernel attaches its own proof; only its feed is compared.
        original.check_purchase(&changed_status)?;
        let mut pure = purchase.clone();
        pure.status_proof = None;
        assert!(original.check_purchase(&pure).is_err());
        original.usage = PurchaseSubjectUse::Fresh;
        original.check_purchase(&pure)?;
        pure.payer_key_hex = payer.id().to_hex();
        assert!(original.check_purchase(&pure).is_err());
        Ok(())
    }

    #[test]
    fn capture_accepts_the_kernel_attached_proof_and_exact_terms() -> TestResult {
        let call = Call::signed()?;
        let payer = Keypair::generate().public_key();
        let retained = VerifiedFindingPurchase {
            finding_id: "finding".into(),
            listing_id: "listing".into(),
            payload_sha256: "1".repeat(64),
            payload_media_type: "text/plain".into(),
            expected_status_feed_id: "feed".into(),
            accepted_price: MonetaryAmount {
                currency: "USD".into(),
                units: 42,
            },
            payer_key_hex: payer.to_text(),
            reservation_id: "reservation".into(),
            purchase_intent_id: "intent".into(),
            authoritative_payment_operation_id: "payment".into(),
            accepted_bid_envelope_sha256: "2".repeat(64),
            venue_admission_envelope_sha256: "3".repeat(64),
            status_proof: None,
        };
        let funding = FindingPoolFunding::NonPool;
        let original = OriginalPurchase {
            caller: call.original(),
            usage: PurchaseSubjectUse::Historical,
            purchase: &retained,
            payer: &payer,
            funding: &funding,
            bid_request_ref: SignedBodyRef::from_hex(&"c".repeat(64))?,
            accepted_bid_ref: SignedBodyRef::from_hex(&"d".repeat(64))?,
            venue_admission_ref: SignedBodyRef::from_hex(&"e".repeat(64))?,
        };
        let mut admitted = retained.clone();
        admitted.status_proof = Some(VerifiedFindingStatusProof {
            feed_id: "feed".into(),
            key_domain_nonce: 1,
            map_epoch: 2,
            status_epoch_id: "4".repeat(64),
            status_epoch_artifact_sha256: "5".repeat(64),
            proof_sha256: "6".repeat(64),
            root_hash: "7".repeat(64),
            non_inclusion_checked_at: 60,
            operator_authorization_sha256: "8".repeat(64),
            service_bond_evidence_sha256: "9".repeat(64),
        });
        original.check_purchase(&admitted)?;
        assert!(original.check_purchase(&retained).is_err());
        let mut other_feed = admitted.clone();
        other_feed
            .status_proof
            .as_mut()
            .ok_or("fixture status unavailable")?
            .feed_id = "other-feed".into();
        assert!(original.check_purchase(&other_feed).is_err());
        let mut other_terms = admitted.clone();
        other_terms.purchase_intent_id = "other-intent".into();
        assert!(original.check_purchase(&other_terms).is_err());
        let mut other_payment = admitted;
        other_payment.authoritative_payment_operation_id = "other-payment".into();
        assert!(original.check_purchase(&other_payment).is_err());
        Ok(())
    }

    #[test]
    fn finding_clock_refuses_regression_and_unavailable_readings() {
        assert_eq!(trusted_now(&FixedClock::new(42), 41), Ok(42));
        assert!(matches!(trusted_now(&FixedClock::new(42), 43),
            Err(error) if error.code() == FindingDenialCode::StaleOrSuperseded));
        assert!(matches!(trusted_now(&FixedClock::new(u64::MAX), 42),
            Err(error) if error.code() == FindingDenialCode::Unavailable));
    }
}
