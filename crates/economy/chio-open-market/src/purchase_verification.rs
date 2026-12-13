//! Deterministic verification of a buyer-presented purchase context.
//!
//! Every key is selected by independent deployment policy or by a previously
//! authenticated statement. The v1 carrier lacks authenticated status and
//! separate consent evidence, so it cannot authorize a reveal.

use chio_core_types::canonical::{SharedUntrustedJsonError, UntrustedJsonText};
use chio_finding::{
    decode_purchase_context_b64, verify_finding, verify_signed_admission,
    verify_signed_seller_authorization, Finding, FindingAuthorityKeyPolicy, SignedFindingAdmission,
    SignedFindingSellerAuthorization,
};
use std::sync::Arc;

use crate::authority::{enrolled_key, verify_enrolled};
use crate::bidding::SellerCapabilityBinding;
use crate::capability::token::CapabilityToken;
use crate::crypto::{sha256_hex, AuthorityRole, KeyId, RoleKeyResolver};
use crate::receipt::lineage::{
    SignedBodyRef, SignedExportEnvelope, SignedExportPayload, VerifiedExport,
};

mod admission;
mod handshake;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

/// Domain separator for the deterministic purchase-intent identity.
const PURCHASE_INTENT_DOMAIN: &str = "chio.finding.purchase-intent.v1";

/// Domain separator for the deterministic payment-operation identity.
const PAYMENT_OPERATION_DOMAIN: &str = "chio.finding.payment-operation.v1";

/// Derive the preallocated purchase-intent identity for a reservation.
///
/// The identity is fixed by the reservation at reserve time, so no
/// post-effect caller value can choose it and every re-derivation from
/// the same reservation recovers the same identity.
#[must_use]
pub fn derive_purchase_intent_id(reservation_id: &str) -> String {
    sha256_hex(format!("{PURCHASE_INTENT_DOMAIN}\0{reservation_id}").as_bytes())
}

/// Derive the preallocated authoritative payment-operation identity for a
/// reservation.
#[must_use]
pub fn derive_payment_operation_id(reservation_id: &str) -> String {
    sha256_hex(format!("{PAYMENT_OPERATION_DOMAIN}\0{reservation_id}").as_bytes())
}

/// Typed rejections from [`verify_purchase_context_pure`]. Every variant
/// denies the reveal.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PurchaseVerificationError {
    #[error("purchase context member {member} rejected: {source}")]
    MemberInput {
        member: &'static str,
        #[source]
        source: SharedUntrustedJsonError,
    },
    #[error("purchase context rejected: {0}")]
    Carrier(#[source] chio_finding::FindingError),
    #[error("purchase context member {0} failed strict parsing")]
    Member(&'static str),
    #[error("signed finding rejected: {0}")]
    Finding(#[source] chio_finding::FindingError),
    #[error("purchase context does not bind the marked finding sale")]
    MarkerMismatch,
    #[error("finding payload commitment does not equal the grant digest")]
    PayloadDigestMismatch,
    #[error("finding advertises no reveal media type")]
    MediaTypeMissing,
    #[error("{0} envelope signature is not verifiable")]
    EnvelopeSignature(&'static str),
    #[error("{0} signer differs from its independent pin")]
    SignerMismatch(&'static str),
    #[error("{0} signer is unavailable for its required role")]
    UnenrolledSigner(&'static str),
    #[error("reservation and purchase authority policies differ from the approved deployment")]
    PurchaseAuthorityMismatch,
    #[error("v1 lacks a signature-independent ask reference, authenticated authority status and separate buyer and payer consent")]
    PurchaseEvidenceUnavailable,
    #[error("venue admission rejected: {0}")]
    Admission(#[source] chio_finding::FindingError),
    #[error("admission does not bind the carried {0} statement")]
    AdmissionBindingMismatch(&'static str),
    #[error("seller authorization rejected: {0}")]
    SellerAuthorization(#[source] chio_finding::FindingError),
    #[error("seller authorization does not cover this sale")]
    SellerAuthorizationScope,
    #[error("token issuer is not designated by the finding issuer or the authorized seller")]
    UnauthorizedIssuer,
    #[error("handshake envelopes do not cross-bind: {0}")]
    HandshakeBinding(&'static str),
    #[error("presented capability is not the exact ask token offer")]
    TokenByteMismatch,
    #[error("reservation receipt rejected")]
    ReservationReceipt,
    #[error("reservation does not bind this purchase: {0}")]
    ReservationBinding(&'static str),
    #[error("request arguments do not name the sold finding")]
    ArgumentMismatch,
}

/// Pinned deployment authorities the pure verification checks envelopes
/// against. Every key comes from configuration, never from the carrier.
#[derive(Clone)]
pub struct PurchaseVerificationAuthorities {
    pub keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    pub finding_issuer: KeyId,
    pub venue_authority: KeyId,
    pub venue_id: String,
    pub listing_signer: KeyId,
    pub governance_authority: KeyId,
    pub collateral_authority: KeyId,
    pub seller_capability: SellerCapabilityBinding,
    pub reservation_authority: FindingAuthorityKeyPolicy,
    pub purchase_authority: FindingAuthorityKeyPolicy,
}

/// The exact inputs of one pure verification run.
pub struct PurchaseVerificationInputs<'a> {
    /// Marker identities from the selected grant.
    pub marker_finding_id: &'a str,
    pub marker_listing_id: &'a str,
    /// The output digest the grant committed to.
    pub expected_output_digest: &'a str,
    /// The base64 purchase-context carrier from the governed intent.
    pub context_b64: &'a str,
    /// Independently authenticated buyer for this request. Never derive it
    /// from the presented capability, the bid, or the purchase record.
    pub caller_subject: KeyId,
    /// The capability presented with the reveal request.
    pub capability: &'a CapabilityToken,
    /// Target server and tool of the reveal request.
    pub server_id: &'a str,
    pub tool_name: &'a str,
    /// The exact request arguments.
    pub arguments: &'a serde_json::Value,
}

/// Everything the kernel needs from a verified purchase, plus the parsed
/// constituents the coordinator re-uses at admission time.
#[non_exhaustive]
pub struct PurchaseVerificationOutcome {
    pub finding: Finding,
    pub admission: SignedFindingAdmission,
    pub seller_authorization: SignedFindingSellerAuthorization,
    pub bid_request_ref: SignedBodyRef,
    pub accepted_bid_ref: SignedBodyRef,
    pub venue_admission_ref: SignedBodyRef,
    pub reservation_id: String,
    pub reservation_store_key: String,
    pub purchase_intent_id: String,
    pub authoritative_payment_operation_id: String,
    /// A separately authenticated debit principal, including for self-payment.
    pub payer: KeyId,
    pub accepted_price: crate::capability::scope::MonetaryAmount,
}

fn parse_member<T: serde::de::DeserializeOwned + serde::Serialize>(
    text: &str,
    member: &'static str,
) -> Result<T, PurchaseVerificationError> {
    UntrustedJsonText::from_wire(
        text.as_bytes(),
        chio_finding::PURCHASE_CONTEXT_MAX_CANONICAL_BYTES,
    )
    .and_then(|input| input.decode_canonical())
    .map_err(|error| PurchaseVerificationError::MemberInput {
        member,
        source: error.into(),
    })
}

fn checked_export<T: SignedExportPayload + Clone>(
    envelope: SignedExportEnvelope<T>,
    expected: &KeyId,
    keys: &dyn RoleKeyResolver,
    member: &'static str,
) -> Result<VerifiedExport<T>, PurchaseVerificationError> {
    verify_enrolled(envelope, expected, keys).map_err(|error| match error {
        chio_core_types::Error::UnresolvedSigner { .. } => {
            PurchaseVerificationError::UnenrolledSigner(member)
        }
        chio_core_types::Error::SignerKeyMismatch => {
            PurchaseVerificationError::SignerMismatch(member)
        }
        _ => PurchaseVerificationError::EnvelopeSignature(member),
    })
}

/// Authenticate each original and check the chain of signer-bound references.
///
/// A v1 ask embeds a signed token. Its wire hash would identify a particular
/// signature, not a stable purchase. The carrier also lacks verified readings
/// for both authority policies and separate authorizations for acceptance and
/// debit. A valid set of v1 signatures alone cannot authorize a reveal.
pub fn verify_purchase_context_pure(
    inputs: &PurchaseVerificationInputs<'_>,
    authorities: &PurchaseVerificationAuthorities,
) -> Result<PurchaseVerificationOutcome, PurchaseVerificationError> {
    let context = decode_purchase_context_b64(inputs.context_b64)
        .map_err(PurchaseVerificationError::Carrier)?;

    // The anchor: the signed finding binds identity to commitment.
    let finding: Finding = parse_member(&context.finding_json, "finding_json")?;
    let keys = authorities.keys.as_ref();
    let finding_ref = verify_finding(&finding, &authorities.finding_issuer, keys)
        .map_err(PurchaseVerificationError::Finding)?;
    if finding.finding_id != inputs.marker_finding_id {
        return Err(PurchaseVerificationError::MarkerMismatch);
    }
    if finding.payload_sha256 != inputs.expected_output_digest {
        return Err(PurchaseVerificationError::PayloadDigestMismatch);
    }
    if finding.payload_media_type.trim().is_empty() {
        return Err(PurchaseVerificationError::MediaTypeMissing);
    }
    let argument_finding_id = inputs
        .arguments
        .get("finding_id")
        .and_then(serde_json::Value::as_str);
    if argument_finding_id != Some(finding.finding_id.as_str()) {
        return Err(PurchaseVerificationError::ArgumentMismatch);
    }

    let admission: SignedFindingAdmission =
        parse_member(&context.venue_admission_envelope_json, "venue_admission")?;
    verify_signed_admission(
        &admission,
        &authorities.venue_authority,
        &authorities.venue_id,
        keys,
    )
    .map_err(PurchaseVerificationError::Admission)?;
    let admitted = &admission.body;
    if admitted.finding_id != finding.finding_id || admitted.listing_id != inputs.marker_listing_id
    {
        return Err(PurchaseVerificationError::MarkerMismatch);
    }
    if admitted.finding_artifact_ref != finding_ref || admitted.server_id != inputs.server_id {
        return Err(PurchaseVerificationError::AdmissionBindingMismatch(
            "finding",
        ));
    }
    if admitted.status_feed_operator_ref != finding.status_feed_ref {
        return Err(PurchaseVerificationError::AdmissionBindingMismatch(
            "status_feed",
        ));
    }

    let authorization: SignedFindingSellerAuthorization = parse_member(
        &context.seller_authorization_envelope_json,
        "seller_authorization",
    )?;
    verify_signed_seller_authorization(&authorization, &finding.issuer, keys)
        .map_err(PurchaseVerificationError::SellerAuthorization)?;
    if authorization
        .body_ref()
        .map_err(|_| PurchaseVerificationError::Member("seller_authorization"))?
        != admitted.seller_authorization_ref
    {
        return Err(PurchaseVerificationError::AdmissionBindingMismatch(
            "seller_authorization",
        ));
    }
    let sale = &authorization.body;
    if sale.finding_id != finding.finding_id
        || sale.finding_artifact_ref != finding_ref
        || sale.listing_id != inputs.marker_listing_id
        || sale.issuer != finding.issuer
        || sale.provider_server_id != inputs.server_id
        || sale.provider_tool != inputs.tool_name
    {
        return Err(PurchaseVerificationError::SellerAuthorizationScope);
    }
    authorities
        .seller_capability
        .verify_for_finding(&finding.issuer, &sale.seller, keys)
        .map_err(|_| PurchaseVerificationError::UnauthorizedIssuer)?;
    let pricing = admission::verify_constituents(&context, admitted, sale, authorities)?;
    handshake::verify_handshake(&context, inputs, authorities, pricing.body())?;
    Err(PurchaseVerificationError::PurchaseEvidenceUnavailable)
}

#[cfg(test)]
mod original_input_tests {
    use super::*;
    #[test]
    fn original_purchase_member_cannot_normalize_duplicate_fields() {
        let valid = parse_member::<serde_json::Value>(r#"{"units":18446744073709551615}"#, "test");
        assert!(valid.is_ok(), "native integer positive control");
        let error = match parse_member::<serde_json::Value>(
            r#"{"nested":{"private-marker":1,"private-marker":2}}"#,
            "test",
        ) {
            Err(error) => error,
            Ok(_) => panic!("ambiguous member acquired a canonical identity"),
        };
        assert!(std::error::Error::source(&error).is_some());
        assert!(!format!("{error:?} {error}").contains("private-marker"));
    }
}
