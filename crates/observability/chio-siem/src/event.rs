//! SIEM event wrapper around ChioReceipt with extracted financial metadata.

use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use std::sync::Arc;

use chio_core::crypto::PublicKey;
use chio_core::receipt::body::chio_receipt_id;
use chio_core::receipt::{body::ChioReceipt, economics::FinancialReceiptMetadata};
use serde::{Deserialize, Serialize};

use crate::sink_projection::SiemSinkProjection;

/// A SIEM event wrapping a ChioReceipt with optionally extracted financial metadata.
///
/// The `receipt` retains the untouched original for authorized evidence work.
/// Ordinary sinks use `sink_projection()`. Public verification annotations and
/// extracted financial metadata are descriptive caches, never export authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemEvent {
    // Independent operator trust accepted at construction. A wire event cannot
    // mint this pin, and changing its original receipt cannot change this key.
    #[serde(skip)]
    selection: Option<ReceiptSelection>,
    /// The full ChioReceipt as stored in the kernel receipt database.
    pub receipt: ChioReceipt,
    /// Semantic receipt class used to prevent trace/advisory observations from
    /// being rendered as authorization decisions.
    pub receipt_kind: String,
    /// Runtime mediation boundary for this receipt.
    pub boundary_class: String,
    /// Core semantic classification label (`ReceiptSemanticFields::result_label`),
    /// except that an allow whose semantics authorize but whose source checks
    /// fail is `Unverified`. Sinks export `sink_projection()`, which reports
    /// every non-authorized mediated allow as `Unverified`.
    pub result: String,
    /// True when the receipt id, receipt signature, and action parameter hash verify.
    pub authoritative: bool,
    /// True when the signed receipt verifies under its independently enrolled Receipt key.
    pub signature_valid: bool,
    /// True when the receipt id matches the canonical receipt body.
    pub receipt_id_valid: bool,
    /// True when the action parameter hash matches the canonical action parameters.
    pub parameter_hash_valid: bool,
    /// True when the receipt signer is pinned as a trusted kernel signer.
    pub signer_trusted: bool,
    /// True only for authoritative Chio-mediated allow receipts at a prevent boundary.
    pub authorized: bool,
    /// Financial metadata extracted from `receipt.metadata["financial"]`, if present.
    pub financial: Option<FinancialReceiptMetadata>,
}

impl SiemEvent {
    /// Construct a SiemEvent from a ChioReceipt.
    ///
    /// Attempts to extract `FinancialReceiptMetadata` from
    /// `receipt.metadata["financial"]`. Returns `None` for the `financial` field
    /// if the metadata key is absent or fails to deserialize.
    pub fn from_receipt(receipt: ChioReceipt) -> Self {
        Self::from_receipt_with_trusted_kernel_keys(receipt, None)
    }

    /// Construct a SIEM event with an explicit trusted-kernel signer set.
    pub fn from_receipt_with_trusted_kernel_keys(
        receipt: ChioReceipt,
        trusted_kernel_keys: Option<&ReceiptTrustSource>,
    ) -> Self {
        let semantics = receipt.semantic_fields();
        let receipt_kind = semantics.receipt_kind.as_str().to_string();
        let boundary_class = semantics.boundary_class.as_str().to_string();
        let SourceVerification {
            selection,
            authoritative,
            signature_valid,
            receipt_id_valid,
            parameter_hash_valid,
            signer_trusted,
            authorized,
            ..
        } = SourceVerification::read(&receipt, trusted_kernel_keys);
        let result = if authorized {
            "Authorized"
        } else if matches!(
            &receipt.decision,
            Some(chio_core::receipt::decision::Decision::Allow)
        ) && semantics.is_authorized(receipt.decision.as_ref())
        {
            "Unverified"
        } else {
            semantics.result_label(receipt.decision.as_ref())
        }
        .to_string();
        let financial = receipt
            .metadata
            .as_ref()
            .and_then(|meta| meta.get("financial"))
            .and_then(|val| serde_json::from_value::<FinancialReceiptMetadata>(val.clone()).ok());

        Self {
            selection,
            receipt,
            receipt_kind,
            boundary_class,
            result,
            authoritative,
            signature_valid,
            receipt_id_valid,
            parameter_hash_valid,
            signer_trusted,
            authorized,
            financial,
        }
    }

    /// True only for authoritative Chio-mediated allow receipts at a prevent boundary.
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.verification().authorized
    }

    pub(crate) fn verification(&self) -> SourceVerification<'_> {
        SourceVerification::check(&self.receipt, self.selection.clone())
    }

    /// Build the closed ordinary sink view from the current original receipt
    /// and the independently accepted signer pin, ignoring cached annotations.
    #[must_use]
    pub fn sink_projection(&self) -> SiemSinkProjection {
        SiemSinkProjection::from_verification(&self.verification())
    }
}

/// The original signer is selected once from a host publication. Events
/// retain no ability to authorize their own delivery to an alert backend.
#[derive(Clone)]
struct ReceiptSelection {
    source: ReceiptTrustSource,
    snapshot: Arc<TrustedKernelKeys>,
    pin: PublicKey,
}

impl std::fmt::Debug for ReceiptSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptSelection").finish_non_exhaustive()
    }
}

impl ReceiptSelection {
    fn select(receipt: &ChioReceipt, reader: Option<&ReceiptTrustSource>) -> Option<Self> {
        let source = reader?.clone();
        let snapshot = source.snapshot().ok()?;
        let pin = snapshot
            .keys()
            .find(|pin| pin.id() == receipt.signer)?
            .clone();
        Some(Self {
            source,
            snapshot,
            pin,
        })
    }

    fn current(&self) -> bool {
        self.source.require_current(&self.snapshot).is_ok()
    }
}

/// One check of the borrowed receipt. The redacted projection and dispatch
/// filters consume that same receipt and its original trust selection.
pub(crate) struct SourceVerification<'a> {
    receipt: &'a ChioReceipt,
    selection: Option<ReceiptSelection>,
    pub(crate) authoritative: bool,
    pub(crate) signature_valid: bool,
    pub(crate) receipt_id_valid: bool,
    pub(crate) parameter_hash_valid: bool,
    pub(crate) signer_trusted: bool,
    pub(crate) authorized: bool,
}

impl<'a> SourceVerification<'a> {
    pub(crate) fn read(receipt: &'a ChioReceipt, reader: Option<&ReceiptTrustSource>) -> Self {
        Self::check(receipt, ReceiptSelection::select(receipt, reader))
    }

    fn check(receipt: &'a ChioReceipt, selection: Option<ReceiptSelection>) -> Self {
        let receipt_id_valid =
            chio_receipt_id(&receipt.body()).is_ok_and(|expected| expected == receipt.id);
        let parameter_hash_valid = matches!(receipt.action.verify_hash(), Ok(true));
        let selected = selection
            .as_ref()
            .filter(|s| s.pin.id() == receipt.signer && s.current());
        // The core verifier checks the canonical id and signable semantics
        // before verifying the wrapped body with the independently selected key.
        let signed = selected.is_some_and(|s| matches!(receipt.verify_signature(&s.pin), Ok(true)));
        let signer_trusted = selected.is_some_and(ReceiptSelection::current);
        let signature_valid = signed && signer_trusted;
        let authoritative = receipt_id_valid && signature_valid && parameter_hash_valid;
        let authorized = authoritative
            && receipt
                .semantic_fields()
                .is_authorized(receipt.decision.as_ref());
        Self {
            receipt,
            selection,
            authoritative,
            signature_valid,
            receipt_id_valid,
            parameter_hash_valid,
            signer_trusted,
            authorized,
        }
    }

    pub(crate) fn receipt(&self) -> &'a ChioReceipt {
        self.receipt
    }

    pub(crate) fn is_current(&self) -> bool {
        self.authoritative
            && self
                .selection
                .as_ref()
                .is_some_and(ReceiptSelection::current)
    }
}

#[cfg(test)]
#[path = "../tests/support/receipts.rs"]
pub(crate) mod test_receipts;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_receipts as receipts;
    use chio_core::crypto::Keypair;
    use chio_core::receipt::{
        body::ChioReceiptBody, decision::Decision, decision::ToolCallAction, kinds::TrustLevel,
    };
    use chio_test_support::prelude::*;

    fn signed_allow_receipt(keypair: &Keypair) -> ChioReceipt {
        ChioReceipt::sign(
            ChioReceiptBody {
                id: "siem-event-allow".to_string(),
                timestamp: 1_712_345_678,
                capability_id: "cap-siem".to_string(),
                tool_server: "srv-files".to_string(),
                tool_name: "file_read".to_string(),
                action: ToolCallAction::from_parameters(serde_json::json!({
                    "path": "/workspace/readme.md"
                }))
                .test_expect("action parameters serialize"),
                decision: Some(Decision::Allow),
                receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
                boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
                redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
                actor_chain: Vec::new(),
                content_hash: "content-hash".to_string(),
                policy_hash: "policy-hash".to_string(),
                evidence: Vec::new(),
                metadata: None,
                trust_level: TrustLevel::Mediated,
                tenant_id: Some("tenant-a".to_string()),
                signer: keypair.public_key().id(),
                subject: None,
            },
            &receipts::signer(keypair),
        )
        .test_expect("sign test receipt")
    }

    #[test]
    fn allow_receipt_requires_verified_id_signature_and_parameter_hash() {
        let keypair = Keypair::generate();
        let trusted = receipts::reader([keypair.public_key()]);
        let receipt = signed_allow_receipt(&keypair);
        let event = SiemEvent::from_receipt_with_trusted_kernel_keys(receipt, Some(&trusted));

        assert!(event.receipt_id_valid);
        assert!(event.signature_valid);
        assert!(event.parameter_hash_valid);
        assert!(event.authoritative);
        assert!(event.signer_trusted);
        assert!(event.authorized);
        assert!(event.is_authorized());
    }

    #[test]
    fn republishing_the_same_keys_requires_a_fresh_event() {
        use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
        use chio_kernel::receipt_store::ReceiptTrustController;

        let key = Keypair::generate();
        let pin = key.public_key();
        let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])
            .test_expect("enroll a receipt signer");
        let selected = TrustedKernelKeys::new([pin], &enrolled).test_expect("select one signer");
        let (controller, reader) = ReceiptTrustController::new(selected.clone());
        let old = SiemEvent::from_receipt_with_trusted_kernel_keys(
            signed_allow_receipt(&key),
            Some(&reader),
        );
        assert!(old.is_authorized());
        controller
            .replace(selected)
            .test_expect("replace the decision snapshot");
        assert!(old.authorized);
        assert!(!old.is_authorized());
        assert_eq!(old.sink_projection().result_label(), "Unverified");
        let fresh = SiemEvent::from_receipt_with_trusted_kernel_keys(old.receipt, Some(&reader));
        assert!(fresh.is_authorized());
        controller
            .withdraw()
            .test_expect("withdraw the new snapshot");
        assert!(!fresh.is_authorized());
        assert_eq!(fresh.sink_projection().result_label(), "Unverified");
    }

    #[test]
    fn a_sink_gets_only_the_signer_reference_and_a_wire_event_gets_no_pin() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let pin = a.public_key();
        let reader = receipts::reader([pin.clone(), b.public_key()]);
        let mut event = SiemEvent::from_receipt_with_trusted_kernel_keys(
            signed_allow_receipt(&a),
            Some(&reader),
        );
        let projection =
            serde_json::to_value(event.sink_projection()).test_expect("encode a SIEM reference");
        let id = pin.id().to_hex();
        assert_eq!(
            projection["kernel_key_sha256"],
            chio_core::sha256_hex(id.as_bytes())
        );
        let rendered = projection.to_string();
        assert!(!rendered.contains(&id));
        assert!(!rendered.contains(&pin.to_text()));
        let mut wire = serde_json::to_value(&event).test_expect("serialize the cached event");
        assert!(wire.get("selection").is_none());
        wire["selection"] = serde_json::json!({"pin":pin.to_text()});
        let restored: SiemEvent =
            serde_json::from_value(wire).test_expect("read the untrusted event");
        assert!(restored.authorized);
        assert!(!restored.is_authorized());
        assert_eq!(restored.sink_projection().result_label(), "Unverified");
        // Even another enrolled signer cannot replace this selection.
        event.receipt = signed_allow_receipt(&b);
        assert!(!event.is_authorized());
        assert_eq!(event.sink_projection().result_label(), "Unverified");
    }

    #[test]
    fn default_event_conversion_does_not_trust_self_signed_receipts() {
        let keypair = Keypair::generate();
        let receipt = signed_allow_receipt(&keypair);
        assert!(receipt
            .verify_signature(&keypair.public_key())
            .test_expect("verify the fixture against its signing key"));
        let event = SiemEvent::from_receipt(receipt);

        assert!(event.receipt_id_valid);
        assert!(!event.signature_valid);
        assert!(!event.authoritative);
        assert!(!event.signer_trusted);
        assert!(!event.is_authorized());
        assert!(!event.authorized);
        assert_eq!(event.result, "Unverified");
    }

    #[test]
    fn mediated_allow_without_mediated_trust_is_labelled_allowed() {
        for trust_level in [TrustLevel::Verified, TrustLevel::Advisory] {
            let keypair = Keypair::generate();
            let trusted = receipts::reader([keypair.public_key()]);
            let mut receipt = signed_allow_receipt(&keypair);
            receipt.trust_level = trust_level;
            let event = SiemEvent::from_receipt_with_trusted_kernel_keys(receipt, Some(&trusted));

            assert!(!event.signature_valid);
            assert!(!event.authorized);
            assert_eq!(event.result, "Allowed");
            assert_eq!(event.sink_projection().result_label(), "Unverified");
        }
    }

    #[test]
    fn tampered_allow_receipt_is_non_authoritative() {
        let keypair = Keypair::generate();
        let trusted = receipts::reader([keypair.public_key()]);
        let mut receipt = signed_allow_receipt(&keypair);
        receipt.id = "0000000000000000000000000000000000000000000000000000000000000000".to_string();

        let event = SiemEvent::from_receipt_with_trusted_kernel_keys(receipt, Some(&trusted));

        assert!(!event.receipt_id_valid);
        assert!(!event.signature_valid);
        assert!(event.parameter_hash_valid);
        assert!(!event.authoritative);
        assert!(!event.authorized);
        assert_eq!(event.result, "Unverified");
    }
}
