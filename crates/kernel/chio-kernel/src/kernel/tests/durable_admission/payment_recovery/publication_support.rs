use super::*;
use crate::finding_denial::FindingDenial;
use crate::finding_purchase::*;
use chio_core_types::crypto::{KeyId, PublicKey};

pub(super) struct RevealServer {
    pub(super) output: serde_json::Value,
    pub(super) invocations: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl ToolServerConnection for RevealServer {
    fn server_id(&self) -> &str {
        "durable-server"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["mutate".into()]
    }
    async fn invoke(
        &self,
        _: &str,
        _: serde_json::Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(self.output.clone())
    }
    async fn invoke_with_cost(
        &self,
        tool: &str,
        args: serde_json::Value,
        bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<(serde_json::Value, Option<ToolInvocationCost>), KernelError> {
        Ok((
            self.invoke(tool, args, bridge).await?,
            Some(ToolInvocationCost {
                units: 10,
                currency: "USD".into(),
                breakdown: None,
            }),
        ))
    }
}

pub(super) struct PurchaseVerifier {
    payer: PublicKey,
    request_id: String,
    capability_id: String,
    purchase: VerifiedFindingPurchase,
}

impl PurchaseVerifier {
    pub(super) fn new(
        payer: PublicKey,
        request_id: String,
        capability_id: String,
        output_digest: String,
        proof: VerifiedFindingStatusProof,
    ) -> Self {
        let purchase = VerifiedFindingPurchase {
            finding_id: "a".repeat(64),
            listing_id: "review-publication-listing".into(),
            payload_sha256: output_digest,
            payload_media_type: "application/json".into(),
            expected_status_feed_id: proof.feed_id.clone(),
            accepted_price: MonetaryAmount {
                units: 10,
                currency: "USD".into(),
            },
            payer_key_hex: payer.to_text(),
            reservation_id: "review-publication-reservation".into(),
            purchase_intent_id: "review-publication-purchase".into(),
            authoritative_payment_operation_id: "review-publication-payment".into(),
            accepted_bid_envelope_sha256: "a".repeat(64),
            venue_admission_envelope_sha256: "b".repeat(64),
            status_proof: Some(proof),
        };
        Self {
            payer,
            request_id,
            capability_id,
            purchase,
        }
    }
}

impl FindingPurchaseVerifier for PurchaseVerifier {
    fn verify_purchase(
        &self,
        view: &FindingPurchaseContextView<'_>,
    ) -> Result<VerifiedFindingPurchase, FindingDenial> {
        if view.capability.id != self.capability_id
            || view.capability.subject != self.payer.id()
            || view.marker.finding_id != self.purchase.finding_id
            || view.marker.listing_id != self.purchase.listing_id
            || view.expected_output_digest != self.purchase.payload_sha256
        {
            return Err(FindingDenial::binding_mismatch(
                "publication purchase differs from fixture",
            ));
        }
        Ok(self.purchase.clone())
    }

    fn resolve_purchase_subject(
        &self,
        request_id: &str,
        capability_id: &str,
        purchase: &VerifiedFindingPurchase,
        expected: &KeyId,
        _usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        // The fixture keeps one buyer for both admission and replay.
        if request_id != self.request_id
            || capability_id != self.capability_id
            || purchase != &self.purchase
            || expected != &self.payer.id()
        {
            return Err(FindingDenial::binding_mismatch(
                "publication payer binding differs",
            ));
        }
        Ok(self.payer.clone())
    }

    fn verify_funding(
        &self,
        _purchase: &VerifiedFindingPurchase,
        _durable_operation_id: &str,
        _tenant_id: Option<&str>,
    ) -> Result<FindingPoolFunding, FindingDenial> {
        // The payment rail cannot attest to this operation's funding source.
        Err(FindingDenial::unavailable(
            "publication fixture lacks an authenticated funding decision",
        ))
    }

    fn verify_purchase_admission(
        &self,
        _: &FindingPurchaseContextView<'_>,
        _: &VerifiedFindingPurchase,
        _: u64,
    ) -> Result<(), FindingDenial> {
        Ok(())
    }
    fn mark_capture_pending(
        &self,
        _: &VerifiedFindingPurchase,
        _: u64,
    ) -> Result<(), FindingDenial> {
        Ok(())
    }
}

pub(super) struct StatusVerifier {
    pub(super) proof: VerifiedFindingStatusProof,
    pub(super) revoked: std::sync::atomic::AtomicBool,
    pub(super) calls: AtomicU64,
}
impl FindingStatusProofVerifier for StatusVerifier {
    fn verify_status_proof(
        &self,
        _: &FindingStatusProofContextView<'_>,
    ) -> Result<VerifiedFindingStatusProof, FindingDenial> {
        Ok(self.proof.clone())
    }
    fn verify_status_admission(
        &self,
        _: &FindingStatusProofContextView<'_>,
        _: &VerifiedFindingStatusProof,
        _: u64,
    ) -> Result<(), FindingDenial> {
        Ok(())
    }
    fn verify_current_status_admission(
        &self,
        _: &FindingCurrentStatusContextView<'_>,
        _: u64,
    ) -> Result<(), FindingDenial> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.revoked.load(Ordering::SeqCst) {
            Err(FindingDenial::status_denied(
                "finding retracted after the resolved commit",
            ))
        } else {
            Ok(())
        }
    }
}
