use super::*;
use crate::finding_denial::FindingDenial;
use crate::finding_purchase::*;
use chio_core_types::crypto::PublicKey;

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

// Enrollment is fixed before lookup. A missing enrollment is distinct from
// an explicitly tenantless operation.
pub(super) struct CallerEnrollment {
    pub(super) operation: crate::admission_operation::AdmissionOperationId,
    pub(super) tenant: Option<String>,
    pub(super) usage: PurchaseSubjectUse,
}

pub(super) struct PurchaseVerifier {
    caller: Option<CallerEnrollment>,
    request_bytes: Vec<u8>,
    payer: PublicKey,
    request_id: String,
    capability_id: String,
    purchase: VerifiedFindingPurchase,
    captures: AtomicU64,
}

impl PurchaseVerifier {
    pub(super) fn new(
        payer: PublicKey,
        request: &ToolCallRequest,
        caller: Option<CallerEnrollment>,
        output_digest: String,
        proof: VerifiedFindingStatusProof,
    ) -> Result<Self, Box<dyn std::error::Error>> {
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
        Ok(Self {
            payer,
            caller,
            request_bytes: canonical_json_bytes(request)?,
            request_id: request.request_id.clone(),
            capability_id: request.capability.id.clone(),
            purchase,
            captures: AtomicU64::new(0),
        })
    }

    /// Capture fences the kernel handed to this host.
    pub(super) fn captures(&self) -> u64 {
        self.captures.load(Ordering::SeqCst)
    }
}

impl FindingPurchaseVerifier for PurchaseVerifier {
    fn resolve_caller(
        &self,
        binding: &FindingCallerBinding<'_>,
        usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        let enrolled = self.caller.as_ref().ok_or_else(|| {
            FindingDenial::unavailable(
                "publication has no independent operation and tenant enrollment",
            )
        })?;
        let request = binding.request;
        let mismatch = || FindingDenial::binding_mismatch("publication caller binding differs");
        if usage != enrolled.usage
            || binding.tenant_id != enrolled.tenant.as_deref()
            || binding.durable_operation_id != enrolled.operation.as_str()
            || request.request_id != self.request_id
            || request.capability.id != self.capability_id
            || request.agent_id != self.payer.id().to_hex()
            || binding.admission.subject() != self.payer.id()
            || !binding
                .admission
                .matches_verified_token_body(&request.capability)
            || canonical_json_bytes(request).map_err(|_| mismatch())? != self.request_bytes
        {
            return Err(mismatch());
        }
        let [grant] = binding.admission.scope().grants.as_slice() else {
            return Err(mismatch());
        };
        let marked =
            crate::kernel::purchase_gate::purchase_marked_grant(grant)?.ok_or_else(mismatch)?;
        if marked.marker.finding_id != self.purchase.finding_id
            || marked.marker.listing_id != self.purchase.listing_id
            || marked.expected_output_digest != self.purchase.payload_sha256
            || self.purchase.payer_key_hex != self.payer.to_text()
        {
            return Err(mismatch());
        }
        Ok(self.payer.clone())
    }

    fn verify_purchase(
        &self,
        _: &FindingCallerBinding<'_>,
        view: &FindingPurchaseContextView<'_>,
    ) -> Result<VerifiedFindingPurchase, FindingDenial> {
        if view.caller_subject != self.payer.id()
            || view.capability.id != self.capability_id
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
        caller: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        _usage: PurchaseSubjectUse,
    ) -> Result<PublicKey, FindingDenial> {
        // The fixture keeps one buyer for both admission and replay.
        if caller.request.request_id != self.request_id
            || caller.admission.id() != self.capability_id
            || purchase != &self.purchase
            || caller.admission.subject() != self.payer.id()
        {
            return Err(FindingDenial::binding_mismatch(
                "publication payer binding differs",
            ));
        }
        Ok(self.payer.clone())
    }

    fn verify_funding(
        &self,
        binding: &FindingCallerBinding<'_>,
        purchase: &VerifiedFindingPurchase,
        caller: &PublicKey,
    ) -> Result<FindingPoolFunding, FindingDenial> {
        if caller != &self.payer
            || purchase != &self.purchase
            || self.caller.as_ref().is_some_and(|enrolled| {
                binding.durable_operation_id != enrolled.operation.as_str()
                    || binding.tenant_id != enrolled.tenant.as_deref()
            })
        {
            return Err(FindingDenial::binding_mismatch(
                "publication funding binding differs",
            ));
        }
        // The payment rail cannot attest to this operation's funding source.
        Err(FindingDenial::unavailable(
            "publication fixture lacks an authenticated funding decision",
        ))
    }

    fn verify_purchase_admission(
        &self,
        _: &FindingCallerBinding<'_>,
        _: &FindingPurchaseContextView<'_>,
        _: &VerifiedFindingPurchase,
        _: u64,
    ) -> Result<(), FindingDenial> {
        Ok(())
    }
    fn mark_capture_pending(
        &self,
        caller: &FindingCallerBinding<'_>,
        verified: &VerifiedFindingPurchase,
        _: u64,
    ) -> Result<(), FindingDenial> {
        // The kernel hands over its own admitted purchase with the attached
        // status proof, under the bound caller of this operation.
        if verified != &self.purchase
            || verified.status_proof.is_none()
            || caller.request.request_id != self.request_id
            || caller.admission.subject() != self.payer.id()
        {
            return Err(FindingDenial::binding_mismatch(
                "publication capture binding differs",
            ));
        }
        self.captures.fetch_add(1, Ordering::SeqCst);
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
