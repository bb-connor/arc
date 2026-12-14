use super::{
    ChioReceipt, ChioReceiptBody, Decision, FederationTreatyAdmissionBinding,
    FederationTreatyVerification, KernelAuthoritySnapshot, KernelError, Keypair,
    RuntimeAdmissionContext, RuntimeAdmissionDecision, RuntimeAdmissionHook, ToolCallAction,
    VerifiedFederationTreatyMaterial,
};
use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleSigner};
use chio_federation::bilateral_dsse::ToolHostSigningKeys;
use std::sync::Arc;

// Shared signed-treaty fixture for kernel unit and SQLite integration tests.
pub(super) struct TreatyDsseAdmissionHook {
    origin: RoleSigner,
    origin_pin: PublicKey,
    snapshot: Arc<KernelAuthoritySnapshot>,
    receipt_pin: PublicKey,
    local_dsse_pin: PublicKey,
}

impl TreatyDsseAdmissionHook {
    pub(super) fn new(
        origin_dsse: Arc<Keypair>,
        snapshot: Arc<KernelAuthoritySnapshot>,
        receipt_pin: PublicKey,
        local_dsse_pin: PublicKey,
    ) -> Self {
        Self {
            origin_pin: origin_dsse.public_key(),
            origin: RoleSigner::new(AuthorityRole::ExemptDsse, origin_dsse),
            snapshot,
            receipt_pin,
            local_dsse_pin,
        }
    }

    pub(super) fn origin_public_key(&self) -> chio_core::PublicKey {
        self.origin_pin.clone()
    }

    pub(super) fn local_public_key(&self) -> chio_core::PublicKey {
        self.local_dsse_pin.clone()
    }

    pub(super) fn extensions(
        source_receipt: &ChioReceipt,
    ) -> Result<chio_federation::bilateral_dsse::BilateralPredicateExtensions, KernelError> {
        let capability_lease_ref = chio_federation::bilateral_dsse::CapabilityLeaseRef {
            lease_id: "lease-bilateral".to_string(),
            issuer: "kernel.org-a".to_string(),
            expires_at_unix_ms: 4_102_444_800_000,
            scope_digest: None,
        };
        let policy_evaluation_summary = chio_federation::bilateral_dsse::PolicyEvaluationSummary {
            server_a_verdict: chio_federation::bilateral_dsse::PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy-a".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            server_b_verdict: chio_federation::bilateral_dsse::PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy-b".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            joint_disposition: Some("allow".to_string()),
        };
        let treaty_binding_ref = chio_federation::bilateral_dsse::TreatyBindingRef {
            treaty_id: "treaty-buyer-vendor".to_string(),
            treaty_scope_sha256: "1".repeat(64),
            ladder_intersection_sha256: "2".repeat(64),
            admission_report_sha256: "3".repeat(64),
            continuation_sha256: "4".repeat(64),
            lineage_bundle_sha256: "5".repeat(64),
            action_class_id: "workflow.destructive.vendor_call".to_string(),
            consistency_model: "totally_ordered".to_string(),
            request_sha256: source_receipt.action.parameter_hash.clone(),
            outcome_sha256: source_receipt.content_hash.clone(),
            local_receipt_sha256: "7".repeat(64),
            remote_receipt_sha256: chio_core::crypto::sha256_hex(
                &chio_core::canonical::canonical_json_bytes(source_receipt)
                    .map_err(|error| KernelError::Internal(error.to_string()))?,
            ),
            lease_refs: vec!["lease-bilateral".to_string()],
            governance_refs: Vec::new(),
            signer_kernel_ids: vec!["kernel.org-a".to_string(), "kernel.org-b".to_string()],
        };
        Ok(
            chio_federation::bilateral_dsse::BilateralPredicateExtensions {
                capability_lease_ref: Some(capability_lease_ref),
                policy_evaluation_summary: Some(policy_evaluation_summary),
                governance_receipt_ref: None,
                consistency_anchor: Some("anchor-live".to_string()),
                consistency_model: Some("totally_ordered".to_string()),
                cross_org_visibility: Some("treaty_only".to_string()),
                treaty_binding_ref: Some(treaty_binding_ref),
            },
        )
    }

    pub(super) fn verified_material(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<VerifiedFederationTreatyMaterial, KernelError> {
        let action = ToolCallAction::from_parameters(context.request.arguments.clone())
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        let slots = self.snapshot.authorities();
        let dsse = slots
            .exempt_dsse()
            .ok_or(KernelError::FederationCosignUnavailable)?;
        let receipt = slots
            .receipt()
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        // This subjectless source predates dispatch. Its content and signer
        // are checked by the portable receipt path before treaty signing.
        let content = b"null";
        let source_receipt = chio_kernel_core::sign_receipt(
            ChioReceiptBody {
                id: format!("source-{}", context.request.request_id),
                timestamp: context.now_unix_secs,
                capability_id: context.request.capability.id.clone(),
                tool_server: context.request.server_id.clone(),
                tool_name: context.request.tool_name.clone(),
                action,
                decision: Some(Decision::Allow),
                receipt_kind: chio_core::receipt::kinds::ReceiptKind::MediatedDecision,
                boundary_class: chio_core::receipt::kinds::BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: chio_core::receipt::kinds::ToolOrigin::CallerExecuted,
                redaction_mode: chio_core::receipt::kinds::RedactionMode::None,
                actor_chain: Vec::new(),
                content_hash: chio_core::crypto::sha256_hex(content),
                policy_hash: "9".repeat(64),
                evidence: Vec::new(),
                metadata: None,
                trust_level: chio_core::receipt::kinds::TrustLevel::default(),
                tenant_id: None,
                signer: self.receipt_pin.id(),
                subject: None,
            },
            &receipt,
            content,
        )
        .map_err(|error| KernelError::ReceiptSigningFailed(format!("treaty source {error:?}")))?;
        let envelope = chio_federation::bilateral_dsse::sign_chio_bilateral_dsse_envelope(
            &source_receipt,
            &self.origin,
            ToolHostSigningKeys {
                dsse,
                receipt: &self.receipt_pin,
            },
            "kernel.org-a",
            "kernel.org-b",
            &context.request.tool_name,
            context.now_unix_ms,
            Self::extensions(&source_receipt)?,
        )
        .map_err(|error| KernelError::Internal(error.to_string()))?;
        let origin_public_key = self.origin_public_key();
        let local_public_key = self.local_public_key();
        VerifiedFederationTreatyMaterial::verify(FederationTreatyVerification {
            envelope: &envelope,
            participant_kernel_ids: ["kernel.org-a", "kernel.org-b"],
            participant_public_keys: [&origin_public_key, &local_public_key],
            request: context.request,
            local_kernel_id: &context.local_kernel_id,
            admission: FederationTreatyAdmissionBinding {
                accepted: true,
                admission_report_sha256: &"3".repeat(64),
                treaty_id: "treaty-buyer-vendor",
                treaty_scope_sha256: &"1".repeat(64),
                ladder_intersection_sha256: &"2".repeat(64),
                action_class_id: "workflow.destructive.vendor_call",
                consistency_model: "totally_ordered",
                co_sign: "bilateral_required",
            },
            now_unix_ms: context.now_unix_ms,
        })
    }
}

impl RuntimeAdmissionHook for TreatyDsseAdmissionHook {
    fn name(&self) -> &str {
        "test-federation-treaty-dsse-admission"
    }

    fn evaluate(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        Ok(
            RuntimeAdmissionDecision::allow_with_verified_treaty_material(
                Some(serde_json::json!({
                    "chio_runtime": {
                        "admission_id": context.request.request_id,
                        "accepted": true,
                        "failure_code": null,
                    }
                })),
                self.verified_material(context)?,
            ),
        )
    }
}
