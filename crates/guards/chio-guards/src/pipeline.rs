//! Guard pipeline -- runs guards in sequence, fail-closed.
//!
//! The pipeline evaluates registered guards in order. If any guard returns
//! `Verdict::Deny` or an error, the pipeline short-circuits and returns
//! `Verdict::Deny`.  Only if all guards return `Verdict::Allow` does the
//! pipeline allow the request.

use chio_core::receipt::metadata::GuardEvidence;
use chio_kernel::{
    Guard, GuardContext, GuardDecision, GuardEvidenceDeclaration, KernelError, ToolServerOutput,
    Verdict,
};

/// A pipeline of guards evaluated in registration order.
///
/// This is the primary integration point for wiring guards into the Chio
/// kernel.  Construct a `GuardPipeline`, add guards, then register it as a
/// single `Guard` on the kernel via `kernel.add_guard(Box::new(pipeline))`.
pub struct GuardPipeline {
    guards: Vec<Box<dyn Guard>>,
}

impl GuardPipeline {
    pub fn new() -> Self {
        Self { guards: Vec::new() }
    }

    pub fn add(&mut self, guard: Box<dyn Guard>) {
        self.guards.push(guard);
    }

    pub fn len(&self) -> usize {
        self.guards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.guards.is_empty()
    }

    /// Create a default pipeline with all implemented guards using their
    /// default configurations.
    pub fn default_pipeline() -> Self {
        let mut pipeline = Self::new();
        pipeline.add(Box::new(crate::ForbiddenPathGuard::new()));
        pipeline.add(Box::new(crate::ShellCommandGuard::new()));
        pipeline.add(Box::new(crate::EgressAllowlistGuard::new()));
        pipeline.add(Box::new(crate::PathAllowlistGuard::new()));
        pipeline.add(Box::new(crate::McpToolGuard::new()));
        pipeline.add(Box::new(crate::SecretLeakGuard::new()));
        pipeline.add(Box::new(crate::PatchIntegrityGuard::new()));
        pipeline
    }
}

impl Default for GuardPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl Guard for GuardPipeline {
    fn name(&self) -> &str {
        "guard-pipeline"
    }

    fn evidence_declaration(&self) -> GuardEvidenceDeclaration {
        GuardEvidenceDeclaration::UNSAFE
    }

    fn evaluate(&self, ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
        let mut final_verdict = Verdict::Allow;
        let mut evidence = Vec::new();
        let mut witness = None;
        for guard in &self.guards {
            match guard.evaluate(ctx) {
                Ok(decision) => {
                    evidence.extend(decision.evidence);
                    if let Some(child_witness) = decision.witness {
                        if witness.is_some() {
                            return Err(KernelError::GuardDenied(format!(
                                "guard \"{}\" returned a duplicate decision-model witness",
                                guard.name()
                            )));
                        }
                        witness = Some(child_witness);
                    }
                    match decision.verdict {
                        Verdict::Allow => continue,
                        Verdict::PendingApproval => {
                            // `PendingApproval` is a sticky escalation state. Keep
                            // iterating so another guard can still short-circuit to
                            // Deny, but propagate the pending verdict up the stack if
                            // no deny occurs.
                            final_verdict = Verdict::PendingApproval;
                        }
                        Verdict::Deny => {
                            evidence.push(GuardEvidence {
                                guard_name: guard.name().to_string(),
                                verdict: false,
                                details: Some(
                                    "action=deny; reason=guard denied request".to_string(),
                                ),
                            });
                            return Ok(GuardDecision {
                                witness,
                                ..GuardDecision::deny(evidence)
                            });
                        }
                    }
                }
                Err(e) => {
                    // Fail closed: guard errors are treated as denials.
                    evidence.push(GuardEvidence {
                        guard_name: guard.name().to_string(),
                        verdict: false,
                        details: Some(format!("action=error; reason=fail-closed; error={e}")),
                    });
                    return Ok(GuardDecision {
                        witness,
                        ..GuardDecision::deny(evidence)
                    });
                }
            }
        }
        Ok(GuardDecision {
            verdict: final_verdict,
            evidence,
            witness,
        })
    }

    fn requires_dispatch_revalidation(&self) -> bool {
        self.guards
            .iter()
            .any(|guard| guard.requires_dispatch_revalidation())
    }

    fn revalidate_required_before_dispatch(&self, ctx: &GuardContext) -> Result<(), KernelError> {
        for guard in &self.guards {
            guard.revalidate_required_before_dispatch(ctx)?;
        }
        Ok(())
    }

    fn revalidate_before_dispatch(&self, ctx: &GuardContext) -> Result<(), KernelError> {
        for guard in &self.guards {
            guard.revalidate_before_dispatch(ctx)?;
        }
        Ok(())
    }

    fn required_finding_status_feed_id(
        &self,
        ctx: &GuardContext,
    ) -> Result<Option<String>, KernelError> {
        let mut required_feed: Option<String> = None;
        for guard in &self.guards {
            let Some(feed_id) = guard.required_finding_status_feed_id(ctx)? else {
                continue;
            };
            if required_feed
                .as_deref()
                .is_some_and(|required| required != feed_id)
            {
                return Err(KernelError::GuardDenied(
                    "Finding memory guards require different status feeds".to_owned(),
                ));
            }
            required_feed = Some(feed_id);
        }
        Ok(required_feed)
    }

    fn validate_output_before_release(
        &self,
        ctx: &GuardContext,
        output: &ToolServerOutput,
    ) -> Result<(), KernelError> {
        for guard in &self.guards {
            guard.validate_output_before_release(ctx, output)?;
        }
        Ok(())
    }

    fn requires_exact_released_output(&self, ctx: &GuardContext) -> bool {
        self.guards
            .iter()
            .any(|guard| guard.requires_exact_released_output(ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
    use chio_core::crypto::{
        AuthorityRole, DisjointRoleKeys, Keypair, RoleKeyResolver, RoleSigner,
    };
    use std::sync::Arc;

    struct AllowGuard;
    impl Guard for AllowGuard {
        fn name(&self) -> &str {
            "allow-all"
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::allow())
        }
    }

    struct DenyGuard;
    impl Guard for DenyGuard {
        fn name(&self) -> &str {
            "deny-all"
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::deny(Vec::new()))
        }
    }

    struct ErrorGuard;
    impl Guard for ErrorGuard {
        fn name(&self) -> &str {
            "error-guard"
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Err(KernelError::Internal("boom".to_string()))
        }
    }

    struct RequiredRevalidationGuard {
        calls: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl Guard for RequiredRevalidationGuard {
        fn name(&self) -> &str {
            "required-revalidation"
        }

        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }

        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::allow())
        }

        fn requires_dispatch_revalidation(&self) -> bool {
            true
        }

        fn revalidate_before_dispatch(&self, _ctx: &GuardContext) -> Result<(), KernelError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    struct OutputValidationGuard {
        calls: std::sync::Arc<std::sync::atomic::AtomicU64>,
        exact: bool,
    }

    impl Guard for OutputValidationGuard {
        fn name(&self) -> &str {
            "output-validation"
        }

        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }

        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(GuardDecision::allow())
        }

        fn validate_output_before_release(
            &self,
            _ctx: &GuardContext,
            _output: &ToolServerOutput,
        ) -> Result<(), KernelError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn requires_exact_released_output(&self, _ctx: &GuardContext) -> bool {
            self.exact
        }
    }

    fn make_ctx() -> (
        chio_kernel::ToolCallRequest,
        chio_core::capability::scope::ChioScope,
        chio_kernel::AgentId,
        chio_kernel::ServerId,
    ) {
        let scope = chio_core::capability::scope::ChioScope::default();
        let server_id = "srv-test".to_string();
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let cap_body = CapabilityTokenBody {
            id: "cap-test".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.id(),
            scope: scope.clone(),
            issued_at: 0,
            expires_at: u64::MAX,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let pins = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, issuer.public_key()),
            (AuthorityRole::Subject, subject),
        ])
        .expect("distinct issuer and subject");
        let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
        let cap = CapabilityToken::sign(cap_body, &signer).expect("sign cap");
        let issuer_pin = pins
            .resolve(AuthorityRole::Capability, &cap.issuer)
            .expect("pinned capability issuer");
        assert!(cap
            .verify_signature(&issuer_pin)
            .expect("verify capability"));
        let subject = pins
            .resolve(AuthorityRole::Subject, &cap.subject)
            .expect("pinned capability subject");
        let agent_id = subject.id().to_hex();

        let request = chio_kernel::ToolCallRequest {
            request_id: "req-test".to_string(),
            capability: cap,
            tool_name: "read_file".to_string(),
            server_id: server_id.clone(),
            agent_id: agent_id.clone(),
            arguments: serde_json::json!({"path": "/app/src/main.rs"}),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        };

        (request, scope, agent_id, server_id)
    }

    #[test]
    fn all_allow_means_pipeline_allows() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(AllowGuard));
        pipeline.add(Box::new(AllowGuard));

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context = GuardContext::new(&request, &scope);
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };

        let result = pipeline.evaluate(&ctx);
        assert!(matches!(
            result,
            Ok(decision) if decision.verdict == Verdict::Allow
        ));
    }

    #[test]
    fn one_deny_means_pipeline_denies() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(AllowGuard));
        pipeline.add(Box::new(DenyGuard));
        pipeline.add(Box::new(AllowGuard));

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context = GuardContext::new(&request, &scope);
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };

        let result = pipeline.evaluate(&ctx).expect("pipeline decision");
        assert_eq!(result.verdict, Verdict::Deny);
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(result.evidence[0].guard_name, "deny-all");
    }

    #[test]
    fn error_treated_as_deny() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(AllowGuard));
        pipeline.add(Box::new(ErrorGuard));

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context = GuardContext::new(&request, &scope);
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };

        let result = pipeline.evaluate(&ctx).expect("pipeline decision");
        assert_eq!(result.verdict, Verdict::Deny);
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(result.evidence[0].guard_name, "error-guard");
        let details = result.evidence[0].details.as_deref().unwrap_or_default();
        assert!(details.contains("fail-closed"), "got: {details}");
    }

    #[test]
    fn empty_pipeline_allows() {
        let pipeline = GuardPipeline::new();

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context = GuardContext::new(&request, &scope);
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };

        let result = pipeline.evaluate(&ctx);
        assert!(matches!(
            result,
            Ok(decision) if decision.verdict == Verdict::Allow
        ));
    }

    #[test]
    fn mixed_pipeline_revalidation_preserves_legacy_child_compatibility() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(RequiredRevalidationGuard {
            calls: std::sync::Arc::clone(&calls),
        }));
        pipeline.add(Box::new(AllowGuard));

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context = GuardContext::new(&request, &scope);
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };

        assert!(pipeline.requires_dispatch_revalidation());
        assert!(pipeline.revalidate_required_before_dispatch(&ctx).is_ok());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(pipeline.revalidate_before_dispatch(&ctx).is_ok());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn pipeline_forwards_exact_output_validation_to_children() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(OutputValidationGuard {
            calls: std::sync::Arc::clone(&calls),
            exact: true,
        }));
        pipeline.add(Box::new(OutputValidationGuard {
            calls: std::sync::Arc::clone(&calls),
            exact: false,
        }));

        let (request, scope, agent_id, server_id) = make_ctx();
        let ctx = {
            let mut constructed_guard_context =
                GuardContext::new(&request, &scope).with_matched_grant_index(Some(0));
            constructed_guard_context.agent_id = &agent_id;
            constructed_guard_context.server_id = &server_id;
            constructed_guard_context
        };
        assert!(pipeline.requires_exact_released_output(&ctx));
        assert!(pipeline
            .validate_output_before_release(
                &ctx,
                &ToolServerOutput::Value(serde_json::json!({"value": "exact"})),
            )
            .is_ok());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    struct WitnessGuard(GuardDecision);
    impl Guard for WitnessGuard {
        fn name(&self) -> &str {
            "witness-guard"
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Ok(self.0.clone())
        }
    }

    fn witness() -> chio_kernel::DecisionModelWitness {
        let witness = chio_kernel::DecisionModelWitness::evaluated(
            chio_core::crypto::sha256_hex(b"decision-model-card"),
            chio_core::crypto::sha256_hex(b"decision-model-artifact"),
            chio_core::receipt::metadata::DecisionModelOutcome::Allow,
            1_413,
        );
        assert!(witness.is_ok(), "{witness:?}");
        witness.unwrap_or_else(|_| unreachable!())
    }

    fn evaluate_pipeline(pipeline: &GuardPipeline) -> Result<GuardDecision, KernelError> {
        let (request, scope, agent_id, server_id) = make_ctx();
        let mut ctx = GuardContext::new(&request, &scope);
        ctx.agent_id = &agent_id;
        ctx.server_id = &server_id;
        pipeline.evaluate(&ctx)
    }

    #[test]
    fn pipeline_carries_a_child_witness() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(AllowGuard));
        pipeline.add(Box::new(WitnessGuard(
            GuardDecision::allow().with_witness(witness()),
        )));
        pipeline.add(Box::new(AllowGuard));

        let result = evaluate_pipeline(&pipeline);
        assert!(
            matches!(
                result,
                Ok(ref decision)
                    if decision.verdict == Verdict::Allow && decision.witness == Some(witness())
            ),
            "{result:?}"
        );
    }

    #[test]
    fn pipeline_refuses_a_second_witness() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(WitnessGuard(
            GuardDecision::allow().with_witness(witness()),
        )));
        pipeline.add(Box::new(WitnessGuard(
            GuardDecision::allow().with_witness(witness()),
        )));

        let result = evaluate_pipeline(&pipeline);
        assert!(
            matches!(
                result,
                Err(KernelError::GuardDenied(ref reason))
                    if reason == "guard \"witness-guard\" returned a duplicate decision-model witness"
            ),
            "{result:?}"
        );
    }

    #[test]
    fn pipeline_deny_after_a_witness_keeps_the_witness() {
        let mut pipeline = GuardPipeline::new();
        pipeline.add(Box::new(WitnessGuard(
            GuardDecision::allow().with_witness(witness()),
        )));
        pipeline.add(Box::new(DenyGuard));

        let result = evaluate_pipeline(&pipeline);
        assert!(
            matches!(
                result,
                Ok(ref decision)
                    if decision.verdict == Verdict::Deny && decision.witness == Some(witness())
            ),
            "{result:?}"
        );
    }
}
