//! One-use binding for a single evaluation operation. Possession of a request,
//! nonce or snapshot alone cannot establish its original authority.

use std::ptr;
use std::sync::Arc;

use crate::admission_operation::{
    BoundedAdmissionText, LOCAL_SYSTEM_TENANT_ID, MAX_ADMISSION_TENANT_BYTES,
};
use crate::execution_nonce::SignedExecutionNonce;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::{ChioKernel, KernelError};
use crate::ToolCallRequest;

mod local;
pub(in crate::kernel) use local::LocalToolCalls;

#[derive(PartialEq, Eq)]
pub(super) enum EvaluationPurpose {
    Evaluate,
    PreflightReservation,
    CallerReservation,
    CallerStart,
    AuthenticatedManifest,
}

#[derive(PartialEq, Eq)]
struct SessionBinding<'a> {
    session_id: &'a crate::SessionId,
    anchor_id: &'a str,
    auth_epoch: u64,
}

enum Input<'a> {
    Request(&'a ToolCallRequest),
    Session(&'a ToolCallRequest, SessionBinding<'a>),
    Start(&'a SignedExecutionNonce, &'a serde_json::Value),
}

/// Original in-process selection for one operation on the exact borrowed inputs.
/// Only fresh local preflight or a boot-enrolled local call can issue one here.
/// It cannot supply an authenticated session, caller start or retained operation.
#[must_use]
pub struct OriginalEvaluationAuthority<'a> {
    owner: &'a ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    tenant: ReceiptTenant<'a>,
    purpose: EvaluationPurpose,
    input: Input<'a>,
}

impl ChioKernel {
    /// Begin a new, standalone local reservation. This is a mint-only boundary.
    /// No caller selects an authority, tenant or signer, and no presented nonce
    /// can turn this into a resume or dispatch operation.
    pub fn reserve_local_mediated_call(
        &self,
        request: &ToolCallRequest,
    ) -> Result<crate::ToolCallResponse, KernelError> {
        self.require_local_mediated_scope(&request.request_id)?;
        let snapshot = self.authority_snapshot();
        let original = OriginalEvaluationAuthority {
            owner: self,
            snapshot: &snapshot,
            tenant: ReceiptTenant::LocalSystem,
            purpose: EvaluationPurpose::PreflightReservation,
            input: Input::Request(request),
        };
        self.authorize_tool_call_reserving_blocking_with_metadata(original, request, None)
    }
}

impl<'a> OriginalEvaluationAuthority<'a> {
    pub(super) fn for_request(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        purpose: EvaluationPurpose,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(kernel, purpose, Input::Request(request))
    }

    /// Compare the current session coordinates supplied after the wrapper
    /// checks lineage. Only the retained selection can supply the tenant.
    pub(super) fn for_session_request(
        self,
        kernel: &ChioKernel,
        request: &ToolCallRequest,
        session_id: &crate::SessionId,
        anchor_id: &str,
        auth_epoch: u64,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(
            kernel,
            EvaluationPurpose::AuthenticatedManifest,
            Input::Session(
                request,
                SessionBinding {
                    session_id,
                    anchor_id,
                    auth_epoch,
                },
            ),
        )
    }

    pub(super) fn for_start(
        self,
        kernel: &ChioKernel,
        nonce: &SignedExecutionNonce,
        arguments: &serde_json::Value,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        self.consume(
            kernel,
            EvaluationPurpose::CallerStart,
            Input::Start(nonce, arguments),
        )
    }

    fn consume(
        self,
        kernel: &ChioKernel,
        purpose: EvaluationPurpose,
        observed: Input<'_>,
    ) -> Result<super::EvaluationAuthority<'a>, KernelError> {
        let exact = match (self.input, observed) {
            (Input::Request(original), Input::Request(request)) => {
                matches!(
                    purpose,
                    EvaluationPurpose::Evaluate
                        | EvaluationPurpose::PreflightReservation
                        | EvaluationPurpose::CallerReservation
                ) && ptr::eq(original, request)
            }
            (Input::Session(original, retained), Input::Session(request, current)) => {
                ptr::eq(original, request)
                    && retained == current
                    && matches!(self.tenant, ReceiptTenant::Authenticated(_))
            }
            (Input::Start(original, args), Input::Start(nonce, arguments)) => {
                ptr::eq(original, nonce) && ptr::eq(args, arguments)
            }
            _ => false,
        };
        if !ptr::eq(self.owner, kernel) || self.purpose != purpose || !exact {
            return Err(KernelError::DurableAdmission(
                "original evaluation authority does not match this operation".into(),
            ));
        }
        if let ReceiptTenant::Authenticated(tenant) = self.tenant {
            if tenant == LOCAL_SYSTEM_TENANT_ID {
                return Err(
                    crate::admission_operation::AdmissionOperationError::ReservedLocalSystemTenant
                        .into(),
                );
            }
            BoundedAdmissionText::<MAX_ADMISSION_TENANT_BYTES>::try_new(
                "authenticated_tenant_id",
                tenant,
            )?;
        }
        Ok(super::EvaluationAuthority {
            snapshot: self.snapshot,
            tenant: self.tenant,
        })
    }
}

fn plain_evaluation_scope(
    server: &str,
    tool: &str,
    max_invocations: Option<u32>,
) -> chio_core_types::capability::scope::ChioScope {
    use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};

    ChioScope {
        grants: vec![ToolGrant {
            server_id: server.into(),
            tool_name: tool.into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

#[cfg(test)]
impl<'a> OriginalEvaluationAuthority<'a> {
    /// The private AP23 fixture owns these two local, single-use attempts.
    /// This admits neither a vote nor any caller-selected request or tenant.
    pub(in crate::kernel) fn for_test_local_singular_refusal(
        attempt: crate::kernel::tests::SingularRefusal<'a>,
    ) -> Self {
        let (owner, snapshot, request) = attempt.into_parts();
        Self {
            owner,
            snapshot,
            tenant: ReceiptTenant::LocalSystem,
            purpose: EvaluationPurpose::Evaluate,
            input: Input::Request(request),
        }
    }

    /// Bind one local cumulative attempt to the original enrollment. Only
    /// evaluation can decide whether a proposal or its votes allow dispatch.
    pub(in crate::kernel) fn for_test_cumulative_evaluation(
        owner: &'a ChioKernel,
        snapshot: &'a Arc<KernelAuthoritySnapshot>,
        request: &'a ToolCallRequest,
        verified: &chio_kernel_core::VerifiedCapability,
        enrollment: &crate::kernel::admission_coordinator::TestAdmissionEnrollment,
    ) -> Result<Self, KernelError> {
        // The direct begin/release and nested fixtures have no such handle.
        if !matches!(
            request.request_id.as_str(),
            "threshold-issuance-request"
                | "cumulative-approval-dispatch"
                | "cumulative-below-threshold"
                | "cumulative-guard-denial"
        ) || !verified.matches_verified_token_body(&request.capability)
        {
            return Err(KernelError::DurableAdmission(
                "cumulative evaluation requires an enrolled local attempt".into(),
            ));
        }
        // The registry checks the original owner slots, scope, subject,
        // signed capability and permitted attachment for this operation.
        enrollment.require_cumulative_enrollment(owner, snapshot, request, verified)?;

        crate::request_matching::check_subject_binding(&request.capability, &request.agent_id)?;
        let now = owner.read_authority_time()?.as_secs();
        let checked = owner
            .verify_capability_full_pre_admit_typed(snapshot, &request.capability, None, now)
            .map_err(|error| KernelError::DurableAdmission(error.deny_reason()))?;
        if !verified.same_verified_body(&checked)
            || !Arc::ptr_eq(snapshot, &owner.authority_snapshot())
        {
            return Err(KernelError::DurableAdmission(
                "cumulative evaluation differs from the original admission".into(),
            ));
        }
        Ok(Self {
            owner,
            snapshot,
            tenant: ReceiptTenant::LocalSystem,
            purpose: EvaluationPurpose::Evaluate,
            input: Input::Request(request),
        })
    }

    fn verify_test_request(
        owner: &ChioKernel,
        snapshot: &Arc<KernelAuthoritySnapshot>,
        request: &ToolCallRequest,
        tenant: ReceiptTenant<'_>,
    ) -> Result<
        (
            chio_kernel_core::VerifiedCapability,
            chio_core_types::capability::attenuation::ScopeHash,
        ),
        KernelError,
    > {
        use chio_core_types::capability::attenuation::scope_hash;
        use chio_core_types::crypto::AuthorityRole;

        // Enrollment checks ownership once. Consumption uses only the
        // supplied Arc, even if the installation changes afterwards.
        if !Arc::ptr_eq(snapshot, &owner.authority_snapshot()) {
            return Err(KernelError::DurableAdmission(
                "evaluation fixture requires the owner's original snapshot".into(),
            ));
        }
        if let ReceiptTenant::Authenticated(id) = tenant {
            if id == LOCAL_SYSTEM_TENANT_ID {
                return Err(
                    crate::admission_operation::AdmissionOperationError::ReservedLocalSystemTenant
                        .into(),
                );
            }
            BoundedAdmissionText::<MAX_ADMISSION_TENANT_BYTES>::try_new(
                "authenticated_tenant_id",
                id,
            )?;
        }

        let token = &request.capability;
        if request.execution_nonce.is_some()
            || request.threshold_approval_proposal.is_some()
            || request.approval_token.is_some()
            || !request.approval_tokens.is_empty()
            || request.dpop_proof.is_some()
            || request.governed_intent.is_some()
            || request.supplemental_authorization.is_some()
            || request.declassification_grant.is_some()
            || request.model_metadata.is_some()
            || request.federated_origin_kernel_id.is_some()
            || !token.delegation_chain.is_empty()
            || !token.caveats.is_empty()
            || token.scope_attenuations.is_some()
            || token.attenuation_proof.is_some()
            || token.aggregate_invocation_budget.is_some()
            || token.budget_share_bps.is_some()
        {
            return Err(KernelError::DurableAdmission(
                "evaluation fixture requires a plain direct local request".into(),
            ));
        }
        let (_, issuer) = snapshot
            .authorities()
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Capability)
            .ok_or(KernelError::UntrustedIssuer)?;
        if token.issuer != issuer.id()
            || !snapshot
                .current_capability_issuer(&token.issuer)
                .is_some_and(|pin| pin.as_bytes() == issuer.as_bytes())
        {
            return Err(KernelError::UntrustedIssuer);
        }
        let root = snapshot
            .trusted_scope_hash(&issuer.id())
            .ok_or(KernelError::UntrustedIssuer)?;
        // Full admission verifies the signed wrapper under the selected
        // Capability role and enforces the issuer's independent scope pin.
        let now = owner.read_authority_time()?.as_secs();
        let verified = owner
            .verify_capability_full_pre_admit_typed(snapshot, token, None, now)
            .map_err(|error| KernelError::DurableAdmission(error.deny_reason()))?;
        if verified.issuer() != issuer.id()
            || verified.subject() != token.subject
            || !verified.matches_verified_token_body(token)
            || !scope_hash(verified.scope()).is_ok_and(|hash| hash == root)
        {
            return Err(KernelError::DurableAdmission(
                "evaluation fixture capability differs from its full admission".into(),
            ));
        }
        crate::request_matching::check_time_bounds(token, verified.evaluated_at())?;
        crate::request_matching::check_subject_binding(token, &request.agent_id)?;
        Ok((verified, root))
    }

    /// Enroll one plain local test request before the first mutation. The
    /// fixture supplies the original selection and independent tenant. Never
    /// recreate this evidence for a retained attempt or after rotation.
    pub(in crate::kernel) fn for_test_evaluation(
        owner: &'a ChioKernel,
        snapshot: &'a Arc<KernelAuthoritySnapshot>,
        request: &'a ToolCallRequest,
        tenant: ReceiptTenant<'a>,
    ) -> Result<Self, KernelError> {
        use chio_core_types::capability::attenuation::scope_hash;

        let (verified, root) = Self::verify_test_request(owner, snapshot, request, tenant)?;
        let [grant] = verified.scope().grants.as_slice() else {
            return Err(KernelError::DurableAdmission(
                "evaluation fixture requires one invocation grant".into(),
            ));
        };
        let expected = plain_evaluation_scope(
            &request.server_id,
            &request.tool_name,
            grant.max_invocations,
        );
        if !matches!(grant.max_invocations, None | Some(1))
            || !scope_hash(&expected).is_ok_and(|hash| hash == root)
        {
            return Err(KernelError::DurableAdmission(
                "evaluation fixture capability differs from its full admission".into(),
            ));
        }
        Ok(Self {
            owner,
            snapshot,
            tenant,
            purpose: EvaluationPurpose::Evaluate,
            input: Input::Request(request),
        })
    }

    /// Capture this non-session adapter's local selection before the fixture
    /// signs its request. Only its exact plain request can consume the binding.
    pub(crate) fn for_test_local_blocking_adapter(
        owner: &'a ChioKernel,
        snapshot: &'a Arc<KernelAuthoritySnapshot>,
        subject: chio_core_types::crypto::KeyId,
    ) -> impl FnOnce(&'a ToolCallRequest) -> Result<Self, KernelError> + 'a {
        let tenant = ReceiptTenant::LocalSystem;
        move |request| {
            if request.request_id != "adapter-request"
                || request.server_id != "blocking-adapter"
                || request.tool_name != "work"
                || request.arguments != serde_json::json!({"record": "R2-007"})
                || request.capability.id != "adapter-capability"
                || request.capability.subject != subject
                || snapshot
                    .authorities()
                    .slot_keys()
                    .any(|(_, key)| key.id() == subject)
                || !matches!(request.capability.scope.grants.as_slice(), [grant] if grant.max_invocations.is_none())
            {
                return Err(KernelError::DurableAdmission(
                    "blocking adapter fixture request differs from the original local profile"
                        .into(),
                ));
            }
            Self::for_test_evaluation(owner, snapshot, request, tenant)
        }
    }

    /// Pre-mutation evidence for an already enrolled local monetary fixture.
    /// The enrollment checks the complete ordered profile and request. Only
    /// evaluation may choose the grant, invoke guards or reserve a budget.
    pub(in crate::kernel) fn for_test_budgeted_evaluation(
        owner: &'a ChioKernel,
        snapshot: &'a Arc<KernelAuthoritySnapshot>,
        request: &'a ToolCallRequest,
        policy: &chio_core_types::capability::scope::ChioScope,
        enrollment: &crate::kernel::admission_coordinator::TestAdmissionEnrollment,
    ) -> Result<Self, KernelError> {
        use chio_core_types::capability::attenuation::scope_hash;

        let tenant = ReceiptTenant::LocalSystem;
        let (verified, root) = Self::verify_test_request(owner, snapshot, request, tenant)?;
        if !scope_hash(policy).is_ok_and(|hash| hash == root) {
            return Err(KernelError::DurableAdmission(
                "budgeted evaluation policy differs from the installed scope".into(),
            ));
        }
        enrollment.require_budgeted_enrollment(owner, snapshot, request, &verified)?;
        Ok(Self {
            owner,
            snapshot,
            tenant,
            purpose: EvaluationPurpose::Evaluate,
            input: Input::Request(request),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_nonce::{mint_execution_nonce, ExecutionNonceConfig, NonceBinding};
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use crate::kernel::{
        KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
    };
    use chio_core_types::capability::attenuation::scope_hash;
    use chio_core_types::capability::scope::ChioScope;
    use chio_core_types::crypto::{AuthorityRole, Keypair};
    use chio_core_types::receipt::decision::ToolCallAction;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn kernel() -> TestResult<ChioKernel> {
        kernel_for_policy(Some(&plain_evaluation_scope("docs", "read", None)))
    }

    pub(super) fn kernel_for_policy(policy: Option<&ChioScope>) -> TestResult<ChioKernel> {
        let roles = KernelAuthorities::derive_local(&LocalRootSeed::new([61; 32]))?;
        let mut roots = std::collections::BTreeMap::new();
        if let Some(policy) = policy {
            let issuer = roles
                .key_id(AuthorityRole::Capability)
                .ok_or(KernelError::UntrustedIssuer)?;
            roots.insert(issuer, scope_hash(policy)?);
        }
        Ok(ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(roles),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: roots,
                max_delegation_depth: 5,
                policy_hash: chio_core::sha256_hex(b"original-evaluation-test"),
                allow_sampling: false,
                allow_sampling_tool_use: false,
                allow_elicitation: false,
                max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
                max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
                require_web3_evidence: false,
                allow_ephemeral_receipt_log: true,
                allow_ephemeral_revocation_store: true,
                checkpoint_batch_size: 0,
                retention_config: None,
                memory_budget: crate::MemoryBudgetConfig::defaults(),
                deadlines: crate::HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?)
    }

    fn request(kernel: &ChioKernel) -> TestResult<ToolCallRequest> {
        request_for_scope(kernel, plain_evaluation_scope("docs", "read", None))
    }

    fn request_for_scope(kernel: &ChioKernel, scope: ChioScope) -> TestResult<ToolCallRequest> {
        let subject = Keypair::generate().public_key();
        Ok(ToolCallRequest {
            request_id: "original-evaluation".into(),
            capability: kernel.issue_capability(&subject, scope, 300)?,
            tool_name: "read".into(),
            server_id: "docs".into(),
            agent_id: subject.id().to_hex(),
            arguments: serde_json::json!({"page": 1}),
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
        })
    }

    #[test]
    fn evaluation_fixture_checks_local_ownership_and_retains_the_original_selection() -> TestResult
    {
        use EvaluationPurpose::{Evaluate, PreflightReservation};

        let owner = kernel()?;
        let other = kernel()?;
        let snapshot = owner.authority_snapshot();
        let foreign = other.authority_snapshot();
        let request = request(&owner)?;
        // Identical key material in two installations cannot transfer ownership.
        assert_eq!(snapshot.dispatch_id(), foreign.dispatch_id());
        assert!(OriginalEvaluationAuthority::for_test_evaluation(
            &owner,
            &foreign,
            &request,
            ReceiptTenant::LocalSystem,
        )
        .is_err());
        let enroll = || {
            OriginalEvaluationAuthority::for_test_evaluation(
                &owner,
                &snapshot,
                &request,
                ReceiptTenant::LocalSystem,
            )
        };
        assert!(enroll()?.for_request(&other, &request, Evaluate).is_err());
        assert!(enroll()?
            .for_request(&owner, &request.clone(), Evaluate)
            .is_err());
        assert!(enroll()?
            .for_request(&owner, &request, PreflightReservation)
            .is_err());
        let original = enroll()?;
        let replacement = owner.reload_authorities(
            &snapshot,
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [62; 32],
            ))?),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        )?;
        assert!(enroll().is_err());
        let selected = original.for_request(&owner, &request, Evaluate)?;
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert!(!Arc::ptr_eq(selected.snapshot, &replacement));
        assert_eq!(selected.checked_session_tenant(&owner, None)?, None);
        Ok(())
    }

    #[test]
    fn evaluation_fixture_requires_the_independent_scope_and_signed_local_subject() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        let other_policy = plain_evaluation_scope("docs", "write", None);
        for policy in [None, Some(&other_policy)] {
            let unqualified = kernel_for_policy(policy)?;
            let original = unqualified.authority_snapshot();
            assert_eq!(snapshot.dispatch_id(), original.dispatch_id());
            assert!(OriginalEvaluationAuthority::for_test_evaluation(
                &unqualified,
                &original,
                &request,
                ReceiptTenant::LocalSystem,
            )
            .is_err());
        }
        let refused = |candidate: &ToolCallRequest| {
            OriginalEvaluationAuthority::for_test_evaluation(
                &owner,
                &snapshot,
                candidate,
                ReceiptTenant::LocalSystem,
            )
            .is_err()
        };
        assert!(!refused(&request));
        let mut changed = request.clone();
        changed.agent_id = Keypair::generate().public_key().id().to_hex();
        assert!(refused(&changed));
        let mut changed = request.clone();
        changed.tool_name = "write".into();
        assert!(refused(&changed));
        let mut changed = request.clone();
        changed.federated_origin_kernel_id = Some("remote".into());
        assert!(refused(&changed));

        let mut body = request.capability.body();
        body.expires_at -= 1;
        let signed = chio_core_types::capability::token::CapabilityToken::sign(
            body,
            snapshot.authorities().capability(),
        )?;
        let mut changed = request.clone();
        changed.capability.signature = signed.signature;
        assert!(refused(&changed));
        Ok(())
    }

    #[test]
    fn evaluation_fixture_never_converts_an_authenticated_tenant_to_local() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        for tenant in ["", " padded", LOCAL_SYSTEM_TENANT_ID] {
            assert!(OriginalEvaluationAuthority::for_test_evaluation(
                &owner,
                &snapshot,
                &request,
                ReceiptTenant::Authenticated(tenant),
            )
            .is_err());
        }
        let original = OriginalEvaluationAuthority::for_test_evaluation(
            &owner,
            &snapshot,
            &request,
            ReceiptTenant::Authenticated("tenant-a"),
        )?;
        let authority = original.for_request(&owner, &request, EvaluationPurpose::Evaluate)?;
        assert!(matches!(
            authority.tenant,
            ReceiptTenant::Authenticated("tenant-a")
        ));
        assert!(authority.checked_session_tenant(&owner, None).is_err());
        Ok(())
    }

    #[test]
    fn evaluation_fixture_requires_the_exact_original_invocation_limit() -> TestResult {
        let once = plain_evaluation_scope("docs", "read", Some(1));
        let owner = kernel_for_policy(Some(&once))?;
        let snapshot = owner.authority_snapshot();
        let request = request_for_scope(&owner, once)?;
        let original = OriginalEvaluationAuthority::for_test_evaluation(
            &owner,
            &snapshot,
            &request,
            ReceiptTenant::LocalSystem,
        )?;
        let selected = original.for_request(&owner, &request, EvaluationPurpose::Evaluate)?;
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert_eq!(request.capability.scope.grants[0].max_invocations, Some(1));

        // Both kernels use the same Capability key, but the invocation
        // ceiling is part of the policy pinned before issuance.
        let unbounded = kernel()?;
        assert!(OriginalEvaluationAuthority::for_test_evaluation(
            &unbounded,
            &unbounded.authority_snapshot(),
            &request,
            ReceiptTenant::LocalSystem,
        )
        .is_err());
        let two = plain_evaluation_scope("docs", "read", Some(2));
        let unsupported = kernel_for_policy(Some(&two))?;
        let unsupported_request = request_for_scope(&unsupported, two)?;
        assert!(OriginalEvaluationAuthority::for_test_evaluation(
            &unsupported,
            &unsupported.authority_snapshot(),
            &unsupported_request,
            ReceiptTenant::LocalSystem,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn budgeted_evaluation_requires_the_ordered_policy_and_original_enrollment() -> TestResult {
        use crate::admission_operation::{AdmissionRecoveryError, AdmissionRecoveryFailureKind};
        use crate::kernel::admission_coordinator::TestAdmissionEnrollment;

        let mut policy = plain_evaluation_scope("durable-server", "mutate", Some(1));
        policy
            .grants
            .extend(plain_evaluation_scope("durable-server", "mutate", None).grants);
        let owner = kernel_for_policy(Some(&policy))?;
        let snapshot = owner.authority_snapshot();
        let mut request = request_for_scope(&owner, policy.clone())?;
        request.request_id = "durable-grant-fallback".into();
        request.server_id = "durable-server".into();
        request.tool_name = "mutate".into();
        request.arguments = serde_json::json!({"path": "/app/src/main.rs"});

        let (verified, root) = OriginalEvaluationAuthority::verify_test_request(
            &owner,
            &snapshot,
            &request,
            ReceiptTenant::LocalSystem,
        )?;
        assert_eq!(scope_hash(&policy)?, root);
        assert!(verified.matches_verified_token_body(&request.capability));
        assert!(OriginalEvaluationAuthority::for_test_evaluation(
            &owner,
            &snapshot,
            &request,
            ReceiptTenant::LocalSystem,
        )
        .is_err());

        let empty = TestAdmissionEnrollment::empty();
        let enroll = |scope: &ChioScope| {
            OriginalEvaluationAuthority::for_test_budgeted_evaluation(
                &owner, &snapshot, &request, scope, &empty,
            )
        };
        let mut reversed = policy.clone();
        reversed.grants.reverse();
        assert!(matches!(
            enroll(&reversed),
            Err(KernelError::DurableAdmission(reason))
                if reason == "budgeted evaluation policy differs from the installed scope"
        ));
        assert!(matches!(
            enroll(&policy),
            Err(KernelError::AdmissionRecovery(failure))
                if matches!(failure.as_ref(), AdmissionRecoveryError::Item {
                    kind: AdmissionRecoveryFailureKind::ContractChanged,
                    detail,
                } if detail == "durable admission signing identity changed")
        ));
        Ok(())
    }

    #[test]
    fn exact_request_owner_and_operation_survive_rotation() -> TestResult {
        use EvaluationPurpose::*;
        let owner = kernel()?;
        let other = kernel()?;
        let request = request(&owner)?;
        let original = owner.authority_snapshot();
        let pin = |purpose| OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &original,
            tenant: ReceiptTenant::LocalSystem,
            purpose,
            input: Input::Request(&request),
        };
        let retained = pin(Evaluate);
        let current = owner.reload_authorities(
            &original,
            Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
                [62; 32],
            ))?),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        )?;
        assert_ne!(original.dispatch_id(), current.dispatch_id());
        let selected = retained.for_request(&owner, &request, Evaluate)?;
        assert!(Arc::ptr_eq(selected.snapshot, &original));
        assert!(!Arc::ptr_eq(selected.snapshot, &current));
        assert!(matches!(selected.tenant, ReceiptTenant::LocalSystem));
        assert!(pin(Evaluate)
            .for_request(&other, &request, Evaluate)
            .is_err());
        assert!(pin(Evaluate)
            .for_request(&owner, &request.clone(), Evaluate)
            .is_err());
        assert!(pin(CallerStart)
            .for_request(&owner, &request, CallerStart)
            .is_err());
        for purpose in [PreflightReservation, CallerReservation, CallerStart] {
            assert!(pin(Evaluate)
                .for_request(&owner, &request, purpose)
                .is_err());
        }
        assert!(pin(PreflightReservation)
            .for_request(&owner, &request, CallerReservation)
            .is_err());
        Ok(())
    }

    #[test]
    fn original_tenant_is_validated_without_local_fallback() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        for tenant in [
            "",
            " tenant",
            "tenant ",
            "a\nb",
            LOCAL_SYSTEM_TENANT_ID,
            &"x".repeat(MAX_ADMISSION_TENANT_BYTES + 1),
        ] {
            let pin = OriginalEvaluationAuthority {
                owner: &owner,
                snapshot: &snapshot,
                tenant: ReceiptTenant::Authenticated(tenant),
                purpose: EvaluationPurpose::CallerReservation,
                input: Input::Request(&request),
            };
            assert!(matches!(
                pin.for_request(&owner, &request, EvaluationPurpose::CallerReservation),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn manifest_requires_the_original_request_and_current_session_anchor() -> TestResult {
        use chio_core_types::session::{OAuthBearerFederatedClaims, OAuthBearerSessionAuthInput};
        use EvaluationPurpose::{AuthenticatedManifest, Evaluate};

        let owner = kernel()?;
        let request = request(&owner)?;
        let snapshot = owner.authority_snapshot();
        let id = owner.open_session(request.agent_id.clone(), Vec::new())?;
        let auth = |subject: &str| {
            crate::SessionAuthContext::streamable_http_oauth_bearer_with_claims(
                OAuthBearerSessionAuthInput {
                    principal: None,
                    issuer: None,
                    subject: Some(subject.into()),
                    audience: None,
                    scopes: Vec::new(),
                    federated_claims: OAuthBearerFederatedClaims {
                        tenant_id: Some("tenant-a".into()),
                        ..Default::default()
                    },
                    enterprise_identity: None,
                    token_fingerprint: None,
                    origin: None,
                },
            )
        };
        owner.set_session_auth_context(&id, auth("first"))?;
        let anchor = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        let pin = || OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &snapshot,
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            purpose: AuthenticatedManifest,
            input: Input::Session(
                &request,
                SessionBinding {
                    session_id: &id,
                    anchor_id: anchor.id(),
                    auth_epoch: anchor.auth_epoch(),
                },
            ),
        };
        let epoch = anchor.auth_epoch();
        let selected = pin().for_session_request(&owner, &request, &id, anchor.id(), epoch)?;
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert_eq!(
            selected
                .checked_session_tenant(&owner, Some(&id))?
                .as_deref(),
            Some("tenant-a")
        );
        let other = crate::SessionId::new("different-session");
        assert!(pin()
            .for_session_request(&owner, &request, &other, anchor.id(), epoch)
            .is_err());
        assert!(pin()
            .for_session_request(&owner, &request.clone(), &id, anchor.id(), epoch)
            .is_err());
        assert!(pin().for_request(&owner, &request, Evaluate).is_err());
        let wrong_route = OriginalEvaluationAuthority {
            input: Input::Request(&request),
            ..pin()
        };
        assert!(wrong_route
            .for_request(&owner, &request, AuthenticatedManifest)
            .is_err());
        let ordinary = OriginalEvaluationAuthority {
            purpose: Evaluate,
            input: Input::Request(&request),
            ..pin()
        };
        assert!(ordinary
            .for_session_request(&owner, &request, &id, anchor.id(), epoch)
            .is_err());
        let local = OriginalEvaluationAuthority {
            tenant: ReceiptTenant::LocalSystem,
            ..pin()
        };
        assert!(local
            .for_session_request(&owner, &request, &id, anchor.id(), epoch)
            .is_err());

        // A new authentication epoch for the same tenant cannot reuse the pin.
        owner.set_session_auth_context(&id, auth("second"))?;
        let next = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        assert_ne!(next.id(), anchor.id());
        assert!(next.auth_epoch() > epoch);
        for (anchor_id, auth_epoch) in [
            (next.id(), epoch),
            (anchor.id(), next.auth_epoch()),
            (next.id(), next.auth_epoch()),
        ] {
            assert!(matches!(
                pin().for_session_request(&owner, &request, &id, anchor_id, auth_epoch),
                Err(KernelError::DurableAdmission(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn caller_start_binds_both_original_objects() -> TestResult {
        let owner = kernel()?;
        let snapshot = owner.authority_snapshot();
        let request = request(&owner)?;
        let arguments = &request.arguments;
        let nonce = mint_execution_nonce(
            &snapshot,
            NonceBinding {
                subject_id: request.agent_id.clone(),
                request_id: request.request_id.clone(),
                capability_id: request.capability.id.clone(),
                tool_server: request.server_id.clone(),
                tool_name: request.tool_name.clone(),
                parameter_hash: ToolCallAction::from_parameters(arguments.clone())?.parameter_hash,
            },
            &ExecutionNonceConfig::default(),
            1_700_000_000,
        )?;
        let pin = |purpose| OriginalEvaluationAuthority {
            owner: &owner,
            snapshot: &snapshot,
            tenant: ReceiptTenant::Authenticated("tenant-a"),
            purpose,
            input: Input::Start(&nonce, arguments),
        };
        let start = || pin(EvaluationPurpose::CallerStart);
        let other = kernel()?;
        assert!(start().for_start(&other, &nonce, arguments).is_err());
        let id = owner.open_session(request.agent_id.clone(), Vec::new())?;
        let anchor = owner.with_session(&id, |session| Ok(session.session_anchor()))?;
        assert!(start()
            .for_session_request(&owner, &request, &id, anchor.id(), anchor.auth_epoch())
            .is_err());
        let session_pin = OriginalEvaluationAuthority {
            purpose: EvaluationPurpose::AuthenticatedManifest,
            input: Input::Session(
                &request,
                SessionBinding {
                    session_id: &id,
                    anchor_id: anchor.id(),
                    auth_epoch: anchor.auth_epoch(),
                },
            ),
            ..start()
        };
        assert!(session_pin.for_start(&owner, &nonce, arguments).is_err());
        let selected = start().for_start(&owner, &nonce, arguments)?;
        assert!(selected.checked_session_tenant(&owner, None).is_err());
        assert!(Arc::ptr_eq(selected.snapshot, &snapshot));
        assert!(matches!(
            selected.tenant,
            ReceiptTenant::Authenticated("tenant-a")
        ));
        assert!(start()
            .for_start(&owner, &nonce.clone(), arguments)
            .is_err());
        assert!(start()
            .for_start(&owner, &nonce, &arguments.clone())
            .is_err());
        assert!(start()
            .for_request(&owner, &request, EvaluationPurpose::CallerStart)
            .is_err());
        assert!(pin(EvaluationPurpose::CallerReservation)
            .for_start(&owner, &nonce, arguments)
            .is_err());
        Ok(())
    }
}
