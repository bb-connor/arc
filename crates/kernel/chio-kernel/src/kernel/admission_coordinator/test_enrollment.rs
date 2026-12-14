//! Pre-enrollment for a single non-rotating test operation.
//! Both lookups use the same independent record. Neither can register a row.

#[path = "test_enrollment/claiming_verifier.rs"]
mod claiming_verifier;
#[path = "test_enrollment/cumulative.rs"]
mod cumulative;
pub(in crate::kernel) use cumulative::{CumulativeEnrollment, CumulativeProfile};
#[path = "test_enrollment/federated.rs"]
mod federated;
#[path = "test_enrollment/federated_cases.rs"]
mod federated_cases;
#[path = "test_enrollment/governed.rs"]
mod governed;
#[path = "test_enrollment/native.rs"]
mod native;
#[path = "test_enrollment/quotes.rs"]
mod quotes;

use super::*;
use crate::admission_operation::AdmissionSecurityBindingV1;
use crate::admission_operation::{
    AdmissionAuthorityProfileV1, AdmissionOperationStoreError, RetainedToolAdmissionRequestV1,
};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::post_invocation::PostInvocationHookIdentity;
use crate::request_matching::resolve_required_matching_grants;
use crate::FrozenSignerIdentityV1;
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_kernel_core::VerifiedCapability;
use std::sync::OnceLock;

pub(in crate::kernel) struct TestAdmissionEnrollment {
    plain: OnceLock<corroboration::PlainOriginal>,
    expected_hook: Option<PostInvocationHookIdentity>,
    entry: OnceLock<Enrolled>,
}

#[derive(Clone, Copy)]
enum LocalProfile {
    ClaimingVerifier,
    Cumulative(CumulativeProfile),
    FederatedReturn,
    FederatedCase,
    Governed,
    Plain,
    Native,
    Quoted(quotes::CheckedQuote),
    Budgeted { payment: bool },
}

struct Enrolled {
    profile: LocalProfile,
    binding: AdmissionOperationBindingV1,
    original: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    issuer: PublicKey,
    retained: RetainedToolAdmissionRequestV1,
    plain_attempt: Option<Box<ToolCallRequest>>,
    governed: Option<Box<governed::Attempt>>,
    cumulative: Option<Box<cumulative::Evidence>>,
}

impl Enrolled {
    fn authority(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        OriginalAdmissionAuthority::for_test(&self.binding, Arc::clone(&self.original), usage)
    }

    fn recovery(
        &self,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        OriginalToolRecovery::for_test(
            &self.binding,
            Arc::clone(&self.original),
            self.verified.clone(),
            self.issuer.clone(),
            &self.retained,
            usage,
        )
    }
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn empty() -> Arc<Self> {
        Arc::new(Self {
            expected_hook: None,
            entry: OnceLock::new(),
            plain: OnceLock::new(),
        })
    }

    /// Supply the independent hook identity before installing the registry.
    /// A restarted kernel must reuse this registry without enrolling again.
    pub(in crate::kernel) fn empty_with_hook(expected: PostInvocationHookIdentity) -> Arc<Self> {
        Arc::new(Self {
            expected_hook: Some(expected),
            entry: OnceLock::new(),
            plain: OnceLock::new(),
        })
    }

    fn exact(
        &self,
        binding: &AdmissionOperationBindingV1,
    ) -> Result<&Enrolled, AdmissionOperationStoreError> {
        self.entry
            .get()
            .filter(|entry| &entry.binding == binding)
            .ok_or(AdmissionOperationStoreError::Fenced)
    }

    /// Install this same registry in both slots, then enroll before first begin.
    /// The test supplies its issuance policy and independent agent public key.
    pub(in crate::kernel) fn enroll_local(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        policy: &ChioScope,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        subject: &PublicKey,
    ) -> Result<(), KernelError> {
        self.enroll(
            kernel,
            snapshot,
            (policy, LocalProfile::Plain, None),
            request,
            verified,
            subject,
        )
    }

    /// Only independently pinned monetary and payment recovery fixtures.
    /// The caller declares the payment participant before any budget mutation.
    pub(in crate::kernel) fn enroll_budgeted_local(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        policy: &ChioScope,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        subject: &PublicKey,
        expected_payment: bool,
    ) -> Result<(), KernelError> {
        self.enroll(
            kernel,
            snapshot,
            (
                policy,
                LocalProfile::Budgeted {
                    payment: expected_payment,
                },
                None,
            ),
            request,
            verified,
            subject,
        )
    }

    fn enroll(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        selection: (
            &ChioScope,
            LocalProfile,
            Option<&AdmissionSecurityBindingV1>,
        ),
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        subject: &PublicKey,
    ) -> Result<(), KernelError> {
        if matches!(
            selection.1,
            LocalProfile::Cumulative(_)
                | LocalProfile::Governed
                | LocalProfile::FederatedReturn
                | LocalProfile::FederatedCase
        ) {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let mut entry =
            self.checked_entry(kernel, snapshot, selection, request, verified, subject)?;
        if matches!(entry.profile, LocalProfile::Plain) {
            // Preserve the complete input after authenticating the signed capability,
            // subject, scope, local binding and absence of attempt credentials.
            entry.plain_attempt = Some(Box::new(request.clone()));
        }
        self.entry
            .set(entry)
            .map_err(|_| DurableAdmissionRuntime::authority_mismatch())
    }

    fn checked_entry(
        &self,
        kernel: &ChioKernel,
        snapshot: Arc<KernelAuthoritySnapshot>,
        (policy, profile, security): (
            &ChioScope,
            LocalProfile,
            Option<&AdmissionSecurityBindingV1>,
        ),
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
        subject: &PublicKey,
    ) -> Result<Enrolled, KernelError> {
        let runtime = kernel.durable_runtime()?;
        if self.entry.get().is_some()
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_authorities))
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_tool_recoveries))
            || !Arc::ptr_eq(&snapshot, &kernel.authority_snapshot())
            || runtime.installed_dispatch.id() != snapshot.dispatch_id()
            || runtime.installed_dispatch.as_bytes() != snapshot.dispatch_key().as_bytes()
            || snapshot
                .authorities()
                .slot_keys()
                .any(|(_, pin)| pin.id() == subject.id() || pin.as_bytes() == subject.as_bytes())
            || verified.subject() != subject.id()
            || request.agent_id != subject.id().to_hex()
            || !verified.matches_verified_token_body(&request.capability)
            || !local_request(policy, request, profile)
            || !profile.permits(kernel, policy, request, self.expected_hook.as_ref())
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let active_key = |role| {
            snapshot
                .authorities()
                .slot_keys()
                .find(|(slot, _)| *slot == role)
                .map(|(_, pin)| pin.clone())
                .ok_or_else(DurableAdmissionRuntime::authority_mismatch)
        };
        let issuer = active_key(AuthorityRole::Capability)?;
        let expected =
            scope_hash(policy).map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
        if verified.issuer() != issuer.id()
            || scope_hash(verified.scope())
                .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?
                != expected
            || snapshot.trusted_scope_hash(&issuer.id()) != Some(expected)
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let receipt = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
        let (binding, retained) = prepare_local(
            kernel,
            &snapshot,
            request,
            &receipt,
            self.expected_hook.as_ref(),
            profile,
            security,
        )?;
        let entry = Enrolled {
            profile,
            binding,
            original: snapshot,
            verified: verified.clone(),
            issuer,
            retained,
            plain_attempt: None,
            governed: None,
            cumulative: None,
        };
        // Check physical signatures, role selections and signed material before
        // either provider can return a credential.
        let authority = entry
            .authority(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?;
        entry
            .recovery(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?
            .require_original_fresh(&entry.binding, request, &authority)?;
        Ok(entry)
    }
}

fn local_request(policy: &ChioScope, request: &ToolCallRequest, profile: LocalProfile) -> bool {
    let token = &request.capability;
    policy.resource_grants.is_empty()
        && policy.prompt_grants.is_empty()
        && policy.grants.iter().all(|grant| {
            grant.server_id == request.server_id
                && grant.tool_name == request.tool_name
                && grant.operations == [Operation::Invoke]
                && (matches!(profile, LocalProfile::Cumulative(_)) || grant.constraints.is_empty())
                && grant.dpop_required.is_none()
        })
        && token.aggregate_invocation_budget.is_none()
        && token.budget_share_bps.is_none()
        && token.delegation_chain.is_empty()
        && token.caveats.is_empty()
        && token.scope_attenuations.is_none()
        && token.attenuation_proof.is_none()
        && request.execution_nonce.is_none()
        && request.dpop_proof.is_none()
        && (request.governed_intent.is_some()
            == match profile {
                LocalProfile::Quoted(_) | LocalProfile::Governed => true,
                LocalProfile::Cumulative(case) => case.has_intent(),
                _ => false,
            })
        && request.approval_token.is_some() == matches!(profile, LocalProfile::Governed)
        && request.approval_tokens.is_empty()
        && request.threshold_approval_proposal.is_none()
        && request.supplemental_authorization.is_none()
        && request.model_metadata.is_none()
        && match profile {
            LocalProfile::FederatedReturn | LocalProfile::FederatedCase => {
                request.federated_origin_kernel_id.as_deref() == Some("kernel.org-a")
            }
            _ => request.federated_origin_kernel_id.is_none(),
        }
        && request.declassification_grant.is_none()
        && request
            .arguments
            .get(crate::memory_provenance::FINDING_DELIVERY_RECEIPT_ID_ARGUMENT)
            .is_none()
}

fn prepare_local(
    kernel: &ChioKernel,
    snapshot: &KernelAuthoritySnapshot,
    request: &ToolCallRequest,
    receipt: &FrozenSignerIdentityV1,
    expected_hook: Option<&PostInvocationHookIdentity>,
    selection: LocalProfile,
    security: Option<&AdmissionSecurityBindingV1>,
) -> Result<(AdmissionOperationBindingV1, RetainedToolAdmissionRequestV1), KernelError> {
    let profile = kernel.admission_authority_profile()?;
    let expected_profile = match selection {
        LocalProfile::ClaimingVerifier => claiming_verifier::expected_profile()?,
        LocalProfile::Governed => governed::expected_profile()?,
        LocalProfile::FederatedReturn | LocalProfile::FederatedCase => {
            federated::expected_profile()?
        }
        _ => AdmissionAuthorityProfileV1::unconfigured_for_test().map_err(durable_store_error)?,
    };
    if profile != expected_profile
        || kernel.execution_nonce_config.is_some()
        || kernel.settlement_observer.is_some()
        || matches!(selection, LocalProfile::Native) != security.is_some()
        || (security.is_none() && kernel.admission_security_binding(None)?.is_some())
        || kernel.post_invocation_pipeline.is_empty() != expected_hook.is_none()
        || !kernel.tool_servers.contains_key(&request.server_id)
        || kernel.tool_is_read_only(&request.server_id, &request.tool_name)
    {
        return Err(DurableAdmissionRuntime::authority_mismatch());
    }
    let matching = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let payment = matches!(
        selection,
        LocalProfile::Budgeted { payment: true } | LocalProfile::Quoted(_)
    );
    if (matches!(selection, LocalProfile::Cumulative(_))
        && !matches!(matching.as_slice(), [matched] if matched.index == 0
            && request.capability.scope.grants.first().is_some_and(|grant| std::ptr::eq(grant, matched.grant))))
        || matching.len() != request.capability.scope.grants.len()
        || payment
            != matching.iter().all(|matched| {
                matched.grant.max_cost_per_invocation.is_some()
                    || matched.grant.max_total_cost.is_some()
            })
    {
        return Err(DurableAdmissionRuntime::authority_mismatch());
    }
    let plan = checked_plan(kernel.durable_post_return_plan()?, expected_hook)?;
    let retained = RetainedToolAdmissionRequestV1::from_admission(
        request,
        &matching,
        &plan.frozen_steps,
        security,
        &profile,
        receipt,
        None,
    )
    .map_err(durable_store_error)?;
    let immutable = immutable_tool_admission_request_hash(
        request, &matching, &plan, security, &profile, receipt, None,
    )?;
    let action = ToolCallAction::from_parameters(request.arguments.clone())
        .map_err(|_| DurableAdmissionRuntime::authority_mismatch())?;
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: kernel.receipt_namespace_for_tenant(snapshot, ReceiptTenant::LocalSystem)?,
        request_id: AdmissionIdentifier::try_new("request_id", &request.request_id)?,
        capability_id: AdmissionIdentifier::try_new("capability_id", &request.capability.id)?,
        authorization_capability_hash: admission_digest(
            "authorization_capability_hash",
            &request.capability,
        )?,
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            immutable,
            AdmissionDigest::try_new("action_parameter_hash", action.parameter_hash)?,
            AdmissionParticipantRequirements {
                payment,
                approval: matches!(
                    selection,
                    LocalProfile::Cumulative(_) | LocalProfile::Governed
                ),
                broker_attempt: true,
                budget_capture: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy_hash", kernel.config.policy_hash.clone())?,
        effect_class: if payment {
            SideEffectClass::Monetary
        } else {
            SideEffectClass::SideEffecting
        },
    })?;
    Ok((binding, retained))
}

#[path = "test_enrollment/corroboration.rs"]
mod corroboration;

impl OriginalAdmissionAuthorities for TestAdmissionEnrollment {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        let entry = self.exact(binding)?;
        if matches!(entry.profile, LocalProfile::Plain) {
            return self
                .plain_pair(binding, usage)
                .map(|(authority, _)| authority);
        }
        entry.authority(usage)
    }

    fn resolve_threshold(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<crate::admission_operation::OriginalThresholdAuthority, AdmissionOperationStoreError>
    {
        self.exact(binding)?.cumulative_authority(usage)
    }
}

impl OriginalToolRecoveries for TestAdmissionEnrollment {
    fn retain_original(
        &self,
        enrollment: crate::admission_operation::OriginalToolEnrollment,
    ) -> Result<(), AdmissionOperationStoreError> {
        self.corroborate_plain(enrollment)
    }

    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalToolRecovery, AdmissionOperationStoreError> {
        let entry = self.exact(binding)?;
        if matches!(entry.profile, LocalProfile::Plain) {
            return self
                .plain_pair(binding, usage)
                .map(|(_, recovery)| recovery);
        }
        let original = entry.recovery(usage)?;
        match (
            entry.profile,
            entry.plain_attempt.as_deref(),
            entry.cumulative.as_deref(),
            entry.governed.as_deref(),
        ) {
            (LocalProfile::FederatedCase, Some(request), None, None) => {
                original.with_test_attempt(request, None)
            }
            (LocalProfile::Governed, None, None, Some(attempt)) => attempt.attach(original),
            (LocalProfile::Cumulative(_), None, Some(evidence), None) => {
                evidence.attach_attempt(original)
            }
            (
                LocalProfile::Native
                | LocalProfile::ClaimingVerifier
                | LocalProfile::FederatedReturn
                | LocalProfile::Budgeted { .. }
                | LocalProfile::Quoted(_),
                None,
                None,
                None,
            ) => Ok(original),
            _ => Err(AdmissionOperationStoreError::Fenced),
        }
    }
}

// Construct the expected journal independently of the installed hooks.
// Even an unchanged hook identity cannot excuse a changed journal entry.
fn expected_plan(
    hook: Option<&PostInvocationHookIdentity>,
) -> Result<DurablePostReturnPlan, KernelError> {
    let mut frozen_steps = vec![FrozenEvaluationStepV1 {
        phase: EvaluationPhaseV1::OutputGuard,
        position: 0,
        component_id: AdmissionIdentifier::try_new(
            "component_id",
            "kernel-output-materialization",
        )?,
        component_version: AdmissionIdentifier::try_new("component_version", "v1")?,
        implementation_digest: AdmissionDigest::try_new(
            "implementation_digest",
            sha256_hex(b"chio.kernel-output-materialization.v1"),
        )?,
        mode: EvaluationModeV1::Pure,
    }];
    if let Some(identity) = hook {
        frozen_steps.push(FrozenEvaluationStepV1 {
            phase: EvaluationPhaseV1::OutputGuard,
            position: 1,
            component_id: AdmissionIdentifier::try_new("component_id", identity.component_id())?,
            component_version: AdmissionIdentifier::try_new(
                "component_version",
                identity.component_version(),
            )?,
            implementation_digest: AdmissionDigest::try_new(
                "implementation_digest",
                identity.implementation_digest(),
            )?,
            mode: EvaluationModeV1::Pure,
        });
    }
    Ok(DurablePostReturnPlan {
        hook_identities: hook.into_iter().cloned().collect(),
        frozen_steps,
    })
}

fn checked_plan(
    actual: DurablePostReturnPlan,
    hook: Option<&PostInvocationHookIdentity>,
) -> Result<DurablePostReturnPlan, KernelError> {
    let expected = expected_plan(hook)?;
    if actual.hook_identities != expected.hook_identities
        || actual.frozen_steps != expected.frozen_steps
    {
        return Err(DurableAdmissionRuntime::authority_mismatch());
    }
    Ok(expected)
}

#[test]
fn independent_hook_pin_requires_both_identity_and_exact_journal(
) -> Result<(), Box<dyn std::error::Error>> {
    let identity = |replacement: &str| {
        PostInvocationHookIdentity::from_canonical_config(
            "stable-redacting-post-hook",
            "1",
            "chio-kernel.tests.stable-redacting-post-hook.v1",
            &replacement,
        )
    };
    let expected = identity("first")?;
    let original = identity("first")?;
    let changed = identity("second")?;
    let plan = || expected_plan(Some(&original));
    checked_plan(plan()?, Some(&expected))?;
    checked_plan(expected_plan(None)?, None)?;
    assert!(checked_plan(plan()?, None).is_err());
    assert!(checked_plan(expected_plan(None)?, Some(&expected)).is_err());
    assert!(checked_plan(expected_plan(Some(&changed))?, Some(&expected)).is_err());
    let mut crossed = plan()?;
    crossed.hook_identities[0] = changed.clone();
    assert!(checked_plan(crossed, Some(&expected)).is_err());
    let mut crossed = expected_plan(Some(&changed))?;
    crossed.hook_identities[0] = original.clone();
    assert!(checked_plan(crossed, Some(&expected)).is_err());
    let mut reordered = plan()?;
    reordered.frozen_steps.swap(0, 1);
    assert!(checked_plan(reordered, Some(&expected)).is_err());
    let mut extra = plan()?;
    extra.frozen_steps.push(extra.frozen_steps[1].clone());
    assert!(checked_plan(extra, Some(&expected)).is_err());
    Ok(())
}

fn free(grant: &ToolGrant) -> bool {
    grant.max_cost_per_invocation.is_none() && grant.max_total_cost.is_none()
}

fn paid(grant: &ToolGrant, per_call: bool) -> bool {
    grant.max_invocations.is_none()
        && grant
            .max_total_cost
            .as_ref()
            .is_some_and(|total| total.units == 100 && total.currency == "USD")
        && match &grant.max_cost_per_invocation {
            Some(cost) => per_call && cost.units == 10 && cost.currency == "USD",
            None => !per_call,
        }
}

impl LocalProfile {
    fn permits(
        self,
        kernel: &ChioKernel,
        policy: &ChioScope,
        request: &ToolCallRequest,
        hook: Option<&PostInvocationHookIdentity>,
    ) -> bool {
        let grants = policy.grants.as_slice();
        if let Self::Cumulative(case) = self {
            return hook.is_none() && case.permits(kernel, request, grants);
        }
        if let Self::Quoted(quote) = self {
            return hook.is_none()
                && kernel.post_invocation_pipeline.is_empty()
                && quote.matches(request)
                && RecoveryPayment::Prepaid.matches(kernel, request, grants);
        }
        let Self::Budgeted { payment } = self else {
            return matches!(grants, [grant] if free(grant) && matches!(grant.max_invocations, None | Some(1)));
        };
        if hook.is_some() || !kernel.post_invocation_pipeline.is_empty() {
            return false;
        }
        if let Some(case) = RecoveryPayment::named(&request.request_id) {
            return payment && case.matches(kernel, request, grants);
        }
        if request.arguments != serde_json::json!({"path": "/app/src/main.rs"}) {
            return false;
        }
        match (payment, kernel.payment_adapter.as_ref()) {
            (true, Some(adapter))
                if adapter.rail_id() == "test-reversible"
                    && adapter.rail_mode()
                        == Some(crate::payment::PaymentRailMode::ReversibleHold)
                    && adapter.egress_allowance_digest()
                        == crate::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST => {}
            (false, None) => {}
            _ => return false,
        }
        let id = request.request_id.as_str();
        let policy_label = match id {
            "durable-monetary-guard-denial" => "durable-monetary-guard-denial-policy",
            "durable-cumulative-only-selection" => "durable-cumulative-only-selection-policy",
            "durable-monetary-authorization" => "durable-monetary-authorization-policy",
            "durable-payment-crash-window" => "durable-payment-crash-window-policy",
            "durable-zero-charge" => "durable-zero-charge-policy",
            "durable-grant-fallback" => "durable-admission-grant-test-policy",
            _ => return false,
        };
        if kernel.config.policy_hash != sha256_hex(policy_label.as_bytes()) {
            return false;
        }
        if id == "durable-monetary-guard-denial" {
            if !matches!(kernel.guards.as_slice(), [guard] if guard.name() == "durable-monetary-deny-all")
            {
                return false;
            }
        } else if !kernel.guards.is_empty() {
            return false;
        }
        if id == "durable-zero-charge" {
            return payment
                && request.server_id == "durable-zero-server"
                && request.tool_name == "compute"
                && matches!(grants, [grant] if paid(grant, true));
        }
        if request.server_id != "durable-server" || request.tool_name != "mutate" {
            return false;
        }
        match id {
            "durable-grant-fallback" => {
                !payment
                    && matches!(grants, [first, second] if free(first) && free(second) && first.max_invocations == Some(1) && second.max_invocations.is_none())
            }
            "durable-cumulative-only-selection" => {
                payment
                    && matches!(grants, [first, second] if paid(first, false) && paid(second, true))
            }
            _ => payment && matches!(grants, [grant] if paid(grant, true)),
        }
    }
}

impl TestAdmissionEnrollment {
    /// Corroborate the original operation immediately before issuing the
    /// test evaluation handle. This does not choose or reserve a grant.
    pub(in crate::kernel) fn require_budgeted_enrollment(
        &self,
        kernel: &ChioKernel,
        snapshot: &Arc<KernelAuthoritySnapshot>,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
    ) -> Result<(), KernelError> {
        let entry = self
            .entry
            .get()
            .ok_or_else(DurableAdmissionRuntime::authority_mismatch)?;
        let runtime = kernel.durable_runtime()?;
        if !matches!(entry.profile, LocalProfile::Budgeted { .. })
            // This direct begin/release fixture never issues an evaluation handle.
            || request.request_id == "durable-predispatch-release-reference"
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_authorities))
            || !std::ptr::addr_eq(self, Arc::as_ptr(&runtime.original_tool_recoveries))
            || !Arc::ptr_eq(snapshot, &entry.original)
            || !verified.matches_verified_token_body(&request.capability)
            || !local_request(entry.verified.scope(), request, entry.profile)
            || !entry.profile.permits(
                kernel,
                entry.verified.scope(),
                request,
                self.expected_hook.as_ref(),
            )
        {
            return Err(DurableAdmissionRuntime::authority_mismatch());
        }
        let authority = runtime.original_authority(&entry.binding, AdmissionAuthorityUse::Fresh)?;
        entry
            .recovery(AdmissionAuthorityUse::Fresh)
            .map_err(durable_store_error)?
            .require_original_fresh(&entry.binding, request, &authority)?;
        let receipt = authority.frozen_receipt().map_err(durable_store_error)?;
        let (binding, _) = prepare_local(
            kernel,
            snapshot,
            request,
            &receipt,
            None,
            entry.profile,
            None,
        )?;
        self.exact(&binding).map_err(durable_store_error)?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryPayment {
    Lock,
    LockOracle,
    Fx,
    ReviewHold,
    Prepaid,
    SimPrepaid,
    Predispatch,
}

impl RecoveryPayment {
    fn named(id: &str) -> Option<Self> {
        match id {
            "durable-predispatch-release-reference" => Some(Self::Predispatch),
            "external-call-lock-capture"
            | "external-call-lock-release"
            | "external-call-lock-duplicate"
            | "external-call-lock-expiry"
            | "external-call-lock-rotation"
            | "external-call-lock-release-rotation" => Some(Self::Lock),
            "external-call-lock-oracle" => Some(Self::LockOracle),
            "fx-clock-durable-live"
            | "fx-clock-durable-recovery"
            | "fx-clock-durable-future"
            | "fx-clock-durable-replay"
            | "fx-clock-durable-global-fault" => Some(Self::Fx),
            "review-payment-release-retry" | "review-payment-lost-ack" => Some(Self::ReviewHold),
            "review-payment-prepaid"
            | "review-payment-never-attempted"
            | "review-status-legacy-partial-refund"
            | "review-status-known-partial-refund"
            | "review-status-settled-prepaid" => Some(Self::Prepaid),
            "review-payment-sim-crash-before-journal" => Some(Self::SimPrepaid),
            _ => None,
        }
    }

    fn rail(self) -> &'static str {
        match self {
            Self::SimPrepaid => "sim",
            Self::Predispatch => "test-reversible",
            _ => "review-payment-rail",
        }
    }

    fn mode(self) -> crate::payment::PaymentRailMode {
        if matches!(self, Self::Prepaid | Self::SimPrepaid) {
            crate::payment::PaymentRailMode::PrepaidFinal
        } else {
            crate::payment::PaymentRailMode::ReversibleHold
        }
    }

    fn matches(self, kernel: &ChioKernel, request: &ToolCallRequest, grants: &[ToolGrant]) -> bool {
        let Some(adapter) = kernel.payment_adapter.as_ref() else {
            return false;
        };
        let Some(runtime) = kernel.durable_admission_runtime.as_ref() else {
            return false;
        };
        let (store, lease) = if matches!(self, Self::Lock | Self::LockOracle) {
            (request.request_id.as_str(), "external-call-lock-lease")
        } else {
            ("test-admission-authority", "test-admission-lease")
        };
        runtime.fence.store_uuid == store
            && runtime.fence.lease_id == lease
            && runtime.fence.owner_epoch == 1
            && kernel.config.policy_hash == sha256_hex(b"durable-admission-test-policy")
            && kernel.guards.is_empty()
            && kernel.price_oracle.is_some() == matches!(self, Self::Fx | Self::LockOracle)
            && request.server_id == "durable-server"
            && request.tool_name == "mutate"
            && request.arguments == serde_json::json!({"record":"ledger-7","value":"settled"})
            && matches!(grants, [grant] if paid(grant, true))
            && adapter.rail_id() == self.rail()
            && adapter.rail_mode() == Some(self.mode())
            && adapter.egress_allowance_digest()
                == crate::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }
}

#[test]
fn payment_recovery_selection_excludes_nested_and_crossed_prepaid_profiles() {
    use crate::payment::PaymentRailMode;
    assert_eq!(
        RecoveryPayment::named("review-payment-prepaid").map(RecoveryPayment::mode),
        Some(PaymentRailMode::PrepaidFinal)
    );
    for name in [
        "review-payment-release-retry",
        "external-call-lock-release-rotation",
        "fx-clock-durable-live",
    ] {
        assert_eq!(
            RecoveryPayment::named(name).map(RecoveryPayment::mode),
            Some(PaymentRailMode::ReversibleHold)
        );
    }
    assert!(RecoveryPayment::named("fx-clock-durable-nested").is_none());
    assert!(RecoveryPayment::named("external-call-lock-prepaid").is_none());
    assert!(RecoveryPayment::named("review-payment-prepaid-other").is_none());
}

#[test]
fn authorization_and_status_recovery_pin_the_original_rail_and_mode() {
    use crate::payment::PaymentRailMode::{PrepaidFinal, ReversibleHold};
    let declared = |id: &str| RecoveryPayment::named(id).map(|case| (case.rail(), case.mode()));
    for id in [
        "review-payment-never-attempted",
        "review-status-legacy-partial-refund",
        "review-status-known-partial-refund",
        "review-status-settled-prepaid",
    ] {
        assert_eq!(declared(id), Some(("review-payment-rail", PrepaidFinal)));
    }
    assert_eq!(
        declared("review-payment-lost-ack"),
        Some(("review-payment-rail", ReversibleHold))
    );
    assert_eq!(
        declared("review-payment-sim-crash-before-journal"),
        Some(("sim", PrepaidFinal))
    );
    assert_eq!(
        declared("review-payment-sim-crash-before-journal-other"),
        None
    );
    assert_eq!(declared("review-payment-quote-five"), None);
    assert_eq!(declared("review-payment-unsupported-quote"), None);
    assert_eq!(
        declared("durable-predispatch-release-reference"),
        Some(("test-reversible", ReversibleHold))
    );
    assert_eq!(
        declared("durable-predispatch-release-reference-other"),
        None
    );
}

#[path = "test_enrollment/dpop.rs"]
mod dpop_enrollment;
