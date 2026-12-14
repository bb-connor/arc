use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::effect_obligation::{
    PostEffectInputs, PostEffectObligation, PostEffectPreparation,
};
use crate::kernel::evaluation::EvaluationAuthority;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::kernel::tests::evidence_recovery::wait_for_post_effect_evidence;
use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;

pub(super) fn issue_drop_capability(
    kernel: &ChioKernel,
    subject: &Keypair,
) -> (Arc<KernelAuthoritySnapshot>, CapabilityToken) {
    let scope = make_scope(vec![make_grant("srv-chio-runtime", "destructive_update")]);
    set_capability_trust_root_for_scope(kernel, &scope);
    let snapshot = kernel.authority_snapshot();
    let cap = make_capability(kernel, subject, scope, 300);
    (snapshot, cap)
}

pub(super) fn verify_drop_capability(
    kernel: &ChioKernel,
    snapshot: &KernelAuthoritySnapshot,
    cap: &CapabilityToken,
    subject: &Keypair,
) -> Result<VerifiedCapability, KernelError> {
    let verified = kernel
        .verify_capability_full_pre_admit(
            snapshot,
            cap,
            None,
            kernel.read_authority_time()?.as_secs(),
        )
        .map_err(KernelError::Internal)?;
    assert_eq!(verified.subject(), subject.public_key().id());
    assert!(verified.matches_verified_token_body(cap));
    Ok(verified)
}

pub(super) fn verify_drop_request<'a>(
    kernel: &ChioKernel,
    snapshot: &'a Arc<KernelAuthoritySnapshot>,
    request: &ToolCallRequest,
    subject: &Keypair,
) -> Result<(EvaluationAuthority<'a>, VerifiedCapability), KernelError> {
    // These are local, non-session fixtures. Check the single expected grant
    // before taking any budget lease, invocation slot or monetary hold.
    assert!(request.federated_origin_kernel_id.is_none());
    let authority = EvaluationAuthority {
        snapshot,
        tenant: ReceiptTenant::LocalSystem,
    };
    assert_eq!(authority.checked_session_tenant(kernel, None)?, None);
    let verified = verify_drop_capability(kernel, snapshot, &request.capability, subject)?;
    crate::check_subject_binding(&request.capability, &request.agent_id)?;
    let matching = crate::resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        request.model_metadata.as_ref(),
    )?;
    assert!(matches!(matching.as_slice(), [grant] if grant.index == 0));
    Ok((authority, verified))
}

// For every combination of {monetary, non-monetary} x
// {pre-dispatch, post-dispatch} x {lease present, absent}, the production
// owner for that phase must obey the fail-closed disposition table:
//   - post-dispatch drop: exactly one Cancelled terminal receipt;
//     reservations retained (never released); the retained marker present
//     iff a chio_runtime admission block was present;
//   - pre-dispatch drop: no receipt; reservations released iff a
//     chio_runtime admission block was present.

pub(super) fn drop_owned_post_effect(
    kernel: &ChioKernel,
    snapshot: &Arc<KernelAuthoritySnapshot>,
    request: &ToolCallRequest,
    mutation: PreExecutionBudgetMutation,
    metadata: Option<serde_json::Value>,
) -> Result<(), KernelError> {
    block_on_async_tool_dispatch(scope_async_receipt_context(async {
        let now = kernel.read_authority_time()?.get();
        let verified = kernel
            .verify_capability_full_pre_admit(
                snapshot,
                &request.capability,
                request.federated_origin_kernel_id.as_deref(),
                now / 1_000,
            )
            .map_err(KernelError::Internal)?;
        let mut credentials = kernel.reserve_dispatch_credentials(
            snapshot,
            request,
            &request.capability,
            false,
            now / 1_000,
            false,
        )?;
        credentials.retain_if_dropped()?;
        let prepared = kernel.prepare_post_effect(PostEffectPreparation {
            snapshot,
            verified: &verified,
            security_context: None,
            session_id: None,
            tenant: crate::kernel::receipt_identity::ReceiptTenant::LocalSystem,
            parent: None,
            request,
            matched_grant_index: 0,
            budget: &mutation,
            payment: None,
            metadata: &metadata,
            evidence: &crate::kernel::PreInvocationGuardOutput::default(),
            validated_governed_admission: None,
            admission: None,
            evaluation_started_at: now,
        })?;
        drop(
            PostEffectObligation::enter(
                kernel,
                PostEffectInputs {
                    snapshot,
                    tenant: ReceiptTenant::LocalSystem,
                    verified: &verified,
                    request,
                    matched_grant_index: 0,
                    budget: mutation,
                    payment: None,
                    metadata,
                    evidence: crate::kernel::PreInvocationGuardOutput::default(),
                    validated_governed_admission: None,
                    admission: None,
                    return_context: None,
                    credentials,
                    security_outcome: None,
                    security_lifecycle: None,
                    finding: Default::default(),
                    security_context: None,
                    parent_context: None,
                    prepared,
                },
            )
            .map_err(|refusal| refusal.into_error())?,
        );
        Ok::<(), KernelError>(())
    }))?;
    wait_for_post_effect_evidence(kernel);
    Ok(())
}

struct CountingReleaseRuntimeAdmissionHook {
    releases: std::sync::Arc<AtomicU64>,
}

impl RuntimeAdmissionHook for CountingReleaseRuntimeAdmissionHook {
    fn name(&self) -> &str {
        "test-chio-counting-release-admission"
    }

    fn evaluate(
        &self,
        _context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        Ok(RuntimeAdmissionDecision::allow(None))
    }

    fn release_reserved(&self, _metadata: &serde_json::Value) -> Result<(), KernelError> {
        self.releases.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

// Exhaustively enumerated rather than randomly sampled: with only 8 cells
// in the {monetary} x {dispatch phase} x {lease} table, a per-run random
// draw of all three bools leaves roughly an 11% chance of any single cell
// going undrawn across 32 cases. Walking all 8 combinations deterministically
// guarantees full coverage on every run while keeping proptest's
// prop_assert! machinery (TestCaseError) for the per-case assertions.
#[test]
fn drop_guard_disposition_table() -> Result<(), TestCaseError> {
    let combinations: [(bool, bool, bool); 8] = [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ];

    for (monetary, dispatch_started, lease_present) in combinations {
        let mut kernel = make_kernel(make_config());
        let releases = std::sync::Arc::new(AtomicU64::new(0));
        kernel.set_runtime_admission_hook(std::sync::Arc::new(
            CountingReleaseRuntimeAdmissionHook {
                releases: std::sync::Arc::clone(&releases),
            },
        ));

        let agent_kp = make_keypair();
        let (snapshot, cap) = issue_drop_capability(&kernel, &agent_kp);
        let request = make_request_with_arguments(
            "req-chio-runtime-drop-proptest",
            &cap,
            "destructive_update",
            "srv-chio-runtime",
            serde_json::json!({"record": "vendor-ledger-7", "value": "closed"}),
        );
        let (authority, verified) = verify_drop_request(&kernel, &snapshot, &request, &agent_kp)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let extra_metadata = lease_present.then(|| {
            serde_json::json!({
                "chio_runtime": {
                    "admission_id": "adm-drop-proptest",
                    "accepted": true,
                    "reserved_destructive_lease_id": "lease-drop-proptest",
                    "failure_code": null
                }
            })
        });
        if monetary {
            // A monetary drop reverses a real hold; authorize one so the
            // pre-dispatch unwind is clean (a failed reversal would record a
            // fault receipt).
            authorize_fabricated_drop_hold(&kernel, &cap.id)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
        }
        let budget_mutation = match monetary.then(make_fabricated_drop_charge) {
            Some(charge) => PreExecutionBudgetMutation::Charge(charge),
            None => PreExecutionBudgetMutation::None,
        };

        if dispatch_started {
            drop_owned_post_effect(
                &kernel,
                &snapshot,
                &request,
                budget_mutation,
                extra_metadata,
            )
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        } else {
            let guard = PostAdmissionDropGuard::new(
                &kernel,
                &request,
                (authority, &verified),
                0usize,
                &budget_mutation,
                None,
                PostAdmissionReceiptContext {
                    session_id: None,
                    security_context: None,
                    operation: None,
                    extra_metadata,
                    pre_invocation_guard_output: crate::kernel::PreInvocationGuardOutput::default(),
                    validated_governed_admission: None,
                },
                // Root capabilities have no delegated budget reservation to release.
                true,
            );
            drop(guard);
        }

        let receipt_log = kernel.receipt_log();
        if dispatch_started {
            prop_assert_eq!(
                receipt_log.len(),
                1,
                "post-dispatch drop must record exactly one terminal receipt"
            );
            let receipt = receipt_log.get(0);
            prop_assert!(receipt.is_some_and(|receipt| receipt.is_cancelled()));
            let receipt =
                receipt.ok_or_else(|| TestCaseError::fail("missing owned drop receipt"))?;
            let receipt_pin = snapshot
                .authorities()
                .slot_keys()
                .find_map(|(role, key)| (role == AuthorityRole::Receipt).then_some(key))
                .ok_or_else(|| TestCaseError::fail("missing original Receipt slot"))?;
            prop_assert!(receipt
                .verify_signature_for_subject(receipt_pin, &agent_kp.public_key().id())
                .map_err(|error| TestCaseError::fail(error.to_string()))?);
            prop_assert_eq!(
                receipt
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata.pointer("/receipt_context/request_id")),
                Some(&serde_json::json!(request.request_id))
            );
            prop_assert_eq!(
                receipt
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata.pointer("/chio_runtime/post_effect_fault/code")),
                Some(&serde_json::json!("CHIO-KERNEL-POST-EFFECT-DROP"))
            );
            prop_assert_eq!(
                releases.load(Ordering::SeqCst),
                0,
                "post-dispatch drop must retain reservations"
            );
            let marker = receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("chio_runtime"))
                .and_then(|runtime| runtime.get("reservations_retained_fail_closed"))
                .and_then(serde_json::Value::as_bool);
            if lease_present {
                prop_assert_eq!(
                    marker,
                    Some(true),
                    "retained reservations must be marked on the receipt"
                );
            } else {
                prop_assert_eq!(
                    marker,
                    None,
                    "no retained marker without a chio_runtime admission block"
                );
            }
            if monetary {
                let hold = kernel
                    .with_budget_store(|store| Ok(store.get_budget_hold("hold-drop-guard-tests")?))
                    .map_err(|error| TestCaseError::fail(error.to_string()))?
                    .ok_or_else(|| TestCaseError::fail("missing retained monetary hold"))?;
                prop_assert!(
                    hold.disposition.is_open(),
                    "post-effect Drop cannot reverse an acknowledged hold"
                );
                prop_assert_eq!(hold.authorized_exposure_units, 5);
            }
        } else {
            prop_assert_eq!(
                receipt_log.len(),
                0,
                "pre-dispatch drop is the receipt-free fully-unwound exit"
            );
            let expected_releases = u64::from(lease_present);
            prop_assert_eq!(
                releases.load(Ordering::SeqCst),
                expected_releases,
                "pre-dispatch drop must release exactly when admission metadata exists"
            );
        }
    }

    Ok(())
}
