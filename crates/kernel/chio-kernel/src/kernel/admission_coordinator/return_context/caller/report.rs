//! Authenticate historical delivery without running any admission or dispatch
//! callback. Only the original finalization pipeline may release the output.
use super::*;
use crate::admission_operation::{AdmissionAuthorityUse, OriginalAdmissionAuthority};
use crate::caller_delivery::{
    SignedCallerDeliveryReportV1, SignedCallerDispatchAuthorizationV1, VerifiedCallerDelivery,
};
use crate::kernel::admission_coordinator::original_tool_recovery::same_key;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::kernel_scopes::RECEIPT_EVALUATION_SCOPE_KEY;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_kernel_core::VerifiedCapability;

/// Historical reconciliation for one kernel and the exact borrowed evidence.
/// Only a trusted host retaining the original selection could supply this.
/// The report is a later observation to authenticate, never an authority source.
#[must_use]
pub struct OriginalCallerReconciliation<'a> {
    owner: &'a ChioKernel,
    snapshot: &'a KernelAuthoritySnapshot,
    verified: &'a VerifiedCapability,
    tenant: ReceiptTenant<'a>,
    authority: &'a OriginalAdmissionAuthority,
    authorization: &'a SignedCallerDispatchAuthorizationV1,
    report: &'a SignedCallerDeliveryReportV1,
}

impl ChioKernel {
    /// Accept the configured executor's original report, including after nonce
    /// or capability expiry. Authentication here confers no execution authority.
    /// Conflicting reports cannot replace a previously recorded observation.
    pub fn reconcile_authenticated_caller_execution_blocking(
        &self,
        original: &OriginalCallerReconciliation<'_>,
        authorization: &SignedCallerDispatchAuthorizationV1,
        report: &SignedCallerDeliveryReportV1,
    ) -> Result<ToolCallResponse, KernelError> {
        if !std::ptr::eq(original.owner, self)
            || !std::ptr::eq(original.authorization, authorization)
            || !std::ptr::eq(original.report, report)
        {
            return Err(invalid("caller reconciliation belongs to different inputs"));
        }
        self.reconcile_original_caller_execution(
            original.snapshot,
            original.verified,
            original.tenant,
            original.authority,
            authorization,
            report,
        )
    }

    fn reconcile_original_caller_execution(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        tenant: ReceiptTenant<'_>,
        authority: &OriginalAdmissionAuthority,
        authorization: &SignedCallerDispatchAuthorizationV1,
        report: &SignedCallerDeliveryReportV1,
    ) -> Result<ToolCallResponse, KernelError> {
        authorization
            .canonical_bytes()
            .map_err(|error| invalid(error.to_string()))?;
        let report_bytes = report
            .canonical_bytes()
            .map_err(|error| invalid(error.to_string()))?;
        let digest = chio_core::crypto::sha256_hex(&report_bytes);
        let namespace = self.receipt_namespace_for_tenant(snapshot, tenant)?;
        let runtime = self.durable_runtime()?;
        let guard = runtime.lock_mutations()?;
        let now = runtime.refresh_trusted_time(0)?;
        let (operation, original) = custody::custody_call(|| {
            runtime.store.load_retained_tool_request(
                &authorization.authorization.invocation.operation_id,
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller report original request is absent"))?;
        authority
            .require_binding(operation.binding(), AdmissionAuthorityUse::Historical)
            .map_err(durable_store_error)?;
        if operation.binding().request_namespace_digest() != namespace.digest()
            || operation.binding().operation_id()
                != &authorization.authorization.invocation.operation_id
        {
            return Err(invalid(
                "caller report does not match original operation or tenant",
            ));
        }
        if !verified.matches_verified_token_body(&original.request_for_revalidation().capability)
            || !same_key(authority.dispatch_key(), snapshot.dispatch_key())
            || !original
                .frozen_receipt_signing_identity()
                .matches_receipt_key(authority.receipt_key())
            || authority.receipt_key().id() == authority.dispatch_key().id()
            || !snapshot.authorities().slot_keys().any(|(role, key)| {
                role == AuthorityRole::Receipt && same_key(key, authority.receipt_key())
            })
        {
            return Err(invalid(
                "caller report differs from original Receipt or Dispatch authority",
            ));
        }
        let live_owner = runtime
            .mutation_sequencer
            .try_own_operation(operation.binding().operation_id())?
            .ok_or_else(|| invalid("caller operation is already being evaluated"))?;
        let nonce = custody::custody_call(|| {
            runtime.store.load_execution_nonce_reservation(
                operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller report original nonce is absent"))?;
        // Check this physical tuple as well as the subsequent nonce-indexed read.
        require_caller_selection(snapshot, &operation, &original, &nonce)?;
        let frame = custody::custody_call(|| {
            runtime.store.load_caller_dispatch_context(
                operation.binding().operation_id(),
                &runtime.fence,
                now,
            )
        })?
        .ok_or_else(|| invalid("caller report original context is absent"))?;
        let request = original.request_for_revalidation().clone();
        let mut admission = DurableToolAdmission {
            attempt_launch: crate::admission_operation::AdmissionDispatchLaunchV1::default(),
            operation,
            retained_request: Some(original),
            issued_nonce: Some(nonce),
            aggregate_quota: None,
            supplemental_quota: None,
            nonce_preflight: None,
            _live_owner: Some(live_owner),
        };
        drop(guard);
        let delivery = self.verify_original_caller_report(
            snapshot,
            tenant,
            &admission,
            &frame,
            authorization,
            report,
        )?;
        if report.report.completed_at_unix_ms > now {
            return Err(invalid(
                "caller report completion is later than trusted observation time",
            ));
        }
        // The stored report can authenticate a past observation. Its
        // signatures alone cannot authorize recording or delivering a result.
        let _reconciliation_authority = runtime.fresh_terminal_authority(&admission, authority)?;
        // No evaluation scope, live operation owner, nonce, hold or dispatch
        // authority is reconstructed from the report's untrusted fields.
        let tenant = match tenant {
            ReceiptTenant::Authenticated(id) => Some(id.to_owned()),
            ReceiptTenant::LocalSystem => None,
        };
        RECEIPT_EVALUATION_SCOPE_KEY.sync_scope(uuid::Uuid::now_v7().to_string(), || {
            let _request_tenant =
                self.scope_receipt_tenant_id_for_request(&request.request_id, tenant.clone());
            let _tenant = scope_receipt_tenant_id(tenant);
            if matches!(
                admission.state(),
                AdmissionOperationState::Finalizing
                    | AdmissionOperationState::Completed
                    | AdmissionOperationState::DeniedAfterDelivery
            ) {
                let retained = self.load_durable_tool_return(&admission)?;
                if retained.caller_report_digest() != Some(digest.as_str()) {
                    return Err(invalid(
                        "caller report conflicts with retained authenticated delivery",
                    ));
                }
                return self
                    .recover_durable_tool_admission(snapshot, verified, &mut admission, &request)?
                    .ok_or_else(|| invalid("caller report lost original finalization"));
            }
            let mut context =
                self.restore_caller_return_context(snapshot, &admission, &frame, now)?;
            context.caller_delivery_evidence = Some(delivery);
            context.admitted_metadata = merge_metadata_objects(
                context.admitted_metadata,
                Some(serde_json::json!({"caller_delivery": {
                    "schema": "chio.authenticated-caller-observation.v1",
                    "report_digest": digest,
                    "authorization_digest": report.report.authorization_digest,
                    "executor": report.report.executor,
                    "claim_id": report.report.claim_id,
                    "execution_started_at_unix_ms": report.report.execution_started_at_unix_ms,
                    "completed_at_unix_ms": report.report.completed_at_unix_ms
                }})),
            );
            let output = ToolServerOutput::Value(report.report.output.clone());
            let _record_authority = runtime.fresh_terminal_authority(&admission, authority)?;
            let returned = self.record_durable_tool_return(
                &mut admission,
                DurableToolReturnInput {
                    request: &request,
                    output: &output,
                    context: &context,
                    reported_cost: report.report.realized_cost.as_ref().map(|cost| {
                        ToolInvocationCost {
                            units: cost.units,
                            currency: cost.currency.clone(),
                            breakdown: None,
                        }
                    }),
                    elapsed: Duration::from_millis(
                        report.report.completed_at_unix_ms
                            - report.report.execution_started_at_unix_ms,
                    ),
                    trusted_now_unix_ms: now,
                },
            )?;
            self.reach_durable_finalization_cutpoint(
                DurableFinalizationCutpoint::ToolReturnRecorded,
            );
            self.finalize_durable_tool_return(
                snapshot,
                verified,
                &mut admission,
                &request,
                &returned,
            )
        })
    }
}

impl ChioKernel {
    /// Historical authentication only. Requires the independently retained
    /// snapshot and tenant of this operation, never the current selection.
    fn verify_original_caller_report(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        tenant: ReceiptTenant<'_>,
        admission: &DurableToolAdmission,
        frame: &AdmissionCallerDispatchContextV1,
        authorization: &SignedCallerDispatchAuthorizationV1,
        report: &SignedCallerDeliveryReportV1,
    ) -> Result<VerifiedCallerDelivery, KernelError> {
        let operation = admission.operation();
        let namespace = self.receipt_namespace_for_tenant(snapshot, tenant)?;
        if operation.binding().request_namespace_digest() != namespace.digest()
            || operation.binding().operation_id()
                != &authorization.authorization.invocation.operation_id
        {
            return Err(invalid(
                "caller report does not match the original operation namespace",
            ));
        }
        let nonce = admission
            .issued_nonce()
            .ok_or_else(|| invalid("caller report original nonce is absent"))?;
        let original = admission
            .retained_request
            .as_ref()
            .ok_or_else(|| invalid("caller report original request is absent"))?;
        let request = original.request_for_revalidation();
        let expected = self
            .committed_caller_authorization_body(snapshot, tenant, nonce, &request.arguments)?
            .ok_or_else(|| invalid("caller report preceded dispatch commitment"))?;
        if authorization.authorization != expected
            || operation.binding().request_binding_hash()
                != &expected.invocation.request_binding_hash
            || operation.execution_nonce_id() != Some(&expected.committed.execution_nonce_id)
            || operation.budget_hold_id() != Some(&expected.committed.budget_hold_id)
            || operation.dispatch_commit() != Some(&expected.committed.dispatch_commit)
            || frame.digest() != &expected.committed.frozen_context_digest
        {
            return Err(invalid(
                "caller report authorization differs from original commitment",
            ));
        }
        // The report verifier checks the submitted authorization historically
        // under Dispatch, then checks the report under the original executor.
        VerifiedCallerDelivery::verify_committed(
            snapshot,
            original,
            &expected,
            authorization,
            report,
        )
        .map_err(|error| invalid(error.to_string()))
    }
}
