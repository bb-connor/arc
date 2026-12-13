use super::*;
use crate::admission_operation::AdmissionOperationId;
use crate::kernel::authorities::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use crate::kernel::effect_obligation::publication::{ReceiptAppendFailure, ReceiptCommit};
use crate::kernel::signing_task::sign_one;
use chio_core::receipt::metadata::{ReceiptSessionAnchorV1, SESSION_ANCHOR_METADATA_KEY};
use chio_core_types::crypto::{AuthorityRole, KeyId};
use chio_kernel_core::VerifiedCapability;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[cfg(test)]
mod subject_tests;

/// Check the caller's projection before deriving any receipt fields.
/// Only the verified capability can supply the signed subject.
fn validated_receipt_subject(
    params: &ReceiptParams<'_>,
    verified: Option<&VerifiedCapability>,
) -> Result<Option<KeyId>, KernelError> {
    match (verified, params.subject) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(KernelError::ReceiptSigningFailed(
            "receipt subject supplied without verified admission".to_string(),
        )),
        (Some(_), None) => Err(KernelError::ReceiptSigningFailed(
            "receipt subject missing for verified admission".to_string(),
        )),
        (Some(capability), Some(projected)) => {
            if capability.id() != params.capability_id {
                return Err(KernelError::ReceiptSigningFailed(
                    "receipt capability ID differs from verified admission".to_string(),
                ));
            }
            if capability.subject() != projected {
                return Err(KernelError::ReceiptSigningFailed(
                    "receipt subject differs from verified admission".to_string(),
                ));
            }
            Ok(Some(capability.subject()))
        }
    }
}

fn require_receipt_body_fields_coupled(
    body: &ChioReceiptBody,
    expected: &ReceiptCouplingExpectation<'_>,
) -> Result<(), KernelError> {
    if receipt_body_fields_coupled(body, expected) {
        Ok(())
    } else {
        Err(KernelError::ReceiptSigningFailed(
            "receipt fields diverged from the admitted decision inputs".to_string(),
        ))
    }
}

fn receipts_match(left: &ChioReceipt, right: &ChioReceipt) -> Result<bool, KernelError> {
    let left = chio_core::canonical::canonical_json_bytes(left)
        .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
    let right = chio_core::canonical::canonical_json_bytes(right)
        .map_err(|error| KernelError::DurableAdmission(error.to_string()))?;
    Ok(left == right)
}

impl ChioKernel {
    /// Sign the exact state transition a qualified finding-pool backend is
    /// about to commit. The backend stores this receipt in its transaction,
    /// then the kernel copies the durable outbox entry into the ordinary
    /// receipt log.
    #[cfg(feature = "finding-market")]
    pub(crate) fn build_finding_pool_mutation_receipt(
        &self,
        mutation: &crate::finding_pool::FindingPoolMutation,
    ) -> Result<ChioReceipt, KernelError> {
        let parameters = serde_json::to_value(mutation)
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        let action = ToolCallAction::from_parameters(parameters.clone())
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        let canonical_content = chio_core::canonical::canonical_json_bytes(mutation)
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        let content_hash = chio_core::crypto::sha256_hex(&canonical_content);
        let timestamp = mutation
            .occurred_at_unix_ms
            .parse::<u64>()
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?
            / 1_000;
        let authority = self
            .finding_pool_receipt_authority
            .as_ref()
            .ok_or_else(|| {
                KernelError::ReceiptSigningFailed(
                    crate::finding_pool::FindingPoolLedgerError::ReceiptAuthorityMissing
                        .to_string(),
                )
            })?;
        self.build_and_sign_receipt_with_authority(
            ReceiptParams {
                request_id: None,
                capability_id: &mutation.allocation_envelope_sha256,
                tool_name: "finding_pool_mutation",
                server_id: "chio-kernel",
                decision: Decision::Allow,
                action,
                content_hash,
                canonical_content,
                metadata: Some(serde_json::json!({
                    "finding_pool_mutation": parameters,
                })),
                timestamp,
                trust_level: chio_core::receipt::kinds::TrustLevel::Mediated,
                tenant_id: mutation.tenant_id.clone(),
            },
            Arc::new(authority.clone()),
            None,
        )
    }

    /// Use the selection retained at request entry. Only verified admission
    /// supplies a subject. Pass None only for a genuinely unauthenticated
    /// decision, never to recover from missing admission evidence.
    pub(crate) fn build_and_sign_receipt(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: Option<&VerifiedCapability>,
        mut params: ReceiptParams<'_>,
    ) -> Result<ChioReceipt, KernelError> {
        let receipt = snapshot
            .authorities()
            .freeze(AuthorityRole::Receipt)
            .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        let canonical_content = std::mem::take(&mut params.canonical_content);
        let body = self.prepare_receipt_body(params, receipt.key_id(), verified)?;
        // The same boundary consumes the content preimage for direct and queued signing.
        sign_one(snapshot, body, canonical_content)
    }

    /// The caller must supply the original selection retained for this
    /// operation. A verify-only key cannot authorize a replacement signature.
    pub(crate) fn build_and_sign_receipt_for_identity(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: Option<&VerifiedCapability>,
        params: ReceiptParams<'_>,
        frozen: &FrozenSignerIdentityV1,
        operation_id: &AdmissionOperationId,
    ) -> Result<ChioReceipt, KernelError> {
        if frozen.role() != AuthorityRole::Receipt
            || snapshot.authorities().require_frozen(frozen).is_err()
        {
            return Err(KernelError::OperationConflict {
                operation_id: operation_id.as_str().to_owned(),
            });
        }
        self.build_and_sign_receipt(snapshot, verified, params)
    }

    /// Prepare the exact unsigned body, including authenticated receipt scope.
    /// Recovery can sign this owned body without borrowing the kernel or
    /// reconstructing any caller-controlled request material.
    pub(in crate::kernel) fn prepare_receipt_body(
        &self,
        params: ReceiptParams<'_>,
        expected_key: KeyId,
        verified: Option<&VerifiedCapability>,
    ) -> Result<ChioReceiptBody, KernelError> {
        let subject = validated_receipt_subject(&params, verified)?;
        let expected_action = params.action.clone();
        let expected_decision = params.decision.clone();
        let expected_content_hash = params.content_hash.clone();
        // Multi-tenant receipt isolation: resolve tenant_id for this receipt.
        // Precedence:
        //   1. An explicit override on `ReceiptParams` (currently unused).
        //   2. The evaluation-keyed tenant context set by the evaluate path.
        //   3. The active evaluation context, or a synchronous thread scope,
        //      from `session.auth_context().enterprise_identity.tenant_id`.
        //
        // Tenant_id is never taken from a caller-provided field on the
        // request: allowing caller choice would defeat the isolation the
        // store-level WHERE clause enforces.
        let tenant_id = params
            .tenant_id
            .clone()
            .or_else(|| self.receipt_tenant_id_for_request(params.request_id))
            .or_else(current_scoped_receipt_tenant_id);

        let request_metadata = params.request_id.map(|request_id| {
            serde_json::json!({
                "receipt_context": {
                    "request_id": request_id,
                }
            })
        });
        if params
            .metadata
            .as_ref()
            .is_some_and(|metadata| metadata.get(SESSION_ANCHOR_METADATA_KEY).is_some())
        {
            return Err(KernelError::ReceiptSigningFailed(
                "receipt metadata already carries a session anchor block".into(),
            ));
        }
        let session_anchor_metadata = self
            .receipt_session_anchor_for_request(params.request_id)
            .map(|reference| {
                ReceiptSessionAnchorV1::commit(&reference)
                    .and_then(|block| block.to_metadata_value())
                    .map(|block| serde_json::json!({ SESSION_ANCHOR_METADATA_KEY: block }))
                    .map_err(|error| {
                        KernelError::ReceiptSigningFailed(format!(
                            "session anchor block could not be encoded: {error}"
                        ))
                    })
            })
            .transpose()?;
        let metadata = merge_metadata_objects(
            merge_metadata_objects(params.metadata, request_metadata),
            session_anchor_metadata,
        );
        let pre_invocation = current_pre_invocation_guard_output();
        let metadata = bind_decision_model_witness(metadata, pre_invocation.witness.as_ref())?;

        let mut evidence = pre_invocation.evidence;
        evidence.extend(current_post_invocation_guard_evidence());

        let body = ChioReceiptBody {
            id: next_receipt_id("rcpt")?,
            timestamp: params.timestamp,
            capability_id: params.capability_id.to_string(),
            tool_server: params.server_id.to_string(),
            tool_name: params.tool_name.to_string(),
            action: params.action,
            decision: Some(params.decision),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: params.content_hash,
            policy_hash: self.config.policy_hash.clone(),
            evidence,
            metadata,
            trust_level: params.trust_level,
            tenant_id,
            signer: expected_key,
            subject,
        };
        let expected = ReceiptCouplingExpectation {
            capability_id: params.capability_id,
            server_id: params.server_id,
            tool_name: params.tool_name,
            action: &expected_action,
            decision: &expected_decision,
            content_hash: &expected_content_hash,
            policy_hash: &self.config.policy_hash,
            trust_level: params.trust_level,
        };
        require_receipt_body_fields_coupled(&body, &expected)?;

        Ok(body)
    }

    /// Record the receipt and drive the bilateral co-signing hook when the
    /// request crosses a federation boundary.
    ///
    /// Local durability happens before remote co-signing. A co-sign
    /// failure can abort the caller's response path, but it must never
    /// create an externally visible remote side effect before the local
    /// receipt state is durable.
    pub(crate) fn record_chio_receipt_with_federation(
        &self,
        original: &KernelAuthoritySnapshot,
        request: &crate::runtime::ToolCallRequest,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        // Persistence uses the admission-time peer-key snapshot installed
        // by the evaluate path. Re-resolving freshness here is unsafe: the
        // tool has already executed, so a peer that expires mid-dispatch
        // must not skip co-sign evidence for the side effect admitted
        // under the fresh snapshot.
        let request_admission = self.receipt_federation_admission_for_request(
            &request.request_id,
            request.federated_origin_kernel_id.as_deref(),
        );
        let thread_admission = current_scoped_receipt_federation_admission();
        let thread_admission = thread_admission.as_ref();
        let trace_transition = self.lock_receipt_publication(false)?;
        if receipt.is_allowed() {
            self.check_revocation(&request.capability)?;
        }
        let committed = self.record_chio_receipt_during_trace_transition(
            receipt,
            &trace_transition,
            true,
            false,
        )?;
        drop(trace_transition);
        self.finish_record_chio_receipt(original, receipt, committed)?;
        self.apply_federation_cosign_for_admitted_request_with_snapshot(
            request,
            receipt,
            request_admission.as_ref().or(thread_admission),
        )
        .map_err(|source| KernelError::DeliveryFailedAfterReceipt {
            receipt_id: receipt.id.clone(),
            step: ReceiptDeliveryStep::Federation,
            source: Box::new(source),
        })?;
        Ok(())
    }

    pub(crate) fn apply_federation_cosign_for_admitted_request(
        &self,
        request: &crate::runtime::ToolCallRequest,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let request_admission = self.receipt_federation_admission_for_request(
            &request.request_id,
            request.federated_origin_kernel_id.as_deref(),
        );
        let thread_admission = current_scoped_receipt_federation_admission();
        let thread_admission = thread_admission.as_ref();
        self.apply_federation_cosign_for_admitted_request_with_snapshot(
            request,
            receipt,
            request_admission.as_ref().or(thread_admission),
        )
    }

    fn apply_federation_cosign_for_admitted_request_with_snapshot(
        &self,
        request: &crate::runtime::ToolCallRequest,
        receipt: &ChioReceipt,
        admission: Option<&ReceiptFederationAdmission>,
    ) -> Result<(), KernelError> {
        self.apply_federation_cosign(request, receipt, admission)
    }

    pub(super) fn record_chio_receipt_with_mode(
        &self,
        original: &KernelAuthoritySnapshot,
        request: &crate::runtime::ToolCallRequest,
        receipt: &ChioReceipt,
        mode: ReceiptRecordMode,
    ) -> Result<(), KernelError> {
        match mode {
            ReceiptRecordMode::WithFederation => {
                self.record_chio_receipt_with_federation(original, request, receipt)
            }
            ReceiptRecordMode::LocalOnly => {
                self.record_chio_receipt_for_admitted_request_local_only(original, request, receipt)
            }
        }
    }

    fn record_chio_receipt_for_admitted_request_local_only(
        &self,
        original: &KernelAuthoritySnapshot,
        _request: &crate::runtime::ToolCallRequest,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        // Persist the v1 deny receipt locally and
        // deliberately stop before the federation co-signature hook. The
        // runtime-admission deny path does not co-sign because the deny
        // decision is locally authoritative and may have been triggered
        // before any federation peer was contacted.
        self.record_chio_receipt(original, receipt)
    }

    pub(crate) fn record_chio_receipt(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let trace_transition = self.lock_receipt_publication(false)?;
        let committed = self.record_chio_receipt_during_trace_transition(
            receipt,
            &trace_transition,
            true,
            false,
        )?;
        drop(trace_transition);
        self.finish_record_chio_receipt(original, receipt, committed)
    }

    /// Persist an internal audit receipt without presenting it to the
    /// financial settlement observer. The durable receipt store and local
    /// trace still receive the exact signed receipt.
    pub(crate) fn record_chio_receipt_without_settlement(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let trace_transition = self.lock_receipt_publication(false)?;
        let committed = self.record_chio_receipt_during_trace_transition(
            receipt,
            &trace_transition,
            false,
            false,
        )?;
        drop(trace_transition);
        self.finish_record_chio_receipt_without_settlement(receipt, committed)
    }

    /// Project an internal audit receipt once, using retained durable history
    /// as the replay authority. Exact replay after an outbox worker stops
    /// between append and acknowledgement must not duplicate the local mirror
    /// or runtime trace.
    #[cfg(feature = "finding-market")]
    pub(crate) fn record_chio_receipt_without_settlement_once(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let trace_transition = self.lock_receipt_publication(true)?;
        let committed = self.record_chio_receipt_during_trace_transition(
            receipt,
            &trace_transition,
            false,
            true,
        )?;
        drop(trace_transition);
        self.finish_record_chio_receipt_without_settlement(receipt, committed)
    }

    fn record_chio_receipt_during_trace_transition(
        &self,
        receipt: &ChioReceipt,
        trace_transition: &crate::kernel::publication_sync::PublicationGuard<'_>,
        settlement_eligible: bool,
        suppress_exact_durable_replay: bool,
    ) -> Result<ReceiptCommit, ReceiptAppendFailure> {
        let committed = self.append_terminal_receipt_during_trace_transition(
            receipt,
            trace_transition,
            settlement_eligible,
            suppress_exact_durable_replay,
        )?;
        Ok(self.project_acknowledged_receipt_during_trace_transition(
            receipt,
            committed,
            trace_transition,
        ))
    }

    /// Return immediately after the authoritative append acknowledges. No
    /// local projection or host callback runs before the owner can discharge.
    pub(in crate::kernel) fn append_terminal_receipt_during_trace_transition(
        &self,
        receipt: &ChioReceipt,
        _trace_transition: &crate::kernel::publication_sync::PublicationGuard<'_>,
        settlement_eligible: bool,
        suppress_exact_durable_replay: bool,
    ) -> Result<ReceiptCommit, ReceiptAppendFailure> {
        let settlement_visible_at_ms = if settlement_eligible {
            self.settlement_observer
                .as_ref()
                .map(|_| self.trusted_now_millis().map(|value| value.get()))
                .transpose()?
        } else {
            None
        };
        let mut projected = true;
        if let Some(store) = self.receipt_store.as_ref() {
            if suppress_exact_durable_replay && settlement_visible_at_ms.is_none() {
                let existing = catch_unwind(AssertUnwindSafe(|| {
                    store.load_retained_chio_receipt(&receipt.id)
                }))
                .map_err(|_| KernelError::Internal("receipt readback panicked".into()))?
                .map_err(KernelError::from)?;
                match existing {
                    Some(existing) if receipts_match(&existing, receipt)? => projected = false,
                    Some(_) => {
                        return Err(KernelError::DurableAdmission(format!(
                            "receipt projection {} conflicts with retained durable history",
                            receipt.id
                        ))
                        .into())
                    }
                    None => {}
                }
            }
            if projected {
                // Catch inside the publication fence and receipt barrier. Once the append is
                // entered, a panic cannot establish that nothing committed.
                let appended = catch_unwind(AssertUnwindSafe(|| match settlement_visible_at_ms {
                    Some(next_visible_at_ms) => store
                        .append_chio_receipt_with_pending_observation_and_timeout(
                            receipt,
                            &PendingSettlementObservation { next_visible_at_ms },
                            self.config.deadlines.receipt_append_budget(),
                        ),
                    None => store.append_chio_receipt_with_timeout(
                        receipt,
                        self.config.deadlines.receipt_append_budget(),
                    ),
                }))
                .map_err(|_| KernelError::Internal("receipt append panicked".into()))
                .and_then(|result| result.map_err(KernelError::from));
                appended.map_err(|source| {
                    if settlement_visible_at_ms.is_some() {
                        crate::settlement_routing::record_unresolved_claim_missed(&receipt.id);
                    }
                    // Once entered, a store error does not prove non-commit.
                    // In particular a timed-out writer may still own the append.
                    ReceiptAppendFailure::unknown(&receipt.id, source)
                })?;
            }
        }
        // An ephemeral kernel's local append is the authoritative commit.
        if projected && self.receipt_store.is_none() {
            self.append_chio_receipt_to_local_log(receipt.clone());
        }
        Ok(ReceiptCommit {
            receipt_id: receipt.id.clone(),
            projected,
            trace_source_sequence: Ok(None),
            settlement_visible_at_ms,
        })
    }

    pub(in crate::kernel) fn project_acknowledged_receipt_during_trace_transition(
        &self,
        receipt: &ChioReceipt,
        mut committed: ReceiptCommit,
        _trace_transition: &crate::kernel::publication_sync::PublicationGuard<'_>,
    ) -> ReceiptCommit {
        let _projection = match self.publication_sync.projection() {
            Ok(guard) => guard,
            Err(error) => {
                committed.trace_source_sequence = Err(error);
                return committed;
            }
        };
        if committed.projected && self.receipt_store.is_some() {
            self.append_chio_receipt_to_local_log(receipt.clone());
        }
        // Allocate under the projection guard inside the publication fence.
        // Failure here is carried by an acknowledged commit.
        committed.trace_source_sequence =
            if committed.projected && self.runtime_trace_observer.is_some() {
                self.allocate_runtime_trace_source_sequence().map(Some)
            } else {
                Ok(None)
            };
        committed
    }

    pub(in crate::kernel) fn finish_record_chio_receipt(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<(), KernelError> {
        let Some((receipt_id, visible_at_ms)) = self.finish_receipt_trace(receipt, committed)?
        else {
            return Ok(());
        };
        crate::kernel::security_dispatch::receipt_delivery(
            &receipt_id,
            ReceiptDeliveryStep::Settlement,
            || self.finish_receipt_settlement(original, receipt, visible_at_ms),
        )
    }

    /// Audit publication has no authority to claim a settlement attempt.
    pub(in crate::kernel) fn finish_record_chio_receipt_without_settlement(
        &self,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<(), KernelError> {
        if let Some((receipt_id, _)) = self.finish_receipt_trace(receipt, committed)? {
            return Err(KernelError::DeliveryFailedAfterReceipt {
                receipt_id,
                step: ReceiptDeliveryStep::Settlement,
                source: Box::new(KernelError::Internal(
                    "audit receipt unexpectedly scheduled settlement".into(),
                )),
            });
        }
        Ok(())
    }

    /// Deliver the trace before returning any settlement work seeded by append.
    fn finish_receipt_trace(
        &self,
        receipt: &ChioReceipt,
        committed: ReceiptCommit,
    ) -> Result<Option<(String, u64)>, KernelError> {
        let ReceiptCommit {
            receipt_id,
            projected,
            trace_source_sequence,
            settlement_visible_at_ms,
        } = committed;
        if !projected {
            return Ok(None);
        }
        if let Some(source_sequence) =
            trace_source_sequence.map_err(|source| KernelError::DeliveryFailedAfterReceipt {
                receipt_id: receipt_id.clone(),
                step: ReceiptDeliveryStep::Trace,
                source: Box::new(source),
            })?
        {
            crate::kernel::security_dispatch::receipt_delivery(
                &receipt_id,
                ReceiptDeliveryStep::Trace,
                || {
                    self.observe_runtime_trace(RuntimeTraceEvent::ReceiptAppended {
                        source_sequence,
                        receipt: Box::new(receipt.clone()),
                    });
                    Ok(())
                },
            )?;
        }
        Ok(settlement_visible_at_ms.map(|visible_at_ms| (receipt_id, visible_at_ms)))
    }

    fn finish_receipt_settlement(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
        next_visible_at_ms: u64,
    ) -> Result<(), KernelError> {
        let Some(runtime) = self.settlement_observer.as_ref() else {
            return Ok(());
        };
        let claim_now_ms = self.read_authority_time()?.get().max(next_visible_at_ms);
        let claim = match runtime.claim_receipt(&receipt.id, receipt.timestamp, claim_now_ms) {
            Ok(Some(claim)) => claim,
            Ok(None) => {
                // The attempt row this transaction seeded is already leased or in
                // an unexpected state. It stays due for a later claim, so surface
                // the miss rather than dropping it silently.
                crate::settlement_routing::record_unresolved_claim_missed(&receipt.id);
                return Ok(());
            }
            Err(error) => {
                crate::settlement_routing::record_unresolved_claim_failure(&receipt.id, &error);
                return Ok(());
            }
        };
        let idempotency_key = chio_settle::SettlementIdempotencyKey {
            receipt_id: claim.receipt_id.clone(),
            row_version: claim.row_version,
        };
        let status = self.run_settlement_observer(original, receipt, &idempotency_key);
        runtime.record_claimed_status(
            &claim,
            &status,
            self.read_authority_time()?.get().max(claim_now_ms),
        );
        Ok(())
    }

    pub(crate) fn materialize_durable_admission_receipts(
        &self,
        receipts: &[ChioReceipt],
    ) -> Result<(), KernelError> {
        let receipt_ids = receipts
            .iter()
            .map(|receipt| receipt.id.as_str())
            .collect::<Vec<_>>();
        let Some(existing) =
            self.with_receipt_store(|store| Ok(store.load_chio_receipts(&receipt_ids)?))?
        else {
            return Ok(());
        };
        if existing.len() != receipts.len() {
            return Err(KernelError::DurableAdmission(
                "receipt projection store returned an incomplete lookup batch".to_owned(),
            ));
        }
        for (receipt, existing) in receipts.iter().zip(existing) {
            match existing {
                Some(existing) if !receipts_match(&existing, receipt)? => {
                    return Err(KernelError::DurableAdmission(format!(
                        "receipt projection {} conflicts with the canonical admission receipt",
                        receipt.id
                    )));
                }
                Some(_) => {}
                // The append path rechecks absence while holding its write lock,
                // and preserves atomic settlement observation seeding on repair.
                None => self.materialize_durable_admission_receipt(receipt)?,
            }
        }
        Ok(())
    }

    pub(crate) fn materialize_durable_admission_receipt(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        if self.receipt_store.is_none() {
            return Ok(());
        }
        // Seed the settlement attempt alongside the durable receipt exactly as
        // `record_chio_receipt` does on the non-durable path. The terminal
        // projection records observation-attempt-zero as due work, but the
        // claimable `settle_attempts` row only exists once the receipt is
        // appended with a pending observation, so without this branch a durable
        // monetary receipt strands its observation with nothing for the
        // settlement observer to claim. Seeding only on the first append keeps
        // it exactly-once: a replay finds the receipt already present.
        let settlement_visible_at_ms = self
            .settlement_observer
            .as_ref()
            .map(|_| self.trusted_now_millis().map(|value| value.get()))
            .transpose()?;
        let _receipt_store_write = self.publication_sync.receipts(true)?;
        self.with_receipt_store(|store| match store.load_chio_receipt(&receipt.id)? {
            Some(existing) => {
                if receipts_match(&existing, receipt)? {
                    Ok(())
                } else {
                    Err(KernelError::DurableAdmission(format!(
                        "receipt projection {} conflicts with the canonical admission receipt",
                        receipt.id
                    )))
                }
            }
            None => {
                if let Some(next_visible_at_ms) = settlement_visible_at_ms {
                    store.append_chio_receipt_with_pending_observation_and_timeout(
                        receipt,
                        &PendingSettlementObservation { next_visible_at_ms },
                        self.config.deadlines.receipt_append_budget(),
                    )?;
                } else {
                    store.append_chio_receipt_with_timeout(
                        receipt,
                        self.config.deadlines.receipt_append_budget(),
                    )?;
                }
                Ok(())
            }
        })?;
        Ok(())
    }

    pub(crate) fn mirror_durable_admission_receipt(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        let mut log = match self.receipt_log.lock() {
            Ok(log) => log,
            Err(poisoned) => poisoned.into_inner(),
        };
        let existing = log
            .iter()
            .find(|existing| existing.id == receipt.id)
            .cloned();
        match existing {
            Some(existing) => {
                if receipts_match(&existing, receipt)? {
                    Ok(())
                } else {
                    Err(KernelError::DurableAdmission(format!(
                        "local receipt mirror {} conflicts with the canonical admission receipt",
                        receipt.id
                    )))
                }
            }
            None => {
                log.append(receipt.clone());
                Ok(())
            }
        }
    }

    /// Whether a durable receipt store is configured but no longer serving (its
    /// commit writer has died or its verified head is poisoned). This is exactly
    /// the condition the pre-dispatch persistence gate denies on, so the deny it
    /// produces must not try to append to the same store.
    fn receipt_store_serving_closed(&self) -> bool {
        matches!(
            self.with_receipt_store(|store| Ok(store.writer_serving_closed())),
            Ok(Some(true))
        )
    }

    /// Persist a fail-closed deny receipt, tolerating a serving-closed durable
    /// store. Several pre-dispatch gates deny precisely because the durable
    /// receipt writer can no longer persist; appending this deny receipt to that
    /// same closed store would fail and mask a clean signed Deny as an opaque
    /// error. A deny executes no tool, so nothing is admitted without a durable
    /// receipt: when the store is serving-closed, record the signed deny in the
    /// in-memory log for local audit and surface the verdict instead of failing.
    /// When the store is serving, persist durably as usual.
    pub(crate) fn record_failclosed_deny_receipt(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &ChioReceipt,
    ) -> Result<(), KernelError> {
        if self.receipt_store_serving_closed() {
            self.append_chio_receipt_to_local_log(receipt.clone());
            return Ok(());
        }
        self.record_chio_receipt(original, receipt)
    }
}
