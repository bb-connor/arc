//! Only an authenticated Finding write can authorize this relation. Preserve the
//! exact durable signed records in the anchors, including their signatures.
use super::*;
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, OriginalAdmissionAuthority,
};
use crate::kernel::authorities::{
    publication::acquire_original_use, KernelAuthorities, KernelAuthoritySnapshot,
};
use chio_core_types::crypto::{AuthorityRole, PublicKey};
use chio_core_types::receipt::lineage::{
    ReceiptLineageEndpoints, ReceiptLineageRelationKind, ReceiptLineageStatementBody,
};

pub(in crate::kernel) enum FindingWriteAuthority<'a> {
    Live(ResponseAuthority<'a>),
    Durable {
        authority: ResponseAuthority<'a>,
        binding: &'a AdmissionOperationBindingV1,
        fresh: &'a OriginalAdmissionAuthority,
    },
}

impl<'a> FindingWriteAuthority<'a> {
    fn selected(&self) -> ResponseAuthority<'a> {
        match self {
            Self::Live(selection)
            | Self::Durable {
                authority: selection,
                ..
            } => *selection,
        }
    }

    // A host may fence the operation during any callback. Keep the guard
    // borrowed and check it again before each subsequent effect.
    fn require_current(&self) -> Result<(), KernelError> {
        if let Self::Durable {
            authority,
            binding,
            fresh,
        } = self
        {
            fresh
                .require_binding(binding, AdmissionAuthorityUse::Fresh)
                .map_err(|_| KernelError::OutputWithheld)?;
            let snapshot = authority.snapshot();
            if !snapshot.matches_active_key(AuthorityRole::Receipt, fresh.receipt_key())
                || !snapshot.matches_active_key(AuthorityRole::Dispatch, fresh.dispatch_key())
            {
                return Err(KernelError::OutputWithheld);
            }
        }
        Ok(())
    }
}

/// No raw signer or arbitrary statement crosses the authority boundary.
pub(in crate::kernel) struct FindingLineageAttempt<'a> {
    selected: &'a KernelAuthoritySnapshot,
    endpoints: ReceiptLineageEndpoints,
    issued_at: u64,
}

impl FindingLineageAttempt<'_> {
    pub(in crate::kernel) fn into_body(
        self,
        owner: &KernelAuthorities,
        key: &PublicKey,
    ) -> Result<ReceiptLineageStatementBody, KernelError> {
        if !std::ptr::eq(self.selected.authorities(), owner)
            || !self
                .selected
                .matches_active_key(AuthorityRole::Receipt, key)
            || self.endpoints.parent_receipt_id == self.endpoints.child_receipt_id
            || self.endpoints.parent_request_id == self.endpoints.child_request_id
        {
            return Err(KernelError::OutputWithheld);
        }
        Ok(ReceiptLineageStatementBody::new(
            format!("finding-memory-lineage:{}", self.endpoints.child_receipt_id),
            self.endpoints,
            ReceiptLineageRelationKind::FindingMemoryWriteToDelivery,
            self.issued_at,
            key.clone(),
        ))
    }
}

impl ChioKernel {
    pub(super) fn record_finding_memory_write_lineage(
        &self,
        authority: FindingWriteAuthority<'_>,
        request: &ToolCallRequest,
        child: &ChioReceipt,
        target: (&str, &str),
        append: impl FnOnce() -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let (memory_store, memory_key) = target;
        let Some(crate::memory_provenance::MemoryActionKind::Write {
            store: expected_store,
            key: expected_key,
        }) = crate::memory_provenance::classify_memory_action(
            &request.tool_name,
            &request.arguments,
        )
        else {
            return Err(KernelError::OutputWithheld);
        };
        if expected_store != memory_store || expected_key != memory_key || !child.is_allowed() {
            return Err(KernelError::OutputWithheld);
        }
        let selected = authority.selected();
        let snapshot = selected.snapshot();
        // Fence the original allocation first. The current view is used for
        // comparison only, never as a replacement signing authority.
        let _in_use = acquire_original_use(snapshot).ok_or(KernelError::OutputWithheld)?;
        if !std::ptr::eq(self.authority_snapshot().as_ref(), snapshot) {
            return Err(KernelError::OutputWithheld);
        }
        authority.require_current()?;
        selected.require_receipt(request, child)?;
        let binding = request
            .arguments
            .get(crate::memory_provenance::FINDING_DELIVERY_RECEIPT_ID_ARGUMENT)
            .ok_or(KernelError::OutputWithheld)?;
        if request.governed_intent.is_none() {
            return Err(KernelError::Internal(
                "Finding delivery lineage requires a governed memory write".to_owned(),
            ));
        }
        let parent_receipt_id = binding
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                KernelError::Internal(
                    "Finding delivery receipt binding must be a nonempty string".to_owned(),
                )
            })?;
        let Some(()) = self.with_receipt_store(|store| {
            let parent = store
                .load_retained_chio_receipt(parent_receipt_id)?
                .ok_or_else(|| {
                    KernelError::Internal(
                        "Finding delivery receipt binding is not durably available".to_owned(),
                    )
                })?;
            self.require_finding_delivery_parent(parent_receipt_id, &parent)?;
            let delivery_value = parent
                .metadata
                .as_ref()
                .and_then(|metadata| {
                    metadata.get(chio_core::receipt::metadata::FINDING_DELIVERY_METADATA_KEY)
                })
                .cloned()
                .ok_or_else(|| {
                    KernelError::Internal(
                        "Finding delivery receipt binding has no typed delivery metadata"
                            .to_owned(),
                    )
                })?;
            let delivery: chio_core::receipt::metadata::FindingDelivery =
                serde_json::from_value(delivery_value).map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding delivery receipt metadata is malformed: {error}"
                    ))
                })?;
            delivery.validate().map_err(|error| {
                KernelError::Internal(format!(
                    "Finding delivery receipt metadata is invalid: {error}"
                ))
            })?;
            if delivery.status_proof.is_none() {
                return Err(KernelError::Internal(
                    "Finding memory lineage requires a delivery status proof".to_owned(),
                ));
            }
            if delivery.finding_id != memory_key
                || delivery.digest_check != chio_core::receipt::metadata::DeliveryResult::Matched
                || delivery.media_type_check
                    != chio_core::receipt::metadata::FindingMediaTypeCheck::Matched
            {
                return Err(KernelError::Internal(
                    "Finding delivery receipt does not authorize this memory entry".to_owned(),
                ));
            }
            let contract_value = parent
                .metadata
                .as_ref()
                .and_then(|metadata| {
                    metadata.get(chio_core::receipt::metadata::DELIVERY_CONTRACT_METADATA_KEY)
                })
                .cloned()
                .ok_or_else(|| {
                    KernelError::Internal(
                        "Finding delivery receipt has no typed delivery contract".to_owned(),
                    )
                })?;
            let contract: chio_core::receipt::metadata::DeliveryContract =
                serde_json::from_value(contract_value).map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding delivery contract metadata is malformed: {error}"
                    ))
                })?;
            contract.validate().map_err(|error| {
                KernelError::Internal(format!(
                    "Finding delivery contract metadata is invalid: {error}"
                ))
            })?;
            let written_content = request.arguments.get("content").ok_or_else(|| {
                KernelError::Internal(
                    "Finding memory write requires the exact delivered content".to_owned(),
                )
            })?;
            let written_content_bytes = chio_core::canonical::canonical_json_bytes(written_content)
                .map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding memory write content canonicalization failed: {error}"
                    ))
                })?;
            let written_content_digest = chio_core::crypto::sha256_hex(&written_content_bytes);
            if contract.result != chio_core::receipt::metadata::DeliveryResult::Matched
                || contract.expected_digest != contract.observed_digest
                || contract.expected_digest != parent.content_hash
                || contract.expected_digest != written_content_digest
            {
                return Err(KernelError::Internal(
                    "Finding memory write content differs from the authenticated delivery"
                        .to_owned(),
                ));
            }
            let parent_request_id = parent
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("receipt_context"))
                .and_then(|context| context.get("request_id"))
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    KernelError::Internal(
                        "Finding delivery receipt has no authenticated request id".to_owned(),
                    )
                })?;
            let parent_bytes =
                chio_core::canonical::canonical_json_bytes(&parent).map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding delivery receipt canonicalization failed: {error}"
                    ))
                })?;
            // The parent was checkpointed before dispatch. Authenticate the
            // exact retained envelope, independently of the metadata join.
            let commitment = store
                .load_retained_chio_receipt_commitment(&parent.id)?
                .ok_or(KernelError::OutputWithheld)?;
            let parent_digest = chio_core::crypto::sha256_hex(&parent_bytes);
            if commitment.receipt_id != parent.id
                || commitment.receipt_sha256 != parent_digest
                || commitment.kernel_key.id() != parent.signer
                || !self.finding_delivery_receipt_authorities.iter().any(|pin| {
                    pin.id() == parent.signer && pin.as_bytes() == commitment.kernel_key.as_bytes()
                })
            {
                return Err(KernelError::OutputWithheld);
            }
            // A valid hedged re-sign can identify the same operation. Only
            // the already persisted copy supplies the exact anchor bytes.
            let retained_child = store
                .load_retained_chio_receipt(&child.id)?
                .ok_or(KernelError::OutputWithheld)?;
            selected.require_receipt(request, &retained_child)?;
            let identity = |receipt: &ChioReceipt| {
                chio_core::receipt::receipt_body_ref(receipt)
                    .map_err(|_| KernelError::OutputWithheld)
            };
            if retained_child.id != child.id || identity(&retained_child)? != identity(child)? {
                return Err(KernelError::OutputWithheld);
            }
            let child_bytes =
                chio_core::canonical::canonical_json_bytes(&retained_child).map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding memory write receipt canonicalization failed: {error}"
                    ))
                })?;
            let parent_anchor = chio_core::session::SessionAnchorReference::new(
                format!("receipt:{}", parent.id),
                parent_digest,
            );
            let child_anchor = chio_core::session::SessionAnchorReference::new(
                format!("receipt:{}", child.id),
                chio_core::crypto::sha256_hex(&child_bytes),
            );
            let session_id = format!("finding-memory-write:{}", child.id);
            let auth_context_fingerprint = chio_core::crypto::sha256_hex(
                format!("{}:{}", request.agent_id, request.capability.id).as_bytes(),
            );
            let endpoints = ReceiptLineageEndpoints::new(
                parent.id.clone(),
                child.id.clone(),
                chio_core::session::RequestId::new(parent_request_id),
                chio_core::session::RequestId::new(&request.request_id),
                parent_anchor,
                child_anchor.clone(),
            );
            let retained = store.load_retained_receipt_lineage_statement(&child.id)?;
            let create = retained.is_none();
            authority.require_current()?;
            let statement = snapshot.authorities().sign_or_verify_finding_lineage(
                FindingLineageAttempt {
                    selected: snapshot,
                    endpoints,
                    issued_at: child.timestamp,
                },
                retained,
            )?;
            authority.require_current()?;
            append()?;
            if create {
                let signed = serde_json::to_value(&statement).map_err(|error| {
                    KernelError::Internal(format!(
                        "Finding memory write lineage serialization failed: {error}"
                    ))
                })?;
                authority.require_current()?;
                store.record_session_anchor(
                    &session_id,
                    &child_anchor.session_anchor_id,
                    &auth_context_fingerprint,
                    child.timestamp,
                    None,
                    &serde_json::json!({
                        "schema": "chio.finding.memory-write-anchor.v1",
                        "receipt_id": child.id,
                        "receipt_sha256": child_anchor.session_anchor_hash,
                    }),
                )?;
                let request_lineage = chio_core::session::RequestLineageRecord::new(
                    chio_core::session::RequestId::new(&request.request_id),
                    child_anchor.clone(),
                    chio_core::session::OperationKind::ToolCall,
                    chio_core::session::RequestLineageMode::LocalChild,
                    child.timestamp,
                )
                .with_parent_request_id(chio_core::session::RequestId::new(parent_request_id));
                authority.require_current()?;
                store.record_request_lineage(
                    &session_id,
                    &request.request_id,
                    Some(parent_request_id),
                    Some(&child_anchor.session_anchor_id),
                    child.timestamp,
                    Some(&child.content_hash),
                    &serde_json::to_value(&request_lineage).map_err(|error| {
                        KernelError::Internal(format!(
                            "Finding memory write request lineage serialization failed: {error}"
                        ))
                    })?,
                )?;
                authority.require_current()?;
                store.record_receipt_lineage_statement(
                    &child.id,
                    Some(&request.request_id),
                    Some(&session_id),
                    Some(&child_anchor.session_anchor_id),
                    Some(parent_request_id),
                    Some(&parent.id),
                    Some(&format!("finding:{}", delivery.finding_id)),
                    child.timestamp,
                    &signed,
                )?;
            }
            // A default no-op store or a concurrent conflicting writer
            // cannot acknowledge a statement that was never retained.
            let stored = store
                .load_retained_receipt_lineage_statement(&child.id)?
                .ok_or(KernelError::OutputWithheld)?;
            if stored != statement
                || stored.kernel_key.as_bytes() != statement.kernel_key.as_bytes()
            {
                return Err(KernelError::OutputWithheld);
            }
            authority.require_current()?;
            let checkpoint = snapshot
                .authorities()
                .require_checkpoint()
                .map_err(|error| KernelError::Internal(error.to_string()))?;
            store.create_next_receipt_checkpoint(u64::MAX, checkpoint)?;
            authority.require_current()?;
            let coverage = store
                .load_retained_chio_receipt_commitment(&child.id)?
                .ok_or(KernelError::OutputWithheld)?;
            if coverage.receipt_id != child.id
                || coverage.receipt_sha256 != child_anchor.session_anchor_hash
                || !snapshot.matches_active_key(AuthorityRole::Receipt, &coverage.kernel_key)
            {
                return Err(KernelError::OutputWithheld);
            }
            authority.require_current()?;
            Ok(())
        })?
        else {
            return Err(KernelError::Internal(
                "Finding delivery lineage requires a durable receipt store".to_owned(),
            ));
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests;
