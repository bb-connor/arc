//! Canonical retained bytes and their original operation binding.
use super::*;

impl ToolOutcomeRecordV1 {
    /// Only a retained lookup has a committed outcome attachment. An insert
    /// necessarily validates the blob before that attachment exists.
    pub(crate) fn require_retained_attachment(
        &self,
        operation: &AdmissionOperationV1,
    ) -> Result<(), ToolOutcomeError> {
        if self.operation_id() != operation.binding().operation_id()
            || operation.tool_outcome_id() != Some(self.outcome_id())
        {
            return Err(ToolOutcomeError::Binding("outcome.retained_attachment"));
        }
        Ok(())
    }

    /// A caller's original signed delivery must survive retention, even if
    /// a remote store reports a matching digest and size. A non-caller still
    /// needs the separate sealed-value checks before replay.
    pub(crate) fn validate_compacted_metadata(
        &self,
        operation: &AdmissionOperationV1,
        digest: &AdmissionDigest,
        size_bytes: u64,
    ) -> Result<(), ToolOutcomeError> {
        self.validate_against(operation)?;
        if self.provider_attempt.is_caller_report()
            || operation.caller_dispatch_context_digest().is_some()
        {
            return Err(ToolOutcomeError::Binding(
                "outcome.caller_delivery_required",
            ));
        }
        if digest != self.raw_output_digest() || size_bytes != self.raw_output_size_bytes {
            return Err(ToolOutcomeError::Binding("outcome.compacted_metadata"));
        }
        Ok(())
    }

    pub fn validate_canonical_blob(
        &self,
        operation: &AdmissionOperationV1,
        blob: &CanonicalInvocationBlobV1,
    ) -> Result<(), ToolOutcomeError> {
        self.validate_against(operation)?;
        self.check_raw(blob.bytes(), blob.decode()?)?;
        if blob.blob_ref() != &self.raw_output {
            return Err(ToolOutcomeError::Binding("outcome.raw_invocation_blob"));
        }
        Ok(())
    }

    /// Decode retained bytes once while checking their complete original binding.
    /// The returned value is historical data, never fresh dispatch authority.
    pub fn decode_canonical_bytes(
        &self,
        operation: &AdmissionOperationV1,
        bytes: &[u8],
    ) -> Result<RawInvocationOutcomeV1, ToolOutcomeError> {
        self.validate_against(operation)?;
        self.check_raw(bytes, RawInvocationOutcomeV1::from_canonical_bytes(bytes)?)
    }

    /// Check the record against one complete original caller history.
    ///
    /// # Errors
    /// Reject any inconsistency between the operation, bytes or evidence.
    pub fn decode_canonical_bytes_with_history(
        &self,
        history: &crate::caller_delivery::CallerDeliveryHistory<'_>,
        bytes: &[u8],
    ) -> Result<RawInvocationOutcomeV1, ToolOutcomeError> {
        self.validate_against(history.operation)?;
        self.check_raw(
            bytes,
            RawInvocationOutcomeV1::from_canonical_bytes_with_history(bytes, history)?,
        )
    }

    fn check_raw(
        &self,
        bytes: &[u8],
        raw: RawInvocationOutcomeV1,
    ) -> Result<RawInvocationOutcomeV1, ToolOutcomeError> {
        let blob_ref = ContentAddressedBlobRefV1::new(digest_bytes("blob_digest", bytes)?);
        if raw.operation_id != self.operation_id
            || raw.request_id != self.request_id
            || raw.dispatch_operation_version != self.dispatch_operation_version
            || raw.dispatch_fence != self.dispatch_fence
            || raw.tool_server != self.tool_server
            || raw.tool_name != self.tool_name
            || raw.provider_attempt != self.provider_attempt
            || raw.transport_terminal_evidence_digest != self.transport_terminal_evidence_digest
            || raw.reported_cost != self.reported_cost
            || blob_ref != self.raw_output
            || u64::try_from(bytes.len()).ok() != Some(self.raw_output_size_bytes)
        {
            return Err(ToolOutcomeError::Binding("outcome.raw_invocation_blob"));
        }
        Ok(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_outcome::tests::{advance, committed_operation, returned};

    #[test]
    fn retained_read_needs_the_attached_outcome_even_on_the_same_dispatch(
    ) -> Result<(), ToolOutcomeError> {
        let operation = committed_operation("retained-return");
        let first = returned(&operation, serde_json::json!({"value": 1}));
        let second = returned(&operation, serde_json::json!({"value": 2}));
        assert_ne!(first.outcome_id(), second.outcome_id());
        assert!(matches!(
            first.require_retained_attachment(&operation),
            Err(ToolOutcomeError::Binding("outcome.retained_attachment"))
        ));
        let retained = advance(
            &operation,
            AdmissionOperationState::Finalizing,
            vec![AdmissionAttachment::ToolOutcomeId(
                first.outcome_id().clone(),
            )],
        );
        first.require_retained_attachment(&retained)?;
        assert!(matches!(
            second.require_retained_attachment(&retained),
            Err(ToolOutcomeError::Binding("outcome.retained_attachment"))
        ));

        // This checks metadata only. Live replay still requires a completed
        // operation and the authenticated sealed value.
        let bytes = first.raw_output_size_bytes;
        first.validate_compacted_metadata(&retained, first.raw_output_digest(), bytes)?;
        for (digest, size) in [
            (second.raw_output_digest(), bytes),
            (first.raw_output_digest(), bytes - 1),
        ] {
            assert!(matches!(
                first.validate_compacted_metadata(&retained, digest, size),
                Err(ToolOutcomeError::Binding("outcome.compacted_metadata"))
            ));
        }
        Ok(())
    }
}
