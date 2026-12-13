//! Bind a single-record response to the requested identity before decoding its contents.
use chio_kernel::admission_operation::{
    AdmissionOperationId, AdmissionOperationStoreError, AdmissionOperationV1, AdmissionReplayKey,
    PersistedAdmissionOperationV1,
};
use chio_kernel::tool_outcome::{
    PersistedRawInvocationOutcomeV1, RawInvocationOutcomeV1, ToolOutcomeStore,
    ToolOutcomeStoreError,
};
use chio_store_sqlite::tool_outcome_store::SqliteToolOutcomeStore;

pub(super) enum Lookup<'a> {
    Operation(&'a AdmissionOperationId),
    Replay(&'a AdmissionReplayKey),
}

impl Lookup<'_> {
    pub(super) fn decode(
        self,
        reply: Option<PersistedAdmissionOperationV1>,
    ) -> Result<Option<AdmissionOperationV1>, AdmissionOperationStoreError> {
        let Some(row) = reply else {
            return Ok(None);
        };
        let binding = &row.binding;
        let matches = match self {
            Self::Operation(id) => &binding.operation_id == id,
            Self::Replay(key) => {
                binding.request_namespace_digest == key.request_namespace_digest
                    && binding.request_id == key.request_id
            }
        };
        if !matches {
            return Err(AdmissionOperationStoreError::Invariant(
                "admission authority returned an operation outside the requested lookup".into(),
            ));
        }
        Ok(Some(AdmissionOperationV1::from_persisted(row)?))
    }
}

pub(super) fn outcome_id(
    requested: &AdmissionOperationId,
    returned: &AdmissionOperationId,
) -> Result<(), ToolOutcomeStoreError> {
    if requested != returned {
        return Err(ToolOutcomeStoreError::Invariant(
            "admission authority returned an outcome for a different operation".into(),
        ));
    }
    Ok(())
}

pub(super) fn raw_invocation(
    requested: &AdmissionOperationId,
    reply: Option<PersistedRawInvocationOutcomeV1>,
    original_returns: Option<&SqliteToolOutcomeStore>,
) -> Result<Option<RawInvocationOutcomeV1>, ToolOutcomeStoreError> {
    let Some(row) = reply else {
        return Ok(None);
    };
    outcome_id(requested, &row.operation_id)?;
    let caller = row.provider_attempt.is_caller_report();
    if caller != row.caller_delivery_evidence.is_some() {
        return Err(ToolOutcomeStoreError::Invariant(
            "caller report and delivery evidence disagree".into(),
        ));
    }
    if !caller {
        return RawInvocationOutcomeV1::from_persisted(row)
            .map(Some)
            .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()));
    }

    // Only the requested ID crosses into the original owner's read
    // transaction. No key, binding or authority from the reply is an input.
    let source = original_returns.ok_or_else(|| {
        ToolOutcomeStoreError::Unavailable("original caller history is required".into())
    })?;
    let checked = match source.load_raw_invocation_by_operation(requested) {
        Ok(Some(raw)) => raw,
        Ok(None)
        | Err(ToolOutcomeStoreError::NotFound | ToolOutcomeStoreError::Compacted { .. }) => {
            return Err(ToolOutcomeStoreError::Invariant(
                "original signed caller return is missing".into(),
            ));
        }
        Err(error) => return Err(error),
    };
    checked
        .corroborate_caller_copy(requested, &row)
        .map(Some)
        .map_err(|error| ToolOutcomeStoreError::Invariant(error.to_string()))
}

#[cfg(test)]
#[path = "readback_tests.rs"]
mod tests;
