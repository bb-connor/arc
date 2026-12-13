//! Bind a single-record response to the requested identity before decoding its contents.
use chio_kernel::admission_operation::{
    AdmissionOperationId, AdmissionOperationStoreError, AdmissionOperationV1, AdmissionReplayKey,
    PersistedAdmissionOperationV1,
};
use chio_kernel::tool_outcome::ToolOutcomeStoreError;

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

#[cfg(test)]
#[path = "readback_tests.rs"]
mod tests;
