//! Verify one physical outcome and reuse its decoded payload in this read only.
use super::*;

// Private to this store. No verified state is cached or reused after this call.
pub(super) struct VerifiedProjection {
    pub(super) outcome: ToolOutcomeRecordV1,
    pub(super) evaluation: Option<PostReturnEvaluationRecordV1>,
    pub(super) raw: Option<RawInvocationOutcomeV1>,
    pub(super) has_resolved_output: bool,
}

pub(super) fn verify_outcome_projection(
    connection: &Connection,
    operation_id: &str,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<(), ToolOutcomeStoreError> {
    load_verified_projection(connection, operation_id, authorities).map(|_| ())
}

pub(super) fn load_verified_projection(
    connection: &Connection,
    operation_id: &str,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<VerifiedProjection, ToolOutcomeStoreError> {
    let outcome = load_outcome_connection(connection, operation_id)?
        .ok_or_else(|| invariant("tool outcome projection disappeared"))?;
    let operation_json: Vec<u8> = connection
        .query_row(
            "SELECT operation_json FROM admission_operations WHERE operation_id = ?1",
            [operation_id],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    let persisted = chio_core::canonical::UntrustedJsonText::from_wire(&operation_json, 256 * 1024)
        .and_then(|input| input.decode_canonical())
        .map_err(|error| invariant(format!("admission operation decode failed: {error}")))?;
    let operation = AdmissionOperationV1::from_persisted(persisted)
        .map_err(|error| invariant(error.to_string()))?;
    load_projection_artifacts(
        connection,
        operation_id,
        outcome,
        &operation,
        None,
        authorities,
    )
}

/// Reuse only physical inputs already verified inside this maintenance
/// transaction. The canonical raw decoder still binds the original bytes to
/// the completely qualified admission owner and the physical outcome row.
pub(super) fn load_verified_projection_with_retained_inputs(
    connection: &Connection,
    operation: &AdmissionOperationV1,
    raw_bytes: &[u8],
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<VerifiedProjection, ToolOutcomeStoreError> {
    let operation_id = operation.binding().operation_id().as_str();
    let outcome = load_outcome_connection(connection, operation_id)?
        .ok_or_else(|| invariant("tool outcome projection disappeared"))?;
    load_projection_artifacts(
        connection,
        operation_id,
        outcome,
        operation,
        Some(raw_bytes),
        authorities,
    )
}

fn load_projection_artifacts(
    connection: &Connection,
    operation_id: &str,
    outcome: ToolOutcomeRecordV1,
    operation: &AdmissionOperationV1,
    retained_raw_bytes: Option<&[u8]>,
    authorities: &dyn OriginalAdmissionAuthorities,
) -> Result<VerifiedProjection, ToolOutcomeStoreError> {
    if operation.tool_outcome_id() != Some(outcome.outcome_id()) {
        return Err(invariant(
            "tool outcome is not attached to its admission operation",
        ));
    }
    outcome
        .validate_against(operation)
        .map_err(|error| invariant(error.to_string()))?;
    let stored_raw_bytes = if retained_raw_bytes.is_some() {
        None
    } else {
        load_blob_bytes_connection(connection, outcome.raw_output_digest())?
    };
    let raw_bytes = retained_raw_bytes
        .map(Some)
        .or_else(|| stored_raw_bytes.as_ref().map(|bytes| bytes.as_deref()));
    let raw = match raw_bytes {
        None => return Err(invariant("tool outcome canonical blob is absent")),
        Some(Some(bytes)) => Some(decode_original_return(
            connection,
            operation,
            &outcome,
            bytes,
            authorities,
        )?),
        Some(None)
            if operation
                .provider_attempt()
                .is_some_and(|a| a.is_caller_report()) =>
        {
            return Err(invariant(
                "caller output requires the original signed payload",
            ))
        }
        // Retention preserves digest and size; there are no payload bytes to decode.
        Some(None) => None,
    };
    if let Some(raw) = raw.as_ref() {
        crate::SqliteAdmissionOperationStore::verify_original_native_return_tx(
            connection, operation, raw, false,
        )
        .map_err(admission_error)?;
    }
    let returned_digest = returned_participant_digest(
        &outcome,
        outcome.raw_output_digest().as_str(),
        &encode_outcome(&outcome)?,
    )?;
    let stored_outcome_digest: String = connection
        .query_row(
            "SELECT participant_digest FROM tool_outcomes WHERE operation_id = ?1",
            [operation_id],
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    let evaluation = load_evaluation_connection(connection, operation_id)?;
    let (expected_outcome_digest, expected_evaluation_digest, mut expected_latest_digest) =
        if let Some(evaluation) = &evaluation {
            evaluation
                .validate_against(operation, &outcome)
                .map_err(|error| invariant(error.to_string()))?;
            let outcome_json = encode_outcome(&outcome)?;
            let evaluation_json = encode_evaluation(evaluation)?;
            if outcome.version() > 1 {
                let digest = finalization_participant_digest(
                    &outcome,
                    evaluation,
                    &outcome_json,
                    &evaluation_json,
                )?;
                (digest.clone(), Some(digest.clone()), digest)
            } else {
                let evaluation_digest =
                    evaluation_participant_digest(evaluation, &evaluation_json)?;
                (
                    returned_digest.clone(),
                    Some(evaluation_digest.clone()),
                    evaluation_digest,
                )
            }
        } else {
            if outcome.version() != 1 {
                return Err(invariant(
                    "terminal tool outcome has no post-return evaluation",
                ));
            }
            (returned_digest.clone(), None, returned_digest)
        };
    if stored_outcome_digest != expected_outcome_digest {
        return Err(invariant(
            "tool outcome row has an invalid participant commitment",
        ));
    }
    let stored_evaluation_digest: Option<String> = connection
        .query_row(
            "SELECT participant_digest FROM post_return_evaluations WHERE operation_id = ?1",
            [operation_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_error)?;
    if stored_evaluation_digest != expected_evaluation_digest {
        return Err(invariant(
            "post-return evaluation row has an invalid participant commitment",
        ));
    }
    if let Some(digest) = security_release::verify_projection(
        connection,
        operation,
        &outcome,
        evaluation.as_ref(),
        raw.as_ref(),
    )? {
        expected_latest_digest = digest;
    }
    // Recovery owns a separate canonical participant. Validate that current
    // component before selecting the latest outcome-bearing commitment.
    crate::admission_operation_store::verify_outcome_recovery_status(connection, operation)
        .map_err(admission_error)?;
    let latest: Option<String> = connection
        .query_row(
            r#"
            SELECT participant_digest FROM admission_operation_commits
            WHERE operation_id = ?1 AND participant_digest IS NOT NULL
              AND mutation_kind NOT IN ('recovery_deferred', 'recovery_deferral_cleared')
            ORDER BY commit_sequence DESC LIMIT 1
            "#,
            [operation_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_error)?;
    if latest.as_deref() != Some(expected_latest_digest.as_str()) {
        return Err(invariant(
            "tool outcome projection is not bound to the admission commit chain",
        ));
    }
    let resolved = load_resolved_blob_connection(connection, &outcome)?;
    if resolved.is_some() != outcome.resolved_output_ref().is_some() {
        return Err(invariant(
            "tool outcome resolved-output projection is incomplete",
        ));
    }
    Ok(VerifiedProjection {
        outcome,
        evaluation,
        raw,
        has_resolved_output: resolved.is_some(),
    })
}
