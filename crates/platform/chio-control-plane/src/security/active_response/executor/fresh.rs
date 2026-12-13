//! A fresh governed execution cannot reuse the ordinary driver's recovery paths.

use super::{
    ActiveResponseExecutionOrigin, ActiveResponseExecutorError, ResponseDispatchApproval,
    ResponseDispatchCommitOutcome, ResponseDispatchCommitRequest, ResponseDispatchLoadOutcome,
    ResponseDispatchRecord, ResponsePlanRecord,
};
use chio_security_types::ports::{PortResult, ResponseDispatchCommitMode};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DispatchMode {
    Ordinary,
    FreshGoverned,
}

pub(super) fn require_request(
    origin: ActiveResponseExecutionOrigin,
    approval: &ResponseDispatchApproval,
) -> Result<(), ActiveResponseExecutorError> {
    if origin != ActiveResponseExecutionOrigin::Fresh
        || !matches!(approval, ResponseDispatchApproval::Governed { .. })
    {
        return Err(ActiveResponseExecutorError::RejectedBeforeCommit(
            "fresh governed execution requires a fresh governed admission".to_owned(),
        ));
    }
    Ok(())
}

// Only this call's exact acknowledgement may reach the driver. In particular,
// a failed commit followed by a successful read cannot establish who committed.
pub(super) fn dispatch<T>(
    lookup: PortResult<ResponseDispatchLoadOutcome>,
    approval: &ResponseDispatchApproval,
    prepare: impl FnOnce() -> Result<ResponseDispatchCommitRequest, ActiveResponseExecutorError>,
    commit: impl FnOnce(&ResponseDispatchCommitRequest) -> PortResult<ResponseDispatchCommitOutcome>,
    drive: impl FnOnce(&ResponseDispatchRecord) -> Result<T, ActiveResponseExecutorError>,
) -> Result<T, ActiveResponseExecutorError> {
    use ActiveResponseExecutorError::{OutcomeUnknown, RejectedBeforeCommit};

    match lookup {
        Ok(ResponseDispatchLoadOutcome::Missing) => {}
        Ok(ResponseDispatchLoadOutcome::Found(_)) => {
            return Err(OutcomeUnknown(
                "governed dispatch already exists".to_owned(),
            ));
        }
        Err(error) => {
            return Err(OutcomeUnknown(format!(
                "fresh governed dispatch lookup failed: {error}"
            )))
        }
    }
    let prepared = prepare()?;
    if prepared.mode != ResponseDispatchCommitMode::Fresh
        || &prepared.authorization.body.approval != approval
    {
        return Err(RejectedBeforeCommit(
            "fresh governed dispatch preparation changed mode or approval".to_owned(),
        ));
    }
    let record = match commit(&prepared) {
        Ok(ResponseDispatchCommitOutcome::Committed(record)) => record,
        Ok(ResponseDispatchCommitOutcome::Existing(_)) => {
            return Err(OutcomeUnknown(
                "governed dispatch was committed by another attempt".to_owned(),
            ));
        }
        Err(error) => {
            return Err(OutcomeUnknown(format!(
                "fresh governed dispatch commitment is uncertain: {error}"
            )))
        }
    };
    let work = &record.initial_work;
    if record.authorization != prepared.authorization
        || record.response_plan != prepared.response_plan
        || work.tenant_id != prepared.response_plan.tenant_id
        || work.action_id != prepared.response_plan.action_id
        || work.lease_owner_id != prepared.initial_lease.lease_owner_id
        || work.lease_expires_at_unix_ms != prepared.initial_lease.lease_expires_at_unix_ms
        || work.fencing_token == 0
    {
        return Err(OutcomeUnknown(
            "fresh governed dispatch acknowledgement differs from its preparation".to_owned(),
        ));
    }
    drive(&record).map_err(|error| match error {
        OutcomeUnknown(_) => error,
        _ => OutcomeUnknown(format!(
            "fresh governed dispatch failed after commitment: {error}"
        )),
    })
}

pub(super) fn require_current(
    dispatch: &ResponseDispatchRecord,
    current: &ResponsePlanRecord,
    now_unix_ms: u64,
) -> Result<(), ActiveResponseExecutorError> {
    if current != &dispatch.response_plan
        || now_unix_ms < dispatch.authorization.body.authorized_at_unix_ms
        || now_unix_ms >= dispatch.initial_work.lease_expires_at_unix_ms
    {
        return Err(ActiveResponseExecutorError::OutcomeUnknown(
            "fresh governed dispatch no longer has its initial live response and lease".to_owned(),
        ));
    }
    Ok(())
}
