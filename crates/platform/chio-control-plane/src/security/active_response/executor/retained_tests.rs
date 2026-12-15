use super::{require_retained_governed, retained_dispatch, validate_retained_cursor};
use chio_kernel::{ActiveResponseExecutionOrigin, ActiveResponseExecutorError};
use chio_security_types::ports::{
    ActionId, Digest32, OpaqueReceiptRef, PortError, RecordId, ResponseDispatchApproval,
    ResponseDispatchLoadOutcome, ResponsePlanKey, ResponseReceiptCursor, TenantId,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn completion_readback_accepts_only_committed_governed_origins() -> TestResult {
    use ActiveResponseExecutionOrigin::{CommittedAdmission, CommittedDispatch, Fresh};

    let governed = ResponseDispatchApproval::Governed {
        admission_operation_id: RecordId::new("operation")?,
        admission_operation_version: 1,
        approval_set_hash: Digest32::new([1; 32]),
    };
    for origin in [CommittedDispatch, CommittedAdmission] {
        require_retained_governed(origin, &governed)?;
    }
    assert!(matches!(
        require_retained_governed(Fresh, &governed),
        Err(ActiveResponseExecutorError::OutcomeUnknown(reason))
            if reason == "completion readback requires a committed governed request"
    ));
    for origin in [Fresh, CommittedDispatch, CommittedAdmission] {
        assert!(matches!(
            require_retained_governed(origin, &ResponseDispatchApproval::Automatic),
            Err(ActiveResponseExecutorError::OutcomeUnknown(reason))
            if reason == "completion readback requires a committed governed request"
        ));
    }
    Ok(())
}

#[test]
fn missing_or_unreadable_dispatch_stays_uncertain() {
    for lookup in [
        Ok(ResponseDispatchLoadOutcome::Missing),
        Err(PortError::unavailable()),
        Err(PortError::integrity_failure()),
    ] {
        assert!(matches!(
            retained_dispatch(lookup),
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }
}

#[test]
fn completion_requires_the_exact_current_cursor_even_if_an_older_receipt_exists() -> TestResult {
    let key = ResponsePlanKey {
        tenant_id: TenantId::new("tenant")?,
        action_id: ActionId::new("action")?,
    };
    let plan_hash = Digest32::new([2; 32]);
    let tip = OpaqueReceiptRef::new("latest")?;
    let cursor = ResponseReceiptCursor {
        tenant_id: key.tenant_id.clone(),
        action_id: key.action_id.clone(),
        plan_hash,
        generation: 3,
        current_evidence_id: tip.clone(),
    };
    let check = |lookup| validate_retained_cursor(lookup, &key, &plan_hash, 3, &tip);
    check(Ok(Some(cursor.clone())))?;
    for lookup in [
        Ok(None),
        Err(PortError::unavailable()),
        Ok(Some(ResponseReceiptCursor {
            tenant_id: TenantId::new("other")?,
            ..cursor.clone()
        })),
        Ok(Some(ResponseReceiptCursor {
            action_id: ActionId::new("other")?,
            ..cursor.clone()
        })),
        Ok(Some(ResponseReceiptCursor {
            plan_hash: Digest32::new([3; 32]),
            ..cursor.clone()
        })),
        Ok(Some(ResponseReceiptCursor {
            generation: 2,
            ..cursor.clone()
        })),
        Ok(Some(ResponseReceiptCursor {
            generation: 4,
            ..cursor.clone()
        })),
        Ok(Some(ResponseReceiptCursor {
            current_evidence_id: OpaqueReceiptRef::new("completion")?,
            ..cursor
        })),
    ] {
        assert!(matches!(
            check(lookup),
            Err(ActiveResponseExecutorError::OutcomeUnknown(_))
        ));
    }
    Ok(())
}
