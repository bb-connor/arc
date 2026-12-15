use super::*;
use crate::admission_operation::{AdmissionRecoveryError, AdmissionRecoveryFailureKind};

fn quoted_payment(
    name: &str,
    units: u64,
    currency: &str,
) -> Result<(RetainedRail, VerifiedCapability), Box<dyn std::error::Error>> {
    let mut expected = make_mustprepay_intent(name, "durable-server", "mutate", units, currency);
    if (name, units, currency) == ("review-payment-quote-five", 5, "USD") {
        // Approve the full provisional exposure before enrolling the smaller prepaid debit.
        expected.max_amount = Some(MonetaryAmount {
            units: 10,
            currency: "USD".into(),
        });
    }
    let mut fixture = retained_rail(name, true)?;
    fixture.request.governed_intent = Some(expected.clone());
    let origin = &fixture.origin;
    let verified = origin.verify(&fixture.kernel, &fixture.request)?;

    // The standard payment profile must not admit governed quotes.
    let budgeted = origin.enrollment.enroll_budgeted_local(
        crate::kernel::admission_coordinator::EnrollmentInput {
            kernel: &fixture.kernel,
            snapshot: origin.snapshot.clone(),
            policy: &origin.policy,
            request: &fixture.request,
            subject: &origin.subject,
        },
        &verified,
        true,
    );
    assert!(
        matches!(&budgeted, Err(KernelError::AdmissionRecovery(failure))
        if matches!(failure.as_ref(), AdmissionRecoveryError::Item {
            kind: AdmissionRecoveryFailureKind::ContractChanged,
            detail,
        } if detail == "durable admission signing identity changed"))
    );
    match (name, units, currency) {
        ("review-payment-quote-five", 5, "USD") => {
            origin.enrollment.enroll_quoted_local(
                crate::kernel::admission_coordinator::EnrollmentInput {
                    kernel: &fixture.kernel,
                    snapshot: origin.snapshot.clone(),
                    policy: &origin.policy,
                    request: &fixture.request,
                    subject: &origin.subject,
                },
                &verified,
                &expected,
            )?;
        }
        ("review-payment-unsupported-quote", 100, "USD")
        | ("review-payment-unsupported-quote", 5, "EUR") => {
            // Cross only the amount and currency. Both templates are admissible
            // for this refusal test, and share the same request ID and times.
            let mut crossed = expected.clone();
            let (other_units, other_currency) = if currency == "USD" {
                (5, "EUR")
            } else {
                (100, "USD")
            };
            let other = MonetaryAmount {
                units: other_units,
                currency: other_currency.into(),
            };
            crossed.max_amount = Some(other.clone());
            crossed
                .metered_billing
                .as_mut()
                .ok_or("missing metered billing")?
                .quote
                .quoted_cost = other;
            let enroll = |intent| {
                origin.enrollment.enroll_unsupported_quote_local(
                    crate::kernel::admission_coordinator::EnrollmentInput {
                        kernel: &fixture.kernel,
                        snapshot: origin.snapshot.clone(),
                        policy: &origin.policy,
                        request: &fixture.request,
                        subject: &origin.subject,
                    },
                    &verified,
                    intent,
                )
            };
            let crossed_enrollment = enroll(&crossed);
            assert!(
                matches!(&crossed_enrollment, Err(KernelError::AdmissionRecovery(failure))
                if matches!(failure.as_ref(), AdmissionRecoveryError::Item {
                    kind: AdmissionRecoveryFailureKind::ContractChanged,
                    detail,
                } if detail == "durable admission signing identity changed"))
            );
            enroll(&expected)?;
        }
        _ => return Err("unexpected payment quote fixture".into()),
    }
    Ok((fixture, verified))
}

#[test]
fn review_payment_quote_five_ceiling_cannot_cover_ten_exposure() -> TestResult {
    let name = "review-payment-quote-five";
    let mut fixture = retained_rail(name, true)?;
    let expected = make_mustprepay_intent(name, "durable-server", "mutate", 5, "USD");
    fixture.request.governed_intent = Some(expected.clone());
    let origin = &fixture.origin;
    let verified = origin.verify(&fixture.kernel, &fixture.request)?;
    let quoted = origin.enrollment.enroll_quoted_local(
        crate::kernel::admission_coordinator::EnrollmentInput {
            kernel: &fixture.kernel,
            snapshot: origin.snapshot.clone(),
            policy: &origin.policy,
            request: &fixture.request,
            subject: &origin.subject,
        },
        &verified,
        &expected,
    );
    assert!(
        matches!(&quoted, Err(KernelError::AdmissionRecovery(failure))
        if matches!(failure.as_ref(), AdmissionRecoveryError::Item {
            kind: AdmissionRecoveryFailureKind::ContractChanged,
            detail,
        } if detail == "durable admission signing identity changed"))
    );
    let error =
        authorize_quote_five_without_dispatch(&fixture.kernel, &fixture.request, origin, &verified)
            .err()
            .ok_or("five-unit ceiling covered ten-unit exposure")?;
    assert!(matches!(error.downcast_ref::<KernelError>(),
        Some(KernelError::GovernedTransactionDenied(reason))
        if reason == "governed intent amount is lower than the provisional invocation charge"));
    assert!(!fixture.store.has_operation());
    assert!(fixture.store.payment_journal().is_none());
    let calls = &fixture.calls;
    assert!(calls
        .authorizations
        .lock()
        .map_err(|_| "authorization lock")?
        .is_empty());
    assert!(calls
        .captures
        .lock()
        .map_err(|_| "capture lock")?
        .is_empty());
    assert!(calls.queries.lock().map_err(|_| "query lock")?.is_empty());
    assert!(calls
        .releases
        .lock()
        .map_err(|_| "release lock")?
        .is_empty());
    assert!(calls.refunds.lock().map_err(|_| "refund lock")?.is_empty());
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn review_payment_amount_refund_uses_quote_five_and_preserves_exposure_ten() -> TestResult {
    let (
        RetainedRail {
            kernel,
            request,
            store,
            invocations,
            calls,
            origin,
        },
        verified,
    ) = quoted_payment("review-payment-quote-five", 5, "USD")?;
    let governed = authorize_quote_five_without_dispatch(&kernel, &request, &origin, &verified)?;
    let operation = store.operation();
    let journal = store.payment_journal().ok_or("original journal")?;
    assert_eq!(journal.amount_units, 10);
    let hold = store
        .budget_store()
        .get_budget_hold(
            operation
                .budget_hold_id()
                .ok_or("original hold ID")?
                .as_str(),
        )?
        .ok_or("original hold")?;
    assert_eq!(hold.authorized_exposure_units, 10);
    kernel.compensate_durable_admission_before_dispatch(
        &operation,
        serde_json::json!({"authority": "actual-debit-regression"}),
        current_unix_timestamp_ms(),
        None,
        compensation_response((&origin.snapshot, &verified), &request, Some(&governed)),
    )?;
    let refunds = calls.refunds.lock().map_err(|_| "refund lock")?;
    assert_eq!(refunds.len(), 1);
    assert_eq!(
        refunds[0].1, 5,
        "refund the actual quote, not the exposure ceiling"
    );
    assert_eq!(refunds[0].2, "USD");
    assert_eq!(refunds[0].3, operation.binding().operation_id().as_str());
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert_released_budget(&store)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

fn assert_quote_refused_before_any_hold(units: u64, currency: &str) -> TestResult {
    let (
        RetainedRail {
            kernel,
            request,
            store,
            invocations,
            calls,
            origin,
        },
        verified,
    ) = quoted_payment("review-payment-unsupported-quote", units, currency)?;
    let error = authorize_without_dispatch(&kernel, &request, (&origin.snapshot, &verified))
        .err()
        .ok_or("unsupported quote was authorized")?;
    assert!(
        matches!(error.downcast_ref::<KernelError>(), Some(KernelError::AdmissionRecovery(failure))
        if matches!(failure.as_ref(), crate::admission_operation::AdmissionRecoveryError::Item {
            kind: crate::admission_operation::AdmissionRecoveryFailureKind::UnsupportedState,
            detail,
        } if detail == "durable rail debit must be positive, within exposure, and in its currency"))
    );
    assert!(store.payment_journal().is_none());
    assert!(store.operation().budget_hold_id().is_none());
    assert!(calls
        .authorizations
        .lock()
        .map_err(|_| "authorization lock")?
        .is_empty());
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn review_payment_amount_over_exposure_refuses_before_effect() -> TestResult {
    assert_quote_refused_before_any_hold(100, "USD")
}

#[test]
fn review_payment_amount_currency_mismatch_refuses_before_effect() -> TestResult {
    assert_quote_refused_before_any_hold(5, "EUR")
}
