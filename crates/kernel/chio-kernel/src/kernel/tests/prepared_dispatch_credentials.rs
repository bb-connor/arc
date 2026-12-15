//! Local preparation is not durable credential ownership or dispatch authority.

use super::*;
use crate::kernel::credential_reservation::PreparedDispatchCredentials;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys};
use std::sync::{atomic::AtomicU8, Arc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[path = "prepared_dispatch_credentials/fixture.rs"]
mod fixture;
use fixture::Fixture;

#[test]
fn dispatch_deadline_cannot_outlive_a_shorter_signed_approval() -> TestResult {
    let mut fixture = Fixture::new_with_dpop()?;
    let mut body = fixture
        .request
        .approval_token
        .as_ref()
        .ok_or("approval")?
        .body();
    body.expires_at = current_unix_timestamp() + 10;
    let expires = body.expires_at;
    fixture.request.approval_token = Some(GovernedApprovalToken::sign(
        body,
        &voter(&fixture.approver),
    )?);
    let prepared = fixture.kernel.prepare_dispatch_credentials(
        &fixture.snapshot,
        &fixture.request,
        &fixture.request.capability,
        false,
        current_unix_timestamp(),
        false,
    )?;
    assert_eq!(prepared.valid_until_unix_ms(None)?, expires * 1000);
    fixture.assert_no_writes()?;
    assert_eq!(
        fixture.prepare()?.valid_until_unix_ms(None)?,
        expires * 1000
    );
    Ok(())
}

#[test]
fn oversized_dpop_identity_denies_before_other_credential_probes_or_mutations() -> TestResult {
    let mut fixture = Fixture::new_with_dpop()?;
    fixture
        .request
        .dpop_proof
        .as_mut()
        .ok_or("dpop proof")?
        .body
        .nonce = "private-proof-nonce".repeat(300);
    fixture.nonce.mode.store(2, Ordering::SeqCst);
    let result = fixture.prepare();
    assert!(result
        .as_ref()
        .is_err_and(|error| error.to_string().contains("4096-byte limit")));
    fixture.assert_no_writes()?;
    Ok(())
}

#[test]
fn prepared_dpop_evidence_requires_exact_admission_before_any_credential_mutates() -> TestResult {
    let fixture = Fixture::new_with_dpop()?;
    let prepared = fixture.prepare()?;
    fixture.assert_no_writes()?;
    assert!(
        matches!(prepared.reserve(), Err(KernelError::DurableAdmission(reason)) if reason == "operation-owned credentials require their exact admission episode")
    );
    fixture.assert_no_writes()?;
    Ok(())
}

#[test]
fn missing_dpop_authority_denies_before_other_credentials_mutate() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.nonce.mode.store(2, Ordering::SeqCst);
    let result = fixture.kernel.prepare_dispatch_credentials(
        &fixture.snapshot,
        &fixture.request,
        &fixture.request.capability,
        true,
        current_unix_timestamp(),
        false,
    );
    assert!(matches!(
        result,
        Err(KernelError::Dpop(crate::dpop::DpopError::MissingAuthority))
    ));
    fixture.assert_no_writes()?;
    Ok(())
}

#[test]
fn prepared_credentials_and_dropped_plans_do_not_mutate_replay_stores() -> TestResult {
    let fixture = Fixture::new()?;
    let plan = fixture.prepare()?;
    fixture.assert_no_writes()?;
    drop(plan);
    fixture.assert_no_writes()?;
    let reservation = fixture.prepare()?.reserve()?;
    assert!(fixture.nonce_consumed()?);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    assert_eq!(fixture.writes(), (1, 0, 1, 0, 0));
    reservation.rollback_before_dispatch()?;
    assert!(!fixture.nonce_consumed()?);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    assert_eq!(fixture.writes(), (1, 1, 1, 0, 1));
    Ok(())
}

#[test]
fn competing_prepared_credentials_cannot_release_the_winning_reservation() -> TestResult {
    let fixture = Fixture::new()?;
    let first = fixture.prepare()?;
    let second = fixture.prepare()?;
    fixture.assert_no_writes()?;
    let mut owner = first.reserve()?;
    let refused = second.reserve();
    assert!(matches!(
        refused,
        Err(KernelError::ExecutionNonce(
            crate::execution_nonce::ExecutionNonceError::Replayed
        ))
    ));
    assert!(fixture.nonce_consumed()?);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    assert_eq!(fixture.writes(), (2, 0, 1, 0, 0));
    owner.commit()?;
    assert_eq!(fixture.writes(), (2, 0, 1, 1, 0));
    drop(owner);
    assert!(fixture.prepare()?.reserve().is_err());
    assert!(fixture.nonce_consumed()?);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    Ok(())
}

#[test]
fn prepared_credentials_validate_the_complete_set_before_any_reservation() -> TestResult {
    let mut fixture = Fixture::new()?;
    let mut body = fixture
        .request
        .approval_token
        .as_ref()
        .ok_or("approval")?
        .body();
    assert_eq!(body.request_id, fixture.request.request_id);
    body.request_id = "different-request".into();
    let wrong_request = GovernedApprovalToken::sign(body, &voter(&fixture.approver))?;
    // The binding check runs before signature verification in admission.
    let approver = fixture.approver.public_key();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, approver.clone())])?;
    assert!(wrong_request.verify_signature(&approver.id(), &pins)?);
    fixture.request.approval_token = Some(wrong_request);
    let refused = fixture.prepare();
    assert!(refused.as_ref().is_err_and(|error| error
        .to_string()
        .contains("approval token request binding does not match")));
    fixture.assert_no_writes()?;
    Ok(())
}

#[test]
fn prepared_credentials_reject_expiry_before_the_first_store_write() -> TestResult {
    for nonce_expiry in [true, false] {
        let mut fixture = Fixture::new()?;
        let expiry = if nonce_expiry {
            fixture.request.approval_token = None;
            u64::try_from(
                fixture
                    .request
                    .execution_nonce
                    .as_ref()
                    .ok_or("nonce")?
                    .expires_at(),
            )?
        } else {
            fixture.request.execution_nonce = None;
            fixture
                .request
                .approval_token
                .as_ref()
                .ok_or("approval")?
                .expires_at
        };
        let prepared = fixture.prepare()?;
        fixture.assert_no_writes()?;
        fixture.clock.set(expiry);
        let refused = prepared.reserve();
        assert!(
            refused.as_ref().is_err_and(|error| {
                matches!(
                    (nonce_expiry, error),
                    (
                        true,
                        KernelError::ExecutionNonce(ExecutionNonceError::Expired { .. })
                    ) | (
                        false,
                        KernelError::Clock(chio_security_types::clock::ClockError::Expired)
                    )
                ) && error.to_string().to_lowercase().contains("expired")
            }),
            "credential did not reject at its expiry boundary"
        );
        fixture.assert_no_writes()?;
    }
    Ok(())
}

#[test]
fn prepared_credentials_contain_reservation_panics_and_release_earlier_markers() -> TestResult {
    let fixture = Fixture::new()?;
    let prepared = fixture.prepare()?;
    fixture.assert_no_writes()?;
    fixture.nonce.mode.store(2, Ordering::SeqCst);
    let refused = prepared.reserve();
    assert!(matches!(refused,
        Err(KernelError::CredentialReservationCleanup { cause, cleanup })
        if matches!(*cause, KernelError::Internal(ref reason)
            if reason.contains("execution nonce reservation panicked"))
        && matches!(*cleanup, KernelError::Internal(ref reason)
            if reason.contains("execution nonce dispatch reservation was not owned during rollback"))
    ));
    assert_eq!(fixture.dpop_occupancy()?, 0);
    assert!(!fixture.nonce_consumed()?);
    assert_eq!(fixture.writes(), (1, 1, 0, 0, 0));
    Ok(())
}

#[test]
fn prepared_credentials_do_not_turn_approval_validation_into_replay_permission() -> TestResult {
    let fixture = Fixture::new()?;
    fixture
        .kernel
        .consume_governed_approval_for_dispatch(&fixture.request)?;
    let before = fixture.writes();
    let prepared = fixture.prepare()?;
    assert_eq!(fixture.writes(), before);
    let refused = prepared.reserve();
    assert!(refused.as_ref().is_err_and(|error| error
        .to_string()
        .contains("approval token has already been consumed")));
    assert!(!fixture.nonce_consumed()?);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    assert_eq!(fixture.writes(), (1, 1, 2, 1, 0));
    Ok(())
}

#[test]
fn caller_authorization_preparation_preserves_no_presented_nonce_and_required_approval(
) -> TestResult {
    let mut fixture = Fixture::new()?;
    fixture.request.execution_nonce = None;
    fixture.nonce.mode.store(2, Ordering::SeqCst);
    let reservation = fixture.kernel.reserve_caller_authorization_credentials(
        &fixture.snapshot,
        &fixture.request,
        &fixture.request.capability,
        false,
        current_unix_timestamp(),
        true,
    )?;
    assert_eq!(fixture.writes(), (0, 0, 1, 0, 0));
    reservation.rollback_before_dispatch()?;
    let before = fixture.writes();
    fixture.request.approval_token = None;
    assert!(matches!(
        fixture.kernel.reserve_caller_authorization_credentials(
            &fixture.snapshot,
            &fixture.request,
            &fixture.request.capability,
            false,
            current_unix_timestamp(),
            true,
        ),
        Err(KernelError::GovernedTransactionDenied(reason))
            if reason == "strict reserve-for-caller payment authorization requires a governed approval token"
    ));
    assert_eq!(fixture.writes(), before);
    assert_eq!(fixture.dpop_occupancy()?, 0);
    Ok(())
}
