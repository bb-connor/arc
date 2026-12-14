//! Channel terminal projections rebase immutable evidence over a later checkpoint.

use super::*;
use crate::admission_operation::test_signing::TestOriginalReceipt;

#[test]
fn channel_terminal_projection_rebases_immutable_evidence_over_a_later_checkpoint() -> TestResult<()>
{
    let fixture = build_fixture(7, "terminal-later-rebase")?;
    let kernel = TestOriginalReceipt::from_seed(36)?;
    let original = kernel.authority(
        fixture.base.operation.binding(),
        AdmissionAuthorityUse::Fresh,
    )?;
    let signed_outcome = sign_channel_terminal_outcome_commitment(
        &fixture.base.operation,
        &fixture.base.reservation,
        &fixture.base.receipt,
        &fixture.base.tool_outcome,
        &fixture.base.context,
        &kernel.receipt_signer()?,
        &original,
    )?;
    let kernel_key = kernel.receipt_key().public_key();
    let outcome = verify_channel_terminal_outcome_commitment(
        &signed_outcome,
        &kernel_key.id(),
        &fixture.base.reservation,
        fixture.base.receipt.receipt(),
        &super::receipt_pins(&kernel_key)?,
    )?;
    let mut later_view = fixture.base.advance.current_view().view().clone();
    later_view.checkpoint_sequence = later_view
        .checkpoint_sequence
        .checked_add(1)
        .ok_or(AdmissionOperationError::TerminalProjectionBindingMismatch)?;
    later_view.checkpoint_digest = channel_digest("terminal-later-rebase-checkpoint");
    later_view.observed_at = 1_700;
    later_view.seal(&anchor_signer(), &anchor_pins()?)?;
    let later_view = verify_economic_state_view(later_view, &anchor_pins()?)?;
    let issued_at = 1_701;
    let transition = compose_channel_terminal_transition(
        fixture.base.advance.open(),
        &fixture.base.reservation,
        fixture.base.advance.next_state(),
        fixture.base.advance.receipt(),
        &outcome,
        &later_view,
        issued_at,
    )?;
    let anchored_advance = verified_terminal_batch(
        &later_view,
        fixture.base.operation.binding().operation_id().as_str(),
        transition.transitions().to_vec(),
        issued_at,
    )?;
    let advance = verify_channel_terminal_advance(
        fixture.base.advance.open(),
        &fixture.base.reservation,
        fixture.base.advance.prior_state(),
        fixture.base.advance.next_state(),
        fixture.base.advance.receipt(),
        &outcome,
        &anchored_advance,
    )?;
    assert_eq!(
        advance.obligation_atom(),
        fixture.base.advance.obligation_atom()
    );
    assert_eq!(advance.next_state(), fixture.base.advance.next_state());
    assert!(fixture.base.context.trusted_time_unix_ms < advance.batch_issued_at());

    let (channel, obligation) = VerifiedChannelTerminalProjectionV1::from_verified(
        &fixture.base.operation,
        &fixture.base.context,
        &fixture.base.receipt,
        &fixture.base.tool_outcome,
        &advance,
        &original,
    )?;
    assert_eq!(
        obligation.as_ref().map(ObligationProjection::atom),
        fixture.base.atom.as_ref()
    );
    let projection =
        AdmissionTerminalProjection::Completed(Box::new(AdmissionCompletedProjection {
            context: fixture.base.context.clone(),
            receipt: fixture.base.receipt.clone(),
            tool_outcome: Some(fixture.base.tool_outcome.clone()),
            payment_evidence: None,
            authorization: None,
            eligibility: None,
            observer_work: None,
            obligation,
            channel_terminal: Some(channel),
        }));
    let verified = kernel.sign_and_verify(&fixture.base.operation, &projection, &capabilities())?;
    assert_eq!(
        verified
            .channel_terminal()
            .ok_or(AdmissionOperationError::TerminalProjectionBindingMismatch)?
            .batch_issued_at(),
        issued_at
    );
    Ok(())
}
