use super::*;
use crate::admission_operation_store::dpop_claim as participant;
use chio_kernel::admission_operation::dpop_claim::DpopReplayClaimDisposition;

#[test]
fn native_dpop_ledger_snapshot_retains_exact_claim_after_release() -> AnchoredTestResult {
    let fixture = fixture_real_time();
    let source = Source::new(&fixture, false)?;
    let authority = activate(&fixture, &source)?;
    let (initial, lease, credential) = setup(
        &fixture,
        &authority,
        "dpop-ledger-snapshot",
        "sqlite-dpop-ledger-proof",
        DpopReplayClaimPhase::Dispatch,
    )?;
    let intent = candidate(
        &initial,
        "claim",
        credential,
        DpopReplayClaimPhase::Dispatch,
    )?;
    let (operation, reference) =
        fixture
            .store
            .claim_dpop_replay(&initial, &lease, &intent, now_ms())?;
    let snapshot = {
        let connection = fixture.store.connection()?;
        let snapshot =
            participant::dispatch_snapshot(&connection, &operation, 0)?.ok_or("live snapshot")?;
        assert_eq!(snapshot.reference, reference);
        assert_eq!(snapshot.intent, intent);
        assert_eq!(
            snapshot.disposition,
            DpopReplayClaimDisposition::ReservedBeforeDispatch
        );
        assert!(participant::dispatch_snapshot(&connection, &operation, 1).is_err());
        participant::verify_dispatch_snapshot(&connection, &operation, &Some(snapshot.clone()))?;
        let mut invalid = snapshot.clone();
        invalid.disposition = DpopReplayClaimDisposition::ReleasedBeforeDispatch;
        assert!(
            participant::verify_dispatch_snapshot(&connection, &operation, &Some(invalid)).is_err()
        );
        snapshot
    };
    let (operation, lease) = capture_pending(&fixture, operation, &lease)?;
    fixture
        .store
        .release_dpop_replay(&operation, &lease, &reference, now_ms())?;
    let connection = fixture.store.connection()?;
    assert!(participant::dispatch_snapshot(&connection, &operation, 0).is_err());
    participant::verify_dispatch_snapshot(&connection, &operation, &Some(snapshot))?;
    Ok(())
}
