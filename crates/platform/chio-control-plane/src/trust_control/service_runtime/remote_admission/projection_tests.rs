use super::*;
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationId, AdmissionTerminalReplay,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn terminal() -> TestResult<AdmissionTerminal> {
    Ok(AdmissionTerminal {
        operation_id: AdmissionOperationId::from_persisted("a".repeat(64))?,
        state: AdmissionOperationState::Completed,
        replay: AdmissionTerminalReplay::Receipt {
            receipt_id: AdmissionIdentifier::try_new("receipt_id", "returned")?,
            projection_digest: AdmissionDigest::try_new("projection_digest", "b".repeat(64))?,
        },
    })
}

fn wire(expected: &AdmissionTerminal) -> AdmissionTerminalWire {
    AdmissionTerminalWire {
        operation_id: expected.operation_id.clone(),
        state: expected.state,
        replay: expected.replay.clone(),
    }
}

#[test]
fn only_the_exact_verified_terminal_can_be_acknowledged() -> TestResult {
    let expected = terminal()?;
    assert_eq!(
        check_acknowledgement(expected.clone(), wire(&expected))?,
        expected
    );
    let mut id = wire(&expected);
    id.operation_id = AdmissionOperationId::from_persisted("d".repeat(64))?;
    let mut state = wire(&expected);
    state.state = AdmissionOperationState::OutcomeUnknownAfterDispatch;
    let mut receipt = wire(&expected);
    receipt.replay = AdmissionTerminalReplay::Receipt {
        receipt_id: AdmissionIdentifier::try_new("receipt_id", "different")?,
        projection_digest: AdmissionDigest::try_new("projection_digest", "b".repeat(64))?,
    };
    let mut digest = wire(&expected);
    digest.replay = AdmissionTerminalReplay::Receipt {
        receipt_id: AdmissionIdentifier::try_new("receipt_id", "returned")?,
        projection_digest: AdmissionDigest::try_new("projection_digest", "c".repeat(64))?,
    };
    for changed in [id, state, receipt, digest] {
        assert!(matches!(
            check_acknowledgement(expected.clone(), changed),
            Err(ReceiptStoreError::OutcomeUnknown(_))
        ));
    }
    Ok(())
}

#[test]
fn lost_or_invalid_terminal_response_cannot_authorize_a_retry() {
    for failure in [
        RemoteAdmissionError::Transport("untrusted reply".into()),
        RemoteAdmissionError::Protocol("untrusted reply".into()),
    ] {
        assert!(matches!(
            commit_error(failure),
            ReceiptStoreError::OutcomeUnknown(message) if !message.contains("untrusted")
        ));
    }
}
