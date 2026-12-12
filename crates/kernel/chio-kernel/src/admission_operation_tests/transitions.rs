use super::*;

#[test]
fn transition_matrix_is_exhaustive() {
    for kind in AdmissionOperationKind::ALL {
        let requirements = binding(kind).participant_requirements();
        for from in AdmissionOperationState::ALL {
            for to in AdmissionOperationState::ALL {
                let expected = expected_transition(kind, requirements, from, to);
                assert_eq!(
                    is_legal_transition(kind, requirements, from, to),
                    expected,
                    "unexpected transition for {kind:?}: {from:?} -> {to:?}"
                );
            }
        }
    }
}

#[test]
fn dispatch_commit_version_follows_the_configured_state_path() {
    let tool = AdmissionParticipantRequirements {
        broker_attempt: true,
        budget_capture: true,
        ..AdmissionParticipantRequirements::NONE
    };
    assert_eq!(
        expected_dispatch_committed_version(AdmissionOperationKind::ToolDispatch, tool, 1),
        Ok(6)
    );
    assert_eq!(
        expected_dispatch_committed_version(
            AdmissionOperationKind::ToolDispatch,
            AdmissionParticipantRequirements {
                approval: true,
                ..tool
            },
            1,
        ),
        Ok(7)
    );
    assert_eq!(
        expected_dispatch_committed_version(
            AdmissionOperationKind::ToolDispatch,
            channel_requirements(),
            2,
        ),
        Ok(7)
    );
    assert_eq!(
        expected_dispatch_committed_version(
            AdmissionOperationKind::GovernedActiveResponse,
            AdmissionParticipantRequirements {
                approval: true,
                ..AdmissionParticipantRequirements::NONE
            },
            1,
        ),
        Ok(4)
    );
    assert_eq!(
        expected_dispatch_committed_version(
            AdmissionOperationKind::GovernedEconomicMutation,
            AdmissionParticipantRequirements::NONE,
            1,
        ),
        Err(AdmissionOperationError::StateKindMismatch {
            kind: AdmissionOperationKind::GovernedEconomicMutation,
            state: AdmissionOperationState::DispatchCommitted,
        })
    );
}

fn expected_transition(
    kind: AdmissionOperationKind,
    requirements: AdmissionParticipantRequirements,
    from: AdmissionOperationState,
    to: AdmissionOperationState,
) -> bool {
    if kind == AdmissionOperationKind::GovernedEconomicMutation {
        return [
            (
                AdmissionOperationState::Prepared,
                AdmissionOperationState::MutationReady,
            ),
            (
                AdmissionOperationState::MutationReady,
                AdmissionOperationState::MutationSubmitted,
            ),
            (
                AdmissionOperationState::Prepared,
                AdmissionOperationState::EconomicMutationNotApplied,
            ),
            (
                AdmissionOperationState::MutationReady,
                AdmissionOperationState::EconomicMutationNotApplied,
            ),
            (
                AdmissionOperationState::MutationSubmitted,
                AdmissionOperationState::EconomicMutationNotApplied,
            ),
            (
                AdmissionOperationState::MutationSubmitted,
                AdmissionOperationState::EconomicMutationApplied,
            ),
        ]
        .contains(&(from, to));
    }
    let mut path = vec![AdmissionOperationState::Prepared];
    if requirements.broker_attempt {
        path.push(AdmissionOperationState::BrokerAttemptRegistered);
    }
    if requirements.budget_capture {
        path.push(AdmissionOperationState::BudgetAuthorized);
    }
    if requirements.approval {
        path.push(AdmissionOperationState::ApprovalReserved);
    }
    path.push(AdmissionOperationState::ReadyToDispatch);
    if requirements.budget_capture {
        path.push(AdmissionOperationState::CapturePending);
    }
    path.extend([
        AdmissionOperationState::DispatchCommitted,
        AdmissionOperationState::Finalizing,
        AdmissionOperationState::Completed,
    ]);
    let mut edges = path
        .array_windows::<2>()
        .map(|edge| (edge[0], edge[1]))
        .collect::<Vec<_>>();
    if requirements.budget_capture && requirements.approval {
        let approval_source = if requirements.broker_attempt {
            AdmissionOperationState::BrokerAttemptRegistered
        } else {
            AdmissionOperationState::Prepared
        };
        edges.extend([
            (approval_source, AdmissionOperationState::ApprovalRequired),
            (
                AdmissionOperationState::ApprovalRequired,
                AdmissionOperationState::BudgetAuthorized,
            ),
            (
                AdmissionOperationState::BudgetAuthorized,
                AdmissionOperationState::ReadyToDispatch,
            ),
        ]);
    }
    edges.push((
        AdmissionOperationState::Finalizing,
        AdmissionOperationState::DeniedAfterDelivery,
    ));
    edges.extend([
        (
            AdmissionOperationState::DispatchCommitted,
            AdmissionOperationState::NotAcceptedAfterDispatchCommit,
        ),
        (
            AdmissionOperationState::DispatchCommitted,
            AdmissionOperationState::OutcomeUnknownAfterDispatch,
        ),
        (
            AdmissionOperationState::Finalizing,
            AdmissionOperationState::OutcomeUnknownAfterDispatch,
        ),
    ]);
    for state in path
        .into_iter()
        .take_while(|state| *state != AdmissionOperationState::DispatchCommitted)
    {
        edges.push((state, AdmissionOperationState::CompensatedBeforeDispatch));
    }
    edges.contains(&(from, to))
}
