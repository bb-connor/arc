//! Live advancement is distinct from authentication of a completed slot.

use super::*;
use crate::clearing::finalization::FinalizationExpiry;
use chio_core_types::economic_continuity::{
    verify_economic_state_batch_advance, EconomicStateAnchorPins, VerifiedEconomicStateBatchAdvance,
};
use chio_federation::quorum_cert::{
    verify_for_execution, ExpectedQuorumAuthorization, QuorumExecutionContext,
    VerifiedQuorumAuthorization,
};

impl ClearingLifecycleReplayBatchVerifier {
    /// Verify one new finalization against the current epoch and slot anchors.
    ///
    /// The caller supplies an independently authorized action and a fresh
    /// clock reading. The snapshot, manifest, every acknowledgement and
    /// acceptance, and the quorum must still be live at that instant. A
    /// successor still requires the economic anchor's normal commit protocol.
    pub fn verify_live_finalization_advance(
        &self,
        current: &VerifiedEconomicStateView,
        batch: EconomicStateBatchV1,
        anchors: &EconomicStateAnchorPins,
        expected: &ExpectedQuorumAuthorization<'_>,
        execution: &QuorumExecutionContext<'_>,
        trusted_now_unix_ms: u64,
    ) -> Result<VerifiedEconomicStateBatchAdvance, EconomicStateAnchorError> {
        let reject = || rejected_batch(&batch);
        let ClearingLifecycleReplayEvidenceV1::Finalize { finalization } = &self.replay.evidence
        else {
            return Err(reject());
        };
        if trusted_now_unix_ms < self.pins.trusted_time_unix_ms {
            return Err(reject());
        }
        let now = quorum_seconds(trusted_now_unix_ms).map_err(|_| reject())?;
        // Refuse untrusted batch input before consulting any external authority.
        // The final advance also enforces the full predecessor and root checks.
        batch.verify_signature(anchors)?;
        current.view().verify(anchors)?;
        // Historical and active checks must use the same pinned log and trust.
        let result = verify_clearing_lifecycle_replay_with_outcome(
            current,
            &batch,
            &self.replay,
            &self.pins,
            Some(&execution.history),
            self.dispute_resolver.as_deref(),
            self.settlement_outcome_verifier.as_deref(),
        )
        .map_err(|_| reject())?;
        let ClearingReplayResultV1::HistoricalFinalization { quorum: recorded } = result else {
            return Err(reject());
        };
        // Replay authenticated these immutable inputs at the original
        // admission and acceptance clocks. Check their exclusive deadlines
        // at the independent write clock, without rounding to quorum seconds
        // or changing the dispute observation or any retained pin.
        finalization
            .acceptances
            .require_unexpired_inputs(trusted_now_unix_ms)
            .map_err(|_| reject())?;
        let live =
            verify_for_execution(&finalization.quorum_authorization, expected, execution, now)
                .map_err(|_| reject())?;
        let body = &finalization.signed_finalization.body;
        let action = body.quorum_action_preimage().map_err(|_| reject())?;
        if !live.is_current_at(now)
            || live.scope_id() != self.pins.governance_scope_id
            || quorum_millis(live.issued_at()).map_err(|_| reject())? < body.finalized_at_unix_ms
            || live.verify_action_preimage(&action).is_err()
        {
            return Err(reject());
        }
        let verifier = LiveFinalization::bind(&batch, live, &recorded)?;
        verify_economic_state_batch_advance(current, batch, anchors, &verifier)
    }
}

impl ClearingAcceptancesReplayV1 {
    // A deadline check only. The caller must authenticate the original replay.
    pub(in crate::clearing) fn require_unexpired_inputs(
        &self,
        trusted_now_unix_ms: u64,
    ) -> Result<(), ClearingError> {
        FinalizationExpiry::from_inputs(&self.request, &self.acceptances)
            .require_unexpired_at(trusted_now_unix_ms)
    }
}

// This private adapter consumes live evidence and never leaves the call.
// Its result can only be applied to the one authenticated batch.
struct LiveFinalization {
    batch_id: String,
    checkpoint_digest: String,
    quorum: EconomicQuorumBindingV1,
}

impl LiveFinalization {
    fn bind(
        batch: &EconomicStateBatchV1,
        live: VerifiedQuorumAuthorization,
        recorded: &EconomicQuorumBindingV1,
    ) -> Result<Self, EconomicStateAnchorError> {
        let action = live.action_digest();
        let quorum = crate::clearing::finalization::quorum_binding(&live.into_reference(), action)
            .map_err(|_| rejected_batch(batch))?;
        if &quorum != recorded {
            return Err(rejected_batch(batch));
        }
        Ok(Self {
            batch_id: batch.batch_id.clone(),
            checkpoint_digest: batch.checkpoint_digest.clone(),
            quorum,
        })
    }
}

impl EconomicTransitionProofVerifier for LiveFinalization {
    fn verify_transition(
        &self,
        _current: Option<&EconomicResourceHeadV1>,
        transition: &EconomicStateTransitionV1,
    ) -> Result<EconomicTransitionAuthorizationV1, EconomicStateAnchorError> {
        Err(EconomicStateAnchorError::TransitionProofRejected(
            transition.resource_key.clone(),
        ))
    }

    fn verify_batch(
        &self,
        _current: &VerifiedEconomicStateView,
        batch: &EconomicStateBatchV1,
    ) -> Result<Vec<EconomicTransitionAuthorizationV1>, EconomicStateAnchorError> {
        if self.batch_id != batch.batch_id || self.checkpoint_digest != batch.checkpoint_digest {
            return Err(rejected_batch(batch));
        }
        Ok(vec![
            EconomicTransitionAuthorizationV1::NOfM {
                quorum: self.quorum.clone()
            };
            batch.transitions.len()
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_completion_alone_never_authorizes_a_successor() {
        let recorded = ClearingReplayResultV1::HistoricalFinalization {
            quorum: EconomicQuorumBindingV1 {
                authorization_slot_id: "11".repeat(32),
                authorization_id: "22".repeat(32),
                action_digest: "33".repeat(32),
                signer_set_digest: "44".repeat(32),
            },
        };
        assert!(matches!(
            recorded.direct_advance(),
            Err(ClearingError::AuthorityVerification)
        ));
        assert!(matches!(
            ClearingReplayResultV1::Direct.direct_advance(),
            Ok(EconomicTransitionAuthorizationV1::Direct)
        ));
    }
}
