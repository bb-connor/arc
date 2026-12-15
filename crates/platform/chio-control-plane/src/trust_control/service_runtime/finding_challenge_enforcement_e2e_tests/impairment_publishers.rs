//! Impairment publisher for finalization against the settlement choke point.

use super::*;

/// A publisher that must never be asked to move anything. Settlement
/// refuses every bond impairment before dispatch, so a finalization that
/// reached this publisher at all would be a defect.
pub(super) struct UnreachablePublisher;

impl FindingImpairmentPublisher for UnreachablePublisher {
    fn publish(
        &self,
        _intent: &chio_settle::FindingImpairmentIntent,
        _call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        Err(FindingImpairmentPublishError::Permanent(
            "a refused bond impairment must never be dispatched".to_string(),
        ))
    }

    fn observe(
        &self,
        _intent: &chio_settle::FindingImpairmentIntent,
        _call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        Err(FindingImpairmentPublishError::Permanent(
            "a refused bond impairment has no transaction to observe".to_string(),
        ))
    }
}
