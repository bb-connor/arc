//! `ChioKernel` tool-call and plan evaluation path.
//!
//! Holds the synchronous and asynchronous evaluate entrypoints, the plan
//! evaluation helpers, and the long-form evaluation cores.

use chio_log_redact::redacted;

use self::delivery_preparation::PreparedToolDelivery;
use super::*;

mod async_evaluation_core;
mod async_nonce_preflight;
mod authority;
mod caller_execution;
mod delivery_preparation;
mod dispatch_commit_failure;
mod evaluation_entry;
pub(crate) mod evaluation_helpers;
mod invocation_capture;
#[cfg(feature = "admission-test-support")]
mod native_capture_checkpoint;
mod nested_flow_evaluation;
mod nested_flow_grant_selection;
mod original;
pub(in crate::kernel) mod receipt_permit;
mod return_recording;
#[cfg(feature = "admission-test-support")]
use native_capture_checkpoint::{NativeCaptureCheckpointContext, NativeCaptureCheckpointOutcome};
mod sync_evaluation_wrapper;

pub(in crate::kernel) use authority::EvaluationAuthority;
pub use caller_execution::{CallerExecutionReport, CallerStartCredentials, CallerStartResponse};
use original::EvaluationPurpose;
pub(in crate::kernel) use original::LocalToolCalls;
pub use original::OriginalEvaluationAuthority;

/// Disposition of the pre-execution budget hold when a strict-nonce preflight
/// is reached (nonce required, no nonce presented on the request).
///
/// The preflight is the point in the evaluation pipeline where the capability,
/// DPoP, governed-transaction, guard, runtime-admission, and budget checks have
/// all passed but the tool has not yet been dispatched. What happens to the
/// reserved hold there depends on who executes the tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreflightHoldDisposition {
    /// Reverse the pre-execution hold and return an incomplete preflight
    /// receipt. The same kernel re-takes the hold when the caller retries
    /// presenting the minted nonce, then dispatches the tool. This is the
    /// default for every in-process strict-nonce dispatch surface.
    ReverseForRetry,
    /// Keep the pre-execution hold reserved (open) and return a
    /// non-authoritative authorization receipt carrying the minted nonce. The
    /// kernel does not dispatch the tool: the caller presents the nonce to the
    /// real tool server, which verifies and consumes it and reconciles the
    /// reserved hold. Used by the sidecar mediated `/v1/evaluate` pre-execution
    /// authorization gate, where the reserved hold enforces `max_total_cost`
    /// against concurrent authorizations. An orphaned reserved hold (the caller
    /// never executes) is fail-closed: budget stays over-reserved until the
    /// crash reaper reclaims it, never over-subscribed.
    ReserveForCaller,
}

/// How an admitted execution request proceeds past its last admission step.
#[derive(Clone)]
pub(crate) enum DispatchMode {
    /// Dispatch to the registered tool server and finalize its return.
    Kernel,
    /// Reserve the operation-owned hold and nonce. Execution requires committed
    /// start authorization and authenticated delivery.
    ReserveForCaller,
    /// Capture the original participants, then stop before any external effect.
    CallerStart,
}

/// What an evaluation does at its two decision points: the strict-nonce
/// preflight and the dispatch of an admitted execution request.
#[derive(Clone)]
pub(crate) struct EvaluationDisposition {
    pub(crate) preflight_hold: PreflightHoldDisposition,
    pub(crate) dispatch: DispatchMode,
    pub(crate) session_guard_attempt: Option<GuardInvocationAttempt>,
}

impl EvaluationDisposition {
    /// The in-process default: reverse the preflight hold for a retry and
    /// dispatch to the registered tool server.
    pub(crate) fn kernel() -> Self {
        Self {
            preflight_hold: PreflightHoldDisposition::ReverseForRetry,
            dispatch: DispatchMode::Kernel,
            session_guard_attempt: None,
        }
    }

    /// Keep the non-durable preflight hold open and return the minted nonce.
    pub(crate) fn preflight_reservation() -> Self {
        Self {
            preflight_hold: PreflightHoldDisposition::ReserveForCaller,
            dispatch: DispatchMode::Kernel,
            session_guard_attempt: None,
        }
    }

    /// A durable caller reservation: the ordinary strict preflight, then the
    /// execution's first half stopping once the nonce is reserved.
    pub(crate) fn caller_reservation() -> Self {
        Self {
            preflight_hold: PreflightHoldDisposition::ReverseForRetry,
            dispatch: DispatchMode::ReserveForCaller,
            session_guard_attempt: None,
        }
    }

    pub(crate) fn caller_start() -> Self {
        Self {
            preflight_hold: PreflightHoldDisposition::ReverseForRetry,
            dispatch: DispatchMode::CallerStart,
            session_guard_attempt: None,
        }
    }

    pub(crate) fn with_session_guard_attempt(mut self, attempt: GuardInvocationAttempt) -> Self {
        self.session_guard_attempt = Some(attempt);
        self
    }
}

impl DispatchMode {
    pub(super) fn caller_preparation(&self) -> bool {
        matches!(self, Self::ReserveForCaller | Self::CallerStart)
    }

    pub(crate) fn caller_executed(&self) -> bool {
        !matches!(self, Self::Kernel)
    }

    pub(crate) fn transport(&self) -> crate::kernel::admission_coordinator::DispatchTransport {
        if self.caller_executed() {
            crate::kernel::admission_coordinator::DispatchTransport::CallerReport
        } else {
            crate::kernel::admission_coordinator::DispatchTransport::KernelToolServer
        }
    }
}
