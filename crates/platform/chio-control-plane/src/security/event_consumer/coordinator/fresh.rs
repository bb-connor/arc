//! Only the pending governed admission can enter this path. The portable
//! reservation and durable binding are projections of a single live owner.
use super::super::recovery::is_definitively_never_committed;
use super::*;
use chio_kernel::{
    FreshActiveResponseCommit, FreshActiveResponseFailure, FreshActiveResponsePreparation,
};
use std::sync::OnceLock;

/// Cancellation reason recorded when a transient commit failure hands the
/// owner back. It distinguishes the compensation from an operator cancel.
const TRANSIENT_COMMIT_FAILURE: &str = "transient_commit_failure";

/// Cancellation reason recorded when the prepared response was not published.
const UNPUBLISHED_PREPARATION: &str = "durable response preparation was not published";

// The portable port borrows its verifier and returns only a projection. Move
// the kernel phase through it exactly once, even on refusal or reentry.
struct Transfer<I, O> {
    input: Mutex<Option<I>>,
    output: OnceLock<O>,
}

impl<I, O> Transfer<I, O> {
    fn new(input: I) -> Self {
        Self {
            input: Mutex::new(Some(input)),
            output: OnceLock::new(),
        }
    }

    fn take(&self) -> PortResult<I> {
        self.input
            .lock()
            .map_err(|_| PortError::unavailable())?
            .take()
            .ok_or_else(PortError::integrity_failure)
    }

    fn apply<T>(&self, operation: impl FnOnce(I) -> PortResult<(T, O)>) -> PortResult<T> {
        let input = self.take()?;
        let (projection, output) = operation(input)?;
        self.output
            .set(output)
            .map_err(|_| PortError::integrity_failure())?;
        Ok(projection)
    }

    // The kernel hands the owner back when a failed phase left both durable
    // rows exactly reserved. Hold it again for the exact retry or cancel.
    fn restore(&self, input: I) -> PortResult<()> {
        let mut slot = self.input.lock().map_err(|_| PortError::unavailable())?;
        if slot.is_some() || self.output.get().is_some() {
            return Err(PortError::integrity_failure());
        }
        *slot = Some(input);
        Ok(())
    }

    fn holds_input(&self) -> bool {
        self.input.lock().is_ok_and(|input| input.is_some())
    }

    // A facade refusal can be terminal only if it never entered the
    // kernel. An equal existing row cannot prove who created it.
    fn reservation_failure(&self, error: PortError) -> PortError {
        if self.holds_input() {
            error
        } else {
            pending(error)
        }
    }

    fn into_output(self) -> PortResult<O> {
        self.output
            .into_inner()
            .ok_or_else(PortError::integrity_failure)
    }
}

fn pending(error: PortError) -> PortError {
    if error.kind() == PortErrorKind::Unavailable {
        return error;
    }
    PortError::with_source(PortErrorKind::Unavailable, "store.unavailable", error)
}

// Once the live owner has moved, a newly decoded request cannot establish
// never-committed termination. Preserve the native cause on the retry path.
fn after_consumption(error: KernelError) -> PortError {
    let code = match &error {
        KernelError::ResponseDispatchRejected(rejection) => rejection.code(),
        KernelError::GovernedTransactionDenied(_) => "CHIO-KERNEL-GOVERNED-TRANSACTION-DENIED",
        KernelError::Internal(_) => "CHIO-KERNEL-INTERNAL",
        _ => "store.unavailable",
    };
    PortError::with_source(PortErrorKind::Unavailable, code, error)
}

fn never_committed(cause: impl std::error::Error + Send + Sync + 'static) -> PortError {
    PortError::with_source(
        PortErrorKind::InvalidData,
        "active_response.never_committed",
        cause,
    )
}

// The kernel classified the failed phase from a durable read-back. An
// unchanged reservation returns its owner for an exact retry. A compensated
// one keeps its typed denial and is definitively never committed. Anything
// past the commit point is an internal failure that needs reconciliation.
fn fresh_failure(step: &FreshPreparation, failure: FreshActiveResponseFailure) -> PortError {
    let FreshActiveResponseFailure { error, retry } = failure;
    if let Some(owner) = retry {
        return match step.0.restore(*owner) {
            Ok(()) => after_consumption(error),
            Err(restore) => restore,
        };
    }
    if matches!(&error, KernelError::Internal(_)) {
        return after_consumption(error);
    }
    never_committed(error)
}

pub(super) struct FreshPreparation(
    Transfer<FreshActiveResponsePreparation, FreshActiveResponseCommit>,
);

type ReservationTransfer = Transfer<
    (),
    (
        FreshActiveResponsePreparation,
        PreparedActiveResponseAdmission,
    ),
>;

enum Phase<'a> {
    Reserve(&'a ReservationTransfer),
    Commit(&'a FreshPreparation),
    Cancel(&'a FreshPreparation, &'static str),
}

struct Verifier<'a> {
    kernel: &'a Arc<ChioKernel>,
    native: &'a Arc<ActiveResponseAdmissionRequest>,
    expected: &'a GovernedApprovalRequest,
    phase: Phase<'a>,
}

impl Verifier<'_> {
    fn check_request(&self, request: &GovernedApprovalRequest) -> PortResult<()> {
        if request != self.expected
            || request != &governed_approval_request_from_native(self.native)?
        {
            return Err(PortError::integrity_failure());
        }
        Ok(())
    }

    fn projection(
        &self,
        owner: &FreshActiveResponsePreparation,
    ) -> PortResult<(PreparedActiveResponseAdmission, GovernedApprovalReservation)> {
        let prepared = owner.prepared_admission().map_err(after_consumption)?;
        if !matches!(&prepared, PreparedActiveResponseAdmission::Governed(_)) {
            return Err(PortError::integrity_failure());
        }
        let binding = prepared
            .durable_dispatch_binding(self.native.response_plan())
            .map_err(after_consumption)?;
        let reservation = GovernedApprovalReservation {
            request: self.expected.clone(),
            prepared_dispatch_binding: binding,
            expires_at_unix_ms: self.expected.proposal_expires_at_unix_ms,
        };
        Ok((prepared, reservation))
    }
}

impl ApprovalVerifierPort for Verifier<'_> {
    fn verify_and_reserve(
        &self,
        request: &GovernedApprovalRequest,
    ) -> PortResult<GovernedApprovalReservation> {
        let Phase::Reserve(step) = self.phase else {
            return Err(PortError::integrity_failure());
        };
        self.check_request(request)?;
        step.apply(|()| {
            let owner = self
                .kernel
                .prepare_fresh_active_response(self.native)
                .map_err(after_consumption)?;
            let (projection, reservation) = self.projection(&owner)?;
            Ok((reservation, (owner, projection)))
        })
    }

    fn reconstruct(
        &self,
        _request: &GovernedApprovalRequest,
        _retained: &GovernedApprovalReservation,
    ) -> PortResult<Option<GovernedApprovalReservation>> {
        Err(PortError::integrity_failure())
    }

    fn commit(&self, mutation: &GovernedApprovalReservationMutation) -> PortResult<()> {
        let Phase::Commit(step) = self.phase else {
            return Err(PortError::integrity_failure());
        };
        self.check_request(&mutation.reservation.request)?;
        step.0.apply(|owner| {
            if self.projection(&owner)?.1 != mutation.reservation {
                return Err(PortError::integrity_failure());
            }
            let commit = self
                .kernel
                .commit_fresh_active_response(self.native, owner)
                .map_err(|failure| fresh_failure(step, failure))?;
            Ok(((), commit))
        })
    }

    fn cancel(&self, mutation: &GovernedApprovalReservationMutation) -> PortResult<()> {
        let Phase::Cancel(step, reason) = self.phase else {
            return Err(PortError::integrity_failure());
        };
        self.check_request(&mutation.reservation.request)?;
        let owner = step.0.take()?;
        if self.projection(&owner)?.1 != mutation.reservation {
            return Err(PortError::integrity_failure());
        }
        self.kernel
            .cancel_fresh_active_response(self.native, owner, reason)
            .map_err(|failure| fresh_failure(step, failure))
    }
}

pub(super) fn prepare(
    kernel: &Arc<ChioKernel>,
    request: Arc<ActiveResponseAdmissionRequest>,
    governed_request: &GovernedApprovalRequest,
    clock: &dyn Clock,
) -> PortResult<KernelPreparedAttestedFindingResponse> {
    let step = Transfer::new(());
    let coordinator = ResponseApprovalCoordinator::new(Verifier {
        kernel,
        native: &request,
        expected: governed_request,
        phase: Phase::Reserve(&step),
    });
    let reservation = coordinator
        .prepare(
            request.response_plan(),
            governed_request,
            clock.unix_millis()?.get(),
        )
        .map_err(|error| step.reservation_failure(map_approval_coordinator_error(error)))?;
    let (owner, prepared) = step.into_output().map_err(pending)?;
    Ok(KernelPreparedAttestedFindingResponse {
        request,
        prepared,
        governed_approval: Some(reservation),
        origin: PreparationOrigin::Fresh(Box::new(FreshPreparation(Transfer::new(owner)))),
    })
}

fn checked_binding(
    plan: &ResponsePlan,
    request: &ActiveResponseAdmissionRequest,
    prepared: &PreparedActiveResponseAdmission,
    reservation: &GovernedApprovalReservation,
) -> PortResult<PreparedActiveResponseDispatchBinding> {
    if request.response_plan() != plan {
        return Err(PortError::integrity_failure());
    }
    let binding = prepared
        .durable_dispatch_binding(plan)
        .map_err(after_consumption)?;
    if binding != reservation.prepared_dispatch_binding {
        return Err(PortError::integrity_failure());
    }
    Ok(binding)
}

pub(super) fn cancel(
    kernel: &Arc<ChioKernel>,
    plan: &ResponsePlan,
    response: &KernelPreparedAttestedFindingResponse,
) -> PortResult<()> {
    let KernelPreparedAttestedFindingResponse {
        request,
        prepared,
        governed_approval: Some(reservation),
        origin: PreparationOrigin::Fresh(owner),
    } = response
    else {
        return Err(PortError::integrity_failure());
    };
    checked_binding(plan, request, prepared, reservation)?;
    if governed_approval_request_from_native(request)? != reservation.request {
        return Err(PortError::integrity_failure());
    }
    ResponseApprovalCoordinator::new(Verifier {
        kernel,
        native: request,
        expected: &reservation.request,
        phase: Phase::Cancel(owner, UNPUBLISHED_PREPARATION),
    })
    .cancel(plan, reservation)
    .map_err(map_approval_coordinator_error)
    .map_err(pending)
}

pub(super) fn execute(
    kernel: &Arc<ChioKernel>,
    plan: &ResponsePlan,
    response: KernelPreparedAttestedFindingResponse,
    clock: &dyn Clock,
) -> PortResult<ActiveResponseExecutionEvidence> {
    let KernelPreparedAttestedFindingResponse {
        request,
        prepared,
        governed_approval: Some(reservation),
        origin: PreparationOrigin::Fresh(owner),
    } = response
    else {
        return Err(PortError::integrity_failure());
    };
    let native_binding = checked_binding(plan, &request, &prepared, &reservation)?;
    let coordinator = ResponseApprovalCoordinator::new(Verifier {
        kernel,
        native: &request,
        expected: &reservation.request,
        phase: Phase::Commit(&owner),
    });
    let committed_binding = match coordinator
        .commit(plan, &reservation, clock.unix_millis()?.get())
        .map_err(map_approval_coordinator_error)
    {
        Ok(binding) => binding,
        Err(error) if owner.0.holds_input() => {
            return Err(release(kernel, plan, &request, &reservation, &owner, error));
        }
        Err(error) if is_definitively_never_committed(&error) => return Err(error),
        Err(error) => return Err(pending(error)),
    };
    if committed_binding != native_binding {
        return Err(PortError::integrity_failure());
    }
    let committed = owner.0.into_output()?;
    kernel
        .execute_fresh_active_response(&request, committed)
        .map_err(after_consumption)
}

// Nothing was committed while the owner is still held: the commit failed
// transiently and handed the owner back. Cancel it through the same owner,
// with no in-process retry, so the reservation never strands, then report the
// refusal as never committed. A cancellation that fails leaves the row
// outcome-unknown for recovery and, after plan expiry, the expiry close.
fn release(
    kernel: &Arc<ChioKernel>,
    plan: &ResponsePlan,
    request: &Arc<ActiveResponseAdmissionRequest>,
    reservation: &GovernedApprovalReservation,
    owner: &FreshPreparation,
    cause: PortError,
) -> PortError {
    let cancelled = ResponseApprovalCoordinator::new(Verifier {
        kernel,
        native: request,
        expected: &reservation.request,
        phase: Phase::Cancel(owner, TRANSIENT_COMMIT_FAILURE),
    })
    .cancel(plan, reservation)
    .map_err(map_approval_coordinator_error);
    match cancelled {
        Ok(()) => never_committed(cause),
        Err(error) if is_definitively_never_committed(&error) => error,
        Err(error) => pending(error),
    }
}

#[cfg(test)]
mod tests;
