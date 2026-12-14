//! Only the pending governed admission can enter this path. The portable
//! reservation and durable binding are projections of a single live owner.
use super::*;
use chio_kernel::{FreshActiveResponseCommit, FreshActiveResponsePreparation};
use std::sync::OnceLock;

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

    // A facade refusal can be terminal only if it never entered the
    // kernel. An equal existing row cannot prove who created it.
    fn reservation_failure(&self, error: PortError) -> PortError {
        let unstarted = self.input.lock().is_ok_and(|input| input.is_some());
        if unstarted {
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
    Cancel(&'a FreshPreparation),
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
                .map_err(after_consumption)?;
            Ok(((), commit))
        })
    }

    fn cancel(&self, mutation: &GovernedApprovalReservationMutation) -> PortResult<()> {
        let Phase::Cancel(step) = self.phase else {
            return Err(PortError::integrity_failure());
        };
        self.check_request(&mutation.reservation.request)?;
        let owner = step.0.take()?;
        if self.projection(&owner)?.1 != mutation.reservation {
            return Err(PortError::integrity_failure());
        }
        self.kernel
            .cancel_fresh_active_response(
                self.native,
                owner,
                "durable response preparation was not published",
            )
            .map_err(after_consumption)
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
        phase: Phase::Cancel(owner),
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
    let committed_binding = coordinator
        .commit(plan, &reservation, clock.unix_millis()?.get())
        .map_err(map_approval_coordinator_error)
        .map_err(pending)?;
    if committed_binding != native_binding {
        return Err(PortError::integrity_failure());
    }
    let committed = owner.0.into_output()?;
    kernel
        .execute_fresh_active_response(&request, committed)
        .map_err(after_consumption)
}

#[cfg(test)]
mod tests;
