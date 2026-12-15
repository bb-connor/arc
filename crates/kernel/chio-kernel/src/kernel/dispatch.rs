//! `ChioKernel` guard evaluation, runtime admission, and tool dispatch.
//!
//! Holds parent-request continuation, guard execution, runtime admission
//! hook invocation, the tool-dispatch entrypoints, and child-receipt
//! recording.

use crate::budget_store::BudgetReverseHoldDecision;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::runtime::blocking_dispatch_deadline_exceeded as dispatch_deadline_exceeded;
use crate::runtime::AbortOnDrop;
use chio_kernel_core::VerifiedCapability;
use chio_log_redact::redacted;

use super::*;
use crate::admission_operation::AdmissionOperationV1;

#[path = "dispatch/dpop_verification.rs"]
mod dpop_verification;

#[path = "dispatch/runtime_admission.rs"]
mod runtime_admission;

#[path = "dispatch/invocation.rs"]
mod invocation;
#[path = "dispatch/security_pre_dispatch.rs"]
mod security_pre_dispatch;
pub(crate) use security_pre_dispatch::derive_security_dispatch_commitment_id;
#[cfg(test)]
#[path = "dispatch/timer_probe_tests.rs"]
mod timer_probe_tests;

const READINESS_DEADLINE_PENDING: u8 = 0;
const READINESS_DEADLINE_ELAPSED: u8 = 1;
const READINESS_DEADLINE_CANCELLED: u8 = 2;

struct RuntimeAdmissionDeadlineState {
    outcome: std::sync::atomic::AtomicU8,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl RuntimeAdmissionDeadlineState {
    fn new() -> Self {
        Self {
            outcome: std::sync::atomic::AtomicU8::new(READINESS_DEADLINE_PENDING),
            waker: std::sync::Mutex::new(None),
        }
    }

    fn poll(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), KernelError>> {
        let outcome = self.outcome.load(std::sync::atomic::Ordering::SeqCst);
        if outcome == READINESS_DEADLINE_ELAPSED {
            self.clear_waker();
            return std::task::Poll::Ready(Ok(()));
        }
        if outcome == READINESS_DEADLINE_CANCELLED {
            self.clear_waker();
            return std::task::Poll::Ready(Err(KernelError::Internal(
                "cancelled runtime admission readiness deadline was polled".to_string(),
            )));
        }

        let mut waker = match self.waker.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let outcome = self.outcome.load(std::sync::atomic::Ordering::SeqCst);
        if outcome == READINESS_DEADLINE_ELAPSED {
            waker.take();
            return std::task::Poll::Ready(Ok(()));
        }
        if outcome == READINESS_DEADLINE_CANCELLED {
            waker.take();
            return std::task::Poll::Ready(Err(KernelError::Internal(
                "cancelled runtime admission readiness deadline was polled".to_string(),
            )));
        }
        if waker
            .as_ref()
            .is_none_or(|registered| !registered.will_wake(cx.waker()))
        {
            *waker = Some(cx.waker().clone());
        }
        std::task::Poll::Pending
    }

    fn expire(&self) {
        if self
            .outcome
            .compare_exchange(
                READINESS_DEADLINE_PENDING,
                READINESS_DEADLINE_ELAPSED,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        let waker = match self.waker.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(waker) = waker {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()));
        }
    }

    fn cancel(&self) {
        let _ = self.outcome.compare_exchange(
            READINESS_DEADLINE_PENDING,
            READINESS_DEADLINE_CANCELLED,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
        self.clear_waker();
    }

    fn clear_waker(&self) {
        match self.waker.lock() {
            Ok(mut guard) => {
                guard.take();
            }
            Err(poisoned) => {
                poisoned.into_inner().take();
            }
        }
    }
}

type RuntimeAdmissionDeadlineKey = (Instant, u64);

struct RuntimeAdmissionDeadlineSchedule {
    next_id: u64,
    entries: std::collections::BTreeMap<
        RuntimeAdmissionDeadlineKey,
        std::sync::Arc<RuntimeAdmissionDeadlineState>,
    >,
}

struct RuntimeAdmissionDeadlineSchedulerShared {
    schedule: std::sync::Mutex<RuntimeAdmissionDeadlineSchedule>,
    changed: std::sync::Condvar,
}

struct RuntimeAdmissionDeadlineScheduler {
    shared: std::sync::Arc<RuntimeAdmissionDeadlineSchedulerShared>,
}

impl RuntimeAdmissionDeadlineScheduler {
    fn start() -> Result<std::sync::Arc<Self>, String> {
        let shared = std::sync::Arc::new(RuntimeAdmissionDeadlineSchedulerShared {
            schedule: std::sync::Mutex::new(RuntimeAdmissionDeadlineSchedule {
                next_id: 0,
                entries: std::collections::BTreeMap::new(),
            }),
            changed: std::sync::Condvar::new(),
        });
        let worker_shared = std::sync::Arc::clone(&shared);
        std::thread::Builder::new()
            .name("chio-runtime-admission-deadlines".to_string())
            .spawn(move || Self::run(worker_shared))
            .map_err(|error| {
                format!("failed to start runtime admission readiness deadline scheduler: {error}")
            })?;
        #[cfg(test)]
        RUNTIME_ADMISSION_DEADLINE_WORKER_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(std::sync::Arc::new(Self { shared }))
    }

    fn run(shared: std::sync::Arc<RuntimeAdmissionDeadlineSchedulerShared>) {
        let mut schedule = match shared.schedule.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            let next_deadline = schedule
                .entries
                .first_key_value()
                .map(|((deadline, _), _)| *deadline);
            let Some(next_deadline) = next_deadline else {
                schedule = match shared.changed.wait(schedule) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                continue;
            };
            let now = Instant::now();
            if next_deadline <= now {
                let expired = schedule.entries.pop_first().map(|(_, state)| state);
                drop(schedule);
                if let Some(expired) = expired {
                    expired.expire();
                }
                schedule = match shared.schedule.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                continue;
            }
            schedule = match shared
                .changed
                .wait_timeout(schedule, next_deadline.saturating_duration_since(now))
            {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    fn register(
        self: &std::sync::Arc<Self>,
        deadline: Instant,
        state: std::sync::Arc<RuntimeAdmissionDeadlineState>,
    ) -> Result<RuntimeAdmissionDeadlineRegistration, KernelError> {
        let mut schedule = match self.shared.schedule.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let id = schedule.next_id;
        schedule.next_id = schedule.next_id.checked_add(1).ok_or_else(|| {
            KernelError::Internal("runtime admission readiness token space exhausted".to_string())
        })?;
        let key = (deadline, id);
        schedule.entries.insert(key, state);
        drop(schedule);
        self.shared.changed.notify_one();
        Ok(RuntimeAdmissionDeadlineRegistration {
            scheduler: std::sync::Arc::clone(self),
            key,
        })
    }

    fn cancel(&self, key: RuntimeAdmissionDeadlineKey) {
        let removed = match self.shared.schedule.lock() {
            Ok(mut schedule) => schedule.entries.remove(&key).is_some(),
            Err(poisoned) => poisoned.into_inner().entries.remove(&key).is_some(),
        };
        if removed {
            self.shared.changed.notify_one();
        }
    }
}

struct RuntimeAdmissionDeadlineRegistration {
    scheduler: std::sync::Arc<RuntimeAdmissionDeadlineScheduler>,
    key: RuntimeAdmissionDeadlineKey,
}

impl Drop for RuntimeAdmissionDeadlineRegistration {
    fn drop(&mut self) {
        self.scheduler.cancel(self.key);
    }
}

static RUNTIME_ADMISSION_DEADLINE_SCHEDULER: std::sync::OnceLock<
    Result<std::sync::Arc<RuntimeAdmissionDeadlineScheduler>, String>,
> = std::sync::OnceLock::new();
static NEXT_RUNTIME_ADMISSION_READINESS_TOKEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
static RUNTIME_ADMISSION_DEADLINE_WORKER_STARTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn runtime_admission_deadline_scheduler(
) -> Result<std::sync::Arc<RuntimeAdmissionDeadlineScheduler>, KernelError> {
    match RUNTIME_ADMISSION_DEADLINE_SCHEDULER.get_or_init(RuntimeAdmissionDeadlineScheduler::start)
    {
        Ok(scheduler) => Ok(std::sync::Arc::clone(scheduler)),
        Err(error) => Err(KernelError::Internal(error.clone())),
    }
}

fn allocate_runtime_admission_readiness_token(
) -> Result<RuntimeAdmissionReadinessToken, KernelError> {
    NEXT_RUNTIME_ADMISSION_READINESS_TOKEN
        .fetch_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |current| current.checked_add(1),
        )
        .map(RuntimeAdmissionReadinessToken)
        .map_err(|_| {
            KernelError::Internal("runtime admission readiness token space exhausted".to_string())
        })
}

struct RuntimeAdmissionDeadline {
    deadline: Instant,
    state: std::sync::Arc<RuntimeAdmissionDeadlineState>,
    registration: Option<RuntimeAdmissionDeadlineRegistration>,
}

impl RuntimeAdmissionDeadline {
    fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            state: std::sync::Arc::new(RuntimeAdmissionDeadlineState::new()),
            registration: None,
        }
    }
}

impl std::future::Future for RuntimeAdmissionDeadline {
    type Output = Result<(), KernelError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        if this.registration.is_none() {
            let scheduler = match runtime_admission_deadline_scheduler() {
                Ok(scheduler) => scheduler,
                Err(error) => return std::task::Poll::Ready(Err(error)),
            };
            let registration =
                match scheduler.register(this.deadline, std::sync::Arc::clone(&this.state)) {
                    Ok(registration) => registration,
                    Err(error) => return std::task::Poll::Ready(Err(error)),
                };
            this.registration = Some(registration);
        }
        this.state.poll(cx)
    }
}

impl Drop for RuntimeAdmissionDeadline {
    fn drop(&mut self) {
        self.state.cancel();
        self.registration.take();
    }
}

struct RuntimeAdmissionReadinessRegistration<'a> {
    hook: &'a dyn RuntimeAdmissionHook,
    request: &'a ToolCallRequest,
    token: RuntimeAdmissionReadinessToken,
}

pub(crate) struct PreDispatchMonetaryUnwindFailure {
    pub(crate) error: Box<KernelError>,
    pub(crate) evidence: Option<PreDispatchPaymentUnwindEvidence>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct VerifiedFindingDispatchAdmission {
    pub(crate) purchase: Option<crate::finding_purchase::VerifiedFindingPurchase>,
    pub(crate) recovery: Option<crate::kernel::delivery_contract::VerifiedFindingRecoveryAdmission>,
}

impl From<KernelError> for PreDispatchMonetaryUnwindFailure {
    fn from(error: KernelError) -> Self {
        Self {
            error: Box::new(error),
            evidence: None,
        }
    }
}

/// A session refusal at the dispatch-start boundary. `cancellation` holds the
/// host cancellation reason only when that cancellation won the boundary, not
/// when the request already finished, its session anchor changed or its
/// session is unavailable.
pub(crate) struct SessionDispatchStartRefusal {
    pub(crate) error: KernelError,
    pub(crate) cancellation: Option<String>,
}

impl Drop for RuntimeAdmissionReadinessRegistration<'_> {
    fn drop(&mut self) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.hook
                .unregister_ready_before_dispatch(self.request, self.token);
        }));
        if result.is_err() {
            warn!(
                request_id = %self.request.request_id,
                "runtime admission readiness unregister callback panicked"
            );
        }
    }
}

pub(crate) struct GuardRunError {
    pub(crate) error: KernelError,
    pub(crate) output: Box<PreInvocationGuardOutput>,
}

impl GuardRunError {
    fn new(error: KernelError, output: PreInvocationGuardOutput) -> Self {
        Self {
            error,
            output: Box::new(output),
        }
    }
}

impl PreInvocationGuardOutput {
    /// Appends one guard's decision. A witness that fails validation, or a
    /// second witness for the call, refuses the call.
    fn absorb_decision(
        &mut self,
        guard_name: &str,
        evidence: Vec<chio_core::receipt::metadata::GuardEvidence>,
        witness: Option<chio_core::receipt::metadata::DecisionModelWitness>,
    ) -> Result<(), KernelError> {
        self.evidence.extend(evidence);
        let Some(witness) = witness else {
            return Ok(());
        };
        if self.witness.is_some() {
            return Err(KernelError::GuardDenied(format!(
                "guard \"{guard_name}\" returned a duplicate decision-model witness"
            )));
        }
        witness.validate().map_err(|error| {
            KernelError::GuardDenied(format!(
                "guard \"{guard_name}\" returned an invalid decision-model witness: {error}"
            ))
        })?;
        self.witness = Some(witness);
        Ok(())
    }

    /// Appends the output of guards that ran after this one.
    fn absorb_output(&mut self, later: PreInvocationGuardOutput) -> Result<(), KernelError> {
        self.evidence.extend(later.evidence);
        if let Some(witness) = later.witness {
            if self.witness.is_some() {
                return Err(KernelError::GuardDenied(
                    "guards returned a duplicate decision-model witness".to_string(),
                ));
            }
            self.witness = Some(witness);
        }
        Ok(())
    }
}

pub(crate) fn dispatch_admission_error_reason(error: &KernelError) -> String {
    match error {
        KernelError::GuardDenied(reason) if reason == EMERGENCY_STOP_DENY_REASON => reason.clone(),
        _ => error.to_string(),
    }
}

/// Owned copy of a guard invocation, so the sequential guard core can run inside
/// `spawn_blocking` (which requires a `'static` closure) without borrowing from
/// the async evaluate future.
struct OwnedGuardInvocation {
    request: ToolCallRequest,
    scope: ChioScope,
    session_filesystem_roots: Option<Vec<String>>,
    matched_grant_index: Option<usize>,
    security_context: Option<SecurityInvocationContext>,
    guard_attempt: GuardInvocationAttempt,
}

/// Synchronous fail-closed guard loop. Shared by the inline path and the
/// offloaded (`spawn_blocking`) path so the two can never diverge. Any deny,
/// unsupported approval verdict, or guard error short-circuits fail-closed.
fn evaluate_guards_sequential(
    guards: &[Arc<dyn Guard>],
    ctx: &GuardContext,
) -> Result<PreInvocationGuardOutput, GuardRunError> {
    let mut evidence = PreInvocationGuardOutput::default();
    for guard in guards {
        match guard.evaluate(ctx) {
            Ok(decision) => {
                if let Err(error) =
                    evidence.absorb_decision(guard.name(), decision.evidence, decision.witness)
                {
                    evidence.witness = None;
                    return Err(GuardRunError::new(error, evidence));
                }
                match decision.verdict {
                    Verdict::Allow => {
                        debug!(guard = guard.name(), "guard passed");
                    }
                    Verdict::Deny => {
                        return Err(GuardRunError::new(
                            KernelError::GuardDenied(format!(
                                "guard \"{}\" denied the request",
                                guard.name()
                            )),
                            evidence,
                        ));
                    }
                    Verdict::PendingApproval => {
                        // A `Guard` cannot open an approval, so `PendingApproval` from a guard
                        // fails closed.
                        return Err(GuardRunError::new(
                            KernelError::GuardDenied(format!(
                                "guard \"{}\" returned an unsupported approval verdict",
                                guard.name()
                            )),
                            evidence,
                        ));
                    }
                }
            }
            Err(e) => {
                // Fail closed: guard errors are treated as denials.
                return Err(GuardRunError::new(
                    KernelError::GuardDenied(format!(
                        "guard \"{}\" error (fail-closed): {e}",
                        guard.name()
                    )),
                    evidence,
                ));
            }
        }
    }
    Ok(evidence)
}

/// Run the guard loop over an owned invocation, rebuilding the borrowed
/// `GuardContext` from the owned fields. Used by the blocking offload.
fn run_guards_owned(
    guards: &[Arc<dyn Guard>],
    owned: &OwnedGuardInvocation,
) -> Result<PreInvocationGuardOutput, GuardRunError> {
    let ctx = GuardContext::new(&owned.request, &owned.scope)
        .with_session_filesystem_roots(owned.session_filesystem_roots.as_deref())
        .with_matched_grant_index(owned.matched_grant_index)
        .with_security_context(owned.security_context.as_ref())
        .with_invocation_attempt_id(owned.guard_attempt.as_str());
    evaluate_guards_sequential(guards, &ctx)
}

fn budget_ms_saturating(budget: std::time::Duration) -> u64 {
    u64::try_from(budget.as_millis()).unwrap_or(u64::MAX)
}

thread_local! {
    /// Cached probe of whether the currently entered Tokio runtime has a timer
    /// driver, keyed by that runtime's id. Timer availability is a property of the
    /// entered runtime, not the OS thread, so caching a bare verdict per thread
    /// would let a timerless verdict leak into a later timer-enabled runtime on
    /// the same thread (skipping deadlines) or a timer-enabled verdict leak into a
    /// later timerless one (panicking on timer construction). The key is the
    /// runtime id (`None` for "no runtime entered"); the verdict is re-probed
    /// whenever the entered runtime changes. Within a single runtime the cache
    /// keeps the panic-hook swap off the steady-state hot path.
    static DISPATCH_TIMER_AVAILABLE: std::cell::Cell<Option<(Option<tokio::runtime::Id>, bool)>> =
        const { std::cell::Cell::new(None) };
}

/// Serializes the panic-hook swap in [`dispatch_timer_available`] so concurrent
/// first-probes on different worker threads cannot interleave their
/// take/set-hook pairs and leave the silencing hook installed process-wide.
static TIMER_PROBE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether `tokio::time::timeout` can run in the current context without
/// panicking, i.e. a Tokio runtime is entered and its time driver is enabled.
///
/// `Handle::try_current()` only proves a runtime is entered, not that timers are
/// enabled; a host runtime built without `enable_time` panics when a timer is
/// constructed. Tokio exposes no query for the driver, so this probes by
/// constructing one zero-duration timer under a caught unwind. The panic is
/// synchronous at construction, and the panic hook is silenced for the probe so
/// a timerless host does not emit a spurious backtrace. The swap is serialized
/// so the real hook is always restored, and the result is cached per runtime per
/// thread; callers fall back to running the guarded work inline when it is false.
pub(crate) fn dispatch_timer_available() -> bool {
    let current_runtime = tokio::runtime::Handle::try_current()
        .ok()
        .map(|handle| handle.id());
    DISPATCH_TIMER_AVAILABLE.with(|cached| {
        if let Some((probed_runtime, available)) = cached.get() {
            if probed_runtime == current_runtime {
                return available;
            }
        }
        let available = {
            let _serialized = TIMER_PROBE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let previous_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let result = std::panic::catch_unwind(|| {
                drop(tokio::time::timeout(
                    std::time::Duration::ZERO,
                    std::future::ready(()),
                ));
            })
            .is_ok();
            std::panic::set_hook(previous_hook);
            result
        };
        cached.set(Some((current_runtime, available)));
        available
    })
}

/// Whether a Tokio runtime is entered in the current context. `spawn_blocking`,
/// used to offload a blocking guard, requires one; a synchronous host driving
/// dispatch through `futures::executor::block_on` has none, so the offload must
/// degrade to running the guards inline rather than panicking.
pub(crate) fn dispatch_runtime_available() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
}

/// Bound a nested-flow tool-server call by its dispatch `budget`.
///
/// The top-level dispatch path moves a budgeted call onto `spawn_blocking` so a
/// connection that blocks synchronously before its first `.await` cannot pin an
/// async worker. A nested-flow call cannot use that mechanism: its future
/// borrows the nested-flow bridge (the caller's `&mut` client, the session map,
/// and the child-receipt buffer), so it is neither `Send` nor `'static`; it can
/// be moved to no other thread, nor detached after a deadline without leaving
/// those borrows dangling.
///
/// On a multi-thread runtime the call is therefore driven under
/// [`tokio::task::block_in_place`], which requires neither bound: Tokio promotes
/// a replacement worker while this thread blocks, so a nested connection that
/// blocks synchronously before its first `.await` no longer starves the async
/// worker pool, and the inner timeout still fails a *cooperating* call closed at
/// the budget. A call wedged in a synchronous poll cannot be interrupted (the
/// timer cannot be polled on the blocked thread); with a borrowed bridge that
/// cannot be handed to a detachable task this is inherent, and it stays confined
/// to the one blocked thread rather than the whole pool.
///
/// On a current-thread runtime there is no spare worker to promote, and with no
/// timer driver the timeout wrapper would panic, so the call runs inline: under
/// the timeout when a timer is present, and directly otherwise.
pub(crate) async fn dispatch_nested_call_within_budget<F, T>(
    call: F,
    budget: std::time::Duration,
) -> Result<T, KernelError>
where
    F: std::future::Future<Output = Result<T, KernelError>>,
{
    async fn bounded<F, T>(
        call: F,
        budget: std::time::Duration,
        timer_available: bool,
    ) -> Result<T, KernelError>
    where
        F: std::future::Future<Output = Result<T, KernelError>>,
    {
        if timer_available {
            match tokio::time::timeout(budget, call).await {
                Ok(result) => result,
                Err(_elapsed) => Err(dispatch_deadline_exceeded(budget)),
            }
        } else {
            call.await
        }
    }

    let timer_available = dispatch_timer_available();
    let multi_thread = matches!(
        tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    );
    if multi_thread {
        let handle = tokio::runtime::Handle::current();
        tokio::task::block_in_place(|| handle.block_on(bounded(call, budget, timer_available)))
    } else {
        bounded(call, budget, timer_available).await
    }
}

impl ChioKernel {
    pub(crate) async fn wait_for_runtime_admission_dispatch_readiness(
        &self,
        request: &ToolCallRequest,
    ) -> Result<bool, KernelError> {
        let Some(hook) = self.runtime_admission_hook.as_ref() else {
            return Ok(false);
        };
        let timeout = self.runtime_admission_readiness_timeout;
        let deadline_at = Instant::now().checked_add(timeout).ok_or_else(|| {
            KernelError::InvalidConstraint(
                "runtime admission readiness timeout exceeds the monotonic clock range".to_string(),
            )
        })?;
        let token = allocate_runtime_admission_readiness_token()?;
        let _readiness_registration = RuntimeAdmissionReadinessRegistration {
            hook: hook.as_ref(),
            request,
            token,
        };
        let mut waited = false;
        let readiness = std::future::poll_fn(|cx| {
            let poll = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hook.poll_ready_before_dispatch_with_token(request, token, cx)
            }));
            match poll {
                Ok(std::task::Poll::Ready(())) => std::task::Poll::Ready(Ok(waited)),
                Ok(std::task::Poll::Pending) => {
                    waited = true;
                    std::task::Poll::Pending
                }
                Err(_) => std::task::Poll::Ready(Err(KernelError::Internal(
                    "runtime admission readiness callback panicked (fail-closed)".to_string(),
                ))),
            }
        });
        let deadline = RuntimeAdmissionDeadline::new(deadline_at);
        futures::pin_mut!(readiness, deadline);
        match futures::future::select(readiness, deadline).await {
            futures::future::Either::Left((readiness_result, _)) => {
                if Instant::now() >= deadline_at {
                    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                    return Err(KernelError::RuntimeAdmissionReadinessTimeout { timeout_ms });
                }
                readiness_result
            }
            futures::future::Either::Right((deadline_result, _)) => {
                deadline_result?;
                let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                Err(KernelError::RuntimeAdmissionReadinessTimeout { timeout_ms })
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub(crate) fn revalidate_immediately_before_dispatch(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        initial: &VerifiedCapability,
        request: &ToolCallRequest,
        durable_admission: Option<&DurableToolAdmission>,
        dpop_required: bool,
        matched_grant: &ToolGrant,
        matched_grant_index: usize,
        parent_context: Option<&OperationContext>,
        session_id: Option<&SessionId>,
        session_filesystem_roots: Option<&[String]>,
        security_context: Option<&SecurityInvocationContext>,
        receipt_admission: &ReceiptFederationAdmission,
        runtime_admission_metadata: Option<&serde_json::Value>,
        reserve_for_caller_preflight: bool,
        durable_execution_nonce: bool,
        revalidate_all: bool,
        now_unix_secs: u64,
        now_unix_ms: u64,
    ) -> Result<(VerifiedFindingDispatchAdmission, VerifiedCapability), KernelError> {
        self.validate_live_admission_authority_profile(durable_admission)?;
        if self.is_emergency_stopped() {
            return Err(KernelError::GuardDenied(
                EMERGENCY_STOP_DENY_REASON.to_string(),
            ));
        }
        let verified = self
            .verify_capability_full_pre_admit(
                snapshot,
                &request.capability,
                request.federated_origin_kernel_id.as_deref(),
                now_unix_secs,
            )
            .map_err(|reason| {
                KernelError::GuardDenied(format!("capability revalidation failed: {reason}"))
            })?;
        // Readiness and payment waits can advance the clock. The signed
        // body must still match the one that authorized grant selection.
        if !initial.same_verified_body(&verified) {
            return Err(KernelError::GuardDenied(
                "capability revalidation failed: verified body mismatch".to_string(),
            ));
        }
        // Keep the exact admitted slot, even when two grants look alike.
        // The fresh verification owns a separate copy of the same scope.
        if initial
            .scope()
            .grants
            .get(matched_grant_index)
            .is_none_or(|grant| !std::ptr::eq(grant, matched_grant))
        {
            return Err(KernelError::GuardDenied(
                "capability revalidation failed: selected grant mismatch".to_string(),
            ));
        }
        self.check_revocation(&request.capability)?;
        self.validate_delegation_admission(&request.capability)?;
        if dpop_required {
            let proof = request
                .dpop_proof
                .as_ref()
                .ok_or(crate::dpop::DpopError::MissingProof)?;
            self.verify_operation_owned_dpop(
                snapshot,
                proof,
                &request.capability,
                &request.server_id,
                &request.tool_name,
                &request.arguments,
            )?;
        }
        // A durable nonce operation verified its presented nonce against the
        // retained issuance before any mutation, and the store rechecks it when
        // reserving and capturing. The non-durable execution-nonce validator does
        // not know that profile and must not judge it here.
        if !reserve_for_caller_preflight && !durable_execution_nonce {
            let _ = self.validate_execution_nonce_non_consuming(
                snapshot,
                request,
                &request.capability,
                now_unix_secs,
            )?;
        }
        let current_receipt_admission = self.kernel_receipt_admission_for_remote(
            request.federated_origin_kernel_id.as_deref(),
            now_unix_secs,
        )?;
        if current_receipt_admission != *receipt_admission {
            return Err(KernelError::Internal(
                "receipt federation admission changed before dispatch".to_string(),
            ));
        }
        self.validate_web3_evidence_prerequisites()?;
        if !reserve_for_caller_preflight {
            self.ensure_registered_tool_target(request)?;
        }
        self.ensure_federated_receipt_persistence_ready(
            request.federated_origin_kernel_id.as_deref(),
        )?;
        self.ensure_post_effect_evidence_latch_clear()?;
        self.ensure_receipt_persistence_ready()?;
        self.validate_governed_transaction_pure(
            request,
            &request.capability,
            matched_grant,
            GovernedValidationContext {
                snapshot,
                parent_context,
                now: now_unix_secs,
            },
        )?;

        if request.approval_token.is_some() && self.governed_approval_authority.is_some() {
            self.verify_configured_governed_approval_authority()?;
        }

        let current_session_roots = session_id
            .map(|id| self.session_enforceable_filesystem_root_paths_owned(id))
            .transpose()?;
        if let Some(current_roots) = current_session_roots.as_deref() {
            if Some(current_roots) != session_filesystem_roots {
                return Err(KernelError::GuardDenied(
                    "session filesystem roots changed before dispatch".to_string(),
                ));
            }
        }
        let guard_context = GuardContext::new(request, &request.capability.scope)
            .with_session_filesystem_roots(
                current_session_roots
                    .as_deref()
                    .or(session_filesystem_roots),
            )
            .with_matched_grant_index(Some(matched_grant_index))
            .with_security_context(security_context);
        for guard in self.guards.iter() {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if revalidate_all {
                    guard.revalidate_before_dispatch(&guard_context)
                } else {
                    guard.revalidate_required_before_dispatch(&guard_context)
                }
            }));
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    return Err(KernelError::GuardDenied(format!(
                        "guard dispatch revalidation failed: {error}"
                    )));
                }
                Err(_) => {
                    return Err(KernelError::GuardDenied(
                        "guard dispatch revalidation panicked (fail-closed)".to_string(),
                    ));
                }
            }
        }
        if let Some(hook) = self.runtime_admission_hook.as_ref() {
            if revalidate_all || hook.requires_dispatch_revalidation() {
                let context = RuntimeAdmissionRevalidationContext {
                    request,
                    admission_metadata: runtime_admission_metadata,
                    now_unix_secs,
                    now_unix_ms,
                    matched_grant_index: Some(matched_grant_index),
                    local_kernel_id: self.federation_local_kernel_id(),
                };
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Some(binding) = self.configured_runtime_participant_binding()? {
                        self.revalidate_operation_owned_runtime_hook(
                            hook.as_ref(),
                            &context,
                            binding,
                        )
                    } else {
                        hook.revalidate_before_dispatch(&context)
                    }
                })) {
                    Ok(result) => result?,
                    Err(_) => {
                        return Err(KernelError::Internal(
                            "runtime admission dispatch revalidation panicked (fail-closed)"
                                .to_string(),
                        ));
                    }
                }
            }
        }
        if !reserve_for_caller_preflight {
            self.revalidate_finding_memory_write_status_before_dispatch(request, now_unix_secs)?;
        }
        let caller = self
            .bind_finding_caller(
                (snapshot, &verified),
                durable_admission,
                request,
                matched_grant,
                crate::finding_purchase::PurchaseSubjectUse::Fresh,
            )
            .map_err(KernelError::FindingDenied)?;
        let binding = caller.as_ref().map(|caller| caller.binding());
        let verified_purchase = self
            .verify_purchase_admission(matched_grant, request, now_unix_secs, binding.as_ref())
            .map_err(|denial| {
                KernelError::FindingDenied(
                    denial.prefixed("finding purchase dispatch revalidation failed"),
                )
            })?;
        let verified_recovery = self
            .verify_recovery_status_admission(
                matched_grant,
                request,
                now_unix_secs,
                binding.as_ref(),
            )
            .map_err(|denial| {
                KernelError::FindingDenied(
                    denial.prefixed("finding recovery dispatch revalidation failed"),
                )
            })?;
        Ok((
            VerifiedFindingDispatchAdmission {
                purchase: verified_purchase,
                recovery: verified_recovery,
            },
            verified,
        ))
    }

    /// Claim a finding-pool reservation at the final synchronous boundary
    /// before the tool server receives control. Earlier revalidation remains
    /// pure so a later capture, payment, credential, or cancellation failure
    /// cannot strand a claimed reservation.
    pub(super) fn claim_finding_pool_immediately_before_dispatch(
        &self,
        matched_grant: &ToolGrant,
        request: &ToolCallRequest,
        now_unix_ms: u64,
        admission: Option<&DurableToolAdmission>,
        (authority, verified): (
            super::evaluation::EvaluationAuthority<'_>,
            &VerifiedCapability,
        ),
        session: Option<&SessionId>,
    ) -> Result<Option<crate::finding_purchase::VerifiedFindingPurchase>, KernelError> {
        use crate::finding_purchase::PurchaseSubjectUse;
        let caller = self
            .bind_finding_caller(
                (authority.snapshot.as_ref(), verified),
                admission,
                request,
                matched_grant,
                PurchaseSubjectUse::Fresh,
            )
            .map_err(KernelError::FindingDenied)?;
        let binding = caller.as_ref().map(|caller| caller.binding());
        let purchase = self
            .verify_purchase_admission(
                matched_grant,
                request,
                now_unix_ms / 1_000,
                binding.as_ref(),
            )
            .map_err(|denial| {
                KernelError::FindingDenied(
                    denial.prefixed("finding purchase final dispatch verification failed"),
                )
            })?;
        if let Some(purchase) = purchase.as_ref() {
            let admission = admission.ok_or_else(|| {
                KernelError::DurableAdmission(
                    "finding pool claim requires a durable operation".into(),
                )
            })?;
            let binding = binding.as_ref().ok_or_else(|| {
                KernelError::DurableAdmission("finding purchase requires an enrolled caller".into())
            })?;
            let buyer = self
                .resolve_finding_purchase_caller(binding, PurchaseSubjectUse::Fresh)
                .map_err(KernelError::FindingDenied)?;
            let tenant =
                self.finding_pool_claim_tenant(authority, verified, admission, request, session)?;
            if binding.tenant_id != tenant
                || binding.durable_operation_id != admission.operation_id()
            {
                return Err(KernelError::DurableAdmission(
                    "finding buyer differs from the durable operation".into(),
                ));
            }
            let _threshold_fence = self.check_threshold_dispatch(
                admission,
                self.refresh_admission_trusted_time(now_unix_ms)?,
            )?;
            let now_unix_ms = self.require_live_payment_authority(request, now_unix_ms)?;
            self.claim_finding_pool_delivery(
                crate::finding_purchase::FindingBuyer {
                    binding,
                    key: &buyer,
                },
                purchase,
                tenant,
                now_unix_ms,
                Some(admission.operation_id()),
                || {
                    use crate::finding_pool::FindingPoolLedgerError::PoolBindingConflict;
                    let current = self
                        .resolve_finding_purchase_caller(binding, PurchaseSubjectUse::Fresh)
                        .map_err(|_| PoolBindingConflict)?;
                    if current.id() != buyer.id()
                        || current.as_bytes() != buyer.as_bytes()
                        || self
                            .finding_pool_claim_tenant(
                                authority, verified, admission, request, session,
                            )
                            .map_err(|_| PoolBindingConflict)?
                            != tenant
                    {
                        return Err(PoolBindingConflict);
                    }
                    // Revalidate after both callbacks immediately before the claim.
                    let _threshold_fence = self
                        .refresh_admission_trusted_time(now_unix_ms)
                        .and_then(|now| self.check_threshold_dispatch(admission, now))
                        .map_err(|_| PoolBindingConflict)?;
                    self.require_live_payment_authority(request, now_unix_ms)
                        .map_err(|_| PoolBindingConflict)?;
                    Ok(())
                },
            )
            .map_err(|error| {
                KernelError::DurableAdmission(format!(
                    "finding pool reservation could not enter durable dispatch: {error}"
                ))
            })?;
        }
        Ok(purchase)
    }
    pub(crate) fn validate_parent_request_continuation(
        &self,
        request: &ToolCallRequest,
        parent_context: &OperationContext,
    ) -> Result<(), KernelError> {
        let child_request_id = RequestId::new(request.request_id.clone());
        self.with_session(&parent_context.session_id, |session| {
            session.validate_context(parent_context)?;
            session
                .validate_parent_request_lineage(&child_request_id, &parent_context.request_id)?;
            Ok(())
        })
    }

    pub(crate) fn has_local_receipt_id(&self, receipt_id: &str) -> Result<bool, KernelError> {
        if self.load_durable_admission_receipt(receipt_id)?.is_some() {
            return Ok(true);
        }
        // Store-authoritative: a durable store is a point lookup by id, not an
        // O(n) mirror scan. On a store MISS fall back to the local mirror below: a
        // store may implement append without point loads (for example an
        // append-only or remote store), so a receipt appended and mirrored locally
        // must still resolve. A store READ ERROR fails closed and PROPAGATES; only
        // a genuine miss (`Ok(None)`) falls through to the mirror, so a store
        // verification failure is never masked by a mirror hit.
        //
        // Boundary: if that append-only/remote store does not implement point
        // loads, the bounded mirror is the ONLY lookup source.
        // Once the mirror evicts a receipt past `receipt_mirror_capacity`, this
        // returns `Ok(false)` and the dependent call-chain claim is denied
        // (fail-closed, never a false allow). Such deployments must implement
        // `ReceiptStore::load_chio_receipt` so older parent receipts stay
        // point-loadable after eviction.
        if self.receipt_store.is_some() {
            if self
                .with_receipt_store(|store| Ok(store.load_chio_receipt(receipt_id)?))?
                .flatten()
                .is_some()
            {
                return Ok(true);
            }
            if self
                .with_receipt_store(|store| Ok(store.load_child_receipt(receipt_id)?))?
                .flatten()
                .is_some()
            {
                return Ok(true);
            }
            // Store miss: fall through to the local mirror scan.
        }
        // Local mirror scan (no store, or store missed).
        let chio_receipt_match = match self.receipt_log.lock() {
            Ok(log) => log.iter().any(|receipt| receipt.id == receipt_id),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .any(|receipt| receipt.id == receipt_id),
        };
        if chio_receipt_match {
            return Ok(true);
        }

        Ok(match self.child_receipt_log.lock() {
            Ok(log) => log.iter().any(|receipt| receipt.id == receipt_id),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .any(|receipt| receipt.id == receipt_id),
        })
    }

    #[cfg(test)]
    pub(crate) fn local_receipt_artifact(
        &self,
        receipt_id: &str,
    ) -> Result<Option<LocalReceiptArtifact>, KernelError> {
        if let Some(receipt) = self.load_durable_admission_receipt(receipt_id)? {
            return Ok(Some(LocalReceiptArtifact::Tool(Box::new(receipt))));
        }
        // Consult the durable store first; on a MISS fall back to the local
        // mirror (append-only / remote stores may not implement point loads, so
        // a receipt appended and mirrored locally must still resolve). A store
        // READ ERROR fails closed and PROPAGATES; only a genuine miss
        // (`Ok(None)`) falls through to the mirror, so a store verification
        // failure can never be accepted from the bounded mirror.
        if self.receipt_store.is_some() {
            if let Some(receipt) = self
                .with_receipt_store(|store| Ok(store.load_chio_receipt(receipt_id)?))?
                .flatten()
            {
                return Ok(Some(LocalReceiptArtifact::Tool(Box::new(receipt))));
            }
            if let Some(child) = self
                .with_receipt_store(|store| Ok(store.load_child_receipt(receipt_id)?))?
                .flatten()
            {
                return Ok(Some(LocalReceiptArtifact::Child(Box::new(child))));
            }
            // Store miss: fall through to the local mirror scan.
        }
        let tool_match = match self.receipt_log.lock() {
            Ok(log) => log
                .iter()
                .find(|receipt| receipt.id == receipt_id)
                .cloned()
                .map(|receipt| LocalReceiptArtifact::Tool(Box::new(receipt))),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .find(|receipt| receipt.id == receipt_id)
                .cloned()
                .map(|receipt| LocalReceiptArtifact::Tool(Box::new(receipt))),
        };
        if tool_match.is_some() {
            return Ok(tool_match);
        }

        Ok(match self.child_receipt_log.lock() {
            Ok(log) => log
                .iter()
                .find(|receipt| receipt.id == receipt_id)
                .cloned()
                .map(|receipt| LocalReceiptArtifact::Child(Box::new(receipt))),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .find(|receipt| receipt.id == receipt_id)
                .cloned()
                .map(|receipt| LocalReceiptArtifact::Child(Box::new(receipt))),
        })
    }

    /// Preserve the adapter operation namespace in initial calls and signed evidence.
    pub(crate) fn payment_operation_reference<'a>(
        request: &'a ToolCallRequest,
        durable_operation: Option<&'a AdmissionOperationV1>,
    ) -> &'a str {
        durable_operation
            .filter(|operation| operation.binding().participant_requirements().payment)
            .map_or(request.request_id.as_str(), |operation| {
                operation.binding().operation_id().as_str()
            })
    }

    pub(crate) fn unwind_pre_dispatch_monetary_invocation(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        charge_result: Option<&BudgetChargeResult>,
        payment_authorization: Option<&PaymentAuthorization>,
        durable_operation: Option<&AdmissionOperationV1>,
    ) -> Result<Option<BudgetReverseHoldDecision>, KernelError> {
        self.unwind_pre_dispatch_monetary_invocation_with_evidence(
            request,
            cap,
            charge_result,
            payment_authorization,
            durable_operation,
            PaymentCredentialDisposition::NonePresent,
        )
        .map(|(reverse, _)| reverse)
        .map_err(|failure| *failure.error)
    }

    pub(crate) fn unwind_pre_dispatch_monetary_invocation_with_evidence(
        &self,
        request: &ToolCallRequest,
        cap: &CapabilityToken,
        charge_result: Option<&BudgetChargeResult>,
        payment_authorization: Option<&PaymentAuthorization>,
        durable_operation: Option<&AdmissionOperationV1>,
        credential_disposition: PaymentCredentialDisposition,
    ) -> Result<
        (
            Option<BudgetReverseHoldDecision>,
            Option<PreDispatchPaymentUnwindEvidence>,
        ),
        PreDispatchMonetaryUnwindFailure,
    > {
        if let Some(charge) = charge_result {
            super::validation::ensure_fresh_budget_cleanup_custody(charge)?;
        }
        let _refusal_fence = durable_operation
            .map(|operation| self.require_refusal_threshold(operation))
            .transpose()?;
        let mut unwind_evidence = None;
        if let Some(authorization) = payment_authorization {
            // Authorization and crash recovery use the immutable operation ID.
            // Reusing only the caller request ID here can address a different
            // adapter operation or collide with another request namespace.
            let payment_operation_id =
                Self::payment_operation_reference(request, durable_operation);
            let adapter = self.payment_adapter.as_ref().ok_or_else(|| {
                KernelError::Internal(
                    "payment authorization present without configured adapter".to_string(),
                )
            })?;
            let refund_amount = ChioKernel::mustprepay_quoted_amount(request).or_else(|| {
                charge_result.map(|charge| (charge.cost_charged, charge.currency.clone()))
            });
            let (unwind_result, expected_status) = if authorization.state.is_final() {
                let (amount_units, currency) = refund_amount.ok_or_else(|| {
                    KernelError::Internal(
                        "final payment authorization omitted a refundable amount".to_string(),
                    )
                })?;
                (
                    run_payment_adapter_operation("refund", || {
                        adapter.refund(
                            &authorization.authorization_id,
                            amount_units,
                            &currency,
                            payment_operation_id,
                        )
                    }),
                    RailSettlementStatus::Refunded,
                )
            } else {
                (
                    run_payment_adapter_operation("release", || {
                        adapter.release(&authorization.authorization_id, payment_operation_id)
                    }),
                    RailSettlementStatus::Released,
                )
            };
            match unwind_result {
                Ok(result) if result.settlement_status == expected_status => {
                    validate_payment_adapter_identifier(
                        &result.transaction_id,
                        "unwind transaction_id",
                    )
                    .map_err(|_| {
                        KernelError::Internal(
                            "payment unwind returned an invalid transaction identifier".to_string(),
                        )
                    })?;
                    unwind_evidence = Some(PreDispatchPaymentUnwindEvidence {
                        authorization_id: authorization.authorization_id.clone(),
                        transaction_id: result.transaction_id,
                        settlement_status: if expected_status == RailSettlementStatus::Refunded {
                            PreDispatchPaymentUnwindStatus::Refunded
                        } else {
                            PreDispatchPaymentUnwindStatus::Released
                        },
                        credential_disposition,
                    });
                }
                Ok(_) => {
                    return Err(KernelError::Internal(
                        "payment unwind returned an unconfirmed status".to_string(),
                    )
                    .into());
                }
                Err(_) => {
                    return Err(KernelError::Internal(
                        "payment unwind acknowledgement was not confirmed".to_string(),
                    )
                    .into());
                }
            }
        }

        let Some(charge) = charge_result else {
            return Ok((None, unwind_evidence));
        };

        // Record any observed rail result even if authorization is lost
        // before the independent budget reversal.
        let _reverse_fence = durable_operation
            .map(|operation| self.require_refusal_threshold(operation))
            .transpose()
            .map_err(|error| PreDispatchMonetaryUnwindFailure {
                error: Box::new(error),
                evidence: unwind_evidence.clone(),
            })?;
        let reverse = if charge.invocation_capture.is_some() {
            Some(
                self.cancel_captured_monetary_before_dispatch(&cap.id, charge)
                    .map_err(|error| PreDispatchMonetaryUnwindFailure {
                        error: Box::new(error),
                        evidence: unwind_evidence.clone(),
                    })?,
            )
        } else {
            Some(
                self.reverse_budget_charge(&cap.id, charge)
                    .map_err(|error| PreDispatchMonetaryUnwindFailure {
                        error: Box::new(error),
                        evidence: unwind_evidence.clone(),
                    })?,
            )
        };
        Ok((reverse, unwind_evidence))
    }

    pub(crate) fn record_observed_capability_snapshot(
        &self,
        capability: &CapabilityToken,
    ) -> Result<(), KernelError> {
        let parent_capability_id = capability
            .delegation_chain
            .last()
            .map(|link| link.capability_id.as_str());
        // Bound the snapshot write by the receipt append budget. The
        // pre-dispatch liveness gate denies an already-wedged writer, but a
        // writer that passes the check and then stalls on this write must fail
        // closed within budget rather than hang the request before dispatch.
        let budget = self.config.deadlines.receipt_append_budget();
        let _ = self.with_receipt_store(|store| {
            Ok(store.record_capability_snapshot_with_timeout(
                capability,
                parent_capability_id,
                budget,
            )?)
        })?;
        Ok(())
    }

    /// Run all registered guards. Fail-closed: any error from a guard is
    /// treated as a deny.
    pub(crate) fn run_guards(
        &self,
        request: &ToolCallRequest,
        scope: &ChioScope,
        session_filesystem_roots: Option<&[String]>,
        matched_grant_index: Option<usize>,
        security_context: Option<&SecurityInvocationContext>,
        guard_attempt: &GuardInvocationAttempt,
    ) -> Result<PreInvocationGuardOutput, GuardRunError> {
        let ctx = GuardContext::new(request, scope)
            .with_session_filesystem_roots(session_filesystem_roots)
            .with_matched_grant_index(matched_grant_index)
            .with_security_context(security_context)
            .with_invocation_attempt_id(guard_attempt.as_str());
        evaluate_guards_sequential(self.guards.as_slice(), &ctx)
    }

    /// Async wrapper deciding how to run the synchronous guard pipeline. When a
    /// pipeline budget, a per-guard override, or `always_offload_guards` applies,
    /// the sync core runs under `spawn_blocking` (wrapped in `tokio::time::timeout`
    /// only when the runtime has a timer driver), so a blocking guard can no longer
    /// pin an async worker and a hung guard fails closed as
    /// `HotPathDeadlineExceeded`. A budget with no timer driver degrades to inline
    /// because the timeout wrapper would panic; `always_offload_guards` still
    /// offloads in that case and simply skips the unenforceable timeout. With no
    /// Tokio runtime at all `spawn_blocking` is unavailable, so the guards run
    /// inline.
    ///
    /// `tokio::time::timeout` drops the `JoinHandle` on expiry, which detaches
    /// (does not kill) the blocking thread: a runaway guard runs to completion
    /// on the blocking pool with its result discarded, while the async worker is
    /// freed and the request fails fast. The blast radius is contained in the
    /// blocking pool instead of starving the async worker pool.
    pub(crate) async fn run_guards_within_budget(
        &self,
        request: &ToolCallRequest,
        scope: &ChioScope,
        session_filesystem_roots: Option<&[String]>,
        matched_grant_index: Option<usize>,
        security_context: Option<&SecurityInvocationContext>,
        guard_attempt: &GuardInvocationAttempt,
    ) -> Result<PreInvocationGuardOutput, GuardRunError> {
        let has_per_guard = !self.config.deadlines.per_guard_budget_ms.is_empty();
        let pipeline_budget = self.config.deadlines.guard_pipeline_budget();
        let needs_timer = pipeline_budget.is_some() || has_per_guard;
        let always_offload = self.config.deadlines.always_offload_guards;
        let want_offload = needs_timer || always_offload;

        // Offloading needs an entered Tokio runtime, since `spawn_blocking` panics
        // without one; a synchronous host bridging dispatch through
        // `futures::executor::block_on` has no runtime, so the offload degrades to
        // inline there.
        if !want_offload || !dispatch_runtime_available() {
            return self.run_guards(
                request,
                scope,
                session_filesystem_roots,
                matched_grant_index,
                security_context,
                guard_attempt,
            );
        }

        // A budget is only enforceable with a Tokio time driver: the timeout
        // wrapper panics without one. A budget-only configuration therefore
        // degrades to inline when no timer is present. `always_offload_guards` is
        // different: it asks to keep a blocking guard off the async worker
        // regardless of budgets, so it still offloads onto `spawn_blocking` here
        // and only skips the (unenforceable) timeout.
        let timer_available = dispatch_timer_available();
        if needs_timer && !timer_available && !always_offload {
            return self.run_guards(
                request,
                scope,
                session_filesystem_roots,
                matched_grant_index,
                security_context,
                guard_attempt,
            );
        }

        let owned = Arc::new(OwnedGuardInvocation {
            request: request.clone(),
            scope: scope.clone(),
            session_filesystem_roots: session_filesystem_roots.map(<[String]>::to_vec),
            matched_grant_index,
            security_context: security_context.cloned(),
            guard_attempt: guard_attempt.clone(),
        });

        // Per-guard budgets require a per-guard timeout, so this path only runs
        // with a timer driver. Without one (reached only because
        // `always_offload_guards` forced the offload past the missing timer),
        // fall through to a single whole-pipeline `spawn_blocking` with no
        // enforceable timeout.
        if has_per_guard && timer_available {
            // Per-guard budgets bound each guard individually, but the whole
            // loop must still honor the pipeline budget: without an outer
            // deadline a chain of guards, each within its own budget, can run
            // far past the configured pipeline wall-clock limit. Keep the
            // pipeline deadline around the loop so total guard time stays bounded.
            let per_guard = self.run_guards_per_guard_offloaded(&owned);
            return match pipeline_budget {
                Some(budget) => match tokio::time::timeout(budget, per_guard).await {
                    Ok(result) => result,
                    Err(_elapsed) => Err(GuardRunError::new(
                        KernelError::HotPathDeadlineExceeded {
                            stage: HotPathStage::GuardPipeline,
                            budget_ms: budget_ms_saturating(budget),
                        },
                        PreInvocationGuardOutput::default(),
                    )),
                },
                None => per_guard.await,
            };
        }

        let guards = Arc::clone(&self.guards);
        let owned_for_task = Arc::clone(&owned);
        let join = tokio::task::spawn_blocking(move || run_guards_owned(&guards, &owned_for_task));
        // Abort the offloaded guard loop if the pipeline deadline fires or this
        // future is cancelled, so a task still queued on a saturated blocking
        // pool cannot run the (side-effecting) guards after the request has
        // already failed closed.
        let _abort_on_drop = AbortOnDrop(join.abort_handle());
        match pipeline_budget.filter(|_| timer_available) {
            Some(budget) => match tokio::time::timeout(budget, join).await {
                Ok(Ok(result)) => result,
                Ok(Err(join_err)) => Err(GuardRunError::new(
                    KernelError::Internal(format!("guard task join failed: {join_err}")),
                    PreInvocationGuardOutput::default(),
                )),
                Err(_elapsed) => Err(GuardRunError::new(
                    KernelError::HotPathDeadlineExceeded {
                        stage: HotPathStage::GuardPipeline,
                        budget_ms: budget_ms_saturating(budget),
                    },
                    PreInvocationGuardOutput::default(),
                )),
            },
            None => match join.await {
                Ok(result) => result,
                Err(join_err) => Err(GuardRunError::new(
                    KernelError::Internal(format!("guard task join failed: {join_err}")),
                    PreInvocationGuardOutput::default(),
                )),
            },
        }
    }

    /// Enforce each guard against its own effective budget, so one wedged guard
    /// is bounded to its own budget while the rest still run. One blocking
    /// handoff per guard; used only when per-guard budgets are configured.
    async fn run_guards_per_guard_offloaded(
        &self,
        owned: &Arc<OwnedGuardInvocation>,
    ) -> Result<PreInvocationGuardOutput, GuardRunError> {
        let mut evidence = PreInvocationGuardOutput::default();
        for guard in self.guards.iter() {
            let budget = self.config.deadlines.guard_budget_for(guard.name());
            let guard = Arc::clone(guard);
            let owned = Arc::clone(owned);
            let run_one = tokio::task::spawn_blocking(move || {
                run_guards_owned(std::slice::from_ref(&guard), &owned)
            });
            // Abort this guard's offloaded task if its own budget fires or the
            // enclosing pipeline deadline drops this future, so a task still
            // queued on a saturated blocking pool cannot run the guard after the
            // request has already failed closed.
            let _abort_on_drop = AbortOnDrop(run_one.abort_handle());
            let outcome = match budget {
                Some(budget) => match tokio::time::timeout(budget, run_one).await {
                    Ok(joined) => joined,
                    Err(_elapsed) => {
                        return Err(GuardRunError::new(
                            KernelError::HotPathDeadlineExceeded {
                                stage: HotPathStage::GuardPipeline,
                                budget_ms: budget_ms_saturating(budget),
                            },
                            std::mem::take(&mut evidence),
                        ));
                    }
                },
                None => run_one.await,
            };
            match outcome {
                Ok(Ok(guard_output)) => {
                    if let Err(error) = evidence.absorb_output(guard_output) {
                        evidence.witness = None;
                        return Err(GuardRunError::new(error, evidence));
                    }
                }
                Ok(Err(guard_error)) => {
                    // Preserve the output accumulated from earlier guards ahead
                    // of the failing guard's own output.
                    let GuardRunError { error, output } = guard_error;
                    return Err(match evidence.absorb_output(*output) {
                        Ok(()) => GuardRunError::new(error, evidence),
                        Err(duplicate) => {
                            evidence.witness = None;
                            GuardRunError::new(duplicate, evidence)
                        }
                    });
                }
                Err(join_err) => {
                    return Err(GuardRunError::new(
                        KernelError::Internal(format!("guard task join failed: {join_err}")),
                        std::mem::take(&mut evidence),
                    ));
                }
            }
        }
        Ok(evidence)
    }

    pub(crate) fn release_runtime_admission_reservations(
        &self,
        operation: Option<&crate::admission_operation::AdmissionOperationV1>,
        metadata: Option<&serde_json::Value>,
    ) -> Result<(), KernelError> {
        // DPoP, approval and runtime custody share the selected-grant episode. All
        // must be released before a denied candidate can yield to a sibling.
        self.release_operation_owned_approval_before_dispatch(operation)?;
        self.release_operation_owned_dpop_before_dispatch(operation)?;
        // Original ledger custody survives hook removal, replacement or faults.
        // Current configuration cannot hide this owner or choose evaluate-only
        // release_reserved cleanup.
        if operation
            .is_some_and(|operation| operation.runtime_participant_ledger_digest().is_some())
        {
            return self.release_operation_owned_runtime_before_dispatch(operation);
        }
        let Some(hook) = self.runtime_admission_hook.as_ref() else {
            return Ok(());
        };
        if self.configured_runtime_participant_binding()?.is_some() {
            return self.release_operation_owned_runtime_before_dispatch(operation);
        }
        let Some(metadata) = metadata else {
            return Ok(());
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook.release_reserved(metadata)
        }))
        .unwrap_or_else(|_| {
            Err(KernelError::Internal(
                "runtime reservation release panicked (fail-closed)".into(),
            ))
        })
    }

    /// Record, in receipt metadata, that runtime-admission reservations
    /// consumed at admission were deliberately NOT released because a tool
    /// side effect may have executed. The reserved ids are copied so an
    /// operator can locate and re-issue the burned lease/continuation from
    /// the signed receipt alone. Fail-closed: metadata without a
    /// `chio_runtime` block, or a `chio_runtime` block that carries no real
    /// reservation (no present, non-empty `reserved_*` id), is returned
    /// unchanged. Marking such metadata retained would claim a reservation was
    /// burned when there was nothing to recover, which misleads operators.
    pub(crate) fn mark_runtime_admission_reservations_retained_fail_closed(
        &self,
        metadata: Option<serde_json::Value>,
    ) -> Option<serde_json::Value> {
        let mut retained = serde_json::Map::new();
        {
            let Some(runtime) = metadata
                .as_ref()
                .and_then(|value| value.get("chio_runtime"))
                .and_then(serde_json::Value::as_object)
            else {
                return metadata;
            };
            // Copy across only the ids that name a REAL reservation: a present,
            // non-empty reserved lease/continuation id. A `chio_runtime` route
            // block that merely carries the key with no (or an empty) value had
            // nothing to burn.
            for (source, target) in [
                (
                    "reserved_destructive_lease_id",
                    crate::kernel::runtime_field::RETAINED_DESTRUCTIVE_LEASE_ID,
                ),
                (
                    "reserved_treaty_continuation_id",
                    crate::kernel::runtime_field::RETAINED_TREATY_CONTINUATION_ID,
                ),
                (
                    "reserved_swarm_continuation_id",
                    crate::kernel::runtime_field::RETAINED_SWARM_CONTINUATION_ID,
                ),
            ] {
                if let Some(id) = runtime
                    .get(source)
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| !id.is_empty())
                {
                    retained.insert(target.to_string(), serde_json::json!(id));
                }
            }
            // Only mark retained when at least one real reservation was actually
            // retained. An observe-only admission or a metadata-only
            // `chio_runtime` route block has no `reserved_*` id to recover, so
            // it must not carry the fail-closed marker.
            if retained.is_empty() {
                return metadata;
            }
            retained.insert(
                crate::kernel::runtime_field::RESERVATIONS_RETAINED_FAIL_CLOSED.to_string(),
                serde_json::Value::Bool(true),
            );
        }
        merge_metadata_objects(
            metadata,
            Some(serde_json::json!({ "chio_runtime": retained })),
        )
    }

    pub(crate) fn release_runtime_admission_reservations_for_pre_dispatch_denial(
        &self,
        operation: Option<&crate::admission_operation::AdmissionOperationV1>,
        metadata: Option<serde_json::Value>,
    ) -> (Option<serde_json::Value>, bool) {
        self.release_runtime_admission_reservations_for_hook_denial(operation, metadata, None)
    }

    /// Release with the hook's own metadata when the kernel replaced it in
    /// the denial, so the hook can still identify what it reserved.
    pub(crate) fn release_runtime_admission_reservations_for_hook_denial(
        &self,
        operation: Option<&crate::admission_operation::AdmissionOperationV1>,
        metadata: Option<serde_json::Value>,
        hook_release_metadata: Option<&serde_json::Value>,
    ) -> (Option<serde_json::Value>, bool) {
        match self.release_runtime_admission_reservations(
            operation,
            hook_release_metadata.or(metadata.as_ref()),
        ) {
            Ok(()) => (metadata, true),
            Err(error) => {
                warn!(
                    reason = %redacted!(&error),
                    "runtime admission reservation release failed on pre-dispatch denial"
                );
                (
                    merge_metadata_objects(
                        metadata,
                        Some(serde_json::json!({
                            "chio_runtime": {
                                "reservation_release_failed": true,
                                (crate::kernel::runtime_field::RESERVATION_RETAINED): true
                            }
                        })),
                    ),
                    false,
                )
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_session_request_dispatch_started(
        &self,
        session_id: Option<&SessionId>,
        request_id: &str,
    ) -> Result<(), KernelError> {
        self.start_session_request_dispatch(session_id, request_id)
            .map_err(|refusal| refusal.error)
    }

    pub(crate) fn start_session_request_dispatch(
        &self,
        session_id: Option<&SessionId>,
        request_id: &str,
    ) -> Result<(), SessionDispatchStartRefusal> {
        let Some(session_id) = session_id else {
            return Ok(());
        };
        let request_id = RequestId::new(request_id.to_string());
        let mut cancellation = None;
        self.with_session(session_id, |session| {
            session
                .try_mark_request_dispatch_started(&request_id)
                .map_err(|failure| match failure {
                    crate::session::DispatchStartFailure::RequestNotInflight => {
                        KernelError::Session(crate::SessionError::RequestNotInflight {
                            request_id: request_id.clone(),
                        })
                    }
                    crate::session::DispatchStartFailure::CancellationRequested { reason } => {
                        let reason = reason.unwrap_or_else(|| {
                            "session request cancelled before dispatch".to_string()
                        });
                        cancellation = Some(reason.clone());
                        KernelError::RequestCancelled {
                            request_id: request_id.clone(),
                            reason,
                        }
                    }
                    crate::session::DispatchStartFailure::SessionAnchorChanged => {
                        KernelError::Session(crate::SessionError::RequestAnchorChanged {
                            request_id: request_id.clone(),
                        })
                    }
                })
        })
        .map_err(|error| SessionDispatchStartRefusal {
            error,
            cancellation,
        })
    }

    /// Forward the validated request and optionally report actual invocation
    /// cost, enforcing the configured dispatch budget, so a phase-level caller
    /// cannot bypass the deadline and hang indefinitely on a wedged tool server;
    /// it matches the budget the full evaluate path enforces. Monetary dispatch
    /// is refused with `KernelError::DirectDispatchUnavailable`.
    #[cfg(test)]
    pub(crate) async fn dispatch_tool_call_with_cost(
        &self,
        request: &ToolCallRequest,
        has_monetary_grant: bool,
    ) -> Result<(ToolServerOutput, Option<ToolInvocationCost>), KernelError> {
        let snapshot = self.authority_snapshot();
        self.validate_required_execution_nonce(&snapshot, request, &request.capability)?;
        let request_has_monetary_grant = resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?
        .iter()
        .any(|matching| {
            matching.grant.max_cost_per_invocation.is_some()
                || matching.grant.max_total_cost.is_some()
        });
        if has_monetary_grant || request_has_monetary_grant {
            return Err(KernelError::DirectDispatchUnavailable);
        }
        self.reserve_presented_execution_nonce(&snapshot, request, &request.capability)?;
        self.dispatch_within_budget(request, has_monetary_grant)
            .await
    }

    /// Bound the tool-server call by the per-server (or default) dispatch
    /// budget. On expiry the call fails closed with `HotPathDeadlineExceeded`,
    /// which the evaluate core unwinds like a cancellation.
    ///
    /// Wrapping the call future in `timeout` only bounds it if the connection
    /// yields to Tokio; a connection that does synchronous blocking work before
    /// its first `.await` would pin the polling worker and the timer would never
    /// fire. So on a multi-thread runtime a budgeted call is driven on a
    /// `spawn_blocking` thread (like the guard pipeline) and only its join handle
    /// is awaited under the deadline, keeping a blocking connection off the async
    /// worker pool. With no budget the call runs inline. On a current-thread
    /// runtime the call also runs inline under the timeout: there is no spare
    /// worker to isolate a blocking poll onto, and driving the call on a second
    /// thread would contend for the sole scheduler (so a blocking connection can
    /// still pin the only worker there, an inherent single-threaded-runtime
    /// limit). With no runtime at all it runs inline without a timeout (there is
    /// no async transport to hang on, and the timeout wrapper would panic without
    /// a timer driver).
    #[cfg(test)]
    pub(crate) async fn dispatch_within_budget(
        &self,
        request: &ToolCallRequest,
        has_monetary_grant: bool,
    ) -> Result<(ToolServerOutput, Option<ToolInvocationCost>), KernelError> {
        let server = self
            .tool_servers
            .get(&request.server_id)
            .cloned()
            .ok_or_else(|| {
                KernelError::ToolNotRegistered(format!(
                    "server \"{}\" / tool \"{}\"",
                    request.server_id, request.tool_name
                ))
            })?;
        self.dispatch_resolved_server_within_budget(server, request, has_monetary_grant, None)
            .await
    }

    /// Build the identity a durable dispatch carries to its tool server. The
    /// provider attempt is registered before any dispatch commits, so a durable
    /// admission without one is not dispatched with an identity at all.
    pub(crate) fn tool_dispatch_context(
        request: &ToolCallRequest,
        admission: Option<&DurableToolAdmission>,
    ) -> Option<ToolDispatchContext> {
        admission
            .and_then(|admission| admission.operation().provider_attempt().cloned())
            .map(|attempt| ToolDispatchContext::new(request.request_id.clone(), attempt))
    }

    pub(crate) async fn dispatch_resolved_server_within_budget(
        &self,
        server: Arc<dyn ToolServerConnection>,
        request: &ToolCallRequest,
        has_monetary_grant: bool,
        context: Option<ToolDispatchContext>,
    ) -> Result<(ToolServerOutput, Option<ToolInvocationCost>), KernelError> {
        let context = crate::ToolInvocationContext::from_request(request)?.with_dispatch(context);
        let Some(budget) = self
            .config
            .deadlines
            .dispatch_budget_for(&request.server_id)
        else {
            return Self::invoke_resolved_server(
                server,
                context,
                request.arguments.clone(),
                has_monetary_grant,
            )
            .await;
        };

        let timer_available = dispatch_timer_available();
        let deadline = if timer_available {
            Some(
                tokio::time::Instant::now()
                    .checked_add(budget)
                    .ok_or_else(|| dispatch_deadline_exceeded(budget))?,
            )
        } else {
            None
        };
        let multi_thread = matches!(
            tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()),
            Ok(tokio::runtime::RuntimeFlavor::MultiThread)
        );
        if !multi_thread {
            let call = Self::invoke_resolved_server(
                server,
                context,
                request.arguments.clone(),
                has_monetary_grant,
            );
            if let Some(deadline) = deadline {
                if tokio::time::Instant::now() >= deadline {
                    return Err(dispatch_deadline_exceeded(budget));
                }
                return match tokio::time::timeout_at(deadline, call).await {
                    Ok(result) => result,
                    Err(_elapsed) => Err(dispatch_deadline_exceeded(budget)),
                };
            }
            return call.await;
        }

        let arguments = request.arguments.clone();
        let handle = tokio::runtime::Handle::current();
        // Drive the connection call to completion on the blocking pool via
        // `Handle::block_on`. `spawn_blocking` threads carry the runtime handle
        // without being marked as "inside" it, so `block_on` does not panic there,
        // and a blocking first poll stays on the blocking pool rather than the
        // async worker.
        //
        // The inner timeout matters for a *cooperating* connection that never
        // completes (it yields but never resolves): `block_on` cannot be
        // cancelled by dropping the join handle, so without it that blocking
        // thread would be pinned forever. The inner timeout lets `block_on` return
        // at the budget, freeing the blocking thread. It cannot fire for a
        // connection still stuck in a synchronous blocking poll (the timer cannot
        // be polled either); that thread frees when the blocking work finally
        // returns, bounded by Tokio's blocking-pool ceiling rather than growing
        // without limit. Either way the outer timeout frees the async worker at
        // the budget, so the per-eval wall clock holds.
        let join = tokio::task::spawn_blocking(move || {
            crate::runtime::with_blocking_tool_dispatch(deadline, budget, || {
                let call =
                    Self::invoke_resolved_server(server, context, arguments, has_monetary_grant);
                if let Some(deadline) = deadline {
                    handle.block_on(async move {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(dispatch_deadline_exceeded(budget));
                        }
                        match tokio::time::timeout_at(deadline, call).await {
                            Ok(result) => result,
                            Err(_elapsed) => Err(dispatch_deadline_exceeded(budget)),
                        }
                    })
                } else {
                    handle.block_on(call)
                }
            })
        });
        // Cancel the offloaded call if the outer deadline fires before the
        // blocking pool even starts it. Dropping the join handle alone detaches
        // the task, so a call still queued on a saturated pool could later run
        // the tool after this eval has already returned a timed-out response and
        // unwound its charges.
        let _abort_on_drop = AbortOnDrop(join.abort_handle());

        if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, join).await {
                Ok(Ok(result)) => result,
                Ok(Err(join_error)) => Err(KernelError::Internal(format!(
                    "dispatch task join failed: {join_error}"
                ))),
                Err(_elapsed) => Err(dispatch_deadline_exceeded(budget)),
            }
        } else {
            match join.await {
                Ok(result) => result,
                Err(join_error) => Err(KernelError::Internal(format!(
                    "dispatch task join failed: {join_error}"
                ))),
            }
        }
    }

    pub(crate) fn append_chio_receipt_to_local_log(&self, receipt: ChioReceipt) {
        match self.receipt_log.lock() {
            Ok(mut log) => log.append(receipt),
            Err(poisoned) => poisoned.into_inner().append(receipt),
        }
    }
}
