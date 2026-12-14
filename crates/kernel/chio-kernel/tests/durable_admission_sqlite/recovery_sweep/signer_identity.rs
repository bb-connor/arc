//! A retained return whose original receipt signer is not the current signer
//! is refused for that operation only. Later operations still recover.
use super::*;
use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::token::CapabilityTokenBody;
use chio_core::receipt::body::ChioReceipt;
use chio_core_types::crypto::{AuthorityRole, KeySet, PublicKey, RoleSigner};
use chio_kernel::admission_operation::{
    AdmissionOperationV1, AdmissionRecoveryFailureKind, AdmissionRecoveryPageQuery,
    AdmissionRecoveryPhase, AdmissionRecoveryStatusV1,
};
use chio_kernel::{
    AuthorityProfile, FrozenSignerIdentityV1, KernelAuthorities, KernelAuthoritiesSpec,
};

/// Share all other slots so that the Receipt selection alone distinguishes
/// the two recovery attempts. A restart reuses the entire installation.
pub(super) struct SweepKeys {
    dispatch: Arc<Keypair>,
    capability: Arc<Keypair>,
    checkpoint: Arc<Keypair>,
    ordinary: Arc<Keypair>,
}

impl SweepKeys {
    pub(super) fn new() -> Self {
        Self {
            dispatch: Arc::new(Keypair::generate()),
            capability: Arc::new(Keypair::generate()),
            checkpoint: Arc::new(Keypair::generate()),
            ordinary: Arc::new(Keypair::generate()),
        }
    }

    pub(super) fn signer(&self) -> TestResult<SweepSigner> {
        let receipt = Arc::new(Keypair::generate());
        let pin = receipt.public_key();
        let authorities = Arc::new(KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, receipt),
                dispatch: RoleSigner::new(AuthorityRole::Dispatch, self.dispatch.clone()),
                capability: RoleSigner::new(AuthorityRole::Capability, self.capability.clone()),
                checkpoint: Some(RoleSigner::new(
                    AuthorityRole::Checkpoint,
                    self.checkpoint.clone(),
                )),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )?);
        let identity = authorities.freeze(AuthorityRole::Receipt)?;
        assert_eq!(identity.role(), AuthorityRole::Receipt);
        assert_eq!(identity.key_id(), pin.id());
        Ok(SweepSigner {
            authorities,
            identity,
            pin,
            ordinary: self.ordinary.clone(),
        })
    }
}

#[derive(Clone)]
pub(super) struct SweepSigner {
    authorities: Arc<KernelAuthorities>,
    identity: FrozenSignerIdentityV1,
    pin: PublicKey,
    ordinary: Arc<Keypair>,
}

impl SweepSigner {
    fn config(&self) -> TestResult<KernelConfig> {
        let mut config = caller_kernel_config(self.authorities.clone());
        config.authorities.require_frozen(&self.identity)?;
        let installed = config
            .authorities
            .receipt()?
            .public_key()
            .map_err(|error| format!("reading the installed Receipt key failed ({error:?})"))?;
        assert_eq!(installed.id(), self.pin.id());
        assert_eq!(installed.as_bytes(), self.pin.as_bytes());
        let paid = config
            .authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("paid issuer")?;
        // Plain tokens require an exact scope root per issuer. Keep the
        // unrelated fresh call separate from the two paid recoveries.
        let ordinary = self.ordinary.public_key();
        config.capability_issuers = KeySet::from_untrusted_keys([ordinary.clone()])?;
        config
            .capability_trust_roots
            .insert(paid, scope_hash(&paid_scope())?);
        config
            .capability_trust_roots
            .insert(ordinary.id(), scope_hash(&scope())?);
        Ok(config)
    }

    fn fresh_capability(&self, clock: &SweepClock) -> TestResult<CapabilityToken> {
        let issued_at = clock.now_ms()? / 1_000;
        Ok(CapabilityToken::sign(
            CapabilityTokenBody {
                id: "signer-identity-fresh-capability".into(),
                issuer: self.ordinary.public_key().id(),
                subject: Keypair::generate().public_key().id(),
                scope: scope(),
                issued_at,
                expires_at: issued_at + 300,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, self.ordinary.clone()),
        )?)
    }

    pub(super) fn check_receipt(&self, receipt: &ChioReceipt) -> TestResult {
        assert_eq!(receipt.signer, self.identity.key_id());
        assert!(receipt.verify_signature(&self.pin)?);
        Ok(())
    }
}

pub(super) struct Retained {
    pub(super) signer: SweepSigner,
    pub(super) request: ToolCallRequest,
    pub(super) operation: AdmissionOperationV1,
}

pub(super) fn signing_kernel(
    serving: &Serving,
    clock: &Arc<SweepClock>,
    signer: &SweepSigner,
    calls: &Arc<PaymentCalls>,
    invocations: &Arc<AtomicU64>,
) -> TestResult<ChioKernel> {
    let config = signer.config()?;
    let mut kernel = serving.kernel_with_config(config, clock)?;
    kernel.set_payment_adapter(Box::new(ReversiblePaymentAdapter {
        calls: Some(calls.clone()),
    }));
    kernel.register_tool_server(Box::new(PaidMutationServer {
        invocations: invocations.clone(),
    }));
    kernel.register_tool_server(Box::new(MutationServer {
        invocations: invocations.clone(),
    }));
    Ok(kernel)
}

/// Leave one paid operation in `Finalizing` under `signer`.
pub(super) fn retain(
    serving: &Serving,
    kernel: &ChioKernel,
    calls: &PaymentCalls,
    signer: SweepSigner,
    request_id: &str,
) -> TestResult<Retained> {
    let capability =
        kernel.issue_capability(&Keypair::generate().public_key(), paid_scope(), 300)?;
    let mut request = paid_request(&capability);
    request.request_id = request_id.to_owned();
    let authorizations = calls.authorizations.load(Ordering::SeqCst);
    calls.fail_next_capture.store(true, Ordering::SeqCst);
    let error = kernel
        .evaluate_tool_call_blocking(&request)
        .err()
        .ok_or("original capture interruption")?;
    ordinary_operation::assert_interrupted_payment(&error, "injected capture interruption")?;
    assert_eq!(
        calls.authorizations.load(Ordering::SeqCst),
        authorizations + 1
    );
    let reference = calls
        .authorization_references
        .lock()
        .map_err(|_| "authorization trace lock")?
        .last()
        .cloned()
        .ok_or("original authorization reference")?;
    let operation = ordinary_operation::from_rail_reference(
        serving.operations.as_ref(),
        &serving.fence,
        &request,
        &reference,
    )?;
    assert_eq!(operation.state(), AdmissionOperationState::Finalizing);
    assert_eq!(retained_signer(serving, &operation)?, signer.identity);
    Ok(Retained {
        signer,
        request,
        operation,
    })
}

/// Two kernels on one serving owner, each with its own receipt signer, finish
/// startup before either leaves a retained operation.
fn retain_under_two_signers(
    database: &std::path::Path,
    locks: &std::path::Path,
    clock: &Arc<SweepClock>,
    origins: &Arc<RetainedTestOrigins>,
) -> TestResult<(Retained, Retained)> {
    let serving = Serving::open(database, locks, clock, origins)?;
    let calls = Arc::new(PaymentCalls::default());
    let invocations = Arc::new(AtomicU64::new(0));
    let keys = SweepKeys::new();
    let (first_signer, second_signer) = (keys.signer()?, keys.signer()?);
    assert_ne!(first_signer.identity, second_signer.identity);
    let first_kernel = signing_kernel(&serving, clock, &first_signer, &calls, &invocations)?;
    let second_kernel = signing_kernel(&serving, clock, &second_signer, &calls, &invocations)?;
    assert_eq!(first_kernel.reconcile_durable_admission_startup()?, 0);
    assert_eq!(second_kernel.reconcile_durable_admission_startup()?, 0);
    let first = retain(
        &serving,
        &first_kernel,
        &calls,
        first_signer,
        "signer-identity-first",
    )?;
    let second = retain(
        &serving,
        &second_kernel,
        &calls,
        second_signer,
        "signer-identity-second",
    )?;
    assert_eq!(invocations.load(Ordering::SeqCst), 2);
    Ok((first, second))
}

fn retained_signer(
    serving: &Serving,
    operation: &AdmissionOperationV1,
) -> TestResult<FrozenSignerIdentityV1> {
    let raw = serving
        .authority
        .tool_outcome_store()
        .load_raw_invocation_by_operation(operation.binding().operation_id())?
        .ok_or("retained raw return")?;
    let identity = raw.to_persisted().receipt_signing_identity;
    assert_eq!(identity.role(), AuthorityRole::Receipt);
    Ok(identity)
}

pub(super) fn state(serving: &Serving, retained: &Retained) -> TestResult<AdmissionOperationState> {
    Ok(serving
        .operations
        .load_by_operation_id(retained.operation.binding().operation_id())?
        .ok_or("retained operation")?
        .state())
}

pub(super) fn journal(serving: &Serving, retained: &Retained) -> TestResult<PaymentJournalState> {
    Ok(serving
        .operations
        .load_payment_journal(
            retained.operation.binding().operation_id().as_str(),
            &serving.fence,
        )?
        .ok_or("retained payment journal")?
        .state)
}

pub(super) fn status(
    serving: &Serving,
    clock: &SweepClock,
    retained: &Retained,
) -> TestResult<Option<AdmissionRecoveryStatusV1>> {
    Ok(serving.operations.load_recovery_status(
        retained.operation.binding().operation_id(),
        &serving.fence,
        clock.now_ms()?,
    )?)
}

#[test]
fn sqlite_replaced_signer_defers_its_operation_and_recovers_the_next() -> TestResult {
    let (_directory, database, locks) = provision()?;
    let origins = RetainedTestOrigins::new();
    let clock = SweepClock::new()?;
    let (first, second) = retain_under_two_signers(&database, &locks, &clock, &origins)?;
    // The restarted kernel selects the signer of whichever operation sorts
    // second, so the operation whose signer it lacks is visited first.
    let (replaced, healthy) =
        if first.operation.binding().operation_id() < second.operation.binding().operation_id() {
            (first, second)
        } else {
            (second, first)
        };
    let calls = Arc::new(PaymentCalls::default());
    let invocations = Arc::new(AtomicU64::new(0));
    let serving = Serving::open(&database, &locks, &clock, &origins)?;
    let kernel = signing_kernel(&serving, &clock, &healthy.signer, &calls, &invocations)?;
    assert_eq!(
        healthy.signer.identity,
        retained_signer(&serving, &healthy.operation)?
    );
    assert_eq!(
        replaced.signer.identity,
        retained_signer(&serving, &replaced.operation)?
    );
    assert_ne!(healthy.signer.identity, replaced.signer.identity);
    let page = serving
        .operations
        .recovery_page(AdmissionRecoveryPageQuery {
            not_after_unix_ms: clock.now_ms()?,
            candidate_limit: 256,
            after_operation_id: None,
            fence: &serving.fence,
        })?;
    assert_eq!(
        page.operations,
        vec![replaced.operation.clone(), healthy.operation.clone()]
    );
    assert_eq!(page.next_cursor, None);
    for retained in [&replaced, &healthy] {
        assert_eq!(
            state(&serving, retained)?,
            AdmissionOperationState::Finalizing
        );
        assert_eq!(journal(&serving, retained)?, PaymentJournalState::Settling);
        assert_eq!(status(&serving, &clock, retained)?, None);
    }

    let result = kernel.reconcile_durable_admission_startup();
    let healthy_after = state(&serving, &healthy)?;
    let recovered = result.map_err(|error| {
        format!("startup recovery aborted with {error:?}; later operation left {healthy_after:?}")
    })?;
    assert_eq!(recovered, 1);
    assert_eq!(healthy_after, AdmissionOperationState::Completed);
    assert_eq!(journal(&serving, &healthy)?, PaymentJournalState::Settled);
    assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
    let replay = kernel.evaluate_tool_call_blocking(&healthy.request)?;
    assert_eq!(replay.verdict, Verdict::Allow);
    healthy.signer.check_receipt(&replay.receipt)?;

    assert_eq!(
        state(&serving, &replaced)?,
        AdmissionOperationState::Finalizing
    );
    assert_eq!(journal(&serving, &replaced)?, PaymentJournalState::Settling);
    let deferred = status(&serving, &clock, &replaced)?.ok_or("replaced signer deferral")?;
    assert!(deferred.quarantined);
    assert_eq!(
        deferred.deferral.failure_kind,
        AdmissionRecoveryFailureKind::ContractChanged
    );
    assert_eq!(deferred.deferral.phase, AdmissionRecoveryPhase::Returned);
    assert_eq!(deferred.deferral.attempt_count, 1);
    assert_eq!(kernel.reconcile_recoverable_admissions()?, 0);
    let capability = healthy.signer.fresh_capability(&clock)?;
    let mut fresh = request(&capability);
    fresh.request_id = "signer-identity-fresh".into();
    let response = kernel.evaluate_tool_call_blocking(&fresh)?;
    assert_eq!(response.verdict, Verdict::Allow);
    healthy.signer.check_receipt(&response.receipt)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        state(&serving, &replaced)?,
        AdmissionOperationState::Finalizing
    );
    assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
    drop(kernel);
    drop(serving);

    // Restoring the original signer resumes the retained operation once its
    // retry is due.
    let due = deferred
        .deferral
        .retry_not_before_unix_ms
        .checked_sub(clock.now_ms()?)
        .ok_or("retry already due")?;
    clock.advance_ms(due + 1_000)?;
    let serving = Serving::open(&database, &locks, &clock, &origins)?;
    let restored = signing_kernel(&serving, &clock, &replaced.signer, &calls, &invocations)?;
    assert_eq!(
        replaced.signer.identity,
        retained_signer(&serving, &replaced.operation)?
    );
    assert_eq!(restored.reconcile_durable_admission_startup()?, 1);
    assert_eq!(
        state(&serving, &replaced)?,
        AdmissionOperationState::Completed
    );
    assert_eq!(journal(&serving, &replaced)?, PaymentJournalState::Settled);
    assert_eq!(calls.captures.load(Ordering::SeqCst), 2);
    assert!(
        !status(&serving, &clock, &replaced)?
            .ok_or("retained clear tombstone")?
            .quarantined
    );
    let replay = restored.evaluate_tool_call_blocking(&replaced.request)?;
    assert_eq!(replay.verdict, Verdict::Allow);
    replaced.signer.check_receipt(&replay.receipt)?;
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    Ok(())
}
