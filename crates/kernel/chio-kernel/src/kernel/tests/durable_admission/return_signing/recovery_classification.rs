//! A changed selection is an item failure. Faults in the enrolled backend
//! abort the sweep without recording an item deferral.

use super::*;
use crate::admission_operation::{
    AdmissionAuthorityUse, AdmissionOperationBindingV1, AdmissionRecoveryFailureKind,
    AdmissionRecoveryPhase, OriginalAdmissionAuthorities, OriginalAdmissionAuthority,
};
use crate::kernel::authorities::{FrozenSignerIdentityV1, KernelAuthoritySnapshot};
use chio_core_types::crypto::{Signer, SigningMessage, SigningOutcome};

fn recovery_status(
    store: &TestAdmissionOperationStore,
) -> Result<Option<crate::admission_operation::AdmissionRecoveryStatusV1>, Box<dyn std::error::Error>>
{
    Ok(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .recovery_status
        .clone())
}

// Model a misrouted fresh response from the host. The independent original
// tool recovery and the physical store retain the real enrollment.
struct MisroutedReceipt {
    original: Arc<dyn OriginalAdmissionAuthorities>,
    replacement: Arc<KernelAuthoritySnapshot>,
    substitutions: AtomicUsize,
}

impl OriginalAdmissionAuthorities for MisroutedReceipt {
    fn resolve(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        let original = self.original.resolve(binding, usage)?;
        if usage == AdmissionAuthorityUse::Historical {
            return Ok(original);
        }
        assert_eq!(
            original.dispatch_key().as_bytes(),
            self.replacement.dispatch_key().as_bytes()
        );
        assert!(!self
            .replacement
            .matches_active_key(AuthorityRole::Receipt, original.receipt_key()));
        self.substitutions.fetch_add(1, Ordering::SeqCst);
        OriginalAdmissionAuthority::for_test(binding, self.replacement.clone(), usage)
    }
}

#[test]
fn replaced_signer_defers_until_the_original_authority_returns() -> TestResult {
    let (fixture, replacement) = replay::rotating_fixture("replaced-signer-deferral")?;
    drop(recorded_return(&fixture, || Ok(()))?);
    let RecoveryFixture {
        mut kernel,
        store,
        original,
        calls,
        ..
    } = fixture;
    let _lapsed = chio_test_support::clock::scope_unix_secs(current_unix_timestamp() + 61);
    replay::rotate_receipt(&kernel, &original.snapshot, replacement)?;
    let rotated = kernel.authority_snapshot();
    // Reload alone cannot displace the snapshot retained by the independent
    // provider. Make only its fresh Receipt proof disagree with the enrollment.
    let wrong = Arc::new(MisroutedReceipt {
        original: original.enrollment.clone(),
        replacement: rotated.clone(),
        substitutions: AtomicUsize::new(0),
    });
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        admission_test_fence(),
        wrong.clone(),
        original.enrollment.clone(),
    )?;
    let receipts = kernel.receipt_log().len();
    assert_eq!(kernel.reconcile_recoverable_admissions()?, 0);
    assert!(wrong.substitutions.load(Ordering::SeqCst) > 0);
    let status = recovery_status(&store)?.ok_or("replaced signer deferral")?;
    assert!(status.quarantined);
    assert_eq!(
        status.deferral.failure_kind,
        AdmissionRecoveryFailureKind::ContractChanged
    );
    assert_eq!(status.deferral.phase, AdmissionRecoveryPhase::Returned);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert!(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .is_none());
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    replay::rotate_receipt(
        &kernel,
        &rotated,
        original.restart_config.authorities.clone(),
    )?;
    kernel.set_durable_admission_store(
        store.clone(),
        store.clone(),
        admission_test_fence(),
        original.enrollment.clone(),
        original.enrollment.clone(),
    )?;
    let _due = chio_test_support::clock::scope_unix_secs(
        status.deferral.retry_not_before_unix_ms / 1_000 + 1,
    );
    assert_eq!(kernel.reconcile_recoverable_admissions()?, 1);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Completed
    );
    assert!(
        !recovery_status(&store)?
            .ok_or("clear tombstone")?
            .quarantined
    );
    let receipt = store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .clone()
        .ok_or("original signer receipt")?;
    assert_eq!(receipt.signer, original.receipt.id());
    assert!(receipt.verify_signature_for_subject(&original.receipt, &original.subject.id())?);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[derive(Clone, Copy)]
enum BackendFault {
    UnreadableKey,
    PanickingKey,
}

// Installation succeeds. The backing signer becomes unavailable only after
// recording the tool return. Cached slot reads must not trigger this fault.
struct FaultyBackend {
    inner: Keypair,
    fault: BackendFault,
    armed: AtomicBool,
    selectors: AtomicUsize,
    attempts: AtomicUsize,
}

impl Signer for FaultyBackend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        if !self.armed.load(Ordering::SeqCst) {
            return Ok(self.inner.public_key());
        }
        self.selectors.fetch_add(1, Ordering::SeqCst);
        match self.fault {
            BackendFault::UnreadableKey => Err(chio_core_types::Error::InvalidPublicKey(
                "signing backend key selection fault".into(),
            )),
            BackendFault::PanickingKey => panic!("signing backend key selection fault"),
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(message)
    }
}

fn backend_fault_stays_global(fault: BackendFault, expected: &str) -> TestResult {
    let backend = Arc::new(FaultyBackend {
        inner: make_keypair(),
        fault,
        armed: AtomicBool::new(false),
        selectors: AtomicUsize::new(0),
        attempts: AtomicUsize::new(0),
    });
    let (fixture, _) =
        replay::rotating_fixture_with_signer("signer-backend-fault", backend.clone())?;
    drop(recorded_return(&fixture, || Ok(()))?);
    let RecoveryFixture {
        kernel,
        store,
        original,
        calls,
        ..
    } = fixture;
    let _lapsed = chio_test_support::clock::scope_unix_secs(current_unix_timestamp() + 61);
    backend.armed.store(true, Ordering::SeqCst);
    assert!(original
        .snapshot
        .matches_active_key(AuthorityRole::Receipt, &original.receipt));
    assert_eq!(backend.selectors.load(Ordering::SeqCst), 0);
    let receipts = kernel.receipt_log().len();
    let result = kernel.reconcile_recoverable_admissions();
    assert!(
        matches!(&result, Err(KernelError::ReceiptSigningFailed(detail)) if detail == expected),
        "backend fault must abort recovery: {result:?}"
    );
    assert_eq!(backend.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(backend.selectors.load(Ordering::SeqCst), 1);
    assert_eq!(recovery_status(&store)?, None);
    assert_eq!(
        store.operation().state(),
        AdmissionOperationState::Finalizing
    );
    assert!(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .is_none());
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unreadable_backend_key_stays_global() -> TestResult {
    backend_fault_stays_global(
        BackendFault::UnreadableKey,
        "invalid signature: signer returned an artifact from a different identity",
    )
}

#[test]
fn panicking_backend_key_selection_stays_global() -> TestResult {
    backend_fault_stays_global(
        BackendFault::PanickingKey,
        "receipt signing callback panicked",
    )
}

#[test]
fn replaced_retained_identity_stays_global_before_signer_comparison() -> TestResult {
    let (fixture, replacement) = replay::rotating_fixture("replaced-retained-signer")?;
    let RecoveryFixture {
        kernel,
        original,
        store,
        calls,
        ..
    } = &fixture;
    let (admission, _returned) = recorded_return(&fixture, || Ok(()))?;
    let operation = admission.operation().binding().operation_id();
    let snapshot = &original.snapshot;
    let slots = snapshot.authorities();
    let receipt = slots.freeze(AuthorityRole::Receipt)?;
    let dispatch = slots.freeze(AuthorityRole::Dispatch)?;
    let replaced = replacement.freeze(AuthorityRole::Receipt)?;
    assert!(slots.require_frozen(&replaced).is_err());
    // Dispatch is an installed slot, but cannot satisfy a Receipt request.
    slots.require_frozen(&dispatch)?;
    slots.require_frozen(&receipt)?;
    let before = store.operation();
    let receipts = kernel.receipt_log().len();
    let sign = |frozen: &FrozenSignerIdentityV1| {
        kernel.build_and_sign_receipt_for_identity(
            snapshot,
            None,
            ReceiptParams {
                request_id: None,
                capability_id: "refused-signing-probe",
                subject: None,
                tool_name: "read",
                server_id: "probe",
                decision: Decision::Deny {
                    reason: "refused".into(),
                    guard: "kernel".into(),
                },
                action: ToolCallAction::from_parameters(serde_json::json!({}))
                    .map_err(|error| KernelError::Internal(error.to_string()))?,
                content_hash: sha256_hex(b"null"),
                canonical_content: b"null".to_vec(),
                metadata: None,
                timestamp: current_unix_timestamp(),
                trust_level: chio_core::receipt::kinds::TrustLevel::Mediated,
                tenant_id: None,
            },
            frozen,
            operation,
        )
    };
    for invalid in [&dispatch, &replaced] {
        assert!(matches!(
            sign(invalid),
            Err(KernelError::OperationConflict { operation_id }) if operation_id == operation.as_str()
        ));
    }
    let control = sign(&receipt)?;
    assert_eq!(control.signer, original.receipt.id());
    assert!(control.verify_signature(&original.receipt)?);
    assert_eq!(store.operation(), before);
    assert!(store
        .state
        .lock()
        .map_err(|_| "state lock")?
        .receipt
        .is_none());
    assert_eq!(kernel.receipt_log().len(), receipts);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}
