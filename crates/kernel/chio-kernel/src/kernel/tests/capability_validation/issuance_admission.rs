use super::*;
use chio_core_types::crypto::AuthorityRole;
use chio_security_types::ports::{
    CapabilityIssuanceOperation, IssuanceFreezeAdmissionQuery, PortError, PortResult,
};

#[derive(Default)]
pub(super) struct FreezeChecks {
    queries: Mutex<Vec<IssuanceFreezeAdmissionQuery>>,
    deny_on: Option<usize>,
}

impl FreezeChecks {
    pub(super) fn denying(check: usize) -> Self {
        Self {
            deny_on: Some(check),
            ..Self::default()
        }
    }

    pub(super) fn assert_checks(&self, context: &SecurityInvocationContext, count: usize) {
        let context = context.as_v1();
        let expected = IssuanceFreezeAdmissionQuery {
            tenant_id: context.tenant_id().clone(),
            lineage_id: context.lineage_root_id().clone(),
            operation: CapabilityIssuanceOperation::Issue,
            parent_capability_id: None,
        };
        let queries = self
            .queries
            .lock()
            .unwrap_or_else(|_| panic!("freeze queries poisoned"));
        assert_eq!(queries.as_slice(), vec![expected; count].as_slice());
    }
}

impl CapabilityIssuanceAdmissionAuthority for FreezeChecks {
    fn ensure_ready(&self) -> PortResult<()> {
        Ok(())
    }

    fn authorize(&self, query: &IssuanceFreezeAdmissionQuery) -> PortResult<()> {
        let mut queries = self.queries.lock().map_err(|_| PortError::conflict())?;
        queries.push(query.clone());
        if self.deny_on == Some(queries.len()) {
            Err(PortError::conflict())
        } else {
            Ok(())
        }
    }
}

pub(super) fn selected_issuer(kernel: &ChioKernel) -> PublicKey {
    let snapshot = kernel.authority_snapshot();
    snapshot
        .authorities()
        .key_id(AuthorityRole::Capability)
        .and_then(|id| snapshot.current_capability_issuer(&id))
        .unwrap_or_else(|| panic!("missing selected Capability issuer"))
}

#[test]
fn contextual_issuance_requires_an_admission_authority_and_nonzero_generation(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let subject = make_keypair().public_key();
    let context = issuance_security_context(&subject);
    assert!(matches!(
        kernel.issue_capability_with_security_context(&subject, ChioScope::default(), 60, &context),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "capability issuance admission authority is unavailable"
    ));

    let checks = Arc::new(FreezeChecks::default());
    kernel.set_capability_issuance_admission_authority(checks.clone())?;
    let zero = issuance_security_context_at(&subject, 0);
    assert!(matches!(
        kernel.issue_capability_with_security_context(&subject, ChioScope::default(), 60, &zero),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "capability issuance context does not bind the requested subject"
    ));
    checks.assert_checks(&zero, 0);
    Ok(())
}

#[test]
fn changed_freeze_refuses_publication_before_recording_lineage(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let checks = Arc::new(FreezeChecks::denying(2));
    kernel.set_capability_issuance_admission_authority(checks.clone())?;
    let attempted = Arc::new(AtomicBool::new(false));
    kernel.set_receipt_store(Box::new(SnapshotTrackingDeadWriterStore {
        snapshot_attempted: attempted.clone(),
        fail_snapshots: Arc::new(AtomicBool::new(true)),
    }))?;
    let subject = make_keypair().public_key();
    let context = issuance_security_context(&subject);
    assert!(matches!(
        kernel.issue_capability_with_security_context(&subject, ChioScope::default(), 60, &context),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason.starts_with("active issuance freeze changed before capability publication:")
    ));
    checks.assert_checks(&context, 2);
    assert!(!attempted.load(Ordering::SeqCst));

    // Only the second freeze check is denied. A fresh request can pass
    // both checks and must reach the same armed lineage writer.
    assert!(matches!(
        kernel.issue_capability_with_security_context(&subject, ChioScope::default(), 60, &context),
        Err(KernelError::ReceiptPersistence(ReceiptStoreError::Pool(reason)))
            if reason == "capability lineage write rejected by a dead receipt writer"
    ));
    checks.assert_checks(&context, 4);
    assert!(attempted.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn signed_workload_binding_must_be_expected_present_and_exact(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let checks = Arc::new(FreezeChecks::default());
    kernel.set_capability_issuance_admission_authority(checks.clone())?;
    let subject = make_keypair().public_key();
    let context = issuance_security_context_at(&subject, 7);
    let scope = ChioScope::default();
    let issuer = selected_issuer(&kernel);
    let unbound =
        kernel.issue_capability_with_security_context(&subject, scope.clone(), 60, &context)?;
    checks.assert_checks(&context, 2);
    assert!(unbound.verify_signature(&issuer)?);
    assert!(unbound.security_binding()?.is_none());

    let context = context.as_v1();
    let issuance = crate::CapabilityIssuanceContext::authoritative_session(
        context.tenant_id().clone(),
        context.lineage_root_id().clone(),
        context.session_id().clone(),
        context.principal_id().clone(),
        context.isolation_epoch_id().clone(),
        context.context_generation(),
    );
    let workload = crate::CapabilityAuthorityWorkloadBinding {
        tenant_id: context.tenant_id().as_str().to_string(),
        workload_id: "workload-issuance".into(),
        server_id: "server-issuance".into(),
        signer_public_key: make_keypair().public_key(),
    };
    let binding = crate::capability_security_binding(&issuance, &workload)?;
    let snapshot = kernel.authority_snapshot();
    let bound = CapabilityToken::sign_with_security_binding(
        CapabilityTokenBody {
            id: "cap-bound-response".into(),
            issuer: issuer.id(),
            subject: subject.id(),
            scope: scope.clone(),
            issued_at: unbound.issued_at,
            expires_at: unbound.expires_at,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        binding.clone(),
        snapshot.authorities().capability(),
    )?;
    assert!(bound.verify_signature(&issuer)?);
    let validate = |token: &CapabilityToken, expected| {
        crate::validate_issued_capability_response_with_binding_at(
            token,
            &subject,
            &scope,
            60,
            &issuer,
            unbound.issued_at,
            0,
            expected,
        )
    };
    let mismatch = |result| {
        matches!(
            result,
            Err(KernelError::CapabilityIssuanceFailed(reason))
                if reason == "issued capability security binding does not match the requested binding"
        )
    };
    validate(&bound, Some(&binding))?;
    validate(&unbound, None)?;
    assert!(mismatch(validate(&bound, None)));
    assert!(mismatch(validate(&unbound, Some(&binding))));
    let mut other = workload;
    other.signer_public_key = make_keypair().public_key();
    let other_binding = crate::capability_security_binding(&issuance, &other)?;
    assert!(mismatch(validate(&bound, Some(&other_binding))));
    Ok(())
}

/// Records every policy call and answers with a fixed decision.
/// One recorded request: subject id, canonical scope bytes and TTL.
/// `ChioScope` has no equality, so the canonical form is compared.
type IssuanceCall = (chio_core::crypto::KeyId, Vec<u8>, u64);

fn scope_bytes(scope: &ChioScope) -> Vec<u8> {
    chio_core::canonical_json_bytes(scope)
        .unwrap_or_else(|error| panic!("scope canonicalization failed: {error}"))
}

struct RecordingIssuancePolicy {
    allow: bool,
    calls: Mutex<Vec<IssuanceCall>>,
}

impl RecordingIssuancePolicy {
    fn new(allow: bool) -> Arc<Self> {
        Arc::new(Self {
            allow,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<IssuanceCall> {
        self.calls
            .lock()
            .unwrap_or_else(|_| panic!("policy calls poisoned"))
            .clone()
    }
}

impl crate::CapabilityIssuancePolicy for RecordingIssuancePolicy {
    fn authorize(
        &self,
        subject: &PublicKey,
        scope: &ChioScope,
        ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        let scope = chio_core::canonical_json_bytes(scope).map_err(|error| {
            KernelError::CapabilityIssuanceDenied(format!("scope canonicalization: {error}"))
        })?;
        self.calls
            .lock()
            .map_err(|_| KernelError::CapabilityIssuanceDenied("policy poisoned".into()))?
            .push((subject.id(), scope, ttl_seconds));
        if self.allow {
            Ok(())
        } else {
            Err(KernelError::CapabilityIssuanceDenied(
                "issuance policy refused".into(),
            ))
        }
    }
}

/// Counts every signature the Capability slot makes.
struct CountingCapabilitySigner {
    inner: Keypair,
    calls: std::sync::atomic::AtomicUsize,
}

impl chio_core_types::crypto::Signer for CountingCapabilitySigner {
    fn public_key(&self) -> chio_core::error::Result<PublicKey> {
        chio_core_types::crypto::Signer::public_key(&self.inner)
    }

    fn sign(
        &self,
        message: chio_core_types::crypto::SigningMessage<'_>,
    ) -> chio_core::error::Result<chio_core_types::crypto::SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        chio_core_types::crypto::Signer::sign(&self.inner, message)
    }
}

fn kernel_with_counting_capability_slot() -> (ChioKernel, Arc<CountingCapabilitySigner>) {
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core_types::crypto::RoleSigner;
    let counting = Arc::new(CountingCapabilitySigner {
        inner: make_keypair(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let fresh = |role| RoleSigner::new(role, Arc::new(make_keypair()));
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: fresh(AuthorityRole::Receipt),
            dispatch: fresh(AuthorityRole::Dispatch),
            capability: RoleSigner::new(AuthorityRole::Capability, counting.clone()),
            checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
    .unwrap_or_else(|error| panic!("install counting Capability slot: {error}"));
    let mut config = make_config();
    config.authorities = Arc::new(authorities);
    (make_kernel(config), counting)
}

#[test]
fn issuance_policy_denial_refuses_both_paths_before_signing_or_recording(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut kernel, signer) = kernel_with_counting_capability_slot();
    let attempted = Arc::new(AtomicBool::new(false));
    kernel.set_receipt_store(Box::new(SnapshotTrackingDeadWriterStore {
        snapshot_attempted: attempted.clone(),
        fail_snapshots: Arc::new(AtomicBool::new(true)),
    }))?;
    let policy = RecordingIssuancePolicy::new(false);
    kernel.set_capability_issuance_policy(policy.clone());
    let subject = make_keypair().public_key();
    let denied = |result: Result<CapabilityToken, KernelError>| {
        matches!(
            result,
            Err(KernelError::CapabilityIssuanceDenied(reason))
                if reason == "issuance policy refused"
        )
    };

    assert!(denied(kernel.issue_capability(
        &subject,
        ChioScope::default(),
        60
    )));

    let checks = Arc::new(FreezeChecks::default());
    kernel.set_capability_issuance_admission_authority(checks.clone())?;
    let context = issuance_security_context(&subject);
    assert!(denied(kernel.issue_capability_with_security_context(
        &subject,
        ChioScope::default(),
        90,
        &context
    )));

    assert_eq!(
        policy.calls(),
        vec![
            (subject.id(), scope_bytes(&ChioScope::default()), 60),
            (subject.id(), scope_bytes(&ChioScope::default()), 90)
        ]
    );
    // The freeze check runs first; the denial stops before the second one.
    checks.assert_checks(&context, 1);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    assert!(!attempted.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn allowing_issuance_policy_sees_the_exact_request_and_issuance_proceeds(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut kernel, signer) = kernel_with_counting_capability_slot();
    let policy = RecordingIssuancePolicy::new(true);
    kernel.set_capability_issuance_policy(policy.clone());
    let subject = make_keypair().public_key();
    let issuer = selected_issuer(&kernel);

    let token = kernel.issue_capability(&subject, ChioScope::default(), 45)?;

    assert!(token.verify_signature(&issuer)?);
    assert_eq!(
        policy.calls(),
        vec![(subject.id(), scope_bytes(&ChioScope::default()), 45)]
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    Ok(())
}
