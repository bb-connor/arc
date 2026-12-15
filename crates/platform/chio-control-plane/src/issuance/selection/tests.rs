use super::*;
use crate::{build_kernel, kernel_builder::tests::inputs, policy};
use chio_core::capability::{scope::ChioScope, token::CapabilityToken};
use chio_core::crypto::{KeyId, Keypair};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn kernel() -> TestResult<(ChioKernel, Arc<KernelAuthorities>)> {
    let policy = policy::LoadedPolicy {
        format: policy::PolicyFormat::ChioYaml,
        identity: policy::PolicyIdentity {
            source_hash: "source".into(),
            runtime_hash: "runtime".into(),
        },
        kernel: policy::KernelPolicyConfig::default(),
        default_capabilities: Vec::new(),
        guard_pipeline: chio_guards::GuardPipeline::new(),
        post_invocation_pipeline: chio_kernel::PostInvocationPipeline::new(),
        issuance_policy: None,
        runtime_assurance_policy: None,
        threshold_approval: None,
    };
    let material = inputs(Keypair::from_seed(&[41; 32]))?;
    let slots = Arc::clone(&material.authorities);
    Ok((build_kernel(policy, material)?, slots))
}

struct TestHead {
    slots: Arc<KernelAuthorities>,
    expected: PublicKey,
    generation: u64,
    live: AtomicBool,
    released: AtomicUsize,
    drops: std::sync::Mutex<Vec<&'static str>>,
    reads: AtomicUsize,
    exports: AtomicUsize,
    retire_on_read: AtomicBool,
}

impl TestHead {
    fn new(slots: Arc<KernelAuthorities>) -> Arc<Self> {
        Arc::new(Self {
            slots,
            expected: Keypair::from_seed(&[43; 32]).public_key(),
            generation: 1,
            live: AtomicBool::new(true),
            released: AtomicUsize::new(0),
            drops: std::sync::Mutex::new(Vec::new()),
            reads: AtomicUsize::new(0),
            exports: AtomicUsize::new(0),
            retire_on_read: AtomicBool::new(false),
        })
    }
    fn select(
        self: &Arc<Self>,
        generation: u64,
        signer: KeyId,
        slots: Arc<KernelAuthorities>,
    ) -> Result<SelectedCapabilityAuthority, KernelError> {
        SelectedCapabilityAuthority::new(
            slots,
            generation,
            Box::new(Backend {
                signer,
                head: Arc::clone(self),
            }),
            Box::new(Guard(Arc::clone(self))),
        )
    }
    fn source(self: &Arc<Self>, kernel: &ChioKernel) -> CapabilityIssuanceSource {
        let host = Arc::clone(self);
        CapabilityIssuanceSource::new(kernel, move || {
            host.select(host.generation, host.expected.id(), Arc::clone(&host.slots))
        })
    }
}

struct Guard(Arc<TestHead>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.released.fetch_add(1, SeqCst);
        if let Ok(mut drops) = self.0.drops.lock() {
            drops.push("guard");
        }
    }
}
impl CapabilityRotationGuard for Guard {
    fn require_current(
        &self,
        slots: &KernelAuthorities,
        generation: NonZeroU64,
        issuer: &PublicKey,
    ) -> Result<(), KernelError> {
        if !self.0.live.load(SeqCst)
            || !std::ptr::eq(slots, self.0.slots.as_ref())
            || generation.get() != self.0.generation
            || issuer.as_bytes() != self.0.expected.as_bytes()
        {
            return Err(KernelError::UntrustedIssuer);
        }
        Ok(())
    }
}
struct Backend {
    signer: KeyId,
    head: Arc<TestHead>,
}
impl Drop for Backend {
    fn drop(&mut self) {
        if let Ok(mut drops) = self.head.drops.lock() {
            drops.push("backend");
        }
    }
}
impl CapabilityAuthority for Backend {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        self.head.reads.fetch_add(1, SeqCst);
        if self.head.retire_on_read.load(SeqCst) {
            self.head.live.store(false, SeqCst);
        }
        Ok(self.signer)
    }
    fn issue_capability(
        &self,
        _subject: &PublicKey,
        _scope: ChioScope,
        _ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        Err(KernelError::UntrustedIssuer)
    }
    fn sign_capability_export(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<chio_core::canonical::CanonicalJsonWitness>,
    ) -> Result<chio_core::crypto::SigningOutcome, KernelError> {
        self.head.exports.fetch_add(1, SeqCst);
        let head = chio_core::crypto::RoleSigner::new(
            chio_core::crypto::AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[43; 32])),
        );
        chio_kernel::sign_capability_export_with(&head, schema_id, canonical)
    }
    fn sign_reputation_credential(
        &self,
        canonical: &CanonicalBytes<chio_core::canonical::CanonicalJsonWitness>,
    ) -> Result<chio_core::crypto::SigningOutcome, KernelError> {
        self.head.exports.fetch_add(1, SeqCst);
        chio_kernel::sign_reputation_credential_with(
            &crate::test_keys::capability_signer(43),
            canonical,
        )
    }
}

#[derive(Clone, serde::Serialize)]
struct Decision {
    decision: &'static str,
}
impl SignedExportPayload for Decision {
    const SCHEMA_ID: &'static str = "chio.underwriting.decision.v1";
}

#[derive(Clone, serde::Serialize)]
struct Facility {
    facility: &'static str,
}
impl SignedExportPayload for Facility {
    const SCHEMA_ID: &'static str = "chio.credit.facility.v1";
}

#[test]
fn a_capability_export_verifies_under_the_lease() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = host.source(&kernel);
    let envelope = source.sign_export(Decision {
        decision: "approve",
    })?;
    assert_eq!(envelope.signer, host.expected.id());
    assert_eq!(host.exports.load(SeqCst), 1);
    assert_eq!(host.released.load(SeqCst), 1);
    let lease = source.verification_keys()?;
    assert_eq!(envelope.verify(&lease)?.body().decision, "approve");
    host.live.store(false, SeqCst);
    assert!(matches!(
        source.sign_export(Decision {
            decision: "approve"
        }),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.exports.load(SeqCst), 1);
    Ok(())
}

#[test]
fn a_trust_service_attestation_schema_passed_to_sign_export_refuses() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = host.source(&kernel);
    let refused = source.sign_export(Facility { facility: "f" });
    assert!(matches!(
        refused,
        Err(KernelError::CapabilityIssuanceDenied(_))
    ));
    assert_eq!(host.reads.load(SeqCst), 0);
    assert_eq!(host.exports.load(SeqCst), 0);
    Ok(())
}

#[test]
fn every_batch_holds_both_guards_until_release() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = host.source(&kernel);
    for batch in 0..2 {
        let selected = source.select()?;
        assert_eq!(host.released.load(SeqCst), batch);
        assert_eq!(selected.issuer, host.expected);
        source.require_current(&selected)?;
        drop(selected);
        assert_eq!(host.released.load(SeqCst), batch + 1);
        let mut drops = host.drops.lock().map_err(|_| "drop history unavailable")?;
        assert_eq!(&*drops, &["backend", "guard"]);
        drops.clear();
    }
    Ok(())
}

#[test]
fn wrong_allocation_zero_stale_and_unenrolled_heads_never_reach_backend() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    for generation in [0, 2] {
        let active = Arc::clone(&host);
        let source = CapabilityIssuanceSource::new(&kernel, move || {
            active.select(generation, active.expected.id(), Arc::clone(&active.slots))
        });
        assert!(matches!(source.select(), Err(KernelError::UntrustedIssuer)));
        let mut drops = host.drops.lock().map_err(|_| "drop history unavailable")?;
        assert_eq!(&*drops, &["backend", "guard"]);
        drops.clear();
    }
    let copy = inputs(Keypair::from_seed(&[41; 32]))?.authorities;
    let foreign = TestHead::new(copy);
    assert!(matches!(
        foreign.source(&kernel).select(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(foreign.reads.load(SeqCst), 0);
    host.live.store(false, SeqCst);
    assert!(matches!(
        host.source(&kernel).select(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.reads.load(SeqCst), 0);
    Ok(())
}

#[test]
fn failed_backend_or_rotation_during_identity_read_refuses_selection() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let active = Arc::clone(&host);
    let wrong = Keypair::from_seed(&[46; 32]).public_key().id();
    let source = CapabilityIssuanceSource::new(&kernel, move || {
        active.select(1, wrong, Arc::clone(&active.slots))
    });
    assert!(matches!(source.select(), Err(KernelError::UntrustedIssuer)));
    host.retire_on_read.store(true, SeqCst);
    assert!(matches!(
        host.source(&kernel).select(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.released.load(SeqCst), 2);
    Ok(())
}

#[test]
fn changed_head_or_different_kernel_cannot_finish_the_original_batch() -> TestResult {
    let (live, slots) = kernel()?;
    let (other, _) = kernel()?;
    let host = TestHead::new(slots);
    let source = host.source(&live);
    let selection = source.select()?;
    assert!(matches!(
        host.source(&other).require_current(&selection),
        Err(KernelError::UntrustedIssuer)
    ));
    host.live.store(false, SeqCst);
    assert!(matches!(
        source.require_current(&selection),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.released.load(SeqCst), 0);
    drop(selection);
    assert_eq!(host.released.load(SeqCst), 1);
    Ok(())
}

#[test]
fn admission_receives_one_verified_selection_and_cannot_replace_it() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = Arc::new(host.source(&kernel));
    let checked = Arc::clone(&host);
    let admitted = source.with_admission(move |backend, key, generation, sqlite| {
        assert!(sqlite.is_none());
        assert_eq!(checked.reads.load(SeqCst), 1);
        assert_eq!(checked.released.load(SeqCst), 0);
        assert_eq!(key, &checked.expected);
        assert_eq!(generation.get(), checked.generation);
        Ok(backend)
    });
    let selection = admitted.select()?;
    assert_eq!(host.released.load(SeqCst), 0);
    drop(selection);
    assert_eq!(host.released.load(SeqCst), 1);
    let other = Arc::clone(&host);
    let replaced = source.with_admission(move |_, _, _, _| {
        Ok(Box::new(Backend {
            signer: Keypair::from_seed(&[46; 32]).public_key().id(),
            head: Arc::clone(&other),
        }))
    });
    assert!(matches!(
        replaced.select(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.released.load(SeqCst), 2);
    Ok(())
}

#[test]
fn admission_refusal_or_retirement_cannot_return_a_live_batch() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = Arc::new(host.source(&kernel));
    let denied = source.with_admission(|_, _, _, _| Err(KernelError::UntrustedIssuer));
    assert!(matches!(denied.select(), Err(KernelError::UntrustedIssuer)));
    assert_eq!(host.released.load(SeqCst), 1);
    let retired = Arc::clone(&host);
    let changed = source.with_admission(move |backend, _, _, _| {
        retired.live.store(false, SeqCst);
        Ok(backend)
    });
    assert!(matches!(
        changed.select(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.released.load(SeqCst), 2);
    assert_eq!(host.reads.load(SeqCst), 2);
    Ok(())
}

#[test]
fn startup_observes_only_verified_heads_under_both_guards() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = Arc::new(host.source(&kernel));
    let observed = source.with_current_head(|generation, issuer| {
        assert_eq!(host.released.load(SeqCst), 0);
        assert_eq!(issuer, &host.expected);
        generation.get()
    })?;
    assert_eq!(observed, host.generation);
    assert!(source.sqlite_host().is_none());
    assert!(matches!(
        source.observe_sqlite_startup(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert!(matches!(
        source.rotate_sqlite(),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.released.load(SeqCst), 1);
    let admitted = source.with_admission(|backend, _, _, _| Ok(backend));
    assert!(Arc::ptr_eq(&source.clock(), &admitted.clock()));
    let result = admitted.with_current_head(|_, _| host.live.store(false, SeqCst));
    assert!(matches!(result, Err(KernelError::UntrustedIssuer)));
    let invoked = AtomicBool::new(false);
    assert!(matches!(
        source.with_current_head(|_, _| invoked.store(true, SeqCst)),
        Err(KernelError::UntrustedIssuer)
    ));
    assert!(!invoked.load(SeqCst));
    Ok(())
}

struct DenyingPolicy(AtomicUsize);
impl chio_kernel::CapabilityIssuancePolicy for DenyingPolicy {
    fn authorize(
        &self,
        _subject: &PublicKey,
        _scope: &ChioScope,
        _ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        self.0.fetch_add(1, SeqCst);
        Err(KernelError::CapabilityIssuanceDenied(
            "test policy denies".to_string(),
        ))
    }
}

#[test]
fn host_issuer_refuses_before_signing_when_the_policy_denies() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let policy = Arc::new(DenyingPolicy(AtomicUsize::new(0)));
    let source = Arc::new(host.source(&kernel)).with_issuance_policy(Some(
        Arc::clone(&policy) as Arc<dyn chio_kernel::CapabilityIssuancePolicy>
    ));
    let issuer = crate::issuance::host_capability_issuer(source, None, None, false);
    let subject = Keypair::from_seed(&[44; 32]).public_key();
    match issuer.issue_capability(&subject, ChioScope::default(), 60) {
        Err(KernelError::CapabilityIssuanceDenied(message)) => {
            assert_eq!(message, "test policy denies");
        }
        other => return Err(format!("policy denial expected, got {other:?}").into()),
    }
    assert_eq!(policy.0.load(SeqCst), 1);
    Ok(())
}

fn credential_inputs(
    subject: &PublicKey,
    issued_at: u64,
) -> (
    chio_reputation::LocalReputationScorecard,
    chio_credentials::ChioCredentialEvidence,
) {
    let scorecard = chio_reputation::compute_local_scorecard(
        &subject.id().to_hex(),
        issued_at,
        &chio_reputation::LocalReputationCorpus::default(),
        &chio_reputation::ReputationConfig::default(),
    );
    let evidence = chio_credentials::ChioCredentialEvidence {
        query: chio_credentials::AttestationWindow {
            since: None,
            until: issued_at,
        },
        receipt_count: 0,
        receipt_ids: Vec::new(),
        checkpoint_roots: Vec::new(),
        receipt_log_urls: Vec::new(),
        lineage_records: 0,
        uncheckpointed_receipts: 0,
        runtime_attestation: None,
    };
    (scorecard, evidence)
}

const ISSUED_AT: u64 = 1_775_000_000;

#[test]
fn a_reputation_credential_is_issued_and_verifies_under_the_enrolled_head() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let source = host.source(&kernel);
    let subject = crate::test_keys::public_key(44);
    let (scorecard, evidence) = credential_inputs(&subject, ISSUED_AT);
    let credential = source.issue_reputation_credential(
        &subject,
        scorecard,
        evidence,
        ISSUED_AT,
        ISSUED_AT + 600,
    )?;
    assert_eq!(host.exports.load(SeqCst), 1);
    assert_eq!(host.released.load(SeqCst), 1);
    assert_eq!(
        credential.unsigned.issuer,
        chio_did::DidChio::for_public_key(&host.expected).to_string()
    );
    let lease = source.verification_keys()?;
    chio_credentials::verify_reputation_credential(&credential, &lease, ISSUED_AT + 1)?;
    let passport = chio_credentials::build_agent_passport(
        &chio_did::DidChio::for_public_key(&subject).to_string(),
        vec![credential],
    )?;
    chio_credentials::verify_agent_passport(&passport, &lease, ISSUED_AT + 1)?;
    Ok(())
}

struct DenyingCredentialPolicy {
    calls: AtomicUsize,
}
impl chio_kernel::CapabilityIssuancePolicy for DenyingCredentialPolicy {
    fn authorize(
        &self,
        _subject: &PublicKey,
        _scope: &ChioScope,
        _ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        Ok(())
    }
    fn authorize_reputation_credential(
        &self,
        _subject: &PublicKey,
        validity_seconds: u64,
    ) -> Result<(), KernelError> {
        self.calls.fetch_add(1, SeqCst);
        assert_eq!(validity_seconds, 600);
        Err(KernelError::CapabilityIssuanceDenied(
            "test credential policy denies".to_string(),
        ))
    }
}

#[test]
fn a_credential_policy_denial_never_selects_a_head_or_contacts_a_signer() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let policy = Arc::new(DenyingCredentialPolicy {
        calls: AtomicUsize::new(0),
    });
    let source = Arc::new(host.source(&kernel)).with_issuance_policy(Some(
        Arc::clone(&policy) as Arc<dyn chio_kernel::CapabilityIssuancePolicy>
    ));
    let subject = crate::test_keys::public_key(44);
    let (scorecard, evidence) = credential_inputs(&subject, ISSUED_AT);
    let refused = source.issue_reputation_credential(
        &subject,
        scorecard,
        evidence,
        ISSUED_AT,
        ISSUED_AT + 600,
    );
    assert!(matches!(
        refused,
        Err(KernelError::CapabilityIssuanceDenied(reason)) if reason == "test credential policy denies"
    ));
    assert_eq!(policy.calls.load(SeqCst), 1);
    assert_eq!(host.reads.load(SeqCst), 0);
    assert_eq!(host.exports.load(SeqCst), 0);
    Ok(())
}

#[test]
fn a_capability_only_policy_refuses_credentials_by_default() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let policy = Arc::new(DenyingPolicy(AtomicUsize::new(0)));
    let source = Arc::new(host.source(&kernel)).with_issuance_policy(Some(
        Arc::clone(&policy) as Arc<dyn chio_kernel::CapabilityIssuancePolicy>
    ));
    let subject = crate::test_keys::public_key(44);
    let (scorecard, evidence) = credential_inputs(&subject, ISSUED_AT);
    assert!(matches!(
        source.issue_reputation_credential(&subject, scorecard, evidence, ISSUED_AT, ISSUED_AT + 600),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "this issuance policy does not admit reputation credentials"
    ));
    // The scoped capability hook is never consulted for a credential.
    assert_eq!(policy.0.load(SeqCst), 0);
    assert_eq!(host.exports.load(SeqCst), 0);
    Ok(())
}

#[test]
fn a_head_retired_during_selection_signs_no_credential() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    host.retire_on_read.store(true, SeqCst);
    let subject = crate::test_keys::public_key(44);
    let (scorecard, evidence) = credential_inputs(&subject, ISSUED_AT);
    assert!(matches!(
        host.source(&kernel).issue_reputation_credential(
            &subject,
            scorecard,
            evidence,
            ISSUED_AT,
            ISSUED_AT + 600
        ),
        Err(KernelError::UntrustedIssuer)
    ));
    assert_eq!(host.exports.load(SeqCst), 0);
    Ok(())
}

#[test]
fn a_credential_window_that_ends_before_it_starts_is_refused_before_selection() -> TestResult {
    let (kernel, slots) = kernel()?;
    let host = TestHead::new(slots);
    let subject = crate::test_keys::public_key(44);
    let (scorecard, evidence) = credential_inputs(&subject, ISSUED_AT);
    assert!(matches!(
        host.source(&kernel).issue_reputation_credential(
            &subject,
            scorecard,
            evidence,
            ISSUED_AT,
            ISSUED_AT - 1
        ),
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "reputation credential validity ends before it starts"
    ));
    assert_eq!(host.reads.load(SeqCst), 0);
    Ok(())
}
