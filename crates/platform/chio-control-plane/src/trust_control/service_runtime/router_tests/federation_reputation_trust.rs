use super::*;
use crate::trust_control::service_runtime::issuance::evaluate_federation_policy_request;
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};
use chio_core::federation::artifacts::{FederationArtifactKind, FederationArtifactReference};
use chio_core::federation::open_admission::{
    FederatedOpenAdmissionPolicyArtifact, SignedFederatedOpenAdmissionPolicy,
    CHIO_FEDERATION_OPEN_ADMISSION_POLICY_SCHEMA,
};
use chio_core::listing::GenericTrustAdmissionClass;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::metadata::ReceiptAttributionMetadata;
use chio_kernel::receipt_store::{ReceiptTrustController, TrustedKernelKeys};
use chio_kernel::ReceiptStore;
use chio_store_sqlite::SqliteReceiptStore;
use chio_test_support::prelude::TestResultOk;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const POLICY_ID: &str = "reputation-trust";
/// The enrolled Capability head of the admitted trust-control authority.
const AUTHORITY_SEED: u8 = 0x51;
/// The Receipt key the operator currently publishes.
const RECEIPT_SEED: u8 = 0x53;
/// A Receipt key the operator published before and has since displaced.
const DISPLACED_RECEIPT_SEED: u8 = 0x54;
/// An enrolled Receipt key the operator has not published.
const ROTATED_RECEIPT_SEED: u8 = 0x55;
/// The pinned FederationIdentity key that signs admission policies.
const FEDERATION_SEED: u8 = 0x56;
/// The subject whose reputation history the tests build.
const SUBJECT_SEED: u8 = 0x57;
/// A subject with no history.
const UNKNOWN_SUBJECT_SEED: u8 = 0x58;

/// Every Receipt key the operator enrolled.
fn receipt_pins() -> DisjointRoleKeys {
    crate::test_keys::pins(&[
        (AuthorityRole::Receipt, RECEIPT_SEED),
        (AuthorityRole::Receipt, DISPLACED_RECEIPT_SEED),
        (AuthorityRole::Receipt, ROTATED_RECEIPT_SEED),
    ])
    .test_expect("test role pins")
}

fn receipt_keys(seeds: &[u8]) -> Result<TrustedKernelKeys, Box<dyn std::error::Error>> {
    Ok(TrustedKernelKeys::new(
        seeds.iter().map(|seed| crate::test_keys::public_key(*seed)),
        &receipt_pins(),
    )?)
}

struct Fixture {
    _directory: tempfile::TempDir,
    _kernel: chio_kernel::ChioKernel,
    _receipt_trust: ReceiptTrustController,
    state: TrustServiceState,
    now: u64,
    admitted: u8,
}

impl Fixture {
    /// An admitted SQLite authority, and a Receipt publication of
    /// [`RECEIPT_SEED`] that displaced [`DISPLACED_RECEIPT_SEED`].
    fn admitted(now: u64) -> Result<Self, Box<dyn std::error::Error>> {
        let directory = chio_test_support::private_tempdir()?;
        let mut state = metrics_state("service-secret");
        state.finding_challenge_clock = chio_test_support::clock::clock();
        let authority_path = directory.path().join("authority.sqlite3");
        state.config.federation_policies_file = Some(directory.path().join("policies.json"));
        let kernel = crate::issuance::test_authority_head::install_single_key_authority(
            &mut state.config,
            &authority_path,
            crate::test_keys::keypair(AUTHORITY_SEED),
            Arc::clone(&state.finding_challenge_clock),
            now,
        )?;
        state.finding_challenge_clock = state.config.authority_clock();
        let status = report_validation::load_authority_status_for_state(&state)
            .map_err(|response| format!("authority fixture refused: {}", response.status()))?;
        assert_eq!(
            status.trusted_public_keys,
            vec![crate::test_keys::pk1(AUTHORITY_SEED)]
        );
        let (receipt_trust, reader) =
            ReceiptTrustController::new(receipt_keys(&[DISPLACED_RECEIPT_SEED])?);
        receipt_trust.replace(receipt_keys(&[RECEIPT_SEED])?)?;
        state.config.receipt_trust = reader;
        state.receipt_store = Some(Arc::new(SqliteReceiptStore::open_with_clock(
            directory.path().join("receipts.sqlite3"),
            Arc::clone(&state.finding_challenge_clock),
            state.config.receipt_trust.clone(),
        )?));
        state.config.federation_identity = Some(Arc::new(
            crate::test_keys::pins(&[(AuthorityRole::FederationIdentity, FEDERATION_SEED)])
                .test_expect("test role pins"),
        ));
        let fixture = Self {
            _directory: directory,
            _kernel: kernel,
            _receipt_trust: receipt_trust,
            state,
            now,
            admitted: RECEIPT_SEED,
        };
        fixture.policy(Some(0.01))?;
        Ok(fixture)
    }

    fn policy(&self, minimum_reputation_score: Option<f64>) -> TestResult {
        let reference = |kind, id: &str| FederationArtifactReference {
            kind,
            schema: "chio.example.v1".to_string(),
            artifact_id: id.to_string(),
            operator_id: "operator".to_string(),
            sha256: "ab".repeat(32),
            uri: None,
        };
        let artifact = FederatedOpenAdmissionPolicyArtifact {
            schema: CHIO_FEDERATION_OPEN_ADMISSION_POLICY_SCHEMA.to_string(),
            policy_id: POLICY_ID.to_string(),
            issued_at: self.now,
            namespace: "chio://federation/reputation".to_string(),
            governing_operator_id: "operator".to_string(),
            allowed_admission_classes: vec![GenericTrustAdmissionClass::PublicUntrusted],
            stake_requirements: Vec::new(),
            governing_charter_ref: reference(FederationArtifactKind::GovernanceCharter, "charter"),
            fee_schedule_ref: reference(FederationArtifactKind::OpenMarketFeeSchedule, "fees"),
            explicit_local_review_required: true,
            visibility_only_without_activation: true,
            note: None,
        };
        let mut registry = FederationAdmissionPolicyRegistry::default();
        let keys = self.state.config.federation_identity_keys()?;
        registry.upsert(
            FederationAdmissionPolicyRecord {
                schema: crate::federation_policy::FEDERATION_ADMISSION_POLICY_RECORD_SCHEMA
                    .to_string(),
                published_at: self.now,
                policy: SignedFederatedOpenAdmissionPolicy::sign(
                    artifact,
                    &crate::test_keys::role_signer(
                        FEDERATION_SEED,
                        AuthorityRole::FederationIdentity,
                    ),
                )?,
                anti_sybil: Default::default(),
                minimum_reputation_score,
                note: None,
            },
            keys,
        )?;
        registry.save(
            self.state
                .config
                .federation_policies_file
                .as_deref()
                .ok_or("policy path")?,
        )?;
        Ok(())
    }

    /// Record one capability and one allowed receipt for the subject, signed
    /// by the Receipt key of `receipt_seed`. The history counts when that
    /// key alone is trusted.
    fn history(&self, receipt_seed: u8) -> Result<String, Box<dyn std::error::Error>> {
        let subject = crate::test_keys::key_id(SUBJECT_SEED);
        let store = self.state.receipt_store.as_deref().ok_or("receipt store")?;
        store.append_chio_receipt(&self.receipt(receipt_seed)?)?;
        let inspection = crate::issuance::inspect_local_reputation_with_store(
            &subject.to_hex(),
            store,
            None,
            None,
            None,
            None,
            &chio_kernel::receipt_store::ReceiptTrustSource::fixed(receipt_keys(&[receipt_seed])?),
            &chio_kernel::ReceiptReadContext::admin_service(),
        )?;
        assert_eq!(inspection.scorecard.history_depth.receipt_count, 1);
        assert!(inspection.effective_score > 0.01);
        Ok(subject.to_hex())
    }

    /// Record one capability for the subject and return one allowed receipt
    /// for it, signed as a Receipt by the key of `receipt_seed`.
    fn receipt(&self, receipt_seed: u8) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
        let subject = crate::test_keys::key_id(SUBJECT_SEED);
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: format!("capability-{receipt_seed}"),
                issuer: crate::test_keys::key_id(AUTHORITY_SEED),
                subject,
                scope: ChioScope {
                    grants: vec![ToolGrant {
                        server_id: "filesystem".to_string(),
                        tool_name: "read_file".to_string(),
                        operations: vec![Operation::Read],
                        constraints: Vec::new(),
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: None,
                    }],
                    ..Default::default()
                },
                issued_at: self.now,
                expires_at: self.now + 300,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            &crate::test_keys::capability_signer(AUTHORITY_SEED),
        )?;
        let store = self.state.receipt_store.as_deref().ok_or("receipt store")?;
        store.record_capability_snapshot(&capability, None)?;
        let receipt = ChioReceipt::sign(
            ChioReceiptBody {
                id: format!("receipt-{}", capability.id),
                timestamp: self.now,
                capability_id: capability.id.clone(),
                tool_server: "filesystem".to_string(),
                tool_name: "read_file".to_string(),
                action: ToolCallAction::from_parameters(serde_json::json!({"path":"/safe/file"}))?,
                decision: Some(Decision::Allow),
                receipt_kind: Default::default(),
                boundary_class: Default::default(),
                observation_outcome: None,
                tool_origin: Default::default(),
                redaction_mode: Default::default(),
                actor_chain: Vec::new(),
                content_hash: "ab".repeat(32),
                policy_hash: "cd".repeat(32),
                evidence: Vec::new(),
                metadata: Some(serde_json::json!({
                    "attribution": ReceiptAttributionMetadata {
                        subject_key: subject.to_hex(), issuer_key: capability.issuer.to_hex(),
                        delegation_depth: 0, grant_index: Some(0),
                    }
                })),
                trust_level: Default::default(),
                tenant_id: None,
                signer: crate::test_keys::key_id(receipt_seed),
                subject: None,
            },
            &crate::test_keys::role_signer(receipt_seed, AuthorityRole::Receipt),
        )?;
        Ok(receipt)
    }

    fn evaluate(
        &self,
        subject_key: String,
    ) -> Result<FederationAdmissionEvaluationResponse, CliError> {
        evaluate_federation_policy_request(
            &self.state,
            &FederationAdmissionEvaluationRequest {
                policy_id: POLICY_ID.to_string(),
                subject_key,
                requested_admission_class: GenericTrustAdmissionClass::PublicUntrusted,
                proof_of_work_nonce: None,
            },
            self.now,
        )
    }
}

#[test]
fn federation_reputation_accepts_receipts_signed_by_the_published_receipt_key() -> TestResult {
    let now = now_unix_secs()?;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let fixture = Fixture::admitted(now)?;
    let subject = fixture.history(fixture.admitted)?;
    let response = fixture.evaluate(subject)?;
    assert!(
        response.accepted,
        "published Receipt key history was excluded: {response:?}"
    );
    Ok(())
}

#[test]
fn federation_reputation_never_counts_the_authority_issuer_key_as_a_receipt_key() -> TestResult {
    let now = now_unix_secs()?;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let fixture = Fixture::admitted(now)?;
    // The admitted Capability issuer is no Receipt key: no Receipt trust
    // source can be built from it under the enrolled Receipt pins.
    assert!(receipt_keys(&[AUTHORITY_SEED]).is_err());
    // A receipt the issuer key signs is refused at the receipt store, so it
    // contributes no history to the subject.
    let store = fixture
        .state
        .receipt_store
        .as_deref()
        .ok_or("receipt store")?;
    assert!(store
        .append_chio_receipt(&fixture.receipt(AUTHORITY_SEED)?)
        .is_err());
    let subject = crate::test_keys::key_id(SUBJECT_SEED).to_hex();
    let response = fixture.evaluate(subject)?;
    assert!(
        !response.accepted,
        "an authority issuer key contributed reputation: {response:?}"
    );
    // Only a history signed by the pinned, published Receipt key counts.
    let subject = fixture.history(fixture.admitted)?;
    let response = fixture.evaluate(subject)?;
    assert!(
        response.accepted,
        "pinned Receipt key history was excluded: {response:?}"
    );
    Ok(())
}

#[test]
fn federation_reputation_requires_an_admitted_authority_even_at_zero_threshold() -> TestResult {
    let now = now_unix_secs()?;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let mut fixture = Fixture::admitted(now)?;
    fixture.policy(Some(0.0))?;
    fixture.state.config.authority_db_path = None;
    fixture.state.config.sqlite_authority = None;
    let error = fixture
        .evaluate(crate::test_keys::key_id(UNKNOWN_SUBJECT_SEED).to_hex())
        .test_unwrap_err();
    assert!(
        error
            .to_string()
            .contains("admitted trust-control authority"),
        "unexpected refusal: {error}"
    );
    Ok(())
}

#[test]
fn federation_without_reputation_keeps_authority_optional() -> TestResult {
    let now = now_unix_secs()?;
    let _clock = chio_test_support::clock::scope_unix_secs(now);
    let mut fixture = Fixture::admitted(now)?;
    fixture.policy(None)?;
    fixture.state.config.authority_db_path = None;
    fixture.state.config.sqlite_authority = None;
    assert!(
        fixture
            .evaluate(crate::test_keys::key_id(UNKNOWN_SUBJECT_SEED).to_hex())?
            .accepted
    );
    Ok(())
}
