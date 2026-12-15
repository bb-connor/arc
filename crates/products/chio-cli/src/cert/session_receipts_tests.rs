#![cfg(test)]
use super::*;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_core::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    decision::ToolCallAction,
    kinds::*,
};
use chio_kernel_core::evidence_verify::CheckpointSigner;
use chio_test_support::prelude::*;
use serde_json::json;
use std::sync::Arc;

#[path = "../../tests/support/session_certificate_corruption.rs"]
mod session_certificate_corruption;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    /// The kernel Receipt role seed file the certificate signs with; its
    /// key is the one the fixture receipts are signed and trusted under.
    kernel_roles: crate::KernelRoleSeedFiles,
    output: std::path::PathBuf,
    key: chio_core::Keypair,
    checkpoint_key: chio_core::Keypair,
    store: chio_store_sqlite::SqliteReceiptStore,
}

fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("actual-chio-store.sqlite3");
    let seed = directory.path().join("receipt.seed");
    let output = directory.path().join("certificate.json");
    std::fs::write(
        &seed,
        chio_keyring::seed_file::RoleSeed::encode(
            chio_keyring::seed_file::SeedBinding::Role(AuthorityRole::Receipt),
            &[42; 32],
        )
        .as_slice(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600))?;
    }
    let key = chio_core::Keypair::from_seed(&[42; 32]);
    let checkpoint_key = chio_core::Keypair::from_seed(&[43; 32]);
    let roles = Arc::new(DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, key.public_key()),
        (AuthorityRole::Checkpoint, checkpoint_key.public_key()),
        (AuthorityRole::Capability, capability_issuer().public_key()),
    ])?);
    let trusted = chio_kernel::receipt_store::TrustedKernelKeys::new([key.public_key()], &roles)?;
    let store = chio_store_sqlite::SqliteReceiptStore::open(
        &path,
        chio_store_sqlite::ReceiptStoreTrust::new(
            chio_kernel::receipt_store::ReceiptTrustSource::fixed(trusted),
        )
        .with_checkpoint_signer_keys(roles.clone()),
    )?
    .with_export_signer_keys(roles);
    Ok(Fixture {
        _directory: directory,
        path,
        kernel_roles: crate::KernelRoleSeedFiles {
            receipt_seed_file: Some(seed),
            receipt_key: Some(key.public_key()),
            ..crate::KernelRoleSeedFiles::default()
        },
        output,
        key,
        checkpoint_key,
        store,
    })
}

fn receipt(signer: &chio_core::Keypair, sequence: u64) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: String::new(),
            timestamp: sequence,
            capability_id: "enforced-capability".into(),
            tool_server: "acp-proxy".into(),
            tool_name: "read".into(),
            action: ToolCallAction::from_parameters(json!({"path":"/example","sequence":sequence}))
                .test_unwrap(),
            decision: None,
            receipt_kind: ReceiptKind::TraceObservation,
            boundary_class: BoundaryClass::DetectOnly,
            observation_outcome: Some(ObservationOutcome::Observed),
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: "content".into(),
            policy_hash: "policy".into(),
            evidence: Vec::new(),
            metadata: Some(json!({"acp":{"sessionId":"target_%"}})),
            trust_level: TrustLevel::Verified,
            tenant_id: None,
            signer: signer.public_key().id(),
            subject: None,
        },
        signer,
    )
    .test_unwrap()
}

fn append(f: &Fixture, count: u64) -> Result<(), Box<dyn std::error::Error>> {
    for sequence in 1..=count {
        f.store
            .append_chio_receipt_returning_seq(&receipt(&f.key, sequence))?;
    }
    checkpoint(f, count)?;
    Ok(())
}

/// Sign the next checkpoint with the fixture's Checkpoint key.
fn checkpoint(f: &Fixture, max_batch: u64) -> Result<(), Box<dyn std::error::Error>> {
    let signer = RoleSigner::new(
        AuthorityRole::Checkpoint,
        Arc::new(f.checkpoint_key.clone()),
    );
    f.store
        .create_next_receipt_checkpoint(max_batch, CheckpointSigner::new(&signer)?)?;
    Ok(())
}

/// The Capability issuer the fixture store and `session_keys` pin.
fn capability_issuer() -> chio_core::Keypair {
    chio_core::Keypair::from_seed(&[44; 32])
}

/// Record lineage for the fixture receipts' capability, so a session read
/// resolves their unattributed subject through the pinned issuer.
fn record_lineage(f: &Fixture) -> Result<(), Box<dyn std::error::Error>> {
    use chio_core::capability::{
        scope::ChioScope,
        token::{CapabilityToken, CapabilityTokenBody},
    };
    let issuer = capability_issuer();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "enforced-capability".into(),
            issuer: issuer.public_key().id(),
            subject: chio_core::Keypair::from_seed(&[45; 32]).public_key().id(),
            scope: ChioScope::default(),
            issued_at: 1,
            expires_at: u64::MAX,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
    )?;
    f.store.record_capability_snapshot(&token, None)?;
    Ok(())
}

/// Checkpoint and Capability pins, disjoint from the Receipt key.
fn session_keys() -> CertificateSessionKeys {
    CertificateSessionKeys {
        checkpoints: crate::cert::CheckpointKeys {
            checkpoint: vec![chio_core::Keypair::from_seed(&[43; 32]).public_key()],
        },
        capability: vec![chio_core::Keypair::from_seed(&[44; 32]).public_key()],
    }
}

fn trust(f: &Fixture) -> Result<CertificateTrust, CliError> {
    CertificateTrust::new(&[f.key.public_key()], &session_keys())
}

fn verify_full(f: &Fixture) -> Result<(), CliError> {
    cmd_cert_verify_with_profile(CertificateVerifyOptions {
        certificate_path: &f.output,
        full: true,
        receipt_db: Some(&f.path),
        trust: &trust(f)?,
        json_output: true,
        profile_path: None,
    })
}

fn generate(f: &Fixture) -> Result<ComplianceCertificate, Box<dyn std::error::Error>> {
    cmd_cert_generate_with_profile(CertificateGenerateOptions {
        session_id: "target_%",
        receipt_db: &f.path,
        budget_limit: 0,
        output: Some(&f.output),
        kernel_roles: &f.kernel_roles,
        session_keys: &session_keys(),
        json_output: true,
        profile_path: None,
    })?;
    Ok(serde_json::from_slice(&std::fs::read(&f.output)?)?)
}

#[test]
fn session_receipts_cli_generates_from_authenticated_chio_store() -> TestResult {
    let f = fixture()?;
    append(&f, 1)?;
    let certificate = generate(&f)?;
    assert_eq!(certificate.body.receipt_count, 1);
    assert_eq!(certificate.body.invocation_count, 0);
    assert!(!certificate.body.scope_compliant && !certificate.body.guards_compliant);
    assert!(matches!(
        certificate.body.coverage,
        chio_acp_proxy::ComplianceCoverage::RetainedSnapshotReference {
            snapshot_end_entry_seq: 1,
            ..
        }
    ));
    verify_full(&f)?;
    Ok(())
}

#[test]
fn certificate_collection_certifies_a_session_beyond_the_proof_artifact_limit() -> TestResult {
    let f = fixture()?;
    append(&f, 4_097)?;
    let snapshot = load_session_receipts(&f.path, "target_%", &trust(&f)?, None)?;
    let entries = certificate_entries(&snapshot);
    assert_eq!(entries.len(), 4_097);
    assert_eq!((entries[0].seq, entries[4_096].seq), (1, 4_097));
    let certificate = generate(&f)?;
    assert_eq!(certificate.body.receipt_count, 4_097);
    assert_eq!(certificate.body.invocation_count, 0);
    verify_full(&f)?;
    Ok(())
}

#[test]
fn certificate_collection_isolates_unrelated_oversized_receipt_bodies() -> TestResult {
    let f = fixture()?;
    let mut body = receipt(&f.key, 1).body();
    body.id.clear();
    body.metadata =
        Some(json!({"acp":{"sessionId":"another-session"},"padding":"x".repeat(1024*1024+1)}));
    f.store
        .append_chio_receipt_returning_seq(&ChioReceipt::sign(body, &f.key)?)?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 2))?;
    checkpoint(&f, 2)?;
    let snapshot = load_session_receipts(&f.path, "target_%", &trust(&f)?, None)?;
    assert_eq!(snapshot.receipts().len(), 1);
    assert!(load_session_receipts(&f.path, "another-session", &trust(&f)?, None).is_err());
    Ok(())
}

#[test]
fn certificate_collection_cannot_hide_membership_behind_duplicate_or_conflicting_fields(
) -> TestResult {
    let f = fixture()?;
    append(&f, 1)?;
    session_certificate_corruption::corrupt_temporary_tool_receipt(
        &f.path,
        "UPDATE chio_tool_receipts SET raw_json=?1",
        [r#"{"metadata":{"acp":{"sessionId":"other","sessionId":"target_%"}}}"#],
    )?;
    assert!(load_session_receipts(&f.path, "target_%", &trust(&f)?, None).is_err());
    Ok(())
}

#[test]
fn a_lineage_read_without_a_capability_key_fails_naming_the_flag() -> TestResult {
    let f = fixture()?;
    record_lineage(&f)?;
    append(&f, 1)?;
    assert!(load_session_receipts(&f.path, "target_%", &trust(&f)?, None).is_ok());
    let without_capability = CertificateTrust::new(
        &[f.key.public_key()],
        &CertificateSessionKeys {
            checkpoints: session_keys().checkpoints,
            capability: Vec::new(),
        },
    )?;
    let Err(error) = load_session_receipts(&f.path, "target_%", &without_capability, None) else {
        return Err("a lineage read without a capability key was accepted".into());
    };
    let message = error.report().message;
    assert!(
        message.contains("--trusted-capability-key"),
        "unexpected error: {message}"
    );
    Ok(())
}

#[test]
fn certificate_collection_refuses_unknown_membership_without_trusting_capability_id() -> TestResult
{
    let f = fixture()?;
    append(&f, 1)?;
    session_certificate_corruption::corrupt_temporary_tool_receipt(
        &f.path,
        "UPDATE chio_tool_receipts SET raw_json='{bad', capability_id='acp-session:other'",
        [],
    )?;
    assert!(load_session_receipts(&f.path, "target_%", &trust(&f)?, None).is_err());
    Ok(())
}

#[test]
fn certificate_collection_reports_private_row_context_and_preserves_gaps() -> TestResult {
    let f = fixture()?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 1))?;
    let mut other = receipt(&f.key, 2).body();
    other.id.clear();
    other.metadata = Some(json!({"receipt_context":{"session_id":"other"}}));
    f.store
        .append_chio_receipt_returning_seq(&ChioReceipt::sign(other, &f.key)?)?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 3))?;
    checkpoint(&f, 3)?;
    let snapshot = load_session_receipts(&f.path, "target_%", &trust(&f)?, None)?;
    assert_eq!(
        snapshot
            .receipts()
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        [1, 3]
    );
    let certificate = generate(&f)?;
    assert_eq!(certificate.body.receipt_count, 2);
    verify_full(&f)?;
    Ok(())
}

#[test]
fn session_receipts_cli_preserves_interleaved_archived_and_live_history() -> TestResult {
    let f = fixture()?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 1))?;
    let mut other = receipt(&f.key, 2).body();
    other.id.clear();
    other.metadata = Some(json!({"receipt_context":{"session_id":"other"}}));
    f.store
        .append_chio_receipt_returning_seq(&ChioReceipt::sign(other, &f.key)?)?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 3))?;
    checkpoint(&f, 3)?;
    let archive = f._directory.path().join("archive.sqlite3");
    assert_eq!(
        f.store
            .archive_receipts_before(4, archive.to_str().test_unwrap())?,
        3
    );
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 4))?;
    checkpoint(&f, 1)?;
    let snapshot = load_session_receipts(&f.path, "target_%", &trust(&f)?, None)?;
    assert_eq!(
        snapshot
            .receipts()
            .iter()
            .map(|row| (row.seq, row.entry_seq))
            .collect::<Vec<_>>(),
        [(1, 1), (3, 3), (4, 4)]
    );
    assert_eq!(snapshot.coverage().archived_through_entry_seq, 3);
    assert_eq!(snapshot.coverage().snapshot_end_entry_seq, 4);
    let certificate = generate(&f)?;
    assert_eq!(certificate.body.receipt_count, 3);
    assert_eq!(certificate.body.invocation_count, 0);
    verify_full(&f)?;
    Ok(())
}

#[test]
fn certificate_collection_rejects_uninspectable_rows_before_allocation() -> TestResult {
    let f = fixture()?;
    append(&f, 1)?;
    session_certificate_corruption::corrupt_temporary_tool_receipt(
        &f.path,
        "UPDATE chio_tool_receipts SET raw_json=CAST(zeroblob(16777217) AS TEXT)",
        [],
    )?;
    assert!(load_session_receipts(&f.path, "target_%", &trust(&f)?, None).is_err());
    Ok(())
}

#[test]
fn session_receipts_same_snapshot_reference_cannot_certify_a_truncated_cli_set() -> TestResult {
    let f = fixture()?;
    append(&f, 2)?;
    let snapshot = load_session_receipts(&f.path, "target_%", &trust(&f)?, None)?;
    let entries = certificate_entries(&snapshot);
    let config = profile::load_profile(None, &trust(&f)?, None)?;
    // The portable API authenticates this declared supplied set, not the corpus.
    let truncated = chio_acp_proxy::generate_compliance_certificate_with_coverage(
        "target_%",
        &entries[..1],
        &config,
        &f.key,
        &chio_acp_proxy::AcpClock::default(),
        snapshot_reference(&snapshot),
    )?;
    let portable = verify_compliance_certificate(
        &truncated,
        VerificationMode::FullBundle,
        Some(&entries[..1]),
        &config,
    );
    assert!(portable.passed);
    assert_eq!(
        portable.verification_scope,
        CertificateVerificationScope::CommittedReceiptSet
    );
    std::fs::write(&f.output, serde_json::to_vec_pretty(&truncated)?)?;
    assert!(
        verify_full(&f).is_err(),
        "same coverage masked missing signed session rows"
    );
    Ok(())
}

#[test]
fn session_receipts_changed_current_snapshot_requires_a_fresh_certificate() -> TestResult {
    let f = fixture()?;
    append(&f, 1)?;
    generate(&f)?;
    f.store
        .append_chio_receipt_returning_seq(&receipt(&f.key, 2))?;
    checkpoint(&f, 1)?;
    assert!(verify_full(&f).is_err());
    Ok(())
}

#[test]
fn session_receipts_explicit_profile_checks_real_tool_targets_and_guard_evidence() -> TestResult {
    let f = fixture()?;
    let mut body = receipt(&f.key, 1).body();
    body.id.clear();
    body.decision = Some(chio_core::receipt::decision::Decision::Allow);
    body.receipt_kind = ReceiptKind::MediatedDecision;
    body.boundary_class = BoundaryClass::Prevent;
    body.observation_outcome = None;
    body.trust_level = TrustLevel::Mediated;
    body.evidence = vec![chio_core::receipt::metadata::GuardEvidence {
        guard_name: "required-guard".into(),
        verdict: true,
        details: None,
    }];
    f.store
        .append_chio_receipt_returning_seq(&ChioReceipt::sign(body, &f.key)?)?;
    checkpoint(&f, 1)?;
    let profile_path = f._directory.path().join("profile.json");
    std::fs::write(&profile_path, json!({"budget_limit":1,"required_guards":["required-guard"],"tool_targets":[{"server_id":"acp-proxy","tool_name":"read"}]}).to_string())?;
    cmd_cert_generate_with_profile(CertificateGenerateOptions {
        session_id: "target_%",
        receipt_db: &f.path,
        budget_limit: 0,
        output: Some(&f.output),
        kernel_roles: &f.kernel_roles,
        session_keys: &session_keys(),
        json_output: true,
        profile_path: Some(&profile_path),
    })?;
    let certificate: ComplianceCertificate = serde_json::from_slice(&std::fs::read(&f.output)?)?;
    assert!(
        certificate.body.scope_compliant
            && certificate.body.guards_compliant
            && certificate.body.budget_compliant
    );
    cmd_cert_verify_with_profile(CertificateVerifyOptions {
        certificate_path: &f.output,
        full: true,
        receipt_db: Some(&f.path),
        trust: &trust(&f)?,
        json_output: true,
        profile_path: Some(&profile_path),
    })?;
    std::fs::write(&profile_path, json!({"budget_limit":1,"required_guards":["required-guard"],"tool_targets":[{"server_id":"different-server","tool_name":"read"}]}).to_string())?;
    assert!(cmd_cert_verify_with_profile(CertificateVerifyOptions {
        certificate_path: &f.output,
        full: true,
        receipt_db: Some(&f.path),
        trust: &trust(&f)?,
        json_output: true,
        profile_path: Some(&profile_path)
    })
    .is_err());
    Ok(())
}
