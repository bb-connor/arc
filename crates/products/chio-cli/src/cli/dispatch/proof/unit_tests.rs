use super::*;

pub(super) static PROOF_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) struct TestEnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl TestEnvGuard {
    pub(super) fn set(values: &[(&'static str, &std::ffi::OsStr)]) -> Self {
        let mut previous = Vec::with_capacity(values.len());
        for (name, value) in values {
            previous.push((*name, std::env::var_os(name)));
            std::env::set_var(name, value);
        }
        Self(previous)
    }

    fn remove(names: &[&'static str]) -> Self {
        let mut previous = Vec::with_capacity(names.len());
        for name in names {
            previous.push((*name, std::env::var_os(name)));
            std::env::remove_var(name);
        }
        Self(previous)
    }
}

impl Drop for TestEnvGuard {
    fn drop(&mut self) {
        for (name, previous) in self.0.drain(..).rev() {
            match previous {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

fn proof_test_rejection<T>(result: Result<T, CliError>) -> CliError {
    match result {
        Ok(_) => panic!("expected a proof verify rejection"),
        Err(error) => error,
    }
}

fn assert_proof_rejection(error: CliError, spec: &chio_errors::ErrorCodeSpec, exit_code: i32) {
    assert_eq!(error.report().code, spec.urn, "{error}");
    assert_eq!(proof_verify_exit_code(&error), exit_code, "{error}");
}

#[test]
fn a_policy_requiring_a_retired_claim_family_is_refused() -> Result<(), CliError> {
    for (claim, family) in [
        ("claim.risk.comptroller_report_bound", "risk"),
        ("claim.trust_market.listing_bound", "trust-market"),
        ("claim.market.not_routed", "trust-market"),
        ("claim.commerce.order_bound", "commerce-order"),
        ("claim.enterprise.export_bound", "enterprise-export"),
        ("claim.agent_web.envelope_bound", "agent-web"),
        ("claim.runtime.profile_bound", "runtime-security"),
    ] {
        let policy = serde_json::to_vec(&serde_json::json!({ "required_claims": [claim] }))?;
        let requirements = verifier_policy_claim_requirements(&policy)?;
        let retired = requirements
            .retired_family()
            .ok_or_else(|| CliError::Other(format!("{claim} was not refused")))?;
        assert_eq!(
            retired.message,
            format!("proof verify: {family} claims are no longer verifiable"),
            "{claim}"
        );
        assert_eq!(
            retired.code.urn,
            format!("urn:chio:error:transaction:{family}-claims-removed"),
            "{claim}"
        );
    }
    let policy = serde_json::to_vec(&serde_json::json!({
        "required_claims": ["claim.transaction.passport_root_verified"]
    }))?;
    assert_eq!(
        verifier_policy_claim_requirements(&policy)?.retired_family(),
        None
    );
    Ok(())
}

#[test]
fn graph_artifact_rejections_ignore_bundle_supplied_text() {
    use chio_errors::_generated::error_codes::{
        TRANSACTION_ARTIFACT_HASH_MISMATCH, TRANSACTION_ARTIFACT_SCHEMA_INVALID,
        TRANSACTION_CLAIM_REJECTED, TRANSACTION_GRAPH_NOT_CLOSED,
    };
    let steering = "required proof claim not verified digest mismatch must pin trusted";
    let dir = proof_test_ok(tempfile::tempdir(), "tempdir");
    proof_test_ok(std::fs::write(dir.path().join("a.json"), b"{}"), "artifact");
    let node = |path: &str, schema: Option<&str>, sha256: Option<&str>| GraphArtifactNode {
        id: None,
        path: path.into(),
        role: "claim-set".into(),
        schema: schema.map(Into::into),
        sha256: sha256.map(Into::into),
    };
    assert_proof_rejection(
        proof_test_rejection(graph_node_schema(&node(steering, None, None), "claim set")),
        &TRANSACTION_ARTIFACT_SCHEMA_INVALID,
        30,
    );
    assert_proof_rejection(
        proof_test_rejection(graph_node_sha256(&node(steering, None, None), "claim set")),
        &TRANSACTION_ARTIFACT_SCHEMA_INVALID,
        30,
    );
    assert_proof_rejection(
        proof_test_rejection(select_required_graph_node(&[], steering, "claim set")),
        &TRANSACTION_CLAIM_REJECTED,
        10,
    );
    assert_proof_rejection(
        proof_test_rejection(select_required_graph_node_by_path(
            &[],
            steering,
            "claim set",
        )),
        &TRANSACTION_GRAPH_NOT_CLOSED,
        20,
    );
    let twice = [node(steering, None, None), node(steering, None, None)];
    assert_proof_rejection(
        proof_test_rejection(select_required_graph_node_by_path(
            &twice,
            steering,
            "claim set",
        )),
        &TRANSACTION_ARTIFACT_SCHEMA_INVALID,
        30,
    );
    assert_proof_rejection(
        proof_test_rejection(load_graph_bytes_artifact(
            dir.path(),
            &node("a.json", Some(steering), Some("00")),
            "chio.transaction.claim-set.v1",
            "claim set",
        )),
        &TRANSACTION_ARTIFACT_SCHEMA_INVALID,
        30,
    );
    assert_proof_rejection(
        proof_test_rejection(load_graph_bytes_artifact(
            dir.path(),
            &node(
                "a.json",
                Some("chio.transaction.claim-set.v1"),
                Some(steering),
            ),
            "chio.transaction.claim-set.v1",
            "claim set",
        )),
        &TRANSACTION_ARTIFACT_HASH_MISMATCH,
        20,
    );
}

#[test]
fn an_error_without_a_transaction_code_exits_generic_whatever_its_message() {
    let steering = "proof verify: required proof claim not verified: x digest mismatch \
                    json error must pin trusted unsupported proof feature";
    assert_eq!(
        proof_verify_exit_code(&CliError::cli_other_error(steering)),
        1
    );
    assert_eq!(proof_verify_exit_code(&CliError::cli_io_error(steering)), 1);
    assert_eq!(
        proof_verify_exit_code(&CliError::Other(steering.to_string())),
        1
    );
}

fn proof_test_ok<T, E: std::fmt::Display>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{context}: {error}"),
    }
}

/// Seeds of the committed cognition-market golden signers.
const PASSPORT_SIGNER_SEED: u8 = 7;
const PROFILE_GOVERNANCE_SEED: u8 = 8;
const FINDING_ISSUER_SEED: u8 = 9;
const VERIFIER_SEED: u8 = 9;
const PURCHASE_AUTHORITY_SEED: u8 = 11;
const STATUS_OPERATOR_SEED: u8 = 42;
const STATUS_AUTHORITY_SEED: u8 = 102;

fn fixture_key(seed: u8) -> chio_core_types::Keypair {
    chio_core_types::Keypair::from_seed(&[seed; 32])
}

/// Fixture key `seed` as the role signer the schema table gives `schema`.
fn test_schema_signer(schema: &str, seed: u8) -> chio_core_types::crypto::RoleSigner {
    let Some(role) = chio_core_types::crypto::registered_wrapper_schema_role(schema) else {
        panic!("{schema} has no registered signing role");
    };
    chio_core_types::crypto::RoleSigner::new(role, std::sync::Arc::new(fixture_key(seed)))
}

/// Writes the Finding signer enrollment file: each schema id to the pk1 keys
/// of the given seeds.
fn finding_role_keys_fixture(
    directory: &std::path::Path,
    entries: &[(&str, &[u8])],
) -> std::path::PathBuf {
    let schema_keys: serde_json::Map<String, serde_json::Value> = entries
        .iter()
        .map(|(schema, seeds)| {
            let keys = seeds
                .iter()
                .map(|seed| serde_json::Value::String(fixture_key(*seed).public_key().to_text()))
                .collect();
            ((*schema).to_owned(), serde_json::Value::Array(keys))
        })
        .collect();
    let path = directory.join("finding-role-keys.json");
    proof_test_ok(
        std::fs::write(
            &path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&serde_json::json!({
                    "schemaKeys": schema_keys
                })),
                "serialize finding role keys fixture",
            ),
        ),
        "write finding role keys fixture",
    );
    path
}

fn verifier_profile_fixture() -> (
    std::path::PathBuf,
    chio_finding::SignedFindingChallengeVerifierProfile,
    String,
) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(
            "fixtures/proof-room/finding/cognition-market-qualified-profile/deployment/verifier-profile.json",
        );
    let bytes = proof_test_ok(std::fs::read(&path), "read verifier profile fixture");
    let profile = proof_test_ok(
        serde_json::from_slice(&bytes),
        "parse verifier profile fixture",
    );
    let profile: chio_finding::SignedFindingChallengeVerifierProfile = profile;
    let profile_ref = proof_test_ok(profile.body_ref(), "verifier profile body ref").to_hex();
    (path, profile, profile_ref)
}

fn verifier_authority_status_fixture(
    directory: &std::path::Path,
    profile: &chio_finding::SignedFindingChallengeVerifierProfile,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let status_authority = test_schema_signer(
        chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
        STATUS_AUTHORITY_SEED,
    );
    let governance_policy = chio_finding::FindingAuthorityKeyPolicy {
        authority_id: "qualified-profile-governance".to_owned(),
        key: profile.body.governance_authority.clone(),
        key_epoch: 1,
        valid_from: 1_784_879_940,
        valid_until: 1_784_880_600,
        rotation_policy_ref: "rotation/qualified-profile-governance-v1".to_owned(),
        revocation_status_ref: "revocations/qualified-profile-governance-v1".to_owned(),
    };
    let governance_policy_path = directory.join("profile-governance-authority-policy.json");
    proof_test_ok(
        std::fs::write(
            &governance_policy_path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&governance_policy),
                "serialize profile governance policy fixture",
            ),
        ),
        "write profile governance policy fixture",
    );
    let governance_status = proof_test_ok(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(
            chio_finding::FindingAuthorityStatus {
                schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: governance_policy.revocation_status_ref.clone(),
                authority_id: governance_policy.authority_id.clone(),
                key: governance_policy.key.clone(),
                key_epoch: governance_policy.key_epoch,
                revoked_from: None,
                observed_at: 1_784_880_030,
            },
            &status_authority,
        ),
        "sign profile governance authority status fixture",
    );
    let governance_status_path = directory.join("profile-governance-authority-status.json");
    proof_test_ok(
        std::fs::write(
            &governance_status_path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&governance_status),
                "serialize profile governance authority status fixture",
            ),
        ),
        "write profile governance authority status fixture",
    );
    let signer = &profile.body.verifier_report_signer;
    let status = proof_test_ok(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(
            chio_finding::FindingAuthorityStatus {
                schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: signer.revocation_status_ref.clone(),
                authority_id: signer.authority_id.clone(),
                key: signer.key.clone(),
                key_epoch: signer.key_epoch,
                revoked_from: None,
                observed_at: 1_784_880_030,
            },
            &status_authority,
        ),
        "sign verifier authority status fixture",
    );
    let path = directory.join("verifier-authority-status.json");
    proof_test_ok(
        std::fs::write(
            &path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&status),
                "serialize verifier authority status fixture",
            ),
        ),
        "write verifier authority status fixture",
    );
    let purchase_policy = &profile.body.purchase_authority;
    let purchase_status = proof_test_ok(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(
            chio_finding::FindingAuthorityStatus {
                schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: purchase_policy.revocation_status_ref.clone(),
                authority_id: purchase_policy.authority_id.clone(),
                key: purchase_policy.key.clone(),
                key_epoch: purchase_policy.key_epoch,
                revoked_from: None,
                observed_at: 1_784_880_030,
            },
            &status_authority,
        ),
        "sign purchase authority status fixture",
    );
    let purchase_status_path = directory.join("purchase-authority-status.json");
    proof_test_ok(
        std::fs::write(
            &purchase_status_path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&purchase_status),
                "serialize purchase authority status fixture",
            ),
        ),
        "write purchase authority status fixture",
    );
    let policy = chio_finding::FindingAuthorityKeyPolicy {
        authority_id: "qualified-verifier-status-authority".to_owned(),
        key: fixture_key(STATUS_AUTHORITY_SEED).public_key().id(),
        key_epoch: 1,
        valid_from: 1_784_879_940,
        valid_until: 1_784_880_600,
        rotation_policy_ref: "rotation/qualified-verifier-status-authority-v1".to_owned(),
        revocation_status_ref: "revocations/qualified-verifier-status-authority-v1".to_owned(),
    };
    let policy_path = directory.join("verifier-status-authority-policy.json");
    proof_test_ok(
        std::fs::write(
            &policy_path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&policy),
                "serialize verifier status authority policy fixture",
            ),
        ),
        "write verifier status authority policy fixture",
    );
    (
        governance_policy_path,
        governance_status_path,
        path,
        purchase_status_path,
        policy_path,
    )
}

fn status_operator_authority_status_fixture(
    directory: &std::path::Path,
    authorization: &chio_finding::FindingStatusOperatorAuthorization,
) -> std::path::PathBuf {
    let status_authority = test_schema_signer(
        chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
        STATUS_AUTHORITY_SEED,
    );
    let operator = &authorization.operator;
    let status = proof_test_ok(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(
            chio_finding::FindingAuthorityStatus {
                schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: operator.revocation_status_ref.clone(),
                authority_id: operator.authority_id.clone(),
                key: operator.key.clone(),
                key_epoch: operator.key_epoch,
                revoked_from: None,
                observed_at: 1_784_880_030,
            },
            &status_authority,
        ),
        "sign status operator authority status fixture",
    );
    let path = directory.join("status-operator-authority-status.json");
    proof_test_ok(
        std::fs::write(
            &path,
            proof_test_ok(
                chio_core_types::canonical_json_bytes(&status),
                "serialize status operator authority status fixture",
            ),
        ),
        "write status operator authority status fixture",
    );
    path
}

#[test]
fn only_verified_finding_claim_set_rows_force_cognition_market_routing() {
    let transaction_claim_set = serde_json::to_vec(&serde_json::json!({
        "claims": [{
            "claim_id": "claim.transaction.passport_root_verified",
            "status": "verified"
        }]
    }))
    .unwrap_or_default();
    assert!(!proof_test_ok(
        claim_set_bytes_advertise_verified_prefix(&transaction_claim_set, CLAIM_PREFIX_FINDING),
        "inspect transaction-only ClaimSet",
    ));

    let finding_claim_set = serde_json::to_vec(&serde_json::json!({
        "claims": [{
            "claim_id": "claim.finding.delivery_digest_bound",
            "status": "verified"
        }]
    }))
    .unwrap_or_default();
    assert!(proof_test_ok(
        claim_set_bytes_advertise_verified_prefix(&finding_claim_set, CLAIM_PREFIX_FINDING),
        "inspect ClaimSet with an advertised finding claim",
    ));
    assert!(proof_test_ok(
        claim_set_bytes_advertise_verified_claim(
            &finding_claim_set,
            "claim.finding.delivery_digest_bound",
        ),
        "inspect exact advertised Finding claim",
    ));
    assert!(!proof_test_ok(
        claim_set_bytes_advertise_verified_claim(&finding_claim_set, "claim.finding.status_fresh",),
        "distinguish an unselected status claim",
    ));

    for status in ["omitted", "unsupported", "failed"] {
        let non_verified_finding_claim_set = serde_json::to_vec(&serde_json::json!({
            "claims": [{
                "claim_id": "claim.finding.delivery_digest_bound",
                "status": status
            }]
        }))
        .unwrap_or_default();
        assert!(!proof_test_ok(
            claim_set_bytes_advertise_verified_prefix(
                &non_verified_finding_claim_set,
                CLAIM_PREFIX_FINDING,
            ),
            "inspect ClaimSet with a non-verified finding claim",
        ));
    }
}

#[test]
fn cognition_market_trust_skips_status_configuration_for_non_status_claims() {
    let _env_lock = match PROOF_ENV_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let tempdir = proof_test_ok(tempfile::tempdir(), "create verifier-status directory");
    let (profile_path, profile, profile_ref) = verifier_profile_fixture();
    let role_keys_path = finding_role_keys_fixture(
        tempdir.path(),
        &[
            (chio_finding::FINDING_SCHEMA_V1, &[FINDING_ISSUER_SEED]),
            (
                chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
                &[STATUS_AUTHORITY_SEED],
            ),
        ],
    );
    let (
        governance_policy_path,
        governance_status_path,
        verifier_status_path,
        _purchase_status_path,
        verifier_status_authority_policy_path,
    ) = verifier_authority_status_fixture(tempdir.path(), &profile);
    let governance_key = fixture_key(PROFILE_GOVERNANCE_SEED).public_key().to_text();
    let verifier_key = fixture_key(VERIFIER_SEED).public_key().to_text();
    let purchase_key = fixture_key(PURCHASE_AUTHORITY_SEED).public_key().to_text();
    let _env = TestEnvGuard::set(&[
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&governance_key),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH",
            governance_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH",
            governance_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_KEY",
            std::ffi::OsStr::new(&verifier_key),
        ),
        (
            "CHIO_FINDING_PURCHASE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&purchase_key),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_PATH",
            verifier_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH",
            verifier_status_authority_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT",
            std::ffi::OsStr::new("1784880030"),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS",
            std::ffi::OsStr::new("60"),
        ),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_REF",
            std::ffi::OsStr::new(&profile_ref),
        ),
        ("CHIO_FINDING_ROLE_KEYS_PATH", role_keys_path.as_os_str()),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_PATH",
            profile_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_TRUST_ROOT_SNAPSHOT_SHA256",
            std::ffi::OsStr::new(
                "4545454545454545454545454545454545454545454545454545454545454545",
            ),
        ),
        (
            "CHIO_FINDING_RESOLVER_POLICY_SHA256",
            std::ffi::OsStr::new(
                "5656565656565656565656565656565656565656565656565656565656565656",
            ),
        ),
        (
            "CHIO_FINDING_TRUSTED_TIME_INPUT_SHA256",
            std::ffi::OsStr::new(
                "6767676767676767676767676767676767676767676767676767676767676767",
            ),
        ),
    ]);
    let passport_key = chio_core_types::Keypair::from_seed(&[85_u8; 32]).public_key();

    let trust = proof_test_ok(
        cognition_market_proof_trust_from_env(&[passport_key], &[], false, false),
        "build non-status Finding trust",
    );
    assert!(trust.status.is_none());
    assert!(trust.purchase_authority_status.is_none());
    assert_eq!(
        trust.trusted_verifier_profile.body.required_facets,
        profile.body.required_facets
    );

    {
        let mismatched_purchase_key = chio_core_types::Keypair::from_seed(&[14_u8; 32])
            .public_key()
            .to_text();
        let _mismatched_purchase = TestEnvGuard::set(&[(
            "CHIO_FINDING_PURCHASE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&mismatched_purchase_key),
        )]);
        let error = match cognition_market_proof_trust_from_env(&[], &[], false, false) {
            Ok(_) => panic!("purchase authority outside the verifier profile was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains(
                "purchase authority key does not match CHIO_FINDING_PURCHASE_AUTHORITY_KEY"
            ),
            "unexpected error: {error}"
        );
    }

    let unauthorized_governance = chio_core_types::Keypair::from_seed(&[99_u8; 32])
        .public_key()
        .to_text();
    let _unauthorized_env = TestEnvGuard::set(&[(
        "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY",
        std::ffi::OsStr::new(&unauthorized_governance),
    )]);
    let error = match cognition_market_proof_trust_from_env(&[], &[], false, false) {
        Ok(_) => panic!("self-pinned profile governance authority was accepted"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY"),
        "unexpected error: {error}"
    );
}

#[test]
fn cognition_market_trust_loads_status_for_profile_liveness_floor() {
    let _env_lock = match PROOF_ENV_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let tempdir = proof_test_ok(tempfile::tempdir(), "create status-profile directory");
    let (_, profile, _) = verifier_profile_fixture();
    let governance = fixture_key(101);
    let mut body = profile.body;
    body.governance_authority = governance.public_key().id();
    body.required_facets = vec![chio_finding::FindingFacetKind::StatusLiveness];
    body.profile_id = proof_test_ok(
        chio_finding::compute_profile_id(&body),
        "compute profile id",
    );
    let signed = proof_test_ok(
        chio_core_types::receipt::lineage::SignedExportEnvelope::sign(
            body,
            &test_schema_signer(
                chio_finding::FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1,
                101,
            ),
        ),
        "sign status-profile fixture",
    );
    let profile_bytes = proof_test_ok(
        chio_core_types::canonical_json_bytes(&signed),
        "serialize status-profile fixture",
    );
    let profile_path = tempdir.path().join("verifier-profile.json");
    proof_test_ok(
        std::fs::write(&profile_path, &profile_bytes),
        "write status-profile fixture",
    );
    let governance_key = governance.public_key().to_text();
    let verifier_key = fixture_key(VERIFIER_SEED).public_key().to_text();
    let purchase_key = fixture_key(PURCHASE_AUTHORITY_SEED).public_key().to_text();
    let profile_ref = proof_test_ok(signed.body_ref(), "status-profile body ref").to_hex();
    let role_keys_path = finding_role_keys_fixture(
        tempdir.path(),
        &[
            (chio_finding::FINDING_SCHEMA_V1, &[FINDING_ISSUER_SEED]),
            (
                chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
                &[STATUS_AUTHORITY_SEED],
            ),
        ],
    );
    let (
        governance_policy_path,
        governance_status_path,
        verifier_status_path,
        _purchase_status_path,
        verifier_status_authority_policy_path,
    ) = verifier_authority_status_fixture(tempdir.path(), &signed);
    let _env = TestEnvGuard::set(&[
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&governance_key),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH",
            governance_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH",
            governance_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_KEY",
            std::ffi::OsStr::new(&verifier_key),
        ),
        (
            "CHIO_FINDING_PURCHASE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&purchase_key),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_PATH",
            verifier_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH",
            verifier_status_authority_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT",
            std::ffi::OsStr::new("1784880030"),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS",
            std::ffi::OsStr::new("60"),
        ),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_REF",
            std::ffi::OsStr::new(&profile_ref),
        ),
        ("CHIO_FINDING_ROLE_KEYS_PATH", role_keys_path.as_os_str()),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_PATH",
            profile_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_TRUST_ROOT_SNAPSHOT_SHA256",
            std::ffi::OsStr::new(
                "4545454545454545454545454545454545454545454545454545454545454545",
            ),
        ),
        (
            "CHIO_FINDING_RESOLVER_POLICY_SHA256",
            std::ffi::OsStr::new(
                "5656565656565656565656565656565656565656565656565656565656565656",
            ),
        ),
        (
            "CHIO_FINDING_TRUSTED_TIME_INPUT_SHA256",
            std::ffi::OsStr::new(
                "6767676767676767676767676767676767676767676767676767676767676767",
            ),
        ),
    ]);
    let _missing_status_env = TestEnvGuard::remove(&[
        "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH",
        "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256",
        "CHIO_FINDING_STATUS_OPERATOR_AUTHORITY_STATUS_PATH",
        "CHIO_FINDING_STATUS_AUTHORITY_DATABASE_PATH",
        "CHIO_FINDING_STATUS_AUTHORITY_LOCK_ROOT",
        "CHIO_FINDING_STATUS_NOW_UNIX_SECONDS",
        "CHIO_FINDING_STATUS_MAX_AGE_SECONDS",
    ]);

    let error = match cognition_market_proof_trust_from_env(&[], &[], false, false) {
        Ok(_) => panic!("profile-required status trust was not loaded"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH"),
        "unexpected error: {error}"
    );
}

#[test]
fn proof_verify_routes_finding_claims_through_the_cognition_verifier() {
    let _env_lock = match PROOF_ENV_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let tempdir = proof_test_ok(tempfile::tempdir(), "create tempdir");
    let (profile_path, profile, profile_ref) = verifier_profile_fixture();
    let role_keys_path = finding_role_keys_fixture(
        tempdir.path(),
        &[
            (chio_finding::FINDING_SCHEMA_V1, &[FINDING_ISSUER_SEED]),
            (
                chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
                &[STATUS_AUTHORITY_SEED],
            ),
            (
                chio_finding::FINDING_STATUS_EPOCH_SCHEMA_V1,
                &[STATUS_OPERATOR_SEED],
            ),
        ],
    );
    let (
        governance_policy_path,
        governance_status_path,
        verifier_status_path,
        purchase_status_path,
        verifier_status_authority_policy_path,
    ) = verifier_authority_status_fixture(tempdir.path(), &profile);
    let governance_key = fixture_key(PROFILE_GOVERNANCE_SEED).public_key().to_text();
    let verifier_authority_hex = fixture_key(VERIFIER_SEED).public_key().to_text();
    let purchase_authority_hex = fixture_key(PURCHASE_AUTHORITY_SEED).public_key().to_text();
    let passport_root_key = fixture_key(PASSPORT_SIGNER_SEED).public_key().to_text();
    let status_proof_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(
            "fixtures/proof-room/finding/cognition-market-qualified-profile/attachments/status-proof-input.json",
        );
    let status_proof_bytes = proof_test_ok(
        std::fs::read(&status_proof_path),
        "read status proof fixture",
    );
    let status_proof = proof_test_ok(
        chio_finding::parse_status_proof_input(&status_proof_bytes),
        "parse status proof fixture",
    );
    let signed_epoch_b64 = match &status_proof {
        chio_finding::FindingStatusProofInput::NonInclusion(proof) => {
            &proof.signed_status_epoch_b64
        }
        chio_finding::FindingStatusProofInput::Inclusion(_) => {
            panic!("qualified status proof fixture must be non-inclusion")
        }
    };
    let signed_epoch = proof_test_ok(
        chio_finding::decode_signed_status_epoch_b64(signed_epoch_b64),
        "decode signed status epoch fixture",
    );
    let authorization = chio_finding::FindingStatusOperatorAuthorization {
        role: chio_finding::FindingStatusOperatorRole::FindingStatusOperator,
        feed_id: "finding-status/test".to_owned(),
        operator: chio_finding::FindingAuthorityKeyPolicy {
            authority_id: "qualified-status-operator".to_owned(),
            key: signed_epoch.body.operator_key.clone(),
            key_epoch: 1,
            valid_from: 1_784_879_940,
            valid_until: 1_784_880_600,
            rotation_policy_ref: "rotation/qualified-status-v1".to_owned(),
            revocation_status_ref: "revocations/qualified-status-v1".to_owned(),
        },
        revoked_from: None,
    };
    let authorization_path = tempdir.path().join("status-operator-authorization.json");
    let authorization_bytes = proof_test_ok(
        chio_core_types::canonical_json_bytes(&authorization),
        "serialize status authorization",
    );
    proof_test_ok(
        std::fs::write(&authorization_path, &authorization_bytes),
        "write status authorization",
    );
    let operator_authority_status_path =
        status_operator_authority_status_fixture(tempdir.path(), &authorization);
    let authority_database = tempdir.path().join("status-authority.db");
    let authority_lock_root = tempdir.path().join("status-authority-locks");
    proof_test_ok(
        std::fs::create_dir(&authority_lock_root),
        "create status authority lock root",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        proof_test_ok(
            std::fs::set_permissions(tempdir.path(), std::fs::Permissions::from_mode(0o700)),
            "secure status authority parent",
        );
        proof_test_ok(
            std::fs::set_permissions(&authority_lock_root, std::fs::Permissions::from_mode(0o700)),
            "secure status authority lock root",
        );
    }
    proof_test_ok(
        chio_store_sqlite::SqliteAuthorityStore::provision(
            &authority_database,
            &authority_lock_root,
        ),
        "provision status authority store",
    );
    let signed_epoch_bytes = proof_test_ok(
        chio_core_types::canonical_json_bytes(&signed_epoch),
        "serialize signed status epoch fixture",
    );
    let operator_key = signed_epoch.body.operator_key.to_hex();
    let authorization_sha256 = chio_core_types::crypto::sha256_hex(&authorization_bytes);
    {
        let authority = proof_test_ok(
            chio_store_sqlite::SqliteAuthorityStore::open_serving(
                &authority_database,
                &authority_lock_root,
            ),
            "open status authority store",
        );
        proof_test_ok(
            authority.finding_status_store().observe_verified_epoch(
                &chio_store_sqlite::VerifiedFindingStatusEpochInput {
                    feed_id: &signed_epoch.body.feed_id,
                    operator_id: &signed_epoch.body.operator_id,
                    key_domain_nonce: signed_epoch.body.key_domain_nonce,
                    map_epoch: signed_epoch.body.map_epoch,
                    epoch_id: &signed_epoch.body.status_epoch_id,
                    root_hash: &signed_epoch.body.root_hash,
                    signed_epoch_bytes: &signed_epoch_bytes,
                    operator_key: &operator_key,
                    operator_key_epoch: signed_epoch.body.operator_key_epoch,
                    operator_authorization_sha256: &authorization_sha256,
                    generated_at: signed_epoch.body.generated_at,
                    valid_until: signed_epoch.body.valid_until,
                    recorded_at: 1_784_880_030,
                },
            ),
            "seed authenticated status floor",
        );
    }
    let _env = TestEnvGuard::set(&[
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&governance_key),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH",
            governance_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH",
            governance_status_path.as_os_str(),
        ),
        (
            "CHIO_TRANSACTION_TRUSTED_ROOT_KEYS",
            std::ffi::OsStr::new(&passport_root_key),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_KEY",
            std::ffi::OsStr::new(&verifier_authority_hex),
        ),
        (
            "CHIO_FINDING_PURCHASE_AUTHORITY_KEY",
            std::ffi::OsStr::new(&purchase_authority_hex),
        ),
        (
            "CHIO_FINDING_PURCHASE_AUTHORITY_STATUS_PATH",
            purchase_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_PATH",
            verifier_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH",
            verifier_status_authority_policy_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT",
            std::ffi::OsStr::new("1784880030"),
        ),
        (
            "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS",
            std::ffi::OsStr::new("60"),
        ),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_REF",
            std::ffi::OsStr::new(&profile_ref),
        ),
        ("CHIO_FINDING_ROLE_KEYS_PATH", role_keys_path.as_os_str()),
        (
            "CHIO_FINDING_VERIFIER_PROFILE_PATH",
            profile_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_TRUST_ROOT_SNAPSHOT_SHA256",
            std::ffi::OsStr::new(
                "4545454545454545454545454545454545454545454545454545454545454545",
            ),
        ),
        (
            "CHIO_FINDING_RESOLVER_POLICY_SHA256",
            std::ffi::OsStr::new(
                "5656565656565656565656565656565656565656565656565656565656565656",
            ),
        ),
        (
            "CHIO_FINDING_TRUSTED_TIME_INPUT_SHA256",
            std::ffi::OsStr::new(
                "6767676767676767676767676767676767676767676767676767676767676767",
            ),
        ),
        (
            "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH",
            authorization_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256",
            std::ffi::OsStr::new(&authorization_sha256),
        ),
        (
            "CHIO_FINDING_STATUS_OPERATOR_AUTHORITY_STATUS_PATH",
            operator_authority_status_path.as_os_str(),
        ),
        (
            "CHIO_FINDING_STATUS_AUTHORITY_DATABASE_PATH",
            authority_database.as_os_str(),
        ),
        (
            "CHIO_FINDING_STATUS_AUTHORITY_LOCK_ROOT",
            authority_lock_root.as_os_str(),
        ),
        (
            "CHIO_FINDING_STATUS_NOW_UNIX_SECONDS",
            std::ffi::OsStr::new("1784880030"),
        ),
        (
            "CHIO_FINDING_STATUS_MAX_AGE_SECONDS",
            std::ffi::OsStr::new("60"),
        ),
    ]);
    let passport_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("fixtures/proof-room/finding/cognition-market-qualified-profile")
        .join("transaction-passport.json");
    let report = proof_test_ok(
        verify_transaction_passport_file(&passport_path),
        "verify cognition-market proof bundle through the CLI route",
    );
    assert_eq!(
        report.get("accepted").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let verified_claims = report
        .get("verified_claims")
        .and_then(serde_json::Value::as_array)
        .map(|claims| {
            claims
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    for claim in chio_control_plane::transaction_passport::COGNITION_MARKET_CLAIMS {
        assert!(verified_claims.contains(claim), "missing claim {claim}");
    }
    {
        let mismatched_digest = "cd".repeat(32);
        let _mismatched_authorization = TestEnvGuard::set(&[(
            "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256",
            std::ffi::OsStr::new(&mismatched_digest),
        )]);
        let error = match verify_transaction_passport_file(&passport_path) {
            Ok(_) => panic!("an unrelated authorization digest must be rejected"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("does not match the configured status operator authorization"),
            "unexpected authorization-digest error: {error}"
        );
    }
    std::env::set_var("CHIO_FINDING_STATUS_NOW_UNIX_SECONDS", "1784880029");
    let error = match verify_transaction_passport_file(&passport_path) {
        Ok(_) => panic!("mismatched current status clocks must be rejected"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains(
            "CHIO_FINDING_STATUS_NOW_UNIX_SECONDS must equal CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT"
        ),
        "unexpected status-clock error: {error}"
    );
}

#[test]
fn merge_family_reports_rejects_ok_but_unverified_family_report() {
    let passport = chio_control_plane::transaction_passport::TransactionPassport {
        schema: "chio.transaction.passport.v1".to_string(),
        id: "passport-test".to_string(),
        issued_at: "2026-01-01T00:00:00Z".to_string(),
        not_before: None,
        expires_at: None,
        issuer: "did:example:issuer".to_string(),
        evidence_graph_sha256: "evidence-graph-sha256".to_string(),
        evidence_graph_path: "evidence-graph.json".to_string(),
        claim_set_sha256: "claim-set-sha256".to_string(),
        claim_set_path: "claim-set.json".to_string(),
        verifier_policy_sha256: "verifier-policy-sha256".to_string(),
        verifier_policy_path: "verifier-policy.json".to_string(),
        omission_policy: Vec::new(),
        signature: proof_test_ok(
            chio_core_types::crypto::Signature::from_bytes(&[0_u8; chio_core_types::SIGNATURE_LEN]),
            "placeholder passport signature",
        ),
    };
    let rejected_family_report = serde_json::json!({
        "schema": "chio.transaction.verifier-report.v1",
        "id": "verifier-report-rejected-family",
        "verdict": "failed",
        "accepted": false,
        "state": "failed",
        "verified_claims": []
    });

    let merged = merge_family_verifier_reports(
        &passport,
        "transaction-passport.json".to_string(),
        vec![rejected_family_report],
        "complete",
    );

    assert_ne!(
        merged.get("verdict").and_then(serde_json::Value::as_str),
        Some("verified"),
        "merge must not report verified when a family report is not verified"
    );
    assert_eq!(
        merged.get("accepted").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_ne!(
        merged.get("state").and_then(serde_json::Value::as_str),
        Some("verified")
    );
}
