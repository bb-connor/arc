//! Signed status-epoch and portable sparse-proof qualification tests.

mod support;
use std::error::Error;
use std::path::PathBuf;

use crate::support::Subject;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_finding::{
    build_status_inclusion_proof_input, build_status_non_inclusion_proof_input,
    compute_status_epoch_id, parse_signed_status_epoch, parse_status_proof_input,
    verify_signed_status_epoch, verify_status_proof_input, FindingAuthorityKeyPolicy, FindingError,
    FindingStatusEpoch, FindingStatusFreshnessPolicy, FindingStatusOperatorAuthorization,
    FindingStatusOperatorRole, FindingStatusProofInput, FINDING_STATUS_EPOCH_SCHEMA_V1,
};
use chio_revocation_oracle::{
    finding_status_empty_leaf_hash, FindingStatusSparseMap, FINDING_STATUS_BRANCH_DOMAIN,
    FINDING_STATUS_EMPTY_LEAF_DOMAIN, FINDING_STATUS_HASH_ALGORITHM,
    FINDING_STATUS_KEY_DOMAIN_NONCE, FINDING_STATUS_KEY_HASH_DOMAIN, FINDING_STATUS_MAP_VERSION,
    FINDING_STATUS_OCCUPIED_LEAF_DOMAIN, FINDING_STATUS_PROOF_SEMANTICS,
    FINDING_STATUS_SPARSE_DEPTH,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

fn refusal<T, E: std::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => panic!("input was accepted"),
        Err(error) => error,
    }
}

const FINDING_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FINDING_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const INTENT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ROOT_GENERATED_AT: u64 = 1_700_000_100;
const PROOF_CHECKED_AT: u64 = 1_700_000_110;

fn operator() -> Subject {
    Subject::new(42)
}

fn authorization(keypair: &Subject) -> FindingStatusOperatorAuthorization {
    FindingStatusOperatorAuthorization {
        role: FindingStatusOperatorRole::FindingStatusOperator,
        feed_id: "venue-status-feed".to_string(),
        operator: FindingAuthorityKeyPolicy {
            authority_id: "venue-status-operator".to_string(),
            key: keypair.id(),
            key_epoch: 7,
            valid_from: 1_700_000_000,
            valid_until: 1_800_000_000,
            rotation_policy_ref: "rotation/status-feed-v1".to_string(),
            revocation_status_ref: "revocations/status-feed".to_string(),
        },
        revoked_from: None,
    }
}

fn signed_epoch(
    keypair: &Subject,
    root: chio_revocation_oracle::FindingStatusSparseRoot,
) -> Result<chio_finding::SignedFindingStatusEpoch, chio_finding::FindingError> {
    let mut body = FindingStatusEpoch {
        schema: FINDING_STATUS_EPOCH_SCHEMA_V1.to_string(),
        status_epoch_id: String::new(),
        status_map_version: FINDING_STATUS_MAP_VERSION.to_string(),
        proof_semantics: FINDING_STATUS_PROOF_SEMANTICS.to_string(),
        feed_id: "venue-status-feed".to_string(),
        key_domain_nonce: FINDING_STATUS_KEY_DOMAIN_NONCE,
        map_epoch: root.map_epoch,
        operator_id: "venue-status-operator".to_string(),
        operator_key: keypair.id(),
        operator_key_epoch: 7,
        root_hash: hex::encode(root.root_hash),
        tree_depth: FINDING_STATUS_SPARSE_DEPTH as u16,
        hash_algorithm: FINDING_STATUS_HASH_ALGORITHM.to_string(),
        key_hash_domain: FINDING_STATUS_KEY_HASH_DOMAIN.to_string(),
        empty_leaf_domain: FINDING_STATUS_EMPTY_LEAF_DOMAIN.to_string(),
        occupied_leaf_domain: FINDING_STATUS_OCCUPIED_LEAF_DOMAIN.to_string(),
        branch_domain: FINDING_STATUS_BRANCH_DOMAIN.to_string(),
        empty_leaf_hash: hex::encode(finding_status_empty_leaf_hash()),
        anchor_refs: vec!["anchor/status-feed/1".to_string()],
        generated_at: ROOT_GENERATED_AT,
        valid_from: 1_700_000_000,
        valid_until: 1_700_000_300,
    };
    body.status_epoch_id = compute_status_epoch_id(&body)?;
    SignedExportEnvelope::sign(body, keypair).map_err(|_| chio_finding::FindingError::Signing)
}

#[test]
fn status_identifiers_reject_non_ascii_input() -> TestResult {
    let keypair = operator();
    let mut map = FindingStatusSparseMap::new();
    let root = map
        .insert(FINDING_A, INTENT_A)
        .map_err(|_| chio_finding::FindingError::InvalidField("test.root"))?;
    let mut signed = signed_epoch(&keypair, root)?;
    signed.body.anchor_refs = vec!["🧠".repeat(100)];

    assert_eq!(
        signed.body.validate(),
        Err(chio_finding::FindingError::InvalidField("anchor_refs[]"))
    );
    Ok(())
}

fn inclusion_fixture() -> Result<
    (
        FindingStatusProofInput,
        FindingStatusOperatorAuthorization,
        chio_finding::SignedFindingStatusEpoch,
    ),
    chio_finding::FindingError,
> {
    let keypair = operator();
    let authorization = authorization(&keypair);
    let mut map = FindingStatusSparseMap::new();
    let root = map
        .insert(FINDING_A, INTENT_A)
        .map_err(|_| chio_finding::FindingError::InvalidField("test.root"))?;
    let sparse = map
        .proof(FINDING_A)
        .map_err(|_| chio_finding::FindingError::InvalidField("test.proof"))?;
    let signed = signed_epoch(&keypair, root)?;
    let proof = build_status_inclusion_proof_input(
        &signed,
        FINDING_A,
        INTENT_A,
        &sparse,
        PROOF_CHECKED_AT,
    )?;
    Ok((proof, authorization, signed))
}

fn non_inclusion_fixture() -> Result<
    (
        FindingStatusProofInput,
        FindingStatusOperatorAuthorization,
        chio_finding::SignedFindingStatusEpoch,
    ),
    chio_finding::FindingError,
> {
    let keypair = operator();
    let authorization = authorization(&keypair);
    let mut map = FindingStatusSparseMap::new();
    let root = map
        .insert(FINDING_A, INTENT_A)
        .map_err(|_| chio_finding::FindingError::InvalidField("test.root"))?;
    let sparse = map
        .proof(FINDING_B)
        .map_err(|_| chio_finding::FindingError::InvalidField("test.proof"))?;
    let signed = signed_epoch(&keypair, root)?;
    let proof =
        build_status_non_inclusion_proof_input(&signed, FINDING_B, &sparse, PROOF_CHECKED_AT)?;
    Ok((proof, authorization, signed))
}

fn freshness() -> FindingStatusFreshnessPolicy {
    FindingStatusFreshnessPolicy {
        now: PROOF_CHECKED_AT,
        max_epoch_age_secs: 60,
    }
}

fn status_schema_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-finding/v1")
        .join(format!("{name}.schema.json"))
}

fn validate_schema(name: &str, value: &Value) -> Result<(), chio_spec_validate::ValidateError> {
    let path = status_schema_path(name);
    let schema = chio_spec_validate::load_json(&path)?;
    chio_spec_validate::validate_value(&path, &schema, &path, value)
}

#[test]
fn signed_epoch_and_both_portable_branches_verify() -> TestResult {
    let (inclusion, auth, signed) = inclusion_fixture()?;
    verify_signed_status_epoch(&signed, &auth, &*crate::support::KEYS)?;
    assert!(matches!(
        verify_signed_status_epoch(
            &signed,
            &auth,
            &chio_core_types::crypto::DisjointRoleKeys::from_pins([])?
        ),
        Err(chio_finding::FindingError::UnresolvedSigner(_))
    ));
    let canonical = chio_core_types::canonical_json_bytes(&signed)?;
    assert_eq!(parse_signed_status_epoch(&canonical)?, signed);
    assert_eq!(
        verify_status_proof_input(&inclusion, &auth, freshness(), &*crate::support::KEYS)?,
        signed
    );

    let (non_inclusion, auth, signed) = non_inclusion_fixture()?;
    assert_eq!(
        verify_status_proof_input(&non_inclusion, &auth, freshness(), &*crate::support::KEYS)?,
        signed
    );
    Ok(())
}

#[test]
fn status_epoch_numeric_identifiers_are_nonzero_i_json_integers() -> TestResult {
    let (_, _, signed) = inclusion_fixture()?;

    let mut zero_epoch = signed.body.clone();
    zero_epoch.map_epoch = 0;
    assert_eq!(
        refusal(zero_epoch.validate()),
        FindingError::NonZeroRequired("map_epoch")
    );

    let mut oversized_key_epoch = signed.body;
    oversized_key_epoch.operator_key_epoch = 1_u64 << 53;
    assert_eq!(
        refusal(oversized_key_epoch.validate()),
        FindingError::IJsonIntegerOutOfRange("operator_key_epoch")
    );
    Ok(())
}

#[test]
fn status_epoch_schema_accepts_zero_valid_from_like_the_runtime() -> TestResult {
    let (_, mut auth, signed) = inclusion_fixture()?;
    let keypair = operator();
    let mut body = signed.body;
    body.valid_from = 0;
    body.status_epoch_id = compute_status_epoch_id(&body)?;
    let genesis_epoch = SignedExportEnvelope::sign(body, &keypair)?;
    auth.operator.valid_from = 0;

    verify_signed_status_epoch(&genesis_epoch, &auth, &*crate::support::KEYS)?;
    validate_schema("status-epoch", &serde_json::to_value(genesis_epoch)?)?;
    Ok(())
}

#[test]
fn exact_canonical_proof_bytes_round_trip() -> TestResult {
    let (proof, _, _) = inclusion_fixture()?;
    let canonical = chio_core_types::canonical_json_bytes(&proof)?;
    assert_eq!(parse_status_proof_input(&canonical)?, proof);

    let pretty = serde_json::to_string_pretty(&proof)?;
    assert_eq!(
        refusal(parse_status_proof_input(pretty.as_bytes())),
        FindingError::NonCanonicalBytes("status_proof")
    );

    let canonical_text = String::from_utf8(canonical)?;
    let duplicate = canonical_text.replacen(
        "\"feed_id\":\"venue-status-feed\"",
        "\"feed_id\":\"venue-status-feed\",\"feed_id\":\"venue-status-feed\"",
        1,
    );
    assert_eq!(
        refusal(parse_status_proof_input(duplicate.as_bytes())),
        FindingError::NonCanonicalBytes("status_proof")
    );
    Ok(())
}

#[test]
fn epoch_version_and_ordinary_root_substitution_reject() -> TestResult {
    let (_, auth, signed) = inclusion_fixture()?;
    let keypair = operator();
    for field in ["schema", "map", "proof", "hash", "empty"] {
        let mut body = signed.body.clone();
        match field {
            "schema" => body.schema = "chio.revocation.epoch-root.v1".to_string(),
            "map" => body.status_map_version = "append_only_v1".to_string(),
            "proof" => body.proof_semantics = "ordinary_merkle_v1".to_string(),
            "hash" => body.branch_domain = "chio.revocation.branch".to_string(),
            "empty" => body.empty_leaf_hash = "00".repeat(32),
            _ => return Err(std::io::Error::other("unknown mutation").into()),
        }
        body.status_epoch_id = compute_status_epoch_id(&body)?;
        let altered = SignedExportEnvelope::sign(body, &keypair)?;
        let expected = match field {
            "schema" => {
                FindingError::UnsupportedSchema("chio.revocation.epoch-root.v1".to_string())
            }
            "map" => FindingError::InvalidField("status_map_version"),
            "proof" => FindingError::InvalidField("proof_semantics"),
            "hash" => FindingError::InvalidField("branch_domain"),
            _ => FindingError::InvalidField("empty_leaf_hash"),
        };
        assert_eq!(
            refusal(verify_signed_status_epoch(
                &altered,
                &auth,
                &*crate::support::KEYS
            )),
            expected,
            "mutation must reject: {field}"
        );
    }
    Ok(())
}

#[test]
fn operator_role_key_epoch_validity_and_revocation_are_pinned() -> TestResult {
    let (_, auth, signed) = inclusion_fixture()?;

    let mut wrong_feed = auth.clone();
    wrong_feed.feed_id = "other-feed".to_string();
    assert_eq!(
        refusal(verify_signed_status_epoch(
            &signed,
            &wrong_feed,
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.feed_id")
    );

    let mut wrong_key = auth.clone();
    wrong_key.operator.key = Subject::new(9).id();
    assert_eq!(
        refusal(verify_signed_status_epoch(
            &signed,
            &wrong_key,
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.operator")
    );

    let mut wrong_epoch = auth.clone();
    wrong_epoch.operator.key_epoch += 1;
    assert_eq!(
        refusal(verify_signed_status_epoch(
            &signed,
            &wrong_epoch,
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.operator")
    );

    let mut expired = auth.clone();
    expired.operator.valid_until = ROOT_GENERATED_AT;
    assert_eq!(
        refusal(verify_signed_status_epoch(
            &signed,
            &expired,
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.operator_validity")
    );

    let mut revoked = auth;
    revoked.revoked_from = Some(ROOT_GENERATED_AT);
    assert_eq!(
        refusal(verify_signed_status_epoch(
            &signed,
            &revoked,
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.operator_revocation")
    );
    Ok(())
}

#[test]
fn operator_authorization_requires_a_nonempty_live_window() {
    let keypair = operator();
    let mut authorization = authorization(&keypair);
    authorization.revoked_from = Some(authorization.operator.valid_from);
    assert_eq!(
        authorization.validate(),
        Err(chio_finding::FindingError::InvalidValidityWindow)
    );

    authorization.revoked_from = Some(authorization.operator.valid_from - 1);
    assert_eq!(
        authorization.validate(),
        Err(chio_finding::FindingError::InvalidValidityWindow)
    );
}

#[test]
fn every_portable_cross_binding_and_freshness_mutation_rejects() -> TestResult {
    let (proof, auth, _) = inclusion_fixture()?;
    let mut cases = Vec::new();

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.feed_id = "other-feed".to_string();
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.key_domain_nonce -= 1;
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.map_epoch += 1;
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.finding_id = FINDING_B.to_string();
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.status_epoch_id = "22".repeat(32);
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.status_epoch_ref =
            chio_core_types::receipt::lineage::SignedBodyRef::from_hex(&"33".repeat(32))?;
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.root_hash = "44".repeat(32);
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.siblings[100] = "55".repeat(32);
    }
    cases.push(changed);

    let mut changed = proof.clone();
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.retraction_intent_sha256 = "66".repeat(32);
    }
    cases.push(changed);

    let mut changed = proof;
    if let FindingStatusProofInput::Inclusion(value) = &mut changed {
        value.checked_at = ROOT_GENERATED_AT - 1;
    }
    cases.push(changed);

    let expected_fields = [
        "status_proof.epoch_binding",
        "status_proof.key_domain_nonce",
        "status_proof.epoch_binding",
        "status_proof.path",
        "status_proof.epoch_binding",
        "status_proof.epoch_binding",
        "status_proof.epoch_binding",
        "status_proof.path",
        "status_proof.path",
        "status_proof.freshness",
    ];
    assert_eq!(cases.len(), expected_fields.len());
    for (index, (changed, field)) in cases.iter().zip(expected_fields).enumerate() {
        assert_eq!(
            refusal(verify_status_proof_input(
                changed,
                &auth,
                freshness(),
                &*crate::support::KEYS
            )),
            FindingError::InvalidField(field),
            "cross-binding mutation {index} must reject"
        );
    }
    Ok(())
}

#[test]
fn exact_epoch_bytes_and_signature_cannot_be_substituted() -> TestResult {
    let (mut proof, auth, signed) = inclusion_fixture()?;
    let pretty = serde_json::to_string_pretty(&signed)?;
    if let FindingStatusProofInput::Inclusion(value) = &mut proof {
        value.signed_status_epoch_b64 = STANDARD.encode(pretty.as_bytes());
    }
    assert_eq!(
        refusal(verify_status_proof_input(
            &proof,
            &auth,
            freshness(),
            &*crate::support::KEYS
        )),
        FindingError::NonCanonicalBytes("status_epoch")
    );

    let (mut proof, auth, signed) = inclusion_fixture()?;
    let wrong_signed = SignedExportEnvelope::sign(signed.body, &Subject::new(8))?;
    if let FindingStatusProofInput::Inclusion(value) = &mut proof {
        let raw = chio_core_types::canonical_json_bytes(&wrong_signed)?;
        value.signed_status_epoch_b64 = STANDARD.encode(raw);
        value.status_epoch_ref = wrong_signed.body_ref()?;
    }
    assert_eq!(
        refusal(verify_status_proof_input(
            &proof,
            &auth,
            freshness(),
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch")
    );
    Ok(())
}

#[test]
fn stale_future_and_revoked_at_verification_time_reject() -> TestResult {
    let (proof, auth, _) = inclusion_fixture()?;
    assert_eq!(
        refusal(verify_status_proof_input(
            &proof,
            &auth,
            FindingStatusFreshnessPolicy {
                now: PROOF_CHECKED_AT + 120,
                max_epoch_age_secs: 60,
            },
            &*crate::support::KEYS
        )),
        FindingError::InvalidField("status_proof.freshness")
    );
    assert_eq!(
        refusal(verify_status_proof_input(
            &proof,
            &auth,
            FindingStatusFreshnessPolicy {
                now: PROOF_CHECKED_AT - 1,
                max_epoch_age_secs: 60,
            },
            &*crate::support::KEYS
        )),
        FindingError::InvalidField("status_proof.freshness")
    );

    let mut revoked = auth;
    revoked.revoked_from = Some(PROOF_CHECKED_AT);
    assert_eq!(
        refusal(verify_status_proof_input(
            &proof,
            &revoked,
            freshness(),
            &*crate::support::KEYS
        )),
        FindingError::AuthorityMismatch("status_epoch.operator_revocation")
    );
    Ok(())
}

#[test]
fn schemas_accept_both_branches_and_reject_cross_branch_fields() -> TestResult {
    let (inclusion, _, signed) = inclusion_fixture()?;
    let (non_inclusion, _, _) = non_inclusion_fixture()?;
    validate_schema("status-epoch", &serde_json::to_value(signed)?)?;
    validate_schema("status-proof-input", &serde_json::to_value(&inclusion)?)?;
    validate_schema("status-proof-input", &serde_json::to_value(&non_inclusion)?)?;

    let mut invalid = serde_json::to_value(non_inclusion)?;
    let object = invalid
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("proof fixture must be an object"))?;
    object.insert("status".to_string(), Value::String("retracted".to_string()));
    object.insert(
        "retraction_intent_sha256".to_string(),
        Value::String(INTENT_A.to_string()),
    );
    let error = refusal(validate_schema("status-proof-input", &invalid));
    let chio_spec_validate::ValidateError::SchemaViolation(_, _, violations) = &error else {
        panic!("expected a schema violation, got {error:?}");
    };
    assert_eq!(violations.len(), 1);
    assert!(
        violations[0]
            .ends_with("is not valid under any of the schemas listed in the 'oneOf' keyword"),
        "{violations:?}"
    );

    let canonical = chio_core_types::canonical_json_bytes(&invalid)?;
    assert_eq!(
        refusal(parse_status_proof_input(&canonical)),
        FindingError::InvalidField("status_proof")
    );
    Ok(())
}

#[test]
fn deterministic_hash_and_artifact_goldens_are_stable() -> TestResult {
    let (proof, _, signed) = inclusion_fixture()?;
    let mut map = FindingStatusSparseMap::new();
    let root = map.insert(FINDING_A, INTENT_A)?;

    assert_eq!(
        hex::encode(finding_status_empty_leaf_hash()),
        "80a7fe55f5efd9a02893aca68310d8ebd7f0ed7b8dd36686abda7704755a6755"
    );
    assert_eq!(
        hex::encode(root.root_hash),
        "3e32c22164772a7ffbba979dcf5e18dd13406f2bd278780dbcd4a4d76a4463a3"
    );
    let second = SignedExportEnvelope::sign(signed.body.clone(), &operator())?;
    assert_eq!(signed.body_ref()?, second.body_ref()?);
    let checked = verify_status_proof_input(
        &proof,
        &authorization(&operator()),
        freshness(),
        &*crate::support::KEYS,
    )?;
    assert_eq!(checked.body_ref()?, signed.body_ref()?);
    assert_eq!(
        proof.canonical_sha256()?,
        chio_core_types::crypto::sha256_hex(&chio_core_types::canonical_json_bytes(&proof)?)
    );
    Ok(())
}
