use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chio_core_types::canonical_json_bytes;
use chio_core_types::crypto::{sha256_hex, Keypair};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_core_types::receipt::lineage::{SignedBodyRef, SignedExportEnvelope, SignedExportPayload};
use chio_core_types::registered_wrapper_schema_role;
use chio_finding::{
    build_status_inclusion_proof_input, build_status_non_inclusion_proof_input, compute_finding_id,
    compute_profile_id, compute_report_id, compute_status_epoch_id, sign_finding,
    FindingAuthorityKeyPolicy, FindingAuthorityStatus, FindingChallengeVerifierProfile,
    FindingFacetKind, FindingFacetOutcome, FindingPurchaseRecord, FindingReplayRecipeInput,
    FindingStatusEpoch, FindingStatusFreshnessPolicy, FindingStatusOperatorAuthorization,
    FindingStatusOperatorRole, FindingStatusProofInput, FindingVerifierReport,
    SignedFindingChallengeVerifierProfile, FINDING_AUTHORITY_STATUS_SCHEMA_V1,
    FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1, FINDING_PURCHASE_RECORD_SCHEMA_V1,
    FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1, FINDING_STATUS_EPOCH_SCHEMA_V1,
    FINDING_STATUS_PROOF_INPUT_SCHEMA_V1, FINDING_VERIFIER_REPORT_SCHEMA_V1,
};
use chio_revocation_oracle::{
    finding_status_empty_leaf_hash, FindingStatusSparseMap, FINDING_STATUS_BRANCH_DOMAIN,
    FINDING_STATUS_EMPTY_LEAF_DOMAIN, FINDING_STATUS_HASH_ALGORITHM,
    FINDING_STATUS_KEY_DOMAIN_NONCE, FINDING_STATUS_KEY_HASH_DOMAIN, FINDING_STATUS_MAP_VERSION,
    FINDING_STATUS_OCCUPIED_LEAF_DOMAIN, FINDING_STATUS_PROOF_SEMANTICS,
    FINDING_STATUS_SPARSE_DEPTH,
};
use chio_transaction_passport::{
    sign_transaction_passport, verify_cognition_market_passport_artifacts,
    verify_cognition_market_passport_artifacts_with_external_claims, CognitionMarketProofTrust,
    CognitionMarketStatusObservation, CognitionMarketStatusTrust, CognitionMarketStatusTrustStore,
    CognitionMarketVerifierAuthorityStatusTrust, TransactionPassport, COGNITION_MARKET_CLAIMS,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Deployment role enrollments for every finding signer the fixtures use.
/// Each key is enrolled once, under the role its schema requires.
fn deployment_role_keys() -> TestResult<DisjointRoleKeys> {
    let mut pins: Vec<(AuthorityRole, chio_core_types::PublicKey)> = Vec::new();
    for (schema, keypair) in [
        (FINDING_VERIFIER_REPORT_SCHEMA_V1, verifier_keypair()),
        (chio_finding::FINDING_SCHEMA_V1, verifier_keypair()),
        (
            FINDING_AUTHORITY_STATUS_SCHEMA_V1,
            Keypair::from_seed(&[10_u8; 32]),
        ),
        (FINDING_STATUS_EPOCH_SCHEMA_V1, status_keypair()),
        (
            FINDING_PURCHASE_RECORD_SCHEMA_V1,
            purchase_authority_keypair(),
        ),
        (
            FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1,
            Keypair::from_seed(&[8_u8; 32]),
        ),
    ] {
        let role = registered_wrapper_schema_role(schema).ok_or("unregistered fixture schema")?;
        let pin = (role, keypair.public_key());
        if !pins.contains(&pin) {
            pins.push(pin);
        }
    }
    Ok(DisjointRoleKeys::from_pins(pins)?)
}

/// Sign an export under the role the registry assigns to its schema.
fn sign_export<T: SignedExportPayload + Clone>(
    body: T,
    keypair: &Keypair,
) -> chio_core_types::Result<SignedExportEnvelope<T>> {
    let role = registered_wrapper_schema_role(T::SCHEMA_ID).ok_or_else(|| {
        chio_core_types::Error::InvalidSignature(format!("unregistered schema {}", T::SCHEMA_ID))
    })?;
    SignedExportEnvelope::sign(body, &RoleSigner::new(role, Arc::new(keypair.clone())))
}

const FINDING_ID: &str = "2a4390a50f8f23ad44ccc89296d4bfeeeee3326ebfd004f80933ecfcce02b250";
const STATUS_FEED_ID: &str = "finding-status/test";
const RETRACTED_FINDING_ID: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RETRACTION_INTENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const GENERATED_AT: u64 = 1_784_880_000;
const CHECKED_AT: u64 = 1_784_880_030;
const GOLDEN_RELATIVE: &str = "fixtures/proof-room/finding/cognition-market-qualified-profile";

struct QualifiedBundle {
    passport: TransactionPassport,
    evidence_graph: Value,
    evidence_graph_bytes: Vec<u8>,
    verifier_policy_bytes: Vec<u8>,
    artifacts: BTreeMap<String, Vec<u8>>,
    trust: CognitionMarketProofTrust,
}

#[derive(Default)]
struct TestStatusState {
    floor: Option<(String, String, u64, String, String)>,
    retracted_findings: std::collections::BTreeSet<String>,
}

#[derive(Default)]
struct TestStatusStore {
    state: Mutex<TestStatusState>,
}

impl TestStatusStore {
    fn with_floor(map_epoch: u64) -> Self {
        Self {
            state: Mutex::new(TestStatusState {
                floor: Some((
                    STATUS_FEED_ID.to_owned(),
                    "qualified-status-operator".to_owned(),
                    map_epoch,
                    HEX64.to_owned(),
                    "34".repeat(32),
                )),
                retracted_findings: std::collections::BTreeSet::new(),
            }),
        }
    }

    fn with_retracted(finding_id: &str) -> Self {
        let mut retracted_findings = std::collections::BTreeSet::new();
        retracted_findings.insert(finding_id.to_owned());
        Self {
            state: Mutex::new(TestStatusState {
                floor: None,
                retracted_findings,
            }),
        }
    }
}

impl CognitionMarketStatusTrustStore for TestStatusStore {
    fn admit_verified_status(
        &self,
        observation: &CognitionMarketStatusObservation<'_>,
    ) -> Result<(), String> {
        let epoch = &observation.signed_epoch.body;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "test status trust lock poisoned".to_owned())?;
        let finding_id = observation.proof.finding_id();
        if matches!(observation.proof, FindingStatusProofInput::NonInclusion(_))
            && state.retracted_findings.contains(finding_id)
        {
            return Err("non-inclusion contradicts sticky retracted state".to_owned());
        }
        if let Some((feed_id, operator_id, map_epoch, epoch_id, root_hash)) = &state.floor {
            if feed_id != &epoch.feed_id || operator_id != &epoch.operator_id {
                return Err("status feed operator identity changed".to_owned());
            }
            if epoch.map_epoch < *map_epoch {
                return Err("status epoch rollback".to_owned());
            }
            if epoch.map_epoch == *map_epoch
                && (epoch.status_epoch_id != *epoch_id || epoch.root_hash != *root_hash)
            {
                return Err("status epoch equivocation".to_owned());
            }
        }
        state.floor = Some((
            epoch.feed_id.clone(),
            epoch.operator_id.clone(),
            epoch.map_epoch,
            epoch.status_epoch_id.clone(),
            epoch.root_hash.clone(),
        ));
        if matches!(observation.proof, FindingStatusProofInput::Inclusion(_)) {
            state.retracted_findings.insert(finding_id.to_owned());
            Err("finding is retracted".to_owned())
        } else {
            Ok(())
        }
    }
}

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let Some(root) = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    else {
        panic!("workspace root is parent of crates/platform/chio-transaction-passport");
    };
    root.to_path_buf()
}

fn root_keypair() -> Keypair {
    Keypair::from_seed(&[7_u8; 32])
}

fn verifier_keypair() -> Keypair {
    Keypair::from_seed(&[9_u8; 32])
}

fn profile_key_policy(seed: u8, authority_id: &str) -> FindingAuthorityKeyPolicy {
    FindingAuthorityKeyPolicy {
        authority_id: authority_id.to_owned(),
        key: Keypair::from_seed(&[seed; 32]).public_key().id(),
        key_epoch: 1,
        valid_from: GENERATED_AT - 60,
        valid_until: GENERATED_AT + 600,
        rotation_policy_ref: format!("rotation/{authority_id}-v1"),
        revocation_status_ref: format!("revocations/{authority_id}-v1"),
    }
}

fn golden_bytes(relative: &str) -> TestResult<Vec<u8>> {
    Ok(std::fs::read(
        workspace_root().join(GOLDEN_RELATIVE).join(relative),
    )?)
}

fn golden_verifier_profile() -> TestResult<SignedFindingChallengeVerifierProfile> {
    Ok(serde_json::from_slice(&golden_bytes(
        "deployment/verifier-profile.json",
    )?)?)
}

fn status_keypair() -> Keypair {
    Keypair::from_seed(&[42_u8; 32])
}

fn status_authorization(keypair: &Keypair) -> FindingStatusOperatorAuthorization {
    FindingStatusOperatorAuthorization {
        role: FindingStatusOperatorRole::FindingStatusOperator,
        feed_id: STATUS_FEED_ID.to_string(),
        operator: FindingAuthorityKeyPolicy {
            authority_id: "qualified-status-operator".to_string(),
            key: keypair.public_key().id(),
            key_epoch: 1,
            valid_from: GENERATED_AT - 60,
            valid_until: GENERATED_AT + 600,
            rotation_policy_ref: "rotation/qualified-status-v1".to_string(),
            revocation_status_ref: "revocations/qualified-status-v1".to_string(),
        },
        revoked_from: None,
    }
}

fn status_proof_bytes_for(inclusion: bool) -> TestResult<Vec<u8>> {
    status_proof_bytes_for_finding(inclusion, FINDING_ID)
}

fn status_proof_bytes_for_finding(inclusion: bool, finding_id: &str) -> TestResult<Vec<u8>> {
    let keypair = status_keypair();
    let mut map = FindingStatusSparseMap::new();
    let root = map.insert(
        if inclusion {
            finding_id
        } else {
            RETRACTED_FINDING_ID
        },
        RETRACTION_INTENT,
    )?;
    let sparse = map.proof(finding_id)?;
    let mut epoch = FindingStatusEpoch {
        schema: FINDING_STATUS_EPOCH_SCHEMA_V1.to_string(),
        status_epoch_id: String::new(),
        status_map_version: FINDING_STATUS_MAP_VERSION.to_string(),
        proof_semantics: FINDING_STATUS_PROOF_SEMANTICS.to_string(),
        feed_id: STATUS_FEED_ID.to_string(),
        key_domain_nonce: FINDING_STATUS_KEY_DOMAIN_NONCE,
        map_epoch: root.map_epoch,
        operator_id: "qualified-status-operator".to_string(),
        operator_key: keypair.public_key().id(),
        operator_key_epoch: 1,
        root_hash: hex::encode(root.root_hash),
        tree_depth: FINDING_STATUS_SPARSE_DEPTH as u16,
        hash_algorithm: FINDING_STATUS_HASH_ALGORITHM.to_string(),
        key_hash_domain: FINDING_STATUS_KEY_HASH_DOMAIN.to_string(),
        empty_leaf_domain: FINDING_STATUS_EMPTY_LEAF_DOMAIN.to_string(),
        occupied_leaf_domain: FINDING_STATUS_OCCUPIED_LEAF_DOMAIN.to_string(),
        branch_domain: FINDING_STATUS_BRANCH_DOMAIN.to_string(),
        empty_leaf_hash: hex::encode(finding_status_empty_leaf_hash()),
        anchor_refs: vec!["anchor/qualified-finding-status/1".to_string()],
        generated_at: GENERATED_AT,
        valid_from: GENERATED_AT - 60,
        valid_until: GENERATED_AT + 600,
    };
    epoch.status_epoch_id = compute_status_epoch_id(&epoch)?;
    let signed = sign_export(epoch, &keypair)?;
    let proof = if inclusion {
        build_status_inclusion_proof_input(
            &signed,
            finding_id,
            RETRACTION_INTENT,
            &sparse,
            CHECKED_AT,
        )?
    } else {
        build_status_non_inclusion_proof_input(&signed, finding_id, &sparse, CHECKED_AT)?
    };
    Ok(canonical_json_bytes(&proof)?)
}

fn recipe_bytes(payload_suffix: &str) -> TestResult<Vec<u8>> {
    let profile = golden_verifier_profile()?;
    recipe_bytes_for_profile(payload_suffix, &profile.body_ref()?)
}

/// The golden replay recipe with its payload digest and pinned profile
/// digest replaced.
fn recipe_bytes_for_profile(
    payload_suffix: &str,
    verifier_profile_ref: &SignedBodyRef,
) -> TestResult<Vec<u8>> {
    let mut recipe: FindingReplayRecipeInput =
        serde_json::from_slice(&golden_bytes("attachments/replay-recipe-input.json")?)?;
    recipe.payload_sha256 = payload_suffix.repeat(32);
    recipe.verifier_profile_ref = *verifier_profile_ref;
    recipe.validate()?;
    Ok(canonical_json_bytes(&recipe)?)
}

fn report_bytes(recipe: &[u8], status: &[u8]) -> TestResult<Vec<u8>> {
    let profile = golden_verifier_profile()?;
    report_bytes_for_profile(
        recipe,
        status,
        &profile.body.profile_id,
        &profile.body_ref()?,
    )
}

/// The golden verifier report re-bound to `recipe`, `status`, and the given
/// profile, then re-signed by the verifier key.
fn report_bytes_for_profile(
    recipe: &[u8],
    status: &[u8],
    verifier_profile_id: &str,
    verifier_profile_ref: &SignedBodyRef,
) -> TestResult<Vec<u8>> {
    let golden: SignedExportEnvelope<FindingVerifierReport> =
        serde_json::from_slice(&golden_bytes("report.json")?)?;
    let mut report = golden.body;
    report.verifier_profile_id = verifier_profile_id.to_owned();
    report.verifier_profile_ref = *verifier_profile_ref;
    report.replay_recipe_input_sha256 = Some(sha256_hex(recipe));
    report.status_proof_input_sha256 = Some(sha256_hex(status));
    report.report_id = compute_report_id(&report)?;
    report.validate()?;
    let signed = sign_export(report, &verifier_keypair())?;
    Ok(canonical_json_bytes(&signed)?)
}

fn node(path: &str, role: &str, schema: &str, bytes: &[u8]) -> Value {
    let digest = sha256_hex(bytes);
    json!({
        "id": digest,
        "schema": schema,
        "path": path,
        "sha256": digest,
        "role": role
    })
}

const GOLDEN_ARTIFACT_PATHS: [&str; 7] = [
    "claim-set.json",
    "verifier-policy.json",
    "finding.json",
    "report.json",
    "purchase-record.json",
    "attachments/replay-recipe-input.json",
    "attachments/status-proof-input.json",
];

/// The committed golden bundle plus the deployment trust it verifies under.
fn build_bundle() -> TestResult<QualifiedBundle> {
    let passport: TransactionPassport =
        serde_json::from_slice(&golden_bytes("transaction-passport.json")?)?;
    let evidence_graph_bytes = golden_bytes("evidence-graph.json")?;
    let evidence_graph: Value = serde_json::from_slice(&evidence_graph_bytes)?;
    let mut artifacts = BTreeMap::new();
    for path in GOLDEN_ARTIFACT_PATHS {
        artifacts.insert(path.to_string(), golden_bytes(path)?);
    }
    let verifier_policy = artifacts
        .get("verifier-policy.json")
        .ok_or("verifier policy missing")?
        .clone();
    let root = root_keypair();
    let status_keypair = status_keypair();
    let trusted_verifier_profile = golden_verifier_profile()?;
    let trusted_verifier_profile_ref = trusted_verifier_profile.body_ref()?;
    let verifier_status_authority = Keypair::from_seed(&[10_u8; 32]);
    let profile_governance_authority = profile_key_policy(8, "profile-governance");
    let profile_governance_authority_status = sign_export(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
            status_ref: profile_governance_authority.revocation_status_ref.clone(),
            authority_id: profile_governance_authority.authority_id.clone(),
            key: profile_governance_authority.key.clone(),
            key_epoch: profile_governance_authority.key_epoch,
            revoked_from: None,
            observed_at: CHECKED_AT,
        },
        &verifier_status_authority,
    )?;
    let verifier_signer_policy = &trusted_verifier_profile.body.verifier_report_signer;
    let verifier_authority_status = sign_export(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
            status_ref: verifier_signer_policy.revocation_status_ref.clone(),
            authority_id: verifier_signer_policy.authority_id.clone(),
            key: verifier_signer_policy.key.clone(),
            key_epoch: verifier_signer_policy.key_epoch,
            revoked_from: None,
            observed_at: CHECKED_AT,
        },
        &verifier_status_authority,
    )?;
    let purchase_authority_status =
        purchase_authority_status(&trusted_verifier_profile, &verifier_status_authority)?;
    let status_operator_authorization = status_authorization(&status_keypair);
    // Deployment-pinned floor reference; the signed authorization envelope
    // is deleted (role table D2, #2054).
    let status_operator_authorization_ref = SignedBodyRef::from_hex(&"ab".repeat(32))?;
    let status_operator_authority_status = sign_export(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
            status_ref: status_operator_authorization
                .operator
                .revocation_status_ref
                .clone(),
            authority_id: status_operator_authorization.operator.authority_id.clone(),
            key: status_operator_authorization.operator.key.clone(),
            key_epoch: status_operator_authorization.operator.key_epoch,
            revoked_from: None,
            observed_at: CHECKED_AT,
        },
        &verifier_status_authority,
    )?;
    let trust = CognitionMarketProofTrust {
        trusted_passport_signer_keys: vec![root.public_key()],
        trusted_checkpoint_signer_keys: Vec::new(),
        keys: Arc::new(deployment_role_keys()?),
        profile_governance_authority,
        profile_governance_authority_status: CognitionMarketVerifierAuthorityStatusTrust {
            signed_status: profile_governance_authority_status,
            status_authority: profile_key_policy(10, "verifier-status-authority"),
            checked_at: CHECKED_AT,
            max_age_secs: 60,
        },
        finding_verifier_authority: verifier_keypair().public_key().id(),
        purchase_authority: purchase_authority_keypair().public_key().id(),
        purchase_authority_status: Some(CognitionMarketVerifierAuthorityStatusTrust {
            signed_status: purchase_authority_status,
            status_authority: profile_key_policy(10, "verifier-status-authority"),
            checked_at: CHECKED_AT,
            max_age_secs: 60,
        }),
        trusted_verifier_profile_ref,
        trusted_verifier_profile,
        trusted_trust_root_snapshot_sha256: "45".repeat(32),
        trusted_resolver_policy_sha256: "56".repeat(32),
        trusted_time_input_sha256: "67".repeat(32),
        verifier_authority_status: CognitionMarketVerifierAuthorityStatusTrust {
            signed_status: verifier_authority_status,
            status_authority: profile_key_policy(10, "verifier-status-authority"),
            checked_at: CHECKED_AT,
            max_age_secs: 60,
        },
        status: Some(CognitionMarketStatusTrust {
            status_operator_authorization,
            status_operator_authorization_ref,
            operator_authority_status: CognitionMarketVerifierAuthorityStatusTrust {
                signed_status: status_operator_authority_status,
                status_authority: profile_key_policy(10, "verifier-status-authority"),
                checked_at: CHECKED_AT,
                max_age_secs: 60,
            },
            status_freshness: FindingStatusFreshnessPolicy {
                now: CHECKED_AT,
                max_epoch_age_secs: 60,
            },
            status_store: Arc::new(TestStatusStore::default()),
        }),
    };
    Ok(QualifiedBundle {
        passport,
        evidence_graph,
        evidence_graph_bytes,
        verifier_policy_bytes: verifier_policy,
        artifacts,
        trust,
    })
}

fn verify(bundle: &QualifiedBundle) -> TestResult {
    let report = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )?;
    assert!(report.accepted);
    for claim in COGNITION_MARKET_CLAIMS {
        assert!(report
            .verified_claims
            .iter()
            .any(|candidate| candidate == claim));
    }
    Ok(())
}

fn set_authority_status_checked_at(bundle: &mut QualifiedBundle, checked_at: u64) {
    bundle.trust.profile_governance_authority_status.checked_at = checked_at;
    bundle.trust.verifier_authority_status.checked_at = checked_at;
    if let Some(status) = &mut bundle.trust.purchase_authority_status {
        status.checked_at = checked_at;
    }
}

fn replace_trusted_profile(
    bundle: &mut QualifiedBundle,
    mutate: impl FnOnce(&mut FindingChallengeVerifierProfile),
) -> TestResult {
    let mut profile = bundle.trust.trusted_verifier_profile.body.clone();
    mutate(&mut profile);
    profile.profile_id = compute_profile_id(&profile)?;
    let signed = sign_export(profile, &Keypair::from_seed(&[8_u8; 32]))?;
    bundle.trust.trusted_verifier_profile_ref = signed.body_ref()?;
    bundle.trust.trusted_verifier_profile = signed;
    Ok(())
}

fn require_profile_facet(
    bundle: &mut QualifiedBundle,
    required_facet: FindingFacetKind,
) -> TestResult {
    replace_trusted_profile(bundle, |profile| {
        if !profile.required_facets.contains(&required_facet) {
            profile.required_facets.push(required_facet);
        }
    })?;
    let recipe_bytes = bundle
        .artifacts
        .get("attachments/replay-recipe-input.json")
        .ok_or("recipe missing")?;
    let mut recipe: FindingReplayRecipeInput = serde_json::from_slice(recipe_bytes)?;
    recipe.verifier_profile_ref = bundle.trust.trusted_verifier_profile_ref;
    recipe.validate()?;
    let recipe_bytes = canonical_json_bytes(&recipe)?;
    let status_bytes = bundle
        .artifacts
        .get("attachments/status-proof-input.json")
        .ok_or("status proof missing")?
        .clone();
    let report_bytes = report_bytes_for_profile(
        &recipe_bytes,
        &status_bytes,
        &bundle.trust.trusted_verifier_profile.body.profile_id,
        &bundle.trust.trusted_verifier_profile_ref,
    )?;
    replace_graph_artifact(bundle, "attachments/replay-recipe-input.json", recipe_bytes)?;
    replace_graph_artifact(bundle, "report.json", report_bytes)?;
    expiry_regressions::rebind_recipe_and_finding(bundle, |_| {})
}

fn resign_graph(bundle: &mut QualifiedBundle) -> TestResult {
    bundle.evidence_graph_bytes = canonical_json_bytes(&bundle.evidence_graph)?;
    bundle.passport.evidence_graph_sha256 = sha256_hex(&bundle.evidence_graph_bytes);
    bundle.passport.signature = sign_transaction_passport(&bundle.passport, &root_keypair())?;
    Ok(())
}

fn replace_graph_artifact(
    bundle: &mut QualifiedBundle,
    path: &str,
    replacement: Vec<u8>,
) -> TestResult<String> {
    let old_id = sha256_hex(bundle.artifacts.get(path).ok_or("artifact missing")?);
    let replacement_id = sha256_hex(&replacement);
    bundle.artifacts.insert(path.to_string(), replacement);
    let node = bundle.evidence_graph["nodes"]
        .as_array_mut()
        .and_then(|nodes| {
            nodes
                .iter_mut()
                .find(|node| node.get("path").and_then(Value::as_str) == Some(path))
        })
        .ok_or("artifact node missing")?;
    node["id"] = Value::String(replacement_id.clone());
    node["sha256"] = Value::String(replacement_id.clone());
    for edge in bundle.evidence_graph["edges"]
        .as_array_mut()
        .ok_or("edges missing")?
    {
        if edge.get("from").and_then(Value::as_str) == Some(old_id.as_str()) {
            edge["from"] = Value::String(replacement_id.clone());
        }
        if edge.get("to").and_then(Value::as_str) == Some(old_id.as_str()) {
            edge["to"] = Value::String(replacement_id.clone());
        }
    }
    Ok(replacement_id)
}

fn add_transparency_anchor(bundle: &mut QualifiedBundle) -> TestResult {
    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["accepted_transparency_states"] = json!(["trust_anchored"]);
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(bundle, "verifier-policy.json", policy_bytes)?;

    // The anchored subject is an opaque receipt node; the anchor binds only
    // its digest and RFC 6962 leaf. The signed proof-room receipt-evidence
    // body was retired (#2054, role-table-ruled section 8).
    let receipt_bytes = canonical_json_bytes(&json!({
        "schema": "chio.receipt.v1",
        "id": "receipt-cognition-market-anchor"
    }))?;
    let receipt_digest = sha256_hex(&receipt_bytes);
    bundle
        .artifacts
        .insert("anchor-receipt.json".to_string(), receipt_bytes.clone());
    bundle.evidence_graph["nodes"]
        .as_array_mut()
        .ok_or("graph nodes missing")?
        .push(node(
            "anchor-receipt.json",
            "receipt",
            "chio.receipt.v1",
            &receipt_bytes,
        ));
    bundle.evidence_graph["edges"]
        .as_array_mut()
        .ok_or("graph edges missing")?
        .push(json!({
            "from": bundle.passport.claim_set_sha256,
            "to": receipt_digest,
            "predicate": "binds",
            "evidence_class": "digest-bound-reference"
        }));

    let checkpoint_key = Keypair::from_seed(&[87_u8; 32]);
    let leaf = chio_core_types::merkle::leaf_hash(&receipt_bytes);
    let leaf_hex = format!("0x{}", leaf.to_hex());
    let checkpoint_chain_leaf = json!({
        "checkpoint_seq": 1,
        "batch_start_seq": 1,
        "batch_end_seq": 1,
        "merkle_root": leaf_hex
    });
    let chain_root =
        chio_core_types::merkle::leaf_hash(&canonical_json_bytes(&checkpoint_chain_leaf)?);
    let statement_body = json!({
        "schema": "chio.checkpoint_statement.v1",
        "checkpoint_seq": 1,
        "batch_start_seq": 1,
        "batch_end_seq": 1,
        "tree_size": 1,
        "merkle_root": leaf_hex,
        "issued_at": CHECKED_AT,
        "kernel_key": checkpoint_key.public_key().to_text(),
        "chain_root": format!("0x{}", chain_root.to_hex())
    });
    let statement_signature = checkpoint_key
        .sign_wrapped(
            "chio.checkpoint_statement.v1",
            &chio_core_types::CanonicalBytes::from_serializable(&statement_body)?,
        )?
        .to_text();
    let log_id = format!("local-log-{}", checkpoint_key.public_key().id().to_hex());
    let inclusion = json!({
        "schema": "chio.transparency.receipt-inclusion-proof.v1",
        "proof_id": "transparency-proof-cognition-market",
        "log_id": log_id,
        "artifact_ref": receipt_digest,
        "root_hash": leaf_hex,
        "leaf_hash": leaf_hex,
        "tree_size": 1,
        "leaf_index": 0,
        "checkpoint": format!("{log_id}:1"),
        "inclusion_path": [],
        "verified_at": CHECKED_AT,
        "checkpoint_statement": {
            "body": statement_body,
            "signature": statement_signature
        }
    });
    let inclusion_bytes = canonical_json_bytes(&inclusion)?;
    bundle.artifacts.insert(
        "transparency-inclusion-proof.json".to_string(),
        inclusion_bytes.clone(),
    );
    bundle.evidence_graph["nodes"]
        .as_array_mut()
        .ok_or("graph nodes missing")?
        .push(node(
            "transparency-inclusion-proof.json",
            "transparency-inclusion-proof",
            "chio.transparency.receipt-inclusion-proof.v1",
            &inclusion_bytes,
        ));
    bundle.trust.trusted_checkpoint_signer_keys = vec![checkpoint_key.public_key()];
    resign_graph(bundle)
}

#[test]
fn cognition_market_qualified_profile() -> TestResult {
    verify(&build_bundle()?)
}

#[test]
fn cognition_market_qualified_profile_rejects_an_unselected_failed_facet() -> TestResult {
    let mut bundle = build_bundle()?;
    let selected_claim = COGNITION_MARKET_CLAIMS[3];

    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .retain(|claim| claim.get("claim_id").and_then(Value::as_str) == Some(selected_claim));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"] = json!([selected_claim]);
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;

    let report_bytes = bundle
        .artifacts
        .get("report.json")
        .ok_or("report missing")?;
    let signed: SignedExportEnvelope<FindingVerifierReport> = serde_json::from_slice(report_bytes)?;
    let mut report = signed.body;
    let unrelated = report
        .facets
        .iter_mut()
        .find(|facet| facet.facet == FindingFacetKind::ArtifactIntegrity)
        .ok_or("artifact-integrity facet missing")?;
    unrelated.outcome = FindingFacetOutcome::Failed;
    unrelated.reason = "contradicted by malformed optional evidence".to_string();
    report.report_id = compute_report_id(&report)?;
    let replacement = sign_export(report, &verifier_keypair())?;
    replace_graph_artifact(
        &mut bundle,
        "report.json",
        canonical_json_bytes(&replacement)?,
    )?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("a report with an unselected failed facet was accepted")?
        .to_string();
    assert!(
        error.contains("contains failed facet ArtifactIntegrity"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_every_claim_requires_artifact_integrity() -> TestResult {
    for selected_claim in COGNITION_MARKET_CLAIMS {
        let mut bundle = build_bundle()?;
        let mut claim_set: Value = serde_json::from_slice(
            bundle
                .artifacts
                .get("claim-set.json")
                .ok_or("claim set missing")?,
        )?;
        claim_set["claims"]
            .as_array_mut()
            .ok_or("claim rows missing")?
            .retain(|claim| claim.get("claim_id").and_then(Value::as_str) == Some(selected_claim));
        let claim_set_bytes = canonical_json_bytes(&claim_set)?;
        bundle.passport.claim_set_sha256 =
            replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

        let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
        policy["required_claims"] = json!([selected_claim]);
        bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
        let policy_bytes = bundle.verifier_policy_bytes.clone();
        bundle.passport.verifier_policy_sha256 =
            replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;

        let report_bytes = bundle
            .artifacts
            .get("report.json")
            .ok_or("report missing")?;
        let signed: SignedExportEnvelope<FindingVerifierReport> =
            serde_json::from_slice(report_bytes)?;
        let mut report = signed.body;
        let artifact_integrity = report
            .facets
            .iter_mut()
            .find(|facet| facet.facet == FindingFacetKind::ArtifactIntegrity)
            .ok_or("artifact-integrity facet missing")?;
        artifact_integrity.outcome = FindingFacetOutcome::Unavailable;
        artifact_integrity.reason = "artifact integrity was not evaluated".to_owned();
        report.report_id = compute_report_id(&report)?;
        let replacement = sign_export(report, &verifier_keypair())?;
        replace_graph_artifact(
            &mut bundle,
            "report.json",
            canonical_json_bytes(&replacement)?,
        )?;
        resign_graph(&mut bundle)?;

        let error = verify(&bundle)
            .err()
            .ok_or("a Finding claim without artifact integrity was accepted")?
            .to_string();
        assert!(
            error.contains("requires verified facet ArtifactIntegrity"),
            "unexpected error for {selected_claim}: {error}"
        );
    }
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_accepts_anchored_only_policy() -> TestResult {
    let mut bundle = build_bundle()?;
    add_transparency_anchor(&mut bundle)?;

    let report = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )?;
    assert_eq!(report.transparency_state, "trust_anchored");
    Ok(())
}

#[test]
fn cognition_market_deterministic_delivery_claim_loads_recipe_without_status() -> TestResult {
    let mut bundle = build_bundle()?;
    let selected_claim = COGNITION_MARKET_CLAIMS[0];

    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .retain(|claim| claim.get("claim_id").and_then(Value::as_str) == Some(selected_claim));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"] = json!([selected_claim]);
    policy["required_evidence_roles"] = json!(["report"]);
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;

    let removed_ids = bundle.evidence_graph["nodes"]
        .as_array()
        .ok_or("graph nodes missing")?
        .iter()
        .filter(|node| {
            node.get("schema").and_then(Value::as_str) == Some(FINDING_STATUS_PROOF_INPUT_SCHEMA_V1)
        })
        .filter_map(|node| node.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .collect::<Vec<_>>();
    bundle.evidence_graph["nodes"]
        .as_array_mut()
        .ok_or("graph nodes missing")?
        .retain(|node| {
            node.get("schema").and_then(Value::as_str) != Some(FINDING_STATUS_PROOF_INPUT_SCHEMA_V1)
        });
    bundle.evidence_graph["edges"]
        .as_array_mut()
        .ok_or("graph edges missing")?
        .retain(|edge| {
            !["from", "to"].iter().any(|field| {
                edge.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|id| removed_ids.iter().any(|removed| removed == id))
            })
        });
    bundle
        .artifacts
        .remove("attachments/status-proof-input.json");
    bundle.trust.status = None;
    resign_graph(&mut bundle)?;

    let report = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )?;
    assert!(report.accepted);
    assert_eq!(report.verified_claims, vec![selected_claim.to_string()]);
    assert_eq!(report.claim_results.len(), 1);
    assert_eq!(report.claim_results[0].claim_id, selected_claim);
    Ok(())
}

#[test]
fn cognition_market_profile_recipe_floor_loads_the_recipe_for_a_bond_claim() -> TestResult {
    let mut bundle = build_bundle()?;
    let selected_claim = COGNITION_MARKET_CLAIMS[3];

    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .retain(|claim| claim.get("claim_id").and_then(Value::as_str) == Some(selected_claim));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"] = json!([selected_claim]);
    policy["required_evidence_roles"] = json!(["report", "advisory-observation"]);
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;

    require_profile_facet(&mut bundle, FindingFacetKind::RecipeBinding)?;
    let recipe_ids = bundle.evidence_graph["nodes"]
        .as_array()
        .ok_or("graph nodes missing")?
        .iter()
        .filter(|node| {
            node.get("schema").and_then(Value::as_str)
                == Some(FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1)
        })
        .filter_map(|node| node.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .collect::<Vec<_>>();
    bundle.evidence_graph["nodes"]
        .as_array_mut()
        .ok_or("graph nodes missing")?
        .retain(|node| {
            node.get("schema").and_then(Value::as_str)
                != Some(FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1)
        });
    bundle.evidence_graph["edges"]
        .as_array_mut()
        .ok_or("graph edges missing")?
        .retain(|edge| {
            !["from", "to"].iter().any(|field| {
                edge.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|id| recipe_ids.iter().any(|recipe_id| recipe_id == id))
            })
        });
    bundle
        .artifacts
        .remove("attachments/replay-recipe-input.json");
    resign_graph(&mut bundle)?;

    let error = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )
    .err()
    .ok_or("profile-required recipe was not loaded for the bond claim")?
    .to_string();
    assert!(
        error.contains(FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_profile_status_floor_reaches_durable_store_for_delivery_claim() -> TestResult {
    let mut bundle = build_bundle()?;
    let selected_claim = COGNITION_MARKET_CLAIMS[0];

    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .retain(|claim| claim.get("claim_id").and_then(Value::as_str) == Some(selected_claim));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"] = json!([selected_claim]);
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;

    require_profile_facet(&mut bundle, FindingFacetKind::StatusLiveness)?;
    expiry_regressions::retract_report_finding(&mut bundle)?;
    resign_graph(&mut bundle)?;

    let error = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )
    .err()
    .ok_or("profile-required status liveness bypassed durable retraction state")?
    .to_string();
    assert!(
        error.contains("sticky retracted state"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_preserves_verified_transaction_claims() -> TestResult {
    const TRANSACTION_CLAIM: &str = "claim.transaction.passport_root_verified";
    let mut bundle = build_bundle()?;
    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .push(json!({
            "claim_id": TRANSACTION_CLAIM,
            "status": "verified",
            "required_evidence": [
                "transaction-passport.json",
                "evidence-graph.json",
                "verifier-policy.json"
            ],
            "evidence_refs": [
                "transaction-passport.json",
                "evidence-graph.json",
                "verifier-policy.json"
            ],
            "verifier_module": "chio-transaction-passport::minimal"
        }));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"]
        .as_array_mut()
        .ok_or("policy required claims missing")?
        .push(Value::String(TRANSACTION_CLAIM.to_string()));
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;
    resign_graph(&mut bundle)?;

    let report = verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )?;
    assert!(report.accepted);
    assert!(report
        .verified_claims
        .iter()
        .any(|claim| claim == TRANSACTION_CLAIM));
    assert!(report
        .claim_results
        .iter()
        .any(|claim| claim.claim_id == TRANSACTION_CLAIM && claim.status == "verified"));
    Ok(())
}

#[test]
fn cognition_market_root_accepts_an_independently_verified_risk_claim() -> TestResult {
    const RISK_CLAIM: &str = "claim.risk.comptroller_report_bound";
    let mut bundle = build_bundle()?;
    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .push(json!({
            "claim_id": RISK_CLAIM,
            "status": "verified",
            "required_evidence": ["risk-comptroller-report.json"],
            "evidence_refs": ["risk-comptroller-report.json"],
            "verifier_module": "chio-risk-comptroller"
        }));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    bundle.passport.claim_set_sha256 =
        replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;

    let mut policy: Value = serde_json::from_slice(&bundle.verifier_policy_bytes)?;
    policy["required_claims"]
        .as_array_mut()
        .ok_or("policy required claims missing")?
        .push(Value::String(RISK_CLAIM.to_string()));
    bundle.verifier_policy_bytes = canonical_json_bytes(&policy)?;
    let policy_bytes = bundle.verifier_policy_bytes.clone();
    bundle.passport.verifier_policy_sha256 =
        replace_graph_artifact(&mut bundle, "verifier-policy.json", policy_bytes)?;
    resign_graph(&mut bundle)?;

    assert!(verify_cognition_market_passport_artifacts(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
    )
    .is_err());
    let report = verify_cognition_market_passport_artifacts_with_external_claims(
        &bundle.passport,
        "transaction-passport.json".to_string(),
        &bundle.evidence_graph_bytes,
        &bundle.verifier_policy_bytes,
        &bundle.artifacts,
        &bundle.trust,
        &[RISK_CLAIM.to_string()],
    )?;
    assert!(report.accepted);
    assert!(!report
        .verified_claims
        .iter()
        .any(|claim| claim == RISK_CLAIM));
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_wrong_role_and_schema() -> TestResult {
    let mut wrong_role = build_bundle()?;
    let recipe_node = wrong_role.evidence_graph["nodes"]
        .as_array_mut()
        .and_then(|nodes| {
            nodes.iter_mut().find(|node| {
                node.get("schema").and_then(Value::as_str)
                    == Some(FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1)
            })
        })
        .ok_or("recipe node missing")?;
    recipe_node["role"] = Value::String("external-subject".to_string());
    resign_graph(&mut wrong_role)?;
    assert!(verify(&wrong_role).is_err());

    let mut wrong_schema = build_bundle()?;
    let status_node = wrong_schema.evidence_graph["nodes"]
        .as_array_mut()
        .and_then(|nodes| {
            nodes.iter_mut().find(|node| {
                node.get("schema").and_then(Value::as_str)
                    == Some(FINDING_STATUS_PROOF_INPUT_SCHEMA_V1)
            })
        })
        .ok_or("status node missing")?;
    status_node["schema"] = Value::String("chio.finding.status-proof-input.v9".to_string());
    resign_graph(&mut wrong_schema)?;
    assert!(verify(&wrong_schema).is_err());
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_wrong_digest() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle
        .artifacts
        .get_mut("attachments/status-proof-input.json")
        .ok_or("status attachment missing")?
        .push(b' ');
    assert!(verify(&bundle).is_err());
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_non_typed_report_encoding() -> TestResult {
    let mut bundle = build_bundle()?;
    let report_bytes = bundle
        .artifacts
        .get("report.json")
        .ok_or("report missing")?;
    let mut report: Value = serde_json::from_slice(report_bytes)?;
    let first_facet = report["body"]["facets"]
        .as_array_mut()
        .and_then(|facets| facets.first_mut())
        .ok_or("report facet missing")?;
    assert!(first_facet.get("evidence_refs").is_none());
    first_facet["evidence_refs"] = json!([]);
    replace_graph_artifact(&mut bundle, "report.json", canonical_json_bytes(&report)?)?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("alternate typed report encoding was accepted")?
        .to_string();
    assert!(
        error.contains("typed canonical encoding"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_substituted_attachment() -> TestResult {
    let mut bundle = build_bundle()?;
    let path = "attachments/replay-recipe-input.json";
    let old_id = sha256_hex(bundle.artifacts.get(path).ok_or("recipe missing")?);
    let replacement = recipe_bytes("ab")?;
    let replacement_id = sha256_hex(&replacement);
    bundle.artifacts.insert(path.to_string(), replacement);
    let recipe_node = bundle.evidence_graph["nodes"]
        .as_array_mut()
        .and_then(|nodes| {
            nodes
                .iter_mut()
                .find(|node| node.get("path").and_then(Value::as_str) == Some(path))
        })
        .ok_or("recipe node missing")?;
    recipe_node["id"] = Value::String(replacement_id.clone());
    recipe_node["sha256"] = Value::String(replacement_id.clone());
    for edge in bundle.evidence_graph["edges"]
        .as_array_mut()
        .ok_or("edges missing")?
    {
        if edge.get("to").and_then(Value::as_str) == Some(old_id.as_str()) {
            edge["to"] = Value::String(replacement_id.clone());
        }
    }
    resign_graph(&mut bundle)?;
    assert!(verify(&bundle).is_err());
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_recipe_for_another_profile() -> TestResult {
    let mut bundle = build_bundle()?;
    let status = bundle
        .artifacts
        .get("attachments/status-proof-input.json")
        .ok_or("status attachment missing")?
        .clone();
    let recipe = recipe_bytes_for_profile("bb", &SignedBodyRef::from_hex(&"33".repeat(32))?)?;
    let report = report_bytes(&recipe, &status)?;
    replace_graph_artifact(&mut bundle, "attachments/replay-recipe-input.json", recipe)?;
    replace_graph_artifact(&mut bundle, "report.json", report)?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("mismatched verifier profiles were accepted")?
        .to_string();
    assert!(
        error.contains("different verifier profiles"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_unpinned_profile() -> TestResult {
    let mut bundle = build_bundle()?;
    let status = bundle
        .artifacts
        .get("attachments/status-proof-input.json")
        .ok_or("status attachment missing")?
        .clone();
    let recipe = recipe_bytes_for_profile("bb", &SignedBodyRef::from_hex(&"33".repeat(32))?)?;
    let profile_id = bundle
        .trust
        .trusted_verifier_profile
        .body
        .profile_id
        .clone();
    let report = report_bytes_for_profile(
        &recipe,
        &status,
        &profile_id,
        &SignedBodyRef::from_hex(&"33".repeat(32))?,
    )?;
    replace_graph_artifact(&mut bundle, "attachments/replay-recipe-input.json", recipe)?;
    replace_graph_artifact(&mut bundle, "report.json", report)?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("unpinned verifier profile was accepted")?
        .to_string();
    assert!(
        error.contains("deployment-pinned verifier profile"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_mismatched_profile_id() -> TestResult {
    let mut bundle = build_bundle()?;
    let report_bytes = bundle
        .artifacts
        .get("report.json")
        .ok_or("report missing")?;
    let signed: SignedExportEnvelope<FindingVerifierReport> = serde_json::from_slice(report_bytes)?;
    let mut report = signed.body;
    report.verifier_profile_id = "ff".repeat(32);
    report.report_id = compute_report_id(&report)?;
    let replacement = sign_export(report, &verifier_keypair())?;
    replace_graph_artifact(
        &mut bundle,
        "report.json",
        canonical_json_bytes(&replacement)?,
    )?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("report naming another verifier profile was accepted")?
        .to_string();
    assert!(
        error.contains("names a different deployment-pinned verifier profile"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_an_unsupported_predicate_engine() -> TestResult {
    let mut bundle = build_bundle()?;
    replace_trusted_profile(&mut bundle, |profile| {
        profile.predicate_engine = "foreign-replay-v1".to_owned();
    })?;

    let error = verify(&bundle)
        .err()
        .ok_or("an unsupported predicate engine was accepted")?
        .to_string();
    assert!(
        error.contains("unsupported predicate engine"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_unsupported_receipt_semantics() -> TestResult {
    let mut bundle = build_bundle()?;
    replace_trusted_profile(&mut bundle, |profile| {
        profile.required_receipt_semantics = "chio.foreign_spend.v1".to_owned();
    })?;

    let error = verify(&bundle)
        .err()
        .ok_or("unsupported receipt semantics were accepted")?
        .to_string();
    assert!(
        error.contains("unsupported receipt semantics"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_unsupported_required_facets() -> TestResult {
    let mut bundle = build_bundle()?;
    require_profile_facet(&mut bundle, FindingFacetKind::KernelAndRevocationTrust)?;

    let error = verify(&bundle)
        .err()
        .ok_or("an unsupported required facet was accepted")?
        .to_string();
    assert!(
        error.contains("requires unsupported verifier features"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_enforces_required_facet_floor() -> TestResult {
    let mut bundle = build_bundle()?;
    require_profile_facet(&mut bundle, FindingFacetKind::SettledSpendBacking)?;
    let report_bytes = bundle
        .artifacts
        .get("report.json")
        .ok_or("report missing")?;
    let signed: SignedExportEnvelope<FindingVerifierReport> = serde_json::from_slice(report_bytes)?;
    let mut report = signed.body;
    let required = report
        .facets
        .iter_mut()
        .find(|facet| facet.facet == FindingFacetKind::SettledSpendBacking)
        .ok_or("settled-spend-backing facet missing")?;
    required.outcome = FindingFacetOutcome::Unavailable;
    required.reason = "trusted profile floor was not evaluated".to_string();
    report.report_id = compute_report_id(&report)?;
    let replacement = sign_export(report, &verifier_keypair())?;
    replace_graph_artifact(
        &mut bundle,
        "report.json",
        canonical_json_bytes(&replacement)?,
    )?;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("report below the trusted profile facet floor was accepted")?
        .to_string();
    assert!(
        error.contains("profile requires verified facet SettledSpendBacking"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_an_independent_facet_projection() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle
        .trust
        .trusted_verifier_profile
        .body
        .required_facets
        .push(FindingFacetKind::StatusLiveness);

    let error = verify(&bundle)
        .err()
        .ok_or("a facet projection detached from the pinned profile was accepted")?
        .to_string();
    assert!(
        error.contains("profile bytes do not match the deployment-pinned digest"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_unpinned_trust_root_snapshot() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle.trust.trusted_trust_root_snapshot_sha256 = "ab".repeat(32);

    let error = verify(&bundle)
        .err()
        .ok_or("report from an unpinned trust-root snapshot was accepted")?
        .to_string();
    assert!(
        error.contains("deployment-pinned trust-root snapshot"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_unpinned_resolution_inputs() -> TestResult {
    let mut wrong_resolver = build_bundle()?;
    wrong_resolver.trust.trusted_resolver_policy_sha256 = "ab".repeat(32);
    let resolver_error = verify(&wrong_resolver)
        .err()
        .ok_or("report from an unpinned resolver policy was accepted")?
        .to_string();
    assert!(
        resolver_error.contains("deployment-pinned resolver policy"),
        "unexpected error: {resolver_error}"
    );

    let mut wrong_time = build_bundle()?;
    wrong_time.trust.trusted_time_input_sha256 = "cd".repeat(32);
    let time_error = verify(&wrong_time)
        .err()
        .ok_or("report from an unpinned trusted-time input was accepted")?
        .to_string();
    assert!(
        time_error.contains("deployment-pinned trusted-time input"),
        "unexpected error: {time_error}"
    );
    Ok(())
}

#[test]
fn cognition_market_claim_set_subject_must_match_the_signed_report() -> TestResult {
    for (field, replacement, expected_error) in [
        (
            "id",
            "ab".repeat(32),
            "names a different Finding than the signed verifier report",
        ),
        (
            "artifact_sha256",
            "cd".repeat(32),
            "subject artifact digest does not match the signed verifier report",
        ),
    ] {
        let mut bundle = build_bundle()?;
        let mut claim_set: Value = serde_json::from_slice(
            bundle
                .artifacts
                .get("claim-set.json")
                .ok_or("claim set missing")?,
        )?;
        claim_set["subject"][field] = Value::String(replacement);
        let claim_set_bytes = canonical_json_bytes(&claim_set)?;
        bundle.passport.claim_set_sha256 =
            replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;
        resign_graph(&mut bundle)?;

        let error = verify(&bundle)
            .err()
            .ok_or("ClaimSet with a mismatched Finding subject was accepted")?
            .to_string();
        assert!(
            error.contains(expected_error),
            "unexpected error for subject {field}: {error}"
        );
    }
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_enforces_verifier_signer_lifecycle() -> TestResult {
    let mut wrong_epoch = build_bundle()?;
    replace_trusted_profile(&mut wrong_epoch, |profile| {
        profile.verifier_report_signer.key_epoch = 2;
    })?;
    let epoch_error = verify(&wrong_epoch)
        .err()
        .ok_or("wrong verifier key epoch was accepted")?
        .to_string();
    assert!(
        epoch_error.contains("key epoch"),
        "unexpected error: {epoch_error}"
    );

    let mut expired = build_bundle()?;
    replace_trusted_profile(&mut expired, |profile| {
        profile.verifier_report_signer.valid_until = CHECKED_AT;
    })?;
    let lifecycle_error = verify(&expired)
        .err()
        .ok_or("expired verifier signer was accepted")?
        .to_string();
    assert!(
        lifecycle_error.contains("signer lifecycle"),
        "unexpected error: {lifecycle_error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_revoked_verifier_signer() -> TestResult {
    let mut bundle = build_bundle()?;
    let mut status = bundle
        .trust
        .verifier_authority_status
        .signed_status
        .body
        .clone();
    status.revoked_from = Some(CHECKED_AT);
    bundle.trust.verifier_authority_status.signed_status =
        sign_export(status, &Keypair::from_seed(&[10_u8; 32]))?;

    let error = verify(&bundle)
        .err()
        .ok_or("report signed by a revoked verifier key was accepted")?
        .to_string();
    assert!(
        error.contains("after verifier-key revocation"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_self_signed_verifier_status() -> TestResult {
    let mut bundle = build_bundle()?;
    let verifier = verifier_keypair();
    let status = bundle
        .trust
        .verifier_authority_status
        .signed_status
        .body
        .clone();
    bundle.trust.verifier_authority_status.signed_status = sign_export(status, &verifier)?;
    bundle.trust.verifier_authority_status.status_authority.key = verifier.public_key().id();

    let error = verify(&bundle)
        .err()
        .ok_or("self-signed verifier status was accepted")?
        .to_string();
    assert!(
        error.contains("must be independent from the verifier signer"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_verifier_as_passport_signer() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle.trust.trusted_passport_signer_keys = vec![verifier_keypair().public_key()];

    let error = verify(&bundle)
        .err()
        .ok_or("finding verifier was accepted as a passport signer")?
        .to_string();
    assert!(
        error.contains("passport signer and finding verifier authorities must be distinct"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_verifier_as_operator_status_authority() -> TestResult
{
    let mut bundle = build_bundle()?;
    bundle
        .trust
        .status
        .as_mut()
        .ok_or("status trust missing")?
        .operator_authority_status
        .status_authority
        .key = bundle.trust.finding_verifier_authority.clone();

    let error = verify(&bundle)
        .err()
        .ok_or("finding verifier was accepted as the operator-status authority")?
        .to_string();
    assert!(
        error.contains(
            "status-operator standing authority and finding verifier authority must be distinct"
        ),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_revoked_status_operator_standing() -> TestResult {
    let mut bundle = build_bundle()?;
    let status_trust = bundle.trust.status.as_mut().ok_or("status trust missing")?;
    let mut standing = status_trust
        .operator_authority_status
        .signed_status
        .body
        .clone();
    standing.revoked_from = Some(CHECKED_AT);
    status_trust.operator_authority_status.signed_status =
        sign_export(standing, &Keypair::from_seed(&[10_u8; 32]))?;

    let error = verify(&bundle)
        .err()
        .ok_or("status proof signed by a revoked operator was accepted")?
        .to_string();
    assert!(
        error.contains("after status-operator key revocation"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_an_expired_status_authority() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle
        .trust
        .verifier_authority_status
        .status_authority
        .valid_until = CHECKED_AT;

    let error = verify(&bundle)
        .err()
        .ok_or("expired verifier status authority was accepted")?
        .to_string();
    assert!(
        error.contains("not live at the current trusted verification time"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_backdated_report_after_revocation() -> TestResult {
    let mut bundle = build_bundle()?;
    let mut status = bundle
        .trust
        .verifier_authority_status
        .signed_status
        .body
        .clone();
    status.revoked_from = Some(CHECKED_AT + 1);
    status.observed_at = CHECKED_AT + 2;
    bundle.trust.verifier_authority_status.signed_status =
        sign_export(status, &Keypair::from_seed(&[10_u8; 32]))?;
    set_authority_status_checked_at(&mut bundle, CHECKED_AT + 2);

    let error = verify(&bundle)
        .err()
        .ok_or("backdated report under a subsequently revoked key was accepted")?
        .to_string();
    assert!(
        error.contains("unanchored signed verifier report"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_backdated_report_after_key_expiry() -> TestResult {
    let mut bundle = build_bundle()?;
    replace_trusted_profile(&mut bundle, |profile| {
        profile.verifier_report_signer.valid_until = CHECKED_AT + 1;
    })?;
    let mut status = bundle
        .trust
        .verifier_authority_status
        .signed_status
        .body
        .clone();
    status.observed_at = CHECKED_AT + 2;
    bundle.trust.verifier_authority_status.signed_status =
        sign_export(status, &Keypair::from_seed(&[10_u8; 32]))?;
    set_authority_status_checked_at(&mut bundle, CHECKED_AT + 2);

    let error = verify(&bundle)
        .err()
        .ok_or("backdated report under an expired key was accepted")?
        .to_string();
    assert!(
        error.contains("after verifier-key expiration"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_a_stale_status_clock() -> TestResult {
    let mut bundle = build_bundle()?;
    set_authority_status_checked_at(&mut bundle, CHECKED_AT + 1);

    let error = verify(&bundle)
        .err()
        .ok_or("status proof using an older clock was accepted")?
        .to_string();
    assert!(
        error.contains("current trusted verification time"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_durable_status_rollback() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle
        .trust
        .status
        .as_mut()
        .ok_or("status trust missing")?
        .status_store = Arc::new(TestStatusStore::with_floor(2));

    let error = verify(&bundle)
        .err()
        .ok_or("durable status rollback was accepted")?
        .to_string();
    assert!(
        error.contains("status epoch rollback"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_persists_authenticated_inclusion_before_denying() -> TestResult {
    let mut bundle = build_bundle()?;
    let status_path = "attachments/status-proof-input.json";
    let status = status_proof_bytes_for(true)?;
    let recipe = bundle
        .artifacts
        .get("attachments/replay-recipe-input.json")
        .ok_or("recipe attachment missing")?
        .clone();
    let report = report_bytes(&recipe, &status)?;
    replace_graph_artifact(&mut bundle, status_path, status)?;
    replace_graph_artifact(&mut bundle, "report.json", report)?;
    let status_store = Arc::new(TestStatusStore::default());
    bundle
        .trust
        .status
        .as_mut()
        .ok_or("status trust missing")?
        .status_store = status_store.clone();
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("a retracted Finding was accepted")?
        .to_string();
    assert!(
        error.contains("finding is retracted"),
        "unexpected error: {error}"
    );
    let state = status_store
        .state
        .lock()
        .map_err(|_| "test status trust lock poisoned")?;
    assert!(state.retracted_findings.contains(FINDING_ID));
    assert_eq!(state.floor.as_ref().map(|floor| floor.2), Some(1));
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_sticky_retraction() -> TestResult {
    let mut bundle = build_bundle()?;
    bundle
        .trust
        .status
        .as_mut()
        .ok_or("status trust missing")?
        .status_store = Arc::new(TestStatusStore::with_retracted(FINDING_ID));

    let error = verify(&bundle)
        .err()
        .ok_or("sticky retraction was accepted")?
        .to_string();
    assert!(
        error.contains("sticky retracted state"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cognition_market_qualified_profile_rejects_extra_finding_claim() -> TestResult {
    let mut bundle = build_bundle()?;
    let mut claim_set: Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("claim-set.json")
            .ok_or("claim set missing")?,
    )?;
    claim_set["claims"]
        .as_array_mut()
        .ok_or("claim rows missing")?
        .push(json!({
                "claim_id": "claim.finding.unqualified",
                "status": "verified",
                "required_evidence": ["report.json"],
                "evidence_refs": ["report.json"],
                "verifier_module": "chio-finding-verifier"
        }));
    let claim_set_bytes = canonical_json_bytes(&claim_set)?;
    let claim_set_id = replace_graph_artifact(&mut bundle, "claim-set.json", claim_set_bytes)?;
    bundle.passport.claim_set_sha256 = claim_set_id;
    resign_graph(&mut bundle)?;

    let error = verify(&bundle)
        .err()
        .ok_or("unqualified Finding claim was accepted")?
        .to_string();
    assert!(
        error.contains("unqualified Finding claim"),
        "unexpected error: {error}"
    );
    Ok(())
}

include!("cognition_market/delivery_transaction_regressions.rs");
include!("cognition_market/review_thread_regressions.rs");
#[path = "cognition_market/profile_expiry_regression.rs"]
mod expiry_regressions;
#[path = "cognition_market/profile_governance_regressions.rs"]
mod profile_governance_regressions;
