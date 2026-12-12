use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chio_core::federation::open_admission::{
    validate_federated_open_admission_policy, FederatedOpenAdmissionPolicyArtifact,
    SignedFederatedOpenAdmissionPolicy,
};
use chio_core::listing::GenericTrustAdmissionClass;
use chio_core::{sha256_hex, PublicKey};
use serde::{Deserialize, Serialize};

use crate::CliError;

const MAX_REGISTRY_BYTES: usize = 64 * 1024 * 1024;

pub const FEDERATION_ADMISSION_POLICY_RECORD_SCHEMA: &str =
    "chio.permissionless-federation-policy.v1";
pub const FEDERATION_ADMISSION_POLICY_REGISTRY_VERSION: &str =
    "chio.permissionless-federation-policy-registry.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionRateLimit {
    pub max_requests: u32,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionAntiSybilControls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<FederationAdmissionRateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_of_work_bits: Option<u8>,
    #[serde(default)]
    pub bond_backed_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionPolicyRecord {
    pub schema: String,
    pub published_at: u64,
    pub policy: SignedFederatedOpenAdmissionPolicy,
    #[serde(default)]
    pub anti_sybil: FederationAdmissionAntiSybilControls,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_reputation_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionPolicyRegistry {
    pub version: String,
    #[serde(default)]
    pub policies: BTreeMap<String, FederationAdmissionPolicyRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionPolicyListResponse {
    pub configured: bool,
    pub count: usize,
    pub policies: Vec<FederationAdmissionPolicyRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionPolicyDeleteResponse {
    pub policy_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionEvaluationRequest {
    pub policy_id: String,
    pub subject_key: String,
    pub requested_admission_class: GenericTrustAdmissionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_of_work_nonce: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionRateLimitStatus {
    pub limit: u32,
    pub window_seconds: u64,
    pub remaining: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederationAdmissionEvaluationResponse {
    pub policy_id: String,
    pub subject_key: String,
    pub requested_admission_class: GenericTrustAdmissionClass,
    pub accepted: bool,
    pub decision_reason: String,
    pub proof_of_work_required: bool,
    pub proof_of_work_verified: bool,
    pub bond_backed_required: bool,
    pub bond_backed_satisfied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_reputation_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_reputation_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<FederationAdmissionRateLimitStatus>,
}

/// The keys a federation open-admission policy may be signed by, from
/// `--trusted-federation-admission-policy-key`. An empty set accepts no
/// policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedFederationAdmissionPolicyKeys(Vec<PublicKey>);

impl TrustedFederationAdmissionPolicyKeys {
    /// The set of `keys`, deduplicated, first occurrence kept.
    #[must_use]
    pub fn new(keys: Vec<PublicKey>) -> Self {
        let mut unique: Vec<PublicKey> = Vec::with_capacity(keys.len());
        for key in keys {
            if !unique.contains(&key) {
                unique.push(key);
            }
        }
        Self(unique)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn contains(&self, key: &PublicKey) -> bool {
        self.0.contains(key)
    }
}

impl Default for FederationAdmissionPolicyRegistry {
    fn default() -> Self {
        Self {
            version: FEDERATION_ADMISSION_POLICY_REGISTRY_VERSION.to_string(),
            policies: BTreeMap::new(),
        }
    }
}

impl FederationAdmissionPolicyRegistry {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match crate::signed_input::read_bounded_with_limit(path, MAX_REGISTRY_BYTES) {
            Ok(bytes) => {
                let mut registry: Self =
                    chio_core::canonical::UntrustedJsonText::from_wire(&bytes, MAX_REGISTRY_BYTES)
                        .and_then(|input| input.decode_signed())?;
                if registry.version != FEDERATION_ADMISSION_POLICY_REGISTRY_VERSION {
                    return Err(CliError::cli_other_error(format!(
                        "unsupported federation admission policy registry version: {}",
                        registry.version
                    )));
                }
                registry.version = FEDERATION_ADMISSION_POLICY_REGISTRY_VERSION.to_string();
                for (policy_id, record) in &registry.policies {
                    if policy_id != &record.policy.body.policy_id {
                        return Err(CliError::cli_other_error(
                            "federation policy map key must match signed policy body policy_id"
                                .to_string(),
                        ));
                    }
                    verify_federation_admission_policy_record_integrity(record)?;
                }
                Ok(registry)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(CliError::Io(error)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn get(&self, policy_id: &str) -> Option<&FederationAdmissionPolicyRecord> {
        self.policies.get(policy_id)
    }

    /// Store `record` when its signer is in `trusted` and it is intact.
    pub fn upsert(
        &mut self,
        record: FederationAdmissionPolicyRecord,
        trusted: &TrustedFederationAdmissionPolicyKeys,
    ) -> Result<(), CliError> {
        verify_federation_admission_policy_record(&record, trusted)?;
        self.policies
            .insert(record.policy.body.policy_id.clone(), record);
        Ok(())
    }

    pub fn remove(&mut self, policy_id: &str) -> bool {
        self.policies.remove(policy_id).is_some()
    }
}

/// Accept a federation admission policy record: its signer must be in
/// `trusted`, then the integrity check must pass. The pin runs first, so an
/// untrusted signer costs no signature work. This is the only check that may
/// be used to store or evaluate a policy.
pub fn verify_federation_admission_policy_record(
    record: &FederationAdmissionPolicyRecord,
    trusted: &TrustedFederationAdmissionPolicyKeys,
) -> Result<(), CliError> {
    if trusted.is_empty() {
        return Err(CliError::cli_other_error(
            "federation_admission_policy_trusted_signers_unconfigured: no \
             --trusted-federation-admission-policy-key is configured; every federation admission \
             policy is refused"
                .to_string(),
        ));
    }
    if !trusted.contains(&record.policy.signer_key) {
        return Err(CliError::cli_other_error(format!(
            "federation_admission_policy_signer_untrusted: federation admission policy signer {} \
             is not a trusted signer",
            record.policy.signer_key.to_hex()
        )));
    }
    verify_federation_admission_policy_record_integrity(record)
}

/// Schema, signature under the key the record carries, policy rules and
/// anti-Sybil controls. Proves only that the record was not altered after
/// signing; it does not make the policy trusted.
pub(crate) fn verify_federation_admission_policy_record_integrity(
    record: &FederationAdmissionPolicyRecord,
) -> Result<(), CliError> {
    if record.schema != FEDERATION_ADMISSION_POLICY_RECORD_SCHEMA {
        return Err(CliError::cli_other_error(format!(
            "unsupported federation admission policy schema: {}",
            record.schema
        )));
    }
    if !record.policy.verify_signature(&record.policy.signer_key)? {
        return Err(CliError::cli_other_error(
            "federation admission policy signature verification failed".to_string(),
        ));
    }
    validate_federated_open_admission_policy(&record.policy.body)
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    validate_anti_sybil_controls(&record.anti_sybil, &record.policy.body)?;
    if let Some(score) = record.minimum_reputation_score {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err(CliError::cli_other_error(
                "minimum_reputation_score must be between 0.0 and 1.0".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn verify_admission_proof_of_work(
    policy_id: &str,
    subject_key: &str,
    nonce: &str,
    difficulty_bits: u8,
) -> bool {
    if difficulty_bits == 0 || nonce.trim().is_empty() {
        return false;
    }
    let digest = sha256_hex(format!("{policy_id}:{subject_key}:{nonce}").as_bytes());
    leading_zero_bits(&digest) >= u32::from(difficulty_bits)
}

fn validate_anti_sybil_controls(
    controls: &FederationAdmissionAntiSybilControls,
    policy: &FederatedOpenAdmissionPolicyArtifact,
) -> Result<(), CliError> {
    if let Some(limit) = controls.rate_limit.as_ref() {
        if limit.max_requests == 0 {
            return Err(CliError::cli_other_error(
                "anti_sybil.rate_limit.max_requests must be non-zero".to_string(),
            ));
        }
        if limit.window_seconds == 0 {
            return Err(CliError::cli_other_error(
                "anti_sybil.rate_limit.window_seconds must be non-zero".to_string(),
            ));
        }
    }
    if let Some(bits) = controls.proof_of_work_bits {
        if bits == 0 || bits > 24 {
            return Err(CliError::cli_other_error(
                "anti_sybil.proof_of_work_bits must be between 1 and 24".to_string(),
            ));
        }
    }
    if controls.bond_backed_only
        && !policy
            .allowed_admission_classes
            .contains(&GenericTrustAdmissionClass::BondBacked)
    {
        return Err(CliError::cli_other_error(
            "bond_backed_only requires the signed policy to allow bond_backed admission"
                .to_string(),
        ));
    }
    Ok(())
}

fn leading_zero_bits(hex_digest: &str) -> u32 {
    let mut bits = 0_u32;
    for ch in hex_digest.chars() {
        let Some(value) = ch.to_digit(16) else {
            break;
        };
        if value == 0 {
            bits += 4;
            continue;
        }
        bits += value.leading_zeros().saturating_sub(28);
        break;
    }
    bits
}

#[cfg(test)]
mod federation_policy_error_tests {
    use super::*;
    use chio_core::crypto::Keypair;
    use chio_core::federation::{
        artifacts::{FederationArtifactKind, FederationArtifactReference},
        open_admission::{
            FederatedOpenAdmissionPolicyArtifact, CHIO_FEDERATION_OPEN_ADMISSION_POLICY_SCHEMA,
        },
    };
    use chio_test_support::prelude::*;

    fn assert_cli_other_error(error: CliError, expected_message: &str) {
        match error {
            CliError::Chio(chio) => {
                assert_eq!(chio.code().as_str(), "urn:chio:error:cli:other");
                assert_eq!(chio.domain().as_str(), "cli");
                assert!(
                    chio.to_string().contains(expected_message),
                    "message: {chio}",
                );
            }
            other => panic!("expected registry-backed CLI error, got {other:?}"),
        }
    }

    fn reference(
        kind: FederationArtifactKind,
        schema: &str,
        artifact_id: &str,
    ) -> FederationArtifactReference {
        FederationArtifactReference {
            kind,
            schema: schema.to_string(),
            artifact_id: artifact_id.to_string(),
            operator_id: "operator-alpha".to_string(),
            sha256: "ab".repeat(32),
            uri: Some(format!("https://operator.example/{artifact_id}")),
        }
    }

    fn signer() -> Keypair {
        Keypair::from_seed(&[41; 32])
    }

    fn trusted() -> TrustedFederationAdmissionPolicyKeys {
        TrustedFederationAdmissionPolicyKeys::new(vec![signer().public_key()])
    }

    fn signed_record() -> FederationAdmissionPolicyRecord {
        signed_record_with(&signer(), "open-admission-alpha")
    }

    fn signed_record_with(keypair: &Keypair, policy_id: &str) -> FederationAdmissionPolicyRecord {
        let artifact = FederatedOpenAdmissionPolicyArtifact {
            schema: CHIO_FEDERATION_OPEN_ADMISSION_POLICY_SCHEMA.to_string(),
            policy_id: policy_id.to_string(),
            issued_at: 1_700_000_000,
            namespace: "chio://federation/open".to_string(),
            governing_operator_id: "operator-alpha".to_string(),
            allowed_admission_classes: vec![GenericTrustAdmissionClass::PublicUntrusted],
            stake_requirements: Vec::new(),
            governing_charter_ref: reference(
                FederationArtifactKind::GovernanceCharter,
                "chio.governance-charter.v1",
                "charter-alpha",
            ),
            fee_schedule_ref: reference(
                FederationArtifactKind::OpenMarketFeeSchedule,
                "chio.open-market-fee-schedule.v1",
                "fees-alpha",
            ),
            explicit_local_review_required: true,
            visibility_only_without_activation: true,
            note: None,
        };
        let policy = SignedFederatedOpenAdmissionPolicy::sign(artifact, keypair).test_unwrap();
        FederationAdmissionPolicyRecord {
            schema: FEDERATION_ADMISSION_POLICY_RECORD_SCHEMA.to_string(),
            published_at: 1_700_000_100,
            policy,
            anti_sybil: FederationAdmissionAntiSybilControls::default(),
            minimum_reputation_score: None,
            note: None,
        }
    }

    fn temp_registry_path() -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .test_unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "chio-federation-admission-policy-registry-{nonce}.json"
        ))
    }

    #[test]
    fn invalid_record_schema_uses_cli_registry_domain() {
        let mut record = signed_record();
        record.schema = "unsupported".to_string();

        let error =
            verify_federation_admission_policy_record(&record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "unsupported federation admission policy schema");
    }

    #[test]
    fn invalid_reputation_score_uses_cli_registry_domain() {
        let mut record = signed_record();
        record.minimum_reputation_score = Some(1.1);

        let error =
            verify_federation_admission_policy_record(&record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "minimum_reputation_score");
    }

    #[test]
    fn invalid_anti_sybil_controls_use_cli_registry_domain() {
        let mut record = signed_record();
        record.anti_sybil.proof_of_work_bits = Some(25);

        let error =
            verify_federation_admission_policy_record(&record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "anti_sybil.proof_of_work_bits");
    }

    #[test]
    fn load_rejects_policy_map_key_that_differs_from_signed_policy_id() {
        let path = temp_registry_path();
        let mut registry = FederationAdmissionPolicyRegistry::default();
        registry
            .policies
            .insert("open-admission-alias".to_string(), signed_record());
        fs::write(&path, serde_json::to_vec_pretty(&registry).test_unwrap()).test_unwrap();

        let result = FederationAdmissionPolicyRegistry::load(&path);
        let _ = fs::remove_file(&path);
        let error = result.test_unwrap_err();

        assert_cli_other_error(
            error,
            "federation policy map key must match signed policy body policy_id",
        );
    }
    fn assert_registry_unchanged(registry: &FederationAdmissionPolicyRegistry) {
        assert!(
            registry.policies.is_empty(),
            "a refused upsert changed the registry"
        );
    }

    #[test]
    fn upsert_accepts_trusted_signer() {
        let mut registry = FederationAdmissionPolicyRegistry::default();

        registry.upsert(signed_record(), &trusted()).test_unwrap();

        assert!(registry.get("open-admission-alpha").is_some());
    }

    #[test]
    fn upsert_refuses_untrusted_signer() {
        let mut registry = FederationAdmissionPolicyRegistry::default();
        let other = Keypair::from_seed(&[42; 32]);
        let record = signed_record_with(&other, "open-admission-alpha");

        let error = registry.upsert(record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "federation_admission_policy_signer_untrusted");
        assert_registry_unchanged(&registry);
    }

    #[test]
    fn upsert_refuses_when_no_signer_is_trusted() {
        let mut registry = FederationAdmissionPolicyRegistry::default();
        let none = TrustedFederationAdmissionPolicyKeys::default();

        let error = registry.upsert(signed_record(), &none).test_unwrap_err();

        assert_cli_other_error(
            error,
            "federation_admission_policy_trusted_signers_unconfigured",
        );
        assert_registry_unchanged(&registry);
    }

    #[test]
    fn pin_is_checked_before_signature() {
        let other = Keypair::from_seed(&[42; 32]);
        let mut record = signed_record_with(&other, "open-admission-alpha");
        record.policy.body.namespace = "chio://federation/tampered".to_string();
        assert!(verify_federation_admission_policy_record_integrity(&record).is_err());

        let error =
            verify_federation_admission_policy_record(&record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "federation_admission_policy_signer_untrusted");
    }

    #[test]
    fn integrity_check_alone_does_not_trust() {
        let other = Keypair::from_seed(&[42; 32]);
        let record = signed_record_with(&other, "open-admission-alpha");

        verify_federation_admission_policy_record_integrity(&record).test_unwrap();
        let error =
            verify_federation_admission_policy_record(&record, &trusted()).test_unwrap_err();

        assert_cli_other_error(error, "federation_admission_policy_signer_untrusted");
    }

    #[test]
    fn trusted_keys_are_deduplicated_in_order() {
        let first = signer().public_key();
        let second = Keypair::from_seed(&[42; 32]).public_key();
        let keys =
            TrustedFederationAdmissionPolicyKeys::new(vec![first.clone(), second.clone(), first]);

        assert_eq!(
            keys,
            TrustedFederationAdmissionPolicyKeys::new(vec![signer().public_key(), second])
        );
        assert!(!keys.is_empty());
    }

    #[test]
    fn load_keeps_policies_from_unpinned_signer_readable_and_deletable() {
        let path = temp_registry_path();
        let unpinned = Keypair::from_seed(&[43; 32]);
        let mut registry = FederationAdmissionPolicyRegistry::default();
        registry.policies.insert(
            "open-admission-unpinned".to_string(),
            signed_record_with(&unpinned, "open-admission-unpinned"),
        );
        registry.save(&path).test_unwrap();

        let loaded = FederationAdmissionPolicyRegistry::load(&path);
        let mut loaded = match loaded {
            Ok(loaded) => loaded,
            Err(error) => {
                let _ = fs::remove_file(&path);
                panic!("registry with an unpinned signer must still load: {error}");
            }
        };
        assert!(loaded.get("open-admission-unpinned").is_some());
        let unpinned_record = loaded.get("open-admission-unpinned").cloned().test_unwrap();
        let refused = verify_federation_admission_policy_record(&unpinned_record, &trusted());
        assert!(loaded.remove("open-admission-unpinned"));
        let saved = loaded.save(&path);
        let reloaded = FederationAdmissionPolicyRegistry::load(&path);
        let _ = fs::remove_file(&path);

        assert_cli_other_error(
            refused.test_unwrap_err(),
            "federation_admission_policy_signer_untrusted",
        );
        saved.test_unwrap();
        assert!(reloaded.test_unwrap().policies.is_empty());
    }
}
