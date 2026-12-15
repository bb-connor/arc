use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};

use super::transaction_error::{
    artifact_schema_invalid, verifier_context_invalid, verifier_feature_unsupported,
};
use super::CliError;
use chio_egress_contract::HttpEgressContract;

const TRANSACTION_TRUSTED_ROOT_KEYS_ENV: &str = "CHIO_TRANSACTION_TRUSTED_ROOT_KEYS";
const TRANSACTION_TRUSTED_CHECKPOINT_KEYS_ENV: &str = "CHIO_TRANSACTION_TRUSTED_CHECKPOINT_KEYS";
const FINDING_VERIFIER_AUTHORITY_KEY_ENV: &str = "CHIO_FINDING_VERIFIER_AUTHORITY_KEY";
const FINDING_PURCHASE_AUTHORITY_KEY_ENV: &str = "CHIO_FINDING_PURCHASE_AUTHORITY_KEY";
const FINDING_PURCHASE_AUTHORITY_STATUS_PATH_ENV: &str =
    "CHIO_FINDING_PURCHASE_AUTHORITY_STATUS_PATH";
const FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV: &str =
    "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY";
const FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH_ENV: &str =
    "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH";
const FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH_ENV: &str =
    "CHIO_FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH";
const FINDING_VERIFIER_PROFILE_REF_ENV: &str = "CHIO_FINDING_VERIFIER_PROFILE_REF";
/// Pinned Finding issuer keys, enrolled under the role of the Finding schema.
const FINDING_ISSUER_KEYS_ENV: &str = "CHIO_FINDING_ISSUER_KEYS";
/// Pinned authority-status signer keys, enrolled under the role of the
/// authority-status schema.
const FINDING_STATUS_AUTHORITY_KEYS_ENV: &str = "CHIO_FINDING_STATUS_AUTHORITY_KEYS";
/// Pinned status-operator keys, enrolled under the role of the status-epoch
/// schema. Read only when the status-liveness facet is required.
const FINDING_STATUS_OPERATOR_KEYS_ENV: &str = "CHIO_FINDING_STATUS_OPERATOR_KEYS";
const FINDING_VERIFIER_PROFILE_PATH_ENV: &str = "CHIO_FINDING_VERIFIER_PROFILE_PATH";
const FINDING_TRUST_ROOT_SNAPSHOT_SHA256_ENV: &str = "CHIO_FINDING_TRUST_ROOT_SNAPSHOT_SHA256";
const FINDING_RESOLVER_POLICY_SHA256_ENV: &str = "CHIO_FINDING_RESOLVER_POLICY_SHA256";
const FINDING_TRUSTED_TIME_INPUT_SHA256_ENV: &str = "CHIO_FINDING_TRUSTED_TIME_INPUT_SHA256";
const FINDING_VERIFIER_AUTHORITY_STATUS_PATH_ENV: &str =
    "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_PATH";
const FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV: &str =
    "CHIO_FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH";
const FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT_ENV: &str =
    "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT";
const FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS_ENV: &str =
    "CHIO_FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS";
const FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH_ENV: &str =
    "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH";
const FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256_ENV: &str =
    "CHIO_FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256";
const FINDING_STATUS_OPERATOR_AUTHORITY_STATUS_PATH_ENV: &str =
    "CHIO_FINDING_STATUS_OPERATOR_AUTHORITY_STATUS_PATH";
const FINDING_STATUS_AUTHORITY_DATABASE_PATH_ENV: &str =
    "CHIO_FINDING_STATUS_AUTHORITY_DATABASE_PATH";
const FINDING_STATUS_AUTHORITY_LOCK_ROOT_ENV: &str = "CHIO_FINDING_STATUS_AUTHORITY_LOCK_ROOT";
const FINDING_STATUS_NOW_UNIX_SECONDS_ENV: &str = "CHIO_FINDING_STATUS_NOW_UNIX_SECONDS";
const FINDING_STATUS_MAX_AGE_SECONDS_ENV: &str = "CHIO_FINDING_STATUS_MAX_AGE_SECONDS";
const FINDING_STATUS_AUTHORIZATION_MAX_BYTES: usize = 64 * 1024;
const FINDING_VERIFIER_AUTHORITY_STATUS_MAX_BYTES: usize = 64 * 1024;
const FINDING_AUTHORITY_POLICY_MAX_BYTES: usize = 64 * 1024;
const FINDING_VERIFIER_PROFILE_MAX_BYTES: usize = 256 * 1024;
const SWARM_TRUSTED_WITNESS_KEYS_ENV: &str = "CHIO_SWARM_TRUSTED_WITNESS_KEYS";
const PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS";
const PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS";
const PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS";
const PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_AUTHORITY_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_AUTHORITY_KEYS";
const PUBLIC_SETTLEMENT_TRUSTED_OPERATORS_ENV: &str = "CHIO_PUBLIC_SETTLEMENT_TRUSTED_OPERATORS";
const PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS_ENV: &str = "CHIO_PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS";
const PUBLIC_SETTLEMENT_MAINNET_BLOCKED_ENV: &str = "CHIO_PUBLIC_SETTLEMENT_MAINNET_BLOCKED";
const PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS";
const PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON";
const PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL";
const PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS";
const PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID";
const PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH";
const PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH";
const PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH";

fn optional_u64_from_env(env_name: &str) -> Result<Option<u64>, CliError> {
    match std::env::var(env_name) {
        Ok(value) => value.trim().parse::<u64>().map(Some).map_err(|error| {
            verifier_context_invalid(format!("{env_name} must be a u64: {error}"))
        }),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn require_independent_profile_authorities(
    governance: &chio_core_types::crypto::KeyId,
    verifier: &chio_core_types::crypto::KeyId,
) -> Result<(), CliError> {
    if governance == verifier {
        return Err(verifier_context_invalid(format!(
            "{FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV} must differ from {FINDING_VERIFIER_AUTHORITY_KEY_ENV}"
        )));
    }
    Ok(())
}

fn validate_cli_finding_verifier_profile(
    profile: &chio_finding::FindingChallengeVerifierProfile,
) -> Result<(), CliError> {
    chio_finding_verifier::validate_supported_finding_verifier_profile(profile).map_err(|error| {
        verifier_feature_unsupported(format!(
            "{FINDING_VERIFIER_PROFILE_PATH_ENV} requires unsupported verifier behavior: {error}"
        ))
    })
}

pub(super) fn cognition_market_proof_trust_from_env(
    trusted_passport_signer_keys: &[chio_core_types::PublicKey],
    trusted_checkpoint_signer_keys: &[chio_core_types::PublicKey],
    status_claim_selected: bool,
    purchase_claim_selected: bool,
) -> Result<chio_control_plane::transaction_passport::CognitionMarketProofTrust, CliError> {
    let governance_keys = required_public_keys_from_env(
        FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV,
        "Finding profile governance authority",
    )?;
    if governance_keys.len() != 1 {
        return Err(verifier_context_invalid(format!(
            "{FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV} must contain exactly one public key"
        )));
    }
    let profile_governance_key = governance_keys.into_iter().next().ok_or_else(|| {
        verifier_context_invalid("Finding profile governance authority key is missing")
    })?;
    let profile_governance_authority = profile_governance_key.id();
    let profile_governance_authority_policy = finding_authority_policy_from_env(
        FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH_ENV,
        "profile governance authority",
    )?;
    if profile_governance_authority_policy.key != profile_governance_authority {
        return Err(verifier_context_invalid(format!(
            "{FINDING_PROFILE_GOVERNANCE_AUTHORITY_POLICY_PATH_ENV} key does not match {FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV}"
        )));
    }
    let verifier_keys = required_public_keys_from_env(
        FINDING_VERIFIER_AUTHORITY_KEY_ENV,
        "Finding verifier authority",
    )?;
    if verifier_keys.len() != 1 {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_AUTHORITY_KEY_ENV} must contain exactly one public key"
        )));
    }
    let finding_verifier_key = verifier_keys
        .into_iter()
        .next()
        .ok_or_else(|| verifier_context_invalid("Finding verifier authority key is missing"))?;
    let purchase_keys = required_public_keys_from_env(
        FINDING_PURCHASE_AUTHORITY_KEY_ENV,
        "Finding purchase-record authority",
    )?;
    if purchase_keys.len() != 1 {
        return Err(verifier_context_invalid(format!(
            "{FINDING_PURCHASE_AUTHORITY_KEY_ENV} must contain exactly one public key"
        )));
    }
    let purchase_key = purchase_keys.into_iter().next().ok_or_else(|| {
        verifier_context_invalid("Finding purchase-record authority key is missing")
    })?;
    let finding_verifier_authority = finding_verifier_key.id();
    let purchase_authority = purchase_key.id();
    require_independent_profile_authorities(
        &profile_governance_authority,
        &finding_verifier_authority,
    )?;
    let status_authority_keys = required_role_keys(FINDING_STATUS_AUTHORITY_KEYS_ENV)?;
    let status_operator_keys = optional_env_pk1_list(FINDING_STATUS_OPERATOR_KEYS_ENV)?;
    let keys = finding_role_keys(&[
        FindingKeyEnrollment {
            env_name: FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV,
            schema: chio_finding::FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1,
            keys: vec![profile_governance_key],
        },
        FindingKeyEnrollment {
            env_name: FINDING_VERIFIER_AUTHORITY_KEY_ENV,
            schema: chio_finding::FINDING_VERIFIER_REPORT_SCHEMA_V1,
            keys: vec![finding_verifier_key],
        },
        FindingKeyEnrollment {
            env_name: FINDING_PURCHASE_AUTHORITY_KEY_ENV,
            schema: chio_finding::FINDING_PURCHASE_RECORD_SCHEMA_V1,
            keys: vec![purchase_key],
        },
        FindingKeyEnrollment {
            env_name: FINDING_ISSUER_KEYS_ENV,
            schema: chio_finding::FINDING_SCHEMA_V1,
            keys: required_role_keys(FINDING_ISSUER_KEYS_ENV)?,
        },
        FindingKeyEnrollment {
            env_name: FINDING_STATUS_AUTHORITY_KEYS_ENV,
            schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
            keys: status_authority_keys.clone(),
        },
        FindingKeyEnrollment {
            env_name: FINDING_STATUS_OPERATOR_KEYS_ENV,
            schema: chio_finding::FINDING_STATUS_EPOCH_SCHEMA_V1,
            keys: status_operator_keys.clone().unwrap_or_default(),
        },
    ])?;
    let trusted_verifier_profile = finding_verifier_profile_from_env()?;
    chio_finding::verify_signed_profile(
        &trusted_verifier_profile,
        &profile_governance_authority_policy.key,
        keys.as_ref(),
    )
    .map_err(|error| {
        verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_PATH_ENV} is not authorized by {FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV}: {error}"
        ))
    })?;
    validate_cli_finding_verifier_profile(&trusted_verifier_profile.body)?;
    if trusted_verifier_profile.body.verifier_report_signer.key != finding_verifier_authority {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_PATH_ENV} signer key does not match {FINDING_VERIFIER_AUTHORITY_KEY_ENV}"
        )));
    }
    if trusted_verifier_profile.body.purchase_authority.key != purchase_authority {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_PATH_ENV} purchase authority key does not match {FINDING_PURCHASE_AUTHORITY_KEY_ENV}"
        )));
    }
    let trusted_verifier_profile_ref = chio_core_types::receipt::lineage::SignedBodyRef::from_hex(
        &required_utf8_env(FINDING_VERIFIER_PROFILE_REF_ENV)?,
    )
    .map_err(|error| {
        verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_REF_ENV} is not a body reference: {error}"
        ))
    })?;
    let profile_ref = trusted_verifier_profile.body_ref().map_err(|error| {
        verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_PATH_ENV} has no body reference: {error}"
        ))
    })?;
    if profile_ref != trusted_verifier_profile_ref {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_PROFILE_REF_ENV} does not match {FINDING_VERIFIER_PROFILE_PATH_ENV}"
        )));
    }
    let trusted_trust_root_snapshot_sha256 =
        required_sha256_env(FINDING_TRUST_ROOT_SNAPSHOT_SHA256_ENV)?;
    let trusted_resolver_policy_sha256 = required_sha256_env(FINDING_RESOLVER_POLICY_SHA256_ENV)?;
    let trusted_time_input_sha256 = required_sha256_env(FINDING_TRUSTED_TIME_INPUT_SHA256_ENV)?;
    let status_authority = finding_authority_policy_from_env(
        FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV,
        "Finding authority-status signer",
    )?;
    require_independent_verifier_status_authority(
        &status_authority.key,
        &finding_verifier_authority,
    )?;
    require_pinned_key(
        &status_authority.key,
        FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV,
        FINDING_STATUS_AUTHORITY_KEYS_ENV,
        &status_authority_keys,
    )?;
    if status_authority.key == profile_governance_authority {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV} key must differ from {FINDING_PROFILE_GOVERNANCE_AUTHORITY_KEY_ENV}"
        )));
    }
    let checked_at = required_positive_u64_env(FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT_ENV)?;
    let max_age_secs =
        required_positive_u64_env(FINDING_VERIFIER_AUTHORITY_STATUS_MAX_AGE_SECONDS_ENV)?;
    let profile_governance_authority_status = finding_authority_status_trust_from_env(
        FINDING_PROFILE_GOVERNANCE_AUTHORITY_STATUS_PATH_ENV,
        &profile_governance_authority,
        &status_authority,
        keys.as_ref(),
        checked_at,
        max_age_secs,
    )?;
    let verifier_authority_status = finding_authority_status_trust_from_env(
        FINDING_VERIFIER_AUTHORITY_STATUS_PATH_ENV,
        &finding_verifier_authority,
        &status_authority,
        keys.as_ref(),
        checked_at,
        max_age_secs,
    )?;
    let purchase_authority_status = purchase_claim_selected
        .then(|| {
            finding_authority_status_trust_from_env(
                FINDING_PURCHASE_AUTHORITY_STATUS_PATH_ENV,
                &purchase_authority,
                &status_authority,
                keys.as_ref(),
                checked_at,
                max_age_secs,
            )
        })
        .transpose()?;
    let status_liveness_required = status_claim_selected
        || trusted_verifier_profile
            .body
            .required_facets
            .contains(&chio_finding::FindingFacetKind::StatusLiveness);
    let status = if status_liveness_required {
        Some(cognition_market_status_trust_from_env(
            &status_authority,
            status_operator_keys.as_deref(),
            keys.as_ref(),
            checked_at,
            max_age_secs,
        )?)
    } else {
        None
    };
    if status
        .as_ref()
        .is_some_and(|status| status.status_freshness.now != verifier_authority_status.checked_at)
    {
        return Err(verifier_context_invalid(format!(
            "{FINDING_STATUS_NOW_UNIX_SECONDS_ENV} must equal {FINDING_VERIFIER_AUTHORITY_STATUS_CHECKED_AT_ENV}"
        )));
    }
    Ok(
        chio_control_plane::transaction_passport::CognitionMarketProofTrust {
            trusted_passport_signer_keys: trusted_passport_signer_keys.to_vec(),
            trusted_checkpoint_signer_keys: trusted_checkpoint_signer_keys.to_vec(),
            keys,
            profile_governance_authority: profile_governance_authority_policy,
            profile_governance_authority_status,
            finding_verifier_authority,
            purchase_authority,
            purchase_authority_status,
            trusted_verifier_profile_ref,
            trusted_verifier_profile,
            trusted_trust_root_snapshot_sha256,
            trusted_resolver_policy_sha256,
            trusted_time_input_sha256,
            verifier_authority_status,
            status,
        },
    )
}

fn decode_pinned_context<T: serde::de::DeserializeOwned + serde::Serialize>(
    bytes: &[u8],
) -> Result<T, CliError> {
    crate::input::canonical_ijson(bytes).map_err(|source| {
        CliError::with_source(
            &chio_errors::_generated::error_codes::TRANSACTION_VERIFIER_CONTEXT_INVALID,
            source,
        )
    })
}

fn finding_verifier_profile_from_env(
) -> Result<chio_finding::SignedFindingChallengeVerifierProfile, CliError> {
    let path = required_utf8_env(FINDING_VERIFIER_PROFILE_PATH_ENV)?;
    let bytes = crate::input::read_regular(Path::new(&path), FINDING_VERIFIER_PROFILE_MAX_BYTES)?;
    let profile = decode_pinned_context(&bytes)?;
    Ok(profile)
}

fn finding_authority_status_trust_from_env(
    status_path_env: &'static str,
    subject_authority: &chio_core_types::crypto::KeyId,
    status_authority: &chio_finding::FindingAuthorityKeyPolicy,
    keys: &dyn chio_core_types::crypto::RoleKeyResolver,
    checked_at: u64,
    max_age_secs: u64,
) -> Result<
    chio_control_plane::transaction_passport::CognitionMarketVerifierAuthorityStatusTrust,
    CliError,
> {
    let path = required_utf8_env(status_path_env)?;
    let bytes = crate::input::read_regular(
        Path::new(&path),
        FINDING_VERIFIER_AUTHORITY_STATUS_MAX_BYTES,
    )?;
    let signed_status: chio_finding::SignedFindingAuthorityStatus = decode_pinned_context(&bytes)?;
    chio_finding::verify_signed_authority_status(&signed_status, &status_authority.key, keys).map_err(
        |error| {
            verifier_context_invalid(format!(
                "{status_path_env} is not authorized by {FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV}: {error}"
            ))
        },
    )?;
    if &signed_status.body.key != subject_authority {
        return Err(verifier_context_invalid(format!(
            "{status_path_env} key does not match its deployment-pinned authority"
        )));
    }
    Ok(
        chio_control_plane::transaction_passport::CognitionMarketVerifierAuthorityStatusTrust {
            signed_status,
            status_authority: status_authority.clone(),
            checked_at,
            max_age_secs,
        },
    )
}

fn finding_authority_policy_from_env(
    policy_path_env: &'static str,
    subject: &'static str,
) -> Result<chio_finding::FindingAuthorityKeyPolicy, CliError> {
    let path = required_utf8_env(policy_path_env)?;
    let bytes = crate::input::read_regular(Path::new(&path), FINDING_AUTHORITY_POLICY_MAX_BYTES)?;
    let policy: chio_finding::FindingAuthorityKeyPolicy = decode_pinned_context(&bytes)?;
    policy.validate(subject).map_err(|error| {
        verifier_context_invalid(format!("{policy_path_env} is invalid: {error}"))
    })?;
    Ok(policy)
}

fn require_independent_verifier_status_authority(
    status_authority: &chio_core_types::crypto::KeyId,
    finding_verifier_authority: &chio_core_types::crypto::KeyId,
) -> Result<(), CliError> {
    if status_authority == finding_verifier_authority {
        return Err(verifier_context_invalid(format!(
            "{FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV} key must differ from {FINDING_VERIFIER_AUTHORITY_KEY_ENV}"
        )));
    }
    Ok(())
}

/// Status trust for the status-liveness facet. The operator authorization
/// is deployment configuration: an unsigned, canonical
/// `FindingStatusOperatorAuthorization` file whose SHA-256 the operator
/// pins separately, as trust-control pins `authorization_sha256`. That pin is
/// the floor reference the durable status store retains. The governance-signed
/// envelope is deleted (role table D2, #2054).
fn cognition_market_status_trust_from_env(
    status_authority: &chio_finding::FindingAuthorityKeyPolicy,
    status_operator_keys: Option<&[chio_core_types::PublicKey]>,
    keys: &dyn chio_core_types::crypto::RoleKeyResolver,
    checked_at: u64,
    max_age_secs: u64,
) -> Result<chio_control_plane::transaction_passport::CognitionMarketStatusTrust, CliError> {
    let authorization_path = required_utf8_env(FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH_ENV)?;
    let authorization_bytes = crate::input::read_regular(
        Path::new(&authorization_path),
        FINDING_STATUS_AUTHORIZATION_MAX_BYTES,
    )?;
    let status_operator_authorization: chio_finding::FindingStatusOperatorAuthorization =
        decode_pinned_context(&authorization_bytes)?;
    status_operator_authorization.validate().map_err(|error| {
        verifier_context_invalid(format!(
            "Finding status operator authorization is invalid: {error}"
        ))
    })?;
    let status_operator_keys = status_operator_keys.ok_or_else(|| {
        verifier_feature_unsupported(format!(
            "{FINDING_STATUS_OPERATOR_KEYS_ENV} must pin the status operator keys"
        ))
    })?;
    require_pinned_key(
        &status_operator_authorization.operator.key,
        FINDING_STATUS_OPERATOR_AUTHORIZATION_PATH_ENV,
        FINDING_STATUS_OPERATOR_KEYS_ENV,
        status_operator_keys,
    )?;
    let pinned_authorization_sha256 =
        required_sha256_env(FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256_ENV)?;
    if pinned_authorization_sha256 != chio_core_types::crypto::sha256_hex(&authorization_bytes) {
        return Err(verifier_context_invalid(format!(
            "{FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256_ENV} does not match the configured status operator authorization"
        )));
    }
    let status_operator_authorization_ref =
        chio_core_types::receipt::lineage::SignedBodyRef::from_hex(&pinned_authorization_sha256)
            .map_err(|error| {
                verifier_context_invalid(format!(
                    "{FINDING_STATUS_OPERATOR_AUTHORIZATION_SHA256_ENV} is not a body reference: {error}"
                ))
            })?;
    let operator_authority_status = finding_authority_status_trust_from_env(
        FINDING_STATUS_OPERATOR_AUTHORITY_STATUS_PATH_ENV,
        &status_operator_authorization.operator.key,
        status_authority,
        keys,
        checked_at,
        max_age_secs,
    )?;
    let now = required_positive_u64_env(FINDING_STATUS_NOW_UNIX_SECONDS_ENV)?;
    let max_epoch_age_secs = required_positive_u64_env(FINDING_STATUS_MAX_AGE_SECONDS_ENV)?;
    let authority_database = required_utf8_env(FINDING_STATUS_AUTHORITY_DATABASE_PATH_ENV)?;
    let authority_lock_root = required_utf8_env(FINDING_STATUS_AUTHORITY_LOCK_ROOT_ENV)?;
    let authority = chio_store_sqlite::SqliteAuthorityStore::open_serving(
        &authority_database,
        &authority_lock_root,
    )
    .map_err(|error| {
        CliError::cli_io_error(format!(
            "durable Finding status authority store could not be opened: {error}"
        ))
    })?;
    let status_store = authority.finding_status_store();
    Ok(
        chio_control_plane::transaction_passport::CognitionMarketStatusTrust {
            status_operator_authorization,
            status_operator_authorization_ref,
            operator_authority_status,
            status_freshness: chio_finding::FindingStatusFreshnessPolicy {
                now,
                max_epoch_age_secs,
            },
            status_store: Arc::new(status_store),
        },
    )
}

pub(super) fn claim_set_bytes_advertise_verified_prefix(
    bytes: &[u8],
    prefix: &str,
) -> Result<bool, CliError> {
    claim_set_bytes_advertise_verified(bytes, |claim_id| claim_id.starts_with(prefix))
}

pub(super) fn claim_set_bytes_advertise_verified_claim(
    bytes: &[u8],
    expected_claim_id: &str,
) -> Result<bool, CliError> {
    claim_set_bytes_advertise_verified(bytes, |claim_id| claim_id == expected_claim_id)
}

fn claim_set_bytes_advertise_verified(
    bytes: &[u8],
    matches_claim: impl Fn(&str) -> bool,
) -> Result<bool, CliError> {
    let claim_set: serde_json::Value = crate::input::json(bytes)?;
    let claims = claim_set
        .get("claims")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| artifact_schema_invalid("proof verify: claim set missing claims array"))?;
    for claim in claims {
        let claim_id = claim
            .get("claim_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                artifact_schema_invalid("proof verify: claim set claim_id must be a string")
            })?;
        let status = claim
            .get("status")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                artifact_schema_invalid("proof verify: claim set status must be a string")
            })?;
        if matches_claim(claim_id) && status == "verified" {
            return Ok(true);
        }
    }
    Ok(false)
}

fn required_utf8_env(env_name: &str) -> Result<String, CliError> {
    match std::env::var(env_name) {
        Ok(value) if !value.trim().is_empty() => Ok(value),
        Ok(_) => Err(verifier_context_invalid(format!(
            "{env_name} must be non-empty"
        ))),
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{env_name} must be set"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn required_positive_u64_env(env_name: &str) -> Result<u64, CliError> {
    let raw = required_utf8_env(env_name)?;
    raw.parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| verifier_context_invalid(format!("{env_name} must be a nonzero u64")))
}

fn required_sha256_env(env_name: &str) -> Result<String, CliError> {
    let value = required_utf8_env(env_name)?;
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(value)
    } else {
        Err(verifier_context_invalid(format!(
            "{env_name} must be a lowercase 64-character SHA-256 digest"
        )))
    }
}

/// The role the schema table gives `schema`.
fn finding_schema_role(schema: &str) -> Result<chio_core_types::crypto::AuthorityRole, CliError> {
    chio_core_types::crypto::registered_wrapper_schema_role(schema).ok_or_else(|| {
        verifier_context_invalid(format!("schema {schema} has no registered signing role"))
    })
}

/// One deployment-pinned key set: the env that pins it and the schema its
/// keys sign.
struct FindingKeyEnrollment {
    env_name: &'static str,
    schema: &'static str,
    keys: Vec<chio_core_types::PublicKey>,
}

/// The one resolver every Finding signature in the proof resolves through.
/// Each key is enrolled under the role the schema table gives the schema it
/// signs, so it resolves only within that role and an unknown KeyId resolves
/// to nothing. A key pinned by two envs is refused at load.
fn finding_role_keys(
    enrollments: &[FindingKeyEnrollment],
) -> Result<Arc<chio_core_types::crypto::DisjointRoleKeys>, CliError> {
    let mut pinned_by: Vec<(chio_core_types::crypto::KeyId, &'static str)> = Vec::new();
    let mut pins = Vec::new();
    for enrollment in enrollments {
        let role = finding_schema_role(enrollment.schema)?;
        for key in &enrollment.keys {
            let id = key.id();
            if let Some((_, other)) = pinned_by
                .iter()
                .find(|(pinned, env_name)| *pinned == id && *env_name != enrollment.env_name)
            {
                return Err(verifier_context_invalid(format!(
                    "{} and {other} pin the same key",
                    enrollment.env_name
                )));
            }
            pinned_by.push((id, enrollment.env_name));
            let pin = (role, key.clone());
            if !pins.contains(&pin) {
                pins.push(pin);
            }
        }
    }
    chio_core_types::crypto::DisjointRoleKeys::from_pins(pins)
        .map(Arc::new)
        .map_err(|error| {
            verifier_context_invalid(format!("Finding signer enrollment is invalid: {error}"))
        })
}

/// The keys `env_name` pins, through the shared pk1 list parser.
fn required_role_keys(env_name: &str) -> Result<Vec<chio_core_types::PublicKey>, CliError> {
    chio_proof_room::required_env_pk1_list(env_name).map_err(verifier_context_invalid)
}

/// The keys `env_name` pins, or `None` when it is unset.
fn optional_env_pk1_list(
    env_name: &str,
) -> Result<Option<Vec<chio_core_types::PublicKey>>, CliError> {
    match std::env::var_os(env_name) {
        None => Ok(None),
        Some(_) => required_role_keys(env_name).map(Some),
    }
}

/// Refuses a policy key id that the env pinning its role does not hold.
fn require_pinned_key(
    key: &chio_core_types::crypto::KeyId,
    policy_env: &str,
    keys_env: &str,
    keys: &[chio_core_types::PublicKey],
) -> Result<(), CliError> {
    if keys.iter().any(|pinned| pinned.id() == *key) {
        return Ok(());
    }
    Err(verifier_context_invalid(format!(
        "{policy_env} key is not pinned in {keys_env}"
    )))
}

fn parse_public_keys(
    env_name: &str,
    keys: &str,
) -> Result<Vec<chio_core_types::PublicKey>, CliError> {
    chio_proof_room::parse_env_pk1_list(env_name, keys).map_err(verifier_context_invalid)
}

fn required_public_keys_from_env(
    env_name: &str,
    label: &str,
) -> Result<Vec<chio_core_types::PublicKey>, CliError> {
    match std::env::var(env_name) {
        Ok(keys) => parse_public_keys(env_name, &keys),
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{env_name} must pin trusted {label} keys"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn parse_string_list(env_name: &str, values: &str) -> Result<Vec<String>, CliError> {
    if values.trim().is_empty() {
        return Err(verifier_context_invalid(format!(
            "{env_name} must contain comma-separated values"
        )));
    }

    values
        .split(',')
        .map(|value| {
            let value = value.trim();
            if value.is_empty() {
                return Err(verifier_context_invalid(format!(
                    "{env_name} must not contain empty values"
                )));
            }
            Ok(value.to_string())
        })
        .collect()
}

fn required_string_list_from_env(env_name: &str, label: &str) -> Result<Vec<String>, CliError> {
    match std::env::var(env_name) {
        Ok(values) => parse_string_list(env_name, &values),
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{env_name} must pin trusted {label}"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn required_string_from_env(env_name: &str, label: &str) -> Result<String, CliError> {
    match std::env::var(env_name) {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(verifier_feature_unsupported(format!(
                    "{env_name} must pin trusted {label}"
                )));
            }
            Ok(value.to_string())
        }
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{env_name} must pin trusted {label}"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn optional_bool_from_env(env_name: &str) -> Result<bool, CliError> {
    match std::env::var(env_name) {
        Ok(value) => match value.trim() {
            "1" | "true" | "TRUE" | "True" => Ok(true),
            "0" | "false" | "FALSE" | "False" => Ok(false),
            _ => Err(verifier_context_invalid(format!(
                "{env_name} must be true or false"
            ))),
        },
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn optional_u32_from_env(env_name: &str) -> Result<Option<u32>, CliError> {
    match std::env::var(env_name) {
        Ok(value) => value.trim().parse::<u32>().map(Some).map_err(|error| {
            verifier_context_invalid(format!("{env_name} must be a u32: {error}"))
        }),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{env_name} must be valid UTF-8"
        ))),
    }
}

fn optional_public_settlement_independent_chain_head_from_env(
    proof_bundle: &chio_web3::settlement_proof::PublicSettlementProofBundle,
) -> Result<Option<chio_web3::settlement_proof::PublicSettlementIndependentChainHead>, CliError> {
    let head_from_json = match std::env::var(PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON_ENV) {
        Ok(value) => crate::input::text(value.trim()).map(Some).map_err(|error| {
            verifier_context_invalid(format!(
                "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON_ENV} must be valid JSON: {error}"
            ))
        }),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON_ENV} must be valid UTF-8"
        ))),
    }?;
    if head_from_json.is_some() {
        return Ok(head_from_json);
    }

    match std::env::var(PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV) {
        Ok(value) => {
            fetch_public_settlement_independent_chain_head_from_rpc(value.trim(), proof_bundle)
                .map(Some)
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} must be valid UTF-8"
        ))),
    }
}

fn fetch_public_settlement_independent_chain_head_from_rpc(
    url: &str,
    proof_bundle: &chio_web3::settlement_proof::PublicSettlementProofBundle,
) -> Result<chio_web3::settlement_proof::PublicSettlementIndependentChainHead, CliError> {
    if url.is_empty() {
        return Err(verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} must not be empty"
        )));
    }
    let egress_contract = public_settlement_rpc_egress_contract(url)?;
    let latest_block_number = parse_json_rpc_hex_u64(
        &public_settlement_rpc_call(
            &egress_contract,
            url,
            "eth_blockNumber",
            serde_json::json!([]),
        )?,
        "eth_blockNumber result",
    )?;
    let observed_block_number = proof_bundle.chain_snapshot.observed_block_number;
    let observed_block = public_settlement_rpc_call(
        &egress_contract,
        url,
        "eth_getBlockByNumber",
        serde_json::json!([format!("0x{observed_block_number:x}"), false]),
    )?;
    let observed_block_hash =
        required_json_rpc_string(&observed_block, "hash", "eth_getBlockByNumber result")?;

    Ok(
        chio_web3::settlement_proof::PublicSettlementIndependentChainHead {
            chain_id: proof_bundle.chain_id.clone(),
            observed_block_number,
            observed_block_hash: observed_block_hash.to_string(),
            latest_block_number,
        },
    )
}

fn public_settlement_rpc_egress_contract(url: &str) -> Result<HttpEgressContract, CliError> {
    let parsed = reqwest::Url::parse(url).map_err(|error| {
        verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} must be a valid URL: {error}"
        ))
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} must include a host"
        ))
    })?;
    let normalized_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host.to_ascii_lowercase())
    } else {
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    let authority = match parsed.port() {
        Some(port) => format!("{normalized_host}:{port}"),
        None => normalized_host,
    };
    let mut allowed_schemes = BTreeSet::new();
    allowed_schemes.insert(parsed.scheme().to_ascii_lowercase());
    let mut allowed_authority_set = BTreeSet::new();
    allowed_authority_set.insert(authority);
    let contract = HttpEgressContract {
        tenant_egress_namespace: "proof.public-settlement.rpc".to_string(),
        allowed_schemes,
        allowed_authority_set,
        deny_loopback: cfg!(not(debug_assertions))
            || !optional_bool_from_env("CHIO_TEST_PUBLIC_SETTLEMENT_ALLOW_LOOPBACK_RPC")?,
        deny_link_local: true,
        max_redirect_chain: 0,
        max_response_bytes: 1024 * 1024,
        private_network_allowances: Default::default(),
    };
    contract.validate().map_err(|error| {
        verifier_context_invalid(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} rejected by HttpEgressContract: {error}"
        ))
    })?;
    Ok(contract)
}

fn public_settlement_rpc_call(
    egress_contract: &HttpEgressContract,
    url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, CliError> {
    let request_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let response =
        dispatch_public_settlement_rpc(egress_contract, url, &request_body).map_err(|reason| {
            CliError::cli_io_error(format!(
                "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} {method} {reason}"
            ))
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(CliError::cli_io_error(format!(
            "{PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV} {method} returned HTTP {status}"
        )));
    }
    settlement_rpc_result(response.body())
}

fn settlement_rpc_result(bytes: &[u8]) -> Result<serde_json::Value, CliError> {
    let body: serde_json::Value = crate::input::json(bytes).map_err(|source| {
        CliError::with_source(&chio_errors::_generated::error_codes::CLI_IO, source)
    })?;
    let object = body
        .as_object()
        .ok_or_else(|| CliError::cli_io_error("settlement RPC response is not an object"))?;
    if object.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0")
        || object.get("id").and_then(serde_json::Value::as_u64) != Some(1)
    {
        return Err(CliError::cli_io_error(
            "settlement RPC response binding mismatch",
        ));
    }
    match (object.get("result"), object.get("error")) {
        (Some(result), None) => Ok(result.clone()),
        (None, Some(error))
            if error
                .get("code")
                .and_then(serde_json::Value::as_i64)
                .is_some()
                && error
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .is_some() =>
        {
            Err(CliError::cli_io_error("settlement RPC returned an error"))
        }
        _ => Err(CliError::cli_io_error(
            "settlement RPC response envelope is invalid",
        )),
    }
}

/// Dispatch one settlement JSON-RPC POST through the pinned-DNS egress helper.
///
/// The helper (`chio_egress_contract::send_with_contract`) resolves the target
/// once through a contract-backed resolver and connects to that same
/// resolution, so a rebinding host cannot pass the address-class check with a
/// global IP and then connect to a loopback/private address. It also enforces
/// the response byte ceiling while streaming, so an oversized chunked body
/// aborts before the whole response is buffered. Redirects are denied
/// (`client_builder_with_contract` sets `Policy::none`).
///
/// The helper is async while this verifier path is synchronous, so the request
/// runs on a dedicated current-thread runtime. A fresh thread keeps this
/// correct whether or not the caller already runs inside a tokio runtime.
fn dispatch_public_settlement_rpc(
    egress_contract: &HttpEgressContract,
    url: &str,
    request_body: &serde_json::Value,
) -> Result<chio_egress_contract::ContractResponse, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| format!("HTTP runtime failed: {error}"))?;
                runtime.block_on(async {
                    let client =
                        chio_egress_contract::client_builder_with_contract(egress_contract)
                            .timeout(Duration::from_secs(10))
                            .build()
                            .map_err(|error| format!("HTTP client failed: {error}"))?;
                    let request = client
                        .post(url)
                        .json(request_body)
                        .build()
                        .map_err(|error| format!("request build failed: {error}"))?;
                    chio_egress_contract::send_with_contract(egress_contract, &client, request)
                        .await
                        .map_err(|error| format!("rejected by HttpEgressContract: {error}"))
                })
            })
            .join()
            .map_err(|_| "settlement RPC dispatch thread panicked".to_string())?
    })
}

fn parse_json_rpc_hex_u64(value: &serde_json::Value, label: &str) -> Result<u64, CliError> {
    let raw = value
        .as_str()
        .ok_or_else(|| CliError::cli_io_error(format!("{label} must be a hex string")))?;
    let hex = raw
        .strip_prefix("0x")
        .ok_or_else(|| CliError::cli_io_error(format!("{label} must start with 0x")))?;
    u64::from_str_radix(hex, 16).map_err(|source| {
        CliError::with_source(&chio_errors::_generated::error_codes::CLI_IO, source)
    })
}

fn required_json_rpc_string<'a>(
    value: &'a serde_json::Value,
    field: &str,
    label: &str,
) -> Result<&'a str, CliError> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::cli_io_error(format!("{label}.{field} must be a string")))
}

/// Settlement verifier trust and the role resolver its key IDs resolve through.
pub(super) fn public_settlement_verifier_trust_from_env(
    proof_bundle: &chio_web3::settlement_proof::PublicSettlementProofBundle,
) -> Result<
    (
        chio_web3::settlement_proof::PublicSettlementVerifierTrust,
        chio_core_types::crypto::DisjointRoleKeys,
    ),
    CliError,
> {
    let keys = chio_proof_room::settlement_pins::PublicSettlementPins {
        capital_signers: required_public_keys_from_env(
            PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS_ENV,
            "public settlement capital signer",
        )?,
        capital_authority: required_public_keys_from_env(
            PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_AUTHORITY_KEYS_ENV,
            "public settlement capital authority",
        )?,
        anchor_kernels: required_public_keys_from_env(
            PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS_ENV,
            "public settlement anchor kernel",
        )?,
        beneficiaries: required_public_keys_from_env(
            PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS_ENV,
            "public settlement beneficiary identity",
        )?,
        operators: chio_proof_room::settlement_pins::parse_operators(
            PUBLIC_SETTLEMENT_TRUSTED_OPERATORS_ENV,
            &required_string_from_env(
                PUBLIC_SETTLEMENT_TRUSTED_OPERATORS_ENV,
                "public settlement operators",
            )?,
        )
        .map_err(verifier_context_invalid)?,
    }
    .resolve()
    .map_err(verifier_context_invalid)?;
    let trust = chio_web3::settlement_proof::PublicSettlementVerifierTrust {
        trusted_capital_signer_keys: keys.capital_signers,
        trusted_capital_authority: keys.capital_authority,
        trusted_anchor_kernel_keys: keys.anchor_kernels,
        trusted_beneficiary_identity_keys: keys.beneficiaries,
        trusted_operators: keys.operators,
        allowed_chain_ids: required_string_list_from_env(
            PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS_ENV,
            "public settlement chain IDs",
        )?,
        mainnet_blocked: optional_bool_from_env(PUBLIC_SETTLEMENT_MAINNET_BLOCKED_ENV)?,
        minimum_confirmations: optional_u32_from_env(PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS_ENV)?,
        expected_trust_market_context: None,
        independent_chain_head: optional_public_settlement_independent_chain_head_from_env(
            proof_bundle,
        )?,
        trusted_dispute_event_blocks: Vec::new(),
        trusted_release_event_blocks: Vec::new(),
        trusted_release_event_logs: Vec::new(),
        trusted_refund_event_logs: Vec::new(),
        verifier_now_unix_seconds: optional_u64_from_env(
            PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS_ENV,
        )?,
        trusted_runtime_codehashes: Some(
            chio_web3::settlement_proof::PublicSettlementRuntimeCodehashTrust {
                contract_package_id: required_string_from_env(
                    PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID_ENV,
                    "public settlement contract package id",
                )?,
                reviewed_manifest_hash: required_string_from_env(
                    PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH_ENV,
                    "public settlement reviewed manifest hash",
                )?,
                escrow_runtime_codehash: required_string_from_env(
                    PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH_ENV,
                    "public settlement escrow runtime codehash",
                )?,
                bond_vault_runtime_codehash: required_string_from_env(
                    PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH_ENV,
                    "public settlement bond vault runtime codehash",
                )?,
            },
        ),
    };
    Ok((trust, keys.role_keys))
}

pub(super) fn transaction_trusted_root_keys_from_env(
) -> Result<Vec<chio_core_types::PublicKey>, CliError> {
    match std::env::var(TRANSACTION_TRUSTED_ROOT_KEYS_ENV) {
        Ok(keys) => parse_public_keys(TRANSACTION_TRUSTED_ROOT_KEYS_ENV, &keys),
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{TRANSACTION_TRUSTED_ROOT_KEYS_ENV} must pin trusted transaction root keys"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{TRANSACTION_TRUSTED_ROOT_KEYS_ENV} must be valid UTF-8"
        ))),
    }
}

pub(super) fn transaction_trusted_checkpoint_keys_from_env(
) -> Result<Vec<chio_core_types::PublicKey>, CliError> {
    match std::env::var(TRANSACTION_TRUSTED_CHECKPOINT_KEYS_ENV) {
        Ok(keys) => parse_public_keys(TRANSACTION_TRUSTED_CHECKPOINT_KEYS_ENV, &keys),
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{TRANSACTION_TRUSTED_CHECKPOINT_KEYS_ENV} must be valid UTF-8"
        ))),
    }
}

/// Pinned `Swarm` role keys for swarm witness issuers.
fn swarm_trusted_witness_keys_from_env(
) -> Result<chio_core_types::crypto::DisjointRoleKeys, CliError> {
    match std::env::var(SWARM_TRUSTED_WITNESS_KEYS_ENV) {
        Ok(keys) => chio_core_types::crypto::DisjointRoleKeys::from_pins(
            parse_public_keys(SWARM_TRUSTED_WITNESS_KEYS_ENV, &keys)?
                .into_iter()
                .map(|key| (chio_core_types::crypto::AuthorityRole::Swarm, key)),
        )
        .map_err(|error| {
            verifier_context_invalid(format!("{SWARM_TRUSTED_WITNESS_KEYS_ENV} refused: {error}"))
        }),
        Err(std::env::VarError::NotPresent) => Err(verifier_feature_unsupported(format!(
            "{SWARM_TRUSTED_WITNESS_KEYS_ENV} must pin trusted swarm witness keys"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(verifier_context_invalid(format!(
            "{SWARM_TRUSTED_WITNESS_KEYS_ENV} must be valid UTF-8"
        ))),
    }
}

pub(super) fn swarm_trusted_witness_keys_for_bundle(
    _bundle: &chio_swarm_authority::SwarmAuthorityBundle,
) -> Result<chio_core_types::crypto::DisjointRoleKeys, CliError> {
    swarm_trusted_witness_keys_from_env()
}

#[cfg(test)]
mod tests {
    use super::{
        require_independent_profile_authorities, require_independent_verifier_status_authority,
        validate_cli_finding_verifier_profile,
    };

    #[test]
    fn verifier_status_authority_must_differ_from_verifier_signer() {
        let signer = chio_core_types::Keypair::from_seed(&[113_u8; 32]).public_key();
        let error = match require_independent_verifier_status_authority(&signer, &signer) {
            Ok(()) => String::new(),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("must differ"), "unexpected error: {error}");
    }

    #[test]
    fn profile_governance_must_differ_from_verifier_signer() {
        let signer = chio_core_types::Keypair::from_seed(&[114_u8; 32]).public_key();
        let error = require_independent_profile_authorities(&signer, &signer)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(error.contains("must differ"), "unexpected error: {error}");
    }

    #[test]
    fn proof_environment_rejects_unsupported_required_profile_facets() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../fixtures/proof-room/finding/cognition-market-qualified-profile/deployment/verifier-profile.json",
        );
        let bytes = crate::input::read(path).unwrap_or_default();
        let mut profile: chio_finding::SignedFindingChallengeVerifierProfile =
            crate::input::json(&bytes).unwrap_or_else(|error| {
                panic!("parse qualified verifier profile fixture: {error}")
            });
        profile
            .body
            .required_facets
            .push(chio_finding::FindingFacetKind::IntentBinding);

        assert!(validate_cli_finding_verifier_profile(&profile.body).is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "env_input_classes_tests.rs"]
mod rpc_tests;

#[cfg(test)]
mod finding_role_key_tests {
    use super::*;
    use chio_core_types::crypto::{AuthorityRole, Keypair, RoleKeyResolver};

    fn key(seed: u8) -> chio_core_types::PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn issuer_enrollment(keys: Vec<chio_core_types::PublicKey>) -> FindingKeyEnrollment {
        FindingKeyEnrollment {
            env_name: FINDING_ISSUER_KEYS_ENV,
            schema: chio_finding::FINDING_SCHEMA_V1,
            keys,
        }
    }

    #[test]
    fn an_enrolled_key_resolves_only_under_its_schema_role() -> Result<(), CliError> {
        let issuer = key(9);
        let keys = finding_role_keys(&[issuer_enrollment(vec![issuer.clone()])])?;
        let role = finding_schema_role(chio_finding::FINDING_SCHEMA_V1)?;
        let other_role = if role == AuthorityRole::Receipt {
            AuthorityRole::Checkpoint
        } else {
            AuthorityRole::Receipt
        };
        assert_eq!(keys.resolve(role, &issuer.id()), Some(issuer.clone()));
        assert_eq!(keys.resolve(other_role, &issuer.id()), None);
        assert_eq!(keys.resolve(role, &key(10).id()), None);
        Ok(())
    }

    #[test]
    fn one_key_in_two_role_envs_is_refused_at_load() {
        let shared = key(9);
        let result = finding_role_keys(&[
            issuer_enrollment(vec![shared.clone()]),
            FindingKeyEnrollment {
                env_name: FINDING_STATUS_AUTHORITY_KEYS_ENV,
                schema: chio_finding::FINDING_AUTHORITY_STATUS_SCHEMA_V1,
                keys: vec![shared],
            },
        ]);
        let Err(error) = result else {
            panic!("a key pinned by two role envs must be refused");
        };
        let message = error.to_string();
        assert!(message.contains(FINDING_ISSUER_KEYS_ENV));
        assert!(message.contains(FINDING_STATUS_AUTHORITY_KEYS_ENV));
    }

    #[test]
    fn a_policy_key_missing_from_its_role_env_is_refused() {
        let pinned = [key(10)];
        assert!(require_pinned_key(
            &key(11).id(),
            FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV,
            FINDING_STATUS_AUTHORITY_KEYS_ENV,
            &pinned,
        )
        .is_err());
        assert!(require_pinned_key(
            &key(10).id(),
            FINDING_VERIFIER_STATUS_AUTHORITY_POLICY_PATH_ENV,
            FINDING_STATUS_AUTHORITY_KEYS_ENV,
            &pinned,
        )
        .is_ok());
    }
}
