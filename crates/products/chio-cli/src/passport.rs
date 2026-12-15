use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use chio_core::receipt::evidence::{EvidenceChildReceiptScope, EvidenceExportQuery};
use chio_core::{Keypair, PublicKey};
use chio_credentials::{
    build_agent_passport, create_passport_presentation_challenge_with_reference,
    create_signed_passport_verifier_policy,
    default_oid4vci_passport_issuer_metadata_with_signing_key,
    default_oid4vci_passport_issuer_metadata_with_status_distribution,
    ensure_signed_passport_verifier_policy_active, evaluate_agent_passport,
    issue_reputation_credential_with_enterprise_identity, passport_artifact_id,
    present_agent_passport, respond_to_oid4vp_request, respond_to_passport_presentation_challenge,
    verify_agent_passport, verify_passport_presentation_response_with_policy,
    verify_signed_oid4vp_request_object_with_any_key, verify_signed_passport_verifier_policy,
    AgentPassport, AttestationWindow, ChioCredentialEvidence, EnterpriseIdentityProvenance,
    Oid4vciCredentialOffer, Oid4vciCredentialRequest, Oid4vciTokenRequest, Oid4vciTokenResponse,
    Oid4vpPresentationVerification, Oid4vpRequestObject, Oid4vpVerifierMetadata,
    PassportLifecycleResolution, PassportLifecycleState, PassportPresentationChallenge,
    PassportPresentationOptions, PassportPresentationResponse, PassportStatusDistribution,
    PassportVerifierPolicy, PassportVerifierPolicyReference, PortableJwkSet,
    SignedPassportVerifierPolicy, OID4VP_VERIFIER_METADATA_PATH,
};
use chio_credentials::{synthesize_trust_tier, TrustTier};
use chio_did::DidChio;
use chio_errors::_generated::error_codes::TRANSACTION_RECEIPT_UNCHECKPOINTED;
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{
    behavioral_anomaly_score, compliance_score, ComplianceReport, ComplianceScoreConfig,
    ComplianceScoreInputs, EmaBaselineState,
};
use chio_reputation::{compute_local_scorecard, ReputationConfig};
use chio_store_sqlite::SqliteReceiptStore;
use url::Url;

use crate::issuance::build_local_reputation_corpus;
use crate::passport_verifier::{
    ChallengeConsumer, PassportIssuanceOfferRegistry, PassportStatusListResponse,
    PassportStatusRegistry, PassportStatusRevocationRequest, PassportVerifierChallengeStore,
    PublishPassportStatusRequest, VerifierPolicyRegistry,
};
use crate::trust_control::{
    CreateIdentityAssertionRequest, CreateOid4vpRequest, CreatePassportChallengeRequest,
    CreatePassportChallengeResponse, VerifierPolicyListResponse, VerifyPassportChallengeRequest,
};
use crate::{load_or_create_authority_keypair, CliError};

fn unix_now() -> Result<u64, CliError> {
    crate::input::time::seconds()
}

fn ensure_parent_dir(path: &Path) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn require_verifier_policy_registry_path(path: Option<&Path>) -> Result<&Path, CliError> {
    path.ok_or_else(|| {
        CliError::cli_other_error(
            "verifier policy commands require --verifier-policies-file <path> when not using --control-url"
                .to_string(),
        )
    })
}

fn require_passport_status_registry_path(path: Option<&Path>) -> Result<&Path, CliError> {
    path.ok_or_else(|| {
        CliError::cli_other_error(
            "passport lifecycle commands require --passport-statuses-file <path> when not using --control-url"
                .to_string(),
        )
    })
}

fn require_passport_issuance_registry_path(path: Option<&Path>) -> Result<&Path, CliError> {
    path.ok_or_else(|| {
        CliError::cli_other_error(
            "passport issuance commands require --passport-issuance-offers-file <path> when not using --control-url"
                .to_string(),
        )
    })
}

fn require_credential_issuer_url(value: Option<&str>) -> Result<&str, CliError> {
    value.ok_or_else(|| {
        CliError::cli_other_error(
            "passport issuance commands require --issuer-url <url> when not using --control-url"
                .to_string(),
        )
    })
}

fn load_verifier_policy_registry_for_admin(
    path: &Path,
) -> Result<VerifierPolicyRegistry, CliError> {
    if path.exists() {
        VerifierPolicyRegistry::load(path)
    } else {
        Ok(VerifierPolicyRegistry::default())
    }
}

fn load_passport_status_registry_for_admin(
    path: &Path,
) -> Result<PassportStatusRegistry, CliError> {
    if path.exists() {
        PassportStatusRegistry::load(path)
    } else {
        Ok(PassportStatusRegistry::default())
    }
}

fn load_signed_passport_verifier_policy(
    path: &Path,
) -> Result<SignedPassportVerifierPolicy, CliError> {
    Ok(crate::input::json(&crate::input::read(path)?)?)
}

fn load_oid4vci_offer(path: &Path) -> Result<Oid4vciCredentialOffer, CliError> {
    Ok(crate::input::json(&crate::input::read(path)?)?)
}

fn load_oid4vci_token(path: &Path) -> Result<Oid4vciTokenResponse, CliError> {
    Ok(crate::input::json(&crate::input::read(path)?)?)
}

#[path = "passport/http.rs"]
mod http;
use chio_egress_contract::EndpointSource;
use http::{fetch_json_url, fetch_text_url, post_form_url, post_json_url, verifier_chosen_source};

fn load_text_file(path: &Path) -> Result<String, CliError> {
    let bytes = crate::input::read(path)?;
    let value = String::from_utf8(bytes).map_err(|error| {
        CliError::cli_other_error(format!("{} is not valid UTF-8: {error}", path.display()))
    })?;
    Ok(value.trim().to_string())
}

fn oid4vp_request_url_from_launch_url(url: &str) -> Result<String, CliError> {
    let parsed = Url::parse(url).map_err(|error| {
        CliError::transport_shape_error(format!("invalid OID4VP launch URL `{url}`: {error}"))
    })?;
    parsed
        .query_pairs()
        .find_map(|(key, value)| (key == "request_uri").then(|| value.into_owned()))
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            CliError::transport_shape_error(
                "OID4VP launch URL must include a non-empty request_uri query parameter"
                    .to_string(),
            )
        })
}

fn oid4vp_verifier_metadata_url(request_url: &str) -> Result<String, CliError> {
    let parsed = Url::parse(request_url).map_err(|error| {
        CliError::transport_shape_error(format!(
            "invalid OID4VP request URL `{request_url}`: {error}"
        ))
    })?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(CliError::transport_shape_error(
            "OID4VP request URL must use http or https".to_string(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        CliError::transport_shape_error("OID4VP request URL must include a host".to_string())
    })?;
    let mut metadata = Url::parse(&format!("{scheme}://{host}")).map_err(|error| {
        CliError::transport_shape_error(format!(
            "failed to construct verifier metadata URL: {error}"
        ))
    })?;
    if let Some(port) = parsed.port() {
        metadata.set_port(Some(port)).map_err(|_| {
            CliError::transport_shape_error("failed to preserve verifier port".to_string())
        })?;
    }
    metadata.set_path(OID4VP_VERIFIER_METADATA_PATH);
    metadata.set_query(None);
    metadata.set_fragment(None);
    Ok(metadata.to_string())
}

fn verifier_public_keys_from_jwks(jwks: &PortableJwkSet) -> Result<Vec<PublicKey>, CliError> {
    let mut keys = Vec::new();
    for entry in &jwks.keys {
        keys.push(entry.jwk.to_public_key().map_err(|error| {
            CliError::transport_shape_error(format!(
                "portable verifier JWKS entry is invalid: {error}"
            ))
        })?);
    }
    if keys.is_empty() {
        return Err(CliError::transport_shape_error(
            "portable verifier JWKS did not publish any signing keys".to_string(),
        ));
    }
    Ok(keys)
}

fn load_existing_keypair(path: &Path) -> Result<Keypair, CliError> {
    crate::load_existing_authority_keypair(path)
}

pub(crate) struct PassportPolicyCreateArgs<'a> {
    pub output: &'a Path,
    pub policy_id: &'a str,
    pub verifier: &'a str,
    pub signing_seed_file: &'a Path,
    pub policy_path: &'a Path,
    pub expires_at: u64,
    pub verifier_policies_file: Option<&'a Path>,
    pub json_output: bool,
    pub control_url: Option<&'a str>,
    pub control_token: Option<&'a str>,
}

pub(crate) struct PassportChallengeCreateArgs<'a> {
    pub output: &'a Path,
    pub verifier: &'a str,
    pub ttl_secs: u64,
    pub issuers: &'a [String],
    pub max_credentials: Option<usize>,
    pub policy_path: Option<&'a Path>,
    pub policy_id: Option<&'a str>,
    pub verifier_policies_file: Option<&'a Path>,
    pub verifier_challenge_db: Option<&'a Path>,
    pub json_output: bool,
    pub control_url: Option<&'a str>,
    pub control_token: Option<&'a str>,
}

pub(crate) struct PassportOid4vpRequestCreateArgs<'a> {
    pub output: Option<&'a Path>,
    pub disclosure_claims: &'a [String],
    pub issuer_allowlist: &'a [String],
    pub ttl_secs: Option<u64>,
    pub identity_subject: Option<&'a str>,
    pub identity_continuity_id: Option<&'a str>,
    pub identity_provider: Option<&'a str>,
    pub identity_session_hint: Option<&'a str>,
    pub identity_ttl_secs: Option<u64>,
    pub json_output: bool,
    pub control_url: Option<&'a str>,
    pub control_token: Option<&'a str>,
}

pub(crate) struct PassportOid4vpRespondArgs<'a> {
    pub input: &'a Path,
    pub request_url: Option<&'a str>,
    pub same_device_url: Option<&'a str>,
    pub cross_device_url: Option<&'a str>,
    pub holder_seed_file: &'a Path,
    pub output: Option<&'a Path>,
    pub submit: bool,
    pub submit_url: Option<&'a str>,
    pub at: Option<u64>,
    pub json_output: bool,
}

fn validity_seconds(validity_days: u32) -> u64 {
    u64::from(validity_days) * 86_400
}

fn load_enterprise_identity_provenance(
    path: Option<&Path>,
) -> Result<Option<EnterpriseIdentityProvenance>, CliError> {
    path.map(|path| {
        let context: chio_core::EnterpriseIdentityContext =
            crate::input::json(&crate::input::read(path)?)?;
        Ok(EnterpriseIdentityProvenance::from(&context))
    })
    .transpose()
}

fn summarize_enterprise_provenance(
    provenance: &[EnterpriseIdentityProvenance],
) -> (usize, Vec<String>) {
    (
        provenance.len(),
        provenance
            .iter()
            .map(|entry| entry.provider_id.clone())
            .collect(),
    )
}

fn passport_status_distribution(
    resolve_urls: &[String],
    cache_ttl_secs: Option<u64>,
) -> PassportStatusDistribution {
    PassportStatusDistribution {
        resolve_urls: resolve_urls.to_vec(),
        cache_ttl_secs,
    }
}

fn local_passport_issuer_metadata(
    issuer_url: &str,
    signing_seed_file: Option<&Path>,
    passport_status_url: Option<&str>,
    passport_status_cache_ttl_secs: Option<u64>,
) -> Result<chio_credentials::Oid4vciCredentialIssuerMetadata, CliError> {
    let distribution = passport_status_url
        .map(|resolve_url| {
            passport_status_distribution(&[resolve_url.to_string()], passport_status_cache_ttl_secs)
        })
        .unwrap_or_default();
    let portable_signing_public_key = signing_seed_file
        .map(crate::load_existing_authority_keypair)
        .transpose()?
        .map(|keypair| keypair.public_key());
    default_oid4vci_passport_issuer_metadata_with_signing_key(
        issuer_url,
        distribution,
        portable_signing_public_key.as_ref(),
    )
    .map_err(CliError::from)
}

fn passport_lifecycle_reason(lifecycle: &PassportLifecycleResolution) -> String {
    match lifecycle.state {
        PassportLifecycleState::Active => "passport lifecycle state is active".to_string(),
        PassportLifecycleState::Stale => lifecycle
            .updated_at
            .map(|updated_at| {
                format!("passport lifecycle state is stale: last updated at {updated_at}")
            })
            .unwrap_or_else(|| "passport lifecycle state is stale".to_string()),
        PassportLifecycleState::Superseded => lifecycle
            .superseded_by
            .as_deref()
            .map(|passport_id| format!("passport lifecycle state is superseded by {passport_id}"))
            .unwrap_or_else(|| "passport lifecycle state is superseded".to_string()),
        PassportLifecycleState::Revoked => lifecycle
            .revoked_reason
            .as_deref()
            .map(|reason| format!("passport lifecycle state is revoked: {reason}"))
            .unwrap_or_else(|| "passport lifecycle state is revoked".to_string()),
        PassportLifecycleState::NotFound => "passport lifecycle record was not found".to_string(),
    }
}

fn resolve_passport_lifecycle(
    passport: &AgentPassport,
    at: u64,
    passport_statuses_file: Option<&Path>,
    control_url: Option<&str>,
    _control_token: Option<&str>,
    required: bool,
) -> Result<Option<PassportLifecycleResolution>, CliError> {
    if let Some(url) = control_url {
        let client = crate::trust_control::service_runtime::client::build_public_client(url)?;
        let passport_id = passport_artifact_id(passport).map_err(|error| {
            CliError::policy_error(format!("failed to derive passport artifact id: {error}"))
        })?;
        let mut lifecycle = match client.public_resolve_passport_status(&passport_id) {
            Ok(lifecycle) => lifecycle,
            Err(error)
                if !required
                    && error
                        .to_string()
                        .contains("passport lifecycle administration requires") =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        lifecycle
            .validate()
            .map_err(|error| CliError::policy_error(error.to_string()))?;
        lifecycle
            .source
            .get_or_insert_with(|| format!("remote:{url}"));
        return Ok(Some(lifecycle));
    }

    let Some(path) = passport_statuses_file else {
        return Ok(None);
    };
    let registry = load_passport_status_registry_for_admin(path)?;
    let mut lifecycle = registry.resolve_for_passport(passport, at)?;
    lifecycle.source = Some(format!("registry:{}", path.display()));
    chio_control_plane::passport_revocation::check_presented_passport_revocation(
        path, &lifecycle, passport,
    )?;
    Ok(Some(lifecycle))
}

fn portable_passport_status_reference(
    passport: &AgentPassport,
    at: u64,
    passport_statuses_file: Option<&Path>,
) -> Result<Option<chio_credentials::Oid4vciChioPassportStatusReference>, CliError> {
    let Some(path) = passport_statuses_file else {
        return Ok(None);
    };
    let registry = load_passport_status_registry_for_admin(path)?;
    chio_control_plane::passport_revocation::portable_passport_status_reference(
        path, &registry, passport, at,
    )
    .map(Some)
}

fn require_passport_lifecycle_source(
    require_active_lifecycle: bool,
    passport_statuses_file: Option<&Path>,
    control_url: Option<&str>,
) -> Result<(), CliError> {
    if require_active_lifecycle && passport_statuses_file.is_none() && control_url.is_none() {
        return Err(CliError::policy_error(
            "passport verifier policy requires active lifecycle enforcement, but no --passport-statuses-file or --control-url was provided"
                .to_string(),
        ));
    }
    Ok(())
}

fn apply_passport_lifecycle_to_evaluation(
    evaluation: &mut chio_credentials::PassportPolicyEvaluation,
    lifecycle: Option<PassportLifecycleResolution>,
) {
    evaluation.verification.passport_lifecycle = lifecycle.clone();
    if !evaluation.policy.require_active_lifecycle {
        return;
    }
    let Some(lifecycle) = lifecycle else {
        return;
    };
    if lifecycle.state == PassportLifecycleState::Active {
        return;
    }

    let reason = passport_lifecycle_reason(&lifecycle);
    evaluation.accepted = false;
    evaluation.matched_credential_indexes.clear();
    evaluation.matched_issuers.clear();
    if !evaluation
        .passport_reasons
        .iter()
        .any(|existing| existing == &reason)
    {
        evaluation.passport_reasons.push(reason);
    }
}

fn apply_passport_lifecycle_to_presentation(
    verification: &mut chio_credentials::PassportPresentationVerification,
    lifecycle: Option<PassportLifecycleResolution>,
) {
    verification.passport_lifecycle = lifecycle.clone();
    let Some(policy_evaluation) = verification.policy_evaluation.as_mut() else {
        return;
    };
    if !policy_evaluation.policy.require_active_lifecycle {
        return;
    }
    let Some(lifecycle) = lifecycle else {
        return;
    };
    if lifecycle.state == PassportLifecycleState::Active {
        return;
    }

    let reason = passport_lifecycle_reason(&lifecycle);
    policy_evaluation.accepted = false;
    policy_evaluation.matched_credential_indexes.clear();
    policy_evaluation.matched_issuers.clear();
    if !policy_evaluation
        .passport_reasons
        .iter()
        .any(|existing| existing == &reason)
    {
        policy_evaluation.passport_reasons.push(reason);
    }
    verification.accepted = false;
}

fn require_receipt_db(receipt_db_path: Option<&Path>) -> Result<&Path, CliError> {
    receipt_db_path.ok_or_else(|| {
        CliError::policy_error(
            "passport creation requires --receipt-db so the local attestation corpus can be assembled"
                .to_string(),
        )
    })
}

fn build_attestation_evidence(
    store: &SqliteReceiptStore,
    subject_key: &str,
    since: Option<u64>,
    until: Option<u64>,
    receipt_log_urls: &[String],
    require_checkpoints: bool,
) -> Result<ChioCredentialEvidence, CliError> {
    let bundle = store.build_evidence_export_bundle(&EvidenceExportQuery {
        capability_id: None,
        agent_subject: Some(subject_key.to_string()),
        since,
        until,
        tenant: None,
        read_boundary: Some(chio_core::receipt::evidence::ReceiptReadBoundary::AdminAll),
    })?;

    if bundle.tool_receipts.is_empty() {
        return Err(CliError::policy_error(format!(
            "no receipts found for subject {subject_key} in the selected window"
        )));
    }
    if require_checkpoints && !bundle.uncheckpointed_receipts.is_empty() {
        return Err(CliError::registry_error(
            &TRANSACTION_RECEIPT_UNCHECKPOINTED,
            format!(
            "passport creation requires checkpoint coverage, but {} selected receipt(s) are uncheckpointed",
            bundle.uncheckpointed_receipts.len()
            ),
        ));
    }

    Ok(ChioCredentialEvidence {
        query: AttestationWindow {
            since,
            until: crate::input::time::seconds_or(until)?,
        },
        receipt_count: bundle.tool_receipts.len(),
        receipt_ids: bundle
            .tool_receipts
            .into_iter()
            .map(|record| record.receipt.id)
            .collect(),
        checkpoint_roots: bundle
            .checkpoints
            .into_iter()
            .map(|checkpoint| checkpoint.body.merkle_root.to_string())
            .collect(),
        receipt_log_urls: receipt_log_urls.to_vec(),
        lineage_records: bundle.capability_lineage.len(),
        uncheckpointed_receipts: bundle.uncheckpointed_receipts.len(),
        runtime_attestation: None,
    })
}

/// Build a deterministic snapshot of the inputs the kernel's
/// `compliance_score` function expects. When a caller provides a
/// `compliance_score_override`, we skip the full factor math and echo
/// the override verbatim so CI and ops harnesses can pin a specific
/// tier. When no override is supplied we materialize a clean-agent
/// report and feed it through `compliance_score` so the emitted score
/// is the kernel's own output, not a shortcut.
fn compute_generate_trust_tier(
    agent: &str,
    compliance_score_override: Option<u32>,
    behavioral_anomaly: bool,
    now: u64,
) -> (u32, bool, TrustTier) {
    let effective_score = if let Some(score) = compliance_score_override {
        score.min(chio_kernel::COMPLIANCE_SCORE_MAX)
    } else {
        // Clean-agent baseline: no denies, no revocations, no velocity
        // anomalies, no stale attestation. The kernel's scoring math
        // returns 1000 for this shape, which matches the default
        // "Premier" tier for a freshly provisioned agent.
        let report = ComplianceReport {
            matching_receipts: 0,
            evidence_ready_receipts: 0,
            uncheckpointed_receipts: 0,
            checkpoint_coverage_rate: None,
            lineage_covered_receipts: 0,
            lineage_gap_receipts: 0,
            lineage_coverage_rate: None,
            pending_settlement_receipts: 0,
            failed_settlement_receipts: 0,
            direct_evidence_export_supported: true,
            child_receipt_scope: EvidenceChildReceiptScope::FullQueryWindow,
            proofs_complete: true,
            export_query: EvidenceExportQuery::default(),
            export_scope_note: None,
        };
        let inputs = ComplianceScoreInputs::new(0, 0, 0, 0, 0, 0, Some(0));
        let config = ComplianceScoreConfig::default();
        compliance_score(&report, &inputs, &config, agent, now).score
    };

    // Drive the kernel's behavioral anomaly scorer so the boolean tier
    // input is not fabricated locally. An all-zero baseline with
    // sample_count < 2 yields `z_score == None`, so we seed a tiny
    // two-sample baseline and feed either the mean (anomaly=false) or
    // a far-tail sample (anomaly=true) to drive the desired output.
    let baseline = EmaBaselineState {
        sample_count: 2,
        ema_mean: 1.0,
        ema_variance: 1.0,
        last_update: now,
    };
    let sample = if behavioral_anomaly { 100.0 } else { 1.0 };
    let anomaly = behavioral_anomaly_score(agent, &baseline, sample, 3.0, now).anomaly;

    let tier = synthesize_trust_tier(effective_score, anomaly);
    (effective_score, anomaly, tier)
}

pub(crate) fn cmd_passport_generate(
    agent: &str,
    output: Option<&Path>,
    compliance_score_override: Option<u32>,
    behavioral_anomaly: bool,
    validity_days: u32,
    json_output: bool,
) -> Result<(), CliError> {
    if agent.trim().is_empty() {
        return Err(CliError::policy_error(
            "`chio passport generate` requires a non-empty --agent".to_string(),
        ));
    }
    let now = unix_now()?;
    let valid_until = crate::input::time::deadline(now, validity_seconds(validity_days))?;

    let (score, anomaly, tier) =
        compute_generate_trust_tier(agent, compliance_score_override, behavioral_anomaly, now);

    // Keep the emitted document structurally compatible with the
    // extended `AgentPassport` wire form (camelCase, `trustTier` as an
    // optional string field) while remaining lightweight: the real
    // passport builder needs receipts and a signing authority, which
    // the `generate` command deliberately does not require.
    let passport_json = serde_json::json!({
        "schema": "chio.agent-passport.v1",
        "subject": agent,
        "credentials": [],
        "merkleRoots": [],
        "issuedAt": now,
        "validUntil": valid_until,
        "trustTier": tier,
    });

    if let Some(path) = output {
        ensure_parent_dir(path)?;
        fs::write(path, serde_json::to_vec_pretty(&passport_json)?)?;
    }

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": output.map(|path| path.display().to_string()),
                "subject": agent,
                "complianceScore": score,
                "behavioralAnomaly": anomaly,
                "trustTier": tier,
                "validUntil": valid_until,
                "passport": passport_json,
            }))?
        );
    } else {
        println!("passport generated");
        println!("subject:          {agent}");
        println!("compliance_score: {score}");
        println!("behavioral_anomaly: {anomaly}");
        println!("trust_tier:       {}", tier.label());
        println!("valid_until:      {valid_until}");
        if let Some(path) = output {
            println!("output:           {}", path.display());
        } else {
            println!("{}", serde_json::to_string_pretty(&passport_json)?);
        }
    }
    Ok(())
}

fn passport_scoring_config(keys: &[String]) -> Result<ReputationConfig, CliError> {
    if keys.is_empty() {
        return Err(CliError::policy_error(
            "TrustedKernelSetEmpty: passport creation requires --trusted-kernel-key",
        ));
    }
    let pins = keys
        .iter()
        .map(|text| {
            PublicKey::from_text(text).map_err(|_| {
                CliError::policy_error(
                    "invalid --trusted-kernel-key, expected a canonical pk1. public key",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    ReputationConfig::default()
        .with_trusted_kernel_keys(pins)
        .map_err(|_| CliError::policy_error("duplicate --trusted-kernel-key"))
}

// A passport is a single local operation. Both verifiers use exactly the
// operator's explicit Receipt pins for the duration of this command.
fn passport_receipt_selection(
    keys: &[String],
) -> Result<(ReputationConfig, ReceiptTrustSource), CliError> {
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys};

    let scoring = passport_scoring_config(keys)?;
    let enrolled = DisjointRoleKeys::from_pins(
        scoring
            .trusted_kernel_keys
            .iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )
    .map_err(|_| CliError::policy_error("invalid passport Receipt enrollment"))?;
    let initial = TrustedKernelKeys::new(scoring.trusted_kernel_keys.iter().cloned(), &enrolled)
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    Ok((scoring, ReceiptTrustSource::fixed(initial)))
}

// Reputation computation filters individual receipts. A signed passport must
// refuse the entire selection when even one receipt cannot be verified.
fn verified_passport_receipts(
    receipts: &[chio_core::receipt::body::ChioReceipt],
    scoring: &ReputationConfig,
) -> Result<(), CliError> {
    use chio_core::crypto::{ensure_schema_role, AuthorityRole, RoleKeyResolver};
    use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;

    ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt)?;
    for receipt in receipts {
        let verified = scoring
            .trusted_kernel_keys
            .resolve(AuthorityRole::Receipt, &receipt.signer)
            .is_some_and(|pin| {
                pin.id() == receipt.signer
                    && receipt.verify_signature(&pin).unwrap_or(false)
                    && receipt.action.verify_hash().unwrap_or(false)
            });
        if !verified {
            return Err(CliError::policy_error(
                "UnverifiedReceiptInSignedArtifact: passport receipt failed verification",
            ));
        }
    }
    Ok(())
}

fn passport_scorecard(
    subject: &chio_core::crypto::KeyId,
    until: u64,
    corpus: &chio_reputation::LocalReputationCorpus,
    scoring: &ReputationConfig,
) -> Result<chio_reputation::LocalReputationScorecard, CliError> {
    if corpus.receipts.is_empty() {
        return Err(CliError::policy_error(format!(
            "no receipts found for subject {subject} in the selected window"
        )));
    }
    verified_passport_receipts(&corpus.receipts, scoring)?;
    if corpus
        .receipts
        .iter()
        .any(|receipt| receipt.subject.is_some_and(|id| id != *subject))
    {
        return Err(CliError::policy_error(
            "passport receipt has a different signed subject",
        ));
    }
    let scorecard = compute_local_scorecard(&subject.to_string(), until, corpus, scoring);
    if scorecard.history_depth.receipt_count != corpus.receipts.len() {
        return Err(CliError::policy_error(
            "passport scoring excluded one or more selected receipts",
        ));
    }
    Ok(scorecard)
}

pub(crate) fn cmd_passport_create(
    subject_public_key: &str,
    trusted_kernel_keys: &[String],
    output: &Path,
    signing_seed_file: &Path,
    validity_days: u32,
    since: Option<u64>,
    until: Option<u64>,
    receipt_log_urls: &[String],
    require_checkpoints: bool,
    enterprise_identity_path: Option<&Path>,
    receipt_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    json_output: bool,
) -> Result<(), CliError> {
    let (scoring_config, receipt_trust) = passport_receipt_selection(trusted_kernel_keys)?;
    let subject_public_key = PublicKey::from_text(subject_public_key)?;
    let subject_id = subject_public_key.id();
    let subject_key = subject_id.to_string();
    let now = unix_now()?;
    let attestation_until = until.unwrap_or(now);
    let store = SqliteReceiptStore::open(require_receipt_db(receipt_db_path)?, receipt_trust)?;
    let corpus = build_local_reputation_corpus(
        &subject_key,
        &store,
        budget_db_path,
        since,
        Some(attestation_until),
    )?;
    let scorecard = passport_scorecard(&subject_id, attestation_until, &corpus, &scoring_config)?;
    let evidence = build_attestation_evidence(
        &store,
        &subject_key,
        since,
        Some(attestation_until),
        receipt_log_urls,
        require_checkpoints,
    )?;
    let signing_key = load_or_create_authority_keypair(signing_seed_file)?;
    let credential = issue_reputation_credential_with_enterprise_identity(
        &signing_key,
        scorecard,
        evidence,
        load_enterprise_identity_provenance(enterprise_identity_path)?,
        now,
        crate::input::time::deadline(now, validity_seconds(validity_days))?,
    )?;
    let subject_did = DidChio::for_public_key(&subject_public_key);
    let passport = build_agent_passport(&subject_did.to_string(), vec![credential])?;
    let (enterprise_provenance_count, enterprise_provider_ids) =
        summarize_enterprise_provenance(&passport.enterprise_identity_provenance);

    ensure_parent_dir(output)?;
    fs::write(output, serde_json::to_vec_pretty(&passport)?)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": output.display().to_string(),
                "subject": passport.subject,
                "credentialCount": passport.credentials.len(),
                "merkleRootCount": passport.merkle_roots.len(),
                "enterpriseIdentityProvenanceCount": enterprise_provenance_count,
                "enterpriseProviderIds": enterprise_provider_ids,
                "validUntil": passport.valid_until,
            }))?
        );
    } else {
        println!("wrote passport to {}", output.display());
        println!("subject:          {}", passport.subject);
        println!("credential_count: {}", passport.credentials.len());
        println!("merkle_roots:     {}", passport.merkle_roots.len());
        println!("enterprise_provenance: {}", enterprise_provenance_count);
        if !enterprise_provider_ids.is_empty() {
            println!(
                "enterprise_providers: {}",
                enterprise_provider_ids.join(", ")
            );
        }
        println!("valid_until:      {}", passport.valid_until);
    }
    Ok(())
}

pub(crate) fn cmd_passport_verify(
    input: &Path,
    at: Option<u64>,
    passport_statuses_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    let now = crate::input::time::seconds_or(at)?;
    let mut verification = verify_agent_passport(&passport, now)
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    verification.passport_lifecycle = resolve_passport_lifecycle(
        &passport,
        now,
        passport_statuses_file,
        control_url,
        control_token,
        false,
    )?;
    let (enterprise_provenance_count, enterprise_provider_ids) =
        summarize_enterprise_provenance(&verification.enterprise_identity_provenance);

    if json_output {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        println!("passport verified");
        println!("subject:          {}", verification.subject);
        println!("passport_id:      {}", verification.passport_id);
        if let Some(issuer) = verification.issuer.as_deref() {
            println!("issuer:           {issuer}");
        } else {
            println!("issuers:          {}", verification.issuers.join(", "));
        }
        println!("issuer_count:     {}", verification.issuer_count);
        println!("credential_count: {}", verification.credential_count);
        println!("merkle_roots:     {}", verification.merkle_root_count);
        println!("enterprise_provenance: {}", enterprise_provenance_count);
        if !enterprise_provider_ids.is_empty() {
            println!(
                "enterprise_providers: {}",
                enterprise_provider_ids.join(", ")
            );
        }
        if let Some(lifecycle) = verification.passport_lifecycle.as_ref() {
            println!("lifecycle_state:  {}", lifecycle.state.label());
            if let Some(source) = lifecycle.source.as_deref() {
                println!("lifecycle_source: {source}");
            }
            if let Some(superseded_by) = lifecycle.superseded_by.as_deref() {
                println!("superseded_by:    {superseded_by}");
            }
            if let Some(revoked_at) = lifecycle.revoked_at {
                println!("revoked_at:       {revoked_at}");
            }
            if let Some(reason) = lifecycle.revoked_reason.as_deref() {
                println!("revoked_reason:   {reason}");
            }
        }
        println!("valid_until:      {}", verification.valid_until);
    }
    Ok(())
}

pub(crate) fn cmd_passport_evaluate(
    input: &Path,
    policy_path: &Path,
    at: Option<u64>,
    passport_statuses_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    let policy = load_passport_verifier_policy(policy_path)?;
    let now = crate::input::time::seconds_or(at)?;
    require_passport_lifecycle_source(
        policy.require_active_lifecycle,
        passport_statuses_file,
        control_url,
    )?;
    let mut evaluation = evaluate_agent_passport(&passport, now, &policy)
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    let lifecycle = resolve_passport_lifecycle(
        &passport,
        now,
        passport_statuses_file,
        control_url,
        control_token,
        policy.require_active_lifecycle,
    )?;
    apply_passport_lifecycle_to_evaluation(&mut evaluation, lifecycle);

    if json_output {
        println!("{}", serde_json::to_string_pretty(&evaluation)?);
    } else {
        let (enterprise_provenance_count, enterprise_provider_ids) =
            summarize_enterprise_provenance(
                &evaluation.verification.enterprise_identity_provenance,
            );
        println!("passport evaluated");
        println!("subject:             {}", evaluation.verification.subject);
        println!(
            "passport_id:         {}",
            evaluation.verification.passport_id
        );
        if let Some(issuer) = evaluation.verification.issuer.as_deref() {
            println!("issuer:              {issuer}");
        } else {
            println!(
                "issuers:             {}",
                evaluation.verification.issuers.join(", ")
            );
        }
        println!(
            "issuer_count:        {}",
            evaluation.verification.issuer_count
        );
        println!("accepted:            {}", evaluation.accepted);
        println!(
            "matched_credentials: {}",
            evaluation.matched_credential_indexes.len()
        );
        if !evaluation.matched_issuers.is_empty() {
            println!(
                "matched_issuers:     {}",
                evaluation.matched_issuers.join(", ")
            );
        }
        println!(
            "credential_count:    {}",
            evaluation.verification.credential_count
        );
        println!("enterprise_provenance: {}", enterprise_provenance_count);
        if !enterprise_provider_ids.is_empty() {
            println!(
                "enterprise_providers: {}",
                enterprise_provider_ids.join(", ")
            );
        }
        if let Some(lifecycle) = evaluation.verification.passport_lifecycle.as_ref() {
            println!("lifecycle_state:     {}", lifecycle.state.label());
            if let Some(source) = lifecycle.source.as_deref() {
                println!("lifecycle_source:    {source}");
            }
        }
        println!(
            "valid_until:         {}",
            evaluation.verification.valid_until
        );
        if !evaluation.passport_reasons.is_empty() {
            println!("passport_reasons:");
            for reason in &evaluation.passport_reasons {
                println!("  - {reason}");
            }
        }
        if !evaluation.accepted {
            println!("rejections:");
            for result in &evaluation.credential_results {
                if result.accepted {
                    continue;
                }
                println!("  credential {} ({}):", result.index, result.issuer);
                for reason in &result.reasons {
                    println!("    - {}", reason);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_present(
    input: &Path,
    output: &Path,
    issuers: &[String],
    max_credentials: Option<usize>,
    json_output: bool,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    verify_agent_passport(&passport, unix_now()?)?;

    let presented = present_agent_passport(
        &passport,
        &PassportPresentationOptions {
            issuer_allowlist: issuers.iter().cloned().collect::<BTreeSet<_>>(),
            max_credentials,
        },
    )?;

    ensure_parent_dir(output)?;
    fs::write(output, serde_json::to_vec_pretty(&presented)?)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": output.display().to_string(),
                "subject": presented.subject,
                "credentialCount": presented.credentials.len(),
                "merkleRootCount": presented.merkle_roots.len(),
            }))?
        );
    } else {
        println!("wrote presented passport to {}", output.display());
        println!("subject:          {}", presented.subject);
        println!("credential_count: {}", presented.credentials.len());
        println!("merkle_roots:     {}", presented.merkle_roots.len());
    }
    Ok(())
}

pub(crate) fn cmd_passport_issuance_metadata(
    issuer_url: Option<&str>,
    signing_seed_file: Option<&Path>,
    passport_status_url: Option<&str>,
    passport_status_cache_ttl_secs: Option<u64>,
    json_output: bool,
    control_url: Option<&str>,
    _control_token: Option<&str>,
) -> Result<(), CliError> {
    let metadata = if let Some(url) = control_url {
        crate::trust_control::service_runtime::client::build_public_client(url)?
            .passport_issuer_metadata()?
    } else {
        local_passport_issuer_metadata(
            require_credential_issuer_url(issuer_url)?,
            signing_seed_file,
            passport_status_url,
            passport_status_cache_ttl_secs,
        )?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&metadata)?);
    } else {
        println!("credential_issuer: {}", metadata.credential_issuer);
        println!("token_endpoint:    {}", metadata.token_endpoint);
        println!("credential_endpoint: {}", metadata.credential_endpoint);
        println!(
            "configurations:    {}",
            metadata
                .credential_configurations_supported
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

pub(crate) fn cmd_passport_issuance_offer_create(
    input: &Path,
    output: Option<&Path>,
    issuer_url: Option<&str>,
    passport_issuance_offers_file: Option<&Path>,
    passport_statuses_file: Option<&Path>,
    signing_seed_file: Option<&Path>,
    credential_configuration_id: Option<&str>,
    ttl_secs: u64,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    let record = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .create_passport_issuance_offer(
                &crate::trust_control::CreatePassportIssuanceOfferRequest {
                    passport,
                    ttl_seconds: ttl_secs,
                    credential_configuration_id: credential_configuration_id.map(str::to_string),
                },
            )?
    } else {
        let path = require_passport_issuance_registry_path(passport_issuance_offers_file)?;
        PassportIssuanceOfferRegistry::update_for_issuance(path, |registry| {
            let metadata = local_passport_issuer_metadata(
                require_credential_issuer_url(issuer_url)?,
                signing_seed_file,
                None,
                None,
            )?;
            if passport_statuses_file.is_some() {
                portable_passport_status_reference(&passport, unix_now()?, passport_statuses_file)?;
            }
            registry.issue_offer(
                &metadata,
                passport,
                credential_configuration_id,
                ttl_secs,
                unix_now()?,
            )
        })?
    };

    if let Some(output) = output {
        ensure_parent_dir(output)?;
        fs::write(output, serde_json::to_vec_pretty(&record.offer)?)?;
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("passport issuance offer created");
        println!("offer_id:          {}", record.offer_id);
        println!("credential_issuer: {}", record.offer.credential_issuer);
        println!(
            "configuration_id:  {}",
            record.offer.primary_configuration_id()?
        );
        println!("state:             {:?}", record.state);
        println!("expires_at:        {}", record.expires_at);
        if let Some(output) = output {
            println!("offer_output:      {}", output.display());
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_issuance_token_redeem(
    offer_path: &Path,
    output: Option<&Path>,
    passport_issuance_offers_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    _control_token: Option<&str>,
) -> Result<(), CliError> {
    let offer = load_oid4vci_offer(offer_path)?;
    let request = Oid4vciTokenRequest {
        grant_type: chio_credentials::OID4VCI_PRE_AUTHORIZED_GRANT_TYPE.to_string(),
        pre_authorized_code: offer.pre_authorized_code()?.to_string(),
    };
    let token = if let Some(url) = control_url {
        crate::trust_control::service_runtime::client::build_public_client(url)?
            .redeem_passport_issuance_token(&request)?
    } else {
        let metadata = default_oid4vci_passport_issuer_metadata_with_status_distribution(
            &offer.credential_issuer,
            PassportStatusDistribution::default(),
        )?;
        let path = require_passport_issuance_registry_path(passport_issuance_offers_file)?;
        PassportIssuanceOfferRegistry::update(path, |registry| {
            registry.redeem_pre_authorized_code(&metadata, &request, unix_now()?, 300)
        })?
    };

    if let Some(output) = output {
        ensure_parent_dir(output)?;
        fs::write(output, serde_json::to_vec_pretty(&token)?)?;
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&token)?);
    } else {
        println!("passport issuance token redeemed");
        println!("token_type: {}", token.token_type);
        println!("expires_in: {}", token.expires_in);
        if let Some(output) = output {
            println!("token_output: {}", output.display());
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_issuance_credential_redeem(
    offer_path: &Path,
    token_path: &Path,
    output: Option<&Path>,
    passport_issuance_offers_file: Option<&Path>,
    passport_statuses_file: Option<&Path>,
    signing_seed_file: Option<&Path>,
    credential_configuration_id: Option<&str>,
    format: Option<&str>,
    json_output: bool,
    control_url: Option<&str>,
    _control_token: Option<&str>,
) -> Result<(), CliError> {
    let offer = load_oid4vci_offer(offer_path)?;
    let token = load_oid4vci_token(token_path)?;
    let metadata = if let Some(url) = control_url {
        crate::trust_control::service_runtime::client::build_public_client(url)?
            .passport_issuer_metadata()?
    } else {
        local_passport_issuer_metadata(&offer.credential_issuer, signing_seed_file, None, None)?
    };
    let resolved_credential_configuration_id = credential_configuration_id
        .map(str::to_string)
        .or_else(|| offer.primary_configuration_id().ok().map(str::to_string));
    let resolved_format = format.map(str::to_string).or_else(|| {
        resolved_credential_configuration_id
            .as_deref()
            .and_then(|configuration_id| {
                metadata
                    .credential_configuration(configuration_id)
                    .ok()
                    .map(|configuration| configuration.format.clone())
            })
    });
    let request = Oid4vciCredentialRequest {
        credential_configuration_id: resolved_credential_configuration_id,
        format: resolved_format,
        subject: offer
            .chio_offer_context
            .as_ref()
            .map(|context| context.subject.clone())
            .unwrap_or_default(),
    };
    let response = if let Some(url) = control_url {
        crate::trust_control::service_runtime::client::build_public_client(url)?
            .redeem_passport_issuance_credential(&token.access_token, &request)?
    } else {
        let path = require_passport_issuance_registry_path(passport_issuance_offers_file)?;
        PassportIssuanceOfferRegistry::update(path, |registry| {
            let portable_signing_keypair = signing_seed_file
                .map(crate::load_existing_authority_keypair)
                .transpose()?;
            let portable_status_registry = passport_statuses_file
                .map(load_passport_status_registry_for_admin)
                .transpose()?;
            registry.redeem_credential(
                &metadata,
                &token.access_token,
                &request,
                unix_now()?,
                portable_signing_keypair.as_ref(),
                passport_statuses_file.zip(portable_status_registry.as_ref()),
            )
        })?
    };

    if let Some(output) = output {
        ensure_parent_dir(output)?;
        fs::write(output, response.credential.write_output_bytes()?)?;
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("passport credential redeemed");
        if let Some(subject) = response.subject_hint() {
            println!("subject: {}", subject);
        }
        println!("format:  {}", response.format);
        if let Some(passport_id) = response.passport_id_hint() {
            println!("passport_id: {}", passport_id);
        }
        if let Some(output) = output {
            println!("credential_output: {}", output.display());
        }
    }
    Ok(())
}

#[path = "passport/verifier.rs"]
pub(crate) mod verifier;

fn load_passport_verifier_policy(path: &Path) -> Result<PassportVerifierPolicy, CliError> {
    let value: serde_json::Value = crate::input::config::load(path)?;
    if ["body", "signature", "signer_key"]
        .iter()
        .any(|key| value.get(key).is_some())
    {
        let document: SignedPassportVerifierPolicy = crate::input::project(value)?;
        verify_signed_passport_verifier_policy(&document)?;
        Ok(document.body.policy)
    } else {
        crate::input::project(value)
    }
}

fn resolve_challenge_policy_local(
    challenge: &PassportPresentationChallenge,
    verifier_policies_file: Option<&Path>,
    now: u64,
) -> Result<(Option<PassportVerifierPolicy>, Option<String>), CliError> {
    if let Some(policy) = challenge.policy.as_ref() {
        return Ok((Some(policy.clone()), Some("embedded".to_string())));
    }
    let Some(reference) = challenge.policy_ref.as_ref() else {
        return Ok((None, None));
    };
    let path = require_verifier_policy_registry_path(verifier_policies_file)?;
    let registry = load_verifier_policy_registry_for_admin(path)?;
    let document = registry.active_policy(&reference.policy_id, now)?;
    if document.body.verifier != challenge.verifier {
        return Err(CliError::policy_error(format!(
            "verifier policy `{}` is bound to verifier `{}` but challenge expects `{}`",
            document.body.policy_id, document.body.verifier, challenge.verifier
        )));
    }
    Ok((
        Some(document.body.policy.clone()),
        Some(format!("registry:{}", document.body.policy_id)),
    ))
}

#[cfg(test)]
mod passport_receipt_input_tests {
    use super::*;
    use chio_core::crypto::{AuthorityRole, RoleKeyResolver, RoleSigner};
    use chio_core::receipt::{
        body::{ChioReceipt, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
        kinds::TrustLevel,
    };
    use std::sync::Arc;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn signed_receipt(key: &Keypair, label: &str) -> chio_core::error::Result<ChioReceipt> {
        signed_attributed_receipt(key, label, None, None)
    }

    fn signed_attributed_receipt(
        key: &Keypair,
        label: &str,
        signed_subject: Option<chio_core::crypto::KeyId>,
        attributed_subject: Option<chio_core::crypto::KeyId>,
    ) -> chio_core::error::Result<ChioReceipt> {
        let body = ChioReceiptBody {
            id: label.to_string(),
            timestamp: 1_700_000_000,
            capability_id: "passport-test".into(),
            tool_server: "fixture".into(),
            tool_name: "read".into(),
            action: ToolCallAction::from_parameters(serde_json::json!({"label": label}))?,
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            decision: Some(Decision::Allow),
            content_hash: chio_core::sha256_hex(label.as_bytes()),
            policy_hash: chio_core::sha256_hex(b"passport-test-policy"),
            evidence: Vec::new(),
            metadata: attributed_subject.map(|subject| {
                serde_json::json!({
                    "attribution": {
                        "subject_key": subject.to_string(),
                        "issuer_key": "fixture",
                        "delegation_depth": 0,
                    }
                })
            }),
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: key.public_key().id(),
            subject: signed_subject,
        };
        ChioReceipt::sign(
            body,
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(key.clone())),
        )
    }

    #[test]
    fn scoring_rejects_invalid_key_sets_without_echoing_inputs() {
        let first = Keypair::from_seed(&[31; 32]).public_key().to_text();
        let second = Keypair::from_seed(&[32; 32]).public_key().to_text();
        let mut malformed = second.clone();
        malformed.replace_range(4..5, "!");
        for inputs in [
            vec![],
            vec![String::new()],
            vec![" ".to_owned()],
            vec![format!(" {first}")],
            vec![format!("{second}\n")],
            vec![format!("{first}=")],
            vec![first.clone(), malformed],
            vec![first.clone(), "invalid-operator-input".into()],
            vec![first.clone(), first.clone()],
            vec![first.clone(), second, first],
        ] {
            let Err(error) = passport_scoring_config(&inputs) else {
                panic!("accepted an invalid Receipt key set");
            };
            let diagnostic = format!("{error} {error:?}");
            for input in inputs {
                let text = input.trim();
                assert!(
                    text.is_empty() || !diagnostic.contains(text),
                    "diagnostic echoed a key input"
                );
            }
        }
    }

    #[test]
    fn scoring_resolves_only_explicit_receipt_keys() -> TestResult {
        let a = Keypair::from_seed(&[31; 32]).public_key();
        let b = Keypair::from_seed(&[32; 32]).public_key();
        let unknown = Keypair::from_seed(&[33; 32]).public_key();
        let scoring = passport_scoring_config(&[a.to_text(), b.to_text()])?;
        let pins = &scoring.trusted_kernel_keys;
        assert_eq!(pins.len(), 2);
        for key in [a, b] {
            let resolved = pins
                .resolve(AuthorityRole::Receipt, &key.id())
                .ok_or("configured Receipt key missing")?;
            assert_eq!(resolved.to_text(), key.to_text());
            assert!(pins.resolve(AuthorityRole::Capability, &key.id()).is_none());
        }
        assert!(pins
            .resolve(AuthorityRole::Receipt, &unknown.id())
            .is_none());
        Ok(())
    }

    #[test]
    fn one_invalid_receipt_rejects_the_whole_passport_corpus() -> TestResult {
        let a = Keypair::from_seed(&[31; 32]);
        let b = Keypair::from_seed(&[32; 32]);
        let outside = Keypair::from_seed(&[33; 32]);
        let scoring =
            passport_scoring_config(&[a.public_key().to_text(), b.public_key().to_text()])?;
        let first = signed_receipt(&a, "first")?;
        let last = signed_receipt(&b, "last")?;
        verified_passport_receipts(&[first.clone(), last.clone()], &scoring)?;
        assert!(verified_passport_receipts(
            std::slice::from_ref(&first),
            &ReputationConfig::default()
        )
        .is_err());

        let foreign = signed_receipt(&outside, "foreign")?;
        assert!(foreign.verify_signature(&outside.public_key())?);
        let mut substituted = signed_receipt(&b, "substituted")?;
        assert!(substituted.verify_signature(&b.public_key())?);
        substituted.signature = signed_receipt(&a, "signature-source")?.signature;
        let mut renamed = signed_receipt(&a, "renamed")?;
        assert!(renamed.verify_signature(&a.public_key())?);
        renamed.id = chio_core::sha256_hex(b"different receipt id");

        for (case, bad) in [
            ("unlisted signer", foreign),
            ("substituted signature", substituted),
            ("changed receipt id", renamed),
        ] {
            let receipts = [first.clone(), bad, last.clone()];
            assert!(
                verified_passport_receipts(&receipts, &scoring).is_err(),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn passport_scoring_rejects_partial_or_conflicting_subjects() -> TestResult {
        use chio_reputation::LocalReputationCorpus;
        let kernel = Keypair::from_seed(&[31; 32]);
        let subject = Keypair::from_seed(&[40; 32]).public_key().id();
        let other = Keypair::from_seed(&[41; 32]).public_key().id();
        let scoring = passport_scoring_config(&[kernel.public_key().to_text()])?;
        let until = 1_700_000_001;
        let mut corpus = LocalReputationCorpus::default();
        assert!(passport_scorecard(&subject, until, &corpus, &scoring).is_err());
        corpus.receipts.push(signed_attributed_receipt(
            &kernel,
            "local",
            None,
            Some(subject),
        )?);
        corpus.receipts.push(signed_attributed_receipt(
            &kernel,
            "bound",
            Some(subject),
            Some(subject),
        )?);
        let score = passport_scorecard(&subject, until, &corpus, &scoring)?;
        assert_eq!(score.history_depth.receipt_count, 2);
        assert_eq!(score.subject_key, subject.to_string());

        for (label, bound, attribution) in [
            ("conflicting signed subject", Some(other), Some(subject)),
            ("conflicting attribution", Some(subject), Some(other)),
            ("unattributed", None, None),
        ] {
            let receipt = signed_attributed_receipt(&kernel, label, bound, attribution)?;
            assert!(receipt.verify_signature(&kernel.public_key())?);
            corpus.receipts.push(receipt);
            assert!(
                passport_scorecard(&subject, until, &corpus, &scoring).is_err(),
                "{label}"
            );
            assert!(corpus.receipts.pop().is_some());
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod passport_error_classification_tests {
    use super::*;
    use chio_credentials::CredentialError;

    #[test]
    fn local_report_without_a_trusted_kernel_key_is_refused(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let seed = dir.path().join("credential.seed");
        let output = dir.path().join("passport.json");
        let receipts = dir.path().join("receipts.sqlite");
        let budget = dir.path().join("budget.sqlite");
        let key = Keypair::from_seed(&[31; 32]).public_key().to_text();
        for pins in [
            vec![],
            vec![key.clone(), "bad-key".to_owned()],
            vec![key.clone(), key.clone()],
        ] {
            // A malformed subject would produce a core decoding error if
            // trust validation were moved below subject parsing.
            let result = cmd_passport_create(
                "malformed-subject",
                &pins,
                &output,
                &seed,
                1,
                None,
                None,
                &[],
                false,
                None,
                Some(&receipts),
                Some(&budget),
                false,
            );
            assert!(matches!(result, Err(CliError::Chio(_))));
            assert!(std::fs::read_dir(dir.path())?.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn issuer_metadata_never_creates_signing_custody() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("missing-seed");
        assert!(
            local_passport_issuer_metadata("https://issuer.example", Some(&seed), None, None)
                .is_err()
        );
        assert!(!seed.exists());
    }

    #[test]
    fn signed_policy_failures_never_fall_back_to_bare_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let policy = PassportVerifierPolicy::default();
        std::fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
        assert_eq!(load_passport_verifier_policy(&path).unwrap(), policy);
        let signer = Keypair::from_seed(&[43; 32]);
        let mut signed = create_signed_passport_verifier_policy(
            &signer,
            "test-policy",
            "test-verifier",
            10,
            20,
            policy.clone(),
        )
        .unwrap();
        std::fs::write(&path, serde_json::to_vec(&signed).unwrap()).unwrap();
        assert_eq!(load_passport_verifier_policy(&path).unwrap(), policy);
        signed.body.expires_at = 21;
        std::fs::write(&path, serde_json::to_vec(&signed).unwrap()).unwrap();
        assert!(matches!(
            load_passport_verifier_policy(&path),
            Err(CliError::Credential(
                CredentialError::InvalidSignedVerifierPolicySignature
            ))
        ));
    }

    const CLI_CREDENTIAL_CODE: &str = "CHIO-CLI-CREDENTIAL";
    const CLI_OTHER_CODE: &str = "urn:chio:error:cli:other";

    fn assert_credential(error: &CliError) {
        assert_eq!(error.report().code, CLI_CREDENTIAL_CODE);
    }

    fn assert_cli_other(error: &CliError) {
        match error {
            CliError::Chio(chio) => {
                assert_eq!(chio.code().as_str(), CLI_OTHER_CODE);
                assert_eq!(chio.domain().as_str(), "cli");
            }
            other => panic!("expected registry-backed CliError::Chio, got: {other:?}"),
        }
    }

    #[test]
    fn credential_and_did_errors_keep_credential_domain() {
        let credential: CliError =
            CredentialError::InvalidOid4vciCredentialResponse("bad credential".to_string()).into();
        assert_credential(&credential);

        let did: CliError = CredentialError::Did(chio_did::DidError::InvalidPrefix).into();
        assert_credential(&did);
    }

    #[test]
    fn local_passport_registry_prerequisites_are_cli_errors() {
        let verifier = require_verifier_policy_registry_path(None).unwrap_err();
        assert_cli_other(&verifier);

        let statuses = require_passport_status_registry_path(None).unwrap_err();
        assert_cli_other(&statuses);

        let issuance = require_passport_issuance_registry_path(None).unwrap_err();
        assert_cli_other(&issuance);

        let issuer_url = require_credential_issuer_url(None).unwrap_err();
        assert_cli_other(&issuer_url);
    }

    #[test]
    fn challenge_policy_path_and_id_conflict_is_cli_error() {
        let issuers: Vec<String> = Vec::new();
        let err = verifier::cmd_passport_challenge_create(PassportChallengeCreateArgs {
            output: Path::new("unused.challenge.json"),
            verifier: "did:chio:verifier",
            ttl_secs: 60,
            issuers: &issuers,
            max_credentials: None,
            policy_path: Some(Path::new("policy.json")),
            policy_id: Some("policy-1"),
            verifier_policies_file: None,
            verifier_challenge_db: None,
            json_output: false,
            control_url: None,
            control_token: None,
        })
        .unwrap_err();

        assert_cli_other(&err);
    }
}
