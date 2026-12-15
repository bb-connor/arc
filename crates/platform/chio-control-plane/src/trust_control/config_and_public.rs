use super::report_validation::authority_status_response;
use super::*;

#[path = "config_and_public/generic_listing.rs"]
mod generic_listing;
#[path = "config_and_public/public_authority_read.rs"]
mod public_authority_read;
#[cfg(test)]
#[path = "config_and_public/public_authority_read/tests.rs"]
mod public_authority_tests;

use chio_security_types::clock::Clock;
pub(crate) use generic_listing::public_generic_registry_publisher;
#[cfg(test)]
pub(crate) use public_authority_read::public_passport_credential_issuer;
pub(crate) use public_authority_read::resolve_public_authority_signing_key_for_status;
pub(crate) use public_authority_read::{
    public_authority_status, public_authority_verification_status,
    public_passport_credential_issuer_with_status, public_replicated_authority_verification_status,
    resolve_public_oid4vp_verifier_trusted_public_keys, resolve_public_registry_signing_key,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeCapabilityRequest {
    pub(crate) capability_id: String,
    pub(crate) reason: chio_core_types::root_authority::RevocationReason,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeCapabilityResponse {
    /// The stored entry: the first write's `revoked_at` and reason stand.
    pub entry: chio_core_types::root_authority::RevocationEntry,
    pub newly_revoked: bool,
    pub roots_matched: u64,
    pub roots_revoked: u64,
}

pub fn serve(config: TrustServiceConfig) -> Result<(), CliError> {
    serve_with_optional_finding_challenge_executor(config, None, None, None, None, None, None)
}

/// Serve trust control with a checked cognition-market challenge runtime.
/// The ordinary [`serve`] entrypoint supplies no runtime and the challenge
/// route fails closed. The runtime's already-open authority store takes the
/// place of reopening `joint_authority_db_path` during startup.
pub fn serve_with_finding_challenge_runtime(
    config: TrustServiceConfig,
    runtime: FindingChallengeSubmissionRuntime,
) -> Result<(), CliError> {
    validate_finding_challenge_runtime(&config, &runtime)?;
    let (joint_authority_store, executor, authority_status_resolver) = runtime.into_parts();
    serve_with_optional_finding_challenge_executor(
        config,
        Some(joint_authority_store),
        None,
        None,
        None,
        Some(authority_status_resolver),
        Some(executor),
    )
}

/// Serve both cognition-market purchase and challenge flows in one runtime.
///
/// This is the production composition path for deployments whose challenge
/// coordinator and purchase executor share the serving-owned purchase store.
/// The injected rail must implement the idempotent observation contract of
/// [`FindingRailObserver`]; activation and participation renewal use it rather
/// than silently omitting settlement observation.
pub fn serve_with_finding_market_runtime(
    config: TrustServiceConfig,
    challenge_runtime: FindingChallengeSubmissionRuntime,
    purchase_executor: super::finding_purchase_routes::SharedFindingPurchaseExecutor,
    rail: Arc<dyn super::finding_handlers::FindingRailObserver>,
) -> Result<(), CliError> {
    validate_finding_challenge_runtime(&config, &challenge_runtime)?;
    validate_finding_market_mutation_fence(
        &challenge_runtime.mutation_fence(),
        &purchase_executor.mutation_fence(),
    )?;
    let (joint_authority_store, challenge_executor, authority_status_resolver) =
        challenge_runtime.into_parts();
    serve_with_optional_finding_challenge_executor(
        config,
        Some(joint_authority_store),
        Some(rail),
        Some(purchase_executor),
        None,
        Some(authority_status_resolver),
        Some(challenge_executor),
    )
}

pub(crate) fn validate_finding_market_mutation_fence(
    challenge_fence: &chio_kernel::admission_operation::StoreMutationFence,
    purchase_fence: &chio_kernel::admission_operation::StoreMutationFence,
) -> Result<(), CliError> {
    if challenge_fence != purchase_fence {
        return Err(CliError::cli_other_error(
            "finding purchase executor does not share the challenge serving authority".to_string(),
        ));
    }
    Ok(())
}

fn validate_finding_challenge_runtime(
    config: &TrustServiceConfig,
    runtime: &FindingChallengeSubmissionRuntime,
) -> Result<(), CliError> {
    if config.joint_authority_db_path.is_none() {
        return Err(CliError::cli_other_error(
            "finding challenge runtime requires the configured joint authority database"
                .to_string(),
        ));
    }
    if config.finding_market.as_ref() != Some(runtime.market_config()) {
        return Err(CliError::cli_other_error(
            "finding challenge runtime does not match the configured finding market".to_string(),
        ));
    }
    Ok(())
}

fn serve_with_optional_finding_challenge_executor(
    config: TrustServiceConfig,
    joint_authority_store: Option<Arc<SqliteAuthorityStore>>,
    rail: Option<Arc<dyn super::finding_handlers::FindingRailObserver>>,
    purchase_executor: Option<super::finding_purchase_routes::SharedFindingPurchaseExecutor>,
    seller_submission_executor: Option<
        super::finding_operator_seller_routes::SharedFindingSellerSubmissionExecutor,
    >,
    authority_status_resolver: Option<
        Arc<dyn super::finding_challenge_coordinator::FindingAuthorityStatusResolver>,
    >,
    executor: Option<Arc<dyn FindingChallengeSubmissionExecutor>>,
) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Liability, credential, and attestation artifacts can be deeply nested
        // during request validation and response serialization.
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .map_err(|error| {
            CliError::cli_other_error(format!("failed to start async runtime: {error}"))
        })?;
    runtime.block_on(async move {
        service_runtime::serve_async(
            config,
            joint_authority_store,
            rail,
            purchase_executor,
            seller_submission_executor,
            authority_status_resolver,
            executor,
        )
        .await
    })
}

/// Serve trust-control with an explicitly configured cognition-market
/// purchase adapter, fee rail, and current authority-status resolver. Ordinary
/// [`serve`] keeps the purchase route unavailable. Startup opens the configured
/// joint authority and rejects an executor with a different active mutation
/// fence before installing any route.
pub fn serve_with_finding_purchase_executor(
    config: TrustServiceConfig,
    executor: super::finding_purchase_routes::SharedFindingPurchaseExecutor,
    rail: Arc<dyn super::finding_handlers::FindingRailObserver>,
    authority_status_resolver: Arc<
        dyn super::finding_challenge_coordinator::FindingAuthorityStatusResolver,
    >,
) -> Result<(), CliError> {
    serve_with_optional_finding_challenge_executor(
        config,
        None,
        Some(rail),
        Some(executor),
        None,
        Some(authority_status_resolver),
        None,
    )
}

/// Serve a purchase-only cognition-market runtime over an authority store the
/// embedding operator already opened under its serving-owner fence.
///
/// This is the installed single-operator composition path. It avoids reopening
/// the authority database after the executor has already bound its durable
/// stores, while retaining the same path and mutation-fence validation used by
/// the combined challenge runtime.
pub fn serve_with_finding_purchase_runtime(
    config: TrustServiceConfig,
    joint_authority_store: Arc<SqliteAuthorityStore>,
    executor: super::finding_purchase_routes::SharedFindingPurchaseExecutor,
    rail: Arc<dyn super::finding_handlers::FindingRailObserver>,
    authority_status_resolver: Arc<
        dyn super::finding_challenge_coordinator::FindingAuthorityStatusResolver,
    >,
) -> Result<(), CliError> {
    if config.joint_authority_db_path.is_none() {
        return Err(CliError::cli_other_error(
            "finding purchase runtime requires the configured joint authority database".to_owned(),
        ));
    }
    joint_authority_store
        .verify_database_path(config.joint_authority_db_path.as_deref().ok_or_else(|| {
            CliError::cli_other_error(
                "finding purchase runtime has no configured authority database".to_owned(),
            )
        })?)
        .map_err(|error| {
            CliError::cli_other_error(format!(
                "finding purchase authority does not match the configured database: {error}"
            ))
        })?;
    validate_finding_market_mutation_fence(
        &joint_authority_store.mutation_fence(),
        &executor.mutation_fence(),
    )?;
    serve_with_optional_finding_challenge_executor(
        config,
        Some(joint_authority_store),
        Some(rail),
        Some(executor),
        None,
        Some(authority_status_resolver),
        None,
    )
}

/// Serve the installed single-operator market with scoped seller submission.
/// Privileged authoring keys stay behind the injected seller executor.
pub fn serve_with_finding_operator_runtime(
    config: TrustServiceConfig,
    joint_authority_store: Arc<SqliteAuthorityStore>,
    purchase_executor: super::finding_purchase_routes::SharedFindingPurchaseExecutor,
    seller_submission_executor: super::finding_operator_seller_routes::SharedFindingSellerSubmissionExecutor,
    rail: Arc<dyn super::finding_handlers::FindingRailObserver>,
    authority_status_resolver: Arc<
        dyn super::finding_challenge_coordinator::FindingAuthorityStatusResolver,
    >,
) -> Result<(), CliError> {
    if config.joint_authority_db_path.is_none() {
        return Err(CliError::cli_other_error(
            "finding operator runtime requires the configured joint authority database".to_owned(),
        ));
    }
    joint_authority_store
        .verify_database_path(config.joint_authority_db_path.as_deref().ok_or_else(|| {
            CliError::cli_other_error(
                "finding operator runtime has no configured authority database".to_owned(),
            )
        })?)
        .map_err(|error| {
            CliError::cli_other_error(format!(
                "finding operator authority does not match the configured database: {error}"
            ))
        })?;
    validate_finding_market_mutation_fence(
        &joint_authority_store.mutation_fence(),
        &purchase_executor.mutation_fence(),
    )?;
    serve_with_optional_finding_challenge_executor(
        config,
        Some(joint_authority_store),
        Some(rail),
        Some(purchase_executor),
        Some(seller_submission_executor),
        Some(authority_status_resolver),
        None,
    )
}

/// Serve purchase, scoped seller admission, and challenge filing from one
/// serving authority and one market configuration.
pub fn serve_with_finding_operator_market_runtime(
    config: TrustServiceConfig,
    challenge_runtime: FindingChallengeSubmissionRuntime,
    purchase_executor: super::finding_purchase_routes::SharedFindingPurchaseExecutor,
    seller_submission_executor: super::finding_operator_seller_routes::SharedFindingSellerSubmissionExecutor,
    rail: Arc<dyn super::finding_handlers::FindingRailObserver>,
) -> Result<(), CliError> {
    validate_finding_challenge_runtime(&config, &challenge_runtime)?;
    validate_finding_market_mutation_fence(
        &challenge_runtime.mutation_fence(),
        &purchase_executor.mutation_fence(),
    )?;
    let (joint_authority_store, challenge_executor, authority_status_resolver) =
        challenge_runtime.into_parts();
    serve_with_optional_finding_challenge_executor(
        config,
        Some(joint_authority_store),
        Some(rail),
        Some(purchase_executor),
        Some(seller_submission_executor),
        Some(authority_status_resolver),
        Some(challenge_executor),
    )
}

#[cfg(test)]
mod finding_market_runtime_tests {
    use chio_kernel::admission_operation::StoreMutationFence;

    use super::validate_finding_market_mutation_fence;

    fn fence(store: &str, lease: &str, owner_epoch: u64) -> StoreMutationFence {
        StoreMutationFence {
            store_uuid: store.to_owned(),
            lease_id: lease.to_owned(),
            owner_epoch,
        }
    }

    #[test]
    fn market_runtimes_require_one_serving_fence() {
        let challenge = fence("store-a", "lease-a", 7);
        assert!(validate_finding_market_mutation_fence(&challenge, &challenge).is_ok());

        for purchase in [
            fence("store-b", "lease-a", 7),
            fence("store-a", "lease-b", 7),
            fence("store-a", "lease-a", 8),
        ] {
            let Err(error) = validate_finding_market_mutation_fence(&challenge, &purchase) else {
                panic!("a different purchase authority fence must fail closed");
            };
            assert!(error
                .to_string()
                .contains("does not share the challenge serving authority"));
        }
    }
}

pub(crate) fn validate_enterprise_provider_registry(
    path: Option<&std::path::Path>,
    surface: &str,
) -> Result<(), CliError> {
    let Some(path) = path else {
        return Ok(());
    };
    let registry = EnterpriseProviderRegistry::load(path)?;
    for record in registry.providers.values() {
        if !record.validation_errors.is_empty() {
            warn!(
                surface,
                provider_id = %record.provider_id,
                errors = ?record.validation_errors,
                "enterprise provider record is invalid and will stay unavailable for admission"
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_verifier_policy_registry(
    path: Option<&std::path::Path>,
    surface: &str,
) -> Result<(), CliError> {
    let clock_now = unix_timestamp_now()?;
    let Some(path) = path else {
        return Ok(());
    };
    let registry = VerifierPolicyRegistry::load(path)?;
    for document in registry.policies.values() {
        if let Err(error) = ensure_signed_passport_verifier_policy_active(document, clock_now) {
            warn!(
                surface,
                policy_id = %document.body.policy_id,
                error = %error,
                "stored verifier policy is structurally valid but currently inactive"
            );
        }
    }
    Ok(())
}

fn configured_enterprise_provider_registry_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.enterprise_providers_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "enterprise provider admin requires --enterprise-providers-file on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_federation_policy_registry_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.federation_policies_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "permissionless federation administration requires --federation-policies-file on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_scim_lifecycle_registry_path(config: &TrustServiceConfig) -> Result<&Path, CliError> {
    config.scim_lifecycle_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "scim lifecycle automation requires --scim-lifecycle-file on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_verifier_policy_registry_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.verifier_policies_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "verifier policy administration requires --verifier-policies-file on the trust-control service"
                .to_string(),
        )
    })
}

pub(crate) fn configured_verifier_challenge_db_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.verifier_challenge_db_path.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "remote verifier challenge flows require --verifier-challenge-db on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_passport_status_registry_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.passport_statuses_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "passport lifecycle administration requires --passport-statuses-file on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_passport_issuance_registry_path(
    config: &TrustServiceConfig,
) -> Result<&Path, CliError> {
    config.passport_issuance_offers_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "passport issuance requires --passport-issuance-offers-file on the trust-control service"
                .to_string(),
        )
    })
}

#[cfg(test)]
pub(crate) fn configured_passport_credential_issuer(
    config: &TrustServiceConfig,
) -> Result<Oid4vciCredentialIssuerMetadata, CliError> {
    passport_credential_issuer_with(config, resolve_oid4vp_verifier_signing_key)
}

pub(crate) fn passport_credential_issuer_with(
    config: &TrustServiceConfig,
    signing_key: impl FnOnce(&TrustServiceConfig) -> Result<Keypair, CliError>,
) -> Result<Oid4vciCredentialIssuerMetadata, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "passport issuance requires --advertise-url on the trust-control service".to_string(),
        )
    })?;
    let passport_status_distribution = default_passport_status_distribution(config);
    let portable_signing_public_key =
        if config.authority_seed_path.is_some() || config.authority_db_path.is_some() {
            Some(signing_key(config)?.public_key())
        } else {
            None
        };
    default_oid4vci_passport_issuer_metadata_with_signing_key(
        advertise_url,
        passport_status_distribution,
        portable_signing_public_key.as_ref(),
    )
    .map_err(CliError::from)
}

fn configured_certification_registry_path(config: &TrustServiceConfig) -> Result<&Path, CliError> {
    config.certification_registry_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "certification registry administration requires --certification-registry-file on the trust-control service"
                .to_string(),
        )
    })
}

fn configured_certification_discovery_path(config: &TrustServiceConfig) -> Result<&Path, CliError> {
    config.certification_discovery_file.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "certification discovery requires --certification-discovery-file on the trust-control service"
                .to_string(),
        )
    })
}

pub(crate) fn configured_public_certification_metadata(
    config: &TrustServiceConfig,
) -> Result<CertificationPublicMetadata, CliError> {
    let clock_now = unix_timestamp_now()?;
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "public certification metadata requires --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let registry_url = advertise_url.trim_end_matches('/').to_string();
    if registry_url.is_empty() {
        return Err(CliError::cli_other_error(
            "public certification metadata requires a non-empty advertise_url".to_string(),
        ));
    }
    let generated_at = clock_now;
    Ok(CertificationPublicMetadata {
        schema: "chio.certify.discovery-metadata.v1".to_string(),
        generated_at,
        expires_at: generated_at.saturating_add(config.certification_public_metadata_ttl_seconds),
        publisher: crate::certify::CertificationPublicPublisher {
            publisher_id: registry_url.clone(),
            publisher_name: None,
            registry_url: registry_url.clone(),
        },
        public_resolve_path_template: format!(
            "{registry_url}/v1/public/certifications/resolve/{{tool_server_id}}"
        ),
        public_search_path: format!("{registry_url}{PUBLIC_CERTIFICATION_SEARCH_PATH}"),
        public_transparency_path: format!("{registry_url}{PUBLIC_CERTIFICATION_TRANSPARENCY_PATH}"),
        supported_profiles: vec![crate::certify::CertificationSupportedProfile {
            criteria_profile: "conformance-all-pass-v1".to_string(),
            evidence_profile: "conformance-report-bundle-v1".to_string(),
        }],
        discovery_informational_only: true,
    })
}

pub(crate) fn load_enterprise_provider_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, EnterpriseProviderRegistry), CliError> {
    let path = configured_enterprise_provider_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        EnterpriseProviderRegistry::load(&path)?
    } else {
        EnterpriseProviderRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_federation_policy_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, FederationAdmissionPolicyRegistry), CliError> {
    let path = configured_federation_policy_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        FederationAdmissionPolicyRegistry::load(&path, config.federation_identity_keys()?)?
    } else {
        FederationAdmissionPolicyRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_scim_lifecycle_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(crate::signed_input::RegistryLock, ScimLifecycleRegistry), Response> {
    let path = configured_scim_lifecycle_registry_path(config)
        .map_err(|error| scim_error_response(StatusCode::CONFLICT, &error.to_string()))?;
    ScimLifecycleRegistry::load_for_update(path).map_err(|error| {
        let status = match error {
            crate::passport_verifier::RegistryUpdateError::Busy => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::CONFLICT,
        };
        scim_error_response(status, &error.to_string())
    })
}

pub(crate) fn load_verifier_policy_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, VerifierPolicyRegistry), CliError> {
    let path = configured_verifier_policy_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        VerifierPolicyRegistry::load(&path)?
    } else {
        VerifierPolicyRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_passport_issuance_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, PassportIssuanceOfferRegistry), CliError> {
    let path = configured_passport_issuance_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        PassportIssuanceOfferRegistry::load(&path)?
    } else {
        PassportIssuanceOfferRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_passport_status_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, PassportStatusRegistry), CliError> {
    let path = configured_passport_status_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        PassportStatusRegistry::load(&path)?
    } else {
        PassportStatusRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_certification_registry_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, CertificationRegistry), CliError> {
    let path = configured_certification_registry_path(config)?.to_path_buf();
    let registry = if path.exists() {
        CertificationRegistry::load(&path)?
    } else {
        CertificationRegistry::default()
    };
    Ok((path, registry))
}

pub(crate) fn load_certification_discovery_network_for_admin(
    config: &TrustServiceConfig,
) -> Result<(PathBuf, CertificationDiscoveryNetwork), CliError> {
    let path = configured_certification_discovery_path(config)?.to_path_buf();
    let network = CertificationDiscoveryNetwork::load(&path)?;
    Ok((path, network))
}

/// Resolves the challenge policy, reading a referenced policy from the
/// registry file as it is now. One call reads the file once. Missing pinned
/// policy signers are server configuration and answer 503; every other
/// refusal answers 400.
pub(crate) fn resolve_verifier_policy_for_challenge(
    state: &TrustServiceState,
    challenge: &PassportPresentationChallenge,
    now: u64,
) -> Result<(Option<PassportVerifierPolicy>, Option<String>), Response> {
    let bad_request =
        |error: CliError| plain_http_error(StatusCode::BAD_REQUEST, &error.to_string());
    if let Some(policy) = challenge.policy.as_ref() {
        return Ok((Some(policy.clone()), Some("embedded".to_string())));
    }
    let Some(reference) = challenge.policy_ref.as_ref() else {
        return Ok((None, None));
    };
    let Some(registry_path) = state.config.verifier_policies_file.as_deref() else {
        return Err(bad_request(CliError::cli_other_error(
            "verifier policy reference requires a configured verifier policy registry".to_string(),
        )));
    };
    let trusted = state
        .passport_verifier_policy_keys()
        .map_err(|error| plain_http_error(StatusCode::SERVICE_UNAVAILABLE, &error.to_string()))?;
    let registry = VerifierPolicyRegistry::load(registry_path).map_err(bad_request)?;
    let document = registry
        .active_policy(&reference.policy_id, now, trusted.as_ref())
        .map_err(bad_request)?;
    if document.body.verifier != challenge.verifier {
        return Err(bad_request(CliError::cli_other_error(format!(
            "verifier policy `{}` is bound to verifier `{}` but challenge expects `{}`",
            document.body.policy_id, document.body.verifier, challenge.verifier
        ))));
    }
    Ok((
        Some(document.body.policy.clone()),
        Some(format!("registry:{}", document.body.policy_id)),
    ))
}

pub(crate) fn passport_lifecycle_reason(lifecycle: &PassportLifecycleResolution) -> String {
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

pub(crate) fn default_passport_status_distribution(
    config: &TrustServiceConfig,
) -> PassportStatusDistribution {
    if config.passport_statuses_file.is_none() {
        return PassportStatusDistribution::default();
    }
    config
        .advertise_url
        .as_deref()
        .map(|advertise_url| PassportStatusDistribution {
            resolve_urls: vec![format!(
                "{advertise_url}/v1/public/passport/statuses/resolve"
            )],
            cache_ttl_secs: Some(300),
        })
        .unwrap_or_default()
}

pub(crate) fn resolve_passport_lifecycle_for_service(
    config: &TrustServiceConfig,
    passport: &AgentPassport,
    at: u64,
    keys: &dyn chio_core::crypto::RoleKeyResolver,
) -> Result<Option<PassportLifecycleResolution>, CliError> {
    let Some(_) = config.passport_statuses_file.as_deref() else {
        return Ok(None);
    };
    let (path, registry) = load_passport_status_registry_for_admin(config)?;
    let mut lifecycle = registry.resolve_for_passport(passport, at, keys)?;
    lifecycle.source = Some("registry:trust-control".to_string());
    crate::passport_revocation::check_presented_passport_revocation(&path, &lifecycle, passport)?;
    Ok(Some(lifecycle))
}

/// Resolves `passport_id` against the configured lifecycle registry and its
/// durable revocation oracle.
pub(crate) fn resolve_passport_status_for_service(
    config: &TrustServiceConfig,
    passport_id: &str,
    at: u64,
) -> Result<PassportLifecycleResolution, CliError> {
    let (path, registry) = load_passport_status_registry_for_admin(config)?;
    let mut resolution = registry.resolve_at(passport_id, at);
    resolution.source = Some("registry:trust-control".to_string());
    crate::passport_revocation::check_registered_passport_revocation(
        &path,
        &registry,
        &resolution,
    )?;
    Ok(resolution)
}

pub(crate) fn portable_passport_status_reference_for_service(
    config: &TrustServiceConfig,
    passport: &AgentPassport,
    at: u64,
    keys: &dyn chio_core::crypto::RoleKeyResolver,
) -> Result<Option<chio_credentials::Oid4vciChioPassportStatusReference>, CliError> {
    let Some(_) = config.passport_statuses_file.as_deref() else {
        return Ok(None);
    };
    let (path, registry) = load_passport_status_registry_for_admin(config)?;
    crate::passport_revocation::portable_passport_status_reference(
        &path, &registry, passport, at, keys,
    )
    .map(Some)
}

pub(crate) fn passport_presentation_transport_for_service(
    config: &TrustServiceConfig,
    challenge: &PassportPresentationChallenge,
) -> Result<Option<PassportPresentationTransport>, CliError> {
    let Some(advertise_url) = config.advertise_url.as_deref() else {
        return Ok(None);
    };
    let challenge_id = challenge
        .challenge_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CliError::cli_other_error(
                "public holder transport requires challenges to include a non-empty challenge_id"
                    .to_string(),
            )
        })?;
    Ok(Some(PassportPresentationTransport {
        challenge_id: challenge_id.to_string(),
        challenge_url: format!("{advertise_url}/v1/public/passport/challenges/{challenge_id}"),
        submit_url: format!("{advertise_url}/v1/public/passport/challenges/verify"),
    }))
}

pub(crate) fn consume_challenge_if_configured(
    config: &TrustServiceConfig,
    challenge: &PassportPresentationChallenge,
    presentation: &PassportPresentationResponse,
    consumer: ChallengeConsumer,
    now: u64,
) -> Result<Option<String>, CliError> {
    let Some(path) = config.verifier_challenge_db_path.as_deref() else {
        if challenge.policy_ref.is_some() {
            return Err(CliError::cli_other_error(
                "stored verifier challenges require --verifier-challenge-db on the trust-control service"
                    .to_string(),
            ));
        }
        return Ok(None);
    };
    let store = PassportVerifierChallengeStore::open(path)?;
    store.consume(challenge, presentation, consumer, now)?;
    Ok(Some("consumed".to_string()))
}

fn generate_oid4vp_token(prefix: &str, seed: &str) -> String {
    let digest = sha256_hex(seed.as_bytes());
    format!("{prefix}-{}", &digest[..24])
}

pub(crate) fn oid4vp_same_device_url(request_uri: &str) -> String {
    format!(
        "{OID4VP_OPENID4VP_SCHEME}?request_uri={}",
        utf8_percent_encode(request_uri, NON_ALPHANUMERIC)
    )
}

fn oid4vp_wallet_exchange_url(
    config: &TrustServiceConfig,
    request_id: &str,
) -> Result<String, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "wallet exchange descriptor requires --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    Ok(format!(
        "{advertise_url}{}",
        service_runtime::client::path_with_encoded_param(
            PUBLIC_PASSPORT_WALLET_EXCHANGE_PATH,
            "request_id",
            request_id
        )
    ))
}

pub(crate) fn oid4vp_cross_device_url(
    config: &TrustServiceConfig,
    request_id: &str,
    request_uri: &str,
) -> Result<String, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "OID4VP verifier requests require --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    Ok(format!(
        "{advertise_url}{}?request_uri={}",
        service_runtime::client::path_with_encoded_param(
            PUBLIC_PASSPORT_OID4VP_LAUNCH_PATH,
            "request_id",
            request_id
        ),
        utf8_percent_encode(request_uri, NON_ALPHANUMERIC)
    ))
}

pub(crate) fn build_oid4vp_wallet_exchange_response(
    config: &TrustServiceConfig,
    request: &Oid4vpRequestObject,
    transaction: WalletExchangeTransactionState,
    same_device_url: &str,
    cross_device_url: &str,
) -> Result<WalletExchangeStatusResponse, CliError> {
    let descriptor = build_wallet_exchange_descriptor_for_oid4vp(
        request,
        &oid4vp_wallet_exchange_url(config, &request.jti)?,
        same_device_url,
        cross_device_url,
        Some(cross_device_url),
    )
    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    transaction
        .validate()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(WalletExchangeStatusResponse {
        descriptor,
        transaction,
        identity_assertion: request.identity_assertion.clone(),
    })
}

pub(crate) fn authority_status_for_config(
    config: &TrustServiceConfig,
) -> Result<TrustAuthorityStatus, CliError> {
    if let Some(path) = config.authority_db_path.as_deref() {
        return public_authority_read::sqlite_authority_status(
            path,
            config,
            &config.authority_clock(),
        );
    }

    config.validate_sqlite_authority()?;
    let Some(path) = config.authority_seed_path.as_deref() else {
        return Err(CliError::cli_other_error(
            "OID4VP verifier trust material requires --authority-seed-file or --authority-db"
                .to_string(),
        ));
    };
    super::report_validation::seed_authority_status(path)
}

pub(crate) fn trusted_public_keys_from_status(
    status: &TrustAuthorityStatus,
) -> Result<Vec<PublicKey>, CliError> {
    if !status.configured {
        return Err(CliError::cli_other_error(
            "OID4VP verifier trust material requires a configured authority".to_string(),
        ));
    }
    let mut trusted = status
        .trusted_public_keys
        .iter()
        .map(|value| PublicKey::from_text(value))
        .collect::<Result<Vec<_>, _>>()?;
    // A lifecycle projection's live list is authoritative. Its head may be a
    // future successor that has not acquired verification authority yet.
    if status.issuer_state.is_none() {
        if let Some(current) = status.public_key.as_deref() {
            let current = PublicKey::from_text(current)?;
            if !trusted.iter().any(|public_key| public_key == &current) {
                trusted.push(current);
            }
        }
    }
    if trusted.is_empty() {
        return Err(CliError::cli_other_error(
            "OID4VP verifier trust material did not publish any signing keys".to_string(),
        ));
    }
    Ok(trusted)
}

pub(crate) fn build_oid4vp_verifier_metadata(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
) -> Result<Oid4vpVerifierMetadata, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "OID4VP verifier metadata requires --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let status = public_authority_status(config, clock)?;
    oid4vp_verifier_metadata_from_status(advertise_url, &status)
}

pub(crate) fn build_oid4vp_verifier_metadata_from_status(
    config: &TrustServiceConfig,
    status: &TrustAuthorityStatus,
) -> Result<Oid4vpVerifierMetadata, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "OID4VP verifier metadata requires --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    oid4vp_verifier_metadata_from_status(advertise_url, status)
}

fn oid4vp_verifier_metadata_from_status(
    advertise_url: &str,
    status: &TrustAuthorityStatus,
) -> Result<Oid4vpVerifierMetadata, CliError> {
    let trusted_public_keys = trusted_public_keys_from_status(status)?;
    let metadata = Oid4vpVerifierMetadata {
        verifier_id: advertise_url.to_string(),
        client_id: advertise_url.to_string(),
        client_id_scheme: OID4VP_CLIENT_ID_SCHEME_REDIRECT_URI.to_string(),
        request_uri_prefix: format!("{advertise_url}/v1/public/passport/oid4vp/requests/"),
        response_uri: format!("{advertise_url}{PUBLIC_PASSPORT_OID4VP_DIRECT_POST_PATH}"),
        same_device_launch_prefix: format!("{OID4VP_OPENID4VP_SCHEME}?request_uri="),
        jwks_uri: format!("{advertise_url}{OID4VCI_JWKS_PATH}"),
        request_object_signing_alg_values_supported: vec![
            chio_credentials::JOSE_ALG_ML_DSA_87.to_string()
        ],
        response_mode: OID4VP_RESPONSE_MODE_DIRECT_POST_JWT.to_string(),
        response_type: OID4VP_RESPONSE_TYPE_VP_TOKEN.to_string(),
        credential_format: CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string(),
        credential_vct: CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string(),
        authority_generation: status.generation,
        authority_rotated_at: status.rotated_at,
        trusted_key_count: trusted_public_keys.len(),
    };
    metadata
        .validate()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(metadata)
}

pub(crate) fn build_oid4vp_verifier_jwks(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
) -> Result<PortableJwkSet, CliError> {
    let trusted_public_keys = resolve_public_oid4vp_verifier_trusted_public_keys(config, clock)?;
    Ok(build_portable_jwks(&trusted_public_keys))
}

pub(crate) fn build_oid4vp_verifier_jwks_from_status(
    status: &TrustAuthorityStatus,
) -> Result<PortableJwkSet, CliError> {
    Ok(build_portable_jwks(&trusted_public_keys_from_status(
        status,
    )?))
}

pub(crate) fn now_unix_secs() -> Result<u64, chio_security_types::clock::ClockError> {
    use chio_security_types::clock::{Clock, SystemClock};
    SystemClock.unix_millis().map(|now| now.as_secs())
}

fn public_discovery_guardrails() -> PublicDiscoveryImportGuardrails {
    PublicDiscoveryImportGuardrails::default()
}

pub(crate) fn build_public_issuer_discovery_with_status(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
    status: Option<&TrustAuthorityStatus>,
    attestation: Option<&super::attestation_import_signers::TrustServiceAttestation>,
) -> Result<SignedPublicIssuerDiscovery, CliError> {
    let loaded;
    let status = match status {
        Some(status) => status,
        None => {
            loaded = public_authority_status(config, clock)?;
            &loaded
        }
    };
    let signing_key = resolve_public_authority_signing_key_for_status(config, clock, status)?;
    let metadata = passport_credential_issuer_with(config, |_| Ok(signing_key.clone()))?;
    let now = now_unix_secs()?;
    let metadata_sha256 = sha256_hex(&canonical_json_bytes(&metadata)?);
    let credential_configuration_ids = metadata
        .credential_configurations_supported
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    let passport_status_distribution = metadata
        .chio_profile
        .as_ref()
        .map(|profile| profile.passport_status_distribution.clone())
        .unwrap_or_default();
    create_signed_public_issuer_discovery(
        attestation_signer(attestation)?,
        chio_credentials::SignedPublicIssuerDiscoveryInput {
            discovery_id: format!("issuer-discovery:{}", metadata.credential_issuer),
            issuer: metadata.credential_issuer.clone(),
            version: status.generation.unwrap_or(1).max(1),
            published_at: now,
            expires_at: now.saturating_add(PUBLIC_DISCOVERY_TTL_SECS),
            metadata_url: format!(
                "{}{OID4VCI_ISSUER_METADATA_PATH}",
                metadata.credential_issuer
            ),
            metadata_sha256,
            jwks_uri: metadata.jwks_uri.clone(),
            credential_configuration_ids,
            passport_status_distribution,
            import_guardrails: public_discovery_guardrails(),
        },
    )
    .map_err(CliError::from)
}

/// The TrustServiceAttestation signer loaded at startup. Discovery and
/// transparency documents sign only with it.
fn attestation_signer(
    attestation: Option<&super::attestation_import_signers::TrustServiceAttestation>,
) -> Result<&chio_core::crypto::RoleSigner, CliError> {
    attestation
        .map(super::attestation_import_signers::TrustServiceAttestation::signer)
        .ok_or_else(|| {
            CliError::cli_other_error(
                "trust-service attestation signing requires its role seed file".to_string(),
            )
        })
}

pub(crate) fn build_public_verifier_discovery_with_status(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
    status: Option<&TrustAuthorityStatus>,
    attestation: Option<&super::attestation_import_signers::TrustServiceAttestation>,
) -> Result<SignedPublicVerifierDiscovery, CliError> {
    let loaded;
    let status = match status {
        Some(status) => status,
        None => {
            loaded = public_authority_status(config, clock)?;
            &loaded
        }
    };
    let metadata = build_oid4vp_verifier_metadata_from_status(config, status)?;
    let now = now_unix_secs()?;
    let metadata_sha256 = sha256_hex(&canonical_json_bytes(&metadata)?);
    create_signed_public_verifier_discovery(
        attestation_signer(attestation)?,
        chio_credentials::SignedPublicVerifierDiscoveryInput {
            discovery_id: format!("verifier-discovery:{}", metadata.verifier_id),
            verifier: metadata.verifier_id.clone(),
            version: status.generation.unwrap_or(1).max(1),
            published_at: now,
            expires_at: now.saturating_add(PUBLIC_DISCOVERY_TTL_SECS),
            metadata_url: format!("{}{OID4VP_VERIFIER_METADATA_PATH}", metadata.verifier_id),
            metadata_sha256,
            jwks_uri: metadata.jwks_uri.clone(),
            request_uri_prefix: metadata.request_uri_prefix.clone(),
            import_guardrails: public_discovery_guardrails(),
        },
    )
    .map_err(CliError::from)
}

pub(crate) fn build_public_discovery_transparency(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
    attestation: Option<&super::attestation_import_signers::TrustServiceAttestation>,
) -> Result<SignedPublicDiscoveryTransparency, CliError> {
    build_public_discovery_transparency_with_status(config, clock, None, attestation)
}

pub(crate) fn build_public_discovery_transparency_with_status(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
    status: Option<&TrustAuthorityStatus>,
    attestation: Option<&super::attestation_import_signers::TrustServiceAttestation>,
) -> Result<SignedPublicDiscoveryTransparency, CliError> {
    let loaded;
    let status = match status {
        Some(status) => status,
        None => {
            loaded = public_authority_status(config, clock)?;
            &loaded
        }
    };
    let issuer =
        build_public_issuer_discovery_with_status(config, clock, Some(status), attestation)?;
    let verifier =
        build_public_verifier_discovery_with_status(config, clock, Some(status), attestation)?;
    let now = now_unix_secs()?;
    let publisher = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "public discovery transparency requires --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let entries = vec![
        PublicDiscoveryTransparencyEntry {
            kind: PublicDiscoveryEntryKind::Issuer,
            discovery_id: issuer.body.discovery_id.clone(),
            metadata_url: issuer.body.metadata_url.clone(),
            document_body_digest: sha256_hex(&canonical_json_bytes(&issuer.body)?),
            published_at: issuer.body.published_at,
            expires_at: issuer.body.expires_at,
        },
        PublicDiscoveryTransparencyEntry {
            kind: PublicDiscoveryEntryKind::Verifier,
            discovery_id: verifier.body.discovery_id.clone(),
            metadata_url: verifier.body.metadata_url.clone(),
            document_body_digest: sha256_hex(&canonical_json_bytes(&verifier.body)?),
            published_at: verifier.body.published_at,
            expires_at: verifier.body.expires_at,
        },
    ];
    create_signed_public_discovery_transparency(
        attestation_signer(attestation)?,
        chio_credentials::SignedPublicDiscoveryTransparencyInput {
            transparency_id: format!("public-discovery-transparency:{publisher}"),
            publisher: publisher.to_string(),
            version: status.generation.unwrap_or(1).max(1),
            published_at: now,
            expires_at: now.saturating_add(PUBLIC_DISCOVERY_TTL_SECS),
            entries,
            import_guardrails: public_discovery_guardrails(),
        },
    )
    .map_err(CliError::from)
}

pub(crate) fn build_oid4vp_request_for_service(
    config: &TrustServiceConfig,
    payload: &CreateOid4vpRequest,
    now: u64,
) -> Result<Oid4vpRequestObject, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "OID4VP verifier requests require --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let _ = configured_verifier_challenge_db_path(config)?;
    let ttl_seconds = payload.ttl_seconds.unwrap_or(300).clamp(30, 600);
    let entropy = crate::signed_input::random_hex_32()
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    let request_id = generate_oid4vp_token(
        "oid4vp",
        &format!(
            "{advertise_url}:{now}:{entropy}:{}",
            payload.disclosure_claims.join(",")
        ),
    );
    let nonce = generate_oid4vp_token(
        "nonce",
        &format!(
            "{request_id}:{entropy}:{}",
            payload.issuer_allowlist.join(",")
        ),
    );
    let state = generate_oid4vp_token("state", &format!("{request_id}:{ttl_seconds}:{entropy}"));
    let response_uri = format!("{advertise_url}{PUBLIC_PASSPORT_OID4VP_DIRECT_POST_PATH}");
    let request_uri = format!(
        "{advertise_url}{}",
        service_runtime::client::path_with_encoded_param(
            PUBLIC_PASSPORT_OID4VP_REQUEST_PATH,
            "request_id",
            &request_id
        )
    );
    let identity_assertion = payload
        .identity_assertion
        .as_ref()
        .map(|assertion| {
            if assertion.subject.trim().is_empty() {
                return Err(CliError::cli_other_error(
                    "OID4VP identity assertion subject must not be empty".to_string(),
                ));
            }
            if assertion.continuity_id.trim().is_empty() {
                return Err(CliError::cli_other_error(
                    "OID4VP identity assertion continuity_id must not be empty".to_string(),
                ));
            }
            if assertion
                .provider
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                return Err(CliError::cli_other_error(
                    "OID4VP identity assertion provider must not be empty when present".to_string(),
                ));
            }
            if assertion
                .session_hint
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                return Err(CliError::cli_other_error(
                    "OID4VP identity assertion session_hint must not be empty when present"
                        .to_string(),
                ));
            }
            let assertion_ttl = assertion.ttl_seconds.unwrap_or(ttl_seconds).clamp(30, 600);
            let identity_assertion = ChioIdentityAssertion {
                verifier_id: advertise_url.to_string(),
                subject: assertion.subject.clone(),
                continuity_id: assertion.continuity_id.clone(),
                issued_at: now,
                expires_at: now
                    .saturating_add(assertion_ttl)
                    .min(now.saturating_add(ttl_seconds)),
                provider: assertion.provider.clone(),
                session_hint: assertion.session_hint.clone(),
                bound_request_id: Some(request_id.clone()),
            };
            identity_assertion
                .validate_at(now)
                .map_err(CliError::cli_other_error)?;
            Ok(identity_assertion)
        })
        .transpose()?;
    let request = Oid4vpRequestObject {
        client_id: advertise_url.to_string(),
        client_id_scheme: OID4VP_CLIENT_ID_SCHEME_REDIRECT_URI.to_string(),
        response_uri,
        response_mode: OID4VP_RESPONSE_MODE_DIRECT_POST_JWT.to_string(),
        response_type: OID4VP_RESPONSE_TYPE_VP_TOKEN.to_string(),
        nonce,
        state,
        iat: now,
        exp: now.saturating_add(ttl_seconds),
        jti: request_id,
        request_uri,
        dcql_query: chio_credentials::Oid4vpDcqlQuery {
            credentials: vec![Oid4vpRequestedCredential {
                id: "chio-passport".to_string(),
                format: CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string(),
                vct: CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string(),
                claims: payload.disclosure_claims.clone(),
                issuer_allowlist: payload.issuer_allowlist.clone(),
            }],
        },
        identity_assertion,
    };
    request
        .validate(now)
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(request)
}

/// The authority key tests expect the passport issuer metadata to name.
#[cfg(test)]
pub(crate) fn resolve_oid4vp_verifier_signing_key(
    config: &TrustServiceConfig,
) -> Result<Keypair, CliError> {
    public_authority_read::resolve_public_authority_signing_key(config, &config.authority_clock())
}

#[path = "config_and_public/portable_issuer_fetch.rs"]
mod portable_issuer_fetch;
pub(crate) use portable_issuer_fetch::*;
#[path = "config_and_public/partner_revocation_sync.rs"]
mod partner_revocation_sync;
pub use partner_revocation_sync::sync_partner_revocation_mirror;
#[path = "config_and_public/partner_revocation_door.rs"]
mod partner_revocation_door;
#[cfg(test)]
pub(crate) use partner_revocation_door::PartnerMirrorSync;
pub(crate) use partner_revocation_door::{
    PartnerPassportBinding, PartnerRevocationDoor, PreparedPartnerDoor,
};
#[cfg(test)]
pub(crate) use partner_revocation_sync::PartnerRevocationFeed;
pub(crate) fn build_enterprise_admission_audit(
    identity: &EnterpriseIdentityContext,
    subject_public_key: &str,
    provider: Option<&EnterpriseProviderRecord>,
) -> EnterpriseAdmissionAudit {
    EnterpriseAdmissionAudit {
        provider_id: identity.provider_id.clone(),
        provider_record_id: identity.provider_record_id.clone(),
        provider_kind: provider
            .map(|record| match &record.kind {
                crate::enterprise_federation::EnterpriseProviderKind::OidcJwks => "oidc_jwks",
                crate::enterprise_federation::EnterpriseProviderKind::OauthIntrospection => {
                    "oauth_introspection"
                }
                crate::enterprise_federation::EnterpriseProviderKind::Scim => "scim",
                crate::enterprise_federation::EnterpriseProviderKind::Saml => "saml",
            })
            .unwrap_or(identity.provider_kind.as_str())
            .to_string(),
        federation_method: match &identity.federation_method {
            chio_core::EnterpriseFederationMethod::Jwt => "jwt",
            chio_core::EnterpriseFederationMethod::Introspection => "introspection",
            chio_core::EnterpriseFederationMethod::Scim => "scim",
            chio_core::EnterpriseFederationMethod::Saml => "saml",
        }
        .to_string(),
        principal: identity.principal.clone(),
        subject_key: identity.subject_key.clone(),
        subject_public_key: subject_public_key.to_string(),
        tenant_id: identity.tenant_id.clone(),
        organization_id: identity.organization_id.clone(),
        groups: identity.groups.clone(),
        roles: identity.roles.clone(),
        attribute_sources: identity.attribute_sources.clone(),
        trust_material_ref: provider
            .and_then(|record| record.provenance.trust_material_ref.clone())
            .or_else(|| identity.trust_material_ref.clone()),
        matched_origin_profile: None,
        decision_reason: None,
    }
}

pub(crate) fn enterprise_origin_context(
    identity: &EnterpriseIdentityContext,
) -> chio_policy::OriginContext {
    chio_policy::OriginContext {
        provider: Some(identity.provider_id.clone()),
        tenant_id: identity.tenant_id.clone(),
        organization_id: identity.organization_id.clone(),
        space_id: None,
        space_type: None,
        visibility: None,
        external_participants: None,
        tags: Vec::new(),
        groups: identity.groups.clone(),
        roles: identity.roles.clone(),
        sensitivity: None,
        actor_role: None,
    }
}

pub(crate) fn enterprise_admission_response(
    status: StatusCode,
    message: &str,
    audit: &EnterpriseAdmissionAudit,
) -> Response {
    (
        status,
        Json(json!({
            "error": message,
            "enterpriseAudit": audit,
        })),
    )
        .into_response()
}

pub(crate) fn scim_json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => (
            status,
            [(
                CONTENT_TYPE,
                HeaderValue::from_static("application/scim+json"),
            )],
            body,
        )
            .into_response(),
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) fn scim_error_response(status: StatusCode, detail: &str) -> Response {
    scim_json_response(status, &build_scim_error(status.as_u16(), detail))
}

pub(crate) fn scim_user_location(user_id: &str) -> String {
    service_runtime::client::path_with_encoded_param(SCIM_USER_PATH, "user_id", user_id)
}

pub(crate) fn validated_scim_provider_for_request(
    config: &TrustServiceConfig,
    user: &ScimUserResource,
) -> Result<EnterpriseProviderRecord, CliError> {
    let extension = required_chio_extension(user)?;
    if extension
        .provider_record_id
        .as_deref()
        .is_some_and(|value| value != extension.provider_id)
    {
        return Err(CliError::cli_other_error(
            "scim user chio extension providerRecordId must match providerId when present"
                .to_string(),
        ));
    }
    let (_, registry) = load_enterprise_provider_registry_for_admin(config)?;
    let Some(provider) = registry.validated_provider(&extension.provider_id).cloned() else {
        return Err(CliError::cli_other_error(format!(
            "validated scim provider `{}` was not found",
            extension.provider_id
        )));
    };
    ensure_scim_provider(&provider)?;
    Ok(provider)
}

pub(crate) fn resolve_scim_lifecycle_record_for_federated_issue(
    config: &TrustServiceConfig,
    provider: &EnterpriseProviderRecord,
    identity: &EnterpriseIdentityContext,
) -> Result<Option<crate::scim_lifecycle::ScimLifecycleUserRecord>, CliError> {
    if !matches!(provider.kind, EnterpriseProviderKind::Scim) {
        return Ok(None);
    }
    let Some(path) = config.scim_lifecycle_file.as_deref() else {
        return Ok(None);
    };
    let registry = ScimLifecycleRegistry::load(path)?;
    let Some(record) = registry
        .find_by_identity(&provider.provider_id, &identity.subject_key)
        .cloned()
    else {
        return Err(CliError::cli_other_error(format!(
            "scim lifecycle registry has no Chio identity for provider `{}` and subject `{}`",
            provider.provider_id, identity.subject_key
        )));
    };
    if !record.active() {
        return Err(CliError::cli_other_error(format!(
            "scim lifecycle identity `{}` is inactive",
            record.user_id
        )));
    }
    Ok(Some(record))
}

pub(crate) fn bind_scim_capability_to_identity(
    config: &TrustServiceConfig,
    provider_id: &str,
    subject_key: &str,
    capability_id: &str,
    now: u64,
) -> Result<(), CliError> {
    let Some(path) = config.scim_lifecycle_file.as_deref() else {
        return Ok(());
    };
    let (lock, mut registry) = ScimLifecycleRegistry::load_for_update(path)?;
    let bound = registry.bind_capability(provider_id, subject_key, capability_id, now)?;
    if !bound {
        return Err(CliError::cli_other_error(format!(
            "scim lifecycle registry has no Chio identity for provider `{provider_id}` and subject `{subject_key}`"
        )));
    }
    registry.save_locked(&lock)
}

#[cfg(test)]
mod config_and_public_tests {
    use super::*;
    use chio_test_support::prelude::*;
    use std::path::PathBuf;

    fn base_config() -> TrustServiceConfig {
        TrustServiceConfig {
            transport: Default::default(),
            listen: "127.0.0.1:0".parse().test_expect("parse listen addr"),
            access: crate::trust_control::caller_credentials::tests::test_access("token"),
            receipt_trust: TrustServiceConfig::test_receipt_trust(),
            capability_issuance: None,
            sqlite_authority: None,
            receipt_db_path: None,
            receipt_query_snapshot_quota_bytes: 2_147_483_648,
            revocation_db_path: None,
            authority_seed_path: None,
            authority_db_path: None,
            authority_keyring_config_path: None,
            authority_keyring_receipt_anchor_root: None,
            budget_db_path: None,
            cluster_peer_replay_db_path: None,
            joint_authority_db_path: None,
            fiscal_runtime: None,
            enterprise_providers_file: None,
            federation_policies_file: None,
            federation_identity: None,
            runtime_attestation_import_signers_file: None,
            trust_service_attestation_seed_path: None,
            scim_lifecycle_file: None,
            verifier_policies_file: None,
            verifier_challenge_db_path: None,
            passport_statuses_file: None,
            revocation_partners_file: None,
            trusted_partner_issuers_file: None,
            trusted_passport_verifier_policy_keys_file: None,
            trusted_certifier_keys_file: None,
            trusted_checkpoint_keys_file: None,
            passport_issuance_offers_file: None,
            certification_registry_file: None,
            certification_discovery_file: None,
            issuance_policy: None,
            runtime_assurance_policy: None,
            advertise_url: None,
            allow_local_peer_urls: false,
            certification_public_metadata_ttl_seconds: 900,
            cluster_sync_interval: Duration::from_millis(200),
            authority_replication_max_future_skew_seconds: 0,
            roster_policy: None,
            capital_authority: None,
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            finding_market: None,
        }
    }

    fn unique_temp_path(prefix: &str, extension: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .test_expect("system time after unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}-{nonce}.{extension}"))
    }

    #[test]
    fn configured_public_certification_metadata_validates_advertise_url_and_builds_paths() {
        let missing_error = configured_public_certification_metadata(&base_config())
            .test_expect_err("missing advertise URL should fail");
        assert!(missing_error
            .to_string()
            .contains("requires --advertise-url"));

        let mut blank_config = base_config();
        blank_config.advertise_url = Some("/".to_string());
        let blank_error = configured_public_certification_metadata(&blank_config)
            .test_expect_err("blank advertise URL should fail");
        assert!(blank_error.to_string().contains("non-empty advertise_url"));

        let mut config = base_config();
        config.advertise_url = Some("https://trust.example.com/".to_string());
        config.certification_public_metadata_ttl_seconds = 120;

        let metadata = configured_public_certification_metadata(&config)
            .test_expect("build certification metadata");

        assert_eq!(metadata.publisher.publisher_id, "https://trust.example.com");
        assert_eq!(metadata.publisher.registry_url, "https://trust.example.com");
        assert_eq!(metadata.expires_at - metadata.generated_at, 120);
        assert_eq!(
            metadata.public_resolve_path_template,
            "https://trust.example.com/v1/public/certifications/resolve/{tool_server_id}"
        );
        assert_eq!(
            metadata.public_search_path,
            "https://trust.example.com/v1/public/certifications/search"
        );
        assert_eq!(
            metadata.public_transparency_path,
            "https://trust.example.com/v1/public/certifications/transparency"
        );
    }

    #[test]
    fn public_generic_registry_publisher_requires_and_normalizes_advertise_url() {
        let missing_error = public_generic_registry_publisher(&base_config())
            .test_expect_err("missing advertise URL");
        assert!(missing_error
            .to_string()
            .contains("require --advertise-url"));

        let mut blank_config = base_config();
        blank_config.advertise_url = Some("///".to_string());
        let blank_error = public_generic_registry_publisher(&blank_config)
            .test_expect_err("blank normalized advertise URL");
        assert!(blank_error.to_string().contains("non-empty advertise_url"));

        let mut config = base_config();
        config.advertise_url = Some("https://trust.example.com/".to_string());
        let publisher = public_generic_registry_publisher(&config)
            .test_expect("build generic registry publisher");

        assert_eq!(publisher.role, GenericRegistryPublisherRole::Origin);
        assert_eq!(publisher.operator_id, "https://trust.example.com");
        assert_eq!(publisher.registry_url, "https://trust.example.com");
        assert!(publisher.upstream_registry_urls.is_empty());
    }

    #[test]
    fn trusted_public_keys_require_configuration_and_add_current_key_once() {
        let not_configured = trusted_public_keys_from_status(&TrustAuthorityStatus {
            configured: false,
            backend: None,
            public_key: None,
            generation: None,
            rotated_at: None,
            issuer_state: None,
            applies_to_future_sessions_only: false,
            trusted_public_keys: Vec::new(),
        })
        .test_expect_err("unconfigured authority should fail");
        assert!(not_configured
            .to_string()
            .contains("requires a configured authority"));

        let current = Keypair::generate().public_key().to_text();
        let trusted = trusted_public_keys_from_status(&TrustAuthorityStatus {
            configured: true,
            backend: Some("seed_file".to_string()),
            public_key: Some(current.clone()),
            generation: None,
            rotated_at: None,
            issuer_state: None,
            applies_to_future_sessions_only: true,
            trusted_public_keys: vec![current.clone()],
        })
        .test_expect("current key should be trusted once");
        assert_eq!(trusted.len(), 1);
        assert_eq!(trusted[0].to_text(), current);

        let missing_material = trusted_public_keys_from_status(&TrustAuthorityStatus {
            configured: true,
            backend: Some("seed_file".to_string()),
            public_key: None,
            generation: None,
            rotated_at: None,
            issuer_state: None,
            applies_to_future_sessions_only: true,
            trusted_public_keys: Vec::new(),
        })
        .test_expect_err("empty trust material should fail");
        assert!(missing_material
            .to_string()
            .contains("did not publish any signing keys"));
    }

    #[test]
    fn oid4vp_url_helpers_encode_request_values() {
        let token = generate_oid4vp_token("req", "portable-seed");
        assert!(token.starts_with("req-"));
        assert_eq!(token.len(), 28);

        let request_uri = "https://wallet.example/request?id=a/b";
        let encoded_request_uri = utf8_percent_encode(request_uri, NON_ALPHANUMERIC).to_string();
        let same_device = oid4vp_same_device_url(request_uri);
        assert!(same_device.starts_with("openid4vp://authorize?request_uri="));
        assert!(same_device.ends_with(&encoded_request_uri));

        let mut config = base_config();
        config.advertise_url = Some("https://trust.example.com".to_string());

        let wallet_exchange =
            oid4vp_wallet_exchange_url(&config, "request/alpha").test_expect("wallet exchange URL");
        assert_eq!(
            wallet_exchange,
            "https://trust.example.com/v1/public/passport/wallet-exchanges/request%2Falpha"
        );

        let cross_device = oid4vp_cross_device_url(&config, "request/alpha", request_uri)
            .test_expect("cross-device URL");
        assert!(cross_device.starts_with(
            "https://trust.example.com/v1/public/passport/oid4vp/launch/request%2Falpha?request_uri="
        ));
        assert!(cross_device.ends_with(&encoded_request_uri));
    }

    #[test]
    fn configured_authority_status_never_provisions_a_missing_db_or_parent() {
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let mut config = base_config();
        for parent in [
            directory.path().to_path_buf(),
            directory.path().join("absent"),
        ] {
            let path = parent.join("authority.sqlite3");
            config.authority_db_path = Some(path.clone());
            let error = authority_status_for_config(&config)
                .test_expect_err("a status read cannot bootstrap an authority");
            assert!(!path.try_exists().test_unwrap());
            assert_eq!(std::fs::read_dir(directory.path()).test_unwrap().count(), 0);
            let public_error = public_authority_status(&config, &config.authority_clock())
                .test_expect_err("public read should also refuse uninitialized storage");
            assert_eq!(error.to_string(), public_error.to_string());
            assert_eq!(std::fs::read_dir(directory.path()).test_unwrap().count(), 0);
        }
    }

    #[test]
    fn enrolled_public_reads_reject_a_different_clock_path_and_seed_fallback() {
        let _time = chio_test_support::clock::scope_unix_secs(30);
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let path = directory.path().join("uninitialized.sqlite3");
        let mut config = base_config();
        let observer = public_authority_tests::observer(&mut config, &path);
        let different: Arc<dyn Clock> = Arc::new(chio_security_types::clock::SystemClock);
        let clock_error = public_authority_status(&config, &different).test_unwrap_err();
        assert!(clock_error.to_string().contains("enrolled host clock"));
        assert!(matches!(
            public_replicated_authority_verification_status(&path, &config, &different),
            Err(error) if error.to_string().contains("public authority inspection requires the enrolled host clock")
        ));
        let other_path = directory.path().join("other.sqlite3");
        assert!(matches!(
            public_authority_verification_status(&other_path, &config, &observer.host.clock()),
            Err(error) if error.to_string().contains("requested database has no matching SQLite authority host")
        ));
        let denial = resolve_oid4vp_verifier_signing_key(&config).test_unwrap_err();
        assert!(matches!(denial, CliError::Chio(_)));
        assert!(denial
            .to_string()
            .contains("does not export a raw signing key"));
        assert!(!denial.to_string().contains("uninitialized.sqlite3"));
        assert_eq!(
            resolve_public_registry_signing_key(&config, &observer.host.clock())
                .test_unwrap_err()
                .to_string(),
            denial.to_string(),
        );
        #[cfg(target_os = "linux")]
        assert!(authority_status_for_config(&config)
            .test_unwrap_err()
            .to_string()
            .contains("database its owner has initialized"));
        config.authority_seed_path = Some(directory.path().join("unused.seed"));
        assert!(matches!(
            resolve_oid4vp_verifier_signing_key(&config),
            Err(error) if error.to_string().contains("SQLite authority cannot share seed or keyring custody")
        ));
        assert!(matches!(
            resolve_public_registry_signing_key(&config, &observer.host.clock()),
            Err(error) if error.to_string().contains("behavioral feed export requires either --authority-seed-file or --authority-db, not both")
        ));
        assert_eq!(std::fs::read_dir(directory.path()).test_unwrap().count(), 0);
    }

    #[test]
    fn configured_authority_status_checks_replication_policy_before_reading() {
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let mut config = base_config();
        config.authority_db_path = Some(directory.path().join("authority.sqlite3"));
        config.authority_replication_max_future_skew_seconds = 61;
        let expected = config
            .authority_replication_clock_policy()
            .test_unwrap_err();
        let error = authority_status_for_config(&config).test_unwrap_err();
        assert_eq!(error.to_string(), expected.to_string());
        assert_eq!(std::fs::read_dir(directory.path()).test_unwrap().count(), 0);
    }

    #[test]
    fn configured_authority_status_never_provisions_a_missing_seed() {
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let mut config = base_config();
        config.authority_seed_path = Some(directory.path().join("absent").join("authority.seed"));
        let error = authority_status_for_config(&config).test_unwrap_err();
        let public_error =
            public_authority_status(&config, &config.authority_clock()).test_unwrap_err();
        assert_eq!(error.to_string(), public_error.to_string());
        assert!(matches!(
            resolve_oid4vp_verifier_signing_key(&config),
            Err(error) if error.to_string().contains("public authority inspection requires a configured authority signing seed that already exists")
        ));
        assert_eq!(std::fs::read_dir(directory.path()).test_unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_authority_status_matches_the_existing_owner_and_live_keys() {
        let _time = chio_test_support::clock::scope_unix_secs(30);
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let mut config = base_config();
        let path = directory.path().join("authority.sqlite3");
        let observer = public_authority_tests::observer(&mut config, &path);
        let owner = observer.import(&config);
        let expected = owner.status().test_unwrap();
        let status = authority_status_for_config(&config).test_unwrap();
        assert!(status.configured);
        assert_eq!(status.backend.as_deref(), Some("sqlite"));
        assert_eq!(status.public_key, Some(expected.public_key.to_text()));
        assert_eq!(status.generation, Some(expected.generation));
        assert_eq!(status.rotated_at, Some(expected.rotated_at));
        assert_eq!(status.issuer_state.as_ref(), Some(&expected.issuer_state));
        assert!(!status.applies_to_future_sessions_only);
        assert_eq!(
            trusted_public_keys_from_status(&status).test_unwrap(),
            expected.trusted_public_keys
        );
        let expires_at = observer.snapshot.proof.as_ref().test_unwrap().expires_at;
        let _expired = chio_test_support::clock::scope_unix_secs(expires_at);
        assert!(authority_status_for_config(&config).is_err());
        assert!(public_replicated_authority_verification_status(
            &path,
            &config,
            &config.authority_clock()
        )
        .is_err());
    }

    #[test]
    fn verifier_metadata_and_jwks_can_be_built_from_seed_authority() {
        let seed_path = unique_temp_path("chio-trust-control-authority", "seed");
        let authority_keypair = crate::test_keys::write_authority_seed_file(&seed_path, 0x4f)
            .test_expect("test key fixture");

        let mut config = base_config();
        config.advertise_url = Some("https://trust.example.com".to_string());
        config.authority_seed_path = Some(seed_path);

        let status =
            authority_status_for_config(&config).test_expect("authority status from seed file");
        assert!(status.configured);
        assert_eq!(status.backend.as_deref(), Some("seed_file"));
        let authority_public_key = authority_keypair.public_key().to_text();
        assert_eq!(
            status.public_key.as_deref(),
            Some(authority_public_key.as_str())
        );
        assert_eq!(status.trusted_public_keys.len(), 1);

        let clock = chio_test_support::clock::clock();
        let metadata = build_oid4vp_verifier_metadata(&config, &clock)
            .test_expect("build OID4VP verifier metadata");
        assert_eq!(metadata.verifier_id, "https://trust.example.com");
        assert_eq!(metadata.client_id, "https://trust.example.com");
        assert_eq!(
            metadata.request_uri_prefix,
            "https://trust.example.com/v1/public/passport/oid4vp/requests/"
        );
        assert_eq!(
            metadata.response_uri,
            "https://trust.example.com/v1/public/passport/oid4vp/direct-post"
        );
        assert_eq!(metadata.trusted_key_count, 1);
        assert!(metadata.authority_generation.is_none());

        let jwks = build_oid4vp_verifier_jwks(&config, &clock).test_expect("build verifier JWKS");
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].jwk.alg, "ML-DSA-87");
        assert_eq!(jwks.keys[0].use_, "sig");

        let attestation =
            crate::trust_control::attestation_import_signers::test_fixture::attestation();
        let discovery = build_public_issuer_discovery_with_status(
            &config,
            &clock,
            None,
            Some(attestation.as_ref()),
        )
        .test_expect("build issuer discovery with admitted seed");
        assert_eq!(discovery.body.version, 1);
    }

    #[test]
    fn public_discovery_refuses_local_db_signer_after_replica_snapshot() {
        let _time = chio_test_support::clock::scope_unix_secs(30);
        let directory = chio_test_support::private_tempdir().test_unwrap();
        let follower_path = directory.path().join("follower.sqlite3");
        let mut config = base_config();
        config.advertise_url = Some("https://trust.example.com".to_string());
        let observer = public_authority_tests::observer(&mut config, &follower_path);
        let current_custody = observer
            .former
            .require_current(&observer.snapshot.snapshot)
            .test_unwrap_err();
        assert!(matches!(
            current_custody,
            chio_kernel::AuthorityStoreError::Fence(reason)
                if reason == "authority signing head differs from verified state"
        ));
        let clock = observer.host.clock();
        #[cfg(target_os = "linux")]
        let error = {
            let _follower = observer.import(&config);
            let attestation =
                crate::trust_control::attestation_import_signers::test_fixture::attestation();
            build_public_issuer_discovery_with_status(
                &config,
                &clock,
                None,
                Some(attestation.as_ref()),
            )
            .test_expect_err("former local signer must not sign admitted replica discovery")
        };
        #[cfg(not(target_os = "linux"))]
        let error = observer.discovery_refusal_without_linux_custody(&config);
        assert!(matches!(
            resolve_oid4vp_verifier_signing_key(&config),
            Err(CliError::Chio(_))
        ));
        assert!(matches!(
            resolve_public_registry_signing_key(&config, &clock),
            Err(CliError::Chio(_))
        ));
        assert!(
            matches!(error, CliError::Chio(_)),
            "unexpected refusal: {error}"
        );
        assert_eq!(
            error.to_string(),
            CliError::cli_other_error(
                "public discovery signer does not own the admitted live authority head".to_string()
            )
            .to_string()
        );
    }
}
