use super::*;

fn public_generic_listing_boundary() -> GenericListingBoundary {
    GenericListingBoundary::default()
}

pub(crate) fn public_generic_registry_publisher(
    config: &TrustServiceConfig,
) -> Result<GenericRegistryPublisher, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "generic registry listings require --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let registry_url = normalize_namespace(advertise_url);
    if registry_url.is_empty() {
        return Err(CliError::cli_other_error(
            "generic registry listings require a non-empty advertise_url".to_string(),
        ));
    }
    let publisher = GenericRegistryPublisher {
        role: GenericRegistryPublisherRole::Origin,
        operator_id: registry_url.clone(),
        operator_name: None,
        registry_url,
        upstream_registry_urls: Vec::new(),
    };
    publisher.validate().map_err(CliError::cli_other_error)?;
    Ok(publisher)
}

fn public_generic_listing_freshness_window(generated_at: u64) -> GenericListingFreshnessWindow {
    GenericListingFreshnessWindow {
        max_age_secs: DEFAULT_GENERIC_LISTING_REPORT_MAX_AGE_SECS,
        valid_until: generated_at.saturating_add(DEFAULT_GENERIC_LISTING_REPORT_MAX_AGE_SECS),
    }
}

fn public_generic_listing_search_policy() -> GenericListingSearchPolicy {
    GenericListingSearchPolicy::default()
}

fn configured_generic_namespace_ownership(
    config: &TrustServiceConfig,
    signer_public_key: PublicKey,
    registered_at: u64,
) -> Result<GenericNamespaceOwnership, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "generic registry listings require --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let namespace = normalize_namespace(advertise_url);
    if namespace.is_empty() {
        return Err(CliError::cli_other_error(
            "generic registry listings require a non-empty advertise_url".to_string(),
        ));
    }
    let ownership = GenericNamespaceOwnership {
        namespace: namespace.clone(),
        owner_id: namespace.clone(),
        owner_name: None,
        registry_url: namespace,
        signer_public_key,
        registered_at,
        transferred_from_owner_id: None,
    };
    ownership.validate().map_err(CliError::cli_other_error)?;
    Ok(ownership)
}

pub(crate) fn build_signed_generic_namespace(
    config: &TrustServiceConfig,
    clock: &Arc<dyn Clock>,
) -> Result<SignedGenericNamespace, CliError> {
    let signer_keypair = resolve_public_registry_signing_key(config, clock)?;
    let registered_at = now_unix_secs()?;
    let ownership =
        configured_generic_namespace_ownership(config, signer_keypair.public_key(), registered_at)?;
    let namespace_id_input = canonical_json_bytes(&(
        GENERIC_NAMESPACE_ARTIFACT_SCHEMA,
        &ownership.namespace,
        &ownership.owner_id,
        &ownership.registry_url,
        &ownership.signer_public_key,
    ))
    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    let artifact = GenericNamespaceArtifact {
        schema: GENERIC_NAMESPACE_ARTIFACT_SCHEMA.to_string(),
        namespace_id: format!("ns-{}", sha256_hex(&namespace_id_input)),
        lifecycle_state: GenericNamespaceLifecycleState::Active,
        ownership,
        boundary: public_generic_listing_boundary(),
    };
    artifact.validate().map_err(CliError::cli_other_error)?;
    SignedGenericNamespace::sign(artifact, &signer_keypair).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to sign generic namespace artifact: {error}"
        ))
    })
}

fn generic_listing_id(
    namespace: &str,
    actor_kind: GenericListingActorKind,
    actor_id: &str,
    source_artifact_id: &str,
) -> Result<String, CliError> {
    let listing_id_input = canonical_json_bytes(&(
        GENERIC_LISTING_ARTIFACT_SCHEMA,
        namespace,
        actor_kind,
        actor_id,
        source_artifact_id,
    ))
    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(format!("gl-{}", sha256_hex(&listing_id_input)))
}

fn generic_listing_status_from_certification(
    status: crate::certify::CertificationRegistryState,
) -> GenericListingStatus {
    match status {
        crate::certify::CertificationRegistryState::Active => GenericListingStatus::Active,
        crate::certify::CertificationRegistryState::Superseded => GenericListingStatus::Superseded,
        crate::certify::CertificationRegistryState::Revoked => GenericListingStatus::Revoked,
    }
}

fn generic_listing_status_from_provider(
    status: chio_kernel::LiabilityProviderLifecycleState,
) -> GenericListingStatus {
    match status {
        chio_kernel::LiabilityProviderLifecycleState::Active => GenericListingStatus::Active,
        chio_kernel::LiabilityProviderLifecycleState::Suspended => GenericListingStatus::Suspended,
        chio_kernel::LiabilityProviderLifecycleState::Superseded => {
            GenericListingStatus::Superseded
        }
        chio_kernel::LiabilityProviderLifecycleState::Retired => GenericListingStatus::Retired,
    }
}

/// Signs the public listing for `entry`, but only after its check passes the
/// pinned certifier check under `trusted`; that refusal is returned unchanged.
fn build_signed_generic_listing_from_certification_entry(
    entry: &crate::certify::CertificationRegistryEntry,
    metadata: &CertificationPublicMetadata,
    ownership: &GenericNamespaceOwnership,
    signer_keypair: &Keypair,
    trusted: &crate::certify::TrustedCertificationKeys,
) -> Result<SignedGenericListing, CliError> {
    crate::certify::verify_signed_certification_check(&entry.artifact, trusted)?;
    let listing_id = generic_listing_id(
        &ownership.namespace,
        GenericListingActorKind::ToolServer,
        &entry.tool_server_id,
        &entry.artifact_id,
    )?;
    let artifact = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id,
        namespace: ownership.namespace.clone(),
        published_at: entry.published_at,
        expires_at: Some(metadata.expires_at),
        status: generic_listing_status_from_certification(entry.status),
        namespace_ownership: ownership.clone(),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: entry.tool_server_id.clone(),
            display_name: entry.tool_server_name.clone(),
            metadata_url: Some(metadata.public_search_path.clone()),
            resolution_url: Some(
                metadata
                    .public_resolve_path_template
                    .replace("{tool_server_id}", &entry.tool_server_id),
            ),
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: entry.artifact_id.clone(),
            source_artifact_sha256: entry.artifact_sha256.clone(),
        },
        boundary: public_generic_listing_boundary(),
    };
    artifact.validate().map_err(CliError::cli_other_error)?;
    SignedGenericListing::sign(artifact, signer_keypair).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to sign generic listing projection for certification `{}`: {error}",
            entry.artifact_id
        ))
    })
}

/// The listings for `entries`. An entry whose check is not signed by a
/// trusted certifier is skipped with a warning, so it is never listed and
/// does not take the rest of the report down; any other failure fails the
/// whole report. With an empty `trusted` set every entry is skipped.
fn build_certification_listings<'a>(
    entries: impl IntoIterator<Item = &'a crate::certify::CertificationRegistryEntry>,
    metadata: &CertificationPublicMetadata,
    ownership: &GenericNamespaceOwnership,
    signer_keypair: &Keypair,
    trusted: &crate::certify::TrustedCertificationKeys,
) -> Result<Vec<SignedGenericListing>, CliError> {
    let mut listings = Vec::new();
    for entry in entries {
        match build_signed_generic_listing_from_certification_entry(
            entry,
            metadata,
            ownership,
            signer_keypair,
            trusted,
        ) {
            Ok(listing) => listings.push(listing),
            Err(error) => match crate::certify::certification_pin_refusal(&error) {
                Some(identifier) => tracing::warn!(
                    artifact_id = %entry.artifact_id,
                    refusal = identifier,
                    "certification entry is not listed: its signer is not a trusted certifier"
                ),
                None => return Err(error),
            },
        }
    }
    Ok(listings)
}

fn build_signed_generic_listing_from_public_issuer(
    document: &SignedPublicIssuerDiscovery,
    ownership: &GenericNamespaceOwnership,
    signer_keypair: &Keypair,
) -> Result<SignedGenericListing, CliError> {
    let source_sha256 = sha256_hex(
        &canonical_json_bytes(document)
            .map_err(|error| CliError::cli_other_error(error.to_string()))?,
    );
    let listing_id = generic_listing_id(
        &ownership.namespace,
        GenericListingActorKind::CredentialIssuer,
        &document.body.issuer,
        &document.body.discovery_id,
    )?;
    let artifact = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id,
        namespace: ownership.namespace.clone(),
        published_at: document.body.published_at,
        expires_at: Some(document.body.expires_at),
        status: GenericListingStatus::Active,
        namespace_ownership: ownership.clone(),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::CredentialIssuer,
            actor_id: document.body.issuer.clone(),
            display_name: None,
            metadata_url: Some(document.body.metadata_url.clone()),
            resolution_url: document
                .body
                .passport_status_distribution
                .resolve_urls
                .first()
                .cloned(),
            homepage_url: Some(document.body.issuer.clone()),
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: document.body.schema.clone(),
            source_artifact_id: document.body.discovery_id.clone(),
            source_artifact_sha256: source_sha256,
        },
        boundary: public_generic_listing_boundary(),
    };
    artifact.validate().map_err(CliError::cli_other_error)?;
    SignedGenericListing::sign(artifact, signer_keypair).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to sign generic listing projection for issuer `{}`: {error}",
            document.body.discovery_id
        ))
    })
}

fn build_signed_generic_listing_from_public_verifier(
    document: &SignedPublicVerifierDiscovery,
    ownership: &GenericNamespaceOwnership,
    signer_keypair: &Keypair,
) -> Result<SignedGenericListing, CliError> {
    let source_sha256 = sha256_hex(
        &canonical_json_bytes(document)
            .map_err(|error| CliError::cli_other_error(error.to_string()))?,
    );
    let listing_id = generic_listing_id(
        &ownership.namespace,
        GenericListingActorKind::CredentialVerifier,
        &document.body.verifier,
        &document.body.discovery_id,
    )?;
    let artifact = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id,
        namespace: ownership.namespace.clone(),
        published_at: document.body.published_at,
        expires_at: Some(document.body.expires_at),
        status: GenericListingStatus::Active,
        namespace_ownership: ownership.clone(),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::CredentialVerifier,
            actor_id: document.body.verifier.clone(),
            display_name: None,
            metadata_url: Some(document.body.metadata_url.clone()),
            resolution_url: None,
            homepage_url: Some(document.body.verifier.clone()),
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: document.body.schema.clone(),
            source_artifact_id: document.body.discovery_id.clone(),
            source_artifact_sha256: source_sha256,
        },
        boundary: public_generic_listing_boundary(),
    };
    artifact.validate().map_err(CliError::cli_other_error)?;
    SignedGenericListing::sign(artifact, signer_keypair).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to sign generic listing projection for verifier `{}`: {error}",
            document.body.discovery_id
        ))
    })
}

fn build_signed_generic_listing_from_liability_provider(
    row: &chio_kernel::LiabilityProviderRow,
    ownership: &GenericNamespaceOwnership,
    signer_keypair: &Keypair,
) -> Result<SignedGenericListing, CliError> {
    let source_sha256 = sha256_hex(
        &canonical_json_bytes(&row.provider)
            .map_err(|error| CliError::cli_other_error(error.to_string()))?,
    );
    let provider = &row.provider.body;
    let listing_id = generic_listing_id(
        &ownership.namespace,
        GenericListingActorKind::LiabilityProvider,
        &provider.report.provider_id,
        &provider.provider_record_id,
    )?;
    let artifact = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id,
        namespace: ownership.namespace.clone(),
        published_at: provider.issued_at,
        expires_at: None,
        status: generic_listing_status_from_provider(row.lifecycle_state),
        namespace_ownership: ownership.clone(),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::LiabilityProvider,
            actor_id: provider.report.provider_id.clone(),
            display_name: Some(provider.report.display_name.clone()),
            metadata_url: None,
            resolution_url: None,
            homepage_url: provider.report.provider_url.clone(),
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: provider.schema.clone(),
            source_artifact_id: provider.provider_record_id.clone(),
            source_artifact_sha256: source_sha256,
        },
        boundary: public_generic_listing_boundary(),
    };
    artifact.validate().map_err(CliError::cli_other_error)?;
    SignedGenericListing::sign(artifact, signer_keypair).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to sign generic listing projection for provider `{}`: {error}",
            provider.provider_record_id
        ))
    })
}

pub(crate) fn build_public_generic_listing_report(
    config: &TrustServiceConfig,
    receipt_store: Option<&SqliteReceiptStore>,
    query: &GenericListingQuery,
    clock: &Arc<dyn Clock>,
) -> Result<GenericListingReport, CliError> {
    let signer_keypair = resolve_public_registry_signing_key(config, clock)?;
    let generated_at = now_unix_secs()?;
    let namespace =
        configured_generic_namespace_ownership(config, signer_keypair.public_key(), generated_at)?;
    let publisher = public_generic_registry_publisher(config)?;
    let normalized_query = query.normalized();

    let mut listings = Vec::<SignedGenericListing>::new();
    if config.certification_registry_file.is_some() {
        let metadata = configured_public_certification_metadata(config)?;
        let (_, registry) = load_certification_registry_for_admin(config)?;
        let public = registry.search_public(
            &metadata.publisher,
            metadata.expires_at,
            &crate::certify::CertificationPublicSearchQuery::default(),
        )?;
        listings.extend(build_certification_listings(
            public.results.iter().map(|result| &result.entry),
            &metadata,
            &namespace,
            &signer_keypair,
            &config.trusted_certification_keys,
        )?);
    }

    listings.push(build_signed_generic_listing_from_public_issuer(
        &build_public_issuer_discovery(config, clock)?,
        &namespace,
        &signer_keypair,
    )?);
    listings.push(build_signed_generic_listing_from_public_verifier(
        &build_public_verifier_discovery(config, clock)?,
        &namespace,
        &signer_keypair,
    )?);

    if let Some(receipt_store) = receipt_store {
        let provider_report =
            list_liability_providers(receipt_store, &LiabilityProviderListQuery::default())?;
        for row in &provider_report.providers {
            listings.push(build_signed_generic_listing_from_liability_provider(
                row,
                &namespace,
                &signer_keypair,
            )?);
        }
    }

    ensure_generic_listing_namespace_consistency(listings.iter().map(|listing| &listing.body))
        .map_err(CliError::cli_other_error)?;

    listings.sort_by(|left, right| {
        left.body
            .subject
            .actor_kind
            .cmp(&right.body.subject.actor_kind)
            .then(left.body.subject.actor_id.cmp(&right.body.subject.actor_id))
            .then(right.body.published_at.cmp(&left.body.published_at))
            .then(left.body.listing_id.cmp(&right.body.listing_id))
    });

    let filtered = listings
        .into_iter()
        .filter(|listing| {
            normalized_query
                .namespace
                .as_deref()
                .is_none_or(|query_namespace| {
                    normalize_namespace(&listing.body.namespace) == query_namespace
                })
        })
        .filter(|listing| {
            normalized_query
                .actor_kind
                .is_none_or(|actor_kind| listing.body.subject.actor_kind == actor_kind)
        })
        .filter(|listing| {
            normalized_query
                .actor_id
                .as_deref()
                .is_none_or(|actor_id| listing.body.subject.actor_id == actor_id)
        })
        .filter(|listing| {
            normalized_query
                .status
                .is_none_or(|status| listing.body.status == status)
        })
        .collect::<Vec<_>>();

    let summary = GenericListingSummary {
        matching_listings: crate::integer::count(filtered.len()),
        returned_listings: crate::integer::count(
            filtered.len().min(normalized_query.limit_or_default()),
        ),
        active_listings: crate::integer::count(
            filtered
                .iter()
                .filter(|listing| listing.body.status == GenericListingStatus::Active)
                .count(),
        ),
        suspended_listings: crate::integer::count(
            filtered
                .iter()
                .filter(|listing| listing.body.status == GenericListingStatus::Suspended)
                .count(),
        ),
        superseded_listings: crate::integer::count(
            filtered
                .iter()
                .filter(|listing| listing.body.status == GenericListingStatus::Superseded)
                .count(),
        ),
        revoked_listings: crate::integer::count(
            filtered
                .iter()
                .filter(|listing| listing.body.status == GenericListingStatus::Revoked)
                .count(),
        ),
        retired_listings: crate::integer::count(
            filtered
                .iter()
                .filter(|listing| listing.body.status == GenericListingStatus::Retired)
                .count(),
        ),
    };

    Ok(GenericListingReport {
        schema: GENERIC_LISTING_REPORT_SCHEMA.to_string(),
        generated_at,
        query: normalized_query.clone(),
        namespace,
        publisher,
        freshness: public_generic_listing_freshness_window(generated_at),
        search_policy: public_generic_listing_search_policy(),
        summary,
        listings: filtered
            .into_iter()
            .take(normalized_query.limit_or_default())
            .collect(),
    })
}

#[cfg(test)]
mod certification_listing_tests {
    use super::*;
    use crate::certify::test_fixtures::{
        artifact, artifact_signed_by, published_entry, trusted, untrusted_signer, Fallible,
        CHECKED_AT,
    };
    use crate::certify::{CertificationRegistryEntry, TrustedCertificationKeys};

    type TestResult = Fallible<()>;

    const REGISTRY_URL: &str = "https://registry.example";
    const PUBLISHED_AT: u64 = CHECKED_AT + 60;

    fn metadata() -> CertificationPublicMetadata {
        CertificationPublicMetadata {
            schema: "chio.certify.discovery-metadata.v1".to_string(),
            generated_at: PUBLISHED_AT,
            expires_at: PUBLISHED_AT + 3_600,
            publisher: crate::certify::CertificationPublicPublisher {
                publisher_id: REGISTRY_URL.to_string(),
                publisher_name: None,
                registry_url: REGISTRY_URL.to_string(),
            },
            public_resolve_path_template: format!(
                "{REGISTRY_URL}/v1/public/certifications/resolve/{{tool_server_id}}"
            ),
            public_search_path: format!("{REGISTRY_URL}/v1/public/certifications/search"),
            public_transparency_path: format!(
                "{REGISTRY_URL}/v1/public/certifications/transparency"
            ),
            supported_profiles: Vec::new(),
            discovery_informational_only: true,
        }
    }

    fn registry_signer() -> Keypair {
        Keypair::from_seed(&[91; 32])
    }

    fn ownership() -> GenericNamespaceOwnership {
        GenericNamespaceOwnership {
            namespace: REGISTRY_URL.to_string(),
            owner_id: REGISTRY_URL.to_string(),
            owner_name: None,
            registry_url: REGISTRY_URL.to_string(),
            signer_public_key: registry_signer().public_key(),
            registered_at: PUBLISHED_AT,
            transferred_from_owner_id: None,
        }
    }

    fn pinned_entry() -> Fallible<CertificationRegistryEntry> {
        published_entry(artifact("tool-server-pinned", 0)?, PUBLISHED_AT)
    }

    fn unpinned_entry() -> Fallible<CertificationRegistryEntry> {
        published_entry(
            artifact_signed_by("tool-server-unpinned", 0, &untrusted_signer())?,
            PUBLISHED_AT,
        )
    }

    fn listings(
        entries: &[CertificationRegistryEntry],
        set: &TrustedCertificationKeys,
    ) -> Result<Vec<SignedGenericListing>, CliError> {
        build_certification_listings(entries, &metadata(), &ownership(), &registry_signer(), set)
    }

    fn listed_artifact_ids(listings: &[SignedGenericListing]) -> Vec<String> {
        listings
            .iter()
            .map(|listing| listing.body.compatibility.source_artifact_id.clone())
            .collect()
    }

    #[test]
    fn listing_is_built_for_pinned_certifier() -> TestResult {
        let pinned = pinned_entry()?;
        let built = listings(std::slice::from_ref(&pinned), &trusted())?;
        assert_eq!(
            listed_artifact_ids(&built),
            vec![pinned.artifact_id.clone()]
        );
        assert_eq!(
            built[0].body.compatibility.source_schema,
            "chio.certify.check.v1"
        );
        assert_eq!(built[0].body.subject.actor_id, pinned.tool_server_id);
        Ok(())
    }

    #[test]
    fn listing_is_skipped_for_unpinned_certifier() -> TestResult {
        let pinned = pinned_entry()?;
        let unpinned = unpinned_entry()?;
        let built = listings(&[unpinned.clone(), pinned.clone()], &trusted())?;
        let listed = listed_artifact_ids(&built);
        assert_eq!(listed, vec![pinned.artifact_id.clone()]);
        assert!(!listed.contains(&unpinned.artifact_id));
        Ok(())
    }

    #[test]
    fn listing_is_skipped_when_no_certifier_is_trusted() -> TestResult {
        let built = listings(
            &[pinned_entry()?, unpinned_entry()?],
            &TrustedCertificationKeys::default(),
        )?;
        assert!(built.is_empty());
        Ok(())
    }

    #[test]
    fn listing_builder_propagates_other_errors() -> TestResult {
        let mut tampered = pinned_entry()?;
        tampered.artifact.body.checked_at += 1;
        let error = listings(&[unpinned_entry()?, tampered], &trusted())
            .err()
            .ok_or("an invalid signature from a pinned certifier must fail the report")?;
        assert_eq!(crate::certify::certification_pin_refusal(&error), None);
        assert!(
            error.to_string().contains("signature is invalid"),
            "{error}"
        );
        Ok(())
    }
}
