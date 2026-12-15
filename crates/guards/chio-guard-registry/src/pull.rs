//! Pull support for caching Chio guard OCI artifacts by digest.

use crate::cache::{
    validate_cache_admission, CachedGuardArtifact, GuardCache, GuardCacheArtifact,
};
use crate::oci::{
    GuardOciRef, GuardRegistryClient, GuardRegistryError, RegistryCredentials, Result,
};
use crate::publish::GUARD_OCI_MANIFEST_MEDIA_TYPE;
use crate::verify::{admit_module, GuardModuleAdmission, GuardModuleExpectation};

/// Inputs for pulling a digest-pinned guard artifact into the local cache.
pub struct GuardPullRequest<'a> {
    /// Digest-pinned OCI source reference.
    pub reference: &'a GuardOciRef,
    /// Registry credentials.
    pub credentials: &'a RegistryCredentials,
    /// Target content-addressed cache.
    pub cache: &'a GuardCache,
    /// Host expectations the pulled module must satisfy before it is
    /// cached: name, version, signer pin and trusted keys.
    pub expected: GuardModuleExpectation<'a>,
}

/// Result of pulling a guard artifact into the local cache.
#[derive(Debug, Clone)]
pub struct GuardPullResponse {
    /// Cache entry written to disk.
    pub cached: CachedGuardArtifact,
    /// Registry-reported manifest digest.
    pub registry_manifest_digest: String,
    /// Admission of the pulled module. Later loads verify the cached bytes
    /// again; this value does not stand in for that check.
    pub admission: GuardModuleAdmission,
}

impl GuardRegistryClient {
    /// Pull a digest-pinned guard artifact, validate its shape, verify the
    /// module under host trust and only then write it to cache.
    pub async fn pull_guard_to_cache(
        &self,
        request: GuardPullRequest<'_>,
    ) -> Result<GuardPullResponse> {
        let manifest_json = self
            .pull_manifest_bytes(
                request.reference,
                request.credentials,
                request.reference.digest().as_str(),
                GUARD_OCI_MANIFEST_MEDIA_TYPE,
            )
            .await?;
        let manifest_digest = request.reference.digest().as_str().to_string();
        ensure_manifest_digest_matches(request.reference, &manifest_digest)?;

        let artifact = self
            .pull_guard_artifact(request.reference, request.credentials)
            .await?;
        if let Some(registry_manifest_digest) = artifact.registry_manifest_digest.as_deref() {
            ensure_manifest_digest_matches(request.reference, registry_manifest_digest)?;
        }

        let pulled = GuardCacheArtifact {
            manifest_json: &manifest_json,
            config_json: &artifact.config,
            wit: &artifact.wit.data,
            module: &artifact.module.data,
            guard_manifest_json: &artifact.manifest.data,
        };
        let shape = validate_cache_admission(request.reference.digest(), &pulled)?;
        let admission = admit_module(
            &shape.config,
            artifact.module.data.clone(),
            &artifact.manifest.data,
            &shape.module_descriptor_digest,
            &request.expected,
        )?;

        // Cache the verified snapshot, not a second copy of the pulled bytes.
        let cached = request.cache.write_artifact(
            request.reference.digest(),
            GuardCacheArtifact {
                module: admission.module().bytes(),
                ..pulled
            },
        )?;

        Ok(GuardPullResponse {
            cached,
            registry_manifest_digest: manifest_digest,
            admission,
        })
    }
}

fn ensure_manifest_digest_matches(reference: &GuardOciRef, actual: &str) -> Result<()> {
    let expected = reference.digest().as_str();
    if actual != expected {
        return Err(GuardRegistryError::ManifestDigestMismatch {
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        });
    }

    Ok(())
}
