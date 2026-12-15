//! Guard module admission for cached and pulled guard artifacts.
//!
//! The registry has no signature verifier of its own. It passes the exact
//! module bytes it read, once, and the config's signed statement to
//! [`chio_wasm_guards::verify_signed_module`], the one guard module verifier,
//! and builds a [`GuardModuleAdmission`] only from the
//! [`VerifiedModule`] that verifier returns. Trusted keys and the expected
//! signer, name and version come from the host, never from downloaded
//! material.

use chio_core_types::crypto::KeyId;
use chio_wasm_guards::{
    parse_manifest, verify_signed_module, TrustedGuardModuleKeys, VerifiedModule,
};
use serde::Serialize;

use crate::cache::ValidatedCacheEntry;
use crate::oci::{GuardRegistryError, Result};
use crate::publish::GuardArtifactConfig;

/// Structured event name emitted for every guard load verification path.
pub const CHIO_GUARD_VERIFY_EVENT: &str = "chio.guard.verify";

/// Result carried by a structured guard load event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardLoadEventResult {
    /// The guard load may continue.
    Allow,
    /// The guard load is denied fail-closed.
    Deny,
}

impl GuardLoadEventResult {
    /// Stable wire label for structured load events.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Source path used by the guard load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardLoadSource {
    /// The load path depended on the network path.
    Network,
    /// The load path depended on the local offline cache.
    OfflineCache,
}

impl GuardLoadSource {
    /// Stable wire label for structured load events.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::OfflineCache => "offline-cache",
        }
    }
}

/// Structured event emitted for a guard load verification decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardLoadEvent {
    /// Event name. Always [`CHIO_GUARD_VERIFY_EVENT`].
    pub event: &'static str,
    /// Allow or deny result.
    pub result: GuardLoadEventResult,
    /// Network or offline cache source.
    pub source: GuardLoadSource,
    /// Pinned OCI manifest digest associated with the load.
    pub digest: String,
    /// Verified module SHA-256 (lowercase hex), on allow only.
    pub module_sha256: Option<String>,
    /// Verified publisher key id (lowercase hex), on allow only.
    pub signer: Option<String>,
    /// Stable denial reason for fail-closed events.
    pub reason: Option<String>,
}

impl GuardLoadEvent {
    /// Build an allow event from a module admission.
    pub fn allow(
        source: GuardLoadSource,
        digest: impl Into<String>,
        admission: &GuardModuleAdmission,
    ) -> Self {
        Self {
            event: CHIO_GUARD_VERIFY_EVENT,
            result: GuardLoadEventResult::Allow,
            source,
            digest: digest.into(),
            module_sha256: Some(admission.module_sha256().to_owned()),
            signer: Some(admission.signer().to_hex()),
            reason: None,
        }
    }

    /// Build a deny event for a fail-closed load path.
    pub fn deny(
        source: GuardLoadSource,
        digest: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            event: CHIO_GUARD_VERIFY_EVENT,
            result: GuardLoadEventResult::Deny,
            source,
            digest: digest.into(),
            module_sha256: None,
            signer: None,
            reason: Some(reason.into()),
        }
    }
}

/// Host-supplied expectations for one guard module.
///
/// Every member comes from host configuration. The registry never fills one
/// from a pulled config, manifest or sidecar.
#[derive(Debug, Clone, Copy)]
pub struct GuardModuleExpectation<'a> {
    /// Expected module name.
    pub name: &'a str,
    /// Expected module version.
    pub version: &'a str,
    /// Expected publisher key id (the operator pin).
    pub signer: &'a KeyId,
    /// Host `trusted_guard_module_keys`. Never empty by construction.
    pub trusted: &'a TrustedGuardModuleKeys,
}

/// A guard module admitted by the guard module verifier, bound to the exact
/// module bytes that were verified.
///
/// The fields are private and the only constructor is the registry's
/// admission path, which takes them from a [`VerifiedModule`]. A cache hit,
/// a matching digest or a caller report alone never produces one.
#[derive(Debug, Clone)]
pub struct GuardModuleAdmission {
    module: VerifiedModule,
}

impl GuardModuleAdmission {
    /// The verified module, carrying the immutable byte snapshot to pass to
    /// the backend. Never reread the cache path after admission.
    #[must_use]
    pub fn module(&self) -> &VerifiedModule {
        &self.module
    }

    /// Lowercase hex SHA-256 of the admitted module bytes.
    #[must_use]
    pub fn module_sha256(&self) -> &str {
        self.module.module_hash()
    }

    /// Key id of the trusted publisher that signed the module.
    #[must_use]
    pub fn signer(&self) -> &KeyId {
        self.module.signer()
    }

    /// Consume the admission and return the verified module.
    #[must_use]
    pub fn into_module(self) -> VerifiedModule {
        self.module
    }
}

/// Admit one validated cache entry.
pub(crate) fn admit_cache_entry(
    entry: ValidatedCacheEntry,
    expected: &GuardModuleExpectation<'_>,
) -> Result<GuardModuleAdmission> {
    admit_module(
        &entry.config,
        entry.module,
        &entry.guard_manifest,
        &entry.module_descriptor_digest,
        expected,
    )
}

/// Admit `module` under the config's signed statement.
///
/// Checks, in order: the guard manifest layer decodes strictly and pins the
/// expected signer, name and version; the verifier admits the module (sidecar
/// signer equals the pin, the pin resolves in the trusted set, name, version,
/// digest and signature); the verified digest equals the module layer
/// descriptor digest and the manifest's `wasm_sha256`.
pub(crate) fn admit_module(
    config: &GuardArtifactConfig,
    module: Vec<u8>,
    guard_manifest: &[u8],
    module_descriptor_digest: &str,
    expected: &GuardModuleExpectation<'_>,
) -> Result<GuardModuleAdmission> {
    let manifest = parse_manifest(guard_manifest)
        .map_err(|error| GuardRegistryError::GuardModuleRefused(Box::new(error)))?;
    if manifest.signer != *expected.signer {
        return Err(GuardRegistryError::GuardManifestMismatch(format!(
            "manifest signer {} is not the pinned signer {}",
            manifest.signer, expected.signer
        )));
    }
    if manifest.name != expected.name || manifest.version != expected.version {
        return Err(GuardRegistryError::GuardManifestMismatch(
            "manifest name or version differs from the expected module".to_owned(),
        ));
    }

    let verified = verify_signed_module(
        module,
        &config.module_signature,
        expected.name,
        expected.version,
        expected.signer,
        expected.trusted,
    )
    .map_err(|error| GuardRegistryError::GuardModuleRefused(Box::new(error)))?;

    let descriptor_hex = module_descriptor_digest
        .strip_prefix("sha256:")
        .unwrap_or(module_descriptor_digest);
    if descriptor_hex != verified.module_hash() {
        return Err(GuardRegistryError::GuardModuleAdmissionDigestMismatch {
            expected: module_descriptor_digest.to_owned(),
            actual: verified.module_hash().to_owned(),
        });
    }
    if manifest.wasm_sha256 != verified.module_hash() {
        return Err(GuardRegistryError::GuardManifestMismatch(
            "manifest wasm_sha256 differs from the verified module digest".to_owned(),
        ));
    }

    Ok(GuardModuleAdmission { module: verified })
}
