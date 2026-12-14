//! Chio guard registry support.
//!
//! This crate owns the OCI distribution surface for `.arcguard` wasm-component
//! artifacts. Registry transport and artifact shape checks stay local. Module
//! admission calls the one guard module verifier in `chio-wasm-guards`
//! (ML-DSA-87 under the GuardModule role) against host-pinned trusted keys.

#![forbid(unsafe_code)]

pub mod cache;
mod download;
mod input;
#[cfg(feature = "marketplace")]
pub mod marketplace;
pub mod oci;
pub mod offline;
pub mod publish;
pub mod pull;
pub mod verify;
pub mod wire;

#[cfg(feature = "marketplace")]
pub use marketplace::{
    GuardMarketplaceBlock, GuardPrice, DEFAULT_GUARD_PRICE_CURRENCY, MARKETPLACE_BLOCK_KEY,
};

pub use cache::{
    validate_cached_artifact_layout, CachedGuardArtifact, GuardCache, GuardCacheArtifact,
    GuardCacheLayout, CACHE_CONFIG_JSON_FILE, CACHE_FILE_NAMES, CACHE_GUARD_MANIFEST_JSON_FILE,
    CACHE_MANIFEST_JSON_FILE, CACHE_MODULE_WASM_FILE, CACHE_WIT_BIN_FILE,
};
pub use oci::{
    GuardArtifactLayer, GuardOciRef, GuardRegistryClient, GuardRegistryConfig, GuardRegistryError,
    PulledGuardArtifact, RegistryCredentials, Sha256Digest, GUARD_ARTIFACT_MEDIA_TYPE,
    GUARD_CONFIG_MEDIA_TYPE, GUARD_MANIFEST_LAYER_MEDIA_TYPE, GUARD_MANIFEST_LAYER_ROLE,
    GUARD_MODULE_LAYER_MEDIA_TYPE, GUARD_MODULE_LAYER_ROLE, GUARD_WIT_LAYER_MEDIA_TYPE,
    GUARD_WIT_LAYER_ROLE,
};
pub use offline::{
    load_guard_with_policy, GuardNetworkState, GuardOfflineLoad, GuardOfflineLoadError,
    GuardOfflineLoadRequest, GuardOfflineLoadResult,
};
pub use publish::{
    GuardArtifactConfig, GuardPublishArtifact, GuardPublishArtifactInput, GuardPublishRef,
    GuardPublishResponse, GUARD_CONFIG_SCHEMA_VERSION, GUARD_LAYER_ROLE_ANNOTATION,
    GUARD_OCI_MANIFEST_MEDIA_TYPE, GUARD_WIT_WORLD, GUARD_WIT_WORLD_ANNOTATION,
};
pub use pull::{GuardPullRequest, GuardPullResponse};
pub use verify::{
    GuardLoadEvent, GuardLoadEventResult, GuardLoadSource, GuardModuleAdmission,
    GuardModuleExpectation, CHIO_GUARD_VERIFY_EVENT,
};
