mod artifact;
mod commands;
mod helpers;
pub mod network;
mod registry;
mod schema;
mod types;
mod validators;
mod verify;

#[cfg(test)]
pub(crate) use registry::revocation_capacity;
#[cfg(test)]
pub(crate) use registry::test_fixtures;
#[cfg(test)]
pub(crate) use schema::CERTIFICATION_SCHEMA;

pub use commands::{
    cmd_certify_check, cmd_certify_registry_consume, cmd_certify_registry_dispute,
    cmd_certify_registry_get_local, cmd_certify_registry_list_local,
    cmd_certify_registry_publish_local, cmd_certify_registry_resolve_local,
    cmd_certify_registry_revoke_local, cmd_certify_registry_search,
    cmd_certify_registry_transparency, cmd_certify_verify, print_registry_list, print_resolution,
};
pub use types::{
    CertificationCheckBody, CertificationConsumptionPeerDecision, CertificationConsumptionRequest,
    CertificationConsumptionResponse, CertificationDiscoveryError,
    CertificationDiscoveryPeerResult, CertificationDiscoveryResponse, CertificationDisputeRecord,
    CertificationDisputeRequest, CertificationDisputeState, CertificationEntryView,
    CertificationMarketplaceSearchQuery, CertificationMarketplaceTransparencyQuery,
    CertificationNetworkPublishPeerResult, CertificationNetworkPublishRequest,
    CertificationNetworkPublishResponse, CertificationPublicMetadata, CertificationPublicPublisher,
    CertificationPublicSearchQuery, CertificationPublicSearchResponse,
    CertificationPublicSearchResult, CertificationPublicSearchResultView,
    CertificationPublicSearchView, CertificationRegistry, CertificationRegistryEntry,
    CertificationRegistryListResponse, CertificationRegistryState, CertificationResolutionResponse,
    CertificationResolutionState, CertificationResolutionView, CertificationRevocationRequest,
    CertificationSupportedProfile, CertificationTransparencyEvent,
    CertificationTransparencyEventKind, CertificationTransparencyQuery,
    CertificationTransparencyResponse, CertificationVerdict, SignedCertificationCheck,
};
pub use verify::TrustedCertificationKeys;
pub(crate) use verify::{certification_pin_refusal, verify_signed_certification_check};
#[cfg(test)]
pub(crate) use verify::{
    CERTIFICATION_SIGNER_UNTRUSTED, CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
};
