#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![forbid(unsafe_code)]

pub mod lifecycle;
pub mod matcher;
pub mod materialize;
pub mod registry;

pub use lifecycle::{
    fail_transition, retry_transition, transition, ArmedReplacement, LifecycleError,
};
pub use matcher::{
    DecoyDetection, DecoyDetector, DetectionConfidence, DetectionFailure, ObservationClass,
    TripwireObservation,
};
pub use materialize::{
    CleanupOutcome, CleanupRequest, FileMaterializer, FileOwnershipProof, MaterializationIdentity,
    MaterializationReceipt, MaterializationRequest, MaterializeError, OwnershipKey, PathViolation,
    PersistedFileType,
};
pub use registry::{
    DecoyCreateRequest, PrivateDecoyRegistry, PrivilegedExportCredential, PrivilegedExportPage,
    RegistryError, RegistryExportAuthorizer, RegistryExportGrant, RegistryKey, RegistryKeyProvider,
    SecretMaterial,
};
