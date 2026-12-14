//! Mobile device attestation and single-use, server-owned challenges.

#![forbid(unsafe_code)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

pub mod attestation;
pub mod mobile_challenge;

pub use attestation::{
    parse_mobile_receipt_envelopes, verify_app_attest, verify_play_integrity,
    AppAttestVerificationInput, AttestationError, ParsedMobileReceiptEnvelopes,
    PlayIntegrityVerificationInput, VerifiedAppAttest, VerifiedPlayIntegrity, APP_ATTEST_FORMAT,
    MEETS_DEVICE_INTEGRITY, PLAY_RECOGNIZED,
};
#[cfg(feature = "sqlite-store")]
pub use mobile_challenge::SqliteMobileChallengeStore;
pub use mobile_challenge::{
    InMemoryMobileChallengeStore, IssuedMobileChallenge, MobileAttestationBinding,
    MobileChallengeAuthority, MobileChallengeError, MobileChallengeSnapshot, MobileChallengeStore,
    VerifiedMobileAttestation, VerifiedMobileAttestationEvidence,
    DEFAULT_MOBILE_CHALLENGE_LIFETIME_SECONDS,
};
