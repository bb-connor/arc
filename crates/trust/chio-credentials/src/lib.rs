//! Portable reputation credentials and Agent Passport verification for Chio.
//!
//! The native Chio passport format remains intentionally simple:
//! - credentials are ML-DSA-87 signatures over signing wrapper v2 of their
//!   canonical JSON body
//! - every verifier resolves the signer's key id for the role the schema
//!   table gives the artifact; no verifier uses a key the artifact carries
//! - issuer and subject identities are `did:chio:<KeyId>` identifiers
//! - a passport is an unsigned bundle of independently verifiable credentials
//!   identified by its body, never by signature bytes
//! - verification is pure and requires no kernel or storage dependency
//!
//! Chio also ships a narrower standards-native projection lane for external
//! OID4VCI-style issuance. That path signs JWS with `ML-DSA-87` under a
//! separate `ExemptJws` key and remains derived from the native passport
//! artifact rather than replacing it as the source of truth.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use chio_core::ppm::Ppm;
use chio_core::{
    canonical::{CanonicalBytes, CanonicalJsonWitness},
    canonical_json_bytes,
    crypto::{AuthorityRole, KeyId, KeySet, RoleKeyResolver, RoleSigner, Signer, SigningOutcome},
    session::{ChioIdentityAssertion, EnterpriseFederationMethod, EnterpriseIdentityContext},
    sha256_hex, ChioPortableClaimCatalog, ChioPortableIdentityBinding, PublicKey, Signature,
};
use chio_did::{DidChio, DidError};
use chio_reputation::{LocalReputationScorecard, MetricValue};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};

pub use chio_fincred::*;

const VC_CONTEXT_V1: &str = "https://www.w3.org/2018/credentials/v1";
const CHIO_CREDENTIAL_CONTEXT_V1: &str = "https://chio.world/credentials/v1";
const VC_TYPE: &str = "VerifiableCredential";
const REPUTATION_ATTESTATION_TYPE: &str = "ChioReputationAttestation";
const PASSPORT_SCHEMA: &str = "chio.agent-passport.v1";
pub const PASSPORT_VERIFIER_POLICY_SCHEMA: &str = "chio.passport-verifier-policy.v1";
const PASSPORT_PRESENTATION_CHALLENGE_SCHEMA: &str =
    "chio.agent-passport-presentation-challenge.v1";
pub const PASSPORT_PRESENTATION_RESPONSE_SCHEMA: &str =
    "chio.agent-passport-presentation-response.v1";
/// The signing-wrapper schema of a reputation credential; its role is
/// registered in chio-core-types.
pub const REPUTATION_CREDENTIAL_SCHEMA: &str = "chio.reputation-credential.v1";
/// The proof type of every native Chio credential and presentation proof. It
/// names no algorithm and no year: the suite is fixed.
const PROOF_TYPE: &str = "ChioSignature";
const PROOF_PURPOSE: &str = "assertionMethod";
const PRESENTATION_PROOF_PURPOSE: &str = "authentication";

fn is_supported_passport_schema(schema: &str) -> bool {
    schema == PASSPORT_SCHEMA
}

fn is_supported_passport_verifier_policy_schema(schema: &str) -> bool {
    schema == PASSPORT_VERIFIER_POLICY_SCHEMA
}

fn is_supported_passport_presentation_challenge_schema(schema: &str) -> bool {
    schema == PASSPORT_PRESENTATION_CHALLENGE_SCHEMA
}

fn is_supported_passport_presentation_response_schema(schema: &str) -> bool {
    schema == PASSPORT_PRESENTATION_RESPONSE_SCHEMA
}

/// Verify `signature` over the wrapper of `body` under `schema` with the key
/// `keys` enrolls for `role` under `signer`. Refuses a schema outside `role`
/// and an unresolved signer before any signature check. No key the artifact
/// carries is ever used.
fn verify_for_role<T: Serialize>(
    keys: &dyn RoleKeyResolver,
    role: AuthorityRole,
    schema: &str,
    signer: &KeyId,
    body: &T,
    signature: &Signature,
) -> Result<(), chio_core::Error> {
    chio_core::crypto::ensure_schema_role(schema, role)?;
    let key = keys
        .resolve(role, signer)
        .ok_or(chio_core::Error::UnresolvedSigner { role })?;
    if key.id() != *signer {
        return Err(chio_core::Error::SignerKeyMismatch);
    }
    chio_core::crypto::verify_wrapped(&key, schema, body, signature)
}

/// Map a rejected signature to the artifact's own error and keep every other
/// refusal (unresolved signer, wrong role) as the core error.
fn signature_error(error: chio_core::Error, rejected: CredentialError) -> CredentialError {
    match error {
        chio_core::Error::SignatureRejected => rejected,
        other => CredentialError::Core(other),
    }
}

mod jwt_decode;
use jwt_decode::decode_compact_jwt_without_signature;

pub mod trust_tier;
pub use trust_tier::{
    synthesize_trust_tier, TrustTier, TRUST_TIER_ATTESTED_MIN, TRUST_TIER_PREMIER_MIN,
    TRUST_TIER_VERIFIED_MIN,
};

// libFuzzer entry-point module, enabled only when the `fuzz` feature is
// turned on by the standalone `chio-fuzz` workspace at `../../fuzz`.
#[cfg(feature = "fuzz")]
pub mod fuzz;

include!("artifact.rs");
include!("passport.rs");
include!("financial.rs");
include!("portable_sd_jwt.rs");
include!("portable_jwt_vc.rs");
include!("challenge.rs");
include!("registry.rs");
include!("presentation.rs");
include!("policy.rs");
include!("oid4vci.rs");
include!("oid4vp.rs");
include!("holder_binding.rs");
include!("discovery.rs");
include!("portable_reputation.rs");
#[cfg(test)]
mod tests;
