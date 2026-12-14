use crate::canonical_json_bytes;
use crate::crypto::{
    registered_wrapper_schema_role, sha256_hex, AuthorityRole, KeyId, KeySet, PublicKey,
    RoleKeyResolver,
};
use crate::fee_schedule::{OpenMarketFeeScheduleArtifact, SignedOpenMarketFeeSchedule};
use crate::governance::generic::{
    GenericGovernanceCaseArtifact, GenericGovernanceCharterArtifact, SignedGenericGovernanceCase,
    SignedGenericGovernanceCharter,
};
use crate::listing::{
    normalize_namespace, GenericListingArtifact, GenericTrustActivationArtifact,
    SignedGenericListing, SignedGenericTrustActivation,
};
use crate::penalty::{OpenMarketPenaltyArtifact, SignedOpenMarketPenalty};
use crate::receipt::lineage::{SignedExportEnvelope, SignedExportPayload, VerifiedExport};

/// Provisioned by local policy independently of the issue or evaluation request.
/// The resolver establishes role membership. The pins narrow that membership
/// to the issuer expected for each statement, including across key rotations.
pub struct OpenMarketAuthority<'a> {
    pub keys: &'a dyn RoleKeyResolver,
    pub listing: KeyId,
    pub activation: KeyId,
    pub charter: KeyId,
    pub case: KeyId,
    pub fee_schedule: KeyId,
    pub penalty: KeyId,
    pub prior_penalty: Option<KeyId>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthorityError {
    #[error("{0} signer does not match the trusted open-market governing authority signer")]
    UnexpectedSigner(&'static str),
    #[error("{0} signature is invalid or signer unavailable: {1}")]
    Verification(&'static str, chio_core_types::Error),
    #[error("{0}")]
    InvalidBody(String),
}

/// Check both role enrollment and the key bytes returned for a deployment pin.
pub(crate) fn enrolled_key(
    keys: &dyn RoleKeyResolver,
    role: AuthorityRole,
    expected: &KeyId,
) -> chio_core_types::Result<PublicKey> {
    let key = keys
        .resolve(role, expected)
        .ok_or(chio_core_types::Error::UnresolvedSigner { role })?;
    if key.id() != *expected {
        return Err(chio_core_types::Error::SignerKeyMismatch);
    }
    Ok(key)
}

/// The expected identity comes from enrollment or an authenticated predecessor.
/// The signed schema fixes the role. The side table contains only its resolved pin.
pub(crate) fn verify_enrolled<T: SignedExportPayload + Clone>(
    envelope: SignedExportEnvelope<T>,
    expected: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> chio_core_types::Result<VerifiedExport<T>> {
    if envelope.signer != *expected {
        return Err(chio_core_types::Error::SignerKeyMismatch);
    }
    let role = registered_wrapper_schema_role(T::SCHEMA_ID)
        .ok_or_else(|| chio_core_types::Error::UnregisteredSchemaId(T::SCHEMA_ID.into()))?;
    let pin = enrolled_key(keys, role, expected)?;
    let selected = KeySet::from_untrusted_entries([(*expected, pin)])?;
    envelope.verify_as(expected, &selected)
}

fn verify<T: SignedExportPayload + Clone>(
    envelope: &SignedExportEnvelope<T>,
    keys: &dyn RoleKeyResolver,
    expected: &KeyId,
    label: &'static str,
) -> Result<VerifiedExport<T>, AuthorityError> {
    if &envelope.signer != expected {
        return Err(AuthorityError::UnexpectedSigner(label));
    }
    verify_enrolled(envelope.clone(), expected, keys)
        .map_err(|error| AuthorityError::Verification(label, error))
}

pub(crate) fn verify_signed_listing(
    listing: &SignedGenericListing,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<GenericListingArtifact>, AuthorityError> {
    let verified = verify(
        listing,
        authority.keys,
        &authority.listing,
        "penalty listing",
    )?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    if verified.signer() != &verified.body().namespace_ownership.signer {
        return Err(AuthorityError::InvalidBody(
            "listing signer differs from namespace owner".into(),
        ));
    }
    Ok(verified)
}

pub(crate) fn verify_signed_activation(
    envelope: &SignedGenericTrustActivation,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<GenericTrustActivationArtifact>, AuthorityError> {
    let verified = verify(
        envelope,
        authority.keys,
        &authority.activation,
        "trust activation",
    )?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}

pub(crate) const ACTIVATION_LISTING_MISMATCH: &str =
    "trust activation does not match the current listing";

/// Compare the verified bodies using the same commitment as chio-listing.
/// The listing body includes the namespace signer and excludes the signature.
pub(crate) fn activation_matches_listing(
    activation: &GenericTrustActivationArtifact,
    listing: &GenericListingArtifact,
) -> Result<bool, AuthorityError> {
    let body = canonical_json_bytes(listing)
        .map_err(|error| AuthorityError::InvalidBody(error.to_string()))?;
    Ok(activation.listing_id == listing.listing_id
        && normalize_namespace(&activation.namespace) == normalize_namespace(&listing.namespace)
        && activation.listing_sha256 == sha256_hex(&body)
        && activation.listing_published_at == listing.published_at)
}

pub(crate) fn verify_signed_charter(
    envelope: &SignedGenericGovernanceCharter,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<GenericGovernanceCharterArtifact>, AuthorityError> {
    let verified = verify(
        envelope,
        authority.keys,
        &authority.charter,
        "governance charter",
    )?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}

pub(crate) fn verify_signed_case(
    envelope: &SignedGenericGovernanceCase,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<GenericGovernanceCaseArtifact>, AuthorityError> {
    let verified = verify(envelope, authority.keys, &authority.case, "governance case")?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}

pub(crate) fn verify_signed_fee_schedule(
    envelope: &SignedOpenMarketFeeSchedule,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<OpenMarketFeeScheduleArtifact>, AuthorityError> {
    let verified = verify(
        envelope,
        authority.keys,
        &authority.fee_schedule,
        "fee schedule",
    )?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}

pub(crate) fn verify_signed_penalty(
    envelope: &SignedOpenMarketPenalty,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<OpenMarketPenaltyArtifact>, AuthorityError> {
    let verified = verify(envelope, authority.keys, &authority.penalty, "penalty")?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}

pub(crate) fn verify_signed_prior_penalty(
    envelope: &SignedOpenMarketPenalty,
    authority: &OpenMarketAuthority<'_>,
) -> Result<VerifiedExport<OpenMarketPenaltyArtifact>, AuthorityError> {
    let expected = authority
        .prior_penalty
        .as_ref()
        .ok_or(AuthorityError::UnexpectedSigner("prior penalty"))?;
    let verified = verify(envelope, authority.keys, expected, "prior penalty")?;
    verified
        .body()
        .validate()
        .map_err(AuthorityError::InvalidBody)?;
    Ok(verified)
}
