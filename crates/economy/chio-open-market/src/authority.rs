use crate::crypto::{KeyId, RoleKeyResolver};
use crate::fee_schedule::{OpenMarketFeeScheduleArtifact, SignedOpenMarketFeeSchedule};
use crate::governance::generic::{
    GenericGovernanceCaseArtifact, GenericGovernanceCharterArtifact, SignedGenericGovernanceCase,
    SignedGenericGovernanceCharter,
};
use crate::listing::{
    GenericListingArtifact, GenericTrustActivationArtifact, SignedGenericListing,
    SignedGenericTrustActivation,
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

fn verify<T: SignedExportPayload + Clone>(
    envelope: &SignedExportEnvelope<T>,
    keys: &dyn RoleKeyResolver,
    expected: &KeyId,
    label: &'static str,
) -> Result<VerifiedExport<T>, AuthorityError> {
    if &envelope.signer != expected {
        return Err(AuthorityError::UnexpectedSigner(label));
    }
    envelope
        .clone()
        .verify(keys)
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
