use chio_fiscal::{
    FiscalDenialReason, FiscalDomain, FiscalDomainParams, FiscalParams, FiscalResolution,
    FiscalResolver,
};

use crate::authority::{verify_signed_fee_schedule, OpenMarketAuthority};
use crate::capability::scope::MonetaryAmount;
use crate::evaluation::{
    evaluate_open_market_penalty, OpenMarketPenaltyEvaluation, OpenMarketPenaltyEvaluationRequest,
};
use crate::fee_schedule::{
    build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
    OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope, OpenMarketFeeScheduleArtifact,
    OpenMarketFeeScheduleIssueRequest, SignedOpenMarketFeeSchedule,
};
use crate::listing::{GenericListingActorKind, GenericTrustAdmissionClass};
use crate::penalty::{
    build_open_market_penalty_artifact, OpenMarketPenaltyArtifact, OpenMarketPenaltyIssueRequest,
};
use crate::{canonical_json_bytes, crypto::sha256_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiscalFeeScheduleBinding {
    pub fiscal_schedule_id: String,
    pub envelope_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FiscalOpenMarketError {
    #[error("fiscal open-market economics denied: {0:?}")]
    Denied(FiscalDenialReason),
    #[error("open-market economics are governed by an activated fiscal schedule")]
    GovernedExternally,
    #[error("open-market economics have not been activated")]
    NotActivated,
    #[error("the active fiscal schedule has no fee-schedule binding")]
    MissingBinding,
    #[error("the supplied fee schedule does not match the active fiscal binding")]
    BindingMismatch,
    #[error("the fee schedule is invalid: {0}")]
    InvalidFeeSchedule(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiscalOpenMarketSchedule {
    pub fee_schedule: OpenMarketFeeScheduleArtifact,
}

impl FiscalDomainParams for FiscalOpenMarketSchedule {
    fn from_fiscal_params(params: &FiscalParams) -> Option<Self> {
        match params {
            FiscalParams::OpenMarketFeeAndBondSchedule { fee_schedule } => Some(Self {
                fee_schedule: fee_schedule.as_ref().clone(),
            }),
            _ => None,
        }
    }
}

pub fn build_fiscal_open_market_fee_schedule_artifact(
    local_operator_id: &str,
    local_operator_name: Option<String>,
    request: &OpenMarketFeeScheduleIssueRequest,
    issued_at: u64,
    resolver: &FiscalResolver<'_>,
) -> Result<OpenMarketFeeScheduleArtifact, FiscalOpenMarketError> {
    match resolver
        .resolve::<FiscalOpenMarketSchedule>(FiscalDomain::OpenMarketFeeAndBondSchedule, None)
    {
        FiscalResolution::Fallback(_) => build_open_market_fee_schedule_artifact(
            local_operator_id,
            local_operator_name,
            request,
            issued_at,
        )
        .map_err(FiscalOpenMarketError::InvalidFeeSchedule),
        FiscalResolution::Governed { .. } => Err(FiscalOpenMarketError::GovernedExternally),
        FiscalResolution::Denied(reason) => Err(FiscalOpenMarketError::Denied(reason)),
    }
}

pub fn materialize_fiscal_open_market_fee_schedule(
    resolver: &FiscalResolver<'_>,
) -> Result<OpenMarketFeeScheduleArtifact, FiscalOpenMarketError> {
    match resolver
        .resolve::<FiscalOpenMarketSchedule>(FiscalDomain::OpenMarketFeeAndBondSchedule, None)
    {
        FiscalResolution::Governed { params, .. } => Ok(params.fee_schedule),
        FiscalResolution::Fallback(_) => Err(FiscalOpenMarketError::NotActivated),
        FiscalResolution::Denied(reason) => Err(FiscalOpenMarketError::Denied(reason)),
    }
}

pub fn authorize_fiscal_open_market_fee_schedule(
    schedule: &SignedOpenMarketFeeSchedule,
    binding: Option<&FiscalFeeScheduleBinding>,
    resolver: &FiscalResolver<'_>,
    authority: &OpenMarketAuthority<'_>,
) -> Result<(), FiscalOpenMarketError> {
    match resolver
        .resolve::<FiscalOpenMarketSchedule>(FiscalDomain::OpenMarketFeeAndBondSchedule, None)
    {
        FiscalResolution::Fallback(_) => verify_trusted_fee_schedule(schedule, authority),
        FiscalResolution::Governed {
            schedule_id,
            params,
            ..
        } => {
            let binding = binding.ok_or(FiscalOpenMarketError::MissingBinding)?;
            verify_fiscal_fee_schedule_binding(
                schedule,
                binding,
                &schedule_id,
                &params.fee_schedule,
                authority,
            )
        }
        FiscalResolution::Denied(reason) => Err(FiscalOpenMarketError::Denied(reason)),
    }
}

pub fn build_fiscal_open_market_penalty_artifact(
    local_operator_id: &str,
    request: &OpenMarketPenaltyIssueRequest,
    issued_at: u64,
    binding: Option<&FiscalFeeScheduleBinding>,
    resolver: &FiscalResolver<'_>,
    authority: &OpenMarketAuthority<'_>,
) -> Result<OpenMarketPenaltyArtifact, FiscalOpenMarketError> {
    authorize_fiscal_open_market_fee_schedule(&request.fee_schedule, binding, resolver, authority)?;
    build_open_market_penalty_artifact(local_operator_id, request, issued_at, authority)
        .map_err(FiscalOpenMarketError::InvalidFeeSchedule)
}

pub fn evaluate_fiscal_open_market_penalty(
    request: &OpenMarketPenaltyEvaluationRequest,
    now: u64,
    binding: Option<&FiscalFeeScheduleBinding>,
    resolver: &FiscalResolver<'_>,
    authority: &OpenMarketAuthority<'_>,
) -> Result<OpenMarketPenaltyEvaluation, FiscalOpenMarketError> {
    authorize_fiscal_open_market_fee_schedule(&request.fee_schedule, binding, resolver, authority)?;
    evaluate_open_market_penalty(request, now, authority)
        .map_err(FiscalOpenMarketError::InvalidFeeSchedule)
}

pub fn signed_fee_schedule_digest(
    schedule: &SignedOpenMarketFeeSchedule,
) -> Result<String, FiscalOpenMarketError> {
    canonical_json_bytes(schedule)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|error| FiscalOpenMarketError::InvalidFeeSchedule(error.to_string()))
}

pub fn verify_fiscal_fee_schedule_binding(
    schedule: &SignedOpenMarketFeeSchedule,
    binding: &FiscalFeeScheduleBinding,
    fiscal_schedule_id: &str,
    fiscal_fee_schedule: &OpenMarketFeeScheduleArtifact,
    authority: &OpenMarketAuthority<'_>,
) -> Result<(), FiscalOpenMarketError> {
    let verified = verify_signed_fee_schedule(schedule, authority)
        .map_err(|error| FiscalOpenMarketError::InvalidFeeSchedule(error.to_string()))?;
    let envelope_digest = signed_fee_schedule_digest(schedule)?;
    if !fee_schedule_binding_matches(
        verified.body(),
        binding,
        fiscal_schedule_id,
        fiscal_fee_schedule,
        &envelope_digest,
    ) {
        return Err(FiscalOpenMarketError::BindingMismatch);
    }
    Ok(())
}

/// Compare public values only. The production caller authenticates the
/// schedule and computes the digest from the same envelope before comparison.
fn fee_schedule_binding_matches(
    body: &OpenMarketFeeScheduleArtifact,
    binding: &FiscalFeeScheduleBinding,
    fiscal_schedule_id: &str,
    fiscal_fee_schedule: &OpenMarketFeeScheduleArtifact,
    envelope_digest: &str,
) -> bool {
    binding.fiscal_schedule_id == fiscal_schedule_id
        && binding.envelope_digest == envelope_digest
        && body == fiscal_fee_schedule
}

pub(crate) fn verify_trusted_fee_schedule(
    schedule: &SignedOpenMarketFeeSchedule,
    authority: &OpenMarketAuthority<'_>,
) -> Result<(), FiscalOpenMarketError> {
    verify_signed_fee_schedule(schedule, authority)
        .map(|_| ())
        .map_err(|error| FiscalOpenMarketError::InvalidFeeSchedule(error.to_string()))
}

pub fn self_test_fiscal_open_market_schedule_adapter() -> Result<(), String> {
    let schedule = readiness_fee_schedule()?;
    let params = FiscalParams::OpenMarketFeeAndBondSchedule {
        fee_schedule: Box::new(schedule.clone()),
    };
    let installed = FiscalOpenMarketSchedule::from_fiscal_params(&params)
        .ok_or_else(|| "open-market fiscal parameter conversion failed".to_owned())?;
    if installed.fee_schedule != schedule {
        return Err("open-market schedule adapter parity failed".to_owned());
    }
    Ok(())
}

const READINESS_SCHEDULE_ID: &str = "fiscal-readiness-schedule";

// Readiness exercises equality with an opaque fixture digest. There is no
// signed envelope or signing authority in this probe.
fn readiness_binding() -> FiscalFeeScheduleBinding {
    FiscalFeeScheduleBinding {
        fiscal_schedule_id: READINESS_SCHEDULE_ID.to_owned(),
        envelope_digest: sha256_hex(b"fiscal-readiness-binding-fixture"),
    }
}

pub fn self_test_fiscal_open_market_fee_gate() -> Result<(), String> {
    let schedule = readiness_fee_schedule()?;
    let binding = readiness_binding();
    if !fee_schedule_binding_matches(
        &schedule,
        &binding,
        READINESS_SCHEDULE_ID,
        &schedule,
        &binding.envelope_digest,
    ) {
        return Err("open-market fee gate rejected matching economics".to_owned());
    }
    Ok(())
}

pub fn self_test_fiscal_open_market_penalty_gate() -> Result<(), String> {
    let schedule = readiness_fee_schedule()?;
    let binding = readiness_binding();
    let mut mismatched = schedule.clone();
    mismatched.publication_fee.units = mismatched.publication_fee.units.saturating_add(1);
    if fee_schedule_binding_matches(
        &schedule,
        &binding,
        READINESS_SCHEDULE_ID,
        &mismatched,
        &binding.envelope_digest,
    ) {
        return Err("open-market penalty gate accepted mismatched economics".to_owned());
    }
    Ok(())
}

fn readiness_fee_schedule() -> Result<OpenMarketFeeScheduleArtifact, String> {
    let operator_id = "https://fiscal-readiness.chio.example";
    let request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: operator_id.to_owned(),
            allowed_listing_operator_ids: vec![operator_id.to_owned()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
            policy_reference: Some("policy/fiscal-readiness".to_owned()),
        },
        publication_fee: MonetaryAmount {
            units: 100,
            currency: "USD".to_owned(),
        },
        dispute_fee: MonetaryAmount {
            units: 250,
            currency: "USD".to_owned(),
        },
        market_participation_fee: MonetaryAmount {
            units: 500,
            currency: "USD".to_owned(),
        },
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: MonetaryAmount {
                units: 5_000,
                currency: "USD".to_owned(),
            },
            collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
            slashable: true,
        }],
        issued_by: "fiscal-readiness@chio.example".to_owned(),
        issued_at: Some(100),
        expires_at: Some(200),
        note: None,
    };
    build_open_market_fee_schedule_artifact(operator_id, None, &request, 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_schedule_binding_self_test_signs_nothing() -> Result<(), String> {
        self_test_fiscal_open_market_schedule_adapter()?;
        self_test_fiscal_open_market_fee_gate()?;
        self_test_fiscal_open_market_penalty_gate()
    }

    #[test]
    fn binding_requires_schedule_id_digest_and_body_together() -> Result<(), String> {
        let body = readiness_fee_schedule()?;
        let binding = readiness_binding();
        let matches = |id: &str, digest: &str, installed: &OpenMarketFeeScheduleArtifact| {
            fee_schedule_binding_matches(&body, &binding, id, installed, digest)
        };
        let digest = &binding.envelope_digest;
        let mut installed = body.clone();
        assert!(matches(READINESS_SCHEDULE_ID, digest, &installed));
        assert!(!matches("other-schedule", digest, &installed));
        assert!(!matches(
            READINESS_SCHEDULE_ID,
            &sha256_hex(b"other"),
            &installed
        ));
        installed.dispute_fee.units += 1;
        assert!(!matches(READINESS_SCHEDULE_ID, digest, &installed));
        Ok(())
    }
}
