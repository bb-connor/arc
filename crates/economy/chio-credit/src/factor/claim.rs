use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

use chio_core_types::receipt::{body::ChioReceipt, receipt_body_ref};

use crate::obligation::{
    derive_obligation_payee_binding_digest, verify_credit_facility_bind, CreditAdmissionStore,
    CreditAdmissionStoreAdapter, CreditFacilityBindTrustV1,
    CreditFacilityBindVerificationContextV1, ObligationAtomV1, ObligationDispositionRecordV1,
    ObligationDispositionV1, ObligationSettlementLifecycleV1, ObligationSettlementStateV1,
};
use crate::receivable_iou::{
    verify_receivable_iou, ReceivableIouError, ReceivableIouIssuerTrust, ReceivableIouReceiptTrust,
    ReceivableIouVerificationContext, SignedReceivableIou, VerifiedReceivableIou,
};

use super::*;

const CLAIM_TRUST_CONFIGURATION_DOMAIN: &[u8] =
    b"chio.factor.receivable-claim-trust.configuration.v1\0";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaimIssuerTrustPreimageV1 {
    issuer_id: String,
    issuer_key_epoch: u64,
    issuer_key: KeyId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaimTrustConfigurationPreimageV1 {
    receipt_ids: Vec<KeyId>,
    retained_iou_issuers: Vec<ClaimIssuerTrustPreimageV1>,
    retained_credit_facility_bind_trusts: Vec<String>,
}

#[derive(Clone)]
pub struct ReceivableClaimTrustV1 {
    receipt_ids: BTreeSet<KeyId>,
    receipt_trust: ReceivableIouReceiptTrust,
    retained_iou_issuers: BTreeMap<KeyId, ReceivableIouIssuerTrust>,
    retained_credit_facility_bind_trusts: Vec<CreditFacilityBindTrustV1>,
    configuration_digest: String,
}

impl ReceivableClaimTrustV1 {
    pub fn new<R, I, B>(
        receipt_trust: ReceivableIouReceiptTrust,
        receipt_ids: R,
        retained_iou_issuers: I,
        retained_credit_facility_bind_trusts: B,
    ) -> Result<Self, FactorError>
    where
        R: IntoIterator<Item = KeyId>,
        I: IntoIterator<Item = ReceivableIouIssuerTrust>,
        B: IntoIterator<Item = CreditFacilityBindTrustV1>,
    {
        // Enrollment limits the live resolver. Later additions cannot widen the
        // approved roster, while removals take effect on the next verification.
        let mut enrolled = BTreeSet::new();
        for id in receipt_ids {
            if !enrolled.insert(id) || receipt_trust.resolve(&id).is_none() {
                return Err(FactorError::InvalidField("claim_receipt_trust"));
            }
        }
        if enrolled.is_empty() {
            return Err(FactorError::InvalidField("claim_receipt_trust"));
        }
        let mut coordinates = BTreeMap::new();
        let mut issuers = BTreeMap::new();
        for issuer in retained_iou_issuers {
            let coordinate = (issuer.issuer_id().to_owned(), issuer.issuer_key_epoch());
            let key = issuer.issuer_key();
            if enrolled.contains(&key) {
                return Err(FactorError::InvalidField("claim_iou_issuer_key_role"));
            }
            if let Some(existing) = coordinates.insert(coordinate, key) {
                return Err(FactorError::InvalidField(if existing == key {
                    "claim_iou_issuer_coordinate"
                } else {
                    "claim_iou_issuer_key"
                }));
            }
            if issuers.insert(key, issuer).is_some() {
                return Err(FactorError::InvalidField("claim_iou_issuer_key"));
            }
        }
        if issuers.is_empty() {
            return Err(FactorError::InvalidField("claim_iou_issuer_trust"));
        }
        let mut retained_credit_facility_bind_trusts: Vec<_> =
            retained_credit_facility_bind_trusts.into_iter().collect();
        if retained_credit_facility_bind_trusts.is_empty() {
            return Err(FactorError::InvalidField(
                "claim_credit_facility_bind_trust",
            ));
        }
        retained_credit_facility_bind_trusts.sort_unstable_by(|left, right| {
            left.configuration_digest()
                .cmp(right.configuration_digest())
        });
        if retained_credit_facility_bind_trusts
            .windows(2)
            .any(|window| window[0].configuration_digest() == window[1].configuration_digest())
        {
            return Err(FactorError::InvalidField(
                "claim_credit_facility_bind_trust_coordinate",
            ));
        }
        let configuration_digest = domain_digest(
            CLAIM_TRUST_CONFIGURATION_DOMAIN,
            &ClaimTrustConfigurationPreimageV1 {
                receipt_ids: enrolled.iter().copied().collect(),
                retained_iou_issuers: issuers
                    .values()
                    .map(|issuer| ClaimIssuerTrustPreimageV1 {
                        issuer_id: issuer.issuer_id().to_owned(),
                        issuer_key_epoch: issuer.issuer_key_epoch(),
                        issuer_key: issuer.issuer_key(),
                    })
                    .collect(),
                retained_credit_facility_bind_trusts: retained_credit_facility_bind_trusts
                    .iter()
                    .map(|trust| trust.configuration_digest().to_owned())
                    .collect(),
            },
        )?;
        Ok(Self {
            receipt_ids: enrolled,
            receipt_trust,
            retained_iou_issuers: issuers,
            retained_credit_facility_bind_trusts,
            configuration_digest,
        })
    }

    #[must_use]
    pub const fn receipt_trust(&self) -> &ReceivableIouReceiptTrust {
        &self.receipt_trust
    }

    #[must_use]
    pub const fn receipt_ids(&self) -> &BTreeSet<KeyId> {
        &self.receipt_ids
    }

    #[must_use]
    pub const fn retained_iou_issuers(&self) -> &BTreeMap<KeyId, ReceivableIouIssuerTrust> {
        &self.retained_iou_issuers
    }

    #[must_use]
    pub fn retained_credit_facility_bind_trusts(&self) -> &[CreditFacilityBindTrustV1] {
        &self.retained_credit_facility_bind_trusts
    }

    #[must_use]
    pub fn configuration_digest(&self) -> &str {
        &self.configuration_digest
    }

    fn credit_facility_bind_trust(
        &self,
        signed_iou: &SignedReceivableIou,
        trusted_at_unix_ms: u64,
    ) -> Result<&CreditFacilityBindTrustV1, FactorError> {
        let canonical_bind = signed_iou
            .credit_facility_bind()
            .canonical_bytes()
            .map_err(|error| FactorError::Canonicalization(error.to_string()))?;
        let mut matching = self
            .retained_credit_facility_bind_trusts
            .iter()
            .filter(|trust| {
                verify_credit_facility_bind(
                    &canonical_bind,
                    &CreditFacilityBindVerificationContextV1 {
                        trust,
                        trusted_at_unix_ms,
                    },
                )
                .is_ok()
            });
        let selected = matching.next().ok_or(FactorError::AuthorityVerification)?;
        if matching.next().is_some() {
            return Err(FactorError::AuthorityVerification);
        }
        Ok(selected)
    }
}

pub struct ReceivableClaimVerificationV1<'a> {
    pub atom: &'a ObligationAtomV1,
    pub disposition: &'a ObligationDispositionRecordV1,
    pub settlement_lifecycle: &'a ObligationSettlementLifecycleV1,
    pub trusted_now_unix_ms: u64,
    pub trust: &'a ReceivableClaimTrustV1,
}

#[derive(Debug, Clone)]
pub struct VerifiedReceivableClaimEvidenceV1 {
    claim: ReceivableClaimV1,
    receipt: ChioReceipt,
    iou: VerifiedReceivableIou,
    claim_digest: String,
    receipt_digest: String,
    trust_configuration_digest: String,
    claim_canonical_bytes: Vec<u8>,
    receipt_canonical_bytes: Vec<u8>,
}

impl VerifiedReceivableClaimEvidenceV1 {
    #[must_use]
    pub const fn claim(&self) -> &ReceivableClaimV1 {
        &self.claim
    }

    #[must_use]
    pub const fn receipt(&self) -> &ChioReceipt {
        &self.receipt
    }

    #[must_use]
    pub const fn iou(&self) -> &VerifiedReceivableIou {
        &self.iou
    }

    #[must_use]
    pub fn claim_digest(&self) -> &str {
        &self.claim_digest
    }

    #[must_use]
    pub fn receipt_digest(&self) -> &str {
        &self.receipt_digest
    }

    #[must_use]
    pub const fn iou_ref(&self) -> SignedBodyRef {
        self.iou.body_ref()
    }

    #[must_use]
    pub fn trust_configuration_digest(&self) -> &str {
        &self.trust_configuration_digest
    }

    #[must_use]
    pub fn claim_canonical_bytes(&self) -> &[u8] {
        &self.claim_canonical_bytes
    }

    #[must_use]
    pub fn receipt_canonical_bytes(&self) -> &[u8] {
        &self.receipt_canonical_bytes
    }

    #[must_use]
    pub fn iou_canonical_bytes(&self) -> &[u8] {
        self.iou.canonical_bytes()
    }
}

/// Claim acceptance requires independently authenticated, current obligation state.
pub fn verify_receivable_claim<S: CreditAdmissionStore>(
    canonical_claim: &[u8],
    canonical_receipt: &[u8],
    canonical_iou: &[u8],
    credit_admission_store: &CreditAdmissionStoreAdapter<S>,
    context: &ReceivableClaimVerificationV1<'_>,
) -> Result<Infallible, FactorError> {
    verify_receivable_claim_evidence(
        canonical_claim,
        canonical_receipt,
        canonical_iou,
        credit_admission_store,
        context,
    )?;
    Err(FactorError::AuthenticatedStateUnavailable)
}

/// Checks source evidence and consistency with the supplied observations only.
/// This evidence does not establish that the obligation is still available.
pub fn verify_receivable_claim_evidence<S: CreditAdmissionStore>(
    canonical_claim: &[u8],
    canonical_receipt: &[u8],
    canonical_iou: &[u8],
    credit_admission_store: &CreditAdmissionStoreAdapter<S>,
    context: &ReceivableClaimVerificationV1<'_>,
) -> Result<VerifiedReceivableClaimEvidenceV1, FactorError> {
    validate_positive("claim_trusted_now_unix_ms", context.trusted_now_unix_ms)?;
    context
        .atom
        .validate()
        .map_err(|_| FactorError::BindingMismatch)?;
    context
        .disposition
        .validate_against(context.atom)
        .map_err(|_| FactorError::BindingMismatch)?;
    context
        .settlement_lifecycle
        .validate_against(context.atom)
        .map_err(|_| FactorError::BindingMismatch)?;
    let payee_binding_digest = derive_obligation_payee_binding_digest(
        context.atom.original_creditor_id(),
        context.atom.original_settlement_destination_ref(),
    )
    .map_err(|_| FactorError::BindingMismatch)?;
    if !matches!(
        context.disposition.disposition(),
        ObligationDispositionV1::PerCall
    ) || !matches!(
        context.settlement_lifecycle.state(),
        ObligationSettlementStateV1::Pending
    ) || context.atom.payee_binding_digest() != payee_binding_digest
    {
        return Err(FactorError::BindingMismatch);
    }
    if context.trusted_now_unix_ms >= context.atom.due_at_unix_ms() {
        return Err(FactorError::NotCurrent);
    }

    let claim: ReceivableClaimV1 = parse_canonical(canonical_claim, "receivable claim")?;
    claim.validate_against_atom(context.atom)?;
    let receipt: ChioReceipt = parse_canonical(canonical_receipt, "claim receipt")?;
    let signed_iou =
        SignedReceivableIou::from_canonical_bytes(canonical_iou).map_err(map_iou_error)?;
    if !context.trust.receipt_ids.contains(&receipt.signer) {
        return Err(FactorError::AuthorityVerification);
    }
    let issuer = context
        .trust
        .retained_iou_issuers
        .get(signed_iou.signer())
        .ok_or(FactorError::AuthorityVerification)?;
    let credit_facility_bind_trust = context
        .trust
        .credit_facility_bind_trust(&signed_iou, context.atom.created_at_unix_ms())?;
    let iou = verify_receivable_iou(
        canonical_iou,
        credit_admission_store,
        &ReceivableIouVerificationContext {
            atom: context.atom,
            disposition: context.disposition,
            settlement_lifecycle: context.settlement_lifecycle,
            receipt: &receipt,
            receipt_trust: context.trust.receipt_trust(),
            credit_facility_bind_trust,
            issuer_trust: issuer,
            trusted_now_unix_ms: context.trusted_now_unix_ms,
        },
    )
    .map_err(map_iou_error)?;
    let receipt_digest = receipt_body_ref(&receipt)
        .map_err(|_| FactorError::BindingMismatch)?
        .to_hex();
    let claim_digest = claim.digest()?;
    let receipt_timestamp_unix_ms = receipt
        .timestamp
        .checked_mul(1_000)
        .ok_or(FactorError::ArithmeticOverflow)?;
    validate_claim_causality(
        receipt_timestamp_unix_ms,
        context.atom.created_at_unix_ms(),
        iou.body().issued_at_unix_ms(),
        claim.built_at_unix_ms(),
    )?;
    if claim.receipt_id() != receipt.id
        || claim.receipt_digest() != receipt_digest
        || claim.iou_id() != iou.body().iou_id()
        || claim.iou_ref() != iou.body_ref()
        || claim.seller_id() != context.atom.original_creditor_id()
        || claim.payee_binding_digest() != payee_binding_digest
        || claim.face_value() != context.atom.amount()
        || claim.due_at_unix_ms() != context.atom.due_at_unix_ms()
        || claim.built_at_unix_ms() > context.trusted_now_unix_ms
        || claim.built_at_unix_ms() >= context.atom.due_at_unix_ms()
    {
        return Err(FactorError::BindingMismatch);
    }
    Ok(VerifiedReceivableClaimEvidenceV1 {
        claim,
        receipt,
        iou,
        claim_digest,
        receipt_digest,
        trust_configuration_digest: context.trust.configuration_digest().to_owned(),
        claim_canonical_bytes: canonical_claim.to_vec(),
        receipt_canonical_bytes: canonical_receipt.to_vec(),
    })
}

fn validate_claim_causality(
    receipt_timestamp_unix_ms: u64,
    atom_created_at_unix_ms: u64,
    iou_issued_at_unix_ms: u64,
    claim_built_at_unix_ms: u64,
) -> Result<(), FactorError> {
    if receipt_timestamp_unix_ms > atom_created_at_unix_ms
        || atom_created_at_unix_ms > iou_issued_at_unix_ms
        || iou_issued_at_unix_ms > claim_built_at_unix_ms
    {
        Err(FactorError::BindingMismatch)
    } else {
        Ok(())
    }
}

fn map_iou_error(error: ReceivableIouError) -> FactorError {
    match error {
        ReceivableIouError::Input(source) => FactorError::Input(source),
        ReceivableIouError::ReceiptVerification
        | ReceivableIouError::ReceiptSignerUntrusted
        | ReceivableIouError::CreditAuthorityVerification
        | ReceivableIouError::CreditAdmissionVerification
        | ReceivableIouError::IssuerVerification => FactorError::AuthorityVerification,
        ReceivableIouError::BindingMismatch(_) | ReceivableIouError::NotEligible(_) => {
            FactorError::BindingMismatch
        }
        ReceivableIouError::InvalidField("issuer_key_role") => FactorError::AuthorityVerification,
        ReceivableIouError::InvalidField(_)
        | ReceivableIouError::Canonicalization(_)
        | ReceivableIouError::Signing(_) => FactorError::Canonicalization(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_causality_rejects_each_reversed_edge() {
        assert_eq!(
            validate_claim_causality(2, 1, 2, 3),
            Err(FactorError::BindingMismatch)
        );
        assert_eq!(
            validate_claim_causality(1, 2, 1, 3),
            Err(FactorError::BindingMismatch)
        );
        assert_eq!(
            validate_claim_causality(1, 2, 3, 2),
            Err(FactorError::BindingMismatch)
        );
        assert_eq!(validate_claim_causality(1, 1, 1, 1), Ok(()));
    }
}
