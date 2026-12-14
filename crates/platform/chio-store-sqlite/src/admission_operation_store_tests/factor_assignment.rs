//! Factor assignment authority configuration. Commit and result recording
//! stay refused until chio-credit can authenticate current obligation state.
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_credit::factor::{
    AssignmentAgreementTrustV1, AssignmentBindAuthorizationTrustV1, FactorError,
    ReceivableClaimTrustV1,
};
use chio_credit::obligation::{CreditFacilityBindTrustInputV1, CreditFacilityBindTrustV1};
use chio_credit::{ReceivableIouIssuerTrust, ReceivableIouReceiptTrust};

use super::*;

const CLAIM_KERNEL_SEED: u8 = 111;
const CLAIM_ALTERNATE_KERNEL_SEED: u8 = 113;
const CLAIM_IOU_ISSUER_SEED: u8 = 112;
const CLAIM_IOU_ISSUER_ID: &str = "factor-credit-issuer";
const CLAIM_IOU_ISSUER_EPOCH: u64 = 7;
const CLAIM_CREDIT_AUTHORITY_ID: &str = "factor-credit-facility-authority";
const CLAIM_CREDIT_AUTHORITY_EPOCH: u64 = 3;
const CLAIM_CREDIT_AUTHORITY_SEED: u8 = 114;
const CLAIM_CREDIT_DEBTOR_ID: &str = "did:chio:factor-debtor";
const CLAIM_CREDIT_DEBTOR_EPOCH: u64 = 5;
const CLAIM_CREDIT_DEBTOR_SEED: u8 = 115;

#[derive(Clone, Copy)]
struct AuthoritySpec {
    bind_id: &'static str,
    bind_epoch: u64,
    bind_seed: u8,
    seller_id: &'static str,
    seller_epoch: u64,
    seller_seed: u8,
    buyer_id: &'static str,
    buyer_epoch: u64,
    buyer_seed: u8,
    result_id: &'static str,
    result_epoch: u64,
    result_seed: u8,
}

const AUTHORITY_A: AuthoritySpec = AuthoritySpec {
    bind_id: "factor-bind-authority-a",
    bind_epoch: 5,
    bind_seed: 41,
    seller_id: "did:chio:factor-seller-a",
    seller_epoch: 11,
    seller_seed: 42,
    buyer_id: "did:chio:factor-buyer-a",
    buyer_epoch: 12,
    buyer_seed: 43,
    result_id: "factor-decision-authority",
    result_epoch: 3,
    result_seed: 44,
};

const AUTHORITY_B: AuthoritySpec = AuthoritySpec {
    bind_id: "factor-bind-authority-b",
    bind_epoch: 6,
    bind_seed: 45,
    seller_id: "did:chio:factor-seller-b",
    seller_epoch: 13,
    seller_seed: 46,
    buyer_id: "did:chio:factor-buyer-b",
    buyer_epoch: 14,
    buyer_seed: 47,
    result_id: "factor-decision-authority",
    result_epoch: 3,
    result_seed: 44,
};

fn key(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

impl AuthoritySpec {
    fn verification_authority(
        self,
    ) -> Result<FactorAssignmentVerificationAuthorityV1, FactorError> {
        self.verification_authority_with_claim_trust(claim_trust(false)?)
    }

    fn verification_authority_with_claim_trust(
        self,
        claim_trust: ReceivableClaimTrustV1,
    ) -> Result<FactorAssignmentVerificationAuthorityV1, FactorError> {
        FactorAssignmentVerificationAuthorityV1::new(
            AssignmentBindAuthorizationTrustV1::new(
                self.bind_id.to_owned(),
                key(self.bind_seed).public_key(),
                self.bind_epoch,
                60_000,
            )?,
            AssignmentAgreementTrustV1::new(
                self.seller_id.to_owned(),
                key(self.seller_seed).public_key(),
                self.seller_epoch,
                self.buyer_id.to_owned(),
                key(self.buyer_seed).public_key(),
                self.buyer_epoch,
            )?,
            claim_trust,
            self.result_id.to_owned(),
            self.result_epoch,
            key(self.result_seed).public_key(),
        )
    }

    fn signing_authority(
        self,
        role: AuthorityRole,
    ) -> Result<FactorAssignmentSigningAuthorityV1, FactorError> {
        FactorAssignmentSigningAuthorityV1::new(
            self.result_id.to_owned(),
            self.result_epoch,
            Arc::new(RoleSigner::new(role, Arc::new(key(self.result_seed)))),
        )
    }
}

fn claim_credit_facility_bind_trust(
    authority: AuthoritySpec,
) -> Result<CreditFacilityBindTrustV1, FactorError> {
    CreditFacilityBindTrustV1::new(CreditFacilityBindTrustInputV1 {
        authority_id: CLAIM_CREDIT_AUTHORITY_ID.to_owned(),
        authority_key: key(CLAIM_CREDIT_AUTHORITY_SEED).public_key(),
        authority_key_epoch: CLAIM_CREDIT_AUTHORITY_EPOCH,
        debtor_id: CLAIM_CREDIT_DEBTOR_ID.to_owned(),
        debtor_key: key(CLAIM_CREDIT_DEBTOR_SEED).public_key(),
        debtor_key_epoch: CLAIM_CREDIT_DEBTOR_EPOCH,
        creditor_id: authority.seller_id.to_owned(),
        creditor_key: key(authority.seller_seed).public_key(),
        creditor_key_epoch: authority.seller_epoch,
        max_lifetime_ms: 60_000,
    })
    .map_err(|error| FactorError::Canonicalization(error.to_string()))
}

fn claim_trust(alternate: bool) -> Result<ReceivableClaimTrustV1, FactorError> {
    let mut receipts = vec![key(CLAIM_KERNEL_SEED).public_key()];
    if alternate {
        receipts.push(key(CLAIM_ALTERNATE_KERNEL_SEED).public_key());
    }
    let ids: Vec<_> = receipts.iter().map(|key| key.id()).collect();
    let keys = DisjointRoleKeys::from_pins(
        receipts
            .into_iter()
            .map(|key| (AuthorityRole::Receipt, key)),
    )
    .map_err(|error| FactorError::Canonicalization(error.to_string()))?;
    ReceivableClaimTrustV1::new(
        ReceivableIouReceiptTrust::new(Arc::new(keys)),
        ids,
        [ReceivableIouIssuerTrust::new(
            CLAIM_IOU_ISSUER_ID.to_owned(),
            CLAIM_IOU_ISSUER_EPOCH,
            key(CLAIM_IOU_ISSUER_SEED).public_key(),
        )
        .map_err(|error| FactorError::Canonicalization(error.to_string()))?],
        [
            claim_credit_facility_bind_trust(AUTHORITY_A)?,
            claim_credit_facility_bind_trust(AUTHORITY_B)?,
        ],
    )
}

fn registry(
    active: &[AuthoritySpec],
    retained: &[AuthoritySpec],
) -> Result<FactorAssignmentAuthorityRegistryV1, FactorError> {
    FactorAssignmentAuthorityRegistryV1::new(
        active
            .iter()
            .copied()
            .map(AuthoritySpec::verification_authority)
            .collect::<Result<Vec<_>, _>>()?,
        retained
            .iter()
            .copied()
            .map(AuthoritySpec::verification_authority)
            .collect::<Result<Vec<_>, _>>()?,
    )
}

#[test]
fn result_signer_must_hold_the_receipt_role() -> AnchoredTestResult {
    AUTHORITY_A.signing_authority(AuthorityRole::Receipt)?;
    for role in [AuthorityRole::Subject, AuthorityRole::Capability] {
        match AUTHORITY_A.signing_authority(role) {
            Err(FactorError::InvalidField("result_signer_role")) => {}
            Err(error) => return Err(format!("unexpected refusal for {role}: {error}").into()),
            Ok(_) => return Err(format!("{role} signer was accepted for results").into()),
        }
    }
    Ok(())
}

#[test]
fn result_authority_cannot_be_an_agreement_party() -> AnchoredTestResult {
    for party_seed in [AUTHORITY_A.seller_seed, AUTHORITY_A.buyer_seed] {
        let colliding = AuthoritySpec {
            result_seed: party_seed,
            ..AUTHORITY_A
        };
        match colliding.verification_authority() {
            Err(FactorError::InvalidField("result_authority_key")) => {}
            Err(error) => return Err(format!("unexpected refusal: {error}").into()),
            Ok(_) => return Err("agreement party key was accepted as result authority".into()),
        }
    }
    Ok(())
}

#[test]
fn registry_rejects_conflicting_keys_for_one_authority_epoch() -> AnchoredTestResult {
    let conflicting = AuthoritySpec {
        result_seed: 99,
        ..AUTHORITY_B
    };
    let error = match registry(&[AUTHORITY_A, conflicting], &[]) {
        Ok(_) => return Err("conflicting authority key was accepted".into()),
        Err(error) => error,
    };
    assert_eq!(error, FactorError::InvalidField("authority_key"));
    Ok(())
}

#[test]
fn registry_rejects_two_active_configurations_with_shared_coordinates() -> AnchoredTestResult {
    let original = AUTHORITY_A.verification_authority()?;
    let alternate = AUTHORITY_A.verification_authority_with_claim_trust(claim_trust(true)?)?;
    let error = match FactorAssignmentAuthorityRegistryV1::new(
        [original, alternate],
        std::iter::empty::<FactorAssignmentVerificationAuthorityV1>(),
    ) {
        Ok(_) => return Err("duplicate active authority coordinate was accepted".into()),
        Err(error) => error,
    };
    assert_eq!(error, FactorError::InvalidField("authority_coordinate"));
    Ok(())
}
