//! Operator release-key offers issued in a local one-time key store and
//! verified under the configured operator `KeyId`.

use super::*;
use chio_lms::{MasterSecret, MemoryStateStore, OneTimeSigner};
use chio_web3_release::{
    issue_bond_offer, issue_escrow_offer, verify_bond_offer, verify_escrow_offer,
    BondOfferRequest, EscrowOfferRequest, SignedBondReleaseKeyOffer, SignedEscrowReleaseKeyOffer,
};

pub(super) const OFFER_ISSUED_AT: u64 = 1_743_292_000;
const CHAIN_ID: u64 = 31_337;

/// One process's release-key store. Each test uses its own master.
pub(super) struct ReleaseKeys {
    master: MasterSecret,
    store: MemoryStateStore,
}

impl ReleaseKeys {
    pub(super) fn new(case: u8) -> Self {
        let master = MasterSecret::from_bytes([case; 32]).test_expect("release master");
        let store = MemoryStateStore::new(&master);
        Self { master, store }
    }

    pub(super) fn signer(&self) -> OneTimeSigner<'_> {
        OneTimeSigner::new(&self.master, &self.store).test_expect("one-time signer")
    }
}

pub(super) fn operator_signer() -> RoleSigner {
    role_signer(AuthorityRole::Subject, operator_keypair())
}

fn address(text: &str) -> Address {
    parse_address(text, "fixture address").test_expect("fixture address")
}

pub(super) fn escrow_offer_request(
    config: &SettlementChainConfig,
    request: &EscrowDispatchRequest,
) -> EscrowOfferRequest {
    let body = &request.capital_instruction.body;
    let amount = body.amount.as_ref().test_expect("instruction amount");
    EscrowOfferRequest {
        chain_id: CHAIN_ID,
        escrow_contract: address(&config.escrow_contract),
        capability_id: hash_string_id(&request.capability_id),
        depositor: address(&request.depositor_address),
        beneficiary: address(&request.beneficiary_address),
        token: address(&config.settlement_token_address),
        max_amount: U256::from(
            scale_chio_amount_to_token_minor_units(amount, config).test_expect("scaled amount"),
        ),
        deadline: body.execution_window.not_after,
    }
}

pub(super) fn sign_escrow_offer(
    keys: &ReleaseKeys,
    request: &EscrowOfferRequest,
    nonce: u8,
) -> SignedEscrowReleaseKeyOffer {
    issue_escrow_offer(
        &operator_signer(),
        &keys.signer(),
        request,
        [nonce; 32],
        OFFER_ISSUED_AT,
    )
    .test_expect("operator escrow offer")
}

pub(super) fn verify_escrow(signed: &SignedEscrowReleaseKeyOffer) -> VerifiedEscrowOffer {
    verify_escrow_offer(
        &issuer_keys(),
        &operator_keypair().public_key().id(),
        signed,
    )
    .test_expect("offer verifies under the configured operator")
}

pub(super) fn escrow_offer_for(
    keys: &ReleaseKeys,
    config: &SettlementChainConfig,
    request: &EscrowDispatchRequest,
) -> VerifiedEscrowOffer {
    verify_escrow(&sign_escrow_offer(
        keys,
        &escrow_offer_request(config, request),
        0x5e,
    ))
}

pub(super) fn bond_offer_request(
    config: &SettlementChainConfig,
    request: &BondLockRequest,
) -> BondOfferRequest {
    let bond = &request.bond.body;
    let terms = bond.report.terms.as_ref().test_expect("bond terms");
    let scale = |amount: &MonetaryAmount| {
        U256::from(
            scale_chio_amount_to_token_minor_units(amount, config).test_expect("scaled amount"),
        )
    };
    BondOfferRequest {
        chain_id: CHAIN_ID,
        vault_contract: address(&config.bond_vault_contract),
        bond_id: hash_string_id(&bond.bond_id),
        facility_id: hash_string_id(&terms.facility_id),
        principal: address(&request.principal_address),
        token: address(&config.settlement_token_address),
        collateral_amount: scale(&terms.collateral_amount),
        reserve_requirement_amount: scale(&terms.reserve_requirement_amount),
        expires_at: bond.expires_at,
        reserve_requirement_ratio_bps: terms.reserve_ratio_bps,
    }
}

pub(super) fn sign_bond_offer(
    keys: &ReleaseKeys,
    request: &BondOfferRequest,
) -> SignedBondReleaseKeyOffer {
    issue_bond_offer(
        &operator_signer(),
        &keys.signer(),
        request,
        [0xb0; 32],
        OFFER_ISSUED_AT,
    )
    .test_expect("operator bond offer")
}

pub(super) fn verify_bond(signed: &SignedBondReleaseKeyOffer) -> VerifiedBondOffer {
    verify_bond_offer(
        &issuer_keys(),
        &operator_keypair().public_key().id(),
        signed,
    )
    .test_expect("bond offer verifies under the configured operator")
}

pub(super) fn bond_offer_for(
    keys: &ReleaseKeys,
    config: &SettlementChainConfig,
    request: &BondLockRequest,
) -> VerifiedBondOffer {
    verify_bond(&sign_bond_offer(keys, &bond_offer_request(config, request)))
}
