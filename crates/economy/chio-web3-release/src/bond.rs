//! A signed bond offer fixes the operator, the vault terms and the one-time
//! settlement key. Only a verified offer can produce settlement calldata.

use alloy_primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use chio_core_types::crypto::{KeyId, RoleKeyResolver, RoleSigner, Signature};
use chio_lms::{LmotsIdentifier, LmotsPublicKey, OneTimeSigner, ReleaseKeyContext, ReleasePurpose};
use chio_web3_bindings::IChioBondVault;
use serde::Serialize;

use crate::{encoding, offer, ReleaseError, BOND_RELEASE_KEY_OFFER_SCHEMA};

/// Type string hashed by ChioBondVault.deriveVaultId.
pub const BOND_ID_TYPE: &str = "ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal,address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt,uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)";

/// Type string hashed by ChioBondVault.settlementDigest.
pub const BOND_SETTLEMENT_TYPE: &str = "ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash,uint256 slashAmount,bytes32 distributionHash)";

const MAX_BENEFICIARIES: usize = 16;

/// The exact statement signed by the operator under the Subject role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BondReleaseKeyOfferBody {
    pub schema: String,
    pub chain_id: String,
    pub vault_contract: String,
    pub bond_id: String,
    pub facility_id: String,
    pub principal: String,
    pub token: String,
    pub collateral_amount: String,
    pub reserve_requirement_amount: String,
    pub expires_at: u64,
    pub reserve_requirement_ratio_bps: u16,
    pub operator_key_id: KeyId,
    pub release_key_identifier: String,
    pub release_key: String,
    pub derivation_nonce: String,
    pub issued_at: u64,
}

crate::strict_object!(BondReleaseKeyOfferBody {
    schema: String,
    chain_id: String,
    vault_contract: String,
    bond_id: String,
    facility_id: String,
    principal: String,
    token: String,
    collateral_amount: String,
    reserve_requirement_amount: String,
    expires_at: u64,
    reserve_requirement_ratio_bps: u16,
    operator_key_id: KeyId,
    release_key_identifier: String,
    release_key: String,
    derivation_nonce: String,
    issued_at: u64
});

/// A wire offer carries an operator identifier. The verifier supplies its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignedBondReleaseKeyOffer {
    pub body: BondReleaseKeyOfferBody,
    pub signer: KeyId,
    pub signature: Signature,
}

crate::strict_object!(SignedBondReleaseKeyOffer {
    body: BondReleaseKeyOfferBody,
    signer: KeyId,
    signature: Signature
});

/// Requested collateral and reserve amounts are in token units.
#[derive(Clone, Debug)]
pub struct BondOfferRequest {
    pub chain_id: u64,
    pub vault_contract: Address,
    pub bond_id: B256,
    pub facility_id: B256,
    pub principal: Address,
    pub token: Address,
    pub collateral_amount: U256,
    pub reserve_requirement_amount: U256,
    pub expires_at: u64,
    pub reserve_requirement_ratio_bps: u16,
}

impl BondOfferRequest {
    fn parse(body: &BondReleaseKeyOfferBody) -> Result<Self, ReleaseError> {
        Ok(Self {
            chain_id: encoding::chain_id(&body.chain_id)?,
            vault_contract: encoding::address(&body.vault_contract)?,
            bond_id: encoding::bytes32(&body.bond_id)?,
            facility_id: encoding::bytes32(&body.facility_id)?,
            principal: encoding::address(&body.principal)?,
            token: encoding::address(&body.token)?,
            collateral_amount: encoding::amount(&body.collateral_amount)?,
            reserve_requirement_amount: encoding::amount(&body.reserve_requirement_amount)?,
            expires_at: body.expires_at,
            reserve_requirement_ratio_bps: body.reserve_requirement_ratio_bps,
        })
    }

    fn validate(&self, issued_at: u64) -> Result<(), ReleaseError> {
        for (field, value) in [
            ("vault_contract", self.vault_contract),
            ("principal", self.principal),
            ("token", self.token),
        ] {
            if value == Address::ZERO {
                return Err(ReleaseError::InvalidField(field));
            }
        }
        if self.bond_id == B256::ZERO {
            return Err(ReleaseError::InvalidField("bond_id"));
        }
        if self.facility_id == B256::ZERO {
            return Err(ReleaseError::InvalidField("facility_id"));
        }
        if self.collateral_amount == U256::ZERO {
            return Err(ReleaseError::InvalidField("collateral_amount"));
        }
        if self.expires_at <= issued_at {
            return Err(ReleaseError::InvalidField("expires_at"));
        }
        // The vault commits to the reserve metadata and allows zero values.
        Ok(())
    }

    fn key_context(&self, nonce: [u8; 32]) -> ReleaseKeyContext {
        ReleaseKeyContext {
            purpose: ReleasePurpose::Bond,
            chain_id: U256::from(self.chain_id).to_be_bytes::<32>(),
            contract: self.vault_contract.into_array(),
            subject: self.bond_id.0,
            party: self.principal.into_array(),
            nonce,
        }
    }
}

fn check_key(key: &LmotsPublicKey) -> Result<(), ReleaseError> {
    if key.identifier().as_bytes() == &[0; 16] {
        return Err(ReleaseError::InvalidField("release_key_identifier"));
    }
    if key.q() != 0 || key.k() == &[0; 32] {
        return Err(ReleaseError::InvalidField("release_key"));
    }
    Ok(())
}

/// Validate the request and operator before recording the new release key.
/// The caller supplies a fresh nonce and the issuance time.
pub fn issue_bond_offer(
    operator: &RoleSigner,
    one_time: &OneTimeSigner<'_>,
    request: &BondOfferRequest,
    derivation_nonce: [u8; 32],
    issued_at: u64,
) -> Result<SignedBondReleaseKeyOffer, ReleaseError> {
    request.validate(issued_at)?;
    let chain_id = format!("eip155:{}", request.chain_id);
    encoding::chain_id(&chain_id)?;
    let key = offer::operator_key(operator, BOND_RELEASE_KEY_OFFER_SCHEMA)?;
    let signer = key.id();
    if signer.as_bytes() == &[0; 32] {
        return Err(ReleaseError::InvalidField("operator_key_id"));
    }
    let release_key = one_time.issue(&request.key_context(derivation_nonce))?;
    check_key(&release_key)?;
    let body = BondReleaseKeyOfferBody {
        schema: BOND_RELEASE_KEY_OFFER_SCHEMA.into(),
        chain_id,
        vault_contract: encoding::hex0x(request.vault_contract.as_slice()),
        bond_id: encoding::hex0x(request.bond_id.as_slice()),
        facility_id: encoding::hex0x(request.facility_id.as_slice()),
        principal: encoding::hex0x(request.principal.as_slice()),
        token: encoding::hex0x(request.token.as_slice()),
        collateral_amount: request.collateral_amount.to_string(),
        reserve_requirement_amount: request.reserve_requirement_amount.to_string(),
        expires_at: request.expires_at,
        reserve_requirement_ratio_bps: request.reserve_requirement_ratio_bps,
        operator_key_id: signer,
        release_key_identifier: hex::encode(release_key.identifier().as_bytes()),
        release_key: encoding::hex0x(release_key.k()),
        derivation_nonce: encoding::hex0x(&derivation_nonce),
        issued_at,
    };
    let signature = offer::sign_body(operator, &key, BOND_RELEASE_KEY_OFFER_SCHEMA, &body)?;
    Ok(SignedBondReleaseKeyOffer {
        body,
        signer,
        signature,
    })
}

/// Authenticated, parsed terms. Check the vault address, chain and current
/// status independently when inspecting a funded bond.
#[derive(Debug)]
pub struct VerifiedBondOffer {
    request: BondOfferRequest,
    operator_key_id: KeyId,
    release_key: LmotsPublicKey,
    derivation_nonce: [u8; 32],
    offer_digest: [u8; 32],
}

/// Resolve and verify the exact Subject selected by the caller. Only the
/// authenticated signing wrapper determines the offer commitment in the vault.
pub fn verify_bond_offer(
    resolver: &dyn RoleKeyResolver,
    expected_operator: &KeyId,
    signed: &SignedBondReleaseKeyOffer,
) -> Result<VerifiedBondOffer, ReleaseError> {
    let body = &signed.body;
    offer::check_schema(&body.schema, BOND_RELEASE_KEY_OFFER_SCHEMA)?;
    let request = BondOfferRequest::parse(body)?;
    let identifier = encoding::identifier(&body.release_key_identifier)?;
    let k = encoding::bytes32(&body.release_key)?;
    let derivation_nonce = encoding::bytes32(&body.derivation_nonce)?.0;
    let release_key = LmotsPublicKey::new(LmotsIdentifier::from_bytes(identifier), 0, k.0);
    let offer_digest = offer::verify_body(
        resolver,
        expected_operator,
        &signed.signer,
        &body.operator_key_id,
        BOND_RELEASE_KEY_OFFER_SCHEMA,
        body,
        &signed.signature,
    )?;
    request.validate(body.issued_at)?;
    check_key(&release_key)?;
    if body.operator_key_id.as_bytes() == &[0; 32] {
        return Err(ReleaseError::InvalidField("operator_key_id"));
    }
    if offer_digest == [0; 32] {
        return Err(ReleaseError::InvalidField("release_key_offer_digest"));
    }
    Ok(VerifiedBondOffer {
        request,
        operator_key_id: body.operator_key_id,
        release_key,
        derivation_nonce,
        offer_digest,
    })
}

impl VerifiedBondOffer {
    /// The exact tuple to pass to lockBond.
    #[must_use]
    pub fn terms(&self) -> IChioBondVault::BondTerms {
        IChioBondVault::BondTerms {
            bondId: self.request.bond_id,
            facilityId: self.request.facility_id,
            principal: self.request.principal,
            token: self.request.token,
            collateralAmount: self.request.collateral_amount,
            reserveRequirementAmount: self.request.reserve_requirement_amount,
            expiresAt: U256::from(self.request.expires_at),
            reserveRequirementRatioBps: self.request.reserve_requirement_ratio_bps,
            operatorKeyId: B256::from(*self.operator_key_id.as_bytes()),
            releaseKeyIdentifier: FixedBytes::<16>::from(*self.release_key.identifier().as_bytes()),
            releaseKey: B256::from(*self.release_key.k()),
            releaseKeyOfferDigest: B256::from(self.offer_digest),
        }
    }

    /// SHA-256 of the operator's 152-byte signing wrapper.
    #[must_use]
    pub const fn offer_digest(&self) -> [u8; 32] {
        self.offer_digest
    }

    /// Bind the exact offer and terms to this deployment and chain.
    #[must_use]
    pub fn vault_id(&self) -> B256 {
        keccak256(
            (
                keccak256(BOND_ID_TYPE.as_bytes()),
                U256::from(self.request.chain_id),
                self.request.vault_contract,
                self.terms(),
            )
                .abi_encode_params(),
        )
    }

    /// Mirror the Solidity digest view. Both arrays are encoded together in
    /// their original order, including repeated beneficiaries.
    #[must_use]
    pub fn settlement_digest(
        &self,
        evidence_hash: B256,
        slash_amount: U256,
        beneficiaries: &[Address],
        shares: &[U256],
    ) -> B256 {
        let distribution_hash = keccak256((beneficiaries, shares).abi_encode_params());
        keccak256(
            (
                keccak256(BOND_SETTLEMENT_TYPE.as_bytes()),
                U256::from(self.request.chain_id),
                self.request.vault_contract,
                self.vault_id(),
                evidence_hash,
                slash_amount,
                distribution_hash,
            )
                .abi_encode_params(),
        )
    }

    #[must_use]
    pub const fn release_key(&self) -> LmotsPublicKey {
        self.release_key
    }

    #[must_use]
    pub fn key_context(&self) -> ReleaseKeyContext {
        self.request.key_context(self.derivation_nonce)
    }

    /// Compare all twelve ABI fields and the collateral actually received.
    pub fn ensure_matches_chain(
        &self,
        on_chain: &IChioBondVault::BondTerms,
        locked_amount: U256,
    ) -> Result<(), ReleaseError> {
        if locked_amount != self.request.collateral_amount
            || on_chain.abi_encode() != self.terms().abi_encode()
        {
            return Err(ReleaseError::ChainMismatch);
        }
        Ok(())
    }
}

/// An authorization binds the original distribution order, signature and
/// canonical contract call. Verify all three before using supplied calldata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondSettlementAuthorization {
    pub vault_id: B256,
    pub evidence_hash: B256,
    pub slash_amount: U256,
    pub beneficiaries: Vec<Address>,
    pub shares: Vec<U256>,
    pub message_digest: B256,
    pub signature: Vec<u8>,
    pub calldata: Vec<u8>,
}

fn validate_settlement(
    offer: &VerifiedBondOffer,
    evidence_hash: B256,
    slash_amount: U256,
    beneficiaries: &[Address],
    shares: &[U256],
) -> Result<(), ReleaseError> {
    if evidence_hash == B256::ZERO {
        return Err(ReleaseError::InvalidField("evidence_hash"));
    }
    if slash_amount > offer.request.collateral_amount
        || beneficiaries.len() != shares.len()
        || shares.len() > MAX_BENEFICIARIES
    {
        return Err(ReleaseError::InvalidDistribution);
    }

    // Subtract each positive share exactly as the vault does. This rejects
    // overflow and permits a zero slash only with two empty arrays.
    let mut remaining = slash_amount;
    for (beneficiary, share) in beneficiaries.iter().zip(shares) {
        if *beneficiary == Address::ZERO || *share == U256::ZERO {
            return Err(ReleaseError::InvalidDistribution);
        }
        remaining = remaining
            .checked_sub(*share)
            .ok_or(ReleaseError::InvalidDistribution)?;
    }
    if remaining != U256::ZERO {
        return Err(ReleaseError::InvalidDistribution);
    }
    Ok(())
}

fn settlement_calldata(
    vault_id: B256,
    evidence_hash: B256,
    slash_amount: U256,
    beneficiaries: &[Address],
    shares: &[U256],
    signature: &[u8],
) -> Vec<u8> {
    IChioBondVault::settleBondCall {
        vaultId: vault_id,
        evidenceHash: evidence_hash,
        slashAmount: slash_amount,
        beneficiaries: beneficiaries.to_vec(),
        shares: shares.to_vec(),
        signature: Bytes::copy_from_slice(signature),
    }
    .abi_encode()
}

/// Sign a settlement only after validating the complete distribution and
/// checking the key already issued by this store for the verified offer.
pub fn authorize_bond_settlement(
    one_time: &OneTimeSigner<'_>,
    offer: &VerifiedBondOffer,
    evidence_hash: B256,
    slash_amount: U256,
    beneficiaries: &[Address],
    shares: &[U256],
) -> Result<BondSettlementAuthorization, ReleaseError> {
    let context = offer.key_context();
    if one_time.public_key(&context)? != offer.release_key() {
        return Err(ReleaseError::ReleaseKeyMismatch);
    }
    validate_settlement(offer, evidence_hash, slash_amount, beneficiaries, shares)?;
    let vault_id = offer.vault_id();
    let message_digest =
        offer.settlement_digest(evidence_hash, slash_amount, beneficiaries, shares);
    let signature = one_time.sign(&context, message_digest.as_slice())?;
    // Retries may return a stored signature. Check those bytes too.
    chio_lms::verify(
        &offer.release_key(),
        message_digest.as_slice(),
        signature.as_bytes(),
    )
    .map_err(|_| ReleaseError::InvalidAuthorization)?;
    let calldata = settlement_calldata(
        vault_id,
        evidence_hash,
        slash_amount,
        beneficiaries,
        shares,
        signature.as_bytes(),
    );
    Ok(BondSettlementAuthorization {
        vault_id,
        evidence_hash,
        slash_amount,
        beneficiaries: beneficiaries.to_vec(),
        shares: shares.to_vec(),
        message_digest,
        signature: signature.as_bytes().to_vec(),
        calldata,
    })
}

/// Recompute the signed digest and the entire ABI call, including its selector.
/// An equivalent decoding with different offsets or extra bytes is rejected.
pub fn verify_bond_settlement_authorization(
    offer: &VerifiedBondOffer,
    auth: &BondSettlementAuthorization,
) -> Result<(), ReleaseError> {
    if auth.vault_id != offer.vault_id() || auth.signature.len() != chio_lms::SIGNATURE_LEN {
        return Err(ReleaseError::InvalidAuthorization);
    }
    validate_settlement(
        offer,
        auth.evidence_hash,
        auth.slash_amount,
        &auth.beneficiaries,
        &auth.shares,
    )
    .map_err(|_| ReleaseError::InvalidAuthorization)?;

    let digest = offer.settlement_digest(
        auth.evidence_hash,
        auth.slash_amount,
        &auth.beneficiaries,
        &auth.shares,
    );
    if auth.message_digest != digest
        || auth.calldata
            != settlement_calldata(
                auth.vault_id,
                auth.evidence_hash,
                auth.slash_amount,
                &auth.beneficiaries,
                &auth.shares,
                &auth.signature,
            )
    {
        return Err(ReleaseError::InvalidAuthorization);
    }
    chio_lms::verify(&offer.release_key(), digest.as_slice(), &auth.signature)
        .map_err(|_| ReleaseError::InvalidAuthorization)
}
