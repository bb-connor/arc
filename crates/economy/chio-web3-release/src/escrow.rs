//! Subject-signed offers and single-use authorizations for ChioEscrow.

use alloy_primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use chio_core_types::crypto::{KeyId, RoleKeyResolver, RoleSigner, Signature};
use chio_lms::{LmotsIdentifier, LmotsPublicKey, OneTimeSigner, ReleaseKeyContext, ReleasePurpose};
use chio_web3_bindings::IChioEscrow;
use serde::Serialize;

use crate::encoding::{address, amount, bytes32, chain_id, hex0x, identifier};
use crate::offer::{check_schema, operator_key, sign_body, verify_body};
use crate::{ReleaseError, ESCROW_RELEASE_KEY_OFFER_SCHEMA};

/// ChioEscrow's exact type string for the terms digest.
pub const ESCROW_ID_TYPE: &str = "ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor,address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)";
/// ChioEscrow's exact type string for the release digest.
pub const ESCROW_RELEASE_TYPE: &str = "ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)";

/// The operator commits to the complete request and the issued one-time key.
/// The offer digest is computed over the signed wrapper and lives in the terms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EscrowReleaseKeyOfferBody {
    pub schema: String,
    pub chain_id: String,
    pub escrow_contract: String,
    pub capability_id: String,
    pub depositor: String,
    pub beneficiary: String,
    pub token: String,
    pub max_amount: String,
    pub deadline: u64,
    pub operator_key_id: KeyId,
    pub release_key_identifier: String,
    pub release_key: String,
    pub derivation_nonce: String,
    pub issued_at: u64,
}

crate::strict_object!(EscrowReleaseKeyOfferBody {
    schema: String,
    chain_id: String,
    escrow_contract: String,
    capability_id: String,
    depositor: String,
    beneficiary: String,
    token: String,
    max_amount: String,
    deadline: u64,
    operator_key_id: KeyId,
    release_key_identifier: String,
    release_key: String,
    derivation_nonce: String,
    issued_at: u64
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignedEscrowReleaseKeyOffer {
    pub body: EscrowReleaseKeyOfferBody,
    pub signer: KeyId,
    pub signature: Signature,
}

crate::strict_object!(SignedEscrowReleaseKeyOffer {
    body: EscrowReleaseKeyOfferBody,
    signer: KeyId,
    signature: Signature
});

#[derive(Clone, Debug)]
pub struct EscrowOfferRequest {
    pub chain_id: u64,
    pub escrow_contract: Address,
    pub capability_id: B256,
    pub depositor: Address,
    pub beneficiary: Address,
    pub token: Address,
    pub max_amount: U256,
    pub deadline: u64,
}

impl EscrowOfferRequest {
    fn validate(&self, issued_at: u64) -> Result<(), ReleaseError> {
        for (field, value) in [
            ("escrow_contract", self.escrow_contract),
            ("depositor", self.depositor),
            ("beneficiary", self.beneficiary),
            ("token", self.token),
        ] {
            if value == Address::ZERO {
                return Err(ReleaseError::InvalidField(field));
            }
        }
        if self.capability_id == B256::ZERO {
            return Err(ReleaseError::InvalidField("capability_id"));
        }
        if self.max_amount == U256::ZERO {
            return Err(ReleaseError::InvalidField("max_amount"));
        }
        if self.deadline <= issued_at {
            return Err(ReleaseError::InvalidField("deadline"));
        }
        Ok(())
    }

    fn key_context(&self, nonce: [u8; 32]) -> ReleaseKeyContext {
        ReleaseKeyContext {
            purpose: ReleasePurpose::Escrow,
            chain_id: U256::from(self.chain_id).to_be_bytes::<32>(),
            contract: self.escrow_contract.into_array(),
            subject: self.capability_id.0,
            party: self.depositor.into_array(),
            nonce,
        }
    }
}

fn validate_release_key(key: &LmotsPublicKey) -> Result<(), ReleaseError> {
    if key.identifier().as_bytes() == &[0; 16] {
        return Err(ReleaseError::InvalidField("release_key_identifier"));
    }
    if key.q() != 0 || key.k() == &[0; 32] {
        return Err(ReleaseError::InvalidField("release_key"));
    }
    Ok(())
}

/// Issue a release key in the caller's store before publishing its signed offer.
/// The caller supplies a fresh random nonce for every new offer.
pub fn issue_escrow_offer(
    operator: &RoleSigner,
    one_time: &OneTimeSigner<'_>,
    request: &EscrowOfferRequest,
    derivation_nonce: [u8; 32],
    issued_at: u64,
) -> Result<SignedEscrowReleaseKeyOffer, ReleaseError> {
    request.validate(issued_at)?;
    let key = operator_key(operator, ESCROW_RELEASE_KEY_OFFER_SCHEMA)?;
    let signer = key.id();
    if signer == KeyId::from_bytes([0; 32]) {
        return Err(ReleaseError::InvalidField("operator_key_id"));
    }

    let release_key = one_time.issue(&request.key_context(derivation_nonce))?;
    validate_release_key(&release_key)?;
    let body = EscrowReleaseKeyOfferBody {
        schema: ESCROW_RELEASE_KEY_OFFER_SCHEMA.to_owned(),
        chain_id: format!("eip155:{}", request.chain_id),
        escrow_contract: hex0x(request.escrow_contract.as_slice()),
        capability_id: hex0x(request.capability_id.as_slice()),
        depositor: hex0x(request.depositor.as_slice()),
        beneficiary: hex0x(request.beneficiary.as_slice()),
        token: hex0x(request.token.as_slice()),
        max_amount: request.max_amount.to_string(),
        deadline: request.deadline,
        operator_key_id: signer,
        release_key_identifier: hex::encode(release_key.identifier().as_bytes()),
        release_key: hex0x(release_key.k()),
        derivation_nonce: hex0x(&derivation_nonce),
        issued_at,
    };
    let signature = sign_body(operator, &key, ESCROW_RELEASE_KEY_OFFER_SCHEMA, &body)?;
    Ok(SignedEscrowReleaseKeyOffer {
        body,
        signer,
        signature,
    })
}

/// Parsed and authenticated terms returned by the offer verifier.
#[derive(Debug)]
pub struct VerifiedEscrowOffer {
    request: EscrowOfferRequest,
    operator_key_id: KeyId,
    release_key: LmotsPublicKey,
    derivation_nonce: [u8; 32],
    offer_digest: [u8; 32],
}

/// Authenticate this operator's offer under an independently selected Subject pin.
pub fn verify_escrow_offer(
    resolver: &dyn RoleKeyResolver,
    expected_operator: &KeyId,
    offer: &SignedEscrowReleaseKeyOffer,
) -> Result<VerifiedEscrowOffer, ReleaseError> {
    let body = &offer.body;
    check_schema(&body.schema, ESCROW_RELEASE_KEY_OFFER_SCHEMA)?;
    let request = EscrowOfferRequest {
        chain_id: chain_id(&body.chain_id)?,
        escrow_contract: address(&body.escrow_contract)?,
        capability_id: bytes32(&body.capability_id)?,
        depositor: address(&body.depositor)?,
        beneficiary: address(&body.beneficiary)?,
        token: address(&body.token)?,
        max_amount: amount(&body.max_amount)?,
        deadline: body.deadline,
    };
    let release_key = LmotsPublicKey::new(
        LmotsIdentifier::from_bytes(identifier(&body.release_key_identifier)?),
        0,
        bytes32(&body.release_key)?.0,
    );
    let derivation_nonce = bytes32(&body.derivation_nonce)?.0;
    let offer_digest = verify_body(
        resolver,
        expected_operator,
        &offer.signer,
        &body.operator_key_id,
        ESCROW_RELEASE_KEY_OFFER_SCHEMA,
        body,
        &offer.signature,
    )?;
    request.validate(body.issued_at)?;
    validate_release_key(&release_key)?;
    if body.operator_key_id == KeyId::from_bytes([0; 32]) {
        return Err(ReleaseError::InvalidField("operator_key_id"));
    }
    if offer_digest == [0; 32] {
        return Err(ReleaseError::InvalidField("release_key_offer_digest"));
    }
    Ok(VerifiedEscrowOffer {
        request,
        operator_key_id: *expected_operator,
        release_key,
        derivation_nonce,
        offer_digest,
    })
}

impl VerifiedEscrowOffer {
    /// The ten static terms committed by the C3 escrow contract.
    #[must_use]
    pub fn terms(&self) -> IChioEscrow::EscrowTerms {
        IChioEscrow::EscrowTerms {
            capabilityId: self.request.capability_id,
            depositor: self.request.depositor,
            beneficiary: self.request.beneficiary,
            token: self.request.token,
            maxAmount: self.request.max_amount,
            deadline: U256::from(self.request.deadline),
            operatorKeyId: B256::from(*self.operator_key_id.as_bytes()),
            releaseKeyIdentifier: FixedBytes::<16>::from(*self.release_key.identifier().as_bytes()),
            releaseKey: B256::from(*self.release_key.k()),
            releaseKeyOfferDigest: B256::from(self.offer_digest),
        }
    }

    #[must_use]
    pub const fn offer_digest(&self) -> [u8; 32] {
        self.offer_digest
    }

    #[must_use]
    pub fn escrow_id(&self) -> B256 {
        // The all-static terms tuple is encoded inline in declared field order.
        keccak256(
            (
                keccak256(ESCROW_ID_TYPE.as_bytes()),
                U256::from(self.request.chain_id),
                self.request.escrow_contract,
                self.terms(),
            )
                .abi_encode_params(),
        )
    }

    #[must_use]
    pub fn release_digest(&self, receipt_hash: B256, amount: U256) -> B256 {
        keccak256(
            (
                keccak256(ESCROW_RELEASE_TYPE.as_bytes()),
                U256::from(self.request.chain_id),
                self.request.escrow_contract,
                self.escrow_id(),
                receipt_hash,
                amount,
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

    /// Compare the complete terms and exact funding read from this chain and
    /// escrow contract before the beneficiary performs.
    pub fn ensure_matches_chain(
        &self,
        on_chain: &IChioEscrow::EscrowTerms,
        deposited: U256,
    ) -> Result<(), ReleaseError> {
        if deposited != self.request.max_amount
            || on_chain.abi_encode() != self.terms().abi_encode()
        {
            return Err(ReleaseError::ChainMismatch);
        }
        Ok(())
    }

    fn validate_release(&self, receipt_hash: B256, amount: U256) -> Result<(), ReleaseError> {
        if receipt_hash == B256::ZERO {
            return Err(ReleaseError::InvalidField("receipt_hash"));
        }
        if amount == U256::ZERO || amount > self.request.max_amount {
            return Err(ReleaseError::InvalidField("amount"));
        }
        Ok(())
    }
}

/// The exact release message, LM-OTS signature and permissionless calldata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowReleaseAuthorization {
    pub escrow_id: B256,
    pub receipt_hash: B256,
    pub amount: U256,
    pub message_digest: B256,
    pub signature: Vec<u8>,
    pub calldata: Vec<u8>,
}

fn release_calldata(
    escrow_id: B256,
    receipt_hash: B256,
    amount: U256,
    signature: &[u8],
) -> Vec<u8> {
    IChioEscrow::releaseCall {
        escrowId: escrow_id,
        receiptHash: receipt_hash,
        amount,
        signature: Bytes::copy_from_slice(signature),
    }
    .abi_encode()
}

/// Authorize exactly one message with the previously issued key. An identical
/// retry can return the signature recorded by the same store.
pub fn authorize_escrow_release(
    one_time: &OneTimeSigner<'_>,
    offer: &VerifiedEscrowOffer,
    receipt_hash: B256,
    amount: U256,
) -> Result<EscrowReleaseAuthorization, ReleaseError> {
    let context = offer.key_context();
    if one_time.public_key(&context)? != offer.release_key() {
        return Err(ReleaseError::ReleaseKeyMismatch);
    }
    offer.validate_release(receipt_hash, amount)?;

    let escrow_id = offer.escrow_id();
    let message_digest = offer.release_digest(receipt_hash, amount);
    let signature = one_time.sign(&context, message_digest.as_slice())?;
    // On a retry the bytes can come from durable storage. Check them against
    // the offer before releasing them to the caller on either path.
    chio_lms::verify(
        &offer.release_key(),
        message_digest.as_slice(),
        signature.as_bytes(),
    )
    .map_err(|_| ReleaseError::InvalidAuthorization)?;
    let calldata = release_calldata(escrow_id, receipt_hash, amount, signature.as_bytes());
    Ok(EscrowReleaseAuthorization {
        escrow_id,
        receipt_hash,
        amount,
        message_digest,
        signature: signature.as_bytes().to_vec(),
        calldata,
    })
}

/// Check the signed digest and compare the full canonical call, including its
/// selector, dynamic bytes encoding and padding, before accepting a release.
pub fn verify_escrow_release_authorization(
    offer: &VerifiedEscrowOffer,
    authorization: &EscrowReleaseAuthorization,
) -> Result<(), ReleaseError> {
    let receipt_hash = authorization.receipt_hash;
    let amount = authorization.amount;
    offer
        .validate_release(receipt_hash, amount)
        .map_err(|_| ReleaseError::InvalidAuthorization)?;
    let escrow_id = offer.escrow_id();
    if authorization.escrow_id != escrow_id
        || authorization.signature.len() != chio_lms::SIGNATURE_LEN
    {
        return Err(ReleaseError::InvalidAuthorization);
    }

    let digest = offer.release_digest(receipt_hash, amount);
    if authorization.message_digest != digest
        || authorization.calldata
            != release_calldata(escrow_id, receipt_hash, amount, &authorization.signature)
    {
        return Err(ReleaseError::InvalidAuthorization);
    }
    chio_lms::verify(
        &offer.release_key(),
        digest.as_slice(),
        &authorization.signature,
    )
    .map_err(|_| ReleaseError::InvalidAuthorization)
}
