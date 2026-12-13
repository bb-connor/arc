//! Pin the public release vectors and independently check their signed inputs,
//! static ABI words and the one authorized action in each case.

#[path = "../examples/write_vectors.rs"]
mod writer;

use std::fs;
use std::path::Path;

use alloy_primitives::{keccak256, Address, FixedBytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use chio_core_types::canonical::canonical_json_bytes;
use chio_lms::{LmotsIdentifier, LmotsPublicKey, LmsError, SIGNATURE_LEN};
use chio_web3_bindings::{IChioBondVault, IChioEscrow};
use chio_web3_release::encoding::{address, amount, bytes32, hex0x, identifier};
use chio_web3_release::{
    BondReleaseKeyOfferBody, EscrowReleaseKeyOfferBody, BOND_ID_TYPE, BOND_SETTLEMENT_TYPE,
    ESCROW_ID_TYPE, ESCROW_RELEASE_TYPE,
};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use writer::{BondAction, EscrowAction, VectorCase, VectorFile};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type EscrowVectors = VectorFile<EscrowReleaseKeyOfferBody, EscrowAction>;
type BondVectors = VectorFile<BondReleaseKeyOfferBody, BondAction>;
const ESCROW_FILE: &str = "escrow_release_v1.json";
const BOND_FILE: &str = "bond_settlement_v1.json";
const CHAIN_ID: u64 = 31_337;

fn committed(name: &str) -> TestResult<Vec<u8>> {
    Ok(fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(name),
    )?)
}

#[test]
fn committed_vector_files_are_the_generator_output() -> TestResult {
    let directory = tempfile::tempdir()?;
    writer::write_vectors(directory.path())?;
    for name in [ESCROW_FILE, BOND_FILE] {
        let bytes = committed(name)?;
        assert!(
            fs::read(directory.path().join(name))? == bytes,
            "stale vector file {name}"
        );
    }
    Ok(())
}

#[test]
fn type_strings_hash_to_the_constants_in_the_vector_file() -> TestResult {
    let escrow: EscrowVectors = serde_json::from_slice(&committed(ESCROW_FILE)?)?;
    let bond: BondVectors = serde_json::from_slice(&committed(BOND_FILE)?)?;
    assert_eq!(escrow.schema, "chio.web3-escrow-release-vectors.v1");
    assert_eq!(bond.schema, "chio.web3-bond-settlement-vectors.v1");
    // Pin the Solidity literals separately from the generator's constants.
    for (actual, contract, stored) in [
        (ESCROW_ID_TYPE,
         "ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor,address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
         escrow.id_type_hash),
        (ESCROW_RELEASE_TYPE,
         "ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)",
         escrow.action_type_hash),
        (BOND_ID_TYPE,
         "ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal,address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt,uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
         bond.id_type_hash),
        (BOND_SETTLEMENT_TYPE,
         "ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash,uint256 slashAmount,bytes32 distributionHash)",
         bond.action_type_hash),
    ] {
        assert_eq!(actual, contract);
        assert_eq!(bytes32(&stored)?, keccak256(contract.as_bytes()));
    }
    Ok(())
}

fn wrapper_digest<B: Serialize, A>(case: &VectorCase<B, A>, schema: &str) -> TestResult<B256> {
    let canonical = canonical_json_bytes(&case.body)?;
    assert_eq!(case.canonical_body, hex0x(&canonical));
    let mut wrapper = b"chio.signing-wrapper.v2\0".to_vec();
    wrapper.extend_from_slice(&Sha512::digest(schema.as_bytes()));
    wrapper.extend_from_slice(&Sha512::digest(&canonical));
    assert_eq!(wrapper.len(), 152);
    assert_eq!(case.wrapper, hex0x(&wrapper));
    let digest: [u8; 32] = Sha256::digest(&wrapper).into();
    assert_eq!(case.offer_digest, hex0x(&digest));
    Ok(B256::from(digest))
}

fn check_terms<B, A>(file: &VectorFile<B, A>, contract: Address, terms: &[u8]) -> TestResult<B256> {
    let [case] = &file.cases;
    assert_eq!(case.terms_abi, hex0x(terms));
    let mut preimage =
        (bytes32(&file.id_type_hash)?, U256::from(CHAIN_ID), contract).abi_encode_params();
    preimage.extend_from_slice(terms);
    let id = keccak256(preimage);
    assert_eq!(case.id, hex0x(id.as_slice()));
    Ok(id)
}

fn required_bytes(value: Option<&str>) -> TestResult<Vec<u8>> {
    let encoded = value.ok_or("missing signature or calldata")?;
    let bytes = hex::decode(encoded.strip_prefix("0x").ok_or("missing hex prefix")?)?;
    assert_eq!(encoded, hex0x(&bytes));
    Ok(bytes)
}

fn check_actions(key: &LmotsPublicKey, signature: &[u8], actions: [(&str, B256); 3]) -> TestResult {
    assert_eq!(signature.len(), SIGNATURE_LEN);
    for (index, (stored, digest)) in actions.into_iter().enumerate() {
        assert_eq!(bytes32(stored)?, digest);
        let result = chio_lms::verify(key, digest.as_slice(), signature);
        if index == 0 {
            result?;
        } else {
            assert!(matches!(result, Err(LmsError::InvalidSignature)));
        }
    }
    Ok(())
}

#[test]
fn escrow_vector_binds_the_terms_and_only_the_first_release() -> TestResult {
    let file: EscrowVectors = serde_json::from_slice(&committed(ESCROW_FILE)?)?;
    let [case] = &file.cases;
    let body = &case.body;
    assert_eq!(body.schema, "chio.web3-escrow-release-key-offer.v1");
    assert_eq!(body.chain_id, "eip155:31337");
    let contract = address(&body.escrow_contract)?;
    let i = identifier(&body.release_key_identifier)?;
    let k = bytes32(&body.release_key)?;
    let terms = (
        bytes32(&body.capability_id)?,
        address(&body.depositor)?,
        address(&body.beneficiary)?,
        address(&body.token)?,
        amount(&body.max_amount)?,
        U256::from(body.deadline),
        B256::from(*body.operator_key_id.as_bytes()),
        FixedBytes::<16>::from(i),
        k,
        wrapper_digest(case, &body.schema)?,
    )
        .abi_encode_params();
    assert_eq!(terms.len(), 10 * 32);
    let id = check_terms(&file, contract, &terms)?;
    let [first, second, third] = &case.actions;
    assert_ne!(first.receipt_hash, second.receipt_hash);
    assert_eq!(first.amount, second.amount);
    assert_eq!(first.receipt_hash, third.receipt_hash);
    assert_ne!(first.amount, third.amount);
    assert_eq!(third.amount, body.max_amount);
    for other in [second, third] {
        assert!(other.signature.is_none() && other.calldata.is_none());
    }
    let signature = required_bytes(first.signature.as_deref())?;
    let calldata = required_bytes(first.calldata.as_deref())?;
    let call = IChioEscrow::releaseCall::abi_decode(&calldata)?;
    assert_eq!(call.abi_encode(), calldata);
    assert_eq!(call.escrowId, id);
    assert_eq!(call.receiptHash, bytes32(&first.receipt_hash)?);
    assert_eq!(call.amount, amount(&first.amount)?);
    assert_eq!(call.signature.as_ref(), signature.as_slice());

    let digest = |action: &EscrowAction| -> TestResult<B256> {
        Ok(keccak256(
            (
                bytes32(&file.action_type_hash)?,
                U256::from(CHAIN_ID),
                contract,
                id,
                bytes32(&action.receipt_hash)?,
                amount(&action.amount)?,
            )
                .abi_encode_params(),
        ))
    };
    let key = LmotsPublicKey::new(LmotsIdentifier::from_bytes(i), 0, k.0);
    check_actions(
        &key,
        &signature,
        [
            (&first.digest, digest(first)?),
            (&second.digest, digest(second)?),
            (&third.digest, digest(third)?),
        ],
    )
}

fn distribution(action: &BondAction) -> TestResult<(Vec<Address>, Vec<U256>)> {
    let beneficiaries = action
        .beneficiaries
        .iter()
        .map(|s| address(s))
        .collect::<Result<Vec<_>, _>>()?;
    let shares = action
        .shares
        .iter()
        .map(|s| amount(s))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(beneficiaries.len(), shares.len());
    assert!(!beneficiaries.contains(&Address::ZERO));
    assert!(!shares.contains(&U256::ZERO));
    let total = shares
        .iter()
        .try_fold(U256::ZERO, |sum, share| sum.checked_add(*share))
        .ok_or("share total overflow")?;
    assert_eq!(total, amount(&action.slash_amount)?);
    Ok((beneficiaries, shares))
}

#[test]
fn bond_vector_commits_to_ordered_shares_and_only_the_first_settlement() -> TestResult {
    let file: BondVectors = serde_json::from_slice(&committed(BOND_FILE)?)?;
    let [case] = &file.cases;
    let body = &case.body;
    assert_eq!(body.schema, "chio.web3-bond-release-key-offer.v1");
    assert_eq!(body.chain_id, "eip155:31337");
    let contract = address(&body.vault_contract)?;
    let i = identifier(&body.release_key_identifier)?;
    let k = bytes32(&body.release_key)?;
    let terms = (
        bytes32(&body.bond_id)?,
        bytes32(&body.facility_id)?,
        address(&body.principal)?,
        address(&body.token)?,
        amount(&body.collateral_amount)?,
        amount(&body.reserve_requirement_amount)?,
        U256::from(body.expires_at),
        body.reserve_requirement_ratio_bps,
        B256::from(*body.operator_key_id.as_bytes()),
        FixedBytes::<16>::from(i),
        k,
        wrapper_digest(case, &body.schema)?,
    )
        .abi_encode_params();
    assert_eq!(terms.len(), 12 * 32);
    let id = check_terms(&file, contract, &terms)?;
    let [first, reordered, empty] = &case.actions;
    for other in [reordered, empty] {
        assert!(other.signature.is_none() && other.calldata.is_none());
    }
    let (payees, shares) = distribution(first)?;
    let [a, b, c] = payees.as_slice() else {
        return Err("expected three shares".into());
    };
    assert_eq!(a, c);
    assert_ne!(a, b);
    assert_eq!(first.evidence_hash, reordered.evidence_hash);
    assert_eq!(first.evidence_hash, empty.evidence_hash);
    assert_eq!(first.slash_amount, reordered.slash_amount);
    assert_ne!(first.digest, reordered.digest);
    let (mut reordered_payees, mut reordered_shares) = distribution(reordered)?;
    assert_eq!(reordered_payees.len(), 3);
    reordered_payees.swap(0, 1);
    reordered_shares.swap(0, 1);
    assert_eq!(reordered_payees, payees);
    assert_eq!(reordered_shares, shares);
    assert!(empty.beneficiaries.is_empty() && empty.shares.is_empty());
    assert_eq!(empty.slash_amount, "0");

    let signature = required_bytes(first.signature.as_deref())?;
    let calldata = required_bytes(first.calldata.as_deref())?;
    let call = IChioBondVault::settleBondCall::abi_decode(&calldata)?;
    assert_eq!(call.abi_encode(), calldata);
    assert_eq!(call.vaultId, id);
    assert_eq!(call.evidenceHash, bytes32(&first.evidence_hash)?);
    assert_eq!(call.slashAmount, amount(&first.slash_amount)?);
    assert_eq!(call.beneficiaries, payees);
    assert_eq!(call.shares, shares);
    assert_eq!(call.signature.as_ref(), signature.as_slice());

    let digest = |action: &BondAction| -> TestResult<B256> {
        let (recipients, amounts) = distribution(action)?;
        let distribution_hash = keccak256((recipients, amounts).abi_encode_params());
        Ok(keccak256(
            (
                bytes32(&file.action_type_hash)?,
                U256::from(CHAIN_ID),
                contract,
                id,
                bytes32(&action.evidence_hash)?,
                amount(&action.slash_amount)?,
                distribution_hash,
            )
                .abi_encode_params(),
        ))
    };
    let key = LmotsPublicKey::new(LmotsIdentifier::from_bytes(i), 0, k.0);
    check_actions(
        &key,
        &signature,
        [
            (&first.digest, digest(first)?),
            (&reordered.digest, digest(reordered)?),
            (&empty.digest, digest(empty)?),
        ],
    )
}
