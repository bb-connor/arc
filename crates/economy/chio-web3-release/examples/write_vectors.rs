//! Write public, deterministic C4 fixtures into the supplied directory.
//! All key material here is fixed test input. Only the offer body is exported.
//! The randomized operator signature is verified in memory and discarded.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolValue;
use chio_core_types::canonical::CanonicalBytes;
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner, SigningWrapper,
};
use chio_lms::{MasterSecret, MemoryStateStore, OneTimeSigner};
use chio_web3_release::encoding::hex0x;
use chio_web3_release::{
    authorize_bond_settlement, authorize_escrow_release, issue_bond_offer, issue_escrow_offer,
    verify_bond_offer, verify_bond_settlement_authorization, verify_escrow_offer,
    verify_escrow_release_authorization, BondOfferRequest, BondReleaseKeyOfferBody,
    EscrowOfferRequest, EscrowReleaseKeyOfferBody, BOND_ID_TYPE, BOND_RELEASE_KEY_OFFER_SCHEMA,
    BOND_SETTLEMENT_TYPE, ESCROW_ID_TYPE, ESCROW_RELEASE_KEY_OFFER_SCHEMA, ESCROW_RELEASE_TYPE,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type VectorResult<T> = Result<T, Box<dyn Error>>;
const CHAIN_ID: u64 = 31_337;
const ISSUED_AT: u64 = 1_750_000_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorFile<B, A> {
    pub schema: String,
    pub id_type_hash: String,
    pub action_type_hash: String,
    pub cases: [VectorCase<B, A>; 1],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorCase<B, A> {
    pub body: B,
    pub canonical_body: String,
    pub wrapper: String,
    pub offer_digest: String,
    pub terms_abi: String,
    pub id: String,
    pub actions: [A; 3],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowAction {
    pub receipt_hash: String,
    pub amount: String,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calldata: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondAction {
    pub evidence_hash: String,
    pub slash_amount: String,
    pub beneficiaries: Vec<String>,
    pub shares: Vec<String>,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calldata: Option<String>,
}

fn vector_case<B: Serialize, A>(
    body: B,
    schema: &str,
    offer_digest: [u8; 32],
    terms_abi: &[u8],
    id: B256,
    actions: [A; 3],
) -> VectorResult<VectorCase<B, A>> {
    let canonical = CanonicalBytes::from_serializable(&body)?;
    let wrapper = SigningWrapper::new(schema, &canonical)?;
    let digest: [u8; 32] = Sha256::digest(wrapper.as_bytes()).into();
    if offer_digest != digest {
        return Err("offer digest differs from the hash of its signing wrapper".into());
    }
    Ok(VectorCase {
        body,
        canonical_body: hex0x(canonical.as_bytes()),
        wrapper: hex0x(wrapper.as_bytes()),
        offer_digest: hex0x(&offer_digest),
        terms_abi: hex0x(terms_abi),
        id: hex0x(id.as_slice()),
        actions,
    })
}

fn type_hash(ty: &str) -> String {
    hex0x(keccak256(ty.as_bytes()).as_slice())
}

fn escrow_vectors(
    operator: &RoleSigner,
    pin: &KeyId,
    keys: &DisjointRoleKeys,
    signer: &OneTimeSigner<'_>,
) -> VectorResult<VectorFile<EscrowReleaseKeyOfferBody, EscrowAction>> {
    let request = EscrowOfferRequest {
        chain_id: CHAIN_ID,
        escrow_contract: Address::from([0xec; 20]),
        capability_id: B256::from([0x11; 32]),
        depositor: Address::from([0x31; 20]),
        beneficiary: Address::from([0x32; 20]),
        token: Address::from([0x33; 20]),
        max_amount: U256::from(u128::MAX),
        deadline: ISSUED_AT + 86_400,
    };
    let signed = issue_escrow_offer(operator, signer, &request, [0x51; 32], ISSUED_AT)?;
    let offer = verify_escrow_offer(keys, pin, &signed)?;
    let receipt = B256::from([0x61; 32]);
    let amount = U256::from(700_u64);
    let authorization = authorize_escrow_release(signer, &offer, receipt, amount)?;
    verify_escrow_release_authorization(&offer, &authorization)?;

    let mut actions = [
        (receipt, amount),
        (B256::from([0x62; 32]), amount),
        (receipt, request.max_amount),
    ]
    .map(|(hash, value)| EscrowAction {
        receipt_hash: hex0x(hash.as_slice()),
        amount: value.to_string(),
        digest: hex0x(offer.release_digest(hash, value).as_slice()),
        signature: None,
        calldata: None,
    });
    let [first, _, _] = &mut actions;
    first.signature = Some(hex0x(&authorization.signature));
    first.calldata = Some(hex0x(&authorization.calldata));

    Ok(VectorFile {
        schema: "chio.web3-escrow-release-vectors.v1".to_owned(),
        id_type_hash: type_hash(ESCROW_ID_TYPE),
        action_type_hash: type_hash(ESCROW_RELEASE_TYPE),
        cases: [vector_case(
            signed.body,
            ESCROW_RELEASE_KEY_OFFER_SCHEMA,
            offer.offer_digest(),
            &offer.terms().abi_encode(),
            offer.escrow_id(),
            actions,
        )?],
    })
}

fn bond_vectors(
    operator: &RoleSigner,
    pin: &KeyId,
    keys: &DisjointRoleKeys,
    signer: &OneTimeSigner<'_>,
) -> VectorResult<VectorFile<BondReleaseKeyOfferBody, BondAction>> {
    let request = BondOfferRequest {
        chain_id: CHAIN_ID,
        vault_contract: Address::from([0xbc; 20]),
        bond_id: B256::from([0x21; 32]),
        facility_id: B256::from([0x22; 32]),
        principal: Address::from([0x41; 20]),
        token: Address::from([0x42; 20]),
        collateral_amount: U256::from(10_000_u64),
        reserve_requirement_amount: U256::from(2_000_u64),
        expires_at: ISSUED_AT + 172_800,
        reserve_requirement_ratio_bps: 2_000,
    };
    let signed = issue_bond_offer(operator, signer, &request, [0x52; 32], ISSUED_AT)?;
    let offer = verify_bond_offer(keys, pin, &signed)?;
    let evidence = B256::from([0xe2; 32]);
    let slash = U256::from(490_u64);
    let a = Address::from([0xa1; 20]);
    let b = Address::from([0xb2; 20]);
    let beneficiaries = [a, b, a];
    let shares = [120_u64, 260, 110].map(U256::from);
    let authorization =
        authorize_bond_settlement(signer, &offer, evidence, slash, &beneficiaries, &shares)?;
    verify_bond_settlement_authorization(&offer, &authorization)?;

    let action = |total: U256, recipients: &[Address], amounts: &[U256]| BondAction {
        evidence_hash: hex0x(evidence.as_slice()),
        slash_amount: total.to_string(),
        beneficiaries: recipients.iter().map(|key| hex0x(key.as_slice())).collect(),
        shares: amounts.iter().map(ToString::to_string).collect(),
        digest: hex0x(
            offer
                .settlement_digest(evidence, total, recipients, amounts)
                .as_slice(),
        ),
        signature: None,
        calldata: None,
    };
    let mut first = action(slash, &beneficiaries, &shares);
    first.signature = Some(hex0x(&authorization.signature));
    first.calldata = Some(hex0x(&authorization.calldata));

    // Move beneficiary/share pairs together so only the order changes.
    let [x, y, z] = shares;
    let reordered = action(slash, &[b, a, a], &[y, x, z]);
    let empty = action(U256::ZERO, &[], &[]);
    Ok(VectorFile {
        schema: "chio.web3-bond-settlement-vectors.v1".to_owned(),
        id_type_hash: type_hash(BOND_ID_TYPE),
        action_type_hash: type_hash(BOND_SETTLEMENT_TYPE),
        cases: [vector_case(
            signed.body,
            BOND_RELEASE_KEY_OFFER_SCHEMA,
            offer.offer_digest(),
            &offer.terms().abi_encode(),
            offer.vault_id(),
            [first, reordered, empty],
        )?],
    })
}

fn document(value: &impl Serialize) -> VectorResult<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Write only the public fixtures. The seed and one-time master are test
/// constants, independent of all configured operator or settlement keys.
pub fn write_vectors(directory: &Path) -> VectorResult<()> {
    let identity = Arc::new(Keypair::from_seed(&[0x71; 32]));
    let public = identity.public_key();
    let pin = public.id();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, public)])?;
    let operator = RoleSigner::new(AuthorityRole::Subject, identity);
    let master = MasterSecret::from_bytes([0x72; 32])?;
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store)?;

    let escrow = document(&escrow_vectors(&operator, &pin, &keys, &signer)?)?;
    let bond = document(&bond_vectors(&operator, &pin, &keys, &signer)?)?;
    fs::create_dir_all(directory)?;
    fs::write(directory.join("escrow_release_v1.json"), escrow)?;
    fs::write(directory.join("bond_settlement_v1.json"), bond)?;
    Ok(())
}

#[cfg(not(test))]
fn main() -> VectorResult<()> {
    let mut args = std::env::args_os().skip(1);
    let directory = args.next().ok_or("expected a vector output directory")?;
    if args.next().is_some() {
        return Err("expected one vector output directory".into());
    }
    write_vectors(Path::new(&directory))
}
