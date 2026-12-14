//! Escrow release and bond settlement through c4 one-time authorizations.
//! Chio holds no chain account key: every call here leaves through the
//! configured RPC node or wallet.

use super::offers::{
    bond_offer_request, escrow_offer_request, sign_bond_offer, sign_escrow_offer, verify_escrow,
    OFFER_ISSUED_AT,
};
use super::*;
use chio_web3_release::{
    authorize_bond_settlement, authorize_escrow_release, verify_bond_offer, verify_escrow_offer,
    ReleaseError,
};

const DEPOSITOR: &str = "0x1000000000000000000000000000000000000001";
const BENEFICIARY: &str = "0x1000000000000000000000000000000000000002";
const PRINCIPAL: &str = "0x1000000000000000000000000000000000000005";
const SLASH_BENEFICIARY: &str = "0x1000000000000000000000000000000000000006";

fn escrow_request(config: &SettlementChainConfig) -> EscrowDispatchRequest {
    EscrowDispatchRequest {
        dispatch_id: "dispatch-release".to_string(),
        issued_at: 1_743_292_800,
        trust_profile_id: "chio.unit".to_string(),
        contract_package_id: "chio.contracts.unit".to_string(),
        capability_id: "cap-release".to_string(),
        depositor_address: DEPOSITOR.to_string(),
        beneficiary_address: BENEFICIARY.to_string(),
        capital_instruction: sample_capital_instruction(config, BENEFICIARY, "cei-release", 150),
        settlement_path: Web3SettlementPath::MerkleProof,
        oracle_evidence_required_for_fx: false,
        note: None,
    }
}

fn other_operator() -> Keypair {
    Keypair::from_seed(&[23; 32])
}

fn other_operator_keys() -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([(AuthorityRole::Subject, other_operator().public_key())])
        .test_expect("other operator enrollment")
}

fn released_dispatch(offer: &VerifiedEscrowOffer) -> Web3SettlementDispatchArtifact {
    let mut dispatch = sample_dispatch();
    dispatch.escrow_id = format_b256(offer.escrow_id());
    dispatch
}

fn escrow_state(
    offer: &VerifiedEscrowOffer,
    deposited: U256,
    settled: bool,
    refunded: bool,
) -> Value {
    rpc_result(json!(encode_hex(
        IChioEscrow::getEscrowCall::abi_encode_returns(&IChioEscrow::getEscrowReturn {
            terms: offer.terms(),
            deposited,
            released: U256::ZERO,
            settled,
            claimed: false,
            refunded,
        })
    )))
}

fn bond_request() -> BondLockRequest {
    BondLockRequest {
        principal_address: PRINCIPAL.to_string(),
        bond: sample_credit_bond("bond-release", "facility-release", 400, 250),
    }
}

fn bond_state(offer: &VerifiedBondOffer, settled: bool) -> Vec<Value> {
    let terms = offer.terms();
    vec![
        rpc_result(json!({
            "number": "0x65",
            "timestamp": format!("0x{:x}", 1_743_295_000_u64),
        })),
        rpc_result(json!(encode_hex(
            IChioBondVault::getBondCall::abi_encode_returns(&IChioBondVault::getBondReturn {
                lockedAmount: terms.collateralAmount,
                terms,
                slashedAmount: U256::ZERO,
                settled,
                withdrawn: false,
            })
        ))),
    ]
}

#[tokio::test]
async fn escrow_release_carries_the_verified_one_time_authorization() {
    let release_keys = ReleaseKeys::new(0x51);
    let base = sample_config();
    let offer = escrow_offer_for(&release_keys, &base, &escrow_request(&base));
    let receipt_hash = B256::from([0x77; 32]);
    let authorization = authorize_escrow_release(
        &release_keys.signer(),
        &offer,
        receipt_hash,
        U256::from(1_000_000_u64),
    )
    .test_expect("one-time release authorization");
    let server = MockJsonRpcServer::spawn(vec![escrow_state(
        &offer,
        offer.terms().maxAmount,
        false,
        false,
    )]);
    let config = sample_config_with_rpc_url(server.base_url());
    let dispatch = released_dispatch(&offer);

    let prepared = prepare_escrow_release(&config, &dispatch, &offer, &authorization)
        .await
        .test_expect("verified release prepares");
    let requests = server.requests();
    server.join();

    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(prepared.escrow_id, dispatch.escrow_id);
    assert_eq!(prepared.receipt_hash, format_b256(receipt_hash));
    assert_eq!(prepared.settlement_amount_minor_units, 1_000_000);
    assert_eq!(prepared.call.from_address, config.operator_address);
    assert_eq!(prepared.call.to_address, config.escrow_contract);
    assert_eq!(
        prepared.call.data,
        format!("0x{}", hex::encode(&authorization.calldata))
    );
    let call = IChioEscrow::releaseCall::abi_decode(
        &decode_hex_bytes(&prepared.call.data).test_expect("release call data"),
    )
    .test_expect("release call decodes");
    assert_eq!(call.escrowId, offer.escrow_id());
    assert_eq!(call.receiptHash, receipt_hash);
    assert_eq!(call.amount, U256::from(1_000_000_u64));
}

#[tokio::test]
async fn escrow_offer_from_wrong_operator_is_refused() {
    let release_keys = ReleaseKeys::new(0x52);
    let config = sample_config();
    let request = escrow_offer_request(&config, &escrow_request(&config));

    // An offer from the configured operator does not verify under another pin.
    let signed = sign_escrow_offer(&release_keys, &request, 0x01);
    assert!(matches!(
        verify_escrow_offer(&issuer_keys(), &other_operator().public_key().id(), &signed),
        Err(ReleaseError::OperatorKeyMismatch | ReleaseError::UnknownOperatorKey)
    ));

    // A valid offer from another operator is refused against this config
    // before the chain is read.
    let foreign = chio_web3_release::issue_escrow_offer(
        &role_signer(AuthorityRole::Subject, other_operator()),
        &release_keys.signer(),
        &request,
        [0x02; 32],
        OFFER_ISSUED_AT,
    )
    .test_expect("foreign operator offer");
    let foreign = verify_escrow_offer(
        &other_operator_keys(),
        &other_operator().public_key().id(),
        &foreign,
    )
    .test_expect("foreign offer verifies under its own pin");
    let authorization = authorize_escrow_release(
        &release_keys.signer(),
        &foreign,
        B256::from([0x77; 32]),
        U256::from(1_u64),
    )
    .test_expect("foreign release authorization");
    let error = prepare_escrow_release(
        &config,
        &released_dispatch(&foreign),
        &foreign,
        &authorization,
    )
    .await
    .test_expect_err("foreign operator release is refused");
    assert!(matches!(error, SettlementError::Verification(_)));
}

#[test]
fn tampered_escrow_offer_is_refused() {
    let release_keys = ReleaseKeys::new(0x53);
    let config = sample_config();
    let signed = sign_escrow_offer(
        &release_keys,
        &escrow_offer_request(&config, &escrow_request(&config)),
        0x03,
    );
    verify_escrow(&signed);
    let pin = operator_keypair().public_key().id();

    let mut amount = signed.clone();
    amount.body.max_amount = "1500001".to_string();
    assert!(verify_escrow_offer(&issuer_keys(), &pin, &amount).is_err());

    let mut beneficiary = signed.clone();
    beneficiary.body.beneficiary = "0x1000000000000000000000000000000000000009".to_string();
    assert!(verify_escrow_offer(&issuer_keys(), &pin, &beneficiary).is_err());

    let mut operator = signed;
    operator.body.operator_key_id = other_operator().public_key().id();
    assert!(verify_escrow_offer(&issuer_keys(), &pin, &operator).is_err());
}

#[tokio::test]
async fn escrow_release_refuses_unfunded_or_closed_escrow() {
    let release_keys = ReleaseKeys::new(0x54);
    let base = sample_config();
    let offer = escrow_offer_for(&release_keys, &base, &escrow_request(&base));
    let authorization = authorize_escrow_release(
        &release_keys.signer(),
        &offer,
        B256::from([0x77; 32]),
        U256::from(1_000_000_u64),
    )
    .test_expect("one-time release authorization");
    let max = offer.terms().maxAmount;

    for (state, expected) in [
        (
            escrow_state(&offer, max - U256::from(1_u8), false, false),
            "funding",
        ),
        (escrow_state(&offer, max, true, false), "settled"),
        (escrow_state(&offer, max, false, true), "refunded"),
    ] {
        let server = MockJsonRpcServer::spawn(vec![state]);
        let config = sample_config_with_rpc_url(server.base_url());
        let error =
            prepare_escrow_release(&config, &released_dispatch(&offer), &offer, &authorization)
                .await
                .test_expect_err("release must not prepare");
        server.join();
        match expected {
            "funding" => assert!(matches!(error, SettlementError::Verification(_))),
            _ => assert!(matches!(error, SettlementError::InvalidInput(_))),
        }
    }
}

#[tokio::test]
async fn tampered_release_authorization_is_refused_before_rpc() {
    let release_keys = ReleaseKeys::new(0x55);
    let config = sample_config();
    let offer = escrow_offer_for(&release_keys, &config, &escrow_request(&config));
    let authorization = authorize_escrow_release(
        &release_keys.signer(),
        &offer,
        B256::from([0x77; 32]),
        U256::from(1_000_000_u64),
    )
    .test_expect("one-time release authorization");
    let dispatch = released_dispatch(&offer);

    let mut amount = authorization.clone();
    amount.amount = U256::from(1_500_000_u64);
    let error = prepare_escrow_release(&config, &dispatch, &offer, &amount)
        .await
        .test_expect_err("changed amount is refused");
    assert!(matches!(error, SettlementError::Verification(_)));

    let mut other_escrow = dispatch;
    other_escrow.escrow_id = format_b256(B256::from([0x99; 32]));
    let error = prepare_escrow_release(&config, &other_escrow, &offer, &authorization)
        .await
        .test_expect_err("release for another escrow is refused");
    assert!(matches!(error, SettlementError::InvalidDispatch(_)));
}

#[tokio::test]
async fn operator_key_id_on_chain_comes_from_config_not_binding() {
    let release_keys = ReleaseKeys::new(0x56);
    let config = sample_config();
    let request = escrow_request(&config);
    let offer = escrow_offer_for(&release_keys, &config, &request);
    let other = other_operator();
    let other_id = other.public_key().id();
    let certificate = Web3IdentityBindingCertificate {
        chio_identity: format!("did:chio:{other_id}"),
        chio_key: other_id,
        ..sample_binding_for_config(&config).certificate
    };
    let (outcome, _) = sign_wrapped_for_identity(
        &role_signer(AuthorityRole::Subject, other.clone()),
        &other.public_key(),
        CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
        &certificate,
    )
    .test_expect("valid binding for another operator");
    let binding = SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    };
    let error = prepare_web3_escrow_dispatch(
        &config,
        &request,
        &binding,
        &issuer_keys(),
        &capital_authority(),
        &offer,
    )
    .await
    .test_expect_err("a binding for another KeyId is refused");
    assert!(matches!(error, SettlementError::InvalidBinding(_)));
}

#[tokio::test]
async fn binding_signed_by_an_unpinned_key_is_refused() {
    let release_keys = ReleaseKeys::new(0x57);
    let config = sample_config();
    let request = escrow_request(&config);
    let offer = escrow_offer_for(&release_keys, &config, &request);
    // Every issuer is enrolled, but the configured operator is not a Subject.
    let keys = DisjointRoleKeys::from_pins([
        (
            AuthorityRole::Capability,
            instruction_keypair().public_key(),
        ),
        (
            AuthorityRole::TrustServiceAttestation,
            bond_keypair().public_key(),
        ),
        (AuthorityRole::Receipt, receipt_keypair().public_key()),
    ])
    .test_expect("issuer roles without the operator");
    let error = prepare_web3_escrow_dispatch(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &keys,
        &capital_authority(),
        &offer,
    )
    .await
    .test_expect_err("the operator binding needs an enrolled Subject key");
    assert!(matches!(error, SettlementError::InvalidBinding(_)));
}

#[tokio::test]
async fn bond_lock_uses_the_verified_offer_terms() {
    let release_keys = ReleaseKeys::new(0x58);
    let base = sample_config();
    let request = bond_request();
    let offer = bond_offer_for(&release_keys, &base, &request);
    let server = MockJsonRpcServer::spawn(vec![rpc_result(json!(encode_hex(
        IChioBondVault::deriveVaultIdCall::abi_encode_returns(&offer.vault_id())
    )))]);
    let config = sample_config_with_rpc_url(server.base_url());

    let prepared = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &issuer_keys(),
        &offer,
    )
    .await
    .test_expect("bond lock prepares");
    let requests = server.requests();
    server.join();

    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(prepared.vault_id, format_b256(offer.vault_id()));
    assert_eq!(prepared.operator_key_id, config.operator_key_id);
    assert_eq!(prepared.collateral_minor_units, 4_000_000);
    assert_eq!(prepared.reserve_requirement_minor_units, 2_500_000);
    assert_eq!(prepared.call.to_address, config.bond_vault_contract);
    let call = IChioBondVault::lockBondCall::abi_decode(
        &decode_hex_bytes(&prepared.call.data).test_expect("lock call data"),
    )
    .test_expect("lock call decodes");
    assert_eq!(call.terms.abi_encode(), offer.terms().abi_encode());
}

#[tokio::test]
async fn bond_offer_from_wrong_operator_is_refused() {
    let release_keys = ReleaseKeys::new(0x59);
    let config = sample_config();
    let request = bond_request();
    let offer_request = bond_offer_request(&config, &request);

    let signed = sign_bond_offer(&release_keys, &offer_request);
    assert!(
        verify_bond_offer(&issuer_keys(), &other_operator().public_key().id(), &signed).is_err()
    );

    let foreign = chio_web3_release::issue_bond_offer(
        &role_signer(AuthorityRole::Subject, other_operator()),
        &release_keys.signer(),
        &offer_request,
        [0xb1; 32],
        OFFER_ISSUED_AT,
    )
    .test_expect("foreign bond offer");
    let foreign = verify_bond_offer(
        &other_operator_keys(),
        &other_operator().public_key().id(),
        &foreign,
    )
    .test_expect("foreign bond offer verifies under its own pin");
    let error = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &issuer_keys(),
        &foreign,
    )
    .await
    .test_expect_err("foreign operator terms are refused before the chain is read");
    assert!(matches!(error, SettlementError::InvalidDispatch(_)));

    // The configured operator's offer for other collateral is refused too.
    let mut larger = offer_request;
    larger.collateral_amount += U256::from(1_u8);
    let larger = super::offers::verify_bond(&sign_bond_offer(&ReleaseKeys::new(0x5a), &larger));
    let error = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &issuer_keys(),
        &larger,
    )
    .await
    .test_expect_err("changed collateral is refused");
    assert!(matches!(error, SettlementError::InvalidDispatch(_)));
}

#[tokio::test]
async fn bond_settlement_carries_the_single_authorization() {
    let release_keys = ReleaseKeys::new(0x5b);
    let base = sample_config();
    let offer = bond_offer_for(&release_keys, &base, &bond_request());
    let evidence_hash = B256::from([0x88; 32]);
    let slash = U256::from(1_000_000_u64);
    let authorization = authorize_bond_settlement(
        &release_keys.signer(),
        &offer,
        evidence_hash,
        slash,
        &[parse_address(SLASH_BENEFICIARY, "beneficiary").test_unwrap()],
        &[slash],
    )
    .test_expect("one-time settlement authorization");
    let server = MockJsonRpcServer::spawn(bond_state(&offer, false));
    let config = sample_config_with_rpc_url(server.base_url());

    let prepared = prepare_bond_settlement(&config, &offer, &authorization)
        .await
        .test_expect("bond settlement prepares");
    let requests = server.requests();
    server.join();

    assert_eq!(requests[0]["method"], "eth_getBlockByNumber");
    assert_eq!(requests[1]["method"], "eth_call");
    assert_eq!(prepared.vault_id, format_b256(offer.vault_id()));
    assert_eq!(prepared.evidence_hash, format_b256(evidence_hash));
    assert_eq!(prepared.slash_amount_minor_units, 1_000_000);
    assert_eq!(prepared.call.from_address, config.operator_address);
    assert_eq!(prepared.call.to_address, config.bond_vault_contract);
    assert_eq!(
        prepared.call.data,
        format!("0x{}", hex::encode(&authorization.calldata))
    );
}

#[tokio::test]
async fn bond_settlement_refuses_a_settled_bond_or_changed_distribution() {
    let release_keys = ReleaseKeys::new(0x5c);
    let base = sample_config();
    let offer = bond_offer_for(&release_keys, &base, &bond_request());
    let slash = U256::from(1_000_000_u64);
    let authorization = authorize_bond_settlement(
        &release_keys.signer(),
        &offer,
        B256::from([0x88; 32]),
        slash,
        &[parse_address(SLASH_BENEFICIARY, "beneficiary").test_unwrap()],
        &[slash],
    )
    .test_expect("one-time settlement authorization");

    let server = MockJsonRpcServer::spawn(bond_state(&offer, true));
    let config = sample_config_with_rpc_url(server.base_url());
    let error = prepare_bond_settlement(&config, &offer, &authorization)
        .await
        .test_expect_err("a bond settles once");
    server.join();
    assert!(matches!(error, SettlementError::InvalidInput(_)));

    let mut redirected = authorization;
    redirected.beneficiaries =
        vec![parse_address("0x1000000000000000000000000000000000000009", "other").test_unwrap()];
    let error = prepare_bond_settlement(&base, &offer, &redirected)
        .await
        .test_expect_err("a changed distribution is refused before RPC");
    assert!(matches!(error, SettlementError::Verification(_)));
}
