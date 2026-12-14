use super::*;
use crate::SettlementPolicyConfig;
use alloy_sol_types::SolValue;
use chio_web3_release::{VerifiedBondOffer, VerifiedEscrowOffer};
use chio_core::credit::{
    CapitalBookQuery, CapitalBookSourceKind, CapitalExecutionAuthorityStep,
    CapitalExecutionInstructionArtifact, CapitalExecutionInstructionSupportBoundary,
    CapitalExecutionIntendedState, CapitalExecutionRail, CapitalExecutionReconciledState,
    CapitalExecutionRole, CapitalExecutionWindow, CreditBondArtifact, CreditBondDisposition,
    CreditBondFinding, CreditBondPrerequisites, CreditBondReasonCode, CreditBondReport,
    CreditBondSupportBoundary, CreditBondTerms, CreditFacilityCapitalSource, CreditScorecardBand,
    CreditScorecardConfidence, CreditScorecardSummary, ExposureLedgerQuery, ExposureLedgerSummary,
};
use chio_core::crypto::{
    sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner,
};
use chio_core::hashing::sha256_hex;
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    lineage::SignedExportEnvelope,
};
use chio_core::web3::identity::{
    Web3IdentityBindingCertificate, CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
};
use chio_core::web3::settlement::{Web3SettlementDispatchArtifact, Web3SettlementLifecycleState};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use chio_test_support::prelude::*;

macro_rules! assert_not_prepared_evm_submission {
    ($type:ty) => {
        const _: fn() = || {
            trait AmbiguousIfPrepared<A> {
                fn marker() {}
            }
            impl<T: ?Sized> AmbiguousIfPrepared<()> for T {}
            struct Invalid;
            impl<T: ?Sized + PreparedEvmSubmission> AmbiguousIfPrepared<Invalid> for T {}
            let _ = <$type as AmbiguousIfPrepared<_>>::marker;
        };
    };
}

assert_not_prepared_evm_submission!(PreparedEvmCall);
assert_not_prepared_evm_submission!(PreparedAuthorizedChannelEscrowReleaseV1);
assert_not_prepared_evm_submission!(PreparedEscrowRelease);
assert_not_prepared_evm_submission!(PreparedEscrowRefund);
assert_not_prepared_evm_submission!(PreparedBondSettlement);
assert_not_prepared_evm_submission!(PreparedBondWithdraw);

mod dispatch_fixture;
mod issuer_pins;
mod offers;
mod release;

pub(crate) use dispatch_fixture::{anchor_proof_for, sample_dispatch, AnchorContent, ReceiptTrustFixture};
use offers::{bond_offer_for, escrow_offer_for, ReleaseKeys};

fn sample_config() -> SettlementChainConfig {
    sample_config_with_rpc_url("http://127.0.0.1:8545".to_string())
}

pub(crate) fn sample_config_with_rpc_url(rpc_url: String) -> SettlementChainConfig {
    SettlementChainConfig {
        chain_id: "eip155:31337".to_string(),
        network_name: "Ganache".to_string(),
        egress_contract: crate::settlement_devnet_rpc_egress_contract(&rpc_url)
            .test_expect("devnet egress contract"),
        rpc_url,
        escrow_contract: "0x69011eD3D9792Ea93595EeBd919EE621764B19e0".to_string(),
        bond_vault_contract: "0x621c302d6EC93b7186bEF18dF5D6436C6ea30125".to_string(),
        anchor_registry_contract: "0x3a167ACFC3348a8f8df11BF383aF3cA86a8A2B42".to_string(),
        operator_address: "0x8d6d63c22D114C18C2a0dA6Db0A8972Ed9C40343".to_string(),
        operator_key_id: operator_keypair().public_key().id(),
        release_key_store: crate::SettlementReleaseKeyStoreConfig {
            database_path: "/var/lib/chio/release-keys.sqlite".into(),
            marker_path: "/var/lib/chio/release-keys.marker".into(),
        },
        settlement_token_symbol: "mUSDC".to_string(),
        settlement_token_address: "0x735F1Ba389D9D350501dB8FBbB5b52477DcaddA8".to_string(),
        oracle: crate::SettlementOracleConfig::default(),
        evidence_substrate: crate::SettlementEvidenceConfig::default(),
        policy: SettlementPolicyConfig::default(),
        kernel_authority: crate::SettlementKernelAuthority {
            trusted_receipt_signers: [receipt_keypair().public_key().id()].into(),
        },
        trusted_capital_issuers: [instruction_keypair().public_key().id()].into(),
        trusted_bond_issuers: [bond_keypair().public_key().id()].into(),
    }
}

fn test_submission(call: PreparedEvmCall) -> PreparedErc20Approval {
    PreparedErc20Approval {
        owner_address: call.from_address.clone(),
        token_address: "0x1000000000000000000000000000000000000003".to_owned(),
        spender_address: call.to_address.clone(),
        amount_minor_units: 1,
        call,
    }
}

fn hostname_rpc_contract(authority: &str) -> chio_egress_contract::HttpEgressContract {
    chio_egress_contract::HttpEgressContract {
        tenant_egress_namespace: "chio-settle-evm-unit-rpc".to_string(),
        allowed_schemes: std::collections::BTreeSet::from(["https".to_string()]),
        allowed_authority_set: std::collections::BTreeSet::from([authority.to_string()]),
        deny_loopback: true,
        deny_link_local: true,
        max_redirect_chain: 0,
        max_response_bytes: 64 * 1024 * 1024,
        private_network_allowances: Default::default(),
    }
}

struct MockJsonRpcServer {
    base_url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    handle: thread::JoinHandle<()>,
}

struct MockRawHttpServer {
    base_url: String,
    handle: thread::JoinHandle<()>,
}

impl MockJsonRpcServer {
    fn spawn(responses: Vec<Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").test_expect("bind mock RPC listener");
        let address = listener.local_addr().test_expect("listener address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let request_log = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().test_expect("accept mock RPC connection");
                let request = read_http_request(&mut stream);
                request_log
                    .lock()
                    .test_expect("request log lock")
                    .push(parse_json_request(&request));
                write_http_json_response(&mut stream, 200, &response);
            }
        });
        Self {
            base_url: format!("http://{}", address),
            requests,
            handle,
        }
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().test_expect("request log lock").clone()
    }

    fn join(self) {
        self.handle
            .join()
            .test_expect("mock RPC thread should exit cleanly");
    }
}

impl MockRawHttpServer {
    fn spawn(response: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").test_expect("bind mock raw HTTP listener");
        let address = listener.local_addr().test_expect("listener address");
        let base_url = format!("http://{}", address);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener
                .accept()
                .test_expect("accept mock raw HTTP request");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .test_expect("set read timeout");
            let _request = read_http_request(&mut stream);
            stream
                .write_all(response.as_bytes())
                .test_expect("write mock raw HTTP response");
            stream.flush().test_expect("flush mock raw HTTP response");
        });
        Self { base_url, handle }
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }

    fn join(self) {
        self.handle
            .join()
            .test_expect("mock raw HTTP thread should exit cleanly");
    }
}

fn hex_dispatch() -> Web3SettlementDispatchArtifact {
    let mut dispatch = sample_dispatch();
    dispatch.escrow_id =
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    dispatch.settlement_path = Web3SettlementPath::DualSignature;
    dispatch.support_boundary.anchor_proof_required = false;
    dispatch.support_boundary.oracle_evidence_required_for_fx = false;
    dispatch
}

fn operator_keypair() -> Keypair {
    Keypair::from_seed(&[7u8; 32])
}

fn instruction_keypair() -> Keypair {
    Keypair::from_seed(&[9u8; 32])
}

fn bond_keypair() -> Keypair {
    Keypair::from_seed(&[11u8; 32])
}

fn custodian_keypair() -> Keypair {
    Keypair::from_seed(&[13u8; 32])
}

fn treasury_keypair() -> Keypair {
    Keypair::from_seed(&[15; 32])
}

fn receipt_keypair() -> Keypair {
    Keypair::from_seed(&[17; 32])
}

fn role_signer(role: AuthorityRole, key: Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key))
}

// Issuer enrollment is independent of the signed artifacts and of the two
// Subject principals trusted to approve the capital instruction.
fn issuer_keys() -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([
        (
            AuthorityRole::Capability,
            instruction_keypair().public_key(),
        ),
        (
            AuthorityRole::TrustServiceAttestation,
            bond_keypair().public_key(),
        ),
        (AuthorityRole::Subject, operator_keypair().public_key()),
        (AuthorityRole::Receipt, receipt_keypair().public_key()),
    ])
    .test_expect("distinct settlement role pins")
}

fn capital_authority() -> chio_core::credit::TrustedCapitalAuthority {
    chio_core::credit::TrustedCapitalAuthority::new(vec![
        treasury_keypair().public_key(),
        custodian_keypair().public_key(),
    ])
    .test_expect("treasury and custodian enrollment")
}

fn sign_binding(certificate: Web3IdentityBindingCertificate) -> SignedWeb3IdentityBinding {
    let operator = operator_keypair();
    let public_key = operator.public_key();
    let (outcome, _) = sign_wrapped_for_identity(
        &role_signer(AuthorityRole::Subject, operator),
        &public_key,
        CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
        &certificate,
    )
    .test_expect("binding signature");
    SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    }
}

fn sample_binding_for_config(config: &SettlementChainConfig) -> SignedWeb3IdentityBinding {
    let operator = operator_keypair().public_key().id();
    let certificate = Web3IdentityBindingCertificate {
        schema: CHIO_KEY_BINDING_CERTIFICATE_SCHEMA.to_string(),
        chio_identity: format!("did:chio:{operator}"),
        chio_key: operator,
        chain_scope: vec![config.chain_id.clone()],
        purpose: vec![Web3KeyBindingPurpose::Anchor, Web3KeyBindingPurpose::Settle],
        settlement_address: config.operator_address.clone(),
        issued_at: 1_743_292_800,
        expires_at: 1_774_828_800,
        nonce: "evm-unit-binding".to_string(),
    };
    sign_binding(certificate)
}

fn sample_capital_instruction(
    config: &SettlementChainConfig,
    beneficiary_address: &str,
    instruction_id: &str,
    amount_units: u64,
) -> SignedCapitalExecutionInstruction {
    let treasury = treasury_keypair();
    let custodian = custodian_keypair();
    let custodian_id = custodian.public_key().id();
    SignedExportEnvelope::sign(
        CapitalExecutionInstructionArtifact {
            schema: chio_core::credit::CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA.to_string(),
            instruction_id: instruction_id.to_string(),
            issued_at: 1_743_292_800,
            query: CapitalBookQuery {
                agent_subject: Some("subject-1".to_string()),
                ..CapitalBookQuery::default()
            },
            subject_key: "subject-1".to_string(),
            source_id: "capital-source:facility:facility-1".to_string(),
            source_kind: CapitalBookSourceKind::FacilityCommitment,
            governed_receipt_id: Some(format!("governed-{instruction_id}")),
            completion_flow_row_id: Some(format!(
                "economic-completion-flow:governed-{instruction_id}"
            )),
            action: CapitalExecutionInstructionAction::TransferFunds,
            owner_role: CapitalExecutionRole::OperatorTreasury,
            counterparty_role: CapitalExecutionRole::AgentCounterparty,
            counterparty_id: "subject-1".to_string(),
            amount: Some(MonetaryAmount {
                units: amount_units,
                currency: "USD".to_string(),
            }),
            authority_chain: vec![
                CapitalExecutionAuthorityStep::signed(
                    CapitalExecutionRole::OperatorTreasury,
                    &treasury.public_key().id(),
                    &role_signer(AuthorityRole::Subject, treasury),
                    1_743_292_700,
                    1_743_300_000,
                    Some("governed release".to_string()),
                )
                .test_expect("treasury authority proof"),
                CapitalExecutionAuthorityStep::signed(
                    CapitalExecutionRole::Custodian,
                    &custodian_id,
                    &role_signer(AuthorityRole::Subject, custodian),
                    1_743_292_750,
                    1_743_300_000,
                    Some("official web3 stack".to_string()),
                )
                .test_expect("custodian authority proof"),
            ],
            execution_window: CapitalExecutionWindow {
                not_before: 1_743_292_800,
                not_after: 1_743_300_000,
            },
            rail: CapitalExecutionRail {
                kind: CapitalExecutionRailKind::Web3,
                rail_id: "ganache-devnet-usdc".to_string(),
                custody_provider_id: custodian_id.to_hex(),
                source_account_ref: Some("vault:facility-main".to_string()),
                destination_account_ref: Some(beneficiary_address.to_string()),
                jurisdiction: Some(config.chain_id.clone()),
            },
            intended_state: CapitalExecutionIntendedState::PendingExecution,
            reconciled_state: CapitalExecutionReconciledState::NotObserved,
            related_instruction_id: None,
            observed_execution: None,
            support_boundary: CapitalExecutionInstructionSupportBoundary {
                capital_book_authoritative: true,
                external_execution_authoritative: false,
                automatic_dispatch_supported: true,
                custody_neutral_instruction_supported: false,
            },
            evidence_refs: Vec::new(),
            description: "release escrow over the unit-test devnet".to_string(),
        },
        &role_signer(AuthorityRole::Capability, instruction_keypair()),
    )
    .test_expect("capital instruction")
}

fn sample_receipt(
    keypair: &Keypair,
    capability_id: &str,
    receipt_id: &str,
    amount_units: u64,
    beneficiary_address: &str,
) -> ChioReceipt {
    signed_receipt(
        keypair,
        capability_id,
        receipt_id,
        amount_units,
        beneficiary_address,
        sha256_hex(format!("settlement:{receipt_id}").as_bytes()),
    )
}

fn signed_receipt(
    keypair: &Keypair,
    capability_id: &str,
    receipt_id: &str,
    amount_units: u64,
    beneficiary_address: &str,
    content_hash: String,
) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: receipt_id.to_string(),
            timestamp: 1_743_292_800,
            capability_id: capability_id.to_string(),
            tool_server: "chio-settle".to_string(),
            tool_name: "release_escrow".to_string(),
            action: ToolCallAction::from_parameters(json!({
                "amount": amount_units,
                "currency": "USD",
                "to": beneficiary_address,
            }))
            .test_expect("receipt params"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash,
            policy_hash: sha256_hex(b"policy:web3"),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: keypair.public_key().id(),
            subject: None,
        },
        &role_signer(AuthorityRole::Receipt, keypair.clone()),
    )
    .test_expect("receipt")
}

fn sample_credit_bond(
    bond_id: &str,
    facility_id: &str,
    collateral_units: u64,
    reserve_units: u64,
) -> SignedCreditBond {
    SignedCreditBond::sign(
        CreditBondArtifact {
            schema: chio_core::credit::CREDIT_BOND_ARTIFACT_SCHEMA.to_string(),
            bond_id: bond_id.to_string(),
            issued_at: 1_743_292_800,
            expires_at: 1_743_300_000,
            lifecycle_state: CreditBondLifecycleState::Active,
            supersedes_bond_id: None,
            report: CreditBondReport {
                schema: chio_core::credit::CREDIT_BOND_REPORT_SCHEMA.to_string(),
                generated_at: 1_743_292_800,
                filters: ExposureLedgerQuery {
                    agent_subject: Some("subject-1".to_string()),
                    ..ExposureLedgerQuery::default()
                },
                exposure: ExposureLedgerSummary {
                    matching_receipts: 1,
                    returned_receipts: 1,
                    matching_decisions: 0,
                    returned_decisions: 0,
                    active_decisions: 0,
                    superseded_decisions: 0,
                    actionable_receipts: 0,
                    pending_settlement_receipts: 0,
                    failed_settlement_receipts: 0,
                    currencies: vec!["USD".to_string()],
                    mixed_currency_book: false,
                    truncated_receipts: false,
                    truncated_decisions: false,
                },
                scorecard: CreditScorecardSummary {
                    matching_receipts: 1,
                    returned_receipts: 1,
                    matching_decisions: 0,
                    returned_decisions: 0,
                    currencies: vec!["USD".to_string()],
                    mixed_currency_book: false,
                    confidence: CreditScorecardConfidence::High,
                    band: CreditScorecardBand::Prime,
                    overall_score: 0.97,
                    anomaly_count: 0,
                    probationary: false,
                },
                disposition: CreditBondDisposition::Hold,
                prerequisites: CreditBondPrerequisites {
                    active_facility_required: false,
                    active_facility_met: true,
                    runtime_assurance_met: true,
                    certification_required: false,
                    certification_met: true,
                    currency_coherent: true,
                },
                support_boundary: CreditBondSupportBoundary::default(),
                latest_facility_id: Some(facility_id.to_string()),
                terms: Some(CreditBondTerms {
                    facility_id: facility_id.to_string(),
                    credit_limit: MonetaryAmount {
                        units: collateral_units.saturating_mul(10),
                        currency: "USD".to_string(),
                    },
                    collateral_amount: MonetaryAmount {
                        units: collateral_units,
                        currency: "USD".to_string(),
                    },
                    reserve_requirement_amount: MonetaryAmount {
                        units: reserve_units,
                        currency: "USD".to_string(),
                    },
                    outstanding_exposure_amount: MonetaryAmount {
                        units: 0,
                        currency: "USD".to_string(),
                    },
                    reserve_ratio_bps: 10_000,
                    coverage_ratio_bps: 10_000,
                    capital_source: CreditFacilityCapitalSource::OperatorInternal,
                }),
                findings: vec![CreditBondFinding {
                    code: CreditBondReasonCode::ReserveHeld,
                    description: "reserve state is held".to_string(),
                    evidence_refs: Vec::new(),
                }],
            },
        },
        &role_signer(AuthorityRole::TrustServiceAttestation, bond_keypair()),
    )
    .test_expect("credit bond")
}

fn rpc_result(result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": result,
    })
}

fn rpc_error(code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

fn encode_hex(data: Vec<u8>) -> String {
    format!("0x{}", hex::encode(data))
}

fn read_http_request<R: Read>(stream: &mut R) -> String {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    let mut header_end = None;
    let mut content_length = 0_usize;

    loop {
        let read = stream.read(&mut chunk).test_expect("read request");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        if header_end.is_none() {
            header_end = find_header_end(&request);
            if let Some(end) = header_end {
                content_length = parse_content_length(&request[..end]);
            }
        }
        if let Some(end) = header_end {
            if request.len() >= end + content_length {
                break;
            }
        }
    }

    String::from_utf8(request).test_expect("request should be valid UTF-8")
}

fn find_header_end(request: &[u8]) -> Option<usize> {
    request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_content_length(headers: &[u8]) -> usize {
    String::from_utf8_lossy(headers)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn parse_json_request(request: &str) -> Value {
    let body = request
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default();
    serde_json::from_str(body).test_expect("request body should be JSON")
}

fn write_http_json_response<W: Write>(stream: &mut W, status: u16, body: &Value) {
    let body_text = body.to_string();
    let response = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            http_status_text(status),
            body_text.len(),
            body_text
        );
    stream
        .write_all(response.as_bytes())
        .test_expect("write mock response");
}

fn http_status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

#[test]
fn amount_scaling_matches_usdc_convention() {
    let config = sample_config();
    let scaled = scale_chio_amount_to_token_minor_units(
        &MonetaryAmount {
            units: 150,
            currency: "USD".to_string(),
        },
        &config,
    )
    .test_unwrap();
    assert_eq!(scaled, 1_500_000);
    let restored = scale_token_minor_units_to_chio_amount(scaled, "USD", &config).test_unwrap();
    assert_eq!(restored.units, 150);
}

#[test]
fn prepares_erc20_approval_call_payloads() {
    let prepared = prepare_erc20_approval(
        "0x735F1Ba389D9D350501dB8FBbB5b52477DcaddA8",
        "0x1000000000000000000000000000000000000001",
        "0x1000000000000000000000000000000000000002",
        42_000,
    )
    .test_unwrap();

    assert_eq!(prepared.amount_minor_units, 42_000);
    assert_eq!(prepared.call.from_address, prepared.owner_address);
    assert_eq!(prepared.call.to_address, prepared.token_address);
    assert!(prepared.call.data.starts_with("0x095ea7b3"));
}

#[test]
fn prepares_refund_claim_and_bond_withdraw_and_claim_calls() {
    let config = sample_config();
    let dispatch = hex_dispatch();

    let refund = prepare_escrow_refund(
        &config,
        &dispatch,
        "0x1000000000000000000000000000000000000009",
    )
    .test_unwrap();
    assert_eq!(refund.escrow_id, dispatch.escrow_id);
    assert_eq!(refund.call.to_address, config.escrow_contract);
    assert!(refund.call.data.starts_with("0x"));

    let claim = prepare_escrow_claim(
        &config,
        &dispatch,
        "0x1000000000000000000000000000000000000009",
    )
    .test_unwrap();
    assert_eq!(claim.escrow_id, dispatch.escrow_id);
    assert_eq!(claim.call.to_address, config.escrow_contract);
    assert!(claim
        .call
        .data
        .starts_with(&format!("0x{}", hex::encode(IChioEscrow::claimCall::SELECTOR))));

    let vault_id = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let withdraw =
        prepare_bond_withdraw(&config, vault_id, "0x1000000000000000000000000000000000000009")
            .test_unwrap();
    assert_eq!(withdraw.chain_id, config.chain_id);
    assert_eq!(withdraw.call.to_address, config.bond_vault_contract);
    assert!(withdraw.call.data.starts_with(&format!(
        "0x{}",
        hex::encode(IChioBondVault::withdrawCall::SELECTOR)
    )));

    let bond_claim = prepare_bond_claim(
        &config,
        vault_id,
        "0x1000000000000000000000000000000000000006",
        "0x1000000000000000000000000000000000000009",
    )
    .test_unwrap();
    assert_eq!(
        bond_claim.beneficiary_address,
        "0x1000000000000000000000000000000000000006"
    );
    assert_eq!(bond_claim.call.to_address, config.bond_vault_contract);

    let mut foreign = dispatch;
    foreign.escrow_contract = "0x1000000000000000000000000000000000000009".to_string();
    assert!(prepare_escrow_claim(&config, &foreign, &config.operator_address).is_err());
}

#[test]
fn builds_failure_and_reversal_receipts() {
    let dispatch = hex_dispatch();
    let trust = ReceiptTrustFixture::new();

    let failure = build_failure_receipt(
        trust.trust(),
        &dispatch,
        "exec-failed".to_string(),
        "settlement-ref".to_string(),
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        "node rejected tx".to_string(),
    )
    .test_unwrap();
    assert_eq!(
        failure.lifecycle_state,
        Web3SettlementLifecycleState::Failed
    );
    assert_eq!(failure.failure_reason.as_deref(), Some("node rejected tx"));

    let reversal = build_reversal_receipt(
        trust.trust(),
        &dispatch,
        "exec-reversed".to_string(),
        "settlement-ref".to_string(),
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        dispatch.settlement_amount.clone(),
        "exec-failed".to_string(),
        true,
    )
    .test_unwrap();
    assert_eq!(
        reversal.lifecycle_state,
        Web3SettlementLifecycleState::ChargedBack
    );
    assert_eq!(reversal.reversal_of.as_deref(), Some("exec-failed"));
}

#[test]
fn finalize_escrow_dispatch_reads_the_created_id_from_receipt_logs() {
    let dispatch = hex_dispatch();
    let prepared = PreparedEscrowCreate {
        expected_escrow_id: "0xdeadbeef".to_string(),
        capability_commitment: "0xfeedface".to_string(),
        settlement_amount_minor_units: 1_500_000,
        dispatch: dispatch.clone(),
        call: PreparedEvmCall {
            from_address: dispatch
                .capital_instruction
                .body
                .rail
                .destination_account_ref
                .clone()
                .unwrap_or_default(),
            to_address: dispatch.escrow_contract.clone(),
            data: "0x".to_string(),
            gas_limit: None,
        },
    };
    let observed_id = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let receipt = EvmTransactionReceipt {
            tx_hash: "0xabc".to_string(),
            block_number: 1,
            block_hash: "0x01".to_string(),
            status: true,
            from_address: "0x1000000000000000000000000000000000000001".to_string(),
            to_address: dispatch.escrow_contract.clone(),
            gas_used: 21_000,
            observed_at: 1_744_000_000,
            logs: vec![EvmLogEntry {
                address: dispatch.escrow_contract.clone(),
                topics: vec![
                    event_signature_hash(IChioEscrow::EscrowCreated::SIGNATURE),
                    observed_id.to_string(),
                ],
                data: "0x".to_string(),
                log_index: Some(0),
            }],
        };

    let finalized = finalize_escrow_dispatch(&prepared, &receipt).test_unwrap();

    assert_eq!(finalized.expected_escrow_id, observed_id);
    assert_eq!(finalized.dispatch.escrow_id, observed_id);
}

#[test]
fn finalize_bond_lock_reads_identity_topics_from_receipt_logs() {
    let bond_id_hash = format_b256(hash_string_id("bond-1"));
    let facility_id_hash = format_b256(hash_string_id("facility-1"));
    let prepared = PreparedBondLock {
        vault_id: "0xold".to_string(),
        bond_id_hash: bond_id_hash.clone(),
        facility_id_hash: facility_id_hash.clone(),
        operator_key_id: operator_keypair().public_key().id(),
        collateral_minor_units: 5,
        reserve_requirement_minor_units: 2,
        call: PreparedEvmCall {
            from_address: "0x1000000000000000000000000000000000000001".to_string(),
            to_address: "0x621c302d6EC93b7186bEF18dF5D6436C6ea30125".to_string(),
            data: "0x".to_string(),
            gas_limit: None,
        },
    };
    let vault_id = "0x2222222222222222222222222222222222222222222222222222222222222222";
    let receipt = EvmTransactionReceipt {
        tx_hash: "0xdef".to_string(),
        block_number: 1,
        block_hash: "0x02".to_string(),
        status: true,
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: prepared.call.to_address.clone(),
        gas_used: 21_000,
        observed_at: 1_744_000_000,
        logs: vec![EvmLogEntry {
            address: prepared.call.to_address.clone(),
            topics: vec![
                event_signature_hash(IChioBondVault::BondLocked::SIGNATURE),
                vault_id.to_string(),
                bond_id_hash,
                facility_id_hash,
            ],
            data: "0x".to_string(),
            log_index: Some(0),
        }],
    };

    let finalized = finalize_bond_lock(&prepared, &receipt).test_unwrap();

    assert_eq!(finalized.vault_id, vault_id);
}

#[tokio::test]
async fn rpc_helpers_cover_static_validation_gas_estimation_and_submission() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!("0xdeadbeef")),
        rpc_result(json!("0x5208")),
        rpc_result(json!("0x5208")),
        rpc_result(json!(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: None,
    };
    let prepared = test_submission(call);

    let validation = static_validate_call(&config, prepared.call())
        .await
        .test_expect("eth_call should succeed");
    let estimated = estimate_call_gas(&config, prepared.call())
        .await
        .test_expect("gas estimate should succeed");
    let tx_hash = submit_call(&config, &prepared)
        .await
        .test_expect("submission should succeed");

    let requests = server.requests();
    server.join();

    assert_eq!(validation, "0xdeadbeef");
    assert_eq!(estimated, 21_000);
    assert_eq!(
        tx_hash,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(requests[1]["method"], "eth_estimateGas");
    assert_eq!(requests[2]["method"], "eth_estimateGas");
    assert_eq!(requests[3]["method"], "eth_sendTransaction");
    assert_eq!(requests[3]["params"][0]["gas"], json!("0x125c0"));
}

#[test]
fn rpc_config_accepts_hostname_rpc_url_with_pinned_resolver() {
    let mut config = sample_config();
    config.rpc_url = "https://mainnet-rpc.example.com".to_string();
    config.egress_contract = hostname_rpc_contract("mainnet-rpc.example.com");

    config
        .validate_rpc_egress_contract()
        .test_expect("hostname RPC dispatch is resolver-enforced");
}

#[tokio::test]
async fn submit_call_respects_explicit_gas_limit() {
    let server = MockJsonRpcServer::spawn(vec![rpc_result(json!(
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    ))]);
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let tx_hash = submit_call(&config, &prepared)
        .await
        .test_expect("submission should succeed");

    let requests = server.requests();
    server.join();

    assert_eq!(
        tx_hash,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["method"], "eth_sendTransaction");
    assert_eq!(requests[0]["params"][0]["gas"], json!("0xc350"));
}

#[tokio::test]
async fn submit_call_rejects_money_exit_selectors_before_rpc() {
    let config = sample_config();
    for selector in prepare::GUARDED_MONEY_EXIT_SELECTORS {
        let prepared = PreparedErc20Approval {
            owner_address: config.operator_address.clone(),
            token_address: config.settlement_token_address.clone(),
            spender_address: config.escrow_contract.clone(),
            amount_minor_units: 1,
            call: PreparedEvmCall {
                from_address: config.operator_address.clone(),
                to_address: config.escrow_contract.clone(),
                data: format!("0x{}", hex::encode(selector)),
                gas_limit: Some(50_000),
            },
        };

        let error = submit_call(&config, &prepared)
            .await
            .test_expect_err("money-exit selector must be rejected before RPC");
        assert!(matches!(error, SettlementError::Unsupported(_)));
    }
}

#[tokio::test]
async fn submit_call_rejects_rpc_redirects() {
    let server = MockRawHttpServer::spawn(
            "HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let error = submit_call(&config, &prepared)
        .await
        .test_expect_err("submission RPC redirect should fail");
    let message = error.to_string();

    server.join();
    assert!(
        message.contains("HttpEgressContract") && message.contains("redirect chain length"),
        "unexpected settlement RPC redirect denial: {message}"
    );
}

#[tokio::test]
async fn submit_call_rejects_oversized_rpc_responses() {
    let server = MockRawHttpServer::spawn(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let error = submit_call(&config, &prepared)
        .await
        .test_expect_err("oversized submission RPC response should fail");
    let message = error.to_string();

    server.join();
    assert!(
        message.contains("HttpEgressContract") && message.contains("response size"),
        "unexpected settlement RPC response-size denial: {message}"
    );
}

#[tokio::test]
async fn confirm_transaction_decodes_receipt_and_block() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!({
            "blockHash": "0xabc",
            "blockNumber": "0x64",
            "status": "0x1",
            "gasUsed": "0x5208",
            "from": "0x1000000000000000000000000000000000000001",
            "to": "0x1000000000000000000000000000000000000002",
            "logs": [{
                "address": "0x1000000000000000000000000000000000000002",
                "topics": [
                    "0x1111111111111111111111111111111111111111111111111111111111111111"
                ],
                "data": "0x",
                "logIndex": "0x0"
            }]
        })),
        rpc_result(json!({ "timestamp": "0x6553f100" })),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());

    let receipt = confirm_transaction(
        &config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect("receipt should decode");

    let requests = server.requests();
    server.join();

    assert_eq!(receipt.block_number, 100);
    assert_eq!(receipt.block_hash, "0xabc");
    assert!(receipt.status);
    assert_eq!(receipt.gas_used, 21_000);
    assert_eq!(receipt.observed_at, 1_700_000_000);
    assert_eq!(receipt.logs.len(), 1);
    assert_eq!(requests[0]["method"], "eth_getTransactionReceipt");
    assert_eq!(requests[1]["method"], "eth_getBlockByHash");
}

#[tokio::test]
async fn confirm_transaction_surfaces_rpc_and_shape_failures() {
    let error_server = MockJsonRpcServer::spawn(vec![rpc_error(-32000, "boom")]);
    let error_config = sample_config_with_rpc_url(error_server.base_url());
    let error = confirm_transaction(
        &error_config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect_err("RPC error should fail");
    error_server.join();
    assert!(matches!(error, SettlementError::Rpc(_)));

    let missing_server = MockJsonRpcServer::spawn(vec![rpc_result(json!({
        "blockNumber": "0x64",
        "status": "0x1",
        "gasUsed": "0x5208",
        "from": "0x1000000000000000000000000000000000000001",
        "to": "0x1000000000000000000000000000000000000002",
        "logs": []
    }))]);
    let missing_config = sample_config_with_rpc_url(missing_server.base_url());
    let error = confirm_transaction(
        &missing_config,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .await
    .test_expect_err("missing block hash should fail");
    missing_server.join();
    assert!(error.to_string().contains("receipt missing blockHash"));
}

#[tokio::test]
async fn snapshot_readers_decode_contract_state() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!(encode_hex(
            IChioEscrow::getEscrowCall::abi_encode_returns(&IChioEscrow::getEscrowReturn {
                terms: IChioEscrow::EscrowTerms {
                    capabilityId: B256::from([0x11; 32]),
                    depositor: Address::from_str("0x1000000000000000000000000000000000000001")
                        .test_unwrap(),
                    beneficiary: Address::from_str("0x1000000000000000000000000000000000000002",)
                        .test_unwrap(),
                    token: Address::from_str("0x1000000000000000000000000000000000000003")
                        .test_unwrap(),
                    maxAmount: U256::from(1_500_000_u64),
                    deadline: U256::from(1_700_003_000_u64),
                    operatorKeyId: B256::from([0x22; 32]),
                    releaseKeyIdentifier: FixedBytes::from([0x23; 16]),
                    releaseKey: B256::from([0x24; 32]),
                    releaseKeyOfferDigest: B256::from([0x25; 32]),
                },
                deposited: U256::from(1_500_000_u64),
                released: U256::from(250_000_u64),
                settled: true,
                claimed: false,
                refunded: true,
            })
        ))),
        rpc_result(json!({
            "number": "0x65",
            "hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "timestamp": "0x6553f100"
        })),
        rpc_result(json!(encode_hex(
            IChioBondVault::getBondCall::abi_encode_returns(&IChioBondVault::getBondReturn {
                terms: IChioBondVault::BondTerms {
                    bondId: B256::from([0x31; 32]),
                    facilityId: B256::from([0x32; 32]),
                    principal: Address::from_str("0x1000000000000000000000000000000000000005",)
                        .test_unwrap(),
                    token: Address::from_str("0x1000000000000000000000000000000000000006")
                        .test_unwrap(),
                    collateralAmount: U256::from(2_000_000_u64),
                    reserveRequirementAmount: U256::from(250_000_u64),
                    expiresAt: U256::from(1_800_000_000_u64),
                    reserveRequirementRatioBps: 2500,
                    operatorKeyId: B256::from(*operator_keypair().public_key().id().as_bytes()),
                    releaseKeyIdentifier: FixedBytes::from([0x33; 16]),
                    releaseKey: B256::from([0x34; 32]),
                    releaseKeyOfferDigest: B256::from([0x35; 32]),
                },
                lockedAmount: U256::from(2_000_000_u64),
                slashedAmount: U256::from(125_000_u64),
                settled: true,
                withdrawn: false,
            })
        ))),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());

    let escrow = read_escrow_snapshot(
        &config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect("escrow snapshot should decode");
    let bond = read_bond_snapshot(
        &config,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .await
    .test_expect("bond snapshot should decode");

    let requests = server.requests();
    server.join();

    assert_eq!(escrow.deadline, 1_700_003_000);
    assert_eq!(escrow.deposited_minor_units, 1_500_000);
    assert_eq!(escrow.released_minor_units, 250_000);
    assert_eq!(escrow.remaining_minor_units, 1_250_000);
    assert!(escrow.settled);
    assert!(!escrow.claimed);
    assert!(escrow.refunded);
    assert_eq!(bond.operator_key_id, operator_keypair().public_key().id());
    assert_eq!(bond.expires_at, 1_800_000_000);
    assert_eq!(bond.locked_minor_units, 2_000_000);
    assert_eq!(bond.reserve_requirement_minor_units, 250_000);
    assert_eq!(bond.reserve_requirement_ratio_bps, 2500);
    assert_eq!(bond.observed_at, 1_700_000_000);
    assert_eq!(bond.slashed_minor_units, 125_000);
    assert!(bond.settled);
    assert!(!bond.withdrawn);
    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(requests[1]["method"], "eth_getBlockByNumber");
    assert_eq!(requests[2]["method"], "eth_call");
    assert_eq!(requests[2]["params"][1], "0x65");
}

#[tokio::test]
async fn prepare_web3_escrow_dispatch_derives_expected_identity() {
    let release_keys = ReleaseKeys::new(0x31);
    let config = sample_config();
    let request = EscrowDispatchRequest {
        dispatch_id: "dispatch-unit-1".to_string(),
        issued_at: 1_743_292_800,
        trust_profile_id: "chio.unit".to_string(),
        contract_package_id: "chio.contracts.unit".to_string(),
        capability_id: "cap-escrow-unit".to_string(),
        depositor_address: "0x1000000000000000000000000000000000000001".to_string(),
        beneficiary_address: "0x1000000000000000000000000000000000000002".to_string(),
        capital_instruction: sample_capital_instruction(
            &config,
            "0x1000000000000000000000000000000000000002",
            "cei-unit-1",
            150,
        ),
        settlement_path: Web3SettlementPath::MerkleProof,
        oracle_evidence_required_for_fx: false,
        note: Some("unit escrow dispatch".to_string()),
    };
    let offer = escrow_offer_for(&release_keys, &config, &request);
    let expected_escrow_id = offer.escrow_id();
    let server = MockJsonRpcServer::spawn(vec![rpc_result(json!(encode_hex(
        IChioEscrow::deriveEscrowIdCall::abi_encode_returns(&expected_escrow_id)
    )))]);
    let config = sample_config_with_rpc_url(server.base_url());
    let binding = sample_binding_for_config(&config);

    let prepared = prepare_web3_escrow_dispatch(
        &config,
        &request,
        &binding,
        &issuer_keys(),
        &capital_authority(),
        &offer,
    )
    .await
    .test_expect("dispatch should prepare");

    let requests = server.requests();
    server.join();

    assert_eq!(prepared.expected_escrow_id, format_b256(expected_escrow_id));
    assert_eq!(prepared.dispatch.escrow_id, format_b256(expected_escrow_id));
    assert_eq!(
        prepared.dispatch.operator_key_hash,
        dispatch_fixture::operator_key_hash()
    );
    let create = IChioEscrow::createEscrowCall::abi_decode(
        &decode_hex_bytes(&prepared.call.data).test_expect("create call data"),
    )
    .test_expect("create call decodes");
    assert_eq!(create.terms.abi_encode(), offer.terms().abi_encode());
    assert_eq!(
        create.terms.operatorKeyId,
        B256::from(*config.operator_key_id.as_bytes())
    );
    assert_eq!(prepared.settlement_amount_minor_units, 1_500_000);
    assert_eq!(
        prepared.capability_commitment,
        format_b256(hash_string_id("cap-escrow-unit"))
    );
    assert_eq!(prepared.call.to_address, config.escrow_contract);
    assert_eq!(prepared.commitment().lane_kind, "evm_merkle_proof");
    assert_eq!(requests[0]["method"], "eth_call");
}

#[tokio::test]
async fn prepare_web3_escrow_dispatch_rejects_binding_and_instruction_mismatches() {
    let config = sample_config();
    let mut binding = sample_binding_for_config(&config);
    binding.certificate.purpose = vec![Web3KeyBindingPurpose::Anchor];
    let binding = sign_binding(binding.certificate);
    let keys = issuer_keys();
    let authority = capital_authority();
    let release_keys = ReleaseKeys::new(0x32);

    let valid_request = EscrowDispatchRequest {
        dispatch_id: "dispatch-unit-2".to_string(),
        issued_at: 1_743_292_800,
        trust_profile_id: "chio.unit".to_string(),
        contract_package_id: "chio.contracts.unit".to_string(),
        capability_id: "cap-escrow-unit".to_string(),
        depositor_address: "0x1000000000000000000000000000000000000001".to_string(),
        beneficiary_address: "0x1000000000000000000000000000000000000002".to_string(),
        capital_instruction: sample_capital_instruction(
            &config,
            "0x1000000000000000000000000000000000000002",
            "cei-unit-2",
            150,
        ),
        settlement_path: Web3SettlementPath::MerkleProof,
        oracle_evidence_required_for_fx: false,
        note: None,
    };
    let offer = escrow_offer_for(&release_keys, &config, &valid_request);

    let binding_error = prepare_web3_escrow_dispatch(
        &config,
        &valid_request,
        &binding,
        &keys,
        &authority,
        &offer,
    )
    .await
    .test_expect_err("binding without settle purpose should fail");
    assert!(binding_error
        .to_string()
        .contains("binding does not include Settle purpose"));

    let mismatch_request = EscrowDispatchRequest {
        capital_instruction: sample_capital_instruction(
            &config,
            "0x1000000000000000000000000000000000000003",
            "cei-unit-3",
            150,
        ),
        ..valid_request.clone()
    };
    let binding = sample_binding_for_config(&config);
    let instruction_error = prepare_web3_escrow_dispatch(
        &config,
        &mismatch_request,
        &binding,
        &keys,
        &authority,
        &offer,
    )
    .await
    .test_expect_err("mismatched beneficiary should fail");
    assert!(instruction_error
        .to_string()
        .contains("beneficiary address must match capital instruction destination_account_ref"));

    let mut provenance_request = valid_request;
    provenance_request
        .capital_instruction
        .body
        .completion_flow_row_id = Some("economic-completion-flow:other-receipt".to_string());
    let modified_body_error = prepare_web3_escrow_dispatch(
        &config,
        &provenance_request,
        &binding,
        &keys,
        &authority,
        &offer,
    )
    .await
    .test_expect_err("modifying the signed completion-flow row invalidates the signature");
    assert!(matches!(
        modified_body_error,
        SettlementError::Verification(message)
            if message == chio_core::Error::SignatureRejected.to_string()
    ));
    provenance_request.capital_instruction = SignedCapitalExecutionInstruction::sign(
        provenance_request.capital_instruction.body,
        &role_signer(AuthorityRole::Capability, instruction_keypair()),
    )
    .test_expect("re-sign inconsistent completion-flow provenance");
    let provenance_error = prepare_web3_escrow_dispatch(
        &config,
        &provenance_request,
        &binding,
        &keys,
        &authority,
        &offer,
    )
    .await
    .test_expect_err("mismatched completion-flow provenance should fail");
    assert!(matches!(
        provenance_error,
        SettlementError::InvalidDispatch(message) if message.contains("resolved receipt")
    ));
}

#[test]
fn finalize_escrow_dispatch_refuses_a_failed_receipt() {
    let invalid_dispatch = hex_dispatch();
    let finalize_error = finalize_escrow_dispatch(
        &PreparedEscrowCreate {
            expected_escrow_id: "0xdeadbeef".to_string(),
            capability_commitment: "0xfeedface".to_string(),
            settlement_amount_minor_units: 1_500_000,
            dispatch: invalid_dispatch.clone(),
            call: PreparedEvmCall {
                from_address: invalid_dispatch.beneficiary_address.clone(),
                to_address: invalid_dispatch.escrow_contract.clone(),
                data: "0x".to_string(),
                gas_limit: None,
            },
        },
        &EvmTransactionReceipt {
            tx_hash: "0xabc".to_string(),
            block_number: 1,
            block_hash: "0x01".to_string(),
            status: false,
            from_address: "0x1000000000000000000000000000000000000001".to_string(),
            to_address: invalid_dispatch.escrow_contract.clone(),
            gas_used: 21_000,
            observed_at: 1_744_000_000,
            logs: vec![],
        },
    )
    .test_expect_err("failed receipt should fail closed");
    assert!(finalize_error
        .to_string()
        .contains("failed before escrow identity could be finalized"));
}

#[test]
fn helper_parsers_and_request_serialization_fail_closed() {
    let request = request_value(&PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(21_000),
    });
    assert_eq!(request["gas"], serde_json::json!("0x5208"));

    let log_error = parse_log_entry(&serde_json::json!({
        "address": "0x1000000000000000000000000000000000000001",
        "topics": ["0x1111111111111111111111111111111111111111111111111111111111111111"],
        "data": "not-hex"
    }))
    .test_expect_err("bad log payload");
    assert!(matches!(log_error, SettlementError::Serialization(_)));

    let overflow =
        u256_to_u128(U256::from_limbs([0, 0, 1, 0]), "field").test_expect_err("overflowed u128");
    assert!(matches!(overflow, SettlementError::InvalidInput(_)));
}
