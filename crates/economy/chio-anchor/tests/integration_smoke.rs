#![cfg(feature = "web3")]

use std::sync::Arc;

use chio_anchor::{
    assess_functions_verification, build_anchor_discovery_artifact_with_runtime,
    ensure_checkpoint_statement_matches_kernel, AnchorDiscoveryChain,
    AnchorDiscoveryFreshnessStatus, AnchorDiscoveryServiceEndpoint, AnchorEmergencyControls,
    AnchorEmergencyMode, AnchorLaneHealthStatus, AnchorLaneKind, AnchorLaneRuntimeStatus,
    AnchorRuntimeReport, AnchorServiceConfig, ChainlinkFunctionsTarget, FunctionsFallbackStatus,
    FunctionsVerificationPolicy, FunctionsVerificationPurpose, FunctionsVerificationResponse,
    PreparedFunctionsVerificationRequest, CHIO_ANCHOR_DISCOVERY_SCHEMA,
};
use chio_core::crypto::{sign_wrapped, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::hashing::{sha256, Hash};
use chio_core::web3::anchors::{
    checkpoint_statement_body, verify_checkpoint_statement, Web3CheckpointStatement,
    CHIO_CHECKPOINT_STATEMENT_SCHEMA,
};
use chio_core::web3::identity::{
    SignedWeb3IdentityBinding, Web3IdentityBindingCertificate, Web3KeyBindingPurpose,
    CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
};
use chio_kernel_core::evidence_verify::{
    build_checkpoint_with_previous_at, validate_checkpoint, CheckpointSigner,
    CheckpointSigningContext,
};
use chio_security_types::clock::UnixMillis;

use chio_test_support::prelude::*;

#[test]
fn anchor_public_types_capture_discovery_shape() {
    let endpoint = AnchorDiscoveryServiceEndpoint {
        chains: vec![AnchorDiscoveryChain {
            chain_id: "eip155:8453".to_string(),
            contract_address: "0x1000000000000000000000000000000000000001".to_string(),
            operator_key_id: Keypair::from_seed(&[7; 32]).public_key().id(),
            publisher_address: "0x1000000000000000000000000000000000000002".to_string(),
        }],
        bitcoin_anchor_method: Some("opentimestamps".to_string()),
        ots_calendars: vec!["https://calendar.example".to_string()],
        solana_cluster: Some("devnet".to_string()),
        publication_policy: None,
        chain_runtime: Vec::new(),
        current_freshness: None,
    };

    assert_eq!(endpoint.chains.len(), 1);
    assert_eq!(endpoint.chains[0].chain_id, "eip155:8453");
    assert_eq!(AnchorLaneKind::BitcoinOts, AnchorLaneKind::BitcoinOts);
    assert_eq!(CHIO_ANCHOR_DISCOVERY_SCHEMA, "chio.anchor-discovery.v1");
}

#[test]
fn anchor_discovery_reports_publication_policy_and_current_freshness_state() {
    let keypair = Keypair::from_seed(&[7; 32]);
    let key_id = keypair.public_key().id();
    let certificate = Web3IdentityBindingCertificate {
        schema: CHIO_KEY_BINDING_CERTIFICATE_SCHEMA.to_string(),
        chio_identity: format!("did:chio:{key_id}"),
        chio_key: key_id,
        chain_scope: vec!["eip155:8453".to_string()],
        purpose: vec![Web3KeyBindingPurpose::Anchor],
        settlement_address: "0x1000000000000000000000000000000000000002".to_string(),
        issued_at: 1_775_100_000,
        expires_at: 1_775_200_000,
        nonce: "bind-001".to_string(),
    };
    let subject = RoleSigner::new(AuthorityRole::Subject, Arc::new(keypair.clone()));
    let (outcome, _) = sign_wrapped(&subject, CHIO_KEY_BINDING_CERTIFICATE_SCHEMA, &certificate)
        .test_expect("binding signature");
    let binding = SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    };
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, keypair.public_key())])
        .test_expect("pinned subject key");
    let config = AnchorServiceConfig {
        evm_targets: vec![chio_anchor::EvmAnchorTarget {
            chain_id: "eip155:8453".to_string(),
            rpc_url: "https://rpc.example".to_string(),
            contract_address: "0x1000000000000000000000000000000000000001".to_string(),
            operator_key_id: key_id,
            publisher_address: "0x1000000000000000000000000000000000000003".to_string(),
        }],
        ots_calendars: vec!["https://calendar.example".to_string()],
        solana_cluster: Some("devnet".to_string()),
    };
    let report = AnchorRuntimeReport {
        schema: "chio.anchor-runtime-report.v1".to_string(),
        generated_at: 1_775_137_800,
        controls: AnchorEmergencyControls::normal(1_775_137_700),
        lanes: vec![AnchorLaneRuntimeStatus {
            lane: AnchorLaneKind::EvmPrimary,
            chain_id: Some("eip155:8453".to_string()),
            status: AnchorLaneHealthStatus::Lagging,
            latest_checkpoint_seq: 42,
            indexed_checkpoint_seq: 41,
            reorg_depth: 0,
            last_published_at: Some(1_775_137_760),
            next_action: Some("publish checkpoint 42".to_string()),
            note: Some("one checkpoint behind registry".to_string()),
        }],
        indexers: Vec::new(),
        incidents: Vec::new(),
    };

    let artifact = build_anchor_discovery_artifact_with_runtime(
        &config, &binding, &key_id, &keys, &report, 120,
    )
    .test_expect("discovery artifact");

    let endpoint = artifact.service.service_endpoint;
    let policy = endpoint
        .publication_policy
        .test_expect("publication policy");
    assert_eq!(policy.primary_lane, AnchorLaneKind::EvmPrimary);
    assert!(policy.secondary_lanes.contains(&AnchorLaneKind::BitcoinOts));
    assert!(policy.secondary_lanes.contains(&AnchorLaneKind::SolanaMemo));
    assert!(policy.requires_trust_anchor_binding);
    assert!(policy.requires_witness_or_immutable_anchor_reference);
    assert_eq!(policy.emergency_mode, AnchorEmergencyMode::Normal);
    assert_eq!(endpoint.chains.len(), 1);
    assert_eq!(endpoint.chains[0].operator_key_id, key_id);
    assert_eq!(artifact.root_publication_ownership.len(), 1);
    assert_eq!(
        artifact.root_publication_ownership[0].operator_key_id,
        key_id
    );
    assert_eq!(
        artifact.root_publication_ownership[0].ownership_rule,
        "operator-signed-checkpoint permissionless-anchor"
    );

    let freshness = endpoint.current_freshness.test_expect("freshness state");
    assert_eq!(freshness.status, AnchorDiscoveryFreshnessStatus::Lagging);
    assert_eq!(freshness.latest_checkpoint_seq, 42);
    assert_eq!(freshness.indexed_checkpoint_seq, 41);
    assert_eq!(freshness.last_published_at, Some(1_775_137_760));
    assert_eq!(freshness.publication_age_secs, Some(40));

    assert_eq!(endpoint.chain_runtime.len(), 1);
    assert_eq!(endpoint.chain_runtime[0].chain_id, "eip155:8453");
    assert_eq!(
        endpoint.chain_runtime[0].status,
        AnchorDiscoveryFreshnessStatus::Lagging
    );
    assert!(!endpoint.chain_runtime[0].has_active_conflict);
    assert!(endpoint.chain_runtime[0].incident_codes.is_empty());
}

#[test]
fn checkpoint_statement_covers_kernel_checkpoint_fields_under_the_pinned_key() {
    let keypair = Keypair::from_seed(&[19; 32]);
    let signer = RoleSigner::new(AuthorityRole::Checkpoint, Arc::new(keypair.clone()));
    let checkpoint = build_checkpoint_with_previous_at(
        7,
        40,
        42,
        &[
            b"receipt-40".to_vec(),
            b"receipt-41".to_vec(),
            b"receipt-42".to_vec(),
        ],
        CheckpointSigningContext {
            signer: CheckpointSigner::new(&signer).test_expect("checkpoint signer"),
            issued_at: UnixMillis::new(1_775_137_800_000),
        },
        None,
        &[],
    )
    .test_expect("checkpoint");
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Checkpoint, keypair.public_key())])
        .test_expect("pinned checkpoint key");
    validate_checkpoint(&checkpoint, &keys).test_expect("kernel checkpoint verifies");

    let body = &checkpoint.body;
    let mut statement = Web3CheckpointStatement {
        schema: CHIO_CHECKPOINT_STATEMENT_SCHEMA.to_string(),
        checkpoint_seq: body.checkpoint_seq,
        batch_start_seq: body.batch_start_seq,
        batch_end_seq: body.batch_end_seq,
        tree_size: body.tree_size as u64,
        merkle_root: body.merkle_root,
        issued_at: body.issued_at,
        previous_checkpoint_sha256: body.previous_checkpoint_sha256.clone(),
        chain_root: body.chain_root,
        signer: keypair.public_key().id(),
        signature: checkpoint.signature.clone(),
    };
    let (outcome, _) = sign_wrapped(
        &signer,
        CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &checkpoint_statement_body(&statement),
    )
    .test_expect("statement signature");
    statement.signature = outcome.signature;

    verify_checkpoint_statement(&statement, &keypair.public_key().id(), &keys)
        .test_expect("statement verifies under the pinned Checkpoint key");
    ensure_checkpoint_statement_matches_kernel(&statement, &checkpoint)
        .test_expect("statement covers every signed kernel field");

    let mut moved = statement.clone();
    moved.tree_size += 1;
    assert!(ensure_checkpoint_statement_matches_kernel(&moved, &checkpoint).is_err());

    // The kernel body and the Web3 statement now sign the same preimage, so
    // the kernel signature also verifies as the statement's, and only for
    // the fields it covers.
    let mut borrowed = statement;
    borrowed.signature = checkpoint.signature.clone();
    verify_checkpoint_statement(&borrowed, &keypair.public_key().id(), &keys)
        .test_expect("kernel signature covers the statement preimage");
    borrowed.tree_size += 1;
    assert!(verify_checkpoint_statement(&borrowed, &keypair.public_key().id(), &keys).is_err());
}

#[test]
fn functions_verification_rejects_request_id_and_chain_mismatches() {
    let request = sample_functions_request();
    let mut response = matching_functions_response(&request);
    response.request_id = "chio.functions.eip155-8453.other".to_string();

    let id_error = assess_functions_verification(&request, &response);
    assert!(id_error.is_err());
    let id_message = id_error
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(id_message.contains("does not match request"));

    let mut response = matching_functions_response(&request);
    response.target_chain_id = "eip155:1".to_string();

    let chain_error = assess_functions_verification(&request, &response);
    assert!(chain_error.is_err());
    let chain_message = chain_error
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(chain_message.contains("does not match request chain"));
}

fn sample_functions_request() -> PreparedFunctionsVerificationRequest {
    let policy = FunctionsVerificationPolicy {
        max_batch_receipts: 4,
        max_request_size_bytes: 4096,
        max_callback_gas_limit: 300_000,
        max_return_bytes: 128,
        max_notional_value_usd_cents: 10_000,
        allow_direct_fund_release: false,
        require_receipt_event_log: true,
        challenge_window_secs: 600,
    };
    let receipt_batch_root = sha256(b"functions-batch-root");
    let request_payload_sha256 = sha256(b"functions-request-payload");

    PreparedFunctionsVerificationRequest {
        request_id: "chio.functions.eip155-8453.abcdef1234567890".to_string(),
        target: ChainlinkFunctionsTarget {
            chain_id: "eip155:8453".to_string(),
            router_address: "0x1000000000000000000000000000000000000001".to_string(),
            consumer_address: "0x1000000000000000000000000000000000000002".to_string(),
            don_id: "fun-base-mainnet".to_string(),
            subscription_id: 42,
            callback_gas_limit: 250_000,
        },
        purpose: FunctionsVerificationPurpose::AnchorAuditBatch,
        receipt_count: 2,
        request_size_bytes: 256,
        receipt_batch_root,
        batch_items: Vec::new(),
        request_payload_sha256,
        max_notional_value_usd_cents: 1_000,
        policy,
        note: None,
    }
}

fn matching_functions_response(
    request: &PreparedFunctionsVerificationRequest,
) -> FunctionsVerificationResponse {
    FunctionsVerificationResponse {
        request_id: request.request_id.clone(),
        target_chain_id: request.target.chain_id.clone(),
        status: FunctionsFallbackStatus::Verified,
        verified_receipt_count: request.receipt_count,
        returned_bytes: 32,
        receipt_batch_root: request.receipt_batch_root,
        result_payload_sha256: Hash::zero(),
        executed_at: 1_775_138_000,
        note: None,
    }
}
