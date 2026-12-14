use chio_core::canonical_json_bytes;
use chio_core::crypto::{sha256_hex, sign_wrapped_for_identity};
use chio_core::merkle::MerkleTree;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::web3::anchors::{
    checkpoint_statement_body, verify_anchor_inclusion_proof, Web3ChainAnchorRecord,
    Web3CheckpointStatement, Web3ReceiptInclusion, CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA,
    CHIO_CHECKPOINT_STATEMENT_SCHEMA,
};
use chio_core::web3::identity::{
    SignedWeb3IdentityBinding, Web3IdentityBindingCertificate, Web3KeyBindingPurpose,
    CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
};

use super::*;

fn signed_binding(config: &SettlementChainConfig) -> SignedWeb3IdentityBinding {
    let id = operator_pins().subject;
    let certificate = Web3IdentityBindingCertificate {
        schema: CHIO_KEY_BINDING_CERTIFICATE_SCHEMA.to_owned(),
        chio_identity: format!("did:chio:{id}"),
        chio_key: id,
        chain_scope: vec![config.chain_id.clone()],
        purpose: vec![Web3KeyBindingPurpose::Anchor],
        settlement_address: config.operator_address.clone(),
        issued_at: OBSERVED_AT,
        expires_at: OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS,
        nonce: "finding-anchor-binding".to_owned(),
    };
    let role = AuthorityRole::Subject;
    let pinned = fixture_keys()
        .resolve(role, &id)
        .test_expect("enrolled operator Subject");
    let signer = RoleSigner::new(role, Arc::new(Keypair::from_seed(&[7; 32])));
    let (outcome, _) = sign_wrapped_for_identity(
        &signer,
        &pinned,
        CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
        &certificate,
    )
    .test_expect("operator signs its anchor binding");
    SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    }
}

fn sign_checkpoint(statement: &mut Web3CheckpointStatement) {
    let role = AuthorityRole::Checkpoint;
    let pinned = fixture_keys()
        .resolve(role, &operator_pins().checkpoint)
        .test_expect("enrolled operator Checkpoint key");
    let signer = RoleSigner::new(role, Arc::new(Keypair::from_seed(&[19; 32])));
    let (outcome, _) = sign_wrapped_for_identity(
        &signer,
        &pinned,
        CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &checkpoint_statement_body(statement),
    )
    .test_expect("checkpoint signs");
    statement.signature = outcome.signature;
}

fn signed_receipt(
    server: &str,
    tool: &str,
    parameters: serde_json::Value,
    timestamp: u64,
) -> ChioReceipt {
    let action = ToolCallAction::from_parameters(parameters).test_expect("anchor action");
    let body = ChioReceiptBody {
        id: "finding-anchor-request".to_owned(),
        timestamp,
        capability_id: "cap-finding-anchor".to_owned(),
        tool_server: server.to_owned(),
        tool_name: tool.to_owned(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"finding anchor result"),
        policy_hash: sha256_hex(b"finding anchor policy"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: Default::default(),
        tenant_id: None,
        signer: operator_pins().receipt,
        subject: None,
    };
    let signer = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[17; 32])),
    );
    ChioReceipt::sign(body, &signer).test_expect("anchor receipt signs")
}

fn anchor_proof(receipt: ChioReceipt) -> AnchorInclusionProof {
    let config = sample_config();
    // The batch commits to the entire signed envelope. The publication
    // digest separately commits to the checkpoint body.
    let bytes = canonical_json_bytes(&receipt).test_expect("signed receipt serializes");
    let tree = MerkleTree::from_leaves(&[bytes]).test_expect("anchor tree builds");
    let merkle_root = tree.root();
    let checkpoint_seq = 1_042;
    let mut statement = Web3CheckpointStatement {
        schema: CHIO_CHECKPOINT_STATEMENT_SCHEMA.to_owned(),
        checkpoint_seq,
        batch_start_seq: 104_101,
        batch_end_seq: 104_101,
        tree_size: 1,
        merkle_root,
        issued_at: TRUSTED_NOW - 10,
        previous_checkpoint_sha256: None,
        chain_root: None,
        signer: operator_pins().checkpoint,
        // Excluded by checkpoint_statement_body and replaced before use.
        signature: receipt.signature.clone(),
    };
    sign_checkpoint(&mut statement);
    let proof = AnchorInclusionProof {
        schema: CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA.to_owned(),
        receipt,
        receipt_inclusion: Web3ReceiptInclusion {
            checkpoint_seq,
            merkle_root,
            proof: tree
                .inclusion_proof(0)
                .test_expect("anchor inclusion proof"),
        },
        checkpoint_statement: statement,
        key_binding_certificate: signed_binding(&config),
        chain_anchor: Some(Web3ChainAnchorRecord {
            chain_id: config.chain_id,
            contract_address: config.anchor_registry_contract,
            operator_address: config.operator_address,
            tx_hash: chain_hash(0xaa),
            block_number: 21_000_001,
            block_hash: chain_hash(0xbc),
            operator_key_id: operator_pins().subject,
            operator_epoch: 1,
            anchored_merkle_root: merkle_root,
            anchored_checkpoint_seq: checkpoint_seq,
        }),
        bitcoin_anchor: None,
        super_root_inclusion: None,
    };
    verify_anchor_inclusion_proof(&proof, &operator_pins(), fixture_keys())
        .test_expect("anchor verifies under all three independently pinned roles");
    proof
}

pub(super) fn sample_anchor_proof() -> AnchorInclusionProof {
    anchor_proof(signed_receipt(
        "chio-settle",
        "release_escrow",
        serde_json::json!({
            "to": "0x2222222222222222222222222222222222222222",
            "amount": 150,
            "currency": "USDC",
        }),
        TRUSTED_NOW - 20,
    ))
}

fn finding_anchor(parameters: serde_json::Value, timestamp: u64) -> AnchorInclusionProof {
    anchor_proof(signed_receipt(
        FINDING_ENFORCEMENT_ANCHOR_TOOL_SERVER,
        FINDING_ENFORCEMENT_ANCHOR_TOOL_NAME,
        parameters,
        timestamp,
    ))
}

pub(super) fn enforcement_anchor_proof(
    verified: &VerifiedFindingEnforcement,
) -> AnchorInclusionProof {
    finding_anchor(
        finding_enforcement_anchor_parameters(verified),
        TRUSTED_NOW - 20,
    )
}

// Root publication precedes impairment admission. Authenticate the signed
// artifact without claiming that its collateral is available for dispatch.
pub(super) fn artifact_anchor_proof_at(timestamp: u64) -> AnchorInclusionProof {
    let (artifact, _) = default_pair();
    chio_finding::verify_signed_challenge_enforcement(
        &artifact,
        &default_pins().finalization_authority,
        fixture_keys(),
    )
    .test_expect("publisher verifies the enforcement under its retained finalizer");
    finding_anchor(
        finding_enforcement_anchor_parameters_for_artifact(&artifact)
            .test_expect("anchored enforcement body references"),
        timestamp,
    )
}

#[test]
fn a_resigned_receipt_requires_new_inclusion_but_a_resigned_checkpoint_keeps_its_digest() {
    let mut proof = sample_anchor_proof();
    let digest =
        finding_anchor_checkpoint_statement_sha256(&proof).test_expect("checkpoint digest");
    let signature = proof.checkpoint_statement.signature.clone();
    sign_checkpoint(&mut proof.checkpoint_statement);
    assert_ne!(signature, proof.checkpoint_statement.signature);
    verify_anchor_inclusion_proof(&proof, &operator_pins(), fixture_keys())
        .test_expect("the new signature authenticates the same checkpoint");
    assert_eq!(
        digest,
        finding_anchor_checkpoint_statement_sha256(&proof).test_expect("resigned digest")
    );

    let replacement = sample_anchor_proof();
    assert_eq!(
        canonical_json_bytes(&proof.receipt.body()).test_expect("original body"),
        canonical_json_bytes(&replacement.receipt.body()).test_expect("replacement body")
    );
    assert_ne!(proof.receipt.signature, replacement.receipt.signature);
    assert_ne!(
        proof.receipt_inclusion.merkle_root,
        replacement.receipt_inclusion.merkle_root
    );
    assert_ne!(
        digest,
        finding_anchor_checkpoint_statement_sha256(&replacement).test_expect("replacement digest")
    );
    proof.receipt = replacement.receipt;
    assert_eq!(
        verify_anchor_inclusion_proof(&proof, &operator_pins(), fixture_keys()),
        Err(chio_core::Web3ContractError::InvalidProof(
            "receipt inclusion Merkle proof verification failed".to_owned(),
        ))
    );
}

#[test]
fn a_valid_anchor_proof_cannot_select_its_operator_keys() {
    struct Missing(AuthorityRole);
    impl RoleKeyResolver for Missing {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            if role == self.0 {
                return None;
            }
            fixture_keys().resolve(role, id)
        }
    }

    let proof = sample_anchor_proof();
    for role in [
        AuthorityRole::Subject,
        AuthorityRole::Receipt,
        AuthorityRole::Checkpoint,
    ] {
        assert_eq!(
            verify_anchor_inclusion_proof(&proof, &operator_pins(), &Missing(role)),
            Err(chio_core::Web3ContractError::UnresolvedSigner { role })
        );
    }
    let pins = operator_pins();
    let other = seller_keypair().public_key().id();
    for changed in [
        Web3OperatorPins {
            subject: other,
            ..pins
        },
        Web3OperatorPins {
            receipt: other,
            ..pins
        },
        Web3OperatorPins {
            checkpoint: other,
            ..pins
        },
    ] {
        assert_eq!(
            verify_anchor_inclusion_proof(&proof, &changed, fixture_keys()),
            Err(chio_core::Web3ContractError::SignerKeyMismatch)
        );
    }
}
