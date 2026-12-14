use super::support::*;
use std::sync::{Arc, Mutex};

use chio_agent_web_interop::{
    verify_agent_web_interop_with_trust_and_consume_replays, AgentWebReplayEntry,
    AgentWebReplayScope, AgentWebReplayStore, AgentWebReplayStoreError, AgentWebVerifierTrust,
    InMemoryAgentWebReplayStore,
};
use chio_core_types::{Keypair, PublicKey, Signature, SIGNATURE_LEN};
use chio_test_support::prelude::*;
use serde_json::json;

#[derive(Debug, Default)]
struct CapturingReplayStore {
    entries: Mutex<Vec<AgentWebReplayEntry>>,
}

impl AgentWebReplayStore for CapturingReplayStore {
    fn check_and_insert(
        &self,
        _now_unix_seconds: u64,
        entries: &[AgentWebReplayEntry],
    ) -> Result<(), AgentWebReplayStoreError> {
        let mut captured = self.entries.lock().map_err(|_| {
            AgentWebReplayStoreError::Unavailable("capture store lock poisoned".to_string())
        })?;
        captured.extend_from_slice(entries);
        Ok(())
    }
}

fn agent_web_trust_with_role_keys(
    passport_keys: Vec<PublicKey>,
    kernel_keys: Vec<PublicKey>,
    replay_store: Option<Arc<dyn AgentWebReplayStore>>,
    now_unix_seconds: u64,
) -> AgentWebVerifierTrust {
    let mut trust = AgentWebVerifierTrust::new()
        .with_trusted_passport_signer_keys(passport_keys)
        .with_standard_webhooks_secret_for(
            STANDARD_WEBHOOKS_WEBHOOK_ID,
            STANDARD_WEBHOOKS_VERIFIER_SECRET.to_vec(),
        )
        .with_standard_webhooks_replay_window(now_unix_seconds, STANDARD_WEBHOOKS_MAX_AGE_SECONDS)
        .with_trusted_receipt_kernel_keys(kernel_keys);
    if let Some(store) = replay_store {
        trust = trust.with_standard_webhooks_replay_store(store);
    }
    trust
}

fn default_role_keys() -> (PublicKey, PublicKey) {
    (
        transaction_passport_keypair().public_key(),
        agent_web_fixture_kernel_keypair().public_key(),
    )
}

/// Drops every proof envelope node, and the edges that touch one, from the
/// evidence graph, then re-pins and re-signs the passport.
fn drop_agent_web_envelope_nodes(bundle: &mut chio_agent_web_interop::AgentWebInteropBundle) {
    let mut graph: serde_json::Value = serde_json::from_slice(&bundle.evidence_graph_bytes)
        .test_expect("Agent Web evidence graph parses");
    let nodes = graph["nodes"]
        .as_array_mut()
        .test_expect("Agent Web evidence graph has nodes");
    let envelope_ids = nodes
        .iter()
        .filter(|node| node["role"].as_str() == Some("agent-web-proof-envelope"))
        .filter_map(|node| node["id"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(!envelope_ids.is_empty());
    nodes.retain(|node| node["role"].as_str() != Some("agent-web-proof-envelope"));
    graph["edges"]
        .as_array_mut()
        .test_expect("Agent Web evidence graph has edges")
        .retain(|edge| {
            ["from", "to"].iter().all(|endpoint| {
                edge[*endpoint]
                    .as_str()
                    .is_none_or(|id| !envelope_ids.iter().any(|envelope| envelope == id))
            })
        });
    bundle.evidence_graph_bytes = json_bytes(graph);
    bundle.passport.evidence_graph_sha256 =
        chio_core_types::sha256_hex(&bundle.evidence_graph_bytes);
    sign_transaction_passport(&mut bundle.passport);
}


fn replay_entry(webhook_id: &str, expires_at_unix_seconds: u64) -> AgentWebReplayEntry {
    replay_entry_in_scope(1, webhook_id, expires_at_unix_seconds)
}

fn replay_entry_in_scope(
    scope_seed: u8,
    webhook_id: &str,
    expires_at_unix_seconds: u64,
) -> AgentWebReplayEntry {
    let replay_scope = AgentWebReplayScope::parse(format!("{scope_seed:064x}"))
        .test_expect("fixture replay scope parses");
    AgentWebReplayEntry::new(replay_scope, webhook_id, expires_at_unix_seconds)
        .test_expect("fixture replay entry validates")
}

#[test]
fn published_agent_web_schemas_accept_supported_projection_fixtures() {
    let envelope_schema =
        read_workspace_json("spec/schemas/chio-agent-web/v1/proof-envelope.schema.json");
    let manifest_schema = read_workspace_json(
        "spec/schemas/chio-agent-web/v1/external-projection-manifest.schema.json",
    );

    for relative_path in agent_web_envelope_or_manifest_paths(
        "fixtures/proof-room/agent-web/valid-webhook-cloudevents",
    ) {
        if relative_path.ends_with("-envelope.json") {
            assert_schema_accepts_fixture(&envelope_schema, &relative_path);
        } else {
            assert_schema_accepts_fixture(&manifest_schema, &relative_path);
        }
    }
}

#[test]
fn published_proof_envelope_schema_requires_scope_and_unique_receipts() {
    let envelope_schema =
        read_workspace_json("spec/schemas/chio-agent-web/v1/proof-envelope.schema.json");
    let envelope_path = agent_web_envelope_or_manifest_paths(
        "fixtures/proof-room/agent-web/valid-webhook-cloudevents",
    )
    .into_iter()
    .find(|path| path.ends_with("-envelope.json"))
    .test_expect("Agent Web fixture contains a proof envelope");
    let envelope = read_workspace_json(&envelope_path);

    assert_schema_accepts_value(&envelope_schema, &envelope, "scope-bound v1 proof envelope");

    let mut missing_scope = envelope.clone();
    missing_scope
        .as_object_mut()
        .test_expect("proof envelope is an object")
        .remove("agent_web_passport_scope_sha256");
    assert_schema_rejects_value(
        &envelope_schema,
        &missing_scope,
        "v1 proof envelope without a passport scope digest",
    );

    for (label, invalid_ref) in [
        ("receipt node id", "receipt-node-agent-web-webhook-allow"),
        (
            "receipt digest",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "receipt artifact path",
            "receipts/receipt-agent-web-webhook-allow.json",
        ),
        ("uppercase receipt ref", "receipt-agent-web-Webhook-allow"),
    ] {
        let mut invalid_receipt_ref = envelope.clone();
        invalid_receipt_ref["receipt_refs"] = json!([invalid_ref]);
        assert_schema_rejects_value(
            &envelope_schema,
            &invalid_receipt_ref,
            &format!("v1 proof envelope with {label}"),
        );
    }

    let mut duplicate_receipts = envelope;
    let receipt_ref = duplicate_receipts["receipt_refs"][0]
        .as_str()
        .test_expect("proof envelope has a receipt ref")
        .to_string();
    duplicate_receipts["receipt_refs"] = json!([receipt_ref, receipt_ref]);
    assert_schema_rejects_value(
        &envelope_schema,
        &duplicate_receipts,
        "v1 proof envelope with duplicate receipt references",
    );

    for invalid_receipt_ref in [
        "receipt-agent-web-UPPERCASE",
        "receipt-agent-web-valid/../../artifact",
        "receipt-node-id",
    ] {
        let mut noncanonical_receipt = read_workspace_json(&envelope_path);
        noncanonical_receipt["receipt_refs"] = json!([invalid_receipt_ref]);
        assert_schema_rejects_value(
            &envelope_schema,
            &noncanonical_receipt,
            "v1 proof envelope with a noncanonical receipt reference",
        );
    }
}

#[test]
fn verifier_refuses_unsupported_envelope_schema() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    relabel_agent_web_envelopes(&mut bundle, "chio.agent-web-proof-envelope.v2");

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("an envelope outside the supported schema must be refused");

    assert_eq!(
        error.to_string(),
        "invalid evidence graph artifact: unsupported evidence graph node schema: chio.agent-web-proof-envelope.v2"
    );
}

#[test]
fn verifier_refuses_unsupported_envelope_payload_schema() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_envelope_artifact(
        &mut bundle,
        "standard-webhooks-envelope.json",
        |envelope| {
            envelope["schema"] = json!("chio.agent-web-proof-envelope.v2");
        },
    );

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("the graph schema cannot authorize an unsupported envelope payload");

    assert_eq!(
        error.to_string(),
        "invalid Agent Web artifact standard-webhooks-envelope.json: unsupported schema: chio.agent-web-proof-envelope.v2"
    );
}

#[test]
fn verifier_refuses_envelope_without_passport_scope() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_envelope_artifact(
        &mut bundle,
        "standard-webhooks-envelope.json",
        |envelope| {
            envelope
                .as_object_mut()
                .test_expect("proof envelope is an object")
                .remove("agent_web_passport_scope_sha256");
        },
    );

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("an unscoped envelope must fail structural validation");
    let chio_transaction_passport::TransactionPassportError::Input(input) = error else {
        panic!("expected a structural decoding error, got {error}");
    };
    assert_eq!(
        input.code(),
        "urn:chio:error:attest:signed-json-invalid-shape"
    );
    let source = std::error::Error::source(&input)
        .and_then(std::error::Error::source)
        .test_expect("decoding error retains its source");
    assert_eq!(
        source.to_string(),
        "missing field `agent_web_passport_scope_sha256`"
    );
}

#[test]
fn agent_web_interop_rejects_tampered_transaction_passport_signature() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    bundle.passport.signature = Signature::from_bytes(&[0; SIGNATURE_LEN])
        .test_expect("placeholder signature has the suite length");

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("Agent Web verifier must reject a forged passport root");

    assert!(error
        .to_string()
        .contains("transaction passport signature invalid"));
}

#[test]
fn agent_web_interop_rejects_valid_passport_signature_from_untrusted_signer() {
    let bundle = agent_web_bundle(AgentWebCase::Valid);
    let (_, kernel_key) = default_role_keys();
    let trust = agent_web_trust_with_role_keys(
        vec![Keypair::from_seed(&[19; 32]).public_key()],
        vec![kernel_key],
        Some(Arc::new(InMemoryAgentWebReplayStore::new())),
        STANDARD_WEBHOOKS_VERIFIER_NOW,
    );

    let error = chio_agent_web_interop::verify_agent_web_interop_with_trust(&bundle, &trust)
        .test_expect_err("a cryptographically valid passport still requires a trusted signer");

    assert!(error
        .to_string()
        .contains("transaction passport signer is not trusted"));
}

#[test]
fn agent_web_interop_rejects_passport_and_kernel_role_overlap() {
    let bundle = agent_web_bundle(AgentWebCase::Valid);
    let (passport_key, _) = default_role_keys();
    let trust = agent_web_trust_with_role_keys(
        vec![passport_key.clone()],
        vec![passport_key],
        Some(Arc::new(InMemoryAgentWebReplayStore::new())),
        STANDARD_WEBHOOKS_VERIFIER_NOW,
    );

    let error = chio_agent_web_interop::verify_agent_web_interop_with_trust(&bundle, &trust)
        .test_expect_err("passport and kernel signer authority must be separated");

    assert!(error
        .to_string()
        .contains("Agent Web passport and kernel signer roles overlap"));
}

#[test]
fn agent_web_interop_rejects_non_content_addressed_envelope_id() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_json_artifact(&mut bundle, "standard-webhooks-envelope.json", |envelope| {
        envelope["envelope_id"] = json!("agent-web-envelope-standard-webhooks-valid");
    });

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("Agent Web envelope id must be content-addressed");

    assert!(error
        .to_string()
        .contains("Agent Web envelope id is not content-addressed"));
}

#[test]
fn agent_web_interop_rejects_passport_issuance_transplant() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    bundle.passport.issued_at = "2026-06-10T00:00:01Z".to_string();
    sign_transaction_passport(&mut bundle.passport);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("sidecar envelopes must bind the passport issuance fields");

    assert!(error
        .to_string()
        .contains("Agent Web envelope passport scope mismatch"));
}

#[test]
fn agent_web_interop_rejects_claim_set_transplant() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_json_artifact(&mut bundle, "claim-set.json", |claim_set| {
        claim_set["issued_at"] = json!("2026-06-10T00:00:01Z");
    });
    bundle.passport.claim_set_sha256 = chio_core_types::sha256_hex(
        bundle
            .artifacts
            .get("claim-set.json")
            .test_expect("Agent Web claim set exists"),
    );
    sign_transaction_passport(&mut bundle.passport);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("sidecar envelopes must bind the passport claim-set digest");

    assert!(error
        .to_string()
        .contains("Agent Web envelope passport scope mismatch"));
}

#[test]
fn agent_web_interop_rejects_duplicate_projection_id() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    let mut duplicate_manifest: serde_json::Value = serde_json::from_slice(
        bundle
            .artifacts
            .get("standard-webhooks-manifest.json")
            .test_expect("standard webhooks manifest exists"),
    )
    .test_expect("standard webhooks manifest parses");
    duplicate_manifest["copy_limitations"] =
        json!(["A second artifact cannot reuse an existing projection identifier."]);
    append_agent_web_json_artifact(
        &mut bundle,
        "duplicate-standard-webhooks-manifest.json",
        "external-projection-manifest",
        "chio.agent-web.external-projection-manifest.v1",
        duplicate_manifest,
    );

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("projection identifiers must resolve to exactly one manifest");

    assert!(error
        .to_string()
        .contains("duplicate Agent Web projection id: projection-standard-webhooks-valid"));
}

#[test]
fn agent_web_interop_rejects_ambiguous_same_role_receipt_alias() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    append_agent_web_json_artifact(
        &mut bundle,
        "alternate/receipt-agent-web-webhook-allow.json",
        "receipt",
        "chio.receipt.v1",
        json!({
            "schema": "chio.receipt.v1",
            "id": "alternate-receipt-agent-web-webhook-allow"
        }),
    );

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("same-role graph aliases must resolve unambiguously");

    assert!(error
        .to_string()
        .contains("ambiguous evidence graph alias for role Receipt"));
}

#[test]
fn agent_web_interop_rejects_required_signature_with_none_algorithm() {
    let bundle = agent_web_bundle(AgentWebCase::RequiredSignatureAlgorithmNone);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("required external signature must name a signature algorithm");

    assert!(error
        .to_string()
        .contains("Agent Web required signature cannot use none algorithm"));
}

#[test]
fn agent_web_interop_rejects_unused_signature_algorithm() {
    let bundle = agent_web_bundle(AgentWebCase::UnusedSignatureAlgorithmPresent);

    let error = verify_agent_web_interop(&bundle).test_expect_err(
        "signature algorithm must not be present when no external signature is required",
    );

    assert!(error
        .to_string()
        .contains("Agent Web signature algorithm present without external signature requirement"));
}

#[test]
fn agent_web_interop_rejects_unsupported_claim_without_limitation() {
    let bundle = agent_web_bundle(AgentWebCase::UnsupportedClaimNotLimited);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("unsupported external claim must be explicitly limited");

    assert!(error.to_string().contains(
        "missing Agent Web unsupported authority limitation: claim.external.webhook_signature_is_chio_authority"
    ));
}

#[test]
fn in_memory_replay_store_closes_forward_prune_clock_rollback_window() {
    let store = InMemoryAgentWebReplayStore::new();
    store
        .check_and_insert(10, &[replay_entry("used", 20)])
        .test_expect("initial replay marker reserves");
    store
        .check_and_insert(21, &[replay_entry("forward", 30)])
        .test_expect("forward observation prunes the expired marker");

    let error = store
        .check_and_insert(20, &[replay_entry("used", 40)])
        .test_expect_err("clock rollback rejects reuse of the pruned id");
    assert!(matches!(
        error,
        AgentWebReplayStoreError::Unavailable(message)
            if message.contains("clock rollback detected")
    ));

    store
        .check_and_insert(21, &[replay_entry("used", 40)])
        .test_expect("a clock caught up to the high-water may reserve the reclaimed id");
}

#[test]
fn in_memory_replay_store_advances_clock_on_replay_and_preserves_batch_atomicity() {
    let store = InMemoryAgentWebReplayStore::new();
    store
        .check_and_insert(10, &[replay_entry("conflict", 100)])
        .test_expect("conflict marker seeds");

    let error = store
        .check_and_insert(
            50,
            &[replay_entry("fresh", 100), replay_entry("conflict", 100)],
        )
        .test_expect_err("later replay conflict rejects the batch");
    assert_eq!(
        error,
        AgentWebReplayStoreError::Replayed("conflict".to_string())
    );
    let rollback_error = store
        .check_and_insert(49, &[])
        .test_expect_err("even an empty operation fails closed during rollback");
    assert!(matches!(
        rollback_error,
        AgentWebReplayStoreError::Unavailable(message)
            if message.contains("clock rollback detected")
    ));
    store
        .check_and_insert(50, &[replay_entry("fresh", 100)])
        .test_expect("failed batch did not partially reserve its fresh id");
}

#[test]
fn in_memory_replay_store_rejects_expired_input_and_preserves_exact_boundary() {
    let store = InMemoryAgentWebReplayStore::new();
    let error = store
        .check_and_insert(10, &[replay_entry("fresh", 20), replay_entry("expired", 9)])
        .test_expect_err("an already expired marker rejects the whole batch");
    assert!(matches!(
        error,
        AgentWebReplayStoreError::Unavailable(message)
            if message.contains("replay expiry")
    ));
    store
        .check_and_insert(10, &[replay_entry("fresh", 20)])
        .test_expect("invalid batch did not reserve its valid prefix");
    store
        .check_and_insert(10, &[replay_entry("boundary", 10)])
        .test_expect("expiry equality is accepted");
    let error = store
        .check_and_insert(10, &[replay_entry("boundary", 20)])
        .test_expect_err("expiry equality remains reserved through the current second");
    assert_eq!(
        error,
        AgentWebReplayStoreError::Replayed("boundary".to_string())
    );
    store
        .check_and_insert(11, &[replay_entry("boundary", 20)])
        .test_expect("the marker becomes reclaimable after its exact expiry boundary");
}

#[test]
fn replay_scope_and_webhook_id_inputs_are_strictly_validated() {
    for invalid_scope in [
        "a".repeat(63),
        "A".repeat(64),
        "g".repeat(64),
        "a".repeat(65),
    ] {
        let error = AgentWebReplayScope::parse(invalid_scope)
            .test_expect_err("invalid replay scope rejects");
        assert!(matches!(
            error,
            AgentWebReplayStoreError::Unavailable(message)
                if message.contains("64 lowercase hexadecimal")
        ));
    }

    let replay_scope =
        AgentWebReplayScope::parse("a".repeat(64)).test_expect("valid replay scope parses");
    for invalid_id in [String::new(), "contains space".to_string(), "x".repeat(513)] {
        let error = AgentWebReplayEntry::new(replay_scope.clone(), invalid_id, 20)
            .test_expect_err("invalid webhook id rejects");
        assert!(matches!(error, AgentWebReplayStoreError::Unavailable(_)));
    }
}

#[test]
fn in_memory_replay_store_scopes_ids_to_authenticated_sender_and_endpoint() {
    let store = InMemoryAgentWebReplayStore::new_with_capacity(4, 2)
        .test_expect("positive capacities construct");
    store
        .check_and_insert(10, &[replay_entry_in_scope(1, "shared", 20)])
        .test_expect("first scope reserves id");
    store
        .check_and_insert(10, &[replay_entry_in_scope(2, "shared", 20)])
        .test_expect("second authenticated scope may reuse id");

    let error = store
        .check_and_insert(10, &[replay_entry_in_scope(1, "shared", 20)])
        .test_expect_err("same scope still rejects replay");
    assert_eq!(
        error,
        AgentWebReplayStoreError::Replayed("shared".to_string())
    );
}

#[test]
fn in_memory_replay_capacity_is_atomic_and_never_evicts_live_markers() {
    let store = InMemoryAgentWebReplayStore::new_with_capacity(2, 1)
        .test_expect("positive capacities construct");
    store
        .check_and_insert(10, &[replay_entry_in_scope(1, "one", 20)])
        .test_expect("first marker reserves");
    let per_scope_error = store
        .check_and_insert(10, &[replay_entry_in_scope(1, "two", 20)])
        .test_expect_err("per-scope capacity rejects");
    assert!(matches!(
        per_scope_error,
        AgentWebReplayStoreError::Unavailable(message)
            if message.contains("per-scope live-entry capacity")
    ));
    let replay_error = store
        .check_and_insert(10, &[replay_entry_in_scope(1, "one", 20)])
        .test_expect_err("capacity denial did not evict existing marker");
    assert_eq!(
        replay_error,
        AgentWebReplayStoreError::Replayed("one".to_string())
    );
    store
        .check_and_insert(10, &[replay_entry_in_scope(2, "two", 20)])
        .test_expect("second scope fills global capacity");
    let global_error = store
        .check_and_insert(10, &[replay_entry_in_scope(3, "three", 20)])
        .test_expect_err("global capacity rejects");
    assert!(matches!(
        global_error,
        AgentWebReplayStoreError::Unavailable(message)
            if message.contains("global live-entry capacity")
    ));

    store
        .check_and_insert(21, &[replay_entry_in_scope(3, "three", 30)])
        .test_expect("expired markers free capacity");

    let atomic_store = InMemoryAgentWebReplayStore::new_with_capacity(1, 1)
        .test_expect("positive capacities construct");
    atomic_store
        .check_and_insert(
            10,
            &[
                replay_entry_in_scope(1, "batch-one", 20),
                replay_entry_in_scope(2, "batch-two", 20),
            ],
        )
        .test_expect_err("oversized batch rejects atomically");
    atomic_store
        .check_and_insert(10, &[replay_entry_in_scope(1, "batch-one", 20)])
        .test_expect("failed oversized batch reserved no prefix");
}

#[test]
fn in_memory_replay_capacity_rejects_zero_or_inverted_limits() {
    for (global_capacity, per_scope_capacity) in [(0, 1), (1, 0), (1, 2)] {
        let error =
            InMemoryAgentWebReplayStore::new_with_capacity(global_capacity, per_scope_capacity)
                .test_expect_err("invalid capacities reject");
        assert!(matches!(error, AgentWebReplayStoreError::Unavailable(_)));
    }
}

include!("projection_tests.rs");

#[test]
fn unsigned_projection_or_empty_envelope_list_cannot_grant_claims() {
    // An unsigned projection: the envelope carries no sidecar signature, and
    // the D2 refusal stops it before any claim is mapped.
    let bundle = agent_web_bundle(AgentWebCase::Valid);
    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("an unsigned projection must not grant claims");
    let chio_transaction_passport::TransactionPassportError::AgentWebSignatureInvalid(message) =
        &error
    else {
        panic!("expected the signature class, got {error}");
    };
    assert!(
        message.contains("is retired signed evidence (D2)"),
        "{message}"
    );

    // An empty envelope list: with every envelope node dropped from the
    // evidence graph, no projection is left to report.
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    drop_agent_web_envelope_nodes(&mut bundle);
    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("an empty envelope list must not grant claims");
    assert!(
        error
            .to_string()
            .contains("missing Agent Web proof envelope"),
        "{error}"
    );
}

// #2054: every former case, valid or not, must fail closed now that no
// proof envelope can authenticate a projection.
#[test]
fn no_agent_web_case_reaches_a_verified_report() {
    for case in [
        AgentWebCase::Valid,
        AgentWebCase::ExternalDigestMismatch,
        AgentWebCase::UnsupportedClaimNotLimited,
        AgentWebCase::RequiredExternalAuthorityClaim,
        AgentWebCase::SidecarClaimMarkedNative,
        AgentWebCase::MissingRequiredSignature,
        AgentWebCase::MalformedWebhookSignature,
        AgentWebCase::ForgedWebhookSignature,
        AgentWebCase::MissingWebhookTimestamp,
        AgentWebCase::StaleWebhookTimestamp,
        AgentWebCase::CloudEventsAuthorityClaimNotLimited,
        AgentWebCase::CloudEventsSpecVersionMismatch,
        AgentWebCase::GraphqlHttpDraftVersionMissing,
        AgentWebCase::GraphqlErrorsProjectedAsSuccess,
        AgentWebCase::GraphqlHttpFailedStatus,
        AgentWebCase::ExternalSubjectSchemaMismatch,
        AgentWebCase::McpAuthorityClaimNotLimited,
        AgentWebCase::A2aAuthorityClaimNotLimited,
        AgentWebCase::A2aFailedTaskState,
        AgentWebCase::MissingReceiptRef,
        AgentWebCase::BoundReceiptDenied,
        AgentWebCase::BoundReceiptUnsigned,
        AgentWebCase::BoundReceiptPolicyHashMismatch,
        AgentWebCase::BoundReceiptProducerServerMismatch,
        AgentWebCase::BoundReceiptProducerToolMismatch,
        AgentWebCase::BoundReceiptActionRefMismatch,
        AgentWebCase::BoundReceiptActionContentHashMismatch,
        AgentWebCase::BoundReceiptActionPassportIdMismatch,
        AgentWebCase::BoundReceiptActionPassportIssuerMismatch,
        AgentWebCase::BoundReceiptActionEnvelopeIdMismatch,
        AgentWebCase::BoundReceiptActionProjectionManifestMismatch,
        AgentWebCase::BoundReceiptActionSourceProtocolMismatch,
        AgentWebCase::BoundReceiptActionSourceProtocolVersionMismatch,
        AgentWebCase::MissingRequiredSidecarClaim,
        AgentWebCase::MissingManifestEdge,
        AgentWebCase::MissingExternalSubjectEdge,
        AgentWebCase::MissingReceiptEdge,
        AgentWebCase::UnboundRiskRef,
        AgentWebCase::RequiredSignatureAlgorithmNone,
        AgentWebCase::UnusedSignatureAlgorithmPresent,
        AgentWebCase::OpenApiProjection,
        AgentWebCase::OpenApiUnsupportedVersion,
        AgentWebCase::OpenApiReceiptRefMismatch,
        AgentWebCase::OpenApiFailedStatus,
        AgentWebCase::AcpClientProjection,
        AgentWebCase::AcpClientDenied,
        AgentWebCase::AcpCommerceProjection,
        AgentWebCase::AcpCommerceOrderContextDigestMismatch,
        AgentWebCase::AcpCommerceReceiptRefMismatch,
        AgentWebCase::AcpCommerceRefunded,
        AgentWebCase::AgUiProjection,
        AgentWebCase::AgUiDenied,
        AgentWebCase::BrowserAutomationProjection,
        AgentWebCase::BrowserAutomationReceiptRefMismatch,
        AgentWebCase::RpaProjection,
        AgentWebCase::EmailProjection,
        AgentWebCase::EmailMissingMessageDigest,
        AgentWebCase::CalendarProjection,
        AgentWebCase::CalendarTimeRangeMismatch,
        AgentWebCase::CalendarCreateTimeRangeMismatch,
        AgentWebCase::SlackProjection,
        AgentWebCase::SlackOkFalse,
        AgentWebCase::OAuth2Projection,
        AgentWebCase::OAuth2WrongObjectKind,
        AgentWebCase::OAuth2ReceiptRefMismatch,
        AgentWebCase::OpenIdConnectProjection,
        AgentWebCase::OpenIdConnectWrongObjectKind,
        AgentWebCase::OpenIdConnectReceiptRefMismatch,
        AgentWebCase::ScimProjection,
        AgentWebCase::ScimActiveLifecycleMissingReceiptRef,
        AgentWebCase::SpiffeProjection,
        AgentWebCase::SpiffeReceiptRefMissing,
        AgentWebCase::SpiffeTrustDomainContainsPath,
        AgentWebCase::KubernetesAdmissionProjection,
        AgentWebCase::KubernetesAdmissionUidMismatch,
        AgentWebCase::OciRefProjection,
        AgentWebCase::OciTagOnly,
        AgentWebCase::VcProjection,
        AgentWebCase::VcReceiptRefMissing,
        AgentWebCase::SdJwtVcProjection,
        AgentWebCase::SdJwtVcReceiptRefMissing,
        AgentWebCase::SigstoreProjection,
        AgentWebCase::SigstoreReceiptRefMissing,
        AgentWebCase::InTotoProjection,
        AgentWebCase::InTotoReceiptRefMissing,
        AgentWebCase::DsseProjection,
        AgentWebCase::SlsaProjection,
        AgentWebCase::SlsaUnverified,
        AgentWebCase::BbsProjection,
        AgentWebCase::BbsSelfAssertedVerified,
        AgentWebCase::BbsReceiptRefMissing,
        AgentWebCase::AsyncApiProjection,
        AgentWebCase::AsyncApiUnsupportedVersion,
        AgentWebCase::AsyncApiReceiptRefMismatch,
        AgentWebCase::Ap2Projection,
        AgentWebCase::Ap2TransactionContextDigestMismatch,
        AgentWebCase::Ap2DetachedOrder,
        AgentWebCase::Ap2ReceiptRefMismatch,
        AgentWebCase::X402Projection,
        AgentWebCase::X402AmountMismatch,
        AgentWebCase::X402AssetMismatch,
        AgentWebCase::X402DetachedOrder,
        AgentWebCase::X402ReceiptRefMismatch,
        AgentWebCase::X402Refunded,
    ] {
        assert!(
            verify_agent_web_interop(&agent_web_bundle(case)).is_err(),
            "{case:?} must fail closed"
        );
    }
}

#[test]
fn retired_envelope_refusal_consumes_no_replay_id() {
    let bundle = agent_web_bundle(AgentWebCase::Valid);
    let store = Arc::new(CapturingReplayStore::default());
    let trust = agent_web_fixture_trust().with_standard_webhooks_replay_store(store.clone());

    let error = verify_agent_web_interop_with_trust_and_consume_replays(&bundle, &trust)
        .test_expect_err("a refused bundle must not consume replay ids");

    assert!(
        error.to_string().contains("is retired signed evidence (D2)"),
        "{error}"
    );
    assert_eq!(
        store.entries.lock().test_expect("capture store lock").len(),
        0
    );
}

// #2054: the Agent Web proof envelope sidecar signature is D2, and its
// trusted sidecar key set was removed. Every envelope refuses right after
// its content-addressed id check. The source protocol, external subject,
// receipt, claim mapping, policy claim and replay admission checks run after
// that point, so the public verifier cannot reach them until B4. Their tests
// were removed: the positive fixture and report schema tests, the sidecar
// signer trust, sidecar overlap and tampered sidecar signature tests, the
// receipt and receipt action binding tests, the binding edge and risk ref
// tests, duplicate envelope id, manifest digest binding, sidecar claim
// mapping, policy external authority claim, and the Standard Webhooks
// signature, timestamp, secret and replay consumption tests. The replay
// store unit tests above and the src/artifacts/standard_webhooks.rs unit
// tests keep replay ordering covered.

#[path = "original_input.rs"]
mod original_boundary_tests;
