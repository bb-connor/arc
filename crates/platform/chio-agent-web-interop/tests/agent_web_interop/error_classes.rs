use super::support::*;
use chio_test_support::prelude::*;
use chio_transaction_passport::TransactionPassportError;
use serde_json::Value;

#[test]
fn unsupported_protocol_has_unsupported_class() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_json_artifact(&mut bundle, "mcp-manifest.json", |manifest| {
        manifest["source_protocol"] = Value::String("unregistered-protocol".to_string());
    });
    let error = verify_agent_web_interop(&bundle).test_expect_err("unknown protocol refuses");
    assert_eq!(
        error,
        TransactionPassportError::AgentWebUnsupported(
            "unsupported Agent Web source protocol: unregistered-protocol".to_string()
        )
    );
}

#[test]
fn unsupported_mcp_revision_has_unsupported_class() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_json_artifact(&mut bundle, "mcp-manifest.json", |manifest| {
        manifest["source_version"] = Value::String("2024-11-05".to_string());
    });
    let error =
        verify_agent_web_interop(&bundle).test_expect_err("unsupported MCP revision refuses");
    assert_eq!(
        error,
        TransactionPassportError::AgentWebUnsupported("unsupported MCP source version".to_string())
    );
}

#[test]
fn empty_protocol_keeps_claim_class() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    replace_agent_web_json_artifact(&mut bundle, "mcp-manifest.json", |manifest| {
        manifest["source_protocol"] = Value::String(String::new());
    });
    let error = verify_agent_web_interop(&bundle).test_expect_err("empty protocol refuses");
    assert_eq!(
        error,
        TransactionPassportError::AgentWebClaimFailed(
            "source_protocol must not be empty".to_string()
        )
    );
}

#[test]
fn non_draft_graphql_shape_keeps_claim_class() {
    let bundle = agent_web_bundle(AgentWebCase::GraphqlHttpDraftVersionMissing);
    let error =
        verify_agent_web_interop(&bundle).test_expect_err("non-draft GraphQL shape refuses");
    assert_eq!(
        error,
        TransactionPassportError::AgentWebClaimFailed(
            "GraphQL over HTTP version must be draft-labeled".to_string()
        )
    );
}

// #2054: the receipt error-class tests (signed trace observation, signed
// advisory evaluation, invalid receipt signature, signed mediated receipt
// verifies) were removed. The D2 envelope sidecar refusal runs before any
// receipt is read, so no bundle reaches the receipt checks until B4. The
// refusal's error class is asserted in
// core_tests::unsigned_projection_or_empty_envelope_list_cannot_grant_claims.
