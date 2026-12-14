
#[test]
fn agent_web_interop_rejects_cloudevents_authority_claim_without_limitation() {
    let bundle = agent_web_bundle(AgentWebCase::CloudEventsAuthorityClaimNotLimited);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("CloudEvents authority claim must be explicitly limited");

    assert!(error.to_string().contains(
        "missing Agent Web unsupported authority limitation: claim.external.cloudevents_event_is_chio_authority"
    ));
}

#[test]
fn agent_web_interop_rejects_graphql_http_draft_version_missing() {
    let bundle = agent_web_bundle(AgentWebCase::GraphqlHttpDraftVersionMissing);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("GraphQL over HTTP projection must keep draft status visible");

    assert!(error
        .to_string()
        .contains("GraphQL over HTTP version must be draft-labeled"));
}

#[test]
fn agent_web_interop_rejects_mcp_authority_claim_without_limitation() {
    let bundle = agent_web_bundle(AgentWebCase::McpAuthorityClaimNotLimited);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("MCP authority claim must be explicitly limited");

    assert!(error.to_string().contains(
        "missing Agent Web unsupported authority limitation: claim.external.mcp_tool_call_is_chio_authority"
    ));
}

#[test]
fn agent_web_interop_rejects_a2a_authority_claim_without_limitation() {
    let bundle = agent_web_bundle(AgentWebCase::A2aAuthorityClaimNotLimited);

    let error = verify_agent_web_interop(&bundle)
        .test_expect_err("A2A authority claim must be explicitly limited");

    assert!(error.to_string().contains(
        "missing Agent Web unsupported authority limitation: claim.external.a2a_task_is_chio_authority"
    ));
}

#[test]
fn agent_web_interop_rejects_unsupported_openapi_version() {
    let bundle = agent_web_bundle(AgentWebCase::OpenApiUnsupportedVersion);

    let error =
        verify_agent_web_interop(&bundle).test_expect_err("OpenAPI projection version is bounded");

    assert!(
        error
            .to_string()
            .contains("unsupported OpenAPI source version"),
        "{error}"
    );
}

// #2054: the D2 envelope sidecar refusal runs before any external subject is
// read. The CloudEvents, GraphQL, A2A, OpenAPI, ACP, AG-UI, browser
// automation, RPA and email subject tests and their positive projection
// tests are unreachable through the public verifier until B4 and were
// removed. The manifest-level checks above still run first.
