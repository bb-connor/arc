use super::support::*;
use chio_test_support::prelude::*;

#[test]
fn agent_web_interop_rejects_unsupported_asyncapi_version() {
    let bundle = agent_web_bundle(AgentWebCase::AsyncApiUnsupportedVersion);

    let error =
        verify_agent_web_interop(&bundle).test_expect_err("AsyncAPI projection version is bounded");

    assert!(error
        .to_string()
        .contains("unsupported AsyncAPI source version"));
}

// #2054: the D2 envelope sidecar refusal runs before any external subject is
// read. The calendar, Slack, AG-UI, MCP, A2A, ACP, OAuth2, OpenID Connect,
// SCIM, SPIFFE, Kubernetes admission, OCI, VC, SD-JWT VC, BBS, Sigstore,
// in-toto, DSSE, SLSA, AsyncAPI subject, AP2 and x402 tests and their
// positive projection tests are unreachable through the public verifier
// until B4 and were removed. The manifest-level version check above still
// runs first.
