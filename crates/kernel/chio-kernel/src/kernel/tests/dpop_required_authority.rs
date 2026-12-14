use super::*;
use crate::dpop::{sign_dpop_proof, DpopError};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn signed_authority_cannot_select_runtime_authority() -> TestResult {
    let agent = make_keypair();
    let mut grant = make_grant("authority-server", "read");
    grant.dpop_required = Some(true);
    let scope = make_scope(vec![grant]);
    let mut config = make_config();
    let issuer = config
        .authorities
        .freeze(AuthorityRole::Capability)?
        .key_id();
    let subjects = KeySet::from_untrusted_keys([agent.public_key()])?;
    config.verify_only_keys = [(AuthorityRole::Subject, subjects)].into();
    config.capability_trust_roots = [(issuer, scope_hash(&scope)?)].into();
    let mut kernel = make_kernel(config);
    kernel.register_tool_server(Box::new(EchoServer::new("authority-server", vec!["read"])));
    let capability = make_capability(&kernel, &agent, scope, 3600);
    let mut request = make_request(
        "unselected-authority",
        &capability,
        "read",
        "authority-server",
    );
    request.dpop_proof = Some(sign_dpop_proof(
        DpopProofBody {
            schema: DPOP_SCHEMA.into(),
            replay_authority: crate::dpop::test_authority().proof_authority(),
            capability_id: capability.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            action_hash: sha256_hex(&canonical_json_bytes(&request.arguments)?),
            nonce: "unselected-authority-nonce".into(),
            issued_at: current_unix_timestamp(),
            agent_key_id: capability.subject,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(agent)),
    )?);
    assert!(kernel.operation_owned_dpop_authority().is_none());
    let snapshot = kernel.authority_snapshot();
    let receipt_key = snapshot
        .authorities()
        .freeze(AuthorityRole::Receipt)?
        .original_receipt_key(snapshot.authorities())
        .ok_or("missing original Receipt key")?;
    assert!(matches!(
        kernel.verify_required_dpop_preview(&request, &capability),
        Err(KernelError::Dpop(DpopError::MissingAuthority))
    ));
    assert!(matches!(
        kernel.prepare_dispatch_credentials(
            &snapshot,
            &request,
            &capability,
            true,
            current_unix_timestamp(),
            false
        ),
        Err(KernelError::Dpop(DpopError::MissingAuthority))
    ));
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.output.is_none());
    assert!(response.receipt.verify_signature(receipt_key)?);
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|value| value.pointer("/chio_kernel/rejection_code"))
            .and_then(serde_json::Value::as_str),
        Some(DpopError::MissingAuthority.code())
    );
    assert!(kernel.operation_owned_dpop_authority().is_none());
    Ok(())
}
