use std::sync::Arc;

use chio_core_types::capability::scope::ToolGrant;
use chio_core_types::crypto::{registered_wrapper_schema_role, AuthorityRole, PublicKey};
use chio_manifest::{ToolAnnotations, ToolDefinition};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(chio_core::Keypair::from_seed(&[seed; 32])))
}

fn subject(seed: u8) -> Result<RoleSigner, Box<dyn std::error::Error>> {
    let role = registered_wrapper_schema_role(CHIO_DELEGATION_LINK_SCHEMA)
        .ok_or("delegation links have no registered role")?;
    Ok(signer(role, seed))
}

fn route(tool: &str) -> Route {
    Route {
        server_id: "srv".to_owned(),
        tool_name: tool.to_owned(),
    }
}

struct Fixture {
    issuer: RoleSigner,
    root_key: RoleSigner,
    root: CapabilityToken,
    manifests: Vec<ToolManifest>,
}

/// A root over the `srv` tools `a` and `b`, issued by a Capability key.
fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let issuer = signer(AuthorityRole::Capability, 1);
    let root_key = subject(2)?;
    let grant = |tool: &str| ToolGrant {
        server_id: "srv".to_owned(),
        tool_name: tool.to_owned(),
        operations: vec![Operation::Invoke],
        constraints: Vec::new(),
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let root = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "root".to_owned(),
            issuer: issuer.public_key()?.id(),
            subject: root_key.public_key()?.id(),
            scope: ChioScope {
                grants: vec![grant("a"), grant("b")],
                ..Default::default()
            },
            issued_at: now,
            expires_at: now + 3_600,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &issuer,
    )?;
    let tool = |name: &str| ToolDefinition {
        name: name.to_owned(),
        description: "test tool".to_owned(),
        input_schema: serde_json::json!({"type": "object"}),
        output_schema: None,
        pricing: None,
        annotations: ToolAnnotations::default(),
        latency_hint: None,
        flow: None,
    };
    let manifests = vec![ToolManifest {
        schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_owned(),
        server_id: "srv".to_owned(),
        name: "test server".to_owned(),
        description: None,
        version: "1".to_owned(),
        tools: vec![tool("a"), tool("b")],
        server_tools: Vec::new(),
        required_permissions: None,
        signer: signer(AuthorityRole::Manifest, 3).public_key()?.id(),
    }];
    Ok(Fixture {
        issuer,
        root_key,
        root,
        manifests,
    })
}

fn issue(
    f: &Fixture,
    parent: &CapabilityToken,
    parent_key: &RoleSigner,
    tools: &[Route],
    budget_share_bps: Option<u16>,
    child: &PublicKey,
) -> Result<CapabilityToken, ChildRefusal> {
    child_capability(
        parent,
        parent_key,
        ChildGrant {
            tools,
            budget_share_bps,
        },
        child,
        &f.issuer,
        &f.manifests,
    )
}

fn too_deep(refused: Result<CapabilityToken, ChildRefusal>) -> Result<String, String> {
    match refused {
        Ok(_) => Err("the child was issued".to_owned()),
        Err(ChildRefusal::Failed(error)) => Err(format!("refused for another reason: {error}")),
        Err(ChildRefusal::TooDeep(too_deep)) => Ok(too_deep.to_string()),
    }
}

fn issued(
    result: Result<CapabilityToken, ChildRefusal>,
) -> Result<CapabilityToken, Box<dyn std::error::Error>> {
    result.map_err(|refusal| CliError::from(refusal).to_string().into())
}

#[test]
fn equal_scope_child_is_a_plain_delegation_at_depth_two() -> TestResult {
    let f = fixture()?;
    let both = [route("a"), route("b")];
    let first_key = subject(4)?;
    let first = issued(issue(
        &f,
        &f.root,
        &f.root_key,
        &both,
        None,
        &first_key.public_key()?,
    ))?;
    assert!(first.attenuation_proof.is_none());
    assert_eq!(first.budget_share_bps, None);
    assert_eq!(first.delegation_chain.len(), 1);

    let second_key = subject(5)?;
    let second = issued(issue(
        &f,
        &first,
        &first_key,
        &both,
        None,
        &second_key.public_key()?,
    ))?;
    assert!(second.attenuation_proof.is_none());
    assert_eq!(second.budget_share_bps, None);
    assert_eq!(second.delegation_chain.len(), 2);
    assert_eq!(second.subject, second_key.public_key()?.id());
    Ok(())
}

#[test]
fn depth_one_child_keeps_the_attenuated_path() -> TestResult {
    let f = fixture()?;
    let child = subject(4)?.public_key()?;
    let narrowed = issued(issue(
        &f,
        &f.root,
        &f.root_key,
        &[route("a")],
        Some(5_000),
        &child,
    ))?;
    assert!(narrowed.attenuation_proof.is_some());
    assert_eq!(narrowed.budget_share_bps, Some(5_000));
    assert_eq!(narrowed.delegation_chain.len(), 1);
    Ok(())
}

#[test]
fn narrowing_child_at_depth_two_is_refused_by_name() -> TestResult {
    let f = fixture()?;
    let both = [route("a"), route("b")];
    let plain_key = subject(4)?;
    let plain = issued(issue(
        &f,
        &f.root,
        &f.root_key,
        &both,
        None,
        &plain_key.public_key()?,
    ))?;
    let attenuated_key = subject(5)?;
    let attenuated = issued(issue(
        &f,
        &f.root,
        &f.root_key,
        &both,
        Some(5_000),
        &attenuated_key.public_key()?,
    ))?;
    let child = subject(6)?.public_key()?;
    let prefix = "PROCESS_ATTENUATED_CHILD_TOO_DEEP: a child at delegation depth 2 must be a plain delegation, but ";
    assert_eq!(
        too_deep(issue(&f, &plain, &plain_key, &[route("a")], None, &child))?,
        format!("{prefix}its scope narrows its parent's")
    );
    assert_eq!(
        too_deep(issue(&f, &plain, &plain_key, &both, Some(2_500), &child))?,
        format!("{prefix}it sets a budget share")
    );
    assert_eq!(
        too_deep(issue(&f, &attenuated, &attenuated_key, &both, None, &child))?,
        format!("{prefix}its parent holds an attenuated capability")
    );
    Ok(())
}
