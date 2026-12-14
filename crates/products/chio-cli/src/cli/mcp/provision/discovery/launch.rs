use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;

use chio_core::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};

use super::{CliError, ProvisionInputs};

pub(super) struct DiscoveryChild(chio_cage::EnforcedChild);

impl Drop for DiscoveryChild {
    fn drop(&mut self) {
        let _ = self.0.signal(chio_cage::TerminationSignal::Terminate);
    }
}

pub(super) fn start(
    inputs: &ProvisionInputs,
    deadline: std::time::Instant,
) -> Result<(DiscoveryChild, File, File, File), CliError> {
    with_discovery_authority(inputs.discovery_authority(), |signer, pinned| {
        launch_discovery(inputs, deadline, signer, pinned)
    })
}

fn with_discovery_authority<T>(
    authority: Result<(&RoleSigner, &PublicKey), CliError>,
    launch: impl FnOnce(&RoleSigner, &PublicKey) -> Result<T, CliError>,
) -> Result<T, CliError> {
    let (signer, pinned) = authority?;
    if signer.role() != AuthorityRole::Manifest {
        return Err(failure("discovery requires a Manifest signer"));
    }
    let current = signer.public_key().map_err(failure)?;
    if current.id() != pinned.id() || current.as_bytes() != pinned.as_bytes() {
        return Err(failure(chio_core::Error::SignerKeyMismatch));
    }
    launch(signer, pinned)
}

fn launch_discovery(
    inputs: &ProvisionInputs,
    deadline: std::time::Instant,
    signer: &RoleSigner,
    pinned: &PublicKey,
) -> Result<(DiscoveryChild, File, File, File), CliError> {
    use chio_manifest::{
        RequiredPermissions, RuntimeToolTopology, ToolAnnotations, ToolDefinition, ToolManifest,
        VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
    };

    // This dedicated registration admits only metadata discovery. The returned
    // tool surface is reviewed separately and confers no admission grant.
    let manifest = ToolManifest {
        schema: TOOL_MANIFEST_SCHEMA.to_string(),
        server_id: inputs.server_id.clone(),
        name: inputs.server_name.clone(),
        description: None,
        version: inputs.server_version.clone(),
        tools: vec![ToolDefinition {
            name: "discover".to_string(),
            description: "Read MCP tool metadata".to_string(),
            input_schema: serde_json::json!({"type":"object"}),
            output_schema: None,
            pricing: None,
            latency_hint: None,
            flow: None,
            annotations: ToolAnnotations {
                read_only: true,
                destructive: false,
                idempotent: true,
                requires_approval: false,
            },
        }],
        server_tools: Vec::new(),
        required_permissions: Some(RequiredPermissions {
            read_paths: super::super::declared_grants(&inputs.profile.ceilings.read_paths),
            write_paths: super::super::declared_grants(&inputs.profile.ceilings.write_paths),
            network_destinations: None,
            environment_variables: None,
            native_syscall_profile: inputs.profile.syscall_profile,
        }),
        signer: pinned.id(),
    };
    let signed = chio_manifest::sign_manifest(&manifest, signer).map_err(failure)?;
    let mut registry = VerifiedManifestRegistry::default();
    registry
        .register_public_only(
            signed,
            &inputs.server_id,
            pinned,
            RuntimeToolTopology::local(),
        )
        .map_err(failure)?;
    let ceilings = chio_cage::OperatorCeilings::new(
        inputs.profile.ceilings.read_paths.clone(),
        inputs.profile.ceilings.write_paths.clone(),
        BTreeSet::new(),
        BTreeSet::new(),
        [inputs.profile.syscall_profile].into_iter().collect(),
    )
    .with_forbidden_paths(super::super::authority_paths::existing(&inputs.profile)?);
    let admitted = chio_cage::admit(
        registry
            .authorize_cage_manifest(&inputs.server_id)
            .map_err(failure)?,
        &ceilings,
    )
    .map_err(failure)?;
    let paths = chio_cage::RuntimeResourcePaths::new(
        inputs.cage_init_path.clone(),
        inputs.target_path.clone(),
        inputs.working_directory.clone(),
        inputs.profile.ceilings.runtime_files.clone(),
        inputs.execution_identity.clone(),
    )
    .with_target_argv(inputs.target_argv.clone())
    .with_max_artifact_bytes(inputs.profile.max_artifact_bytes);
    let runtime = chio_cage::retain_runtime_resources(&paths).map_err(failure)?;
    let compiled =
        chio_cage::compile(admitted, runtime, &BTreeMap::new(), None).map_err(failure)?;
    if compiled.profile().target_binding_digest != inputs.target_binding_digest
        || compiled.profile().helper_binding_digest != inputs.cage_init_binding_digest
    {
        return Err(failure(
            "discovery executable changed after input validation",
        ));
    }
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let options = chio_cage::CageLaunchOptions::new(remaining).map_err(failure)?;
    let child = chio_cage::launch(compiled, options).map_err(failure)?;
    with_stdio(DiscoveryChild(child))
}

fn with_stdio(mut child: DiscoveryChild) -> Result<(DiscoveryChild, File, File, File), CliError> {
    // Own cleanup before extracting pipes, including partial extraction errors.
    let (stdin, stdout, stderr) = child
        .0
        .take_stdio()
        .ok_or_else(|| failure("missing cage stdio"))?
        .into_parts();
    Ok((child, stdin, stdout, stderr))
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::cli_other_error(format!("failed to launch MCP discovery: {error}"))
}

#[cfg(test)]
#[path = "launch/tests.rs"]
mod tests;
