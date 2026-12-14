//! Structural checks shared by signed policy construction and decoding.
//! The wire layer authenticates keys and signatures. No paths are opened here.

use std::path::Path;
use std::time::Duration;

use chio_security_types::{EnterpriseMigrationControl, EnterpriseMigrationScopeKind};

use super::{
    is_sha256_hex, CageBrokerBinding, CageLimitPolicy, CageMigrationPolicy, CageOperatorCeilings,
    CageReceiptRuntimePolicy, CageRuntimePolicy, CliError, McpCageLaunchPolicy,
    MCP_CAGE_LAUNCH_POLICY_SCHEMA,
};

const MAX_LIST_ITEMS: usize = 256;
const MAX_TEXT_CHARS: usize = 4096;
// retain_runtime_resources has tighter limits than the signed field types.
const MAX_RUNTIME_FILES: usize = 48;
const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

pub(super) fn validate(policy: &McpCageLaunchPolicy) -> Result<(), CliError> {
    if policy.schema != MCP_CAGE_LAUNCH_POLICY_SCHEMA {
        return Err(CliError::cli_other_error(
            "unsupported MCP cage launch policy schema",
        ));
    }
    let manifest = &policy.signed_manifest.manifest;
    chio_manifest::validate_manifest(manifest).map_err(|_| {
        CliError::cli_other_error("cage launch policy requires a strict signed manifest")
    })?;
    let permissions = manifest.required_permissions.as_ref().ok_or_else(|| {
        CliError::cli_other_error(
            "cage launch policy manifest has no explicit platform permissions",
        )
    })?;
    validate_ceilings(&policy.operator_ceilings)?;
    validate_runtime(&policy.runtime)?;
    validate_limits(policy.limits)?;
    validate_receipt(&policy.receipt)?;
    validate_migration(&policy.enterprise_migration, &manifest.server_id)?;
    let brokered =
        permissions.native_syscall_profile == chio_manifest::NativeSyscallProfile::BrokeredNativeV1;
    if brokered != policy.broker.is_some() {
        return Err(CliError::cli_other_error(
            "brokered cage profile requires exactly one authenticated broker FD binding",
        ));
    }
    if let Some(broker) = &policy.broker {
        validate_broker(broker)?;
    }
    Ok(())
}

fn canonical_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    // Path::components would silently normalize repeated separators and interior dots.
    path.is_absolute()
        && text.chars().count() <= MAX_TEXT_CHARS
        && text.trim() == text
        && !text.chars().any(char::is_control)
        && text.strip_prefix('/').is_some_and(|suffix| {
            suffix
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
        })
}

fn validate_ceilings(ceilings: &CageOperatorCeilings) -> Result<(), CliError> {
    for paths in [
        &ceilings.read_paths,
        &ceilings.write_paths,
        &ceilings.forbidden_paths,
    ] {
        if paths.len() > MAX_LIST_ITEMS || !paths.iter().all(|path| canonical_path(path)) {
            return Err(CliError::cli_other_error(
                "invalid cage operator ceiling paths",
            ));
        }
    }
    // NetworkDestination enforces a normalized host and nonzero u16 port.
    // EnvironmentVariableName and NativeSyscallProfile are also closed on decode.
    if ceilings.network_destinations.len() > MAX_LIST_ITEMS
        || ceilings
            .network_destinations
            .iter()
            .any(|destination| !(1..=253).contains(&destination.host().as_str().chars().count()))
        || ceilings.environment_variables.len() > MAX_LIST_ITEMS
        || ceilings.native_syscall_profiles.len() > 16
    {
        return Err(CliError::cli_other_error("invalid cage operator ceilings"));
    }
    Ok(())
}

fn validate_runtime(runtime: &CageRuntimePolicy) -> Result<(), CliError> {
    runtime.execution_identity.validate().map_err(|error| {
        CliError::cli_other_error(format!(
            "cage launch policy execution identity is invalid: {error}"
        ))
    })?;
    // The signed policy admits at most 32, even when the platform allows more.
    if runtime.execution_identity.supplementary_gids().len() > 32 {
        return Err(CliError::cli_other_error(
            "cage launch policy execution identity exceeds 32 supplementary groups",
        ));
    }
    if !canonical_path(&runtime.cage_init_path)
        || !canonical_path(&runtime.target_path)
        || !canonical_path(&runtime.working_directory)
        || runtime.runtime_files.len() > MAX_RUNTIME_FILES
        || !runtime
            .runtime_files
            .iter()
            .all(|path| canonical_path(path))
        || !is_sha256_hex(&runtime.cage_init_binding_digest)
        || !is_sha256_hex(&runtime.target_binding_digest)
    {
        return Err(CliError::cli_other_error(
            "invalid cage runtime paths or executable digests",
        ));
    }
    if chio_cage::validate_target_argv(&runtime.target_argv).is_err()
        || runtime.target_argv.first().map(String::as_str) != runtime.target_path.to_str()
        || runtime
            .target_argv
            .iter()
            .any(|arg| arg.chars().count() > MAX_TEXT_CHARS)
    {
        return Err(CliError::cli_other_error("invalid cage target argv"));
    }
    Ok(())
}

fn validate_limits(limits: CageLimitPolicy) -> Result<(), CliError> {
    if !(1..=MAX_ARTIFACT_BYTES).contains(&limits.max_artifact_bytes)
        || limits.nofile_soft != chio_cage::CHILD_NOFILE_LIMIT
        || limits.nofile_hard != chio_cage::CHILD_NOFILE_LIMIT
    {
        return Err(CliError::cli_other_error(
            "cage policy resource limits do not match the reviewed compiler limits",
        ));
    }
    chio_cage::CageLaunchOptions::new(Duration::from_millis(limits.launch_timeout_ms))
        .map_err(|_| CliError::cli_other_error("invalid cage launch timeout"))?;
    Ok(())
}

fn validate_receipt(receipt: &CageReceiptRuntimePolicy) -> Result<(), CliError> {
    if !canonical_path(&receipt.database_path)
        || !canonical_path(&receipt.signer_seed_path)
        || receipt.database_path == receipt.signer_seed_path
    {
        return Err(CliError::cli_other_error(
            "cage receipt database and signer seed paths must be distinct absolute paths",
        ));
    }
    if receipt
        .rollback_anchor_root
        .as_deref()
        .is_some_and(|path| !canonical_path(path))
    {
        return Err(CliError::cli_other_error(
            "invalid cage receipt rollback anchor path",
        ));
    }
    // The receipt recorder limits identifiers in UTF-8 bytes.
    for id in std::iter::once(&receipt.capability_id).chain(&receipt.tenant_id) {
        if !(1..=256).contains(&id.len()) || id.trim() != id || id.chars().any(char::is_control) {
            return Err(CliError::cli_other_error("invalid cage receipt identifier"));
        }
    }
    Ok(())
}

fn validate_migration(migration: &CageMigrationPolicy, server_id: &str) -> Result<(), CliError> {
    if !canonical_path(&migration.state_database_path) {
        return Err(CliError::cli_other_error(
            "invalid cage migration database path",
        ));
    }
    if !(1..=16).contains(&migration.trusted_transition_signers.len()) {
        return Err(CliError::cli_other_error(
            "cage migration trust roots must be nonempty, bounded, sorted, and unique",
        ));
    }
    // RecordId enforces the 256-byte identifier bound. is_valid also requires
    // a nonzero transition digest, independent of its wire representation.
    let key = &migration.head.key;
    if key.deployment_id != migration.deployment_id
        || key.scope_kind != EnterpriseMigrationScopeKind::ToolServer
        || key.scope_id.as_str() != server_id
        || key.control != EnterpriseMigrationControl::CageEnforcement
        || !migration.head.is_valid()
    {
        return Err(CliError::cli_other_error(
            "cage migration anchor does not match the exact tool server and control",
        ));
    }
    Ok(())
}

fn validate_broker(broker: &CageBrokerBinding) -> Result<(), CliError> {
    let valid_endpoint = match (broker.inherited_fd, broker.socket_path.as_deref()) {
        (Some(fd), None) => fd >= 3,
        (None, Some(path)) => {
            path.as_os_str().as_encoded_bytes().len() <= 100 && canonical_path(path)
        }
        _ => false,
    };
    if !valid_endpoint
        || broker.expected_peer_identity.pid == 0
        || !is_sha256_hex(&broker.authentication_digest)
    {
        return Err(CliError::cli_other_error("invalid cage broker binding"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "bounds/tests.rs"]
mod tests;
