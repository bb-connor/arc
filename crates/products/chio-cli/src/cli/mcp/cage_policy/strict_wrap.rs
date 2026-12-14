use super::{wire, CliError, McpCageLaunchPolicy};
use chio_core::crypto::{AuthorityRole, KeyId, PublicKey};

fn admit(
    bytes: &[u8],
    operator: &PublicKey,
    server: &str,
    key_id: impl Fn(AuthorityRole) -> Option<KeyId>,
) -> Result<McpCageLaunchPolicy, CliError> {
    // Authenticate once. The checked value is moved into compose, so a replacement
    // on disk cannot alter the assignments between admission and launch.
    let policy = wire::open(bytes, operator)?;
    if policy.signed_manifest.manifest.server_id != server {
        return Err(CliError::cli_other_error(
            "strict MCP launch policy belongs to another server",
        ));
    }
    let receipt = PublicKey::from_text(&policy.receipt.trusted_signer_public_key)?;
    let mut installed = std::collections::BTreeSet::from([
        operator.id(),
        policy.registered_public_key.id(),
        receipt.id(),
    ]);
    installed.extend(
        policy
            .enterprise_migration
            .trusted_transition_signers
            .iter()
            .map(PublicKey::id),
    );
    // The native cage writer and the wrapper's kernel have separate custody.
    // Never let either kernel slot selection or a policy side table alias them.
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
    ] {
        let id = key_id(role)
            .ok_or_else(|| CliError::cli_other_error("strict MCP kernel authority is missing"))?;
        if !installed.insert(id) {
            return Err(CliError::cli_other_error(
                "strict MCP kernel and cage authorities must have distinct keys",
            ));
        }
    }
    Ok(policy)
}

pub(crate) fn load_strict_wrap_launch(
    path: &std::path::Path,
    trusted_policy_signer: &str,
    command: &str,
    args: &[&str],
    server_id: &str,
    authorities: &chio_kernel::KernelAuthorities,
) -> Result<chio_mcp_adapter::transport::CageRequiredLaunch, CliError> {
    let operator = super::parse_cage_policy_trust_root(trusted_policy_signer)?;
    let bytes = super::read_cage_policy(path)?;
    let policy = admit(&bytes, &operator, server_id, |role| {
        authorities.key_id(role)
    })?;
    let launch_contract = super::cage_launch_contract_digests(&policy, &operator)?;
    let policy_digest = wire::body_digest(&policy)?;
    super::compose_cage_required_launch(
        policy,
        &policy_digest,
        command,
        args,
        &launch_contract,
        None,
    )
}

#[cfg(test)]
#[path = "strict_wrap/tests.rs"]
mod tests;
