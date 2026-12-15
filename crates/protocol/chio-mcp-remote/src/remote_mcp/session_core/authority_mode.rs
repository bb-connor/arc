use super::*;

/// A hosted edge presents three bearer roles: the session credential clients
/// present, the admin credential for its admin routes, and the control
/// credential it presents to the trust service. A session credential must be
/// configured, and the control credential must not repeat a static session or
/// admin token, so a leaked or reused credential never widens into another
/// role. Every bearer-authenticated edge already requires the admin credential
/// and keeps it distinct from the session token.
fn validate_hosted_bearer_roles(
    config: &RemoteServeHttpConfig,
    control_token: &str,
) -> Result<(), CliError> {
    let session_credential_configured = config
        .auth_token
        .as_deref()
        .is_some_and(|token| !token.is_empty())
        || config.auth_jwt_public_key.is_some()
        || config.auth_jwt_discovery_url.is_some()
        || config.auth_introspection_url.is_some();
    if !session_credential_configured {
        return Err(CliError::cli_other_error(
            "hosted MCP edge requires a session credential: --auth-token or a JWT verifier"
                .to_string(),
        ));
    }
    let static_roles = [
        ("--auth-token", config.auth_token.as_deref()),
        ("--admin-token", config.admin_token.as_deref()),
    ];
    for (flag, token) in static_roles {
        if token == Some(control_token) {
            return Err(CliError::cli_other_error(format!(
                "--control-token and {flag} must be distinct bearer credentials"
            )));
        }
    }
    Ok(())
}

/// A control-plane URL needs the control credential, and that credential
/// keeps its bearer role apart from the session and admin credentials.
pub(super) fn validate_control_plane_config(
    config: &RemoteServeHttpConfig,
) -> Result<(), CliError> {
    if config.control_url.is_none() {
        return Ok(());
    }
    let service_token = config.control_token.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "remote MCP control-plane storage requires --control-token".to_string(),
        )
    })?;
    validated_static_bearer_token(service_token, "--control-token")?;
    validate_hosted_bearer_roles(config, service_token)
}
