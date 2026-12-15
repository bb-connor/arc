use super::*;
#[path = "runtime/dpop_authority.rs"]
mod dpop_authority;
use dpop_authority::attach_durable_admission_runtime;
pub(crate) use dpop_authority::{configured_dpop_replay_authority, policy_dpop_replay_authority};
#[path = "runtime/receipt_trust.rs"]
pub(crate) mod receipt_trust;
#[path = "runtime/remote_mcp_auth_egress.rs"]
mod remote_mcp_auth_egress;
#[path = "runtime/session_subject.rs"]
mod session_subject;
use chio_api_protect::DEFAULT_UPSTREAM_REQUEST_TIMEOUT;
use chio_kernel::receipt_store::{ReceiptTrustController, ReceiptTrustSource};
use remote_mcp_auth_egress::remote_mcp_auth_egress_contract;
pub(crate) use session_subject::resolve_agent_subject;
use std::sync::Arc;
use std::time::Duration;

use crate::mcp_cli::payment_config::PaymentAdapterConfig;

#[cfg(test)]
#[path = "runtime/payload_maintenance_tests.rs"]
mod payload_maintenance_tests;

pub(crate) fn resolve_sidecar_payment_adapter(
) -> Result<Option<Box<dyn chio_kernel::PaymentAdapter>>, CliError> {
    let config = PaymentAdapterConfig::from_env().map_err(|error| {
        CliError::cli_other_error(format!("invalid payment adapter configuration: {error}"))
    })?;
    match config {
        Some(config) => {
            config.validate().map_err(|error| {
                CliError::cli_other_error(format!("invalid payment adapter configuration: {error}"))
            })?;
            Ok(Some(config.build_adapter()))
        }
        None => Ok(None),
    }
}

/// The trust-control internal listener URL a kernel host reaches the
/// admission authority through.
pub(crate) fn require_control_internal_url(
    control_internal_url: Option<&str>,
) -> Result<&str, CliError> {
    control_internal_url.ok_or_else(|| {
        CliError::cli_other_error(
            "durable admission against --control-url requires --control-internal-url, the trust-control internal listener"
                .to_string(),
        )
    })
}

fn open_cli_durable_admission_runtime(
    mode: chio_kernel::admission_operation::DurableAdmissionMode,
    admission_db_path: Option<&Path>,
    receipt_db_path: Option<&Path>,
    revocation_db_path: Option<&Path>,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    control_url: Option<&str>,
    control_internal_url: Option<&str>,
    control_token: Option<&str>,
    receipt: &chio_core::PublicKey,
) -> Result<Option<DurableAdmissionRuntime>, CliError> {
    let maintenance = chio_control_plane::TerminalPayloadMaintenanceConfig::from_env()?;
    if maintenance.is_some() {
        if mode == chio_kernel::admission_operation::DurableAdmissionMode::Off {
            return Err(CliError::cli_other_error(
                "terminal raw payload maintenance requires enabled durable admission",
            ));
        }
        if control_url.is_some() {
            return Err(CliError::cli_other_error(
                "terminal raw payload maintenance for a remote authority belongs to its server owner"));
        }
    }
    validate_durable_admission_participant_paths(
        mode,
        control_url,
        revocation_db_path,
        budget_db_path,
    )?;
    if mode != chio_kernel::admission_operation::DurableAdmissionMode::Off {
        if let Some(admission_db_path) = admission_db_path {
            let mut paths = vec![("durable admission database", admission_db_path)];
            for (label, path) in [
                ("receipt database", receipt_db_path),
                ("revocation database", revocation_db_path),
                ("capability authority database", authority_db_path),
                ("budget database", budget_db_path),
            ] {
                if let Some(path) = path {
                    paths.push((label, path));
                }
            }
            validate_distinct_database_paths(&paths)?;
        }
    }
    let runtime = match (mode, admission_db_path, control_url) {
        (chio_kernel::admission_operation::DurableAdmissionMode::Off, _, _) => Ok(None),
        (_, Some(identity_path), Some(url)) => {
            let token = require_control_token(control_token)?;
            let internal_url = require_control_internal_url(control_internal_url)?;
            DurableAdmissionRuntime::open_remote(identity_path, receipt, url, internal_url, token)
                .map(Some)
        }
        _ => open_durable_admission_runtime(mode, admission_db_path, receipt),
    }?;
    if let Some(runtime) = runtime.as_ref() {
        if let Some(config) = maintenance {
            runtime
                .start_terminal_payload_maintenance(config)
                .map_err(|source| {
                    CliError::with_public_source(
                        &chio_errors::_generated::error_codes::CLI_OTHER,
                        "terminal raw payload maintenance could not start",
                        source,
                    )
                })?;
            tracing::info!(
                ttl_seconds = config.terminal_raw_payload_ttl.as_secs(),
                interval_seconds = config.interval.as_secs(),
                "terminal raw payload maintenance configured for supported local value calls"
            );
        } else if runtime.local_authority_store().is_some() {
            tracing::warn!("terminal raw payload maintenance is disabled because operator TTL and interval are missing");
        } else {
            tracing::info!("terminal raw payload maintenance belongs to the remote server owner; this client has no local worker");
        }
    }
    Ok(runtime)
}

/// Receipt enrollment for a local launch. Neither flag conveys signing authority.
#[derive(clap::Args)]
pub(crate) struct LaunchReceiptKeys {
    /// Canonical pk1. Receipt public key. Repeat for each signer. Required with --receipt-db unless a file is supplied.
    #[arg(
        long = "trusted-receipt-key",
        value_name = "PK1_PUBLIC_KEY",
        conflicts_with = "trusted_receipt_keys_file"
    )]
    trusted_receipt_keys: Vec<String>,

    /// pk1 pin file (`{"signerPublicKeys":[...]}`) of the Receipt keys, read at startup.
    #[arg(long = "trusted-receipt-keys-file", value_name = "FILE")]
    trusted_receipt_keys_file: Option<std::path::PathBuf>,
}

/// The launch owns publication authority for the lifetime of the command.
/// Downstream consumers share only the reader.
struct LaunchReceiptTrust(Option<(ReceiptTrustController, ReceiptTrustSource)>);

impl LaunchReceiptKeys {
    fn enroll(
        self,
        receipt_db_path: Option<&Path>,
        control_url: Option<&str>,
    ) -> Result<LaunchReceiptTrust, CliError> {
        let supplied =
            !self.trusted_receipt_keys.is_empty() || self.trusted_receipt_keys_file.is_some();
        if control_url.is_some() {
            if receipt_db_path.is_some() {
                return Err(CliError::cli_other_error(
                    "use either --receipt-db or --control-url for receipt persistence, not both",
                ));
            }
            if supplied {
                return Err(CliError::policy_error(
                    "Receipt enrollment flags apply only to local storage or issuance",
                ));
            }
        }
        if receipt_db_path.is_none() && !supplied {
            return Ok(LaunchReceiptTrust(None));
        }
        receipt_trust::operator_receipt_trust(
            &self.trusted_receipt_keys,
            self.trusted_receipt_keys_file.as_deref(),
        )
        .map(|enrollment| LaunchReceiptTrust(Some(enrollment)))
    }
}

impl LaunchReceiptTrust {
    fn reader(
        &self,
        policy: &policy::LoadedPolicy,
        control_url: Option<&str>,
    ) -> Result<Option<&ReceiptTrustSource>, CliError> {
        let source = self.0.as_ref().map(|(_, source)| source);
        if control_url.is_none() && policy.issuance_policy.is_some() && source.is_none() {
            return Err(CliError::policy_error(
                "local reputation issuance requires --trusted-receipt-key or --trusted-receipt-keys-file",
            ));
        }
        Ok(source)
    }
}

pub(crate) fn cmd_run(
    policy_path: &Path,
    command: &[String],
    agent_public_key: Option<&str>,
    json_output: bool,
    receipt_db_path: Option<&Path>,
    receipt_keys: LaunchReceiptKeys,
    revocation_db_path: Option<&Path>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    session_db_path: Option<&Path>,
    control_url: Option<&str>,
    control_internal_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let enrollment = receipt_keys.enroll(receipt_db_path, control_url)?;
    let loaded_policy = load_policy(policy_path)?;
    let receipt_trust = enrollment.reader(&loaded_policy, control_url)?;
    let policy_identity = loaded_policy.identity.clone();
    let default_capabilities = loaded_policy.default_capabilities.clone();
    let agent_pk = resolve_agent_subject(agent_public_key, &default_capabilities)?;
    let issuance_policy = loaded_policy.issuance_policy.clone();
    let runtime_assurance_policy = loaded_policy.runtime_assurance_policy.clone();
    let dpop_authority = policy_dpop_replay_authority(&loaded_policy)?;
    let durable_admission = open_cli_durable_admission_runtime(
        loaded_policy.kernel.durable_admission_mode,
        session_db_path,
        receipt_db_path,
        revocation_db_path,
        authority_db_path,
        budget_db_path,
        control_url,
        control_internal_url,
        control_token,
        kernel_roles.receipt_key("chio run")?,
    )?;

    info!(
        policy_path = %policy_path.display(),
        policy_format = loaded_policy.format_name(),
        source_policy_hash = %policy_identity.source_hash,
        runtime_policy_hash = %policy_identity.runtime_hash,
        "loaded policy"
    );

    let mut kernel = kernel_roles.build_kernel("chio run", loaded_policy)?;
    configure_receipt_store(
        &mut kernel,
        receipt_db_path,
        receipt_trust,
        control_url,
        control_token,
    )?;
    if durable_admission.is_none() {
        configure_revocation_store(&mut kernel, revocation_db_path, control_url, control_token)?;
        opt_in_ephemeral_revocation_for_local_session(&mut kernel, revocation_db_path, control_url);
    }
    attach_durable_admission_runtime(
        &mut kernel,
        durable_admission.as_ref(),
        dpop_authority.as_ref(),
    )?;
    // The kernel's Capability role file is its only issuer; the issuance
    // gates read local reputation and runtime assurance.
    configure_capability_issuance_policy(
        &mut kernel,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
    )?;
    if durable_admission.is_none() {
        configure_budget_store(&mut kernel, budget_db_path, control_url, control_token)?;
    }

    let session_agent_id = agent_pk.id().to_hex();
    let initial_caps = issue_default_capabilities(&kernel, &agent_pk, &default_capabilities)?;
    let session_id = kernel.open_session(session_agent_id.clone(), initial_caps.clone())?;

    info!(
        capability_count = initial_caps.len(),
        agent_id = %session_agent_id,
        "issued initial capabilities to agent"
    );

    let (cmd, args) = command
        .split_first()
        .ok_or_else(|| CliError::cli_other_error("empty command".to_string()))?;

    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| CliError::cli_io_error("failed to open child stdin".to_string()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| CliError::cli_io_error("failed to open child stdout".to_string()))?;

    let mut transport = ChioTransport::new(child_stdout, child_stdin);

    let init_msg = KernelMessage::CapabilityList {
        capabilities: initial_caps.clone(),
    };
    transport.send(&init_msg)?;
    kernel.activate_session(&session_id)?;

    info!("sent initial capabilities to agent, entering message loop");

    let mut stats = SessionStats::default();

    loop {
        let agent_msg = match transport.recv() {
            Ok(msg) => msg,
            Err(TransportError::ConnectionClosed) => {
                debug!("agent closed connection");
                break;
            }
            Err(e) => {
                warn!(error = %e, "transport read error");
                break;
            }
        };

        let kernel_msgs = handle_agent_message(
            &mut kernel,
            &agent_msg,
            &session_id,
            &session_agent_id,
            &mut stats,
        );

        let mut write_failed = false;
        for kernel_msg in kernel_msgs {
            if let Err(e) = transport.send(&kernel_msg) {
                warn!(error = %e, "transport write error");
                write_failed = true;
                break;
            }
        }
        if write_failed {
            break;
        }
    }

    if let Err(e) = kernel.begin_draining_session(&session_id) {
        warn!(error = %e, session_id = %session_id, "failed to mark session draining");
    }

    if let Err(e) = kernel.close_session(&session_id) {
        warn!(error = %e, session_id = %session_id, "failed to close session");
    }

    let status = child.wait()?;
    print_summary(&stats, status.code(), json_output);

    if status.success() {
        Ok(())
    } else {
        let code = status.code().unwrap_or(1);
        Err(CliError::transport_error(format!(
            "agent exited with code {code}"
        )))
    }
}

/// Whether a `--receipt-store` value opens a SQLite database that lives only in
/// memory for the life of the process. A non-UTF-8 path is always a real
/// filesystem path, so it is never in-memory; otherwise the shared
/// [`chio_store_sqlite::is_in_memory_sqlite_path`] classifier decides, keeping a
/// single source of truth for what counts as a non-durable receipt database
/// across the boot gate, the store-wiring path, and this sidecar.
fn is_in_memory_sqlite_path(path: &Path) -> bool {
    path.to_str()
        .is_some_and(chio_store_sqlite::is_in_memory_sqlite_path)
}

/// Refuse to boot without a durable receipt store unless the operator has
/// explicitly opted into ephemeral receipts, and warn when the sidecar cannot
/// deliver its audit guarantee. A durable audit log is the product's core
/// promise; a missing `--receipt-store` or an in-memory SQLite path should fail
/// loudly at startup rather than run and silently lose every receipt on restart.
fn require_durable_or_ephemeral_optin(
    receipt_store: Option<&Path>,
    allow_ephemeral_receipts: bool,
) -> Result<(), CliError> {
    // A durable receipt store is a real filesystem path. A missing path and
    // SQLite's in-memory sentinels are equally ephemeral (both lose the audit
    // log on restart), so both require the explicit ephemeral opt-in.
    let ephemeral_receipts = receipt_store.is_none_or(is_in_memory_sqlite_path);

    if ephemeral_receipts && !allow_ephemeral_receipts {
        return Err(CliError::cli_other_error(
            "refusing to start without durable receipts: pass --receipt-store <path> for a \
             durable audit log on a filesystem path, or --allow-ephemeral-receipts to run with \
             in-memory receipts that are lost on every restart"
                .to_string(),
        ));
    }
    if ephemeral_receipts {
        tracing::warn!(
            target: "chio::sidecar",
            "running with in-memory receipts (--allow-ephemeral-receipts): audit evidence is lost on every restart"
        );
    }
    Ok(())
}

/// A one-shot `chio run` or `chio check` invocation issues fresh capabilities,
/// evaluates within a single process lifetime, and exits, so revocation state
/// never needs to survive a restart. Such a session keeps its revocation set in
/// an in-memory store unless the operator wires a durable `--revocation-db` or a
/// remote control plane, and this explicitly accepts that ephemeral store so the
/// kernel's revocation-durability gate does not deny dispatch. A configured
/// durable backend satisfies the gate on its own, so this only ever relaxes the
/// genuinely in-memory case (an in-memory SQLite path counts as no durable
/// backend, mirroring the receipt-store durability check).
///
/// Long-running servers must NOT use this: a persistent edge accepts requests
/// across capability releases and restarts, so it requires a durable revocation
/// backend or an explicit `allow_ephemeral_revocation_store` opt-in in policy
/// (see [`build_mcp_edge_kernel`]).
pub(crate) fn opt_in_ephemeral_revocation_for_local_session(
    kernel: &mut ChioKernel,
    revocation_db_path: Option<&Path>,
    control_url: Option<&str>,
) {
    let durable_backend = revocation_db_path.is_some_and(|path| !is_in_memory_sqlite_path(path))
        || control_url.is_some();
    if !durable_backend {
        kernel.opt_in_ephemeral_revocation_store();
    }
}

/// Durable store and authority paths for the long-running MCP edge kernel.
pub(crate) struct McpEdgeStores<'a> {
    pub receipt_db_path: Option<&'a Path>,
    pub receipt_trust: Option<&'a ReceiptTrustSource>,
    pub revocation_db_path: Option<&'a Path>,
    pub budget_db_path: Option<&'a Path>,
    pub durable_admission: Option<&'a DurableAdmissionRuntime>,
    pub control_url: Option<&'a str>,
    pub control_token: Option<&'a str>,
}

/// Build the kernel that backs the long-running `chio mcp serve` edge.
///
/// Unlike the one-shot `chio run` / `chio check` sessions, the MCP edge outlives
/// many capability releases and is expected to survive restarts (operators wire
/// it with a durable `--receipt-db`). It therefore never auto-opts into an
/// ephemeral revocation store: revocation durability must come from a
/// `--revocation-db`, a control plane, or an explicit
/// `allow_ephemeral_revocation_store` in policy. When none is present the
/// kernel's revocation-durability gate denies dispatch, which is the intended
/// fail-closed behavior for a server that would otherwise keep accepting a token
/// it had already revoked before a restart.
pub(crate) fn build_mcp_edge_kernel(
    loaded_policy: policy::LoadedPolicy,
    kernel_roles: &crate::KernelRoleSeedFiles,
    stores: &McpEdgeStores<'_>,
) -> Result<ChioKernel, CliError> {
    if stores.receipt_trust.is_none()
        && (stores.receipt_db_path.is_some()
            || (stores.control_url.is_none() && loaded_policy.issuance_policy.is_some()))
    {
        return Err(CliError::policy_error(
            "local MCP receipt storage or issuance requires explicit Receipt enrollment",
        ));
    }
    let issuance_policy = loaded_policy.issuance_policy.clone();
    let runtime_assurance_policy = loaded_policy.runtime_assurance_policy.clone();
    let dpop_authority = policy_dpop_replay_authority(&loaded_policy)?;
    let mut kernel = kernel_roles.build_kernel("chio mcp serve", loaded_policy)?;
    configure_receipt_store(
        &mut kernel,
        stores.receipt_db_path,
        stores.receipt_trust,
        stores.control_url,
        stores.control_token,
    )?;
    if stores.durable_admission.is_none() {
        configure_revocation_store(
            &mut kernel,
            stores.revocation_db_path,
            stores.control_url,
            stores.control_token,
        )?;
    }
    attach_durable_admission_runtime(
        &mut kernel,
        stores.durable_admission,
        dpop_authority.as_ref(),
    )?;
    configure_capability_issuance_policy(
        &mut kernel,
        issuance_policy,
        runtime_assurance_policy,
        stores.receipt_db_path,
        stores.receipt_trust,
        stores.budget_db_path,
    )?;
    if stores.durable_admission.is_none() {
        configure_budget_store(
            &mut kernel,
            stores.budget_db_path,
            stores.control_url,
            stores.control_token,
        )?;
    }
    Ok(kernel)
}

/// The receipt-store path to hand the proxy as a durable backend, or `None` when
/// the configured path only opens an in-memory database. The boot gate already
/// forces an explicit ephemeral opt-in for in-memory paths; passing such a path
/// on as `receipt_db` would make the proxy open in-memory stores yet advertise a
/// durable receipt backend, so it is mapped to the same no-store path an operator
/// gets from `--allow-ephemeral-receipts` without a `--receipt-store`.
fn durable_receipt_db_path(receipt_store: Option<&Path>) -> Option<&Path> {
    receipt_store.filter(|path| !is_in_memory_sqlite_path(path))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_api_protect(
    transport: chio_http_serve::ServerTransportConfig,
    upstream: &str,
    spec_sha256: Option<&str>,
    allow_anonymous_reads: bool,
    spec_path: Option<&Path>,
    listen_addr: &str,
    receipt_store: Option<&Path>,
    receipt_retention: Option<chio_api_protect::ProtectRetentionConfig>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    budget_db: Option<&Path>,
    revocation_db: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
    control_authority_public_key: Option<&chio_core::PublicKey>,
    allow_ephemeral_receipts: bool,
    upstream_timeout_secs: Option<u64>,
) -> Result<(), CliError> {
    // Validate identity before CLI-side key creation or policy/store work.
    chio_control_plane::server_transport::prepare(
        &transport,
        listen_addr
            .parse::<SocketAddr>()
            .map_err(std::io::Error::other)?,
    )?;
    require_durable_or_ephemeral_optin(receipt_store, allow_ephemeral_receipts)?;
    // The sidecar is a kernel: it signs with its own role files, checked
    // against the enrolled keys. Startup refuses without them.
    let role_custody = kernel_roles.protect_custody("the sidecar")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            CliError::transport_error(format!("failed to start async runtime: {error}"))
        })?;

    runtime.block_on(async move {
        let sidecar_control_token = std::env::var("CHIO_SIDECAR_CONTROL_TOKEN")
            .ok()
            .or_else(|| std::env::var("CHIO_API_PROTECT_CONTROL_TOKEN").ok())
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty());
        let trusted_capability_issuers = trusted_capability_issuers(
            parse_trusted_capability_issuers_from_env()?,
            control_authority_public_key,
        );
        let payment_adapter = resolve_sidecar_payment_adapter()?;
        let config = ProtectConfig {
            transport,
            upstream: upstream.to_string(),
            spec_content: None,
            spec_sha256: spec_sha256.map(str::to_owned),
            allow_anonymous_reads,
            spec_path: spec_path.map(|path| path.display().to_string()),
            listen_addr: listen_addr.to_string(),
            receipt_db: durable_receipt_db_path(receipt_store)
                .map(|path| path.display().to_string()),
            // The boot gate above already required an explicit opt-in when the
            // receipt store is missing or in-memory, so mirror the operator's
            // choice into the proxy's own durable-by-default gate.
            allow_ephemeral_receipts,
            sidecar_control_token,
            receipt_retention,
            role_custody: Some(role_custody),
            trusted_capability_issuers,
            approval: load_sidecar_approval_config()?,
            dpop_replay_authority: configured_dpop_replay_authority()?,
            control_url: control_url.map(str::to_string),
            control_token: control_token.map(str::to_string),
            budget_db: budget_db.map(|path| path.display().to_string()),
            revocation_db: revocation_db.map(|path| path.display().to_string()),
            allow_advisory: false,
            upstream_request_timeout: upstream_timeout_secs
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_UPSTREAM_REQUEST_TIMEOUT),
        };
        ProtectProxy::new(config)
            .with_payment_adapter(payment_adapter)
            .run()
            .await
            .map_err(|error| {
                CliError::transport_error(format!("failed to start chio api protect: {error}"))
            })
    })
}

/// Empty OpenAPI spec used by `chio start` so the proxy can build the
/// route table without an upstream OpenAPI source. The catch-all
/// `/{*path}` proxy route still mounts; it just has no upstream to
/// forward to (pointing at `http://127.0.0.1:1`), so non-`/chio/*` and
/// non-`/v1/*` requests will fail loud at the egress contract instead
/// of silently succeeding. This is the intended behaviour for the
/// sidecar-only deployment shape.
pub(crate) const CHIO_START_SIDECAR_OPENAPI_SPEC: &str = r#"openapi: 3.1.0
info:
  title: chio-start-sidecar
  version: 0.0.0
paths: {}
"#;

pub(crate) const CHIO_START_NO_UPSTREAM_URL: &str = "http://127.0.0.1:1";

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_start(
    transport: chio_http_serve::ServerTransportConfig,
    listen_addr: &str,
    receipt_store: Option<&Path>,
    receipt_retention: Option<chio_api_protect::ProtectRetentionConfig>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    budget_db: Option<&Path>,
    revocation_db: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
    control_authority_public_key: Option<&chio_core::PublicKey>,
    allow_ephemeral_receipts: bool,
    print_config: bool,
) -> Result<(), CliError> {
    chio_control_plane::server_transport::prepare(
        &transport,
        listen_addr
            .parse::<SocketAddr>()
            .map_err(std::io::Error::other)?,
    )?;
    let scheme = if transport.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    require_durable_or_ephemeral_optin(receipt_store, allow_ephemeral_receipts)?;
    // The sidecar is a kernel: it signs with its own role files, checked
    // against the enrolled keys. Startup refuses without them.
    let role_custody = kernel_roles.protect_custody("the sidecar")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            CliError::transport_error(format!("failed to start async runtime: {error}"))
        })?;

    runtime.block_on(async move {
        let sidecar_control_token = std::env::var("CHIO_SIDECAR_CONTROL_TOKEN")
            .ok()
            .or_else(|| std::env::var("CHIO_API_PROTECT_CONTROL_TOKEN").ok())
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty());
        let trusted_capability_issuers = trusted_capability_issuers(
            parse_trusted_capability_issuers_from_env()?,
            control_authority_public_key,
        );
        let payment_adapter = resolve_sidecar_payment_adapter()?;
        let config = ProtectConfig {
            transport,
            // The chio-start shape never proxies upstream traffic; the
            // catch-all route exists only because the underlying axum
            // router shape is shared with `chio api protect`. Pointing
            // at port 1 ensures any caller that hits the catch-all
            // path gets a fast, loud failure rather than a subtle
            // forward.
            upstream: CHIO_START_NO_UPSTREAM_URL.to_string(),
            spec_content: Some(CHIO_START_SIDECAR_OPENAPI_SPEC.to_string()),
            spec_sha256: None,
            allow_anonymous_reads: false,
            spec_path: None,
            listen_addr: listen_addr.to_string(),
            receipt_db: durable_receipt_db_path(receipt_store).map(|path| path.display().to_string()),
            // The boot gate above already required an explicit opt-in when the
            // receipt store is missing or in-memory, so mirror the operator's
            // choice into the proxy's own durable-by-default gate.
            allow_ephemeral_receipts,
            sidecar_control_token,
            receipt_retention,
            role_custody: Some(role_custody),
            trusted_capability_issuers,
            approval: load_sidecar_approval_config()?,
            dpop_replay_authority: configured_dpop_replay_authority()?,
            control_url: control_url.map(str::to_string),
            control_token: control_token.map(str::to_string),
            budget_db: budget_db.map(|path| path.display().to_string()),
            revocation_db: revocation_db.map(|path| path.display().to_string()),
            allow_advisory: false,
            // The chio-start shape never proxies upstream, so the hop ceiling is
            // moot; keep the default so the serve site's drain window is unchanged.
            upstream_request_timeout: DEFAULT_UPSTREAM_REQUEST_TIMEOUT,
        };

        ProtectProxy::new(config)
            .with_payment_adapter(payment_adapter)
            .run_with_observer(move |bound_addr| {
                let base_url = format!("{scheme}://{bound_addr}");
                println!("chio sidecar listening on {base_url}");
                println!(
                    "  routes: /chio/* (health, evaluate, verify), /v1/capabilities/{{,mint,validate,attenuate,release}}, /v1/evaluate, /v1/receipts{{,/verify}}, /approvals/*"
                );
                if print_config {
                    println!();
                    println!("# chio-hermes quickstart -- copy into your shell:");
                    println!("export CHIO_SIDECAR_URL={base_url}");
                    println!("# then mint a capability:");
                    println!("#   hermes chio issue --description \"default backbay capability\" --json | jq -r .id");
                    println!("# and export it:");
                    println!("#   export CHIO_CAPABILITY_ID=<id-from-issue>");
                }
            })
            .await
            .map_err(|error| {
                CliError::transport_error(format!("failed to start chio sidecar: {error}"))
            })
    })
}

/// The issuers a sidecar trusts: the ones named in its environment plus the
/// remote capability authority it pins, so a sidecar under a control URL
/// accepts the capabilities that authority issues without a second setting.
pub(crate) fn trusted_capability_issuers(
    mut issuers: Vec<chio_core::PublicKey>,
    control_authority_public_key: Option<&chio_core::PublicKey>,
) -> Vec<chio_core::PublicKey> {
    if let Some(authority) = control_authority_public_key {
        if !issuers.contains(authority) {
            issuers.push(authority.clone());
        }
    }
    issuers
}

fn load_sidecar_approval_config(
) -> Result<Option<chio_api_protect::ProtectApprovalConfig>, CliError> {
    let Some(path) = std::env::var_os("CHIO_API_PROTECT_APPROVAL_CONFIG") else {
        return Ok(None);
    };
    chio_api_protect::ProtectApprovalConfig::load(Path::new(&path))
        .map(Some)
        .map_err(|error| CliError::transport_error(error.to_string()))
}

pub(crate) fn parse_trusted_capability_issuers_from_env(
) -> Result<Vec<chio_core::PublicKey>, CliError> {
    // CHIO_TRUSTED_ISSUER_KEY names one key and CHIO_TRUSTED_ISSUER_KEYS a
    // comma-separated list; together they are one pk1 key list.
    let mut entries = Vec::new();
    if let Ok(single_issuer) = std::env::var("CHIO_TRUSTED_ISSUER_KEY") {
        let single_issuer = single_issuer.trim();
        if !single_issuer.is_empty() {
            entries.push(single_issuer.to_string());
        }
    }
    if let Ok(multiple_issuers) = std::env::var("CHIO_TRUSTED_ISSUER_KEYS") {
        entries.extend(
            multiple_issuers
                .split(',')
                .map(str::trim)
                .filter(|issuer| !issuer.is_empty())
                .map(str::to_string),
        );
    }
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    chio_core::crypto::parse_pk1_key_list(&entries).map_err(|error| {
        CliError::transport_error(format!(
            "CHIO_TRUSTED_ISSUER_KEY and CHIO_TRUSTED_ISSUER_KEYS must be distinct pk1. public keys: {error}"
        ))
    })
}

pub(crate) fn cmd_check(
    policy_path: &Path,
    mode: CheckMode,
    tool: &str,
    params_str: &str,
    server: &str,
    output_fixture: Option<&Path>,
    json_output: bool,
    receipt_db_path: Option<&Path>,
    receipt_keys: LaunchReceiptKeys,
    revocation_db_path: Option<&Path>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    session_db_path: Option<&Path>,
    control_url: Option<&str>,
    control_internal_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let enrollment = receipt_keys.enroll(receipt_db_path, control_url)?;
    let loaded_policy = load_policy(policy_path)?;
    let receipt_trust = enrollment.reader(&loaded_policy, control_url)?;
    let check_output = validate_check_mode(&loaded_policy, mode, output_fixture)?;
    let policy_identity = loaded_policy.identity.clone();
    let default_capabilities = loaded_policy.default_capabilities.clone();
    let issuance_policy = loaded_policy.issuance_policy.clone();
    let runtime_assurance_policy = loaded_policy.runtime_assurance_policy.clone();
    let dpop_authority = policy_dpop_replay_authority(&loaded_policy)?;
    let durable_admission = open_cli_durable_admission_runtime(
        loaded_policy.kernel.durable_admission_mode,
        session_db_path,
        receipt_db_path,
        revocation_db_path,
        authority_db_path,
        budget_db_path,
        control_url,
        control_internal_url,
        control_token,
        kernel_roles.receipt_key("chio check")?,
    )?;

    let mut kernel = kernel_roles.build_kernel("chio check", loaded_policy)?;
    configure_receipt_store(
        &mut kernel,
        receipt_db_path,
        receipt_trust,
        control_url,
        control_token,
    )?;
    if durable_admission.is_none() {
        configure_revocation_store(&mut kernel, revocation_db_path, control_url, control_token)?;
        opt_in_ephemeral_revocation_for_local_session(&mut kernel, revocation_db_path, control_url);
    }
    attach_durable_admission_runtime(
        &mut kernel,
        durable_admission.as_ref(),
        dpop_authority.as_ref(),
    )?;
    // The kernel's Capability role file is its only issuer; the issuance
    // gates read local reputation and runtime assurance.
    configure_capability_issuance_policy(
        &mut kernel,
        issuance_policy,
        runtime_assurance_policy,
        receipt_db_path,
        receipt_trust,
        budget_db_path,
    )?;
    if durable_admission.is_none() {
        configure_budget_store(&mut kernel, budget_db_path, control_url, control_token)?;
    }

    kernel.register_tool_server(Box::new(CheckToolServer {
        id: server.to_string(),
        output: check_output,
    }));

    let agent_kp = Keypair::generate();
    let agent_pk = agent_kp.public_key();
    let session_agent_id = agent_pk.id().to_hex();
    let params: serde_json::Value = crate::input::text(params_str)?;
    let initial_caps = issue_default_capabilities(&kernel, &agent_pk, &default_capabilities)?;
    let cap = match select_capability_for_request(&initial_caps, tool, server, &params) {
        Some(capability) => capability,
        None => kernel
            .issue_capability(&agent_pk, ChioScope::default(), 300)
            .map_err(|error| {
                CliError::transport_error(format!(
                    "failed to issue fallback empty capability: {error}"
                ))
            })?,
    };
    let dpop_proof = if chio_kernel::capability_request_requires_dpop_with_model_metadata(
        &cap, tool, server, &params, None,
    )? {
        let proof = chio_kernel::dpop::sign_dpop_proof(
            chio_kernel::dpop::DpopProofBody {
                schema: chio_kernel::DPOP_SCHEMA.to_string(),
                replay_authority: kernel
                    .operation_owned_dpop_authority()
                    .ok_or(chio_kernel::KernelError::Dpop(
                        chio_kernel::dpop::DpopError::MissingAuthority,
                    ))?
                    .proof_authority(),
                capability_id: cap.id.clone(),
                tool_server: server.to_string(),
                tool_name: tool.to_string(),
                action_hash: chio_core::crypto::sha256_hex(
                    &chio_core::canonical::canonical_json_bytes(&params)?,
                ),
                nonce: uuid::Uuid::new_v4().to_string(),
                issued_at: kernel.authority_clock_reading()?.unix_millis().as_secs(),
                agent_key_id: agent_pk.id(),
            },
            &chio_core_types::RoleSigner::new(
                chio_core_types::AuthorityRole::Subject,
                Arc::new(agent_kp),
            ),
        )?;
        Some(serde_json::to_value(proof)?)
    } else {
        None
    };
    let session_id = kernel.open_session(session_agent_id.clone(), initial_caps)?;
    kernel.activate_session(&session_id)?;

    let context = OperationContext::new(
        session_id.clone(),
        RequestId::new(format!("check-{}", uuid::Uuid::new_v4())),
        session_agent_id,
    );
    let operation = SessionOperation::ToolCall(Box::new(ToolCallOperation {
        dpop_proof,
        capability: cap,
        server_id: server.to_string(),
        tool_name: tool.to_string(),
        arguments: params.clone(),
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        execution_nonce: None,
        model_metadata: None,
        extra_metadata: None,
    }));

    let response = match kernel.evaluate_session_operation(&context, &operation)? {
        SessionOperationResponse::ToolCall(response) => response,
        SessionOperationResponse::RootList { .. }
        | SessionOperationResponse::ResourceList { .. }
        | SessionOperationResponse::ResourceRead { .. }
        | SessionOperationResponse::ResourceReadDenied { .. }
        | SessionOperationResponse::ResourceTemplateList { .. }
        | SessionOperationResponse::PromptList { .. }
        | SessionOperationResponse::PromptGet { .. }
        | SessionOperationResponse::Completion { .. }
        | SessionOperationResponse::CapabilityList { .. }
        | SessionOperationResponse::Heartbeat => {
            return Err(CliError::transport_error(
                "unexpected non-tool response while evaluating check command".to_string(),
            ));
        }
    };

    kernel.begin_draining_session(&session_id)?;
    kernel.close_session(&session_id)?;

    let verdict_str = verdict_label(response.verdict);

    if json_output {
        let output = serde_json::json!({
            "verdict": verdict_str,
            "tool": tool,
            "server": server,
            "params": params,
            "reason": response.reason,
            "receipt_id": response.receipt.id,
            "policy_hash": policy_identity.runtime_hash,
            "policy_source_hash": policy_identity.source_hash,
            "check_mode": mode.as_str(),
            "output_fixture": output_fixture.is_some(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output).unwrap_or_default()
        );
    } else {
        println!("verdict:    {verdict_str}");
        println!("tool:       {tool}");
        println!("server:     {server}");
        if let Some(reason) = &response.reason {
            println!("reason:     {reason}");
        }
        println!("receipt_id: {}", response.receipt.id);
        println!("policy:     {}", policy_identity.runtime_hash);
        println!("source:     {}", policy_identity.source_hash);
        println!("mode:       {}", mode.as_str());
        println!("fixture:    {}", output_fixture.is_some());
    }

    match response.verdict {
        chio_kernel::Verdict::Allow => Ok(()),
        chio_kernel::Verdict::Deny => {
            std::process::exit(2);
        }
        chio_kernel::Verdict::PendingApproval => {
            // Treat approval-pending as a soft deny from the CLI
            // perspective; the orchestrator can resume once the
            // human has approved out-of-band.
            std::process::exit(3);
        }
    }
}

fn validate_check_mode(
    loaded_policy: &policy::LoadedPolicy,
    mode: CheckMode,
    output_fixture: Option<&Path>,
) -> Result<Option<serde_json::Value>, CliError> {
    match mode {
        CheckMode::Preflight => {
            if output_fixture.is_some() {
                return Err(CliError::cli_other_error(
                    "--output-fixture requires --mode full".to_string(),
                ));
            }
            if !loaded_policy.post_invocation_pipeline.is_empty() {
                return Err(CliError::cli_other_error(
                    "chio check preflight cannot evaluate post-output guards; use --mode full --output-fixture <JSON> so output-sensitive policy is evaluated against explicit fixture output".to_string(),
                ));
            }
            Ok(None)
        }
        CheckMode::Full => {
            let Some(output_fixture) = output_fixture else {
                return Err(CliError::cli_other_error(
                    "chio check --mode full requires --output-fixture <JSON>; use --mode preflight for admission-only checks".to_string(),
                ));
            };
            load_check_output_fixture(output_fixture).map(Some)
        }
    }
}

fn load_check_output_fixture(path: &Path) -> Result<serde_json::Value, CliError> {
    let content = crate::input::read_text(path).map_err(|error| {
        CliError::cli_io_error(format!(
            "failed to read check output fixture {}: {error}",
            path.display()
        ))
    })?;
    crate::input::text(&content).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to parse check output fixture {} as JSON: {error}",
            path.display()
        ))
    })
}

struct CheckToolServer {
    id: String,
    output: Option<serde_json::Value>,
}

#[async_trait::async_trait]
impl chio_kernel::ToolServerConnection for CheckToolServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["*".to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<serde_json::Value, chio_kernel::KernelError> {
        Ok(self.output.clone().unwrap_or_else(|| {
            serde_json::json!({
                "check_probe": true,
                "tool": tool_name,
                "arguments": arguments,
            })
        }))
    }
}

pub(crate) fn verdict_label(verdict: chio_kernel::Verdict) -> &'static str {
    match verdict {
        chio_kernel::Verdict::Allow => "ALLOW",
        chio_kernel::Verdict::Deny => "DENY",
        chio_kernel::Verdict::PendingApproval => "PENDING_APPROVAL",
    }
}

pub(crate) fn cmd_mcp_serve(
    agent_public_key: Option<&str>,
    policy_path: Option<&Path>,
    preset: Option<&str>,
    server_id: &str,
    server_name: Option<&str>,
    server_version: Option<&str>,
    signed_manifest_path: Option<&Path>,
    manifest_public_key: Option<&str>,
    cage_policy_path: &Path,
    cage_policy_signer: &str,
    page_size: usize,
    tools_list_changed: bool,
    command: &[String],
    receipt_db_path: Option<&Path>,
    receipt_keys: LaunchReceiptKeys,
    revocation_db_path: Option<&Path>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    session_db_path: Option<&Path>,
    control_url: Option<&str>,
    control_internal_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let enrollment = receipt_keys.enroll(receipt_db_path, control_url)?;
    // Resolve `--preset` to a materialized YAML on disk so the rest
    // of the plumbing can use `load_policy` unchanged. Keeping the
    // preset on disk also keeps the source_policy_hash deterministic
    // across runs so receipt verification continues to work.
    let materialized_preset = match (policy_path, preset) {
        (Some(_), None) => None,
        (None, Some(name)) => {
            let preset = policies::McpPreset::from_name(name).ok_or_else(|| {
                CliError::cli_other_error(format!("unknown --preset {name:?} (known: code-agent)"))
            })?;
            Some(preset.materialize_to_temp()?)
        }
        (Some(_), Some(_)) => {
            // clap's `conflicts_with` should prevent this, but we
            // guard defensively in case the CLI wiring ever drifts.
            return Err(CliError::cli_other_error(
                "--policy and --preset are mutually exclusive".to_string(),
            ));
        }
        (None, None) => {
            return Err(CliError::cli_other_error(
                "either --policy <path> or --preset <name> is required".to_string(),
            ));
        }
    };

    let resolved_policy_path: &Path = match (policy_path, &materialized_preset) {
        (Some(p), _) => p,
        (None, Some(m)) => m.path(),
        _ => unreachable!("policy path resolution validated above"),
    };

    let signed_manifest_path = signed_manifest_path.ok_or_else(|| {
        CliError::cli_other_error(
            "MCP serve requires --signed-manifest with an existing publisher-signed manifest"
                .to_string(),
        )
    })?;
    let manifest_public_key = manifest_public_key.ok_or_else(|| {
        CliError::cli_other_error(
            "MCP serve requires --manifest-public-key with an independently registered key"
                .to_string(),
        )
    })?;
    let manifest_registry = Arc::new(
        chio_manifest::load_existing_verified_manifest_registry(
            signed_manifest_path,
            manifest_public_key,
            server_id,
            chio_manifest::RuntimeToolTopology::local(),
        )
        .map_err(|error| {
            CliError::cli_other_error(format!("failed to load admitted MCP manifest: {error}"))
        })?,
    );
    // This command installs the ordinary kernel. Validate the authenticated
    // profile before acquiring durable stores or effect-capable launch authority.
    if manifest_registry.requires_flow_runtime() {
        return Err(CliError::cli_other_error(
            "MCP serve requires an active-defense host for flow-required manifests".to_string(),
        ));
    }
    let manifest_signer = manifest_registry
        .verified_manifest(server_id)
        .map(|admitted| admitted.manifest.signer)
        .ok_or_else(|| CliError::cli_other_error("MCP server has no admitted manifest"))?;

    let loaded_policy = load_policy(resolved_policy_path)?;
    let receipt_trust = enrollment.reader(&loaded_policy, control_url)?;
    let policy_identity = loaded_policy.identity.clone();
    let default_capabilities = loaded_policy.default_capabilities.clone();
    let agent_pk = resolve_agent_subject(agent_public_key, &default_capabilities)?;
    let durable_admission = open_cli_durable_admission_runtime(
        loaded_policy.kernel.durable_admission_mode,
        session_db_path,
        receipt_db_path,
        revocation_db_path,
        authority_db_path,
        budget_db_path,
        control_url,
        control_internal_url,
        control_token,
        kernel_roles.receipt_key("chio mcp serve")?,
    )?;

    info!(
        policy_path = %resolved_policy_path.display(),
        preset = preset.unwrap_or(""),
        policy_format = loaded_policy.format_name(),
        source_policy_hash = %policy_identity.source_hash,
        runtime_policy_hash = %policy_identity.runtime_hash,
        server_id = server_id,
        "loaded policy for MCP edge"
    );

    let mut kernel = build_mcp_edge_kernel(
        loaded_policy,
        kernel_roles,
        &McpEdgeStores {
            receipt_db_path,
            receipt_trust,
            revocation_db_path,
            budget_db_path,
            durable_admission: durable_admission.as_ref(),
            control_url,
            control_token,
        },
    )?;

    let (wrapped_cmd, wrapped_args) = command
        .split_first()
        .ok_or_else(|| CliError::cli_other_error("empty MCP server command".to_string()))?;
    let wrapped_arg_refs = wrapped_args.iter().map(String::as_str).collect::<Vec<_>>();

    let native_launch = crate::mcp_cli::load_native_mcp_launch(
        cage_policy_path,
        cage_policy_signer,
        wrapped_cmd,
        &wrapped_arg_refs,
        Some(Arc::clone(&manifest_registry)),
    )?;
    if native_launch.server_id() != server_id {
        return Err(CliError::cli_other_error(
            "native MCP launch policy belongs to a different server".to_string(),
        ));
    }
    let adapted_server = AdaptedMcpServer::from_command_with_manifest_registry(
        wrapped_cmd,
        &wrapped_arg_refs,
        McpAdapterConfig {
            server_id: server_id.to_string(),
            server_name: server_name.unwrap_or(server_id).to_string(),
            server_version: server_version
                .unwrap_or(env!("CARGO_PKG_VERSION"))
                .to_string(),
            signer: manifest_signer,
        },
        manifest_registry.as_ref(),
        native_launch,
    )?;
    let upstream_notification_source = adapted_server.notification_source();
    let upstream_capabilities = adapted_server.upstream_capabilities();
    if let Some(resource_provider) = adapted_server.resource_provider() {
        kernel.register_resource_provider(Box::new(resource_provider));
    }
    if let Some(prompt_provider) = adapted_server.prompt_provider() {
        kernel.register_prompt_provider(Box::new(prompt_provider));
    }
    kernel.register_tool_server(Box::new(adapted_server));

    let agent_id = agent_pk.id().to_hex();
    let capabilities = issue_default_capabilities(&kernel, &agent_pk, &default_capabilities)?;

    info!(
        capability_count = capabilities.len(),
        upstream_resources = upstream_capabilities.resources_supported,
        upstream_prompts = upstream_capabilities.prompts_supported,
        upstream_completions = upstream_capabilities.completions_supported,
        wrapped_command = wrapped_cmd,
        "initialized MCP edge session"
    );

    let mut edge = ChioMcpEdge::new_with_manifest_registry_arc(
        McpEdgeConfig {
            server_name: "Chio MCP Edge".to_string(),
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            page_size,
            tools_list_changed: tools_list_changed || upstream_capabilities.tools_list_changed,
            completion_enabled: Some(upstream_capabilities.completions_supported),
            resources_subscribe: upstream_capabilities.resources_subscribe,
            resources_list_changed: upstream_capabilities.resources_list_changed,
            prompts_list_changed: upstream_capabilities.prompts_list_changed,
            logging_enabled: true,
        },
        kernel,
        agent_id,
        capabilities,
        manifest_registry,
    )?;
    edge.attach_upstream_transport(upstream_notification_source);

    edge.serve_stdio(std::io::BufReader::new(std::io::stdin()), std::io::stdout())?;
    Ok(())
}

pub(crate) fn cmd_mcp_serve_http(
    transport: chio_http_serve::ServerTransportConfig,
    policy_path: &Path,
    approval_config: Option<&Path>,
    server_id: &str,
    server_name: Option<&str>,
    server_version: Option<&str>,
    signed_manifest_path: Option<&Path>,
    manifest_public_key: Option<&str>,
    cage_policy_path: &Path,
    cage_policy_signer: &str,
    page_size: usize,
    tools_list_changed: bool,
    shared_hosted_owner: bool,
    listen: SocketAddr,
    trusted_proxy_peers: &[std::net::IpAddr],
    trusted_proxy_token_file: Option<&Path>,
    auth_token: Option<&str>,
    auth_jwt_public_key: Option<&str>,
    auth_jwt_discovery_url: Option<&str>,
    auth_introspection_url: Option<&str>,
    auth_introspection_client_id: Option<&str>,
    auth_introspection_client_secret: Option<&str>,
    auth_jwt_provider_profile: Option<remote_mcp::JwtProviderProfile>,
    auth_server_seed_file: Option<&Path>,
    identity_federation_seed_file: Option<&Path>,
    enterprise_providers_file: Option<&Path>,
    auth_jwt_issuer: Option<&str>,
    auth_jwt_audience: Option<&str>,
    admin_token: Option<&str>,
    public_base_url: Option<&str>,
    auth_servers: &[String],
    auth_authorization_endpoint: Option<&str>,
    auth_token_endpoint: Option<&str>,
    auth_registration_endpoint: Option<&str>,
    auth_jwks_uri: Option<&str>,
    auth_scopes: &[String],
    auth_clients: &[remote_mcp::OAuthClientRegistration],
    auth_subject: &str,
    auth_code_ttl_secs: u64,
    auth_access_token_ttl_secs: u64,
    command: &[String],
    receipt_db_path: Option<&Path>,
    receipt_keys: LaunchReceiptKeys,
    revocation_db_path: Option<&Path>,
    kernel_roles: &crate::KernelRoleSeedFiles,
    authority_seed_path: Option<&Path>,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    session_db_path: Option<&Path>,
    resume_hmac_keyring_path: Option<&Path>,
    control_url: Option<&str>,
    control_internal_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let enrollment = receipt_keys.enroll(receipt_db_path, control_url)?;
    // Validate identity before CLI-side key creation or policy/store work.
    chio_control_plane::server_transport::prepare(&transport, listen)?;
    let loaded_policy = load_policy(policy_path)?;
    let receipt_trust = enrollment.reader(&loaded_policy, control_url)?;
    info!(
        policy_path = %policy_path.display(),
        policy_format = loaded_policy.format_name(),
        source_policy_hash = %loaded_policy.identity.source_hash,
        runtime_policy_hash = %loaded_policy.identity.runtime_hash,
        server_id = server_id,
        listen_addr = %listen,
        "loaded policy for remote MCP edge"
    );

    let (wrapped_cmd, wrapped_args) = command
        .split_first()
        .ok_or_else(|| CliError::cli_other_error("empty MCP server command".to_string()))?;

    let auth_token = optional_secret_with_env_fallback(auth_token, "CHIO_MCP_AUTH_TOKEN");
    let admin_token = optional_secret_with_env_fallback(admin_token, "CHIO_MCP_ADMIN_TOKEN");
    let egress_contract = remote_mcp_auth_egress_contract(
        server_id,
        auth_jwt_discovery_url,
        auth_introspection_url,
        auth_jwt_provider_profile,
        auth_jwt_issuer,
        auth_jwks_uri,
    )?;
    let native_launch_factory = Arc::new(crate::mcp_cli::SignedCagePolicyLaunchFactory::new(
        cage_policy_path.to_path_buf(),
        cage_policy_signer.to_string(),
    )?);

    remote_mcp::serve_http(remote_mcp::RemoteServeHttpConfig {
        dpop_replay_authority: configured_dpop_replay_authority()?,
        transport,
        trusted_proxy: trusted_proxy_token_file
            .map(|path| {
                remote_mcp::TrustedProxyConfig::from_token_file(trusted_proxy_peers.to_vec(), path)
            })
            .transpose()?,
        approval: approval_config
            .map(remote_mcp::RemoteApprovalConfig::load)
            .transpose()?,
        clock: Default::default(),
        listen,
        auth_token,
        auth_jwt_public_key: auth_jwt_public_key.map(ToOwned::to_owned),
        auth_jwt_discovery_url: auth_jwt_discovery_url.map(ToOwned::to_owned),
        auth_introspection_url: auth_introspection_url.map(ToOwned::to_owned),
        auth_introspection_client_id: auth_introspection_client_id.map(ToOwned::to_owned),
        auth_introspection_client_secret: auth_introspection_client_secret.map(ToOwned::to_owned),
        auth_jwt_provider_profile,
        auth_server_seed_path: auth_server_seed_file.map(Path::to_path_buf),
        identity_federation_seed_path: identity_federation_seed_file.map(Path::to_path_buf),
        enterprise_providers_file: enterprise_providers_file.map(Path::to_path_buf),
        auth_jwt_issuer: auth_jwt_issuer.map(ToOwned::to_owned),
        auth_jwt_audience: auth_jwt_audience.map(ToOwned::to_owned),
        admin_token,
        control_url: control_url.map(ToOwned::to_owned),
        control_internal_url: control_internal_url.map(ToOwned::to_owned),
        control_token: control_token.map(ToOwned::to_owned),
        public_base_url: public_base_url.map(ToOwned::to_owned),
        auth_servers: auth_servers.to_vec(),
        auth_authorization_endpoint: auth_authorization_endpoint.map(ToOwned::to_owned),
        auth_token_endpoint: auth_token_endpoint.map(ToOwned::to_owned),
        auth_registration_endpoint: auth_registration_endpoint.map(ToOwned::to_owned),
        auth_jwks_uri: auth_jwks_uri.map(ToOwned::to_owned),
        auth_scopes: auth_scopes.to_vec(),
        auth_clients: auth_clients.to_vec(),
        auth_subject: auth_subject.to_string(),
        auth_code_ttl_secs,
        auth_access_token_ttl_secs,
        receipt_db_path: receipt_db_path.map(std::path::Path::to_path_buf),
        receipt_trust: receipt_trust.cloned(),
        revocation_db_path: revocation_db_path.map(std::path::Path::to_path_buf),
        kernel_receipt_seed_file: kernel_roles.receipt_seed_file.clone(),
        kernel_receipt_key: kernel_roles.receipt_key.clone(),
        kernel_dispatch_seed_file: kernel_roles.dispatch_seed_file.clone(),
        kernel_dispatch_key: kernel_roles.dispatch_key.clone(),
        kernel_capability_seed_file: kernel_roles.capability_seed_file.clone(),
        kernel_capability_key: kernel_roles.capability_key.clone(),
        authority_seed_path: authority_seed_path.map(std::path::Path::to_path_buf),
        authority_db_path: authority_db_path.map(std::path::Path::to_path_buf),
        budget_db_path: budget_db_path.map(std::path::Path::to_path_buf),
        session_db_path: session_db_path.map(std::path::Path::to_path_buf),
        resume_hmac_keyring_path: resume_hmac_keyring_path.map(Path::to_path_buf),
        policy_path: policy_path.to_path_buf(),
        server_id: server_id.to_string(),
        server_name: server_name.unwrap_or(server_id).to_string(),
        server_version: server_version
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string(),
        signed_manifest_path: signed_manifest_path.map(Path::to_path_buf),
        manifest_public_key: manifest_public_key.map(ToOwned::to_owned),
        native_launch_factory,
        page_size,
        tools_list_changed,
        shared_hosted_owner,
        wrapped_command: wrapped_cmd.clone(),
        wrapped_args: wrapped_args.to_vec(),
        egress_contract,
    })
}

pub(crate) fn optional_secret_with_env_fallback(
    value: Option<&str>,
    fallback_env: &str,
) -> Option<String> {
    value.map(ToOwned::to_owned).or_else(|| {
        std::env::var(fallback_env)
            .ok()
            .filter(|value| !value.is_empty())
    })
}

pub(crate) fn require_revocation_db_path(
    revocation_db_path: Option<&Path>,
) -> Result<&Path, CliError> {
    revocation_db_path.ok_or_else(|| {
        CliError::cli_other_error(
            "trust commands require --revocation-db <path> so persisted trust state is explicit"
                .to_string(),
        )
    })
}

pub(crate) fn require_receipt_db_path(receipt_db_path: Option<&Path>) -> Result<&Path, CliError> {
    receipt_db_path.ok_or_else(|| {
        CliError::cli_other_error(
            "shared evidence commands require --receipt-db <path> when --control-url is not set"
                .to_string(),
        )
    })
}

fn load_roster_policy(path: &Path) -> Result<trust_control::RosterPolicy, CliError> {
    let bytes = crate::input::read(path).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to read roster policy file `{}`: {error}",
            path.display()
        ))
    })?;
    crate::input::json(&bytes).map_err(|error| {
        CliError::cli_other_error(format!(
            "failed to parse roster policy file `{}`: {error}",
            path.display()
        ))
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FiscalEnrollmentFile {
    schema_keys: crate::pinned_keys::SchemaKeyPins,
    charter_refs: Vec<chio_core::receipt::lineage::SignedBodyRef>,
}

/// The fiscal enrollment: every fiscal signer resolves under the role the
/// registry assigns its schema, and only the listed charters are admitted.
fn load_fiscal_enrollment(path: &Path) -> Result<trust_control::FiscalEnrollment, CliError> {
    const MAX_FISCAL_ENROLLMENT_BYTES: usize = 256 * 1024;
    let bytes = crate::input::read_regular(path, MAX_FISCAL_ENROLLMENT_BYTES)?;
    let file: FiscalEnrollmentFile = crate::input::decode(&bytes, MAX_FISCAL_ENROLLMENT_BYTES)
        .map_err(|error| {
            CliError::cli_other_error(format!("--fiscal-enrollment-file is invalid: {error}"))
        })?;
    let keys =
        crate::pinned_keys::schema_role_keys(&file.schema_keys, &[], "--fiscal-enrollment-file")
            .map_err(CliError::cli_other_error)?;
    Ok(trust_control::FiscalEnrollment::new(
        std::sync::Arc::new(keys),
        file.charter_refs,
    ))
}

/// Parses `--capital-authority-key` values. No keys yields `None`, which
/// the service treats as unconfigured and refuses capital issuance.
fn parse_capital_authority_keys(
    keys: &[String],
) -> Result<Option<chio_kernel::TrustedCapitalAuthority>, CliError> {
    if keys.is_empty() {
        return Ok(None);
    }
    let parsed = keys
        .iter()
        .map(|key| {
            chio_core::crypto::PublicKey::from_text(key).map_err(|error| {
                CliError::cli_other_error(format!(
                    "invalid --capital-authority-key `{key}`: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    chio_kernel::TrustedCapitalAuthority::new(parsed)
        .map(Some)
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}

/// Parses `--federation-identity-key` values (`pk1.` text) into the
/// enrolled own-organization FederationIdentity keys. No keys yields `None`,
/// which refuses every federation admission policy.
pub(crate) fn parse_federation_identity_keys(
    keys: &[String],
) -> Result<Option<chio_core::crypto::DisjointRoleKeys>, CliError> {
    if keys.is_empty() {
        return Ok(None);
    }
    let pins = keys
        .iter()
        .map(|key| {
            chio_core::crypto::PublicKey::from_text(key)
                .map(|key| (chio_core::crypto::AuthorityRole::FederationIdentity, key))
                .map_err(|error| {
                    CliError::cli_other_error(format!(
                        "invalid --federation-identity-key `{key}`: {error}"
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    chio_core::crypto::DisjointRoleKeys::from_pins(pins)
        .map(Some)
        .map_err(|error| CliError::cli_other_error(error.to_string()))
}

/// Local federation policy registries require at least one
/// `--federation-identity-key`.
pub(crate) fn require_federation_identity_keys(
    keys: &[String],
) -> Result<chio_core::crypto::DisjointRoleKeys, CliError> {
    parse_federation_identity_keys(keys)?.ok_or_else(|| {
        CliError::cli_other_error(
            "local federation policy registries require --federation-identity-key".to_string(),
        )
    })
}

pub(crate) fn cmd_trust_serve(
    transport: chio_http_serve::ServerTransportConfig,
    listen: SocketAddr,
    access_config: &Path,
    trusted_receipt_keys: &[String],
    trusted_receipt_keys_file: Option<&Path>,
    authority_keyring_config_path: Option<&Path>,
    authority_keyring_receipt_anchor_root: Option<&Path>,
    policy_path: Option<&Path>,
    enterprise_providers_file: Option<&Path>,
    federation_policies_file: Option<&Path>,
    federation_identity_keys: &[String],
    pin_files: TrustServicePinFiles,
    scim_lifecycle_file: Option<&Path>,
    verifier_policies_file: Option<&Path>,
    verifier_challenge_db: Option<&Path>,
    passport_statuses_file: Option<&Path>,
    revocation_partners_file: Option<&Path>,
    passport_issuance_offers_file: Option<&Path>,
    certification_registry_file: Option<&Path>,
    certification_discovery_file: Option<&Path>,
    fiscal_genesis_policy: Option<&Path>,
    fiscal_enrollment_file: Option<&Path>,
    fiscal_anchor_url: Option<&str>,
    fiscal_anchor_token: Option<&str>,
    fiscal_admission_authority_id: &str,
    fiscal_admission_signer_key_epoch: u64,
    fiscal_admission_signing_seed: Option<&Path>,
    fiscal_anchor_timeout_seconds: u64,
    receipt_db_path: Option<&Path>,
    receipt_query_snapshot_quota_bytes: u64,
    revocation_db_path: Option<&Path>,
    authority_seed_path: Option<&Path>,
    authority_db_path: Option<&Path>,
    budget_db_path: Option<&Path>,
    session_db_path: Option<&Path>,
    advertise_url: Option<&str>,
    allow_local_peer_urls: bool,
    certification_public_metadata_ttl_seconds: u64,
    cluster_sync_interval_ms: u64,
    cluster_peer_replay_db_path: Option<&Path>,
    authority_replication_max_future_skew_seconds: u64,
    roster_policy_file: Option<&Path>,
    capital_authority_keys: &[String],
) -> Result<(), CliError> {
    // Validate identity before CLI-side key creation or policy/store work.
    chio_control_plane::server_transport::prepare(&transport, listen)?;
    // The host retains publication authority for the lifetime of the blocking service.
    let (_receipt_controller, receipt_trust) =
        receipt_trust::operator_receipt_trust(trusted_receipt_keys, trusted_receipt_keys_file)?;
    let access = std::sync::Arc::new(trust_control::caller_credentials::TrustAccess::load(
        access_config,
    )?);
    let (issuance_policy, runtime_assurance_policy) = policy_path
        .map(load_policy)
        .transpose()?
        .map(|loaded| (loaded.issuance_policy, loaded.runtime_assurance_policy))
        .unwrap_or((None, None));
    let roster_policy = roster_policy_file.map(load_roster_policy).transpose()?;
    let capital_authority = parse_capital_authority_keys(capital_authority_keys)?;
    let federation_identity =
        parse_federation_identity_keys(federation_identity_keys)?.map(std::sync::Arc::new);
    // This CLI has no independent Capability enrollment. A seed or existing
    // authority database supports status reads without authorizing issuance.
    if authority_keyring_config_path.is_some() {
        return Err(CliError::cli_other_error(
            "trust serve cannot supply the enrolled Capability issuer required by --authority-keyring-config",
        ));
    }
    let fiscal_runtime = match (
        fiscal_genesis_policy,
        fiscal_anchor_url,
        fiscal_anchor_token,
        fiscal_admission_signing_seed,
    ) {
        (Some(policy), Some(anchor_url), Some(anchor_token), Some(admission_seed)) => {
            Some(trust_control::TrustFiscalRuntimeConfig::from_policy_file(
                policy,
                load_fiscal_enrollment(fiscal_enrollment_file.ok_or_else(|| {
                    CliError::cli_other_error(
                        "the fiscal runtime requires --fiscal-enrollment-file".to_owned(),
                    )
                })?)?,
                anchor_url.to_owned(),
                anchor_token.to_owned(),
                std::time::Duration::from_secs(fiscal_anchor_timeout_seconds),
                fiscal_admission_authority_id.to_owned(),
                fiscal_admission_signer_key_epoch,
                admission_seed.to_path_buf(),
            )?)
        }
        (None, None, None, None) => None,
        _ => {
            return Err(CliError::cli_other_error(
                "fiscal runtime requires --fiscal-genesis-policy, --fiscal-anchor-url, --fiscal-anchor-token, and --fiscal-admission-signing-seed together"
                    .to_owned(),
            ));
        }
    };
    trust_control::serve(trust_control::TrustServiceConfig {
        transport,
        listen,
        access,
        receipt_trust,
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: receipt_db_path.map(Path::to_path_buf),
        receipt_query_snapshot_quota_bytes,
        revocation_db_path: revocation_db_path.map(Path::to_path_buf),
        authority_seed_path: authority_seed_path.map(Path::to_path_buf),
        authority_db_path: authority_db_path.map(Path::to_path_buf),
        authority_keyring_config_path: authority_keyring_config_path.map(Path::to_path_buf),
        authority_keyring_receipt_anchor_root: authority_keyring_receipt_anchor_root
            .map(Path::to_path_buf),
        budget_db_path: budget_db_path.map(Path::to_path_buf),
        cluster_peer_replay_db_path: cluster_peer_replay_db_path.map(Path::to_path_buf),
        joint_authority_db_path: session_db_path.map(Path::to_path_buf),
        fiscal_runtime,
        enterprise_providers_file: enterprise_providers_file.map(Path::to_path_buf),
        federation_policies_file: federation_policies_file.map(Path::to_path_buf),
        federation_identity,
        runtime_attestation_import_signers_file: pin_files.runtime_attestation_import_signers,
        trust_service_attestation_seed_path: pin_files.trust_service_attestation_seed,
        scim_lifecycle_file: scim_lifecycle_file.map(Path::to_path_buf),
        verifier_policies_file: verifier_policies_file.map(Path::to_path_buf),
        trusted_passport_verifier_policy_keys_file: pin_files.trusted_passport_verifier_policy_keys,
        verifier_challenge_db_path: verifier_challenge_db.map(Path::to_path_buf),
        passport_statuses_file: passport_statuses_file.map(Path::to_path_buf),
        revocation_partners_file: revocation_partners_file.map(Path::to_path_buf),
        trusted_partner_issuers_file: pin_files.trusted_partner_issuers,
        trusted_certifier_keys_file: pin_files.certifier_pins.trusted_certifier_keys_file,
        trusted_checkpoint_keys_file: pin_files.checkpoint_pins.trusted_checkpoint_keys_file,
        passport_issuance_offers_file: passport_issuance_offers_file.map(Path::to_path_buf),
        certification_registry_file: certification_registry_file.map(Path::to_path_buf),
        certification_discovery_file: certification_discovery_file.map(Path::to_path_buf),
        issuance_policy,
        runtime_assurance_policy,
        advertise_url: advertise_url.map(ToOwned::to_owned),
        allow_local_peer_urls,
        certification_public_metadata_ttl_seconds,
        cluster_sync_interval: std::time::Duration::from_millis(cluster_sync_interval_ms.max(50)),
        authority_replication_max_future_skew_seconds,
        roster_policy,
        capital_authority,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        // The finding surfaces stay at 409 until an operator-supplied
        // authority roster is wired through; serving them from defaults
        // would publish a venue nobody pinned.
        finding_market: None,
    })
}

pub(crate) fn cmd_trust_revoke(
    capability_id: &str,
    json_output: bool,
    revocation_db_path: Option<&std::path::Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let (newly_revoked, backend_label) = if let Some(url) = control_url {
        let token = require_control_token(control_token)?;
        let response = trust_control::service_runtime::client::build_client(url, token)?
            .revoke_capability(
                capability_id,
                chio_core_types::root_authority::RevocationReason::OperatorRequest,
            )?;
        (response.roots_revoked > 0, url.to_string())
    } else {
        let path = require_revocation_db_path(revocation_db_path)?;
        let store = chio_store_sqlite::SqliteRevocationStore::open(path)?;
        (store.revoke(capability_id)?, path.display().to_string())
    };

    if json_output {
        let output = serde_json::json!({
            "capability_id": capability_id,
            "revoked": true,
            "newly_revoked": newly_revoked,
            "revocation_backend": backend_label,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output).unwrap_or_default()
        );
    } else {
        println!("capability_id: {capability_id}");
        println!("revoked:       true");
        println!("newly_revoked: {newly_revoked}");
        println!("backend:       {backend_label}");
    }

    Ok(())
}

pub(crate) fn cmd_trust_status(
    capability_id: &str,
    json_output: bool,
    revocation_db_path: Option<&std::path::Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let (revoked, backend_label) = if let Some(url) = control_url {
        let token = require_control_token(control_token)?;
        let revoked = trust_control::service_runtime::client::build_client(url, token)?
            .revocation_status(capability_id)?
            .revoked;
        (revoked, url.to_string())
    } else {
        let path = require_revocation_db_path(revocation_db_path)?;
        let store = chio_store_sqlite::SqliteRevocationStore::open(path)?;
        (store.is_revoked(capability_id)?, path.display().to_string())
    };

    if json_output {
        let output = serde_json::json!({
            "capability_id": capability_id,
            "revoked": revoked,
            "revocation_backend": backend_label,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&output).unwrap_or_default()
        );
    } else {
        println!("capability_id: {capability_id}");
        println!("revoked:       {revoked}");
        println!("backend:       {backend_label}");
    }

    Ok(())
}

#[cfg(test)]
mod runtime_local_error_domain_tests {
    use super::*;

    fn must_err<T: std::fmt::Debug>(result: Result<T, CliError>, context: &str) -> CliError {
        match result {
            Ok(value) => panic!("{context}: expected error, got {value:?}"),
            Err(error) => error,
        }
    }

    pub(super) fn assert_registry_error(
        err: &CliError,
        expected_code: &str,
        expected_domain: &str,
    ) {
        match err {
            CliError::Chio(chio) => {
                assert_eq!(chio.code().as_str(), expected_code);
                assert_eq!(chio.domain().as_str(), expected_domain);
            }
            other => panic!("expected registry-backed CliError::Chio, got: {other:?}"),
        }
    }

    #[test]
    fn missing_local_receipt_db_uses_cli_domain() {
        let error = must_err(
            require_receipt_db_path(None),
            "missing receipt db should fail closed",
        );

        assert_registry_error(&error, "urn:chio:error:cli:other", "cli");
    }

    #[test]
    fn in_memory_receipt_store_is_refused_without_ephemeral_optin() {
        for sentinel in [
            ":memory:",
            "file::memory:",
            "file:audit?mode=memory&cache=shared",
        ] {
            let error = must_err(
                require_durable_or_ephemeral_optin(Some(Path::new(sentinel)), false, None),
                "an in-memory receipt store must fail closed without --allow-ephemeral-receipts",
            );
            let message = error.to_string();
            assert!(
                message.contains("without durable receipts"),
                "unexpected error for {sentinel}: {message}"
            );
        }
    }

    #[test]
    fn in_memory_receipt_store_boots_only_with_the_ephemeral_optin() {
        assert!(
            require_durable_or_ephemeral_optin(Some(Path::new(":memory:")), true, None).is_ok(),
            "an in-memory receipt store is allowed once ephemeral receipts are opted into"
        );
    }

    #[test]
    fn durable_receipt_path_requires_private_signing_custody() {
        assert!(
            require_durable_or_ephemeral_optin(
                Some(Path::new("/var/lib/chio/receipts.db")),
                false,
                None,
            )
            .is_err(),
            "a durable receipt path without private signing custody must fail closed"
        );
    }

    #[test]
    fn in_memory_receipt_store_is_not_carried_through_as_durable() {
        // An in-memory path that cleared the boot gate must not reach the proxy
        // as a receipt_db, or the proxy opens in-memory stores yet reports a
        // durable receipt backend. It collapses to the no-store ephemeral path.
        for sentinel in [
            ":memory:",
            "file::memory:",
            "file:audit?mode=memory&cache=shared",
        ] {
            assert!(
                durable_receipt_db_path(Some(Path::new(sentinel))).is_none(),
                "in-memory path {sentinel} must not be treated as a durable receipt_db"
            );
        }
        assert!(durable_receipt_db_path(None).is_none());
        assert_eq!(
            durable_receipt_db_path(Some(Path::new("/var/lib/chio/receipts.db"))),
            Some(Path::new("/var/lib/chio/receipts.db")),
            "a filesystem path is a durable receipt_db and passes through"
        );
    }

    #[test]
    fn partial_credit_loss_lifecycle_amount_uses_cli_domain() {
        let error = must_err(
            crate::runtime_trust_reports::build_credit_loss_lifecycle_query(
                "bond-1",
                "delinquency",
                Some(100),
                None,
            ),
            "partial amount flags should fail closed",
        );

        assert_registry_error(&error, "urn:chio:error:cli:other", "cli");
    }
}

#[cfg(test)]
mod trusted_issuer_tests {
    use super::trusted_capability_issuers;

    #[test]
    fn the_pinned_control_authority_is_a_trusted_issuer() {
        let authority = chio_core::Keypair::generate().public_key();
        let named = chio_core::Keypair::generate().public_key();
        assert_eq!(
            trusted_capability_issuers(vec![named.clone()], Some(&authority)),
            vec![named.clone(), authority.clone()]
        );
        assert_eq!(
            trusted_capability_issuers(vec![authority.clone()], Some(&authority)),
            vec![authority]
        );
        assert_eq!(
            trusted_capability_issuers(vec![named.clone()], None),
            vec![named]
        );
    }
}

#[cfg(test)]
mod fiscal_enrollment_tests {
    use super::*;
    use chio_test_support::prelude::*;

    fn load(text: &str) -> Result<trust_control::FiscalEnrollment, CliError> {
        let dir = tempfile::tempdir().test_unwrap();
        let path = dir.path().join("fiscal-enrollment.json");
        std::fs::write(&path, text).test_unwrap();
        load_fiscal_enrollment(&path)
    }

    #[test]
    fn fiscal_enrollment_refuses_a_member_given_twice() {
        let error = load(r#"{"schemaKeys":{},"schemaKeys":{},"charterRefs":[]}"#)
            .err()
            .test_unwrap()
            .to_string();
        assert!(error.contains("signed-json-invalid-input"), "{error}");
    }

    #[test]
    fn fiscal_enrollment_refuses_an_oversized_file() {
        let mut text = String::from(r#"{"schemaKeys":{},"charterRefs":[]}"#);
        text.push_str(&" ".repeat(256 * 1024));
        assert!(load(&text).is_err());
    }
}
