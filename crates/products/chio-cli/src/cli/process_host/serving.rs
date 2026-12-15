use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use chio_kernel::{ChioKernel, ToolServerConnection};
use chio_manifest::ToolManifest;
use chio_mcp_adapter::adapter::{McpAdapter, McpAdapterConfig};
use chio_mcp_adapter::server::AdaptedMcpServer;
use chio_mcp_adapter::transport::StdioRequestTimeouts;
use chio_process::mailboxes::MailboxServer;
use chio_process::worker::{WorkerServer, WorkerService};

use super::state::{error, Config, Host};
use crate::CliError;

pub(super) type ConnectedServers = (
    Vec<Box<dyn ToolServerConnection>>,
    Vec<ToolManifest>,
    BTreeMap<String, chio_process::ProcessLaunchReceipt>,
);

pub(super) fn worker_service(host: &Host) -> Result<WorkerService, CliError> {
    let mut service = WorkerService::new(host.runtime.clone()).with_error_observer(|error| {
        tracing::warn!(error = %error, "process worker request failed");
    });
    if let Some(config) = &host.record.config.native_broker {
        service = service.with_invocation_preparer(std::sync::Arc::new(
            super::native_broker::preparation::Preparer::new(
                config,
                host.kernel.authority_clock(),
            )?,
        ));
    }
    Ok(service)
}

/// The host's Manifest-role signer for its native servers (mailboxes and
/// child lifecycle), from the operator-provisioned manifest_seed_file.
fn manifest_signer(config: &Config) -> Result<chio_core_types::crypto::RoleSigner, CliError> {
    let path = config
        .manifest_seed_file
        .as_deref()
        .ok_or_else(|| error("native mailbox and lifecycle servers require manifest_seed_file"))?;
    Ok(chio_control_plane::load_role_seed(
        path,
        chio_control_plane::SeedBinding::Role(chio_core_types::crypto::AuthorityRole::Manifest),
    )?
    .role_signer(chio_core_types::crypto::AuthorityRole::Manifest)?)
}

pub(super) fn connect(
    config: &Config,
    kernel: &mut ChioKernel,
    directory: &Path,
    require_enforced: bool,
    authority: &chio_control_plane::DurableAdmissionRuntime,
    initializing: bool,
) -> Result<ConnectedServers, CliError> {
    if config.native_broker.is_some() {
        return super::native_broker::connect(config, kernel, directory, authority, initializing);
    }
    let mut servers: Vec<Box<dyn ToolServerConnection>> = Vec::new();
    let mut manifests = Vec::new();
    let mut launch_receipts = BTreeMap::new();
    for server in &config.servers {
        let arguments: Vec<_> = server.command[1..].iter().map(String::as_str).collect();
        let launch = crate::mcp_cli::load_native_mcp_launch(
            server
                .launch_policy
                .as_deref()
                .ok_or_else(|| error("missing MCP launch policy"))?,
            server
                .launch_policy_signer
                .as_deref()
                .ok_or_else(|| error("missing MCP launch policy signer"))?,
            &server.command[0],
            &arguments,
            None,
        )?;
        if launch.requires_flow_runtime() {
            return Err(error("this process host profile does not install an information-flow runtime; flow-required MCP manifests are refused"));
        }
        let registry = launch.manifest_registry().clone();
        let admitted = registry
            .verified_manifest(&server.id)
            .ok_or_else(|| error("MCP launch policy belongs to another server"))?;
        if require_enforced
            && admitted
                .manifest
                .required_permissions
                .as_ref()
                .is_none_or(|permissions| permissions.network_destinations.is_some())
        {
            return Err(error(
                "this governed route profile requires a manifest with no network destinations",
            ));
        }
        let adapter = McpAdapter::from_command_with_timeouts(
            &server.command[0],
            &arguments,
            McpAdapterConfig {
                server_id: server.id.clone(),
                server_name: admitted.manifest.name.clone(),
                server_version: admitted.manifest.version.clone(),
                signer: admitted.manifest.signer,
            },
            launch,
            StdioRequestTimeouts::with_request_timeout_seconds(server.request_timeout_seconds)
                .map_err(error)?,
        )
        .map_err(error)?;
        let adapter =
            AdaptedMcpServer::new_with_manifest_registry(adapter, &registry).map_err(error)?;
        if require_enforced && adapter.native_enforcement_evidence().is_none() {
            return Err(error(
                "governed process tool has no verified enforcement evidence",
            ));
        }
        if let Some(receipt) = adapter.native_enforcement_receipt() {
            let bytes = chio_core::canonical_json_bytes(receipt).map_err(error)?;
            launch_receipts.insert(
                server.id.clone(),
                chio_process::ProcessLaunchReceipt::new(
                    receipt.id.clone(),
                    chio_core::sha256_hex(&bytes),
                )
                .map_err(error)?,
            );
        } else if require_enforced {
            return Err(error(
                "governed process tool has no persisted enforcement receipt",
            ));
        }
        let mut manifest = adapter.manifest_clone();
        manifest.tools.sort_by(|a, b| a.name.cmp(&b.name));
        manifests.push(manifest);
        servers.push(Box::new(adapter));
    }
    if !config.mailboxes.is_empty() {
        let server = MailboxServer::open(
            directory.join("mailboxes.db"),
            kernel,
            &manifest_signer(config)?,
            config.mailboxes.clone(),
        )
        .map_err(error)?
        .attest_senders(
            chio_process::ProcessRegistry::open(directory.join("process.db"), kernel)
                .map_err(error)?,
        );
        let manifest = server.manifest();
        chio_manifest::validate_manifest(&manifest).map_err(error)?;
        manifests.push(manifest);
        servers.push(Box::new(server));
    }
    if !config.spawn_templates.is_empty() {
        let manifest = super::lifecycle::manifest(
            &config.spawn_templates,
            config.supervised_children,
            chio_core_types::crypto::Signer::public_key(&manifest_signer(config)?)
                .map_err(error)?
                .id(),
        );
        chio_manifest::validate_manifest(&manifest).map_err(error)?;
        manifests.push(manifest);
    }
    Ok((servers, manifests, launch_receipts))
}

pub(super) fn serve(
    state: &Path,
    socket: &Path,
    receipt_trust: &chio_kernel::receipt_store::ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let host = Host::open(state, true, receipt_trust, kernel_roles)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let listener = WorkerServer::bind(socket, worker_service(&host)?)?;
        let control = super::stop_control::ControlServer::bind(&host.lease)?;
        host.lease.directory.validate_path_identity()?;
        println!("{}", serde_json::json!({"ready": true, "protocol": chio_process::worker::PROTOCOL,
            "socket_path": std::fs::canonicalize(socket)?, "control_socket_path": control.path(),
            "stop": host.kernel.stop_control().status(), "kernel_receipt_key_id": host.kernel.key_id(chio_core_types::crypto::AuthorityRole::Receipt).map(|id| id.to_hex())}));
        std::io::stdout().flush()?;
        let control = tokio::spawn(control.serve(host.kernel.stop_control().clone()));
        let served = listener.serve(async {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = interrupt.recv() => {},
            }
        }).await;
        control.abort();
        served?;
        Ok::<_, CliError>(())
    })
}
