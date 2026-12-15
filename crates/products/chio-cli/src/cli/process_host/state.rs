use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_control_plane::{policy, DurableAdmissionRuntime};
use chio_control_plane::{prepare_private_directory, PreparedPrivateDirectory};
use chio_core_types::capability::attenuation::scope_hash;
use chio_kernel::admission_operation::DurableAdmissionMode;
use chio_kernel::execution_nonce::{ExecutionNonceConfig, ExecutionNonceStore};
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_kernel::ChioKernel;
use chio_manifest::ToolManifest;
use chio_mcp_adapter::transport::StdioRequestTimeouts;
use chio_process::mailboxes::{MailboxConfig, SERVER_ID as MAILBOX_SERVER_ID};
use chio_process::{ProcessLimits, ProcessRuntime};
use serde::{Deserialize, Serialize};

use crate::CliError;

#[path = "state/enrollment.rs"]
mod enrollment;
use enrollment::ReceiptEnrollment;
#[cfg(target_os = "linux")]
#[path = "state/evidence_signer.rs"]
mod evidence_signer;
#[cfg(target_os = "linux")]
pub(super) use evidence_signer::HostReceiptSigner;

pub(super) const SCHEMA: &str = "chio.process.host.v1";
pub(super) const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub schema: String,
    pub policy: PathBuf,
    /// The root process's existing Subject role seed file
    /// (`chio key generate --role subject`). The host never creates it.
    pub root_subject_seed_file: PathBuf,
    #[serde(default)]
    pub servers: Vec<Server>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mailboxes: Vec<MailboxConfig>,
    /// The existing `manifest` role seed file of the native mailbox and child
    /// lifecycle servers. Required exactly when either is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_seed_file: Option<PathBuf>,
    pub limits: ProcessLimits,
    #[serde(default)]
    pub children: Vec<Child>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spawn_templates: Vec<SpawnTemplate>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supervised_children: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_broker: Option<super::native_broker::Config>,
}

struct OperationOwnedNonceOnly;

impl ExecutionNonceStore for OperationOwnedNonceOnly {
    fn reserve_until(&self, _: &str, _: i64) -> Result<bool, chio_kernel::KernelError> {
        Err(chio_kernel::KernelError::DurableAdmission(
            "operation-owned nonce custody is required".into(),
        ))
    }
    fn reserve_for_dispatch(
        &self,
        id: &str,
        expiry: i64,
        _: &str,
    ) -> Result<bool, chio_kernel::KernelError> {
        self.reserve_until(id, expiry)
    }
    fn rollback_dispatch_reservation(
        &self,
        _: &str,
        _: &str,
    ) -> Result<bool, chio_kernel::KernelError> {
        Err(chio_kernel::KernelError::DurableAdmission(
            "operation-owned nonce custody is required".into(),
        ))
    }
    fn is_consumed(&self, _: &str) -> Result<bool, chio_kernel::KernelError> {
        Err(chio_kernel::KernelError::DurableAdmission(
            "operation-owned nonce custody is required".into(),
        ))
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SpawnTemplate {
    pub id: String,
    pub tools: Vec<Route>,
    pub max_budget_share_bps: u16,
    /// The bounded pool of existing Subject role seed files this template's
    /// dynamic children consume, one per child for life. An exhausted pool
    /// refuses with SPAWN_IDENTITY_POOL_EXHAUSTED; files are never reused.
    pub subject_seed_files: Vec<PathBuf>,
}

/// Most identities one spawn template's pool may name.
pub(super) const MAX_SPAWN_POOL: usize = 128;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Server {
    pub id: String,
    /// An absolute executable followed by its literal arguments. No shell.
    pub command: Vec<String>,
    /// Operator-selected MCP request deadline, including service setup and cleanup.
    #[serde(default = "default_request_timeout_seconds")]
    pub request_timeout_seconds: u64,
    #[serde(default)]
    pub launch_policy: Option<PathBuf>,
    #[serde(default)]
    pub launch_policy_signer: Option<String>,
}

fn default_request_timeout_seconds() -> u64 {
    StdioRequestTimeouts::default().request_timeout_seconds()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Child {
    pub id: String,
    pub parent: String,
    /// This child's existing Subject role seed file. The host never creates it.
    pub subject_seed_file: PathBuf,
    pub tools: Vec<Route>,
    /// Omitted, the child takes its parent's whole budget (a plain
    /// delegation when its tools equal its parent's scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_share_bps: Option<u16>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Route {
    pub server_id: String,
    pub tool_name: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub config: Config,
    pub source_policy_hash: String,
    pub runtime_policy_hash: String,
    pub manifests: Vec<ToolManifest>,
    /// The process ABI this host was initialized under.
    pub abi: String,
    /// The build that initialized the host, for diagnostics only; the ABI is
    /// the compatibility contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_by: Option<String>,
}

/// The build writing host state, recorded for diagnostics.
pub(super) fn code_identity() -> String {
    format!("chio-cli {}", env!("CARGO_PKG_VERSION"))
}

/// Refuse state recorded under another process ABI. State never migrates
/// across ABIs implicitly; export and import carry the ABI and refuse the
/// same way.
pub(super) fn require_abi(recorded: &str, what: &str) -> Result<(), CliError> {
    if recorded == chio_process::PROCESS_ABI {
        return Ok(());
    }
    Err(error(format!(
        "{what} was recorded under process ABI {recorded}; this build speaks {}",
        chio_process::PROCESS_ABI
    )))
}

pub(super) fn error(error: impl std::fmt::Display) -> CliError {
    CliError::cli_other_error(format!("process host: {error}"))
}

pub(super) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, CliError> {
    let bytes = crate::input::read_regular(path, MAX_CONFIG_BYTES as usize)?;
    Ok(crate::input::decode(&bytes, MAX_CONFIG_BYTES as usize)?)
}

pub(super) fn read_current_record(path: &Path) -> Result<Record, CliError> {
    let value: serde_json::Value = read_json(path)?;
    let abi = match value.get("abi") {
        Some(serde_json::Value::String(abi)) => abi.clone(),
        None => return Err(error("host state lacks its process ABI")),
        Some(_) => return Err(error("host ABI must be a string")),
    };
    // Check the ABI before decoding manifest or configuration fields, so state
    // written under another ABI is refused rather than partially decoded.
    require_abi(&abi, "host state")?;
    crate::input::project(value)
}

pub(super) fn identifier(id: &str) -> Result<(), CliError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(error(
            "host ids must contain 1-64 ASCII letters, digits, underscores or hyphens",
        ));
    }
    Ok(())
}

pub(super) fn write_secret(
    directory: &PreparedPrivateDirectory,
    name: &std::ffi::OsStr,
    bytes: &[u8],
) -> Result<(), CliError> {
    directory.validate_path_identity()?;
    directory.write_new_secret(Path::new(name), bytes)?;
    directory.validate_path_identity()?;
    Ok(())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let source = std::fs::canonicalize(path)?;
        let mut config: Self = read_json(&source)?;
        if config.policy.is_relative() {
            config.policy = source
                .parent()
                .ok_or_else(|| error("configuration has no parent"))?
                .join(&config.policy);
        }
        config.policy = std::fs::canonicalize(&config.policy)?;
        let parent = source
            .parent()
            .ok_or_else(|| error("configuration has no parent"))?;
        for server in &mut config.servers {
            let policy = server.launch_policy.as_mut().ok_or_else(|| {
                error("native MCP servers require launch_policy and launch_policy_signer")
            })?;
            if policy.is_relative() {
                *policy = parent.join(&*policy);
            }
            *policy = std::fs::canonicalize(&*policy)?;
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), CliError> {
        if let Some(broker) = &self.native_broker {
            broker.validate(self)?;
        }
        if self.supervised_children && self.spawn_templates.is_empty() {
            return Err(error("supervised children require spawn templates"));
        }
        if self.schema != SCHEMA
            || (self.servers.is_empty()
                && self.mailboxes.is_empty()
                && self.spawn_templates.is_empty())
            || self.servers.len() > 32
            || self.mailboxes.len() > 32
            || self.spawn_templates.len() > 32
        {
            return Err(error("expected chio.process.host.v1 with a configured tool source and at most 32 servers, mailboxes and spawn templates each"));
        }
        if !self.policy.is_absolute()
            || self.children.len() > 1024
            || self.limits.max_calls == 0
            || self.limits.max_depth > 64
            || self.limits.max_processes == 0
            || self.children.len() as u64 + 1 > u64::from(self.limits.max_processes)
        {
            return Err(error("invalid host paths or process tree limits"));
        }
        let mut servers = BTreeSet::new();
        if !self.spawn_templates.is_empty() {
            servers.insert(super::lifecycle::SERVER_ID);
        }
        if !self.mailboxes.is_empty() {
            servers.insert(MAILBOX_SERVER_ID);
        }
        let native_servers = !self.mailboxes.is_empty() || !self.spawn_templates.is_empty();
        if native_servers == self.manifest_seed_file.is_none() {
            return Err(error(
                "manifest_seed_file is required exactly when mailboxes or spawn templates are configured",
            ));
        }
        let mut channels = BTreeSet::new();
        for channel in &self.mailboxes {
            channel.validate().map_err(error)?;
            if !channels.insert(channel.id.as_str()) {
                return Err(error("mailbox ids must be unique"));
            }
        }
        for server in &self.servers {
            identifier(&server.id)?;
            StdioRequestTimeouts::with_request_timeout_seconds(server.request_timeout_seconds)
                .map_err(error)?;
            if !server
                .launch_policy
                .as_ref()
                .is_some_and(|path| path.is_absolute())
            {
                return Err(error(
                    "native MCP servers require an absolute launch_policy",
                ));
            }
            let signer = server
                .launch_policy_signer
                .as_deref()
                .ok_or_else(|| error("native MCP servers require launch_policy_signer"))?;
            crate::mcp_cli::parse_cage_policy_trust_root(signer)?;
            if !servers.insert(server.id.as_str())
                || server.command.is_empty()
                || server.command.len() > 128
                || !Path::new(&server.command[0]).is_absolute()
                || server
                    .command
                    .iter()
                    .any(|arg| arg.contains('\0') || arg.len() > 16_384)
            {
                return Err(error("servers require unique ids and a bounded command starting with an absolute executable"));
            }
        }
        let mut processes = BTreeSet::from(["root"]);
        let mut templates = BTreeSet::new();
        for template in &self.spawn_templates {
            identifier(&template.id)?;
            if template.id.len() > 48
                || !templates.insert(&template.id)
                || template.tools.is_empty()
                || template.tools.len() > 1024
                || template.max_budget_share_bps == 0
                || template.max_budget_share_bps > 10_000
            {
                return Err(error(
                    "invalid spawn template identity, routes or budget share",
                ));
            }
            if template.subject_seed_files.is_empty()
                || template.subject_seed_files.len() > MAX_SPAWN_POOL
                || template
                    .subject_seed_files
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != template.subject_seed_files.len()
                || template
                    .subject_seed_files
                    .iter()
                    .any(|path| !path.is_absolute())
            {
                return Err(error(
                    "spawn template subject_seed_files must name 1 to 128 distinct absolute seed files",
                ));
            }
            let mut routes = BTreeSet::new();
            for route in &template.tools {
                if !servers.contains(route.server_id.as_str())
                    || route.tool_name.is_empty()
                    || route.tool_name.contains('*')
                    || !routes.insert((&route.server_id, &route.tool_name))
                {
                    return Err(error(
                        "template routes must be unique concrete tools on configured servers",
                    ));
                }
            }
        }
        for child in &self.children {
            identifier(&child.id)?;
            if !processes.contains(child.parent.as_str())
                || (!self.spawn_templates.is_empty() && child.id.starts_with("dyn_"))
                || !processes.insert(&child.id)
                || child.tools.is_empty()
                || child.tools.len() > 1024
                || child
                    .budget_share_bps
                    .is_some_and(|share| share == 0 || share > 10_000)
            {
                return Err(error(
                    "children need unique ids, an earlier parent, tools and a valid budget share",
                ));
            }
            let mut routes = BTreeSet::new();
            for route in &child.tools {
                if !servers.contains(route.server_id.as_str())
                    || route.tool_name.is_empty()
                    || route.tool_name.contains('*')
                    || !routes.insert((&route.server_id, &route.tool_name))
                {
                    return Err(error(
                        "child tool routes must be unique concrete tools on configured servers",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// A single host owns startup reconciliation and serving. Offline management
/// cannot open another kernel and reconcile an active host's in-flight calls.
pub(super) struct Lease {
    pub directory: PreparedPrivateDirectory,
    file: File,
}

impl Lease {
    pub fn acquire(path: &Path, initializing: bool) -> Result<Self, CliError> {
        let directory = Self::prepare(path, initializing)?;
        let require_empty = |directory: &PreparedPrivateDirectory| {
            if initializing
                && std::fs::read_dir(directory.path())?
                    .any(|entry| entry.map_or(true, |entry| entry.file_name() != enrollment::LOCK))
            {
                return Err(error("initialization requires an empty state directory"));
            }
            Ok(())
        };
        require_empty(&directory)?;
        let lease = Self::lock(directory)?;
        require_empty(&lease.directory)?;
        Ok(lease)
    }

    /// Check existing custody on both sides of the exclusive lock. Administrative
    /// callers and stopped-host readers keep their separate acquisition path.
    pub(super) fn for_kernel(
        path: &Path,
        initializing: bool,
        trust: &ReceiptTrustSource,
    ) -> Result<(Self, ReceiptEnrollment), CliError> {
        let directory = Self::prepare(path, false)?;
        let selected = ReceiptEnrollment::open(&directory, initializing, trust)?;
        let lease = Self::lock(directory)?;
        selected.require_files(&lease.directory, initializing)?;
        lease.require_lock()?;
        Ok((lease, selected))
    }

    fn prepare(path: &Path, allow_create: bool) -> Result<PreparedPrivateDirectory, CliError> {
        if !allow_create && !path.is_dir() {
            return Err(error("state directory does not exist"));
        }
        let directory = prepare_private_directory(path)?;
        if std::fs::metadata(directory.path())?.permissions().mode() & 0o077 != 0 {
            return Err(error("state directory must be private (0700)"));
        }
        Ok(directory)
    }

    fn lock(directory: PreparedPrivateDirectory) -> Result<Self, CliError> {
        directory.validate_path_identity()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.path().join(enrollment::LOCK))?;
        let lease = Self { directory, file };
        lease.require_lock()?;
        lease.file.try_lock().map_err(|_| {
            error(
                "host state is already in use; stop the serving host before administrative changes",
            )
        })?;
        lease.require_lock()?;
        Ok(lease)
    }

    pub(super) fn require_lock(&self) -> Result<(), CliError> {
        self.directory.validate_path_identity()?;
        let path = self.directory.path();
        let held = self.file.metadata()?;
        let named = std::fs::symlink_metadata(path.join(enrollment::LOCK))?;
        if !held.is_file()
            || !named.is_file()
            || held.dev() != named.dev()
            || held.ino() != named.ino()
            || held.nlink() != 1
            || held.permissions().mode() & 0o077 != 0
            || held.uid() != rustix::process::getuid().as_raw()
            || std::fs::metadata(path)?.permissions().mode() & 0o077 != 0
        {
            return Err(error("invalid or replaced host lock file"));
        }
        self.directory.validate_path_identity()?;
        Ok(())
    }
}

pub(super) struct KernelAssembly {
    pub kernel: ChioKernel,
    /// The kernel's Capability signer, for delegated child capabilities.
    pub key: chio_core_types::crypto::RoleSigner,
    pub authority: DurableAdmissionRuntime,
    pub receipts: Arc<chio_store_sqlite::SqliteReceiptStore>,
}

pub(super) fn kernel(
    lease: &Lease,
    loaded: policy::LoadedPolicy,
    initializing: bool,
    keyring_config: Option<&super::keyring::Config>,
    enrollment: &ReceiptEnrollment,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<KernelAssembly, CliError> {
    lease.require_lock()?;
    enrollment.require_files(&lease.directory, initializing)?;
    let assembled = kernel_with_clock(
        lease.directory.path(),
        loaded,
        initializing,
        keyring_config,
        Arc::new(chio_security_types::clock::SystemClock),
        &enrollment.trust,
        kernel_roles,
    )?;
    enrollment.require_key(
        assembled
            .kernel
            .key_id(chio_core_types::AuthorityRole::Receipt),
    )?;
    enrollment.require_files(&lease.directory, false)?;
    lease.require_lock()?;
    Ok(assembled)
}

/// Refusal for a host config with a keyring. KNOWN GAP: the kernel freezes
/// each authority slot's key at installation, so a key-log rotation would
/// leave the host's Capability slot on the retired key. Follow-up (a), owned
/// by L7: at issuance entry compare the router's signing_epoch with the
/// installed epoch and, under one lock, call reload_authorities with
/// verify_only_keys from the key-log retirement window.
pub(super) const PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED: &str =
    "PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED";

/// Refuse a keyring before any host state is opened.
pub(super) fn refuse_keyring<T>(keyring_config: Option<&T>) -> Result<(), CliError> {
    match keyring_config {
        Some(_) => Err(error(format!(
            "{PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED}: the process host cannot follow key-log rotation of its Capability slot; remove the keyring section"
        ))),
        None => Ok(()),
    }
}

pub(super) fn kernel_with_clock(
    directory: &Path,
    loaded: policy::LoadedPolicy,
    initializing: bool,
    keyring_config: Option<&super::keyring::Config>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
    receipt_trust: &ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<KernelAssembly, CliError> {
    refuse_keyring(keyring_config)?;
    let selected = receipt_trust.snapshot().map_err(error)?;
    if loaded.default_capabilities.len() != 1 {
        return Err(error(
            "host policy must define one default capability TTL group",
        ));
    }
    if loaded.kernel.durable_admission_mode != DurableAdmissionMode::All
        || loaded.kernel.allow_ephemeral_receipt_log
        || loaded.kernel.allow_ephemeral_revocation_store
    {
        return Err(error("host policy requires durable_admission_mode: all and persistent receipts and revocations"));
    }
    let swarm_required = loaded.kernel.require_swarm_admission;
    let dpop_authority = crate::runtime_cli::policy_dpop_replay_authority(&loaded)?;
    let root_scope = loaded.default_capabilities[0].scope.clone();
    let issuance = loaded.issuance_policy.clone();
    let assurance = loaded.runtime_assurance_policy.clone();
    // The host kernel signs with the operator's role seed files; its durable
    // store is bound to the enrolled Receipt key. No key lives under --state.
    let purpose = "chio process host";
    let receipt_key = kernel_roles.receipt_key(purpose)?.clone();
    let authority = DurableAdmissionRuntime::open_with_clock(
        &directory.join("authority.db"),
        &receipt_key,
        clock.clone(),
    )?;
    let key = kernel_roles.capability_signer(purpose)?;
    let capability_key = chio_core_types::crypto::Signer::public_key(&key)?;
    let mut kernel = chio_control_plane::build_kernel_with_clock(
        loaded,
        kernel_roles.kernel_inputs(purpose)?,
        clock,
    )
    .map_err(error)?;
    kernel.set_execution_nonce_store(
        ExecutionNonceConfig {
            require_nonce: true,
            ..ExecutionNonceConfig::default()
        },
        Box::new(OperationOwnedNonceOnly),
    );
    kernel
        .set_capability_trust_root(capability_key, scope_hash(&root_scope).map_err(error)?)
        .map_err(error)?;
    receipt_trust.require_current(&selected).map_err(error)?;
    let receipts = Arc::new(chio_store_sqlite::SqliteReceiptStore::open_with_clock(
        directory.join("receipts.db"),
        kernel.authority_clock(),
        chio_control_plane::kernel_receipt_store_trust(&kernel, receipt_trust.clone())?,
    )?);
    receipts.wait_for_writer_ready(std::time::Duration::from_secs(30))?;
    receipts.require_current_receipt_trust(&selected)?;
    kernel
        .set_receipt_store_handle(receipts.clone())
        .map_err(error)?;
    kernel
        .validate_web3_evidence_prerequisites()
        .map_err(error)?;
    if swarm_required && !initializing {
        super::swarm::install(directory, &authority, &mut kernel, kernel_roles)?;
    }
    authority.attach(&mut kernel, dpop_authority.as_ref())?;
    // The kernel's Capability role file is the only issuer; the reputation
    // and runtime-assurance gates still apply.
    crate::configure_capability_issuance_policy(
        &mut kernel,
        issuance,
        assurance,
        Some(&directory.join("receipts.db")),
        Some(receipt_trust),
        None,
    )?;
    receipts.require_current_receipt_trust(&selected)?;
    Ok(KernelAssembly {
        kernel,
        key,
        authority,
        receipts,
    })
}

pub(super) struct Host {
    // Stop the authority worker before dropping its kernel and signer owners.
    _broker_service: Option<super::native_broker::AuthorityService>,
    pub record: Record,
    pub runtime: ProcessRuntime,
    pub kernel: Arc<ChioKernel>,
    receipt_enrollment: Arc<ReceiptEnrollment>,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "retains key custody until the host lease is released"
        )
    )]
    #[cfg(target_os = "linux")]
    pub receipts: Arc<chio_store_sqlite::SqliteReceiptStore>,
    #[cfg(target_os = "linux")]
    pub authority: DurableAdmissionRuntime,
    #[cfg(target_os = "linux")]
    pub lifecycle: Option<Arc<super::lifecycle::Service>>,
    /// The operator's kernel role files: checkpointing and swarm signing
    /// load their roles from here when they run, and evidence verifies
    /// under their enrolled keys.
    kernel_roles: crate::KernelRoleSeedFiles,
    // Fields drop in declaration order. A replacement host cannot acquire the
    // lease while this host still owns a key selector or receipt writer.
    pub lease: Arc<Lease>,
}

impl Host {
    pub(super) fn receipt_key_id(&self) -> Result<chio_core_types::KeyId, CliError> {
        self.lease.require_lock()?;
        self.receipt_enrollment
            .require_key(self.kernel.key_id(chio_core_types::AuthorityRole::Receipt))?;
        Ok(self.receipt_enrollment.key_id())
    }

    /// The kernel's enrolled Receipt key, checked against the installed
    /// Receipt slot.
    pub(super) fn receipt_public_key(&self) -> Result<chio_core_types::PublicKey, CliError> {
        let key = self.kernel_roles.receipt_key("chio process host")?.clone();
        if Some(key.id()) != self.kernel.key_id(chio_core_types::AuthorityRole::Receipt) {
            return Err(error(
                "the enrolled Receipt key is not the kernel's Receipt slot",
            ));
        }
        Ok(key)
    }

    /// Every key the host's own evidence verifies under: the Receipt and
    /// Capability keys, and Dispatch, Checkpoint and Swarm when configured.
    pub(super) fn evidence_keys(
        &self,
    ) -> Result<super::receipt_evidence::KernelEvidenceKeys, CliError> {
        let capability = self
            .kernel_roles
            .capability_key
            .clone()
            .ok_or_else(|| error("host evidence requires --kernel-capability-key"))?;
        super::receipt_evidence::KernelEvidenceKeys::new(
            self.receipt_public_key()?,
            capability,
            self.kernel_roles.dispatch_key.clone(),
            self.kernel_roles.checkpoint_key.clone(),
            self.kernel_roles.swarm_key.clone(),
            "the host kernel role keys",
        )
    }

    pub(super) fn hold_receipt_publication(&self) -> Result<impl Drop + '_, CliError> {
        self.receipt_key_id()?;
        self.receipt_enrollment.hold_publication()
    }

    pub fn open(
        path: &Path,
        connect: bool,
        receipt_trust: &ReceiptTrustSource,
        kernel_roles: &crate::KernelRoleSeedFiles,
    ) -> Result<Self, CliError> {
        let (lease, enrollment) = Lease::for_kernel(path, false, receipt_trust)?;
        let record = read_current_record(&lease.directory.path().join("host.json"))?;
        require_abi(&record.abi, "host state")?;
        record.config.validate()?;
        let policy = policy::load_policy(&record.config.policy)?;
        if let Some(broker) = &record.config.native_broker {
            let default = policy
                .default_capabilities
                .first()
                .ok_or_else(|| error("host policy must define one default capability TTL group"))?;
            broker.validate_grant_quota(&default.scope)?;
        }
        if policy.identity.source_hash != record.source_policy_hash
            || policy.identity.runtime_hash != record.runtime_policy_hash
        {
            return Err(error("policy changed since initialization; restore the original policy to recover this host"));
        }
        let swarm_required = policy.kernel.require_swarm_admission;
        let KernelAssembly {
            mut kernel,
            key: issuer,
            authority,
            receipts: _receipts,
        } = kernel(
            &lease,
            policy,
            false,
            record
                .config
                .native_broker
                .as_ref()
                .and_then(|broker| broker.keyring.as_ref()),
            &enrollment,
            kernel_roles,
        )?;
        let lifecycle = if connect && !record.config.spawn_templates.is_empty() {
            let registry = chio_process::ProcessRegistry::open(
                lease.directory.path().join("process.db"),
                &kernel,
            )
            .map_err(error)?;
            super::provision::install_process_signers(&record.config, &registry)?;
            Some(Arc::new(super::lifecycle::Service::new(
                registry,
                record.config.spawn_templates.clone(),
                record.config.supervised_children,
                issuer,
                record.manifests.clone(),
                lease.directory.path().join("runner.db"),
            )))
        } else {
            None
        };
        let mut launch_receipts = std::collections::BTreeMap::new();
        if connect {
            let (servers, manifests, observed_launches) = super::serving::connect(
                &record.config,
                &mut kernel,
                lease.directory.path(),
                swarm_required,
                &authority,
                false,
            )?;
            launch_receipts = observed_launches;
            if chio_core_types::crypto::canonical_json_bytes(&manifests).map_err(error)?
                != chio_core_types::crypto::canonical_json_bytes(&record.manifests)
                    .map_err(error)?
            {
                return Err(error("host tool definitions changed since initialization"));
            }
            for server in servers {
                kernel.register_tool_server(server);
            }
            if let Some(service) = &lifecycle {
                kernel
                    .register_tool_server(Box::new(super::lifecycle::Connection(service.clone())));
            }
        }
        let routes =
            super::swarm::host_routes(lease.directory.path(), &record, &kernel, kernel_roles)?;
        let kernel = Arc::new(kernel);
        let broker_service = if connect {
            record
                .config
                .native_broker
                .as_ref()
                .map(|_| {
                    super::native_broker::AuthorityService::start(
                        &record.config,
                        lease.directory.path(),
                        &authority,
                        kernel.clone(),
                    )
                })
                .transpose()?
        } else {
            None
        };
        let runtime =
            ProcessRuntime::open(lease.directory.path().join("process.db"), kernel.clone())
                .map_err(error)?
                .with_routes(routes)
                .map_err(error)?
                .with_launch_receipts(launch_receipts)
                .map_err(error)?;
        let runtime =
            match &record.config.native_broker {
                Some(config) => runtime
                    .with_security_profile(config.security.clone())
                    .map_err(error)?
                    .with_supplemental_authorization_routes(config.routes.iter().map(|route| {
                        (route.quota.server_id.clone(), route.quota.tool_name.clone())
                    }))
                    .map_err(error)?,
                None => runtime,
            };
        if !record.config.spawn_templates.is_empty() || record.config.native_broker.is_some() {
            super::provision::install_process_signers(&record.config, &runtime.registry())?;
        }
        enrollment.require_files(&lease.directory, false)?;
        enrollment.require_key(kernel.key_id(chio_core_types::AuthorityRole::Receipt))?;
        lease.require_lock()?;
        Ok(Self {
            lease: Arc::new(lease),
            receipt_enrollment: Arc::new(enrollment),
            record,
            runtime,
            kernel,
            _broker_service: broker_service,
            #[cfg(target_os = "linux")]
            receipts: _receipts,
            #[cfg(target_os = "linux")]
            authority,
            #[cfg(target_os = "linux")]
            lifecycle,
            kernel_roles: kernel_roles.clone(),
        })
    }

    /// Seal the already committed tail through the host's existing writer.
    #[cfg(target_os = "linux")]
    pub fn checkpoint_receipts(&self) -> Result<(), CliError> {
        // Refuses with KERNEL_CHECKPOINT_ROLE_REQUIRED without the pair.
        let signer = self
            .kernel_roles
            .checkpoint_signer("receipt checkpointing")?;
        let checkpoint =
            chio_kernel_core::evidence_verify::CheckpointSigner::new(&signer).map_err(error)?;
        loop {
            let report = self
                .receipts
                .create_next_receipt_checkpoint(1024, checkpoint)?;
            if !report.created {
                if report.latest_committed_entry_seq != report.latest_checkpointed_entry_seq {
                    return Err(error("receipt log tail is not checkpointed"));
                }
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use chio_core_types::crypto::Keypair;
    use serde_json::{json, Value};

    use super::{read_current_record, Config, Server, SCHEMA};

    #[test]
    fn host_state_without_process_abi_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("host.json");
        std::fs::write(&path, serde_json::to_vec(&json!({"config": {}}))?)?;
        let error = match read_current_record(&path) {
            Ok(_) => return Err("host state without an ABI was read".into()),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            super::error("host state lacks its process ABI").to_string()
        );
        Ok(())
    }

    #[test]
    fn a_keyring_config_is_refused_by_name_before_any_state_opens() {
        assert!(super::refuse_keyring::<()>(None).is_ok());
        let refused = match super::refuse_keyring(Some(&())) {
            Ok(()) => panic!("a keyring config was accepted"),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            refused,
            super::error(format!(
                "{}: the process host cannot follow key-log rotation of its Capability slot; remove the keyring section",
                super::PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED
            ))
            .to_string()
        );
        assert!(refused.contains("PROCESS_HOST_KEYRING_ROTATION_UNSUPPORTED: "));
    }

    #[test]
    fn host_state_under_another_process_abi_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("host.json");
        for abi in ["chio.process.abi.v2", "chio.process.abi.v3"] {
            std::fs::write(
                &path,
                serde_json::to_vec(&json!({"abi": abi, "config": {}}))?,
            )?;
            let error = match read_current_record(&path) {
                Ok(_) => return Err("host state under another ABI was read".into()),
                Err(error) => error,
            };
            assert_eq!(
                error.to_string(),
                super::error(format!(
                    "host state was recorded under process ABI {abi}; this build speaks {}",
                    chio_process::PROCESS_ABI
                ))
                .to_string()
            );
        }
        Ok(())
    }

    fn server_fixture() -> Value {
        json!({
            "id": "reports",
            "command": ["/usr/bin/python3", "/tools/reports.py"],
            "launch_policy": "/policies/reports.json",
            "launch_policy_signer": Keypair::from_seed(&[73; 32]).public_key().to_text(),
        })
    }

    #[test]
    fn server_request_timeout_defaults_and_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        let server: Server = serde_json::from_value(server_fixture())?;
        assert_eq!(server.request_timeout_seconds, 60);

        for seconds in [1, 3600] {
            let mut value = server_fixture();
            value["request_timeout_seconds"] = json!(seconds);
            let server: Server = serde_json::from_value(value)?;
            assert_eq!(server.request_timeout_seconds, seconds);
            let restored: Server = serde_json::from_value(serde_json::to_value(server)?)?;
            assert_eq!(restored.request_timeout_seconds, seconds);
        }
        Ok(())
    }

    #[test]
    fn server_request_timeout_rejects_invalid_types_and_unknown_fields() {
        for invalid in [json!(-1), json!(1.5), json!("60"), json!(true), json!(null)] {
            let mut value = server_fixture();
            value["request_timeout_seconds"] = invalid.clone();
            assert!(
                serde_json::from_value::<Server>(value).is_err(),
                "accepted invalid request_timeout_seconds: {invalid}"
            );
        }

        let mut value = server_fixture();
        value["request_timeout_milliseconds"] = json!(1000);
        assert!(serde_json::from_value::<Server>(value).is_err());
    }

    #[test]
    fn config_request_timeout_rejects_out_of_range_values() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut config: Config = serde_json::from_value(json!({
            "schema": SCHEMA,
            "policy": "/policies/host.yaml",
            "servers": [server_fixture()],
            "limits": {"max_calls": 1, "max_processes": 1, "max_depth": 0},
        }))?;
        config.validate()?;

        for seconds in [1, 3600] {
            config.servers[0].request_timeout_seconds = seconds;
            config.validate()?;
        }
        for seconds in [0, 3601] {
            config.servers[0].request_timeout_seconds = seconds;
            let failure = config
                .validate()
                .err()
                .ok_or("accepted out-of-range request_timeout_seconds")?;
            assert!(
                failure.to_string().contains("request_timeout_seconds"),
                "unexpected validation error: {failure}"
            );
        }
        Ok(())
    }
}
