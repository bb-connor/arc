//! Configuration schema types for `chio.yaml`.
//!
//! Every struct uses `deny_unknown_fields` so that typos in config keys
//! are caught at parse time rather than silently ignored.

use chio_core::crypto::Signer as _;
use serde::Deserialize;

/// Root configuration parsed from `chio.yaml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChioConfig {
    /// Kernel configuration (required).
    pub kernel: KernelConfig,

    /// Adapter definitions. At least one is required.
    #[serde(default)]
    pub adapters: Vec<AdapterConfig>,

    /// Edge definitions (optional).
    #[serde(default)]
    pub edges: Vec<EdgeConfig>,

    /// Receipt store configuration (optional, defaults applied).
    #[serde(default)]
    pub receipts: ReceiptsConfig,

    /// Logging configuration (optional, defaults applied).
    #[serde(default)]
    pub logging: LoggingConfig,

    /// Telemetry configuration for OpenTelemetry export (optional).
    #[serde(default)]
    pub telemetry: TelemetrySection,

    /// Guard pipeline configuration (optional).
    #[serde(default)]
    pub guards: GuardsConfig,

    /// WASM guard modules loaded at runtime (optional).
    #[serde(default)]
    pub wasm_guards: Vec<WasmGuardEntry>,
}

/// Kernel default for the maximum capability delegation depth. The file schema
/// does not yet expose this knob, so a config-built kernel takes the same
/// conservative bound the runtime scaffolds use elsewhere.
const DEFAULT_MAX_DELEGATION_DEPTH: u32 = 5;

impl ChioConfig {
    /// Lower this validated file config into the runtime [`chio_kernel::KernelConfig`]
    /// used to construct a `ChioKernel`.
    ///
    /// This is the bridge that makes a loaded `chio.yaml` actually govern kernel
    /// behavior: the operator's `[kernel.deadlines]` budgets flow through
    /// [`KernelDeadlinesFileConfig::to_hot_path_deadline_config`] into the
    /// constructed kernel's `deadlines`, `kernel.authorities` loads one
    /// role-bound seed per kernel authority slot, and the `[receipts]` section
    /// governs the checkpoint cadence (`checkpoint_interval`) and retention
    /// window (`retention_days`) rather than silently defaulting them.
    ///
    /// Fields the file schema does not yet express take the kernel's own
    /// defaults, chosen fail-closed: nested sampling and elicitation stay
    /// disabled, no external capability issuers or verify-only keys are
    /// trusted, and ephemeral receipt logs and revocation stores are refused so
    /// successful dispatch requires durable receipt persistence and revocation
    /// state. Deployments that need those knobs configure them on the returned
    /// value before construction.
    pub fn to_kernel_config(&self) -> Result<chio_kernel::KernelConfig, crate::ConfigError> {
        let authorities = self.kernel.authorities.load()?;
        Ok(chio_kernel::KernelConfig {
            authorities: std::sync::Arc::new(authorities),
            verify_only_keys: Default::default(),
            capability_issuers: Default::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            policy_hash: String::new(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: false,
            // Fail-closed like the receipt log above: a file-configured
            // deployment must wire a durable revocation store rather than
            // silently accepting an in-memory set that forgets revocations on
            // restart.
            allow_ephemeral_revocation_store: false,
            // Honor the operator's `[receipts]` settings: the checkpoint cadence
            // and the retention window are parsed by this same crate, so they
            // must reach the kernel instead of reverting to hard-coded defaults.
            // The remaining `RetentionConfig` knobs (archive path, size ceiling,
            // tenant scope) are not yet expressed in the file schema and keep
            // their defaults.
            checkpoint_batch_size: self.receipts.checkpoint_interval,
            retention_config: Some(chio_kernel::RetentionConfig {
                retention_days: self.receipts.retention_days,
                ..chio_kernel::RetentionConfig::default()
            }),
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            deadlines: self.kernel.deadlines.to_hot_path_deadline_config(),
        })
    }
}

/// Kernel section -- the only section that is always required.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelConfig {
    /// Role seed files for the kernel's authority slots.
    pub authorities: KernelAuthoritiesFileConfig,

    /// Receipt store URI (e.g., "sqlite:///var/chio/receipts.db").
    #[serde(default = "default_receipt_store")]
    pub receipt_store: String,

    /// Log level override for the kernel.
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Hot-path wall-clock budgets. Optional; validated at load.
    #[serde(default)]
    pub deadlines: KernelDeadlinesFileConfig,
}

/// One kernel authority slot: a role-bound seed and the key ID it must derive.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleSeedFileConfig {
    /// Owner-only seed file or verified systemd credential path. The seed
    /// must be bound to this slot's role.
    pub seed_path: String,

    /// Pinned key ID (hex) of the slot's public key. A seed that derives any
    /// other key is refused.
    pub key_id: String,
}

/// Role seeds for the kernel authority slots. Receipt, Dispatch and Capability
/// are always required. Checkpoint is required when receipts are checkpointed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelAuthoritiesFileConfig {
    pub receipt: RoleSeedFileConfig,
    pub dispatch: RoleSeedFileConfig,
    pub capability: RoleSeedFileConfig,
    #[serde(default)]
    pub checkpoint: Option<RoleSeedFileConfig>,
    #[serde(default)]
    pub finding_pool: Option<RoleSeedFileConfig>,
}

impl RoleSeedFileConfig {
    fn load(
        &self,
        role: chio_core::crypto::AuthorityRole,
    ) -> Result<chio_core::crypto::RoleSigner, crate::ConfigError> {
        let slot = role.as_str();
        let pinned = chio_core::crypto::KeyId::from_hex(&self.key_id).map_err(|error| {
            crate::ConfigError::Kernel(format!("invalid kernel.authorities.{slot}.key_id: {error}"))
        })?;
        let signer =
            chio_keyring::load_role_seed_signer(&self.seed_path, role).map_err(|error| {
                crate::ConfigError::Kernel(format!("kernel.authorities.{slot}.seed_path: {error}"))
            })?;
        let derived = signer
            .public_key()
            .map_err(|error| {
                crate::ConfigError::Kernel(format!("kernel.authorities.{slot}: {error}"))
            })?
            .id();
        if derived != pinned {
            return Err(crate::ConfigError::Kernel(format!(
                "kernel.authorities.{slot}.seed_path derives a key other than the pinned key_id"
            )));
        }
        Ok(signer)
    }
}

impl KernelAuthoritiesFileConfig {
    /// Load every configured slot and install them under the matching profile.
    pub fn load(&self) -> Result<chio_kernel::KernelAuthorities, crate::ConfigError> {
        use chio_core::crypto::AuthorityRole;
        use chio_kernel::AuthorityProfile;

        let load_optional = |slot: &Option<RoleSeedFileConfig>, role| {
            slot.as_ref().map(|slot| slot.load(role)).transpose()
        };
        let spec = chio_kernel::KernelAuthoritiesSpec {
            receipt: self.receipt.load(AuthorityRole::Receipt)?,
            dispatch: self.dispatch.load(AuthorityRole::Dispatch)?,
            capability: self.capability.load(AuthorityRole::Capability)?,
            checkpoint: load_optional(&self.checkpoint, AuthorityRole::Checkpoint)?,
            finding_pool: load_optional(&self.finding_pool, AuthorityRole::FindingPool)?,
            exempt_dsse: None,
        };
        let profile = match (spec.checkpoint.is_some(), spec.finding_pool.is_some()) {
            (false, false) => AuthorityProfile::Local,
            (true, false) => AuthorityProfile::Checkpointing,
            (false, true) => AuthorityProfile::FindingMarket,
            (true, true) => AuthorityProfile::CheckpointingFindingMarket,
        };
        chio_kernel::KernelAuthorities::new(spec, profile)
            .map_err(|error| crate::ConfigError::Kernel(format!("kernel.authorities: {error}")))
    }
}

/// Config-file surface for the runtime hot-path deadline budgets. Only the
/// scalar budgets are exposed here; the per-guard and per-server override maps
/// are set programmatically. All fields optional so an absent
/// `[kernel.deadlines]` table is valid.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDeadlinesFileConfig {
    #[serde(default)]
    pub guard_pipeline_budget_ms: Option<u64>,
    #[serde(default)]
    pub dispatch_budget_ms: Option<u64>,
    #[serde(default)]
    pub receipt_append_budget_ms: Option<u64>,
    #[serde(default)]
    pub receipt_writer_poll_ms: Option<u64>,
    #[serde(default)]
    pub receipt_writer_stall_ms: Option<u64>,
}

impl KernelDeadlinesFileConfig {
    /// Overlay the file-configured scalar budgets onto the kernel defaults to
    /// produce the runtime deadline config. Each `Some` replaces the matching
    /// field; each `None` keeps the default. This is the bridge that lets an
    /// operator's `[kernel.deadlines]` table actually govern kernel behavior; the
    /// per-guard and per-server override maps are set programmatically, not from
    /// the file, so they retain their defaults.
    pub fn to_hot_path_deadline_config(&self) -> chio_kernel::HotPathDeadlineConfig {
        let mut config = chio_kernel::HotPathDeadlineConfig::default();
        if let Some(ms) = self.guard_pipeline_budget_ms {
            config.guard_pipeline_budget_ms = ms;
        }
        if let Some(ms) = self.dispatch_budget_ms {
            config.dispatch_budget_ms = ms;
        }
        if let Some(ms) = self.receipt_append_budget_ms {
            config.receipt_append_budget_ms = ms;
        }
        if let Some(ms) = self.receipt_writer_poll_ms {
            config.receipt_writer_poll_ms = ms;
        }
        if let Some(ms) = self.receipt_writer_stall_ms {
            config.receipt_writer_stall_ms = ms;
        }
        config
    }
}

/// A single adapter entry that connects to an upstream API.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterConfig {
    /// Unique identifier for this adapter, referenced by edges.
    pub id: String,

    /// Protocol type: "openapi", "grpc", "graphql", etc.
    pub protocol: String,

    /// Upstream URL of the API being protected.
    pub upstream: String,

    /// Path to the API specification file (e.g., an OpenAPI spec).
    #[serde(default)]
    pub spec: Option<String>,

    /// Authentication configuration for the upstream connection.
    #[serde(default)]
    pub auth: Option<AdapterAuthConfig>,
}

/// Authentication block for an adapter.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterAuthConfig {
    /// Auth type: "bearer", "api_key", "cookie", "mtls", "none".
    #[serde(rename = "type")]
    pub auth_type: String,

    /// Header name (required for bearer and api_key types).
    #[serde(default)]
    pub header: Option<String>,
}

/// An edge that exposes an adapter through a different protocol.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    /// Unique identifier for this edge.
    pub id: String,

    /// Edge protocol: "mcp", "a2a", etc.
    pub protocol: String,

    /// Adapter ID that this edge exposes. Must reference an existing adapter.
    pub expose_from: String,
}

/// Receipt store configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptsConfig {
    /// Store URI.
    #[serde(default = "default_receipt_store")]
    pub store: String,

    /// Number of receipts between Merkle checkpoints.
    #[serde(default = "default_checkpoint_interval")]
    pub checkpoint_interval: u64,

    /// How many days to retain receipts.
    #[serde(default = "default_retention_days")]
    pub retention_days: u64,
}

impl Default for ReceiptsConfig {
    fn default() -> Self {
        Self {
            store: default_receipt_store(),
            checkpoint_interval: default_checkpoint_interval(),
            retention_days: default_retention_days(),
        }
    }
}

/// Logging configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log level: "trace", "debug", "info", "warn", "error".
    #[serde(default = "default_log_level")]
    pub level: String,

    /// Output format: "json" or "text".
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

/// Telemetry configuration for OpenTelemetry span export.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySection {
    /// Whether OTel export is enabled.
    #[serde(default)]
    pub enabled: bool,

    /// OTel collector endpoint (e.g., "http://localhost:4317").
    #[serde(default)]
    pub endpoint: String,

    /// Service name reported to the collector.
    #[serde(default = "default_telemetry_service_name")]
    pub service_name: String,

    /// Whether to include receipt parameters in span attributes.
    /// Disabled by default to avoid leaking sensitive data.
    #[serde(default)]
    pub include_parameters: bool,

    /// Batch size for span export. 0 = export each span immediately.
    #[serde(default)]
    pub batch_size: usize,
}

impl Default for TelemetrySection {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            service_name: default_telemetry_service_name(),
            include_parameters: false,
            batch_size: 0,
        }
    }
}

fn default_telemetry_service_name() -> String {
    "chio-acp-proxy".to_string()
}

/// Guard pipeline configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardsConfig {
    /// Whether advisory signals can be promoted to deterministic guards
    /// via configuration. Defaults to `false`.
    #[serde(default)]
    pub allow_advisory_promotion: bool,

    /// Names of guards that must pass for every request (in addition to
    /// any guards declared on individual routes). Empty by default.
    #[serde(default)]
    pub required: Vec<String>,
}

/// A single WASM guard entry in the `wasm_guards` array.
///
/// Example YAML:
///
/// ```yaml
/// wasm_guards:
///   - name: custom-pii-guard
///     path: /etc/chio/guards/pii_guard.wasm
///     fuel_limit: 5000000
///     priority: 100
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmGuardEntry {
    /// Human-readable name for this guard (used in receipts and logs).
    pub name: String,

    /// Filesystem path to the `.wasm` module.
    pub path: String,

    /// Maximum fuel units the guest may consume per invocation.
    /// Defaults to 10,000,000 if omitted.
    #[serde(default = "default_wasm_fuel_limit")]
    pub fuel_limit: u64,

    /// Guard evaluation priority. Lower values run first.
    /// Defaults to 1000 if omitted.
    #[serde(default = "default_wasm_priority")]
    pub priority: u32,

    /// If true, a failure in this guard is treated as advisory (logged but
    /// not blocking). Defaults to `false` (fail-closed).
    #[serde(default)]
    pub advisory: bool,
}

fn default_wasm_fuel_limit() -> u64 {
    10_000_000
}

fn default_wasm_priority() -> u32 {
    1000
}

// -- Default value functions --

fn default_receipt_store() -> String {
    "sqlite:///var/chio/receipts.db".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_format() -> String {
    "json".to_string()
}

fn default_checkpoint_interval() -> u64 {
    100
}

fn default_retention_days() -> u64 {
    90
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_default_values() {
        let r = ReceiptsConfig::default();
        assert_eq!(r.store, "sqlite:///var/chio/receipts.db");
        assert_eq!(r.checkpoint_interval, 100);
        assert_eq!(r.retention_days, 90);
    }

    #[test]
    fn logging_default_values() {
        let l = LoggingConfig::default();
        assert_eq!(l.level, "info");
        assert_eq!(l.format, "json");
    }

    #[test]
    fn deny_unknown_fields_kernel() {
        let yaml = r#"
            receipt_store: "sqlite:///tmp/receipts.db"
            bogus_field: true
        "#;
        let result: Result<KernelConfig, _> = yaml_serde::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn deny_unknown_fields_adapter() {
        let yaml = r#"
            id: "test"
            protocol: "openapi"
            upstream: "http://localhost:8000"
            not_a_field: 42
        "#;
        let result: Result<AdapterConfig, _> = yaml_serde::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_adapter_with_auth() {
        let yaml = r#"
            id: "petstore"
            protocol: "openapi"
            upstream: "http://localhost:8000"
            spec: "./petstore.yaml"
            auth:
              type: "bearer"
              header: "Authorization"
        "#;
        let adapter: AdapterConfig =
            yaml_serde::from_str(yaml).unwrap_or_else(|e| panic!("deser failed: {e}"));
        assert_eq!(adapter.id, "petstore");
        let auth = adapter.auth.unwrap_or_else(|| panic!("auth missing"));
        assert_eq!(auth.auth_type, "bearer");
        assert_eq!(
            auth.header.unwrap_or_else(|| panic!("header missing")),
            "Authorization"
        );
    }

    /// Write one owner-only role seed per kernel slot and return the
    /// `authorities:` block that pins each derived key ID.
    fn seeded_authorities(dir: &std::path::Path) -> String {
        use chio_core::crypto::{AuthorityRole, Keypair};
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut block = String::from("  authorities:\n");
        let slots = [
            ("receipt", AuthorityRole::Receipt, 11u8),
            ("dispatch", AuthorityRole::Dispatch, 12),
            ("capability", AuthorityRole::Capability, 13),
            ("checkpoint", AuthorityRole::Checkpoint, 14),
        ];
        for (slot, role, fill) in slots {
            let seed = [fill; 32];
            let hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = dir.join(format!("{slot}.seed"));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap_or_else(|e| panic!("create {slot} seed: {e}"));
            file.write_all(format!("chio-seed.v1 {} {hex}\n", role.as_str()).as_bytes())
                .unwrap_or_else(|e| panic!("write {slot} seed: {e}"));
            let key_id = Keypair::from_seed(&seed).public_key().id().to_hex();
            block.push_str(&format!(
                "    {slot}:\n      seed_path: \"{}\"\n      key_id: \"{key_id}\"\n",
                path.display()
            ));
        }
        block
    }

    #[test]
    fn a_seed_that_derives_another_key_is_refused() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let block = seeded_authorities(dir.path());
        let swapped = block.replacen(
            &format!("{}", dir.path().join("receipt.seed").display()),
            &format!("{}", dir.path().join("dispatch.seed").display()),
            1,
        );
        let yaml = format!(
            "kernel:\n{swapped}\nadapters:\n  - id: \"petstore\"\n    protocol: \"openapi\"\n    upstream: \"http://localhost:8000\"\n"
        );
        let config =
            crate::load_from_str(&yaml).unwrap_or_else(|e| panic!("config should load: {e}"));
        assert!(matches!(
            config.to_kernel_config(),
            Err(crate::ConfigError::Kernel(_))
        ));
    }

    #[test]
    fn deadline_scalars_convert_into_kernel_config() {
        let file = KernelDeadlinesFileConfig {
            guard_pipeline_budget_ms: Some(1_500),
            dispatch_budget_ms: Some(2_500),
            receipt_append_budget_ms: Some(750),
            receipt_writer_poll_ms: Some(250),
            receipt_writer_stall_ms: Some(30_000),
        };
        let config = file.to_hot_path_deadline_config();
        assert_eq!(config.guard_pipeline_budget_ms, 1_500);
        assert_eq!(config.dispatch_budget_ms, 2_500);
        assert_eq!(config.receipt_append_budget_ms, 750);
        assert_eq!(config.receipt_writer_poll_ms, 250);
        assert_eq!(config.receipt_writer_stall_ms, 30_000);
    }

    #[test]
    fn absent_deadline_scalars_keep_kernel_defaults() {
        let config = KernelDeadlinesFileConfig::default().to_hot_path_deadline_config();
        let defaults = chio_kernel::HotPathDeadlineConfig::default();
        assert_eq!(
            config.guard_pipeline_budget_ms,
            defaults.guard_pipeline_budget_ms
        );
        assert_eq!(config.dispatch_budget_ms, defaults.dispatch_budget_ms);
        assert_eq!(
            config.receipt_append_budget_ms,
            defaults.receipt_append_budget_ms
        );
        assert_eq!(
            config.receipt_writer_poll_ms,
            defaults.receipt_writer_poll_ms
        );
        assert_eq!(
            config.receipt_writer_stall_ms,
            defaults.receipt_writer_stall_ms
        );
    }

    #[test]
    fn loaded_deadlines_reach_the_constructed_kernel_config() {
        // A loaded `chio.yaml` whose `[kernel.deadlines]` differs from every
        // kernel default must carry those budgets all the way into the runtime
        // `KernelConfig` the kernel is built from. A bridge that lowered
        // `HotPathDeadlineConfig::default()` instead would leave configured
        // budgets disabled; this asserts the operator's values win.
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let authorities = seeded_authorities(dir.path());
        let yaml = format!(
            r#"
kernel:
{authorities}  deadlines:
    guard_pipeline_budget_ms: 1500
    dispatch_budget_ms: 2500
    receipt_append_budget_ms: 750
    receipt_writer_poll_ms: 250
    receipt_writer_stall_ms: 30000

adapters:
  - id: "petstore"
    protocol: "openapi"
    upstream: "http://localhost:8000"
"#
        );
        let config =
            crate::load_from_str(&yaml).unwrap_or_else(|e| panic!("config should load: {e}"));
        let kernel_config = config
            .to_kernel_config()
            .unwrap_or_else(|e| panic!("kernel config should build: {e}"));

        assert_eq!(kernel_config.deadlines.guard_pipeline_budget_ms, 1_500);
        assert_eq!(kernel_config.deadlines.dispatch_budget_ms, 2_500);
        assert_eq!(kernel_config.deadlines.receipt_append_budget_ms, 750);
        assert_eq!(kernel_config.deadlines.receipt_writer_poll_ms, 250);
        assert_eq!(kernel_config.deadlines.receipt_writer_stall_ms, 30_000);

        // The lowered config must actually construct a kernel through the
        // validated entrypoint, proving the budgets reach a live kernel.
        chio_kernel::ChioKernel::new(kernel_config)
            .unwrap_or_else(|e| panic!("kernel should construct from config deadlines: {e}"));
    }

    #[test]
    fn loaded_receipt_settings_reach_the_constructed_kernel_config() {
        // A loaded `chio.yaml` whose `[receipts]` section sets a non-default
        // checkpoint cadence and retention window must carry both into the
        // runtime `KernelConfig`. A bridge that hard-coded the checkpoint
        // default and dropped retention would leave the operator's values
        // unenforced; this asserts they win.
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let authorities = seeded_authorities(dir.path());
        let yaml = format!(
            r#"
kernel:
{authorities}
receipts:
  checkpoint_interval: 250
  retention_days: 30

adapters:
  - id: "petstore"
    protocol: "openapi"
    upstream: "http://localhost:8000"
"#
        );
        let config =
            crate::load_from_str(&yaml).unwrap_or_else(|e| panic!("config should load: {e}"));
        assert_eq!(config.receipts.checkpoint_interval, 250);
        assert_eq!(config.receipts.retention_days, 30);

        let kernel_config = config
            .to_kernel_config()
            .unwrap_or_else(|e| panic!("kernel config should build: {e}"));

        assert_eq!(kernel_config.checkpoint_batch_size, 250);
        let retention = kernel_config
            .retention_config
            .as_ref()
            .unwrap_or_else(|| panic!("retention config should be honored, not dropped"));
        assert_eq!(retention.retention_days, 30);

        chio_kernel::ChioKernel::new(kernel_config)
            .unwrap_or_else(|e| panic!("kernel should construct from config receipts: {e}"));
    }
}
