#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
//! Fail-closed native-tool admission and deterministic cage-plan compilation.
//!
//! Admission starts from a non-forgeable authorization issued by the live
//! verified-manifest registry. That authorization binds the complete registry
//! snapshot, exact signed manifest, server and tools, and runtime topology. On
//! Linux, filesystem names are resolved once with `openat2` and become owned
//! descriptors. Compilation consumes those descriptors and produces a
//! deny-all plan. Linux launch applies Landlock and an independent seccomp-BPF
//! filter in a fresh single-threaded helper, then requires a parent-observed
//! target exec transition before reporting observed enforcement.

#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(all(feature = "enforcement-mutants", not(debug_assertions)))]
compile_error!("enforcement-mutants is a test-only feature and cannot be built for release");
mod compiler;
mod confinement;
mod launch;
#[cfg(target_os = "linux")]
mod linux;
mod receipt;
mod seccomp;
pub use compiler::{admit, compile, retain_broker_ipc, retain_runtime_resources};
#[cfg(test)]
use compiler::{admit_with_architecture, build_environment};
use compiler::{path_texts, validate_absolute_path};
use seccomp::build_seccomp_plan;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chio_manifest::{
    EnvironmentVariableName, NativeSyscallProfile, NetworkDestination, VerifiedCageManifest,
};
#[cfg(feature = "enforcement-mutants")]
#[doc(hidden)]
pub use launch::EnforcementMutation;
pub use launch::{
    launch, launch_prepared, prepare_launch, prepare_launch_with_options,
    validate_cage_target_fd_binding_production_paths, CageLaunchError, CageLaunchOptions,
    CageLaunchPreparationEvidence, CageTargetFdBindingMutation,
    CageTargetFdBindingProductionValidation, EnforcedChild, EnforcedStdio, PreparedCageLaunch,
    TerminationSignal,
};
pub use receipt::{
    persist_signed_cage_receipt, persist_signed_cage_receipt_with_trusted_key,
    prepare_cage_receipt, sign_cage_receipt, verify_signed_cage_receipt,
    verify_signed_cage_receipt_with_trusted_key, CageReceiptBindings, CageReceiptBody,
    CageReceiptError, CageReceiptPersistenceError, CageReceiptSigningContext, CageReceiptStage,
    PreparedCageReceipt, CAGE_RECEIPT_BODY_SCHEMA, CAGE_RECEIPT_METADATA_SCHEMA,
};
pub use receipt::{
    CageBindingsProjection, CageEnforcementProjection, CageExitProjection, CageReceiptProjection,
};
use serde::{Deserialize, Serialize};

/// Cage compiler schema emitted by this crate.
pub const COMPILED_SANDBOX_PROFILE_SCHEMA: &str = "chio.cage.compiled-sandbox-profile.v1";
const MAX_RUNTIME_RESOURCES: usize = 48;
const MAX_READ_GRANTS: usize = 64;
const MAX_WRITE_GRANTS: usize = 64;
const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ENVIRONMENT_VALUE_BYTES: usize = 16 * 1024;
const MAX_ENVIRONMENT_BYTES: usize = 64 * 1024;
/// Operator maxima applied after publisher authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorCeilings {
    read_paths: BTreeSet<PathBuf>,
    write_paths: BTreeSet<PathBuf>,
    network_destinations: BTreeSet<NetworkDestination>,
    environment_variables: BTreeSet<EnvironmentVariableName>,
    native_syscall_profiles: BTreeSet<NativeSyscallProfile>,
    forbidden_paths: Option<BTreeSet<PathBuf>>,
}

impl OperatorCeilings {
    #[must_use]
    pub fn new(
        read_paths: BTreeSet<PathBuf>,
        write_paths: BTreeSet<PathBuf>,
        network_destinations: BTreeSet<NetworkDestination>,
        environment_variables: BTreeSet<EnvironmentVariableName>,
        native_syscall_profiles: BTreeSet<NativeSyscallProfile>,
    ) -> Self {
        Self {
            read_paths,
            write_paths,
            network_destinations,
            environment_variables,
            native_syscall_profiles,
            forbidden_paths: None,
        }
    }

    /// Add the complete operator-forbidden filesystem set.
    #[must_use]
    pub fn with_forbidden_paths(mut self, forbidden_paths: BTreeSet<PathBuf>) -> Self {
        self.forbidden_paths = Some(forbidden_paths);
        self
    }

    fn validate(&self) -> Result<(), CageError> {
        let forbidden_paths = self
            .forbidden_paths
            .as_ref()
            .ok_or(CageError::MissingForbiddenPathPolicy)?;
        for path in self
            .read_paths
            .iter()
            .chain(&self.write_paths)
            .chain(forbidden_paths)
        {
            validate_absolute_path(path)?;
        }
        Ok(())
    }

    fn digest(&self) -> Result<String, CageError> {
        #[derive(Serialize)]
        struct Binding<'a> {
            schema: &'static str,
            read_paths: Vec<&'a str>,
            write_paths: Vec<&'a str>,
            network_destinations: &'a BTreeSet<NetworkDestination>,
            environment_variables: &'a BTreeSet<EnvironmentVariableName>,
            native_syscall_profiles: &'a BTreeSet<NativeSyscallProfile>,
            forbidden_paths: Vec<&'a str>,
        }

        let read_paths = path_texts(&self.read_paths)?;
        let write_paths = path_texts(&self.write_paths)?;
        let forbidden_paths = path_texts(
            self.forbidden_paths
                .as_ref()
                .ok_or(CageError::MissingForbiddenPathPolicy)?,
        )?;
        digest(&Binding {
            schema: "chio.cage.operator-ceilings.v1",
            read_paths,
            write_paths,
            network_destinations: &self.network_destinations,
            environment_variables: &self.environment_variables,
            native_syscall_profiles: &self.native_syscall_profiles,
            forbidden_paths,
        })
    }
}

/// Access expected for a retained filesystem grant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedAccess {
    Read,
    WriteExactFile,
}

/// File revision bound to a content digest.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileRevision {
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl FileRevision {
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }
}

/// A validated resource that stays bound to its original kernel object.
#[derive(Debug)]
pub struct RetainedResource {
    path: PathBuf,
    identity: FileIdentity,
    expected_access: ExpectedAccess,
    creation_parent: Option<Box<RetainedResource>>,
    #[cfg(target_os = "linux")]
    file: std::fs::File,
}

impl RetainedResource {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }

    #[must_use]
    pub const fn expected_access(&self) -> ExpectedAccess {
        self.expected_access
    }

    #[must_use]
    pub fn creation_parent(&self) -> Option<&RetainedResource> {
        self.creation_parent.as_deref()
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }
}

/// A declared write grant whose file does not exist. Admission retains the
/// parent directory by descriptor and creates nothing; compile creates the
/// file through that descriptor for the execution identity.
#[derive(Debug)]
pub struct PendingWriteGrant {
    path: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    file_name: std::ffi::OsString,
    parent: RetainedResource,
}

impl PendingWriteGrant {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn parent(&self) -> &RetainedResource {
        &self.parent
    }
}

/// Verified manifest digest and descriptor-owned filesystem grants.
#[derive(Debug)]
pub struct AdmittedManifest {
    manifest_digest: String,
    signed_manifest_digest: String,
    registry_digest: String,
    cage_authorization_digest: String,
    operator_ceiling_digest: String,
    read_resources: Vec<RetainedResource>,
    write_resources: Vec<RetainedResource>,
    pending_write_grants: Vec<PendingWriteGrant>,
    read_write_paths: BTreeSet<PathBuf>,
    forbidden_resources: Vec<RetainedResource>,
    network_destinations: BTreeSet<NetworkDestination>,
    environment_variables: BTreeSet<EnvironmentVariableName>,
    native_syscall_profile: NativeSyscallProfile,
}

impl AdmittedManifest {
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    #[must_use]
    pub fn signed_manifest_digest(&self) -> &str {
        &self.signed_manifest_digest
    }

    #[must_use]
    pub fn registry_digest(&self) -> &str {
        &self.registry_digest
    }

    #[must_use]
    pub fn cage_authorization_digest(&self) -> &str {
        &self.cage_authorization_digest
    }

    #[must_use]
    pub fn operator_ceiling_digest(&self) -> &str {
        &self.operator_ceiling_digest
    }

    #[must_use]
    pub fn read_resources(&self) -> &[RetainedResource] {
        &self.read_resources
    }

    #[must_use]
    pub fn write_resources(&self) -> &[RetainedResource] {
        &self.write_resources
    }

    /// Declared write grants that compile has not created yet. Empty after a
    /// successful compile.
    #[must_use]
    pub fn pending_write_grants(&self) -> &[PendingWriteGrant] {
        &self.pending_write_grants
    }

    #[must_use]
    pub fn forbidden_resources(&self) -> &[RetainedResource] {
        &self.forbidden_resources
    }

    #[must_use]
    pub fn network_destinations(&self) -> &BTreeSet<NetworkDestination> {
        &self.network_destinations
    }

    #[must_use]
    pub fn environment_variables(&self) -> &BTreeSet<EnvironmentVariableName> {
        &self.environment_variables
    }

    #[must_use]
    pub const fn native_syscall_profile(&self) -> NativeSyscallProfile {
        self.native_syscall_profile
    }
}

/// Trusted helper, target, working-directory, and runtime paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeResourcePaths {
    helper: PathBuf,
    target: PathBuf,
    working_directory: PathBuf,
    runtime_files: BTreeSet<PathBuf>,
    max_artifact_bytes: u64,
    target_argv: Option<Vec<String>>,
    execution_identity: ExecutionIdentity,
}

impl RuntimeResourcePaths {
    #[must_use]
    pub fn new(
        helper: PathBuf,
        target: PathBuf,
        working_directory: PathBuf,
        runtime_files: BTreeSet<PathBuf>,
        execution_identity: ExecutionIdentity,
    ) -> Self {
        Self {
            helper,
            target,
            working_directory,
            runtime_files,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            target_argv: None,
            execution_identity,
        }
    }

    /// Lower the maximum accepted size for each hashed artifact.
    #[must_use]
    pub fn with_max_artifact_bytes(mut self, max_artifact_bytes: u64) -> Self {
        self.max_artifact_bytes = max_artifact_bytes;
        self
    }

    /// Bind the exact target argument vector into the sealed launch plan.
    #[must_use]
    pub fn with_target_argv(mut self, target_argv: Vec<String>) -> Self {
        self.target_argv = Some(target_argv);
        self
    }
}

/// Role of a retained trusted runtime artifact.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeArtifactRole {
    CageInitHelper,
    TargetExecutable,
    WorkingDirectory,
    RuntimeFile,
}

/// A retained runtime artifact and its content or identity digest.
#[derive(Debug)]
pub struct RetainedRuntimeArtifact {
    role: RuntimeArtifactRole,
    resource: RetainedResource,
    binding_digest: String,
    revision: Option<FileRevision>,
}

impl RetainedRuntimeArtifact {
    #[must_use]
    pub const fn role(&self) -> RuntimeArtifactRole {
        self.role
    }

    #[must_use]
    pub fn resource(&self) -> &RetainedResource {
        &self.resource
    }

    #[must_use]
    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    #[must_use]
    pub const fn revision(&self) -> Option<FileRevision> {
        self.revision
    }
}

/// Descriptor-owned trusted runtime inputs.
#[derive(Debug)]
pub struct RetainedRuntimeResources {
    helper: RetainedRuntimeArtifact,
    target: RetainedRuntimeArtifact,
    working_directory: RetainedRuntimeArtifact,
    runtime_files: Vec<RetainedRuntimeArtifact>,
    target_argv: Vec<String>,
    execution_identity: ExecutionIdentity,
}

impl RetainedRuntimeResources {
    #[must_use]
    pub fn helper(&self) -> &RetainedRuntimeArtifact {
        &self.helper
    }

    #[must_use]
    pub fn target(&self) -> &RetainedRuntimeArtifact {
        &self.target
    }

    #[must_use]
    pub fn working_directory(&self) -> &RetainedRuntimeArtifact {
        &self.working_directory
    }

    #[must_use]
    pub fn runtime_files(&self) -> &[RetainedRuntimeArtifact] {
        &self.runtime_files
    }

    #[must_use]
    pub fn target_argv(&self) -> &[String] {
        &self.target_argv
    }

    #[must_use]
    pub const fn execution_identity(&self) -> &ExecutionIdentity {
        &self.execution_identity
    }
}

/// Deterministic profile binding every semantic compiler input.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CompiledSandboxProfile {
    pub schema: &'static str,
    pub compiler_version: &'static str,
    pub manifest_digest: String,
    pub cage_authorization_digest: String,
    pub operator_ceiling_digest: String,
    pub fd_table_digest: String,
    pub landlock_plan_digest: String,
    pub seccomp_profile_digest: String,
    pub resource_limits_digest: String,
    pub execution_identity_digest: String,
    pub environment_names: BTreeSet<String>,
    pub environment_digest: String,
    pub declared_network_destinations_digest: String,
    pub helper_binding_digest: String,
    pub target_binding_digest: String,
    pub native_syscall_profile: NativeSyscallProfile,
    pub network_mode: NetworkMode,
    pub required_enforcement: RequiredEnforcement,
}

/// Descriptor and proof for an already-connected authenticated broker channel.
#[derive(Debug)]
pub struct BrokerIpc {
    authentication_digest: String,
    identity: FileIdentity,
    peer_identity: BrokerPeerIdentity,
    #[cfg(target_os = "linux")]
    file: std::fs::File,
}

impl BrokerIpc {
    #[must_use]
    pub fn authentication_digest(&self) -> &str {
        &self.authentication_digest
    }

    #[must_use]
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }

    #[must_use]
    pub const fn peer_identity(&self) -> BrokerPeerIdentity {
        self.peer_identity
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn file(&self) -> &std::fs::File {
        &self.file
    }
}

/// Compiled configuration plus every descriptor it binds.
#[derive(Debug)]
pub struct CompiledCage {
    profile: CompiledSandboxProfile,
    profile_digest: String,
    plan: CageInitPlan,
    plan_digest: String,
    admitted: AdmittedManifest,
    runtime: RetainedRuntimeResources,
    broker_ipc: Option<BrokerIpc>,
    #[cfg(target_os = "linux")]
    target_stdio: Option<CompiledTargetStdio>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct CompiledTargetStdio {
    parent_stdin: Option<std::fs::File>,
    parent_stdout: Option<std::fs::File>,
    parent_stderr: Option<std::fs::File>,
    child_stdin: std::fs::File,
    child_stdout: std::fs::File,
    child_stderr: std::fs::File,
}

fn digest<T: Serialize>(value: &T) -> Result<String, CageError> {
    let bytes = chio_core::canonical_json_bytes(value)?;
    Ok(chio_core::sha256_hex(&bytes))
}

pub use chio_cage_plan::CAGE_INIT_PLAN_SCHEMA;

pub use chio_cage_plan::CAGE_COMPILER_VERSION;

pub use chio_cage_plan::PLAN_FD_SLOT;

pub use chio_cage_plan::STATUS_FD_SLOT;

pub use chio_cage_plan::HELPER_FD_SLOT;

#[cfg(target_os = "linux")]
pub use chio_cage_plan::TARGET_STDIN_FD_SLOT;
pub use chio_cage_plan::WORKING_DIRECTORY_FD_SLOT;

pub use chio_cage_plan::BROKER_IPC_FD_SLOT;
#[cfg(target_os = "linux")]
pub use chio_cage_plan::TARGET_STDERR_FD_SLOT;
#[cfg(target_os = "linux")]
pub use chio_cage_plan::TARGET_STDOUT_FD_SLOT;

pub use chio_cage_plan::RUNTIME_FD_SLOT_START;

pub use chio_cage_plan::READ_GRANT_FD_SLOT_START;

pub use chio_cage_plan::WRITE_GRANT_FD_SLOT_START;

pub use chio_cage_plan::CHILD_NOFILE_LIMIT;

pub use chio_cage_plan::TARGET_FD_SLOT;

pub use chio_cage_plan::AT_EMPTY_PATH;

pub use chio_cage_plan::MAX_TARGET_ARG_COUNT;

pub use chio_cage_plan::MAX_TARGET_ARG_BYTES;

pub use chio_cage_plan::MAX_TARGET_ARGV_BYTES;

pub use chio_cage_plan::ResourceKind;

pub use chio_cage_plan::FileIdentity;

pub use chio_cage_plan::SandboxArchitecture;

pub use chio_cage_plan::FilesystemGrantAccess;

pub use chio_cage_plan::NetworkMode;

pub use chio_cage_plan::FdPurpose;

pub use chio_cage_plan::FdTableEntry;

pub use chio_cage_plan::BrokerPeerIdentity;

pub use chio_cage_plan::ForbiddenResourceBinding;

pub use chio_cage_plan::FilesystemGrant;

pub use chio_cage_plan::LandlockPolicyPlan;

pub use chio_cage_plan::SeccompDefaultAction;

pub use chio_cage_plan::SeccompArgumentComparison;

pub use chio_cage_plan::SyscallArgumentConstraint;

pub use chio_cage_plan::ResourceLimitPlan;

pub use chio_cage_plan::RequiredEnforcement;

pub use chio_cage_plan::CageInitPlan;

pub use chio_cage_plan::validate_cage_target_fd_binding;

pub use chio_cage_plan::validate_target_argv;

pub use chio_cage_plan::validate_sha256_hex;

pub use chio_cage_plan::CageError;

pub use chio_cage_plan::Syscall;

pub use chio_cage_plan::SeccompProfilePlan;

pub use chio_cage_plan::SeccompPlanError;

pub use chio_cage_plan::MAX_SUPPLEMENTARY_GIDS;

pub use chio_cage_plan::ExecutionIdentity;

pub use chio_cage_plan::validate_cage_execution_identity_binding;

pub use chio_cage_plan::ENFORCEMENT_PREPARED_SCHEMA;

pub use chio_cage_plan::EXEC_TRANSITION_OBSERVED_SCHEMA;

pub use chio_cage_plan::CAGE_ENFORCEMENT_RECORD_SCHEMA;

pub use chio_cage_plan::MINIMUM_LANDLOCK_ABI;

pub use chio_cage_plan::PINNED_NONO_VERSION;

pub use chio_cage_plan::NONO_PATCH_VERSION;

pub use chio_cage_plan::PINNED_SECCOMPILER_VERSION;

pub use chio_cage_plan::CageEnforcementState;
pub use chio_cage_plan::{ConfinementBackendKind, ConfinementDisclosure, UnconfinedReason};
pub use confinement::{render_tool_confinement, NATIVE_LAUNCH_METADATA_KEY};

pub use chio_cage_plan::CageEnforcementFailureCode;

pub use chio_cage_plan::ObservedRulesetStatus;

pub use chio_cage_plan::SeccompEnforcementStatus;

pub use chio_cage_plan::CageEnforcementFailure;

pub use chio_cage_plan::EnforcementPrepared;

pub use chio_cage_plan::ExecTransitionObserved;

pub use chio_cage_plan::FullyEnforcedEvidence;

pub use chio_cage_plan::ProcessExitEvidence;

pub use chio_cage_plan::CageEnforcementRecord;

pub use chio_cage_plan::EnforcementEvidenceError;

pub use chio_cage_plan::is_credential_or_injection_name;

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::Keypair;
    use chio_manifest::{
        sign_manifest, LatencyHint, RequiredPermissions, RuntimeToolTopology, SignedManifest,
        ToolAnnotations, ToolDefinition, ToolManifest, VerifiedManifestRegistry,
        TOOL_MANIFEST_SCHEMA,
    };
    use chio_test_support::prelude::*;

    fn signed_manifest(keypair: &Keypair) -> SignedManifest {
        sign_manifest(
            &ToolManifest {
                schema: TOOL_MANIFEST_SCHEMA.to_string(),
                server_id: "cage-test".to_string(),
                name: "Cage test".to_string(),
                description: None,
                version: "1".to_string(),
                tools: vec![ToolDefinition {
                    name: "read".to_string(),
                    description: "Read".to_string(),
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    pricing: None,
                    annotations: ToolAnnotations {
                        read_only: true,
                        destructive: false,
                        idempotent: true,
                        requires_approval: false,
                    },
                    latency_hint: Some(LatencyHint::Fast),
                    flow: None,
                }],
                server_tools: Vec::new(),
                required_permissions: Some(RequiredPermissions {
                    read_paths: None,
                    write_paths: None,
                    network_destinations: None,
                    environment_variables: None,
                    native_syscall_profile: NativeSyscallProfile::NativeMinimalV1,
                }),
                public_key: keypair.public_key().to_hex(),
            },
            keypair,
        )
        .test_unwrap()
    }

    fn ceilings() -> OperatorCeilings {
        OperatorCeilings::new(
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            [NativeSyscallProfile::NativeMinimalV1]
                .into_iter()
                .collect(),
        )
        .with_forbidden_paths(BTreeSet::new())
    }

    #[test]
    fn signature_is_verified_before_permissions_are_read() {
        let keypair = Keypair::from_seed(&[27; 32]);
        let mut signed = signed_manifest(&keypair);
        signed.manifest.required_permissions = None;
        let mut registry = VerifiedManifestRegistry::default();
        assert!(matches!(
            registry.register_public_only(
                signed,
                &keypair.public_key(),
                RuntimeToolTopology::local(),
            ),
            Err(chio_manifest::VerifiedManifestAdmissionError::Manifest(_))
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn admission_consumes_nonforgeable_registry_authorization() {
        let keypair = Keypair::from_seed(&[29; 32]);
        let signed = signed_manifest(&keypair);
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register_public_only(signed, &keypair.public_key(), RuntimeToolTopology::local())
            .test_unwrap();
        let authorization = registry.authorize_cage_manifest("cage-test").test_unwrap();
        let authorization_digest = authorization.authorization_digest().to_string();

        let admitted = admit(authorization, &ceilings()).test_unwrap();

        assert_eq!(admitted.cage_authorization_digest(), authorization_digest);
        assert_eq!(admitted.manifest_digest().len(), 64);
        assert_eq!(admitted.registry_digest().len(), 64);
        assert_eq!(admitted.signed_manifest_digest().len(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admission_fails_closed_on_unqualified_linux_architecture() {
        let keypair = Keypair::from_seed(&[29; 32]);
        let signed = signed_manifest(&keypair);
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register_public_only(signed, &keypair.public_key(), RuntimeToolTopology::local())
            .test_unwrap();
        for architecture in ["aarch64", "riscv64", "s390x", "unknown"] {
            let authorization = registry.authorize_cage_manifest("cage-test").test_unwrap();
            assert!(matches!(
                admit_with_architecture(
                    authorization,
                    &ceilings(),
                    SandboxArchitecture::for_native_architecture(architecture),
                ),
                Err(CageError::UnsupportedArchitecture(observed)) if observed == architecture
            ));
        }
        #[cfg(not(target_arch = "x86_64"))]
        assert!(matches!(
            admit(
                registry.authorize_cage_manifest("cage-test").test_unwrap(),
                &ceilings()
            ),
            Err(CageError::UnsupportedArchitecture(_))
        ));
    }

    #[test]
    fn environment_is_minimal_and_credentials_fail_closed() {
        let safe = EnvironmentVariableName::new("APP_MODE").test_unwrap();
        let parent = BTreeMap::from([
            ("APP_MODE".to_string(), "production".to_string()),
            ("OPENAI_API_KEY".to_string(), "secret".to_string()),
            ("HOME".to_string(), "/untrusted".to_string()),
        ]);
        let environment = build_environment(&[safe].into_iter().collect(), &parent).test_unwrap();
        assert_eq!(
            environment.get("APP_MODE").map(String::as_str),
            Some("production")
        );
        assert!(!environment.contains_key("HOME"));
        for forbidden in [
            "OPENAI_API_KEY",
            "openai_api_key",
            "GLIBC_TUNABLES",
            "ld_preload",
            "JAVA_TOOL_OPTIONS",
            "SSH_AUTH_SOCK",
            "SSL_CERT_FILE",
        ] {
            assert!(EnvironmentVariableName::new(forbidden).is_err());
            assert!(is_credential_or_injection_name(forbidden));
        }
        assert!(!is_credential_or_injection_name("APP_MODE"));
    }

    #[test]
    fn every_syscall_profile_is_default_deny_and_has_no_network_creation() {
        for profile in [
            NativeSyscallProfile::NativeMinimalV1,
            NativeSyscallProfile::NativeStandardV1,
            NativeSyscallProfile::BrokeredNativeV1,
        ] {
            let plan = build_seccomp_plan(SandboxArchitecture::X86_64, profile).test_unwrap();
            assert_eq!(plan.default_action(), SeccompDefaultAction::KillProcess);
            assert_eq!(
                plan.allowed_syscalls().contains(&Syscall::Uname),
                profile == NativeSyscallProfile::NativeStandardV1,
            );
            for syscall in [Syscall::Pwrite64, Syscall::Fdatasync, Syscall::Geteuid] {
                assert_eq!(
                    plan.allowed_syscalls().contains(&syscall),
                    profile == NativeSyscallProfile::NativeStandardV1,
                );
            }
            let requests = plan.argument_constraints()[&Syscall::Ioctl]
                .iter()
                .map(|alternative| {
                    assert_eq!(alternative.len(), 1);
                    assert_eq!(alternative[0].argument_index, 1);
                    alternative[0].value
                })
                .collect::<Vec<_>>();
            assert_eq!(requests, seccomp::REVIEWED_IOCTL_REQUESTS);
            for refused in [0x8912, 0x8927, 0x5450] {
                // SIOCGIFCONF, SIOCGIFHWADDR and FIONCLEX.
                assert!(!requests.contains(&refused));
            }
            let commands = &plan.argument_constraints()[&Syscall::Fcntl];
            for command in [5, 6] {
                assert_eq!(
                    commands
                        .iter()
                        .any(|alternative| alternative.iter().any(|constraint| {
                            constraint.argument_index == 1 && constraint.value == command
                        })),
                    profile == NativeSyscallProfile::NativeStandardV1,
                );
            }
            for forbidden in [
                "socket",
                "socketpair",
                "connect",
                "bind",
                "listen",
                "accept",
            ] {
                assert!(!plan
                    .allowed_syscalls()
                    .iter()
                    .any(|name| name.as_str() == forbidden));
            }
            assert_eq!(
                plan.argument_constraints()
                    .get(&crate::Syscall::Execveat)
                    .and_then(|alternatives| alternatives.first())
                    .and_then(|constraints| constraints.first())
                    .map(|constraint| constraint.value),
                Some(u64::from(TARGET_FD_SLOT))
            );
        }
    }

    #[test]
    fn descriptor_purpose_rejects_unknown_nested_fields() {
        for kind in [
            "cage_init_helper",
            "target_executable",
            "working_directory",
            "target_stdin",
            "target_stdout",
            "target_stderr",
            "broker_ipc",
        ] {
            let encoded = serde_json::json!({
                "kind": kind,
                "index": 0,
            });
            assert!(
                serde_json::from_value::<FdPurpose>(encoded).is_err(),
                "unit purpose accepted an unknown index: {kind}"
            );
        }

        for kind in ["runtime_file", "read_grant", "write_grant"] {
            let encoded = serde_json::json!({
                "kind": kind,
                "index": 0,
                "unexpected": true,
            });
            assert!(
                serde_json::from_value::<FdPurpose>(encoded).is_err(),
                "indexed purpose accepted an unknown field: {kind}"
            );
        }

        let exact = serde_json::json!({"kind": "target_executable"});
        assert_eq!(
            serde_json::from_value::<FdPurpose>(exact.clone()).test_unwrap(),
            FdPurpose::TargetExecutable
        );
        assert_eq!(
            serde_json::to_value(FdPurpose::TargetExecutable).test_unwrap(),
            exact
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_platform_denies_after_verified_admission() {
        let keypair = Keypair::from_seed(&[28; 32]);
        let signed = signed_manifest(&keypair);
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register_public_only(signed, &keypair.public_key(), RuntimeToolTopology::local())
            .test_unwrap();
        let authorization = registry.authorize_cage_manifest("cage-test").test_unwrap();
        assert!(matches!(
            admit(authorization, &ceilings()),
            Err(CageError::UnsupportedPlatform)
        ));
    }
}
