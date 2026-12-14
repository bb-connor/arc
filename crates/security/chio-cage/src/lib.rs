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
//! snapshot, manifest body and signer, server, tools, and runtime topology. On
//! Linux, filesystem names are resolved once with `openat2` and become owned
//! descriptors. Compilation consumes those descriptors and produces a
//! deny-all plan. Linux launch applies Landlock and an independent seccomp-BPF
//! filter in a fresh single-threaded helper, then requires a parent-observed
//! target exec transition before reporting observed enforcement.

#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(all(feature = "enforcement-mutants", not(debug_assertions)))]
compile_error!("enforcement-mutants is a test-only feature and cannot be built for release");
mod confinement;
mod launch;
#[cfg(target_os = "linux")]
mod linux;
mod receipt;
mod seccomp;
use seccomp::build_seccomp_plan;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chio_core::crypto::KeyId;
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

/// Verified manifest identity and descriptor-owned filesystem grants.
#[derive(Debug)]
pub struct AdmittedManifest {
    manifest_digest: String,
    signer: KeyId,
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

    /// The Manifest key verified by the registry for this server.
    #[must_use]
    pub fn signer(&self) -> KeyId {
        self.signer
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

#[cfg(target_os = "linux")]
impl CompiledTargetStdio {
    pub(crate) fn create() -> Result<Self, CageError> {
        fn pair() -> Result<(std::fs::File, std::fs::File), CageError> {
            use std::os::fd::OwnedFd;
            use std::os::unix::net::UnixStream;

            let (parent, child) = UnixStream::pair().map_err(CageError::TargetStdio)?;
            Ok((
                std::fs::File::from(OwnedFd::from(parent)),
                std::fs::File::from(OwnedFd::from(child)),
            ))
        }

        let (parent_stdin, child_stdin) = pair()?;
        let (parent_stdout, child_stdout) = pair()?;
        let (parent_stderr, child_stderr) = pair()?;
        let stdio = Self {
            parent_stdin: Some(parent_stdin),
            parent_stdout: Some(parent_stdout),
            parent_stderr: Some(parent_stderr),
            child_stdin,
            child_stdout,
            child_stderr,
        };
        stdio.verify()?;
        Ok(stdio)
    }

    fn verify(&self) -> Result<(), CageError> {
        for file in [
            self.parent_stdin.as_ref(),
            self.parent_stdout.as_ref(),
            self.parent_stderr.as_ref(),
            Some(&self.child_stdin),
            Some(&self.child_stdout),
            Some(&self.child_stderr),
        ] {
            let file = file.ok_or(CageError::TargetStdioUnavailable)?;
            if linux::descriptor_identity(file, None)?.kind() != ResourceKind::UnixSocket {
                return Err(CageError::InvalidTargetStdio);
            }
        }
        Ok(())
    }

    fn entries(&self) -> Result<[FdTableEntry; 3], CageError> {
        let entry = |slot, purpose, file: &std::fs::File| -> Result<FdTableEntry, CageError> {
            Ok(FdTableEntry {
                slot,
                purpose,
                identity: linux::descriptor_identity(file, None)?,
                path: None,
                binding_digest: None,
                broker_peer_identity: None,
                close_on_exec: true,
            })
        };
        Ok([
            entry(
                TARGET_STDIN_FD_SLOT,
                FdPurpose::TargetStdin,
                &self.child_stdin,
            )?,
            entry(
                TARGET_STDOUT_FD_SLOT,
                FdPurpose::TargetStdout,
                &self.child_stdout,
            )?,
            entry(
                TARGET_STDERR_FD_SLOT,
                FdPurpose::TargetStderr,
                &self.child_stderr,
            )?,
        ])
    }

    pub(crate) fn child_file(&self, purpose: &FdPurpose) -> Option<&std::fs::File> {
        match purpose {
            FdPurpose::TargetStdin => Some(&self.child_stdin),
            FdPurpose::TargetStdout => Some(&self.child_stdout),
            FdPurpose::TargetStderr => Some(&self.child_stderr),
            _ => None,
        }
    }

    fn take_parent(&mut self) -> Option<(std::fs::File, std::fs::File, std::fs::File)> {
        if self.parent_stdin.is_none()
            || self.parent_stdout.is_none()
            || self.parent_stderr.is_none()
        {
            return None;
        }
        Some((
            self.parent_stdin.take()?,
            self.parent_stdout.take()?,
            self.parent_stderr.take()?,
        ))
    }
}

impl CompiledCage {
    #[must_use]
    pub fn profile(&self) -> &CompiledSandboxProfile {
        &self.profile
    }

    #[must_use]
    pub fn profile_digest(&self) -> &str {
        &self.profile_digest
    }

    #[must_use]
    /// Inspect the compiled pre-launch plan. Target stdio descriptors are bound
    /// internally by `launch`, so this view is not yet a cage-init wire plan.
    pub fn plan(&self) -> &CageInitPlan {
        &self.plan
    }

    #[must_use]
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    #[must_use]
    pub fn admitted(&self) -> &AdmittedManifest {
        &self.admitted
    }

    #[must_use]
    pub fn runtime(&self) -> &RetainedRuntimeResources {
        &self.runtime
    }

    #[must_use]
    pub fn broker_ipc(&self) -> Option<&BrokerIpc> {
        self.broker_ipc.as_ref()
    }

    /// Canonical bytes to place in a sealed profile artifact.
    pub fn canonical_profile_bytes(&self) -> Result<Vec<u8>, CageError> {
        Ok(chio_core::canonical_json_bytes(&self.profile)?)
    }

    /// Canonical bytes for the launch-bound cage-init plan descriptor.
    ///
    /// Publicly compiled plans do not yet own target stdio, so only the launch
    /// path can produce this wire artifact after binding all three descriptors.
    pub fn canonical_plan_bytes(&self) -> Result<Vec<u8>, CageError> {
        #[cfg(target_os = "linux")]
        {
            if self.target_stdio.is_none() {
                return Err(CageError::TargetStdioUnavailable);
            }
            Ok(chio_core::canonical_json_bytes(&self.plan)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(CageError::UnsupportedPlatform)
        }
    }

    /// Revalidate all retained identities and hashed artifacts before launch.
    pub fn verify_retained_bindings(&self) -> Result<(), CageError> {
        #[cfg(target_os = "linux")]
        {
            linux::verify_admitted_resources(&self.admitted)?;
            linux::verify_runtime_resources(&self.runtime)?;
            if let Some(broker) = self.broker_ipc.as_ref() {
                linux::verify_broker_ipc(broker)?;
            }
            if let Some(target_stdio) = self.target_stdio.as_ref() {
                target_stdio.verify()?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(CageError::UnsupportedPlatform)
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bind_target_stdio(
        &mut self,
        target_stdio: CompiledTargetStdio,
    ) -> Result<(), CageError> {
        if self.target_stdio.is_some()
            || self.plan.fd_table.iter().any(|entry| {
                matches!(
                    entry.purpose,
                    FdPurpose::TargetStdin | FdPurpose::TargetStdout | FdPurpose::TargetStderr
                )
            })
        {
            return Err(CageError::TargetStdioAlreadyBound);
        }
        self.plan.fd_table.extend(target_stdio.entries()?);
        self.plan.fd_table.sort_by_key(|entry| entry.slot);
        if self
            .plan
            .fd_table
            .array_windows::<2>()
            .any(|entries| entries[0].slot == entries[1].slot)
        {
            return Err(CageError::DuplicateFdSlot);
        }
        self.profile.fd_table_digest = digest(&self.plan.fd_table)?;
        self.profile_digest = digest(&self.profile)?;
        self.plan.profile_digest.clone_from(&self.profile_digest);
        self.plan_digest = digest(&self.plan)?;
        self.target_stdio = Some(target_stdio);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn target_stdio(&self) -> Option<&CompiledTargetStdio> {
        self.target_stdio.as_ref()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_parent_stdio(
        &mut self,
    ) -> Option<(std::fs::File, std::fs::File, std::fs::File)> {
        self.target_stdio.as_mut()?.take_parent()
    }
}

/// Consume registry-issued native-cage authorization and retain every filesystem grant.
pub fn admit(
    authorization: VerifiedCageManifest<'_>,
    ceilings: &OperatorCeilings,
) -> Result<AdmittedManifest, CageError> {
    admit_with_architecture(authorization, ceilings, SandboxArchitecture::current())
}

// The public boundary always uses the compiled host architecture. Keeping the
// observed result explicit lets supported hosts exercise the same refusal path.
fn admit_with_architecture(
    authorization: VerifiedCageManifest<'_>,
    ceilings: &OperatorCeilings,
    architecture: Result<SandboxArchitecture, CageError>,
) -> Result<AdmittedManifest, CageError> {
    let manifest_digest = authorization.manifest_digest().to_string();
    let signer = authorization.signer();
    let registry_digest = authorization.registry_digest().to_string();
    let cage_authorization_digest = authorization.authorization_digest().to_string();
    let permissions = authorization
        .signed_manifest()
        .manifest
        .required_permissions
        .as_ref()
        .ok_or(CageError::MissingRequiredPermissions)?;

    ceilings.validate()?;
    let read_paths = to_path_set(permissions.read_paths.as_deref())?;
    let write_paths = to_path_set(permissions.write_paths.as_deref())?;
    let network_destinations = permissions
        .network_destinations
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let environment_variables = permissions
        .environment_variables
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect::<BTreeSet<_>>();

    if !read_paths.is_subset(&ceilings.read_paths)
        || !write_paths.is_subset(&ceilings.write_paths)
        || !network_destinations.is_subset(&ceilings.network_destinations)
        || !environment_variables.is_subset(&ceilings.environment_variables)
        || !ceilings
            .native_syscall_profiles
            .contains(&permissions.native_syscall_profile)
    {
        return Err(CageError::OperatorCeilingExceeded);
    }
    let forbidden_paths = ceilings
        .forbidden_paths
        .as_ref()
        .ok_or(CageError::MissingForbiddenPathPolicy)?;
    reject_forbidden_path_overlaps(&read_paths, &write_paths, forbidden_paths)?;
    let operator_ceiling_digest = ceilings.digest()?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            architecture,
            manifest_digest,
            signer,
            registry_digest,
            cage_authorization_digest,
            operator_ceiling_digest,
            read_paths,
            write_paths,
            network_destinations,
            environment_variables,
        );
        Err(CageError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        architecture?;
        let forbidden_resources = linux::retain_forbidden(forbidden_paths)?;
        // Explicit read and write authority for the same literal path shares
        // one retained descriptor. Distinct hardlink paths remain forbidden.
        // Write retention still requires an exact regular file, never a tree.
        let read_write_paths = read_paths.intersection(&write_paths).cloned().collect();
        let read_only_paths = read_paths.difference(&write_paths).cloned().collect();
        let read_resources = linux::retain_read_grants(&read_only_paths)?;
        let (write_resources, pending_write_grants) = linux::retain_write_grants(&write_paths)?;
        reject_descriptor_aliases(
            &forbidden_resources,
            &read_resources,
            &write_resources,
            &pending_write_grants,
        )?;
        linux::reject_forbidden_descendant_aliases(
            &forbidden_resources,
            &read_resources,
            &write_resources,
        )?;
        Ok(AdmittedManifest {
            manifest_digest,
            signer,
            registry_digest,
            cage_authorization_digest,
            operator_ceiling_digest,
            read_resources,
            write_resources,
            pending_write_grants,
            read_write_paths,
            forbidden_resources,
            network_destinations,
            environment_variables,
            native_syscall_profile: permissions.native_syscall_profile,
        })
    }
}

/// Retain and hash every trusted runtime input without reopening it by name.
pub fn retain_runtime_resources(
    paths: &RuntimeResourcePaths,
) -> Result<RetainedRuntimeResources, CageError> {
    paths.execution_identity.validate()?;
    if paths.max_artifact_bytes == 0 || paths.max_artifact_bytes > DEFAULT_MAX_ARTIFACT_BYTES {
        return Err(CageError::InvalidLimit("max artifact bytes"));
    }
    if paths.runtime_files.len() > MAX_RUNTIME_RESOURCES {
        return Err(CageError::ResourceLimitExceeded("runtime files"));
    }
    validate_absolute_path(&paths.helper)?;
    validate_absolute_path(&paths.target)?;
    validate_absolute_path(&paths.working_directory)?;
    for path in &paths.runtime_files {
        validate_absolute_path(path)?;
    }
    let target_argv = paths.target_argv.clone().unwrap_or_else(|| {
        paths
            .target
            .to_str()
            .map(str::to_string)
            .into_iter()
            .collect()
    });
    validate_target_argv(&target_argv)?;

    #[cfg(not(target_os = "linux"))]
    {
        Err(CageError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        SandboxArchitecture::current()?;
        let helper = linux::retain_runtime_artifact(
            &paths.helper,
            RuntimeArtifactRole::CageInitHelper,
            paths.max_artifact_bytes,
        )?;
        let target = linux::retain_runtime_artifact(
            &paths.target,
            RuntimeArtifactRole::TargetExecutable,
            paths.max_artifact_bytes,
        )?;
        let working_directory = linux::retain_runtime_artifact(
            &paths.working_directory,
            RuntimeArtifactRole::WorkingDirectory,
            paths.max_artifact_bytes,
        )?;
        let runtime_files = paths
            .runtime_files
            .iter()
            .map(|path| {
                linux::retain_runtime_artifact(
                    path,
                    RuntimeArtifactRole::RuntimeFile,
                    paths.max_artifact_bytes,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        reject_runtime_aliases(&helper, &target, &working_directory, &runtime_files)?;
        Ok(RetainedRuntimeResources {
            helper,
            target,
            working_directory,
            runtime_files,
            target_argv,
            execution_identity: paths.execution_identity.clone(),
        })
    }
}

/// Validate an already-connected broker descriptor and bind its authentication proof.
#[cfg(target_os = "linux")]
pub fn retain_broker_ipc(
    file: std::fs::File,
    authentication_digest: impl Into<String>,
    expected_peer_identity: BrokerPeerIdentity,
) -> Result<BrokerIpc, CageError> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let authentication_digest = authentication_digest.into();
    SandboxArchitecture::current()?;
    validate_sha256_hex(&authentication_digest, "broker authentication digest")?;
    let descriptor = OwnedFd::from(file);
    let stream = UnixStream::from(descriptor);
    stream
        .peer_addr()
        .map_err(|_| CageError::InvalidBrokerDescriptor)?;
    let descriptor = OwnedFd::from(stream);
    let file = std::fs::File::from(descriptor);
    let identity = linux::descriptor_identity(&file, None)?;
    if identity.kind() != ResourceKind::UnixSocket {
        return Err(CageError::InvalidBrokerDescriptor);
    }
    linux::require_connection_oriented_unix_socket(&file)?;
    let peer_identity = linux::broker_peer_identity(&file)?;
    if peer_identity != expected_peer_identity {
        return Err(CageError::BrokerPeerIdentityMismatch);
    }
    Ok(BrokerIpc {
        authentication_digest,
        identity,
        peer_identity,
        file,
    })
}

/// Non-Linux platforms cannot produce a broker descriptor accepted for launch.
#[cfg(not(target_os = "linux"))]
pub fn retain_broker_ipc(
    _file: std::fs::File,
    _authentication_digest: impl Into<String>,
    _expected_peer_identity: BrokerPeerIdentity,
) -> Result<BrokerIpc, CageError> {
    Err(CageError::UnsupportedPlatform)
}

/// Compile descriptor-owned admission into a deterministic deny-all plan.
pub fn compile(
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))] mut admitted: AdmittedManifest,
    runtime: RetainedRuntimeResources,
    parent_environment: &BTreeMap<String, String>,
    broker_ipc: Option<BrokerIpc>,
) -> Result<CompiledCage, CageError> {
    if admitted.read_resources.len() > MAX_READ_GRANTS {
        return Err(CageError::ResourceLimitExceeded("read grants"));
    }
    if admitted
        .write_resources
        .len()
        .saturating_add(admitted.pending_write_grants.len())
        > MAX_WRITE_GRANTS
    {
        return Err(CageError::ResourceLimitExceeded("write grants"));
    }
    let brokered_profile =
        admitted.native_syscall_profile == NativeSyscallProfile::BrokeredNativeV1;
    if brokered_profile != broker_ipc.is_some()
        || (!admitted.network_destinations.is_empty() && broker_ipc.is_none())
    {
        return Err(CageError::BrokerProfileMismatch);
    }

    #[cfg(target_os = "linux")]
    {
        linux::verify_admitted_resources(&admitted)?;
        linux::verify_runtime_resources(&runtime)?;
        validate_runtime_file_authority(&admitted, &runtime)?;
        if let Some(broker) = broker_ipc.as_ref() {
            linux::verify_broker_ipc(broker)?;
        }
    }
    if !cfg!(target_os = "linux") {
        let _ = (&runtime, parent_environment, &broker_ipc);
        return Err(CageError::UnsupportedPlatform);
    }

    let architecture = SandboxArchitecture::current()?;
    let environment = build_environment(&admitted.environment_variables, parent_environment)?;
    let seccomp = build_seccomp_plan(architecture, admitted.native_syscall_profile)?;
    // Missing write grants are created only after every admission, runtime
    // and alias check has passed.
    #[cfg(target_os = "linux")]
    linux::create_pending_write_grants(&mut admitted, &runtime.execution_identity)?;
    let fd_table = build_fd_table(&admitted, &runtime, broker_ipc.as_ref())?;
    let landlock = build_landlock_plan(&admitted, &fd_table)?;
    let resource_limits = ResourceLimitPlan {
        nofile_soft: CHILD_NOFILE_LIMIT,
        nofile_hard: CHILD_NOFILE_LIMIT,
    };
    let fd_table_digest = digest(&fd_table)?;
    let landlock_plan_digest = digest(&landlock)?;
    let seccomp_profile_digest = digest(&seccomp)?;
    let resource_limits_digest = digest(&resource_limits)?;
    let execution_identity_digest = digest(&runtime.execution_identity)?;
    let environment_digest = digest(&environment)?;
    let declared_network_destinations_digest = digest(&admitted.network_destinations)?;
    let environment_names = environment.keys().cloned().collect::<BTreeSet<_>>();
    let profile = CompiledSandboxProfile {
        schema: COMPILED_SANDBOX_PROFILE_SCHEMA,
        compiler_version: CAGE_COMPILER_VERSION,
        manifest_digest: admitted.manifest_digest.clone(),
        cage_authorization_digest: admitted.cage_authorization_digest.clone(),
        operator_ceiling_digest: admitted.operator_ceiling_digest.clone(),
        fd_table_digest,
        landlock_plan_digest,
        seccomp_profile_digest,
        resource_limits_digest,
        execution_identity_digest,
        environment_names,
        environment_digest,
        declared_network_destinations_digest,
        helper_binding_digest: runtime.helper.binding_digest.clone(),
        target_binding_digest: runtime.target.binding_digest.clone(),
        native_syscall_profile: admitted.native_syscall_profile,
        network_mode: NetworkMode::Blocked,
        required_enforcement: RequiredEnforcement {
            landlock_full: true,
            seccomp_default_deny: true,
            ptrace_exec_observation: true,
        },
    };
    let profile_digest = digest(&profile)?;
    let broker_authentication_digest = broker_ipc
        .as_ref()
        .map(|ipc| ipc.authentication_digest.clone());
    let plan = CageInitPlan {
        schema: CAGE_INIT_PLAN_SCHEMA.to_string(),
        compiler_version: CAGE_COMPILER_VERSION.to_string(),
        manifest_digest: admitted.manifest_digest.clone(),
        profile_digest: profile_digest.clone(),
        plan_fd_slot: PLAN_FD_SLOT,
        status_fd_slot: STATUS_FD_SLOT,
        helper_fd_slot: HELPER_FD_SLOT,
        target_fd_slot: TARGET_FD_SLOT,
        working_directory_fd_slot: WORKING_DIRECTORY_FD_SLOT,
        target_argv: runtime.target_argv.clone(),
        fd_table,
        landlock,
        seccomp,
        resource_limits,
        execution_identity: runtime.execution_identity.clone(),
        environment,
        broker_authentication_digest,
    };
    let plan_digest = digest(&plan)?;
    Ok(CompiledCage {
        profile,
        profile_digest,
        plan,
        plan_digest,
        admitted,
        runtime,
        broker_ipc,
        #[cfg(target_os = "linux")]
        target_stdio: None,
    })
}

fn to_path_set(values: Option<&[String]>) -> Result<BTreeSet<PathBuf>, CageError> {
    values
        .unwrap_or_default()
        .iter()
        .map(|value| {
            let path = PathBuf::from(value);
            validate_absolute_path(&path)?;
            Ok(path)
        })
        .collect()
}

fn validate_absolute_path(path: &Path) -> Result<(), CageError> {
    let text = path
        .to_str()
        .ok_or_else(|| CageError::InvalidPath(path.to_path_buf()))?;
    let canonical_components = text.strip_prefix('/').is_some_and(|suffix| {
        !suffix.is_empty()
            && !suffix.ends_with('/')
            && suffix
                .split('/')
                .all(|component| !component.is_empty() && component != "." && component != "..")
    });
    if !path.is_absolute()
        || path == Path::new("/")
        || !canonical_components
        || text.trim() != text
        || text.chars().any(char::is_control)
        || text.as_bytes().contains(&0)
    {
        return Err(CageError::InvalidPath(path.to_path_buf()));
    }
    Ok(())
}

fn path_texts(paths: &BTreeSet<PathBuf>) -> Result<Vec<&str>, CageError> {
    paths
        .iter()
        .map(|path| {
            path.to_str()
                .ok_or_else(|| CageError::InvalidPath(path.clone()))
        })
        .collect()
}

fn reject_forbidden_path_overlaps(
    read_paths: &BTreeSet<PathBuf>,
    write_paths: &BTreeSet<PathBuf>,
    forbidden_paths: &BTreeSet<PathBuf>,
) -> Result<(), CageError> {
    for allowed in read_paths.iter().chain(write_paths) {
        for forbidden in forbidden_paths {
            if allowed.starts_with(forbidden) || forbidden.starts_with(allowed) {
                return Err(CageError::ForbiddenPathOverlap {
                    allowed: allowed.clone(),
                    forbidden: forbidden.clone(),
                });
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reject_descriptor_aliases(
    forbidden: &[RetainedResource],
    read: &[RetainedResource],
    write: &[RetainedResource],
    pending_write: &[PendingWriteGrant],
) -> Result<(), CageError> {
    for allowed in read.iter().chain(write) {
        for denied in forbidden {
            if allowed.identity.same_object(denied.identity) {
                return Err(CageError::ForbiddenDescriptorAlias {
                    allowed: allowed.path.clone(),
                    forbidden: denied.path.clone(),
                });
            }
        }
    }
    for pending in pending_write {
        for denied in forbidden {
            if pending.parent.identity.same_object(denied.identity) {
                return Err(CageError::ForbiddenDescriptorAlias {
                    allowed: pending.path.clone(),
                    forbidden: denied.path.clone(),
                });
            }
        }
    }
    let mut resources = read.iter().chain(write);
    let mut seen = Vec::<&RetainedResource>::new();
    for resource in &mut resources {
        if let Some(previous) = seen
            .iter()
            .find(|previous| previous.identity.same_object(resource.identity))
        {
            return Err(CageError::GrantDescriptorAlias {
                first: previous.path.clone(),
                second: resource.path.clone(),
            });
        }
        seen.push(resource);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reject_runtime_aliases(
    helper: &RetainedRuntimeArtifact,
    target: &RetainedRuntimeArtifact,
    working_directory: &RetainedRuntimeArtifact,
    runtime_files: &[RetainedRuntimeArtifact],
) -> Result<(), CageError> {
    let artifacts = std::iter::once(helper)
        .chain(std::iter::once(target))
        .chain(std::iter::once(working_directory))
        .chain(runtime_files);
    let mut seen = Vec::<&RetainedRuntimeArtifact>::new();
    for artifact in artifacts {
        if let Some(previous) = seen.iter().find(|previous| {
            previous
                .resource
                .identity
                .same_object(artifact.resource.identity)
        }) {
            return Err(CageError::RuntimeDescriptorAlias {
                first: previous.resource.path.clone(),
                second: artifact.resource.path.clone(),
            });
        }
        seen.push(artifact);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_runtime_file_authority(
    admitted: &AdmittedManifest,
    runtime: &RetainedRuntimeResources,
) -> Result<(), CageError> {
    for artifact in &runtime.runtime_files {
        for forbidden in &admitted.forbidden_resources {
            if artifact.resource.identity.same_object(forbidden.identity) {
                return Err(CageError::ForbiddenDescriptorAlias {
                    allowed: artifact.resource.path.clone(),
                    forbidden: forbidden.path.clone(),
                });
            }
        }

        let authorized = admitted
            .read_resources
            .iter()
            .find(|resource| resource.path == artifact.resource.path)
            .ok_or_else(|| CageError::UnauthorizedRuntimeFile(artifact.resource.path.clone()))?;
        if authorized.identity != artifact.resource.identity {
            return Err(CageError::RuntimeFileAuthorityChanged(
                artifact.resource.path.clone(),
            ));
        }
    }
    Ok(())
}

fn build_environment(
    allowed_names: &BTreeSet<EnvironmentVariableName>,
    parent: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, CageError> {
    let mut environment = BTreeMap::from([
        ("LANG".to_string(), "C".to_string()),
        ("LC_ALL".to_string(), "C".to_string()),
        ("TZ".to_string(), "UTC".to_string()),
    ]);
    for name in allowed_names {
        let text = name.as_str();
        if text.len() > 128 || is_credential_or_injection_name(text) {
            return Err(CageError::ForbiddenEnvironmentVariable(text.to_string()));
        }
        if matches!(text, "LANG" | "LC_ALL" | "TZ") {
            continue;
        }
        let Some(value) = parent.get(text) else {
            continue;
        };
        if value.len() > MAX_ENVIRONMENT_VALUE_BYTES
            || value.as_bytes().contains(&0)
            || value.chars().any(char::is_control)
        {
            return Err(CageError::InvalidEnvironmentValue(text.to_string()));
        }
        environment.insert(text.to_string(), value.clone());
    }
    let total_bytes = environment
        .iter()
        .map(|(name, value)| name.len() + value.len() + 2)
        .sum::<usize>();
    if total_bytes > MAX_ENVIRONMENT_BYTES {
        return Err(CageError::ResourceLimitExceeded("environment bytes"));
    }
    Ok(environment)
}

fn build_fd_table(
    admitted: &AdmittedManifest,
    runtime: &RetainedRuntimeResources,
    broker_ipc: Option<&BrokerIpc>,
) -> Result<Vec<FdTableEntry>, CageError> {
    let mut entries = vec![
        artifact_fd_entry(HELPER_FD_SLOT, FdPurpose::CageInitHelper, &runtime.helper)?,
        artifact_fd_entry(TARGET_FD_SLOT, FdPurpose::TargetExecutable, &runtime.target)?,
        artifact_fd_entry(
            WORKING_DIRECTORY_FD_SLOT,
            FdPurpose::WorkingDirectory,
            &runtime.working_directory,
        )?,
    ];
    for (index, artifact) in runtime.runtime_files.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| CageError::FdSlotOverflow)?;
        entries.push(artifact_fd_entry(
            RUNTIME_FD_SLOT_START
                .checked_add(index)
                .ok_or(CageError::FdSlotOverflow)?,
            FdPurpose::RuntimeFile { index },
            artifact,
        )?);
    }
    for (index, resource) in admitted.read_resources.iter().enumerate() {
        if runtime
            .runtime_files
            .iter()
            .any(|artifact| artifact.resource.identity == resource.identity)
        {
            continue;
        }
        let index = u32::try_from(index).map_err(|_| CageError::FdSlotOverflow)?;
        entries.push(resource_fd_entry(
            READ_GRANT_FD_SLOT_START
                .checked_add(index)
                .ok_or(CageError::FdSlotOverflow)?,
            FdPurpose::ReadGrant { index },
            resource,
        )?);
    }
    for (index, resource) in admitted.write_resources.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| CageError::FdSlotOverflow)?;
        entries.push(resource_fd_entry(
            WRITE_GRANT_FD_SLOT_START
                .checked_add(index)
                .ok_or(CageError::FdSlotOverflow)?,
            FdPurpose::WriteGrant { index },
            resource,
        )?);
    }
    if let Some(ipc) = broker_ipc {
        entries.push(FdTableEntry {
            slot: BROKER_IPC_FD_SLOT,
            purpose: FdPurpose::BrokerIpc,
            identity: ipc.identity,
            path: None,
            binding_digest: Some(ipc.authentication_digest.clone()),
            broker_peer_identity: Some(ipc.peer_identity),
            close_on_exec: false,
        });
    }
    entries.sort_by_key(|entry| entry.slot);
    if entries
        .array_windows::<2>()
        .any(|window| window[0].slot == window[1].slot)
    {
        return Err(CageError::DuplicateFdSlot);
    }
    Ok(entries)
}

fn artifact_fd_entry(
    slot: u32,
    purpose: FdPurpose,
    artifact: &RetainedRuntimeArtifact,
) -> Result<FdTableEntry, CageError> {
    Ok(FdTableEntry {
        slot,
        purpose,
        identity: artifact.resource.identity,
        path: Some(path_text(&artifact.resource.path)?.to_string()),
        binding_digest: Some(artifact.binding_digest.clone()),
        broker_peer_identity: None,
        close_on_exec: true,
    })
}

fn resource_fd_entry(
    slot: u32,
    purpose: FdPurpose,
    resource: &RetainedResource,
) -> Result<FdTableEntry, CageError> {
    Ok(FdTableEntry {
        slot,
        purpose,
        identity: resource.identity,
        path: Some(path_text(&resource.path)?.to_string()),
        binding_digest: None,
        broker_peer_identity: None,
        close_on_exec: true,
    })
}

fn build_landlock_plan(
    admitted: &AdmittedManifest,
    fd_table: &[FdTableEntry],
) -> Result<LandlockPolicyPlan, CageError> {
    let forbidden_resources = admitted
        .forbidden_resources
        .iter()
        .map(|resource| {
            Ok(ForbiddenResourceBinding {
                path: path_text(&resource.path)?.to_string(),
                identity: resource.identity,
            })
        })
        .collect::<Result<Vec<_>, CageError>>()?;
    let mut grants = Vec::new();
    for entry in fd_table {
        let access = match entry.purpose {
            FdPurpose::ReadGrant { .. } if entry.identity.kind() == ResourceKind::Directory => {
                Some(FilesystemGrantAccess::ReadDirectory)
            }
            FdPurpose::ReadGrant { .. } => Some(FilesystemGrantAccess::Read),
            FdPurpose::WriteGrant { .. } => Some(FilesystemGrantAccess::WriteExactFile),
            // A retained runtime file with executable mode may be the ELF
            // interpreter selected by PT_INTERP. Landlock must authorize the
            // kernel's interpreter transition; the lifetime tracer kills any
            // exec after the target's own, so the grant cannot start a
            // second image.
            FdPurpose::RuntimeFile { .. } if entry.identity.mode() & 0o111 != 0 => {
                Some(FilesystemGrantAccess::ExecuteRead)
            }
            FdPurpose::RuntimeFile { .. } => Some(FilesystemGrantAccess::Read),
            FdPurpose::TargetExecutable => Some(FilesystemGrantAccess::ExecuteRead),
            FdPurpose::CageInitHelper
            | FdPurpose::WorkingDirectory
            | FdPurpose::TargetStdin
            | FdPurpose::TargetStdout
            | FdPurpose::TargetStderr
            | FdPurpose::BrokerIpc => None,
        };
        if matches!(entry.purpose, FdPurpose::WriteGrant { .. })
            && entry
                .path
                .as_ref()
                .is_some_and(|path| admitted.read_write_paths.contains(Path::new(path)))
        {
            grants.push(FilesystemGrant {
                fd_slot: entry.slot,
                access: FilesystemGrantAccess::Read,
                identity: entry.identity,
            });
        }
        if let Some(access) = access {
            grants.push(FilesystemGrant {
                fd_slot: entry.slot,
                access,
                identity: entry.identity,
            });
        }
    }
    Ok(LandlockPolicyPlan {
        default_filesystem_deny: true,
        network_mode: NetworkMode::Blocked,
        forbidden_resources,
        grants,
    })
}

fn path_text(path: &Path) -> Result<&str, CageError> {
    path.to_str()
        .ok_or_else(|| CageError::InvalidPath(path.to_path_buf()))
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
    use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner, Signer};
    use chio_manifest::{
        sign_manifest, LatencyHint, ManifestError, RequiredPermissions, RuntimeToolTopology,
        SignedManifest, ToolAnnotations, ToolDefinition, ToolManifest,
        VerifiedManifestAdmissionError, VerifiedManifestRegistry, TOOL_MANIFEST_SCHEMA,
    };
    use chio_test_support::prelude::*;
    use std::sync::Arc;

    const REGISTERED_SERVER: &str = "cage-test";

    fn manifest_keys(seed: u8) -> (PublicKey, RoleSigner) {
        let keypair = Keypair::from_seed(&[seed; 32]);
        let pin = keypair.public_key();
        (
            pin,
            RoleSigner::new(AuthorityRole::Manifest, Arc::new(keypair)),
        )
    }

    fn signed_manifest(signer: &RoleSigner) -> SignedManifest {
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
                signer: signer.public_key().test_unwrap().id(),
            },
            signer,
        )
        .test_unwrap()
    }

    fn registered_manifest(signed: SignedManifest, pin: &PublicKey) -> VerifiedManifestRegistry {
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register_public_only(signed, REGISTERED_SERVER, pin, RuntimeToolTopology::local())
            .test_unwrap();
        registry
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
        let (pin, signer) = manifest_keys(27);
        let mut signed = signed_manifest(&signer);
        signed.manifest.required_permissions = None;
        let mut registry = VerifiedManifestRegistry::default();
        assert!(matches!(
            registry.register_public_only(
                signed,
                REGISTERED_SERVER,
                &pin,
                RuntimeToolTopology::local(),
            ),
            Err(VerifiedManifestAdmissionError::Manifest(
                ManifestError::VerificationFailed
            ))
        ));
    }

    #[test]
    fn admission_requires_the_registered_server_and_manifest_key() {
        let (pin, signer) = manifest_keys(27);
        let (other, _) = manifest_keys(28);
        let signed = signed_manifest(&signer);
        let mut registry = VerifiedManifestRegistry::default();
        assert!(matches!(
            registry.register_public_only(
                signed.clone(),
                "another-server",
                &pin,
                RuntimeToolTopology::local(),
            ),
            Err(VerifiedManifestAdmissionError::ServerIdMismatch { .. })
        ));
        assert!(matches!(
            registry.register_public_only(
                signed,
                REGISTERED_SERVER,
                &other,
                RuntimeToolTopology::local(),
            ),
            Err(VerifiedManifestAdmissionError::Manifest(
                ManifestError::VerificationFailed
            ))
        ));
        assert_eq!(registry.verified_manifests().count(), 0);
    }

    #[test]
    fn admission_identity_changes_with_the_signer_or_permissions() {
        let (pin, signer) = manifest_keys(29);
        let (other_pin, other_signer) = manifest_keys(30);
        let signed = signed_manifest(&signer);
        let other = signed_manifest(&other_signer);
        let mut changed = signed.manifest.clone();
        changed
            .required_permissions
            .as_mut()
            .test_unwrap()
            .native_syscall_profile = NativeSyscallProfile::NativeStandardV1;

        let baseline = registered_manifest(signed.clone(), &pin);
        let changed_signer = registered_manifest(other.clone(), &other_pin);
        let changed_permissions =
            registered_manifest(sign_manifest(&changed, &signer).test_unwrap(), &pin);
        let original = baseline
            .authorize_cage_manifest(REGISTERED_SERVER)
            .test_unwrap();
        for registry in [&changed_signer, &changed_permissions] {
            let updated = registry
                .authorize_cage_manifest(REGISTERED_SERVER)
                .test_unwrap();
            assert_ne!(original.manifest_digest(), updated.manifest_digest());
            assert_ne!(original.registry_digest(), updated.registry_digest());
            assert_ne!(
                original.authorization_digest(),
                updated.authorization_digest()
            );
        }

        // An unchanged body digest cannot stand in for signature verification.
        let substituted = SignedManifest {
            signature: other.signature,
            ..signed
        };
        let mut empty = VerifiedManifestRegistry::default();
        assert!(matches!(
            empty.register_public_only(
                substituted,
                REGISTERED_SERVER,
                &pin,
                RuntimeToolTopology::local(),
            ),
            Err(VerifiedManifestAdmissionError::Manifest(
                ManifestError::VerificationFailed
            ))
        ));
        assert_eq!(empty.verified_manifests().count(), 0);
    }

    #[test]
    fn admission_consumes_nonforgeable_registry_authorization() {
        let (pin, signer) = manifest_keys(29);
        let signed = signed_manifest(&signer);
        let resigned = sign_manifest(&signed.manifest, &signer).test_unwrap();
        let mut preimage = b"chio.manifest.tool-manifest.body-digest.v1\0".to_vec();
        preimage
            .extend_from_slice(&chio_core::canonical_json_bytes(&signed.manifest).test_unwrap());
        let expected_digest = chio_core::sha256_hex(&preimage);

        let original_registry = registered_manifest(signed, &pin);
        let fresh_registry = registered_manifest(resigned, &pin);
        let first = original_registry
            .authorize_cage_manifest(REGISTERED_SERVER)
            .test_unwrap();
        let second = fresh_registry
            .authorize_cage_manifest(REGISTERED_SERVER)
            .test_unwrap();
        assert_eq!(first.signer(), pin.id());
        assert_eq!(second.signer(), pin.id());
        assert_eq!(first.manifest_digest(), expected_digest);
        assert_eq!(second.manifest_digest(), expected_digest);
        assert_eq!(first.registry_digest(), second.registry_digest());
        assert_eq!(first.authorization_digest(), second.authorization_digest());

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        for authorization in [first, second] {
            let registry_digest = authorization.registry_digest().to_string();
            let authorization_digest = authorization.authorization_digest().to_string();
            let admitted = admit(authorization, &ceilings()).test_unwrap();
            assert_eq!(admitted.signer(), pin.id());
            assert_eq!(admitted.manifest_digest(), expected_digest);
            assert_eq!(admitted.manifest_digest().len(), 64);
            assert_eq!(admitted.registry_digest(), registry_digest);
            assert_eq!(admitted.registry_digest().len(), 64);
            assert_eq!(admitted.cage_authorization_digest(), authorization_digest);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admission_fails_closed_on_unqualified_linux_architecture() {
        let (pin, signer) = manifest_keys(29);
        let registry = registered_manifest(signed_manifest(&signer), &pin);
        for architecture in ["aarch64", "riscv64", "s390x", "unknown"] {
            let authorization = registry
                .authorize_cage_manifest(REGISTERED_SERVER)
                .test_unwrap();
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
                registry
                    .authorize_cage_manifest(REGISTERED_SERVER)
                    .test_unwrap(),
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
        let (pin, signer) = manifest_keys(28);
        let registry = registered_manifest(signed_manifest(&signer), &pin);
        let authorization = registry
            .authorize_cage_manifest(REGISTERED_SERVER)
            .test_unwrap();
        assert!(matches!(
            admit(authorization, &ceilings()),
            Err(CageError::UnsupportedPlatform)
        ));
    }
}
