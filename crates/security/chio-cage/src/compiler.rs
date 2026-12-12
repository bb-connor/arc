use super::*;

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

    pub(super) fn entries(&self) -> Result<[FdTableEntry; 3], CageError> {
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
pub(super) fn admit_with_architecture(
    authorization: VerifiedCageManifest<'_>,
    ceilings: &OperatorCeilings,
    architecture: Result<SandboxArchitecture, CageError>,
) -> Result<AdmittedManifest, CageError> {
    let manifest_digest = authorization.manifest_digest().to_string();
    let signed_manifest_digest = authorization.signed_manifest_digest().to_string();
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
            signed_manifest_digest,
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
            signed_manifest_digest,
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

pub(super) fn validate_absolute_path(path: &Path) -> Result<(), CageError> {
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

pub(super) fn path_texts(paths: &BTreeSet<PathBuf>) -> Result<Vec<&str>, CageError> {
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

pub(super) fn build_environment(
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
