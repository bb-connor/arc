use super::*;

impl RemoteSessionFactory {
    pub(super) fn auth_contract_fingerprint(
        &self,
        auth_context: &SessionAuthContext,
    ) -> Result<String, CliError> {
        fingerprint_remote_auth_contract(
            &self.config,
            self.enterprise_provider_registry.as_ref(),
            auth_context,
        )
    }

    pub(super) fn new(mut config: RemoteServeHttpConfig) -> Result<Self, CliError> {
        config.validate_receipt_enrollment()?;
        session_core_authority_mode::validate_remote_authority_config(&config)?;
        if let Some(proxy) = &config.trusted_proxy {
            proxy.validate_separation(&config)?;
        }
        let loaded_policy = load_policy(&config.policy_path)?;
        if config.control_url.is_none()
            && loaded_policy.issuance_policy.is_some()
            && config.receipt_trust.is_none()
        {
            return Err(CliError::policy_error(
                "local MCP reputation issuance requires explicit Receipt enrollment",
            ));
        }
        chio_control_plane::require_configured_dpop_replay_authority(
            &loaded_policy,
            config.dpop_replay_authority.as_ref(),
        )?;
        let dpop_authority = config.dpop_replay_authority.clone();
        let signed_manifest_path = config.signed_manifest_path.as_deref().ok_or_else(|| {
            CliError::cli_other_error(
                "remote MCP requires an existing publisher-signed manifest file".to_string(),
            )
        })?;
        let manifest_public_key = config.manifest_public_key.as_deref().ok_or_else(|| {
            CliError::cli_other_error(
                "remote MCP requires an independently registered manifest public key".to_string(),
            )
        })?;
        let manifest_registry = Arc::new(
            chio_manifest::load_existing_verified_manifest_registry(
                signed_manifest_path,
                manifest_public_key,
                &config.server_id,
                chio_manifest::RuntimeToolTopology::local(),
            )
            .map_err(|error| {
                CliError::cli_other_error(format!(
                    "failed to load admitted remote MCP manifest: {error}"
                ))
            })?,
        );
        // This factory constructs the ordinary kernel, not a trusted flow host.
        // Reject the authenticated requirement before acquiring launch or store
        // authority. Discovery metadata cannot downgrade this requirement.
        if manifest_registry.requires_flow_runtime() {
            return Err(CliError::cli_other_error(
                "remote MCP session construction requires an active-defense host for flow-required manifests"
                    .to_string(),
            ));
        }
        canonicalize_remote_upstream_command(&mut config)?;
        validate_durable_admission_participant_paths(
            loaded_policy.kernel.durable_admission_mode,
            config.control_url.as_deref(),
            config.revocation_db_path.as_deref(),
            config.budget_db_path.as_deref(),
        )?;
        let local_admission_database = if config.control_url.is_none() {
            config
                .session_db_path
                .as_deref()
                .map(durable_admission_sidecar_path)
                .transpose()?
        } else {
            None
        };
        if let Some(admission_database) = local_admission_database.as_deref() {
            let mut paths = vec![("durable admission database", admission_database)];
            for (label, path) in [
                ("remote session database", config.session_db_path.as_deref()),
                ("receipt database", config.receipt_db_path.as_deref()),
                ("revocation database", config.revocation_db_path.as_deref()),
                (
                    "capability authority database",
                    config.authority_db_path.as_deref(),
                ),
                ("budget database", config.budget_db_path.as_deref()),
            ] {
                if let Some(path) = path {
                    paths.push((label, path));
                }
            }
            validate_distinct_database_paths(&paths)?;
        }
        require_authorized_wrapped_command(&config, &manifest_registry)?;
        let runtime_contract_fingerprint =
            fingerprint_remote_runtime_contract(&config, manifest_registry.as_ref())?;
        let resume_hmac_keyring = load_resume_hmac_keyring(&config)?;
        let session_store_lease = config
            .session_db_path
            .as_deref()
            .map(RemoteSessionStoreLifecycleLease::acquire)
            .transpose()?
            .map(Arc::new);
        let durable_admission = match (
            loaded_policy.kernel.durable_admission_mode,
            config.control_url.as_deref(),
        ) {
            (chio_kernel::admission_operation::DurableAdmissionMode::Off, _) => None,
            (_, Some(control_url)) => {
                let identity_path = config.session_db_path.as_deref().ok_or_else(|| {
                    CliError::cli_other_error(
                        "hosted MCP durable admission requires --session-db".to_string(),
                    )
                })?;
                let control_token = require_control_token(config.control_token.as_deref())?;
                let control_internal_url =
                    config.control_internal_url.as_deref().ok_or_else(|| {
                        CliError::cli_other_error(
                            "hosted MCP durable admission against --control-url requires --control-internal-url"
                                .to_string(),
                        )
                    })?;
                Some(DurableAdmissionRuntime::open_remote(
                    identity_path,
                    control_url,
                    control_internal_url,
                    control_token,
                )?)
            }
            (mode, None) => {
                open_durable_admission_runtime(mode, local_admission_database.as_deref())?
            }
        };
        let lifecycle_policy = config.lifecycle_policy()?;
        let stop = durable_admission.as_ref().map_or_else(
            chio_kernel::stop::StopControl::process_local,
            DurableAdmissionRuntime::stop_control,
        );
        let enterprise_provider_registry = config
            .enterprise_providers_file
            .as_deref()
            .map(EnterpriseProviderRegistryFile::new);
        let factory = Self {
            config,
            manifest_registry,
            runtime_contract_fingerprint,
            durable_admission,
            session_store_lease,
            resume_hmac_keyring,
            enterprise_provider_registry,
            shared_upstream_owner: Arc::new(StdMutex::new(None)),
            lifecycle_policy,
            stop,
        };
        if let Some(approval) = &factory.config.approval {
            let keypair = factory.kernel_keypair(loaded_policy.kernel.durable_admission_mode)?;
            let mut kernel = chio_control_plane::build_kernel_with_clock(
                loaded_policy,
                &keypair,
                Arc::new(factory.config.clock.clone()),
            );
            factory.attach_durable_admission(&mut kernel, dpop_authority.as_ref())?;
            remote_mcp_approval_policy::configure(&mut kernel, approval)?;
        }
        Ok(factory)
    }

    /// Revalidate pending approvals against the same authority and policy as a
    /// live session without reserving admission state or dispatching a tool.
    pub(super) fn bind_approval_intent(
        &self,
        session: &RemoteSession,
        request: &chio_kernel::ToolCallRequest,
    ) -> Result<chio_core::capability::governance::GovernedTransactionIntent, CliError> {
        let approval = self.config.approval.as_ref().ok_or_else(|| {
            CliError::cli_other_error("explicit approval authority is required".to_string())
        })?;
        let loaded_policy = load_policy(&self.config.policy_path)?;
        let dpop_authority = self.config.dpop_replay_authority.clone();
        if fingerprint_remote_policy_contract(&loaded_policy)? != session.policy_fingerprint
            || self.runtime_contract_fingerprint != session.runtime_contract_fingerprint
        {
            return Err(CliError::cli_other_error(
                "approval session policy or runtime authority changed".to_string(),
            ));
        }
        let issuance = loaded_policy.issuance_policy.clone();
        let assurance = loaded_policy.runtime_assurance_policy.clone();
        let keypair = self.kernel_keypair(loaded_policy.kernel.durable_admission_mode)?;
        let mut kernel = chio_control_plane::build_kernel_with_clock(
            loaded_policy,
            &keypair,
            Arc::new(self.config.clock.clone()),
        );
        self.attach_durable_admission(&mut kernel, dpop_authority.as_ref())?;
        self.configure_session_capability_authority(&mut kernel, &keypair, issuance, assurance)?;
        remote_mcp_approval_policy::configure(&mut kernel, approval)?;
        kernel
            .bind_tool_approval_intent(request)
            .map_err(Into::into)
    }

    fn kernel_keypair(
        &self,
        mode: chio_kernel::admission_operation::DurableAdmissionMode,
    ) -> Result<Keypair, CliError> {
        match self.durable_admission.as_ref() {
            Some(runtime) => Ok(runtime.kernel_keypair()),
            None if mode == chio_kernel::admission_operation::DurableAdmissionMode::Off => {
                Ok(Keypair::generate())
            }
            None => Err(CliError::cli_other_error(
                "hosted MCP durable admission runtime is unavailable".to_string(),
            )),
        }
    }

    fn attach_durable_admission(
        &self,
        kernel: &mut ChioKernel,
        dpop_authority: Option<&chio_kernel::dpop::authority::DpopReplayAuthority>,
    ) -> Result<(), CliError> {
        kernel.set_stop_control(self.stop.clone());
        if kernel.durable_admission_mode()
            == chio_kernel::admission_operation::DurableAdmissionMode::Off
        {
            return Ok(());
        }
        self.durable_admission
            .as_ref()
            .ok_or_else(|| {
                CliError::cli_other_error(
                    "hosted MCP durable admission runtime is unavailable".to_string(),
                )
            })?
            .attach(kernel, dpop_authority)
    }

    fn configure_session_capability_authority(
        &self,
        kernel: &mut ChioKernel,
        kernel_keypair: &Keypair,
        issuance_policy: Option<chio_control_plane::policy::ReputationIssuancePolicy>,
        runtime_assurance_policy: Option<
            chio_control_plane::policy::RuntimeAssuranceIssuancePolicy,
        >,
    ) -> Result<(), CliError> {
        if session_core_authority_mode::uses_pinned_remote_authority(&self.config) {
            if issuance_policy.is_some() || runtime_assurance_policy.is_some() {
                return Err(CliError::cli_other_error(
                    "policy-gated issuance must be enforced by the remote trust-control service"
                        .to_string(),
                ));
            }
            let control_url = self.config.control_url.as_deref().ok_or_else(|| {
                CliError::cli_other_error("remote authority URL is unavailable".to_string())
            })?;
            let workload_token = self
                .config
                .remote_authority_workload_token
                .as_deref()
                .ok_or_else(|| {
                    CliError::cli_other_error(
                        "remote authority workload token is unavailable".to_string(),
                    )
                })?;
            let current = self
                .config
                .control_authority_public_key
                .clone()
                .ok_or_else(|| {
                    CliError::cli_other_error(
                        "remote capability-authority key pin is unavailable".to_string(),
                    )
                })?;
            kernel.set_capability_authority(build_pinned_remote_capability_authority_with_clock(
                control_url,
                workload_token,
                current,
                self.config.control_authority_trusted_public_keys.clone(),
                kernel.authority_clock(),
            )?);
            return Ok(());
        }
        configure_capability_authority(
            kernel,
            kernel_keypair,
            self.config.authority_seed_path.as_deref(),
            self.config.authority_db_path.as_deref(),
            self.config.receipt_db_path.as_deref(),
            self.config.receipt_trust.as_ref(),
            self.config.budget_db_path.as_deref(),
            None,
            None,
            issuance_policy,
            runtime_assurance_policy,
        )
    }

    pub(super) fn build_session_upstream_server(&self) -> Result<Arc<AdaptedMcpServer>, CliError> {
        let wrapped_arg_refs = self
            .config
            .wrapped_args
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let admitted_manifest = self
            .manifest_registry
            .verified_manifest(&self.config.server_id)
            .ok_or_else(|| {
                CliError::cli_other_error("admitted remote MCP manifest is unavailable".to_string())
            })?;
        #[cfg(test)]
        if let Some(transport) = &self.config.test_transport {
            let adapter = McpAdapter::new(
                McpAdapterConfig {
                    server_id: self.config.server_id.clone(),
                    server_name: self.config.server_name.clone(),
                    server_version: self.config.server_version.clone(),
                    public_key: admitted_manifest.manifest.public_key.clone(),
                },
                Box::new(chio_mcp_adapter::adapter::SerializedMcpTransport::from_arc(
                    Arc::clone(transport),
                )),
            );
            return Ok(Arc::new(AdaptedMcpServer::new_with_manifest_registry(
                adapter,
                self.manifest_registry.as_ref(),
            )?));
        }
        let adapted_server = AdaptedMcpServer::from_command_with_manifest_registry(
            &self.config.wrapped_command,
            &wrapped_arg_refs,
            McpAdapterConfig {
                server_id: self.config.server_id.clone(),
                server_name: self.config.server_name.clone(),
                server_version: self.config.server_version.clone(),
                public_key: admitted_manifest.manifest.public_key.clone(),
            },
            self.manifest_registry.as_ref(),
            self.config.native_launch_factory.prepare_launch(
                &self.config.wrapped_command,
                &wrapped_arg_refs,
                &self.config.server_id,
                Arc::clone(&self.manifest_registry),
            )?,
        )?;

        Ok(Arc::new(adapted_server))
    }

    pub(super) fn shared_upstream_owner(&self) -> Result<Arc<SharedUpstreamOwner>, CliError> {
        let mut guard = self.shared_upstream_owner.lock().map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to lock shared remote MCP upstream owner cache: {error}"
            ))
        })?;
        if let Some(owner) = guard.as_ref() {
            return Ok(owner.clone());
        }

        let owner = Arc::new(SharedUpstreamOwner::new(
            &self.config,
            Arc::clone(&self.manifest_registry),
        )?);
        info!(
            server_id = %self.config.server_id,
            "created shared remote MCP hosted owner"
        );
        *guard = Some(owner.clone());
        Ok(owner)
    }

    pub(super) fn shutdown_shared_upstream_owner(&self) -> Result<(), CliError> {
        let owner = self
            .shared_upstream_owner
            .lock()
            .map_err(|error| {
                CliError::cli_other_error(format!(
                    "failed to lock shared remote MCP upstream owner cache: {error}"
                ))
            })?
            .take();
        owner.map_or(Ok(()), |owner| owner.shutdown())
    }

    pub(super) fn configured_hosted_isolation(&self) -> RemoteHostedIsolationMode {
        if self.config.shared_hosted_owner {
            RemoteHostedIsolationMode::SharedHostedOwner
        } else {
            RemoteHostedIsolationMode::DedicatedPerSession
        }
    }

    pub(super) fn spawn_session(
        &self,
        auth_context: SessionAuthContext,
    ) -> Result<Arc<RemoteSession>, CliError> {
        let session_id = Keypair::generate().public_key().to_hex();
        let loaded_policy = load_policy(&self.config.policy_path)?;
        let dpop_authority = self.config.dpop_replay_authority.clone();
        let auth_mode_fingerprint = self.auth_contract_fingerprint(&auth_context)?;
        let policy_fingerprint = fingerprint_remote_policy_contract(&loaded_policy)?;
        let default_capabilities = loaded_policy.default_capabilities.clone();
        let hosted_isolation = self.configured_hosted_isolation();
        let session_auth_context = hosted_isolation.snapshot_auth_context(auth_context);
        let proof_required = default_capabilities.iter().any(|cap| {
            cap.scope
                .grants
                .iter()
                .any(|grant| grant.dpop_required == Some(true))
        });
        let agent_pk =
            derive_session_agent_public_key(&self.config, &session_auth_context, proof_required)?;
        let issuance_policy = loaded_policy.issuance_policy.clone();
        let runtime_assurance_policy = loaded_policy.runtime_assurance_policy.clone();
        let (upstream_server, upstream_notification_source) = if self.config.shared_hosted_owner {
            let owner = self.shared_upstream_owner()?;
            (owner.upstream_server(), owner.notification_tap())
        } else {
            let upstream_server = self.build_session_upstream_server()?;
            let notification_source = upstream_server.notification_source();
            (upstream_server, notification_source)
        };
        let upstream_capabilities = upstream_server.upstream_capabilities();

        let kernel_kp = self.kernel_keypair(loaded_policy.kernel.durable_admission_mode)?;
        let mut kernel = chio_control_plane::build_kernel_with_clock(
            loaded_policy,
            &kernel_kp,
            Arc::new(self.config.clock.clone()),
        );
        configure_receipt_store(
            &mut kernel,
            self.config.receipt_db_path.as_deref(),
            self.config.receipt_trust.as_ref(),
            self.config.control_url.as_deref(),
            self.config.control_token.as_deref(),
        )?;
        if self.durable_admission.is_none() {
            configure_revocation_store(
                &mut kernel,
                self.config.revocation_db_path.as_deref(),
                self.config.control_url.as_deref(),
                self.config.control_token.as_deref(),
            )?;
        }
        self.attach_durable_admission(&mut kernel, dpop_authority.as_ref())?;
        if let Some(approval) = &self.config.approval {
            remote_mcp_approval_policy::configure(&mut kernel, approval)?;
        }
        self.configure_session_capability_authority(
            &mut kernel,
            &kernel_kp,
            issuance_policy,
            runtime_assurance_policy,
        )?;
        if self.durable_admission.is_none() {
            configure_budget_store(
                &mut kernel,
                self.config.budget_db_path.as_deref(),
                self.config.control_url.as_deref(),
                self.config.control_token.as_deref(),
            )?;
        }
        if let Some(resource_provider) = upstream_server.resource_provider() {
            kernel.register_resource_provider(Box::new(resource_provider));
        }
        if let Some(prompt_provider) = upstream_server.prompt_provider() {
            kernel.register_prompt_provider(Box::new(prompt_provider));
        }
        kernel.register_tool_server(Box::new(SharedUpstreamToolServer::new(
            upstream_server.clone(),
        )));

        let agent_id = agent_pk.to_hex();
        let capabilities: Vec<CapabilityToken> =
            issue_default_capabilities(&kernel, &agent_pk, &default_capabilities)?;
        let session_capabilities = capabilities
            .iter()
            .map(|capability| RemoteSessionCapability {
                id: capability.id.clone(),
                issuer_public_key: capability.issuer.to_hex(),
                subject_public_key: capability.subject.to_hex(),
            })
            .collect();

        let mut edge = ChioMcpEdge::new_with_manifest_registry_arc(
            McpEdgeConfig {
                server_name: "Chio MCP Edge".to_string(),
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                page_size: self.config.page_size,
                tools_list_changed: self.config.tools_list_changed
                    || upstream_capabilities.tools_list_changed,
                completion_enabled: Some(upstream_capabilities.completions_supported),
                resources_subscribe: upstream_capabilities.resources_subscribe,
                resources_list_changed: upstream_capabilities.resources_list_changed,
                prompts_list_changed: upstream_capabilities.prompts_list_changed,
                logging_enabled: true,
            },
            kernel,
            agent_id.clone(),
            capabilities.clone(),
            Arc::clone(&self.manifest_registry),
        )?;
        edge.set_session_auth_context(session_auth_context.clone());
        edge.set_initial_session_id(restored_kernel_session_id(&session_id))?;
        edge.attach_upstream_transport(upstream_notification_source.clone());

        let approval_redemption =
            remote_mcp_approvals::ApprovalRedemption::new(&self.config, kernel_kp.public_key())?;
        let (input_tx, input_rx) = mcp_inbox();
        let (event_tx, _) = broadcast::channel::<RemoteSessionEvent>(256);
        let retained_notification_events =
            Arc::new(StdMutex::new(VecDeque::<RetainedRemoteSessionEvent>::new()));
        let next_event_id = Arc::new(AtomicU64::new(0));
        let session = Arc::new(RemoteSession::new(RemoteSessionInit {
            clock: self.config.clock.clone(),
            session_id,
            agent_id,
            capabilities: session_capabilities,
            issued_capabilities: capabilities,
            auth_context: session_auth_context,
            auth_mode_fingerprint,
            policy_fingerprint,
            runtime_contract_fingerprint: self.runtime_contract_fingerprint.clone(),
            hosted_isolation,
            lifecycle_policy: self.lifecycle_policy.clone(),
            protocol_version: None,
            peer_capabilities: None,
            initialize_params: None,
            lifecycle_snapshot: None,
            input_tx,
            event_tx,
            retained_notification_events,
            next_event_id,
            session_db_path: self.config.session_db_path.clone(),
            approval_redemption,
            session_store_lease: self.session_store_lease.clone(),
            resume_hmac_keyring: self.resume_hmac_keyring.clone(),
            resume_generation: 0,
            upstream_transport: upstream_notification_source,
        })?);
        edge.observe_resource_subscriptions(Arc::new(
            super::session_core_session::SubscriptionPersistence(Arc::downgrade(&session)),
        ));
        let writer = BroadcastJsonRpcWriter::new(
            session.event_tx.clone(),
            session.retained_notification_events.clone(),
            session.next_event_id.clone(),
            session.session_id.clone(),
            session.input_tx.response_context(),
        );
        #[cfg(test)]
        let writer = writer.with_line_bound(self.config.test_session_line_bytes);
        let worker_exit = session_worker::WorkerExit::new(&session);
        std::thread::spawn(move || {
            let _worker_exit = worker_exit;
            if let Err(error) = edge.serve_inbox(input_rx, writer) {
                error!(error = %error, "remote MCP edge session worker exited with error");
            }
        });
        Ok(session)
    }

    /// Incompatible authenticated sessions remain inactive (`None`). A failed
    /// dependency or recovery step is an error, not evidence of invalidity.
    pub(super) fn restore_session(
        &self,
        record: &RemoteSessionResumeRecord,
    ) -> Result<Option<RestoredSession>, CliError> {
        let resume_hmac_keyring = self.resume_hmac_keyring.as_deref().ok_or_else(|| {
            CliError::cli_other_error(format!(
                "stored MCP session {} cannot be restored without a dedicated resume HMAC keyring",
                record.session_id
            ))
        })?;
        validate_resume_record_integrity_with_keyring(
            resume_hmac_keyring,
            record,
            self.config.clock.millis()?,
        )?;
        // Validate the session window before creating the upstream or edge worker.
        resume_deadline(record, self.config.clock.read()?)?;
        let Some(event_seed) = restored_event_seed(record.resume_generation) else {
            warn!(session_id = %record.session_id,
                "retaining MCP session whose resume generation exhausts the event-id space");
            return Ok(None);
        };
        if record.runtime_contract_fingerprint != self.runtime_contract_fingerprint {
            return Ok(None);
        }
        let configured_hosted_isolation = self.configured_hosted_isolation();
        if configured_hosted_isolation != record.hosted_isolation {
            return Ok(None);
        }
        if let Some(expected_agent_id) =
            expected_resume_agent_id(&self.config, &record.auth_context)?
        {
            if expected_agent_id != record.agent_id {
                return Ok(None);
            }
        }

        let loaded_policy = load_policy(&self.config.policy_path)?;
        let dpop_authority = self.config.dpop_replay_authority.clone();
        let auth_mode_fingerprint = self.auth_contract_fingerprint(&record.auth_context)?;
        let policy_fingerprint = fingerprint_remote_policy_contract(&loaded_policy)?;
        let default_capabilities = loaded_policy.default_capabilities.clone();
        if default_capabilities.iter().any(|cap| {
            cap.scope
                .grants
                .iter()
                .any(|grant| grant.dpop_required == Some(true))
        }) {
            return Ok(None);
        }
        match record.auth_mode_fingerprint.as_deref() {
            Some(stored) if stored == auth_mode_fingerprint => {}
            _ => return Ok(None),
        }
        let restored_peer_capabilities = validate_restored_peer_capabilities(record)?;
        let issuance_policy = loaded_policy.issuance_policy.clone();
        let runtime_assurance_policy = loaded_policy.runtime_assurance_policy.clone();
        let (upstream_server, upstream_notification_source) = if self.config.shared_hosted_owner {
            let owner = self.shared_upstream_owner()?;
            (owner.upstream_server(), owner.notification_tap())
        } else {
            let upstream_server = self.build_session_upstream_server()?;
            let notification_source = upstream_server.notification_source();
            (upstream_server, notification_source)
        };
        let upstream_capabilities = upstream_server.upstream_capabilities();

        let kernel_kp = self.kernel_keypair(loaded_policy.kernel.durable_admission_mode)?;
        let mut kernel = chio_control_plane::build_kernel_with_clock(
            loaded_policy,
            &kernel_kp,
            Arc::new(self.config.clock.clone()),
        );
        configure_receipt_store(
            &mut kernel,
            self.config.receipt_db_path.as_deref(),
            self.config.receipt_trust.as_ref(),
            self.config.control_url.as_deref(),
            self.config.control_token.as_deref(),
        )?;
        if self.durable_admission.is_none() {
            configure_revocation_store(
                &mut kernel,
                self.config.revocation_db_path.as_deref(),
                self.config.control_url.as_deref(),
                self.config.control_token.as_deref(),
            )?;
        }
        self.attach_durable_admission(&mut kernel, dpop_authority.as_ref())?;
        if let Some(approval) = &self.config.approval {
            remote_mcp_approval_policy::configure(&mut kernel, approval)?;
        }
        self.configure_session_capability_authority(
            &mut kernel,
            &kernel_kp,
            issuance_policy,
            runtime_assurance_policy,
        )?;
        if self.durable_admission.is_none() {
            configure_budget_store(
                &mut kernel,
                self.config.budget_db_path.as_deref(),
                self.config.control_url.as_deref(),
                self.config.control_token.as_deref(),
            )?;
        }
        if let Some(resource_provider) = upstream_server.resource_provider() {
            kernel.register_resource_provider(Box::new(resource_provider));
        }
        if let Some(prompt_provider) = upstream_server.prompt_provider() {
            kernel.register_prompt_provider(Box::new(prompt_provider));
        }
        kernel.register_tool_server(Box::new(SharedUpstreamToolServer::new(
            upstream_server.clone(),
        )));

        let agent_public_key = PublicKey::from_hex(&record.agent_id)?;
        let issued_capabilities = match record.policy_fingerprint.as_deref() {
            Some(stored)
                if stored == policy_fingerprint
                    && stored_capabilities_are_current(
                        &record.issued_capabilities,
                        self.config.clock.seconds()?,
                    )
                    && stored_capability_issuers_are_trusted(
                        &kernel,
                        &record.issued_capabilities,
                    )
                    && record
                        .issued_capabilities
                        .iter()
                        .all(|capability| capability.subject == agent_public_key) =>
            {
                record.issued_capabilities.clone()
            }
            _ => issue_default_capabilities(&kernel, &agent_public_key, &default_capabilities)?,
        };
        let session_capabilities = issued_capabilities
            .iter()
            .map(|capability| RemoteSessionCapability {
                id: capability.id.clone(),
                issuer_public_key: capability.issuer.to_hex(),
                subject_public_key: capability.subject.to_hex(),
            })
            .collect::<Vec<_>>();

        let mut edge = ChioMcpEdge::new_with_manifest_registry_arc(
            McpEdgeConfig {
                server_name: "Chio MCP Edge".to_string(),
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                page_size: self.config.page_size,
                tools_list_changed: self.config.tools_list_changed
                    || upstream_capabilities.tools_list_changed,
                completion_enabled: Some(upstream_capabilities.completions_supported),
                resources_subscribe: upstream_capabilities.resources_subscribe,
                resources_list_changed: upstream_capabilities.resources_list_changed,
                prompts_list_changed: upstream_capabilities.prompts_list_changed,
                logging_enabled: true,
            },
            kernel,
            record.agent_id.clone(),
            issued_capabilities.clone(),
            Arc::clone(&self.manifest_registry),
        )?;
        edge.set_session_auth_context(record.auth_context.clone());
        edge.attach_upstream_transport(upstream_notification_source.clone());
        edge.restore_ready_session(
            restored_kernel_session_id(&record.session_id),
            restored_peer_capabilities.clone(),
        )?;
        let subscriptions_restored = record.subscriptions.iter().all(|subscription| {
            let PersistedSubscription::Standard { uri, capability_id } = subscription;
            match edge.restore_resource_subscription(uri, capability_id) {
                Ok(()) => true,
                Err(error) => {
                    warn!(session_id = %record.session_id, uri = %uri, error = %error,
                        "persisted resource subscription failed re-authorization");
                    false
                }
            }
        });

        let approval_redemption =
            remote_mcp_approvals::ApprovalRedemption::new(&self.config, kernel_kp.public_key())?;
        let (input_tx, input_rx) = mcp_inbox();
        let (event_tx, _) = broadcast::channel::<RemoteSessionEvent>(256);
        let retained_notification_events =
            Arc::new(StdMutex::new(VecDeque::<RetainedRemoteSessionEvent>::new()));
        let next_event_id = Arc::new(AtomicU64::new(event_seed));
        let session = Arc::new(RemoteSession::new(RemoteSessionInit {
            clock: self.config.clock.clone(),
            session_id: record.session_id.clone(),
            agent_id: record.agent_id.clone(),
            capabilities: session_capabilities,
            issued_capabilities,
            auth_context: record.auth_context.clone(),
            auth_mode_fingerprint,
            policy_fingerprint,
            runtime_contract_fingerprint: self.runtime_contract_fingerprint.clone(),
            hosted_isolation: record.hosted_isolation,
            lifecycle_policy: self.lifecycle_policy.clone(),
            protocol_version: record.protocol_version.clone(),
            peer_capabilities: Some(restored_peer_capabilities),
            initialize_params: Some(record.initialize_params.clone()),
            lifecycle_snapshot: Some(record.lifecycle.clone()),
            input_tx,
            event_tx,
            retained_notification_events,
            next_event_id,
            session_db_path: self.config.session_db_path.clone(),
            approval_redemption,
            session_store_lease: self.session_store_lease.clone(),
            resume_hmac_keyring: self.resume_hmac_keyring.clone(),
            resume_generation: record.resume_generation,
            upstream_transport: upstream_notification_source,
        })?);
        if !subscriptions_restored {
            return Ok(Some(RestoredSession::SubscriptionNotRestored(session)));
        }
        session.restore_subscriptions(&record.subscriptions)?;
        for subscription in &record.subscriptions {
            let PersistedSubscription::Standard { uri, .. } = subscription;
            edge.notify_resource_updated(uri);
        }
        edge.observe_resource_subscriptions(Arc::new(
            super::session_core_session::SubscriptionPersistence(Arc::downgrade(&session)),
        ));
        let writer = BroadcastJsonRpcWriter::new(
            session.event_tx.clone(),
            session.retained_notification_events.clone(),
            session.next_event_id.clone(),
            session.session_id.clone(),
            session.input_tx.response_context(),
        );
        #[cfg(test)]
        let writer = writer.with_line_bound(self.config.test_session_line_bytes);
        let worker_exit = session_worker::WorkerExit::new(&session);
        std::thread::spawn(move || {
            let _worker_exit = worker_exit;
            if let Err(error) = edge.serve_inbox(input_rx, writer) {
                error!(error = %error, "remote MCP edge session worker exited with error");
            }
        });
        Ok(Some(RestoredSession::Serve(session)))
    }
}

/// Prove at startup that the native launch policy authorizes the wrapped
/// command, so a mismatch fails the launch instead of every later session.
fn require_authorized_wrapped_command(
    config: &RemoteServeHttpConfig,
    manifest_registry: &Arc<chio_manifest::VerifiedManifestRegistry>,
) -> Result<(), CliError> {
    // An injected unit-test transport has no native process to authorize.
    #[cfg(test)]
    if config.test_transport.is_some() {
        return Ok(());
    }
    let wrapped_args = config
        .wrapped_args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    config
        .native_launch_factory
        .prepare_launch(
            &config.wrapped_command,
            &wrapped_args,
            &config.server_id,
            Arc::clone(manifest_registry),
        )
        .map(drop)
        .map_err(|error| {
            CliError::cli_other_error(format!(
                "the native launch policy does not authorize the wrapped MCP command: {error}"
            ))
        })
}
