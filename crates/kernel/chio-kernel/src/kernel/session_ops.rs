use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dashmap::mapref::entry::Entry;

use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::EvaluationAuthority;
use crate::kernel::receipt_identity::ReceiptTenant;
use crate::request_matching::{
    prompt_grant_matches_request, resource_grant_matches_request,
    resource_grant_matches_subscription,
};
use crate::rng::OsEntropyRng;
use crate::session::{PendingThresholdApproval, SessionAnchorSnapshot, SessionRequestStart};
use chio_core::capability::governance::GovernedTransactionIntent;
use chio_core_types::rng::Rng;
use chio_kernel_core::VerifiedCapability;

use super::*;

#[path = "session_ops/threshold_continuation.rs"]
mod threshold_continuation;

#[path = "session_ops/request_claim.rs"]
mod request_claim;
use request_claim::ToolRequestClaim;

#[path = "session_ops/threshold_binding.rs"]
mod threshold_binding;

#[path = "session_ops/reports.rs"]
mod reports;

#[path = "session_ops/protocol_refusal.rs"]
mod protocol_refusal;
pub use protocol_refusal::{
    ProtocolRefusalReason, ProtocolRefusalSummary, ProtocolRequestDigest,
    ProtocolRequestDigestSource,
};

#[path = "session_ops/nested_tool_call.rs"]
mod nested_tool_call;
pub use nested_tool_call::NestedToolCallProofs;

#[cfg(test)]
#[path = "session_ops/session_id_tests.rs"]
mod session_id_tests;

/// Number of CSPRNG bytes used to derive a fresh session id. 16 bytes (128 bits)
/// is well above the birthday-bound budget for any realistic session population
/// and matches the "URL-safe random handle" recipe used elsewhere in the
/// workspace.
const SESSION_ID_ENTROPY_BYTES: usize = 16;

/// Mint a fresh URL-safe session identifier from `rng`. Random handles prevent
/// external enumeration of active tenants and close the session-fixation
/// surface that sequential ids carry. An entropy failure refuses the session.
fn generate_random_session_id(rng: &dyn Rng) -> Result<SessionId, KernelError> {
    let mut bytes = [0u8; SESSION_ID_ENTROPY_BYTES];
    rng.fill_bytes(&mut bytes)
        .map_err(|error| KernelError::Internal(format!("session id {error}")))?;
    // base64url without padding produces 22 chars for 16 bytes; the
    // `sess-` prefix preserves human readability for log scanning.
    Ok(SessionId::new(format!(
        "sess-{}",
        URL_SAFE_NO_PAD.encode(bytes)
    )))
}

fn map_session_persist_error(error: SessionPersistError<KernelError>) -> KernelError {
    match error {
        SessionPersistError::Session(error) => KernelError::Session(error),
        SessionPersistError::Persist(error) => error,
    }
}

fn parse_tool_call_operation_dpop(
    operation: &ToolCallOperation,
) -> Result<Option<crate::dpop::DpopProof>, KernelError> {
    operation
        .dpop_proof
        .as_ref()
        .map(|value| {
            serde_json::from_value(value.clone()).map_err(crate::dpop::DpopError::Malformed)
        })
        .transpose()
        .map_err(Into::into)
}

fn parse_tool_call_operation_execution_nonce(
    operation: &ToolCallOperation,
) -> Result<Option<crate::execution_nonce::SignedExecutionNonce>, KernelError> {
    match operation.execution_nonce.as_ref() {
        Some(value) => Some(serde_json::from_value(value.clone()).map_err(|error| {
            KernelError::InvalidConstraint(format!(
                "session tool call execution_nonce is malformed: {error}"
            ))
        }))
        .transpose(),
        None => Ok(None),
    }
}

impl ChioKernel {
    pub fn open_session(
        &self,
        agent_id: AgentId,
        issued_capabilities: Vec<CapabilityToken>,
    ) -> Result<SessionId, KernelError> {
        let session_id = generate_random_session_id(&OsEntropyRng)?;

        self.open_session_with_id(session_id, agent_id, issued_capabilities)
    }

    pub fn open_session_with_id(
        &self,
        session_id: SessionId,
        agent_id: AgentId,
        issued_capabilities: Vec<CapabilityToken>,
    ) -> Result<SessionId, KernelError> {
        info!(session_id = %session_id, agent_id = %agent_id, "opening session");
        let session = self.with_sessions_write(|sessions| {
            let session = Arc::new(Session::new_with_clock(
                session_id.clone(),
                agent_id,
                issued_capabilities,
                Arc::clone(&self.clock),
            )?);
            match sessions.entry(session_id.clone()) {
                Entry::Occupied(_) => Err(KernelError::SessionAlreadyExists(session_id.clone())),
                Entry::Vacant(entry) => {
                    entry.insert(Arc::clone(&session));
                    Ok(session)
                }
            }
        })?;
        let session_snapshot = session.session_anchor_snapshot();
        if let Err(error) = self.persist_session_anchor_snapshot(&session_snapshot, None) {
            self.with_sessions_write(|sessions| {
                sessions.remove(&session_id);
                Ok(())
            })?;
            return Err(error);
        }

        Ok(session_id)
    }

    /// Transition a session into the `ready` state once setup is complete.
    pub fn activate_session(&self, session_id: &SessionId) -> Result<(), KernelError> {
        self.validate_web3_evidence_prerequisites()?;
        self.with_session_mut(session_id, |session| {
            session.activate()?;
            Ok(())
        })
    }

    /// Persist transport/session authentication context for a session.
    pub fn set_session_auth_context(
        &self,
        session_id: &SessionId,
        auth_context: SessionAuthContext,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session
                .set_auth_context_persisted(auth_context, |session_snapshot, supersedes| {
                    self.persist_session_anchor_snapshot(session_snapshot, supersedes)
                })
                .map_err(map_session_persist_error)
        })
    }

    /// Persist peer capabilities negotiated at the edge for a session.
    pub fn set_session_peer_capabilities(
        &self,
        session_id: &SessionId,
        peer_capabilities: PeerCapabilities,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session.set_peer_capabilities(peer_capabilities);
            Ok(())
        })
    }

    /// Replace the session's current root snapshot.
    pub fn replace_session_roots(
        &self,
        session_id: &SessionId,
        roots: Vec<RootDefinition>,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session.replace_roots(roots);
            Ok(())
        })
    }

    /// Return the runtime's normalized root view for a session.
    pub fn normalized_session_roots(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<NormalizedRoot>, KernelError> {
        self.with_session(session_id, |session| Ok(session.normalized_roots()))
    }

    /// Return only the enforceable filesystem root paths for a session.
    pub fn enforceable_filesystem_root_paths(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<String>, KernelError> {
        self.with_session(session_id, |session| {
            Ok(session
                .enforceable_filesystem_roots()
                .into_iter()
                .filter_map(|root| root.normalized_filesystem_path().map(str::to_string))
                .collect())
        })
    }

    pub(crate) fn session_enforceable_filesystem_root_paths_owned(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<String>, KernelError> {
        self.with_session(session_id, |session| {
            Ok(session
                .enforceable_filesystem_roots()
                .into_iter()
                .filter_map(|root| root.normalized_filesystem_path().map(str::to_string))
                .collect())
        })
    }

    pub(crate) fn resource_path_within_root(candidate: &str, root: &str) -> bool {
        if candidate == root {
            return true;
        }

        if root == "/" {
            return candidate.starts_with('/');
        }

        candidate
            .strip_prefix(root)
            .map(|suffix| suffix.starts_with('/'))
            .unwrap_or(false)
    }

    pub(crate) fn resource_path_matches_session_roots(
        path: &str,
        session_roots: &[String],
    ) -> bool {
        if session_roots.is_empty() {
            return false;
        }

        session_roots
            .iter()
            .any(|root| Self::resource_path_within_root(path, root))
    }

    pub(crate) fn enforce_resource_roots(
        &self,
        context: &OperationContext,
        operation: &ReadResourceOperation,
    ) -> Result<(), KernelError> {
        match operation.classify_uri_for_runtime() {
            ResourceUriClassification::NonFileSystem { .. } => Ok(()),
            ResourceUriClassification::EnforceableFileSystem {
                normalized_path, ..
            } => {
                let session_roots =
                    self.session_enforceable_filesystem_root_paths_owned(&context.session_id)?;

                if Self::resource_path_matches_session_roots(&normalized_path, &session_roots) {
                    Ok(())
                } else {
                    let reason = if session_roots.is_empty() {
                        "no enforceable filesystem roots are available for this session".to_string()
                    } else {
                        format!(
                            "filesystem-backed resource path {normalized_path} is outside the negotiated roots"
                        )
                    };

                    Err(KernelError::ResourceRootDenied {
                        uri: operation.uri.clone(),
                        reason,
                    })
                }
            }
            ResourceUriClassification::UnenforceableFileSystem { reason, .. } => {
                Err(KernelError::ResourceRootDenied {
                    uri: operation.uri.clone(),
                    reason: format!(
                        "filesystem-backed resource URI could not be enforced: {reason}"
                    ),
                })
            }
        }
    }

    pub(crate) fn build_resource_read_deny_receipt(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        entry: &SessionAnchorSnapshot,
        context: &OperationContext,
        operation: &ReadResourceOperation,
        reason: &str,
    ) -> Result<ChioReceipt, KernelError> {
        let request_id = context.request_id.as_str();
        let tenant = extract_tenant_id_from_auth_context(&entry.auth_context)
            .filter(|tenant| entry.auth_context.is_authenticated() && !tenant.trim().is_empty())
            .ok_or_else(|| {
                KernelError::GuardDenied(
                    "resource refusal requires an authenticated session tenant".into(),
                )
            })?;
        let corroborate = || {
            self.with_session(&context.session_id, |session| {
                session.validate_context(context)?;
                let lineage = session
                    .request_lineage(&context.request_id)
                    .ok_or_else(|| {
                        KernelError::GuardDenied("resource refusal has no request lineage".into())
                    })?;
                let current = session.session_anchor_snapshot();
                if entry.session_id != context.session_id
                    || entry.agent_id != context.agent_id
                    || current.session_anchor != entry.session_anchor
                    || !current.auth_context.is_authenticated()
                    || extract_tenant_id_from_auth_context(&current.auth_context).as_ref()
                        != Some(&tenant)
                    || lineage.operation_kind != OperationKind::ReadResource
                    || lineage.request_id != context.request_id
                    || lineage.parent_request_id != context.parent_request_id
                    || lineage.session_anchor_id != entry.session_anchor.id()
                    || lineage.auth_epoch != entry.session_anchor.auth_epoch()
                    || lineage.terminal_state.is_some()
                    || self
                        .receipt_tenant_id_for_request(Some(request_id))
                        .as_ref()
                        != Some(&tenant)
                    || self.receipt_session_anchor_for_request(Some(request_id))
                        != Some(entry.session_anchor.reference())
                {
                    return Err(KernelError::GuardDenied(
                        "resource refusal does not match the original session binding".into(),
                    ));
                }
                Ok(())
            })
        };
        corroborate()?;
        let receipt_content = receipt_content_for_output(None, None)?;
        let action = ToolCallAction::from_parameters(serde_json::json!({
            "uri": &operation.uri,
        }))
        .map_err(|error| {
            KernelError::ReceiptSigningFailed(format!(
                "failed to hash resource read parameters: {error}"
            ))
        })?;

        let params = ReceiptParams {
            request_id: Some(request_id),
            capability_id: &operation.capability.id,
            subject: Some(verified.subject()),
            tool_name: "resources/read",
            server_id: "session",
            decision: Decision::Deny {
                reason: reason.to_string(),
                guard: "session_roots".to_string(),
            },
            action,
            content_hash: receipt_content.content_hash,
            canonical_content: receipt_content.canonical_content,
            metadata: self.prepare_refusal_receipt_metadata(
                snapshot,
                ReceiptTenant::Authenticated(&tenant),
                request_id,
                RefusalReceiptMetadata::new(
                    merge_metadata_objects(
                        Some(serde_json::json!({
                            "resource": {
                                "uri": &operation.uri,
                            }
                        })),
                        receipt_attribution_metadata(&operation.capability, None)?,
                    ),
                    IdentityDisposition::Reusable,
                ),
            )?,
            timestamp: self.read_authority_time()?.as_secs(),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: Some(tenant.clone()),
        };
        // Namespace occupancy and clock callbacks can race an auth refresh.
        corroborate()?;
        let receipt = self.build_and_sign_receipt(snapshot, Some(verified), params)?;

        self.record_chio_receipt(snapshot, &receipt)?;
        Ok(receipt)
    }

    /// Checks that `capability` still authorizes a subscription to `uri`:
    /// capability and lineage validity, revocation, scope and resource
    /// existence. It registers nothing and consumes no budget.
    pub fn check_resource_subscription_authority(
        &self,
        capability: &CapabilityToken,
        agent_id: &str,
        uri: &str,
    ) -> Result<(), KernelError> {
        let snapshot = self.authority_snapshot();
        self.verify_resource_subscription(&snapshot, capability, agent_id, uri)?;
        Ok(())
    }

    fn verify_resource_subscription(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        capability: &CapabilityToken,
        agent_id: &str,
        uri: &str,
    ) -> Result<VerifiedCapability, KernelError> {
        let verified = self.validate_non_tool_capability(snapshot, capability, agent_id)?;

        if !verified
            .scope()
            .resource_grants
            .iter()
            .any(|grant| resource_grant_matches_subscription(grant, uri))
        {
            return Err(KernelError::OutOfScopeResource {
                uri: uri.to_string(),
            });
        }

        if !self.resource_exists(uri)? {
            return Err(KernelError::ResourceNotRegistered(uri.to_string()));
        }
        Ok(verified)
    }

    /// Subscribe the session to update notifications for a concrete resource URI.
    pub fn subscribe_session_resource(
        &self,
        session_id: &SessionId,
        capability: &CapabilityToken,
        agent_id: &str,
        uri: &str,
    ) -> Result<(), KernelError> {
        let snapshot = self.authority_snapshot();
        let verified = self.verify_resource_subscription(&snapshot, capability, agent_id, uri)?;

        self.with_session_mut(session_id, |session| {
            let expected = verified.subject().to_hex();
            if session.agent_id() != expected {
                return Err(KernelError::SubjectMismatch {
                    expected,
                    actual: session.agent_id().to_owned(),
                });
            }
            session.subscribe_resource(uri.to_string());
            Ok(())
        })
    }

    /// Remove a session-scoped resource subscription. Missing subscriptions are ignored.
    pub fn unsubscribe_session_resource(
        &self,
        session_id: &SessionId,
        uri: &str,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session.unsubscribe_resource(uri);
            Ok(())
        })
    }

    /// Check whether a session currently holds a resource subscription.
    pub fn session_has_resource_subscription(
        &self,
        session_id: &SessionId,
        uri: &str,
    ) -> Result<bool, KernelError> {
        self.with_session(
            session_id,
            |session| Ok(session.is_resource_subscribed(uri)),
        )
    }

    /// Mark a session as draining. New tool calls are rejected after this point.
    pub fn begin_draining_session(&self, session_id: &SessionId) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session.begin_draining()?;
            Ok(())
        })
    }

    /// Close a session and clear transient session-scoped state.
    pub fn close_session(&self, session_id: &SessionId) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session
                .close_persisted(|session_snapshot, supersedes| {
                    self.persist_session_anchor_snapshot(session_snapshot, supersedes)
                })
                .map_err(map_session_persist_error)
        })
    }

    /// Inspect an existing session.
    pub fn session(&self, session_id: &SessionId) -> Option<Session> {
        self.with_sessions_read(|sessions| {
            Ok(sessions
                .get(session_id)
                .map(|session| session.value().as_ref().clone()))
        })
        .ok()
        .flatten()
    }

    pub fn session_count(&self) -> usize {
        self.with_sessions_read(|sessions| Ok(sessions.len()))
            .unwrap_or(0)
    }

    pub fn resource_provider_count(&self) -> usize {
        self.resource_providers.len()
    }

    pub fn prompt_provider_count(&self) -> usize {
        self.prompt_providers.len()
    }

    /// Validate a session-scoped operation and register it as in flight.
    pub fn begin_session_request(
        &self,
        context: &OperationContext,
        operation_kind: OperationKind,
        cancellable: bool,
    ) -> Result<(), KernelError> {
        let start = self.with_sessions_write(|sessions| {
            begin_session_request_in_sessions(sessions, context, operation_kind, cancellable)
        })?;
        if let Err(error) = self.persist_request_lineage_snapshot(&start) {
            let _ = self.with_sessions_write(|sessions| {
                if let Ok(session) = session_from_map(sessions, &start.session.session_id) {
                    session.discard_unpersisted_request_start(&start.lineage.request_id);
                }
                Ok(())
            });
            return Err(error);
        }
        Ok(())
    }

    fn begin_or_resume_tool_request(
        &self,
        context: &OperationContext,
        operation: &ToolCallOperation,
        execution_nonce: Option<&crate::execution_nonce::SignedExecutionNonce>,
    ) -> Result<ToolRequestClaim<'_>, KernelError> {
        if let Some(retained) = self.resume_pending_threshold_request(context, operation)? {
            return Ok(ToolRequestClaim::new(self, context, Some(retained)));
        }
        if let Some(nonce) = execution_nonce
            .filter(|nonce| nonce.nonce.bound_to.request_id == context.request_id.as_str())
        {
            let resumed = self.with_sessions_read(|sessions| {
                let session = session_from_map(sessions, &context.session_id)?;
                if session.inflight().get(&context.request_id).is_some() {
                    session.validate_execution_nonce_retry(
                        context,
                        OperationKind::ToolCall,
                        nonce.nonce_id(),
                    )?;
                    return Ok(true);
                }
                if session.terminal().get(&context.request_id).is_some() {
                    return Err(crate::session::SessionError::ExecutionNonceRetryMismatch {
                        request_id: context.request_id.clone(),
                    }
                    .into());
                }
                Ok(false)
            })?;
            if resumed {
                return Ok(ToolRequestClaim::existing_nonce_retry(self, context));
            }
        }
        self.begin_session_request(context, OperationKind::ToolCall, true)?;
        Ok(ToolRequestClaim::new(self, context, None))
    }

    fn finish_session_tool_request(
        &self,
        context: &OperationContext,
        operation: Option<&ToolCallOperation>,
        response: Option<&ToolCallResponse>,
        bound_intent: Option<&GovernedTransactionIntent>,
        terminal_state: OperationTerminalState,
    ) -> Result<(), KernelError> {
        if let (Some(operation), Some(response)) = (operation, response) {
            if self.retain_pending_threshold_request(context, operation, response, bound_intent)? {
                return Ok(());
            }
        }
        if let Some(nonce) = response
            .filter(|response| response.output.is_none())
            .and_then(|response| response.execution_nonce.as_deref())
        {
            return self.with_sessions_write(|sessions| {
                session_from_map(sessions, &context.session_id)?
                    .mark_execution_nonce_pending(&context.request_id, nonce.nonce_id())?;
                Ok(())
            });
        }
        self.complete_session_request_with_terminal_state(
            &context.session_id,
            &context.request_id,
            terminal_state,
        )
    }

    /// Construct and register a child request under an existing parent request.
    pub fn begin_child_request(
        &self,
        parent_context: &OperationContext,
        request_id: RequestId,
        operation_kind: OperationKind,
        progress_token: Option<ProgressToken>,
        cancellable: bool,
    ) -> Result<OperationContext, KernelError> {
        let (child_context, start) = self.with_sessions_write(|sessions| {
            begin_child_request_in_sessions(
                sessions,
                parent_context,
                request_id,
                operation_kind,
                progress_token,
                cancellable,
            )
        })?;
        if let Err(error) = self.persist_request_lineage_snapshot(&start) {
            let _ = self.with_sessions_write(|sessions| {
                if let Ok(session) = session_from_map(sessions, &start.session.session_id) {
                    session.discard_unpersisted_request_start(&start.lineage.request_id);
                }
                Ok(())
            });
            return Err(error);
        }
        Ok(child_context)
    }

    /// Complete an in-flight session request.
    pub fn complete_session_request(
        &self,
        session_id: &SessionId,
        request_id: &RequestId,
    ) -> Result<(), KernelError> {
        self.complete_session_request_with_terminal_state(
            session_id,
            request_id,
            OperationTerminalState::Completed,
        )
    }

    /// Complete an in-flight session request with an explicit terminal state.
    pub fn complete_session_request_with_terminal_state(
        &self,
        session_id: &SessionId,
        request_id: &RequestId,
        terminal_state: OperationTerminalState,
    ) -> Result<(), KernelError> {
        self.with_sessions_write(|sessions| {
            complete_session_request_with_terminal_state_in_sessions(
                sessions,
                session_id,
                request_id,
                terminal_state,
            )
        })
    }

    fn signed_session_anchor_for_snapshot(
        &self,
        snapshot: &SessionAnchorSnapshot,
    ) -> Result<chio_core::session::SessionAnchor, KernelError> {
        let body = chio_core::session::SessionAnchorBody::new(
            snapshot.session_anchor.id().to_string(),
            chio_core::session::SessionAnchorContext::new(
                snapshot.session_id.clone(),
                snapshot.agent_id.clone(),
                snapshot.auth_context.clone(),
                chio_core::session::SessionProofBinding::from_auth_context(&snapshot.auth_context),
            ),
            snapshot.session_anchor.auth_epoch(),
            snapshot.session_anchor.issued_at(),
            self.config.keypair.public_key(),
        )
        .map_err(|error| {
            KernelError::Internal(format!("failed to build session anchor body: {error}"))
        })?;

        chio_core::session::SessionAnchor::sign(body, &self.config.keypair).map_err(|error| {
            KernelError::Internal(format!("failed to sign session anchor: {error}"))
        })
    }

    fn persist_session_anchor_snapshot(
        &self,
        session: &SessionAnchorSnapshot,
        supersedes_anchor_id: Option<&str>,
    ) -> Result<(), KernelError> {
        let anchor = self.signed_session_anchor_for_snapshot(session)?;
        let anchor_json = serde_json::to_value(&anchor).map_err(|error| {
            KernelError::Internal(format!("failed to serialize session anchor: {error}"))
        })?;
        self.with_receipt_store(|store| {
            Ok(store.record_session_anchor(
                session.session_id.as_str(),
                &anchor.id,
                &anchor.auth_context_hash,
                anchor.issued_at,
                supersedes_anchor_id,
                &anchor_json,
            )?)
        })?;
        Ok(())
    }

    fn persist_request_lineage_snapshot(
        &self,
        start: &SessionRequestStart,
    ) -> Result<(), KernelError> {
        let local_lineage = &start.lineage;
        let anchor = self.signed_session_anchor_for_snapshot(&start.session)?;
        let anchor_reference = anchor.reference().map_err(|error| {
            KernelError::Internal(format!(
                "failed to derive session anchor reference: {error}"
            ))
        })?;
        let lineage_mode = if local_lineage.parent_request_id.is_some() {
            chio_core::session::RequestLineageMode::LocalChild
        } else {
            chio_core::session::RequestLineageMode::Root
        };
        let mut lineage_record = chio_core::session::RequestLineageRecord::new(
            local_lineage.request_id.clone(),
            anchor_reference,
            local_lineage.operation_kind,
            lineage_mode,
            local_lineage.started_at,
        );
        if let Some(parent_request_id) = local_lineage.parent_request_id.clone() {
            lineage_record = lineage_record.with_parent_request_id(parent_request_id);
        }
        let lineage_json = serde_json::to_value(&lineage_record).map_err(|error| {
            KernelError::Internal(format!("failed to serialize request lineage: {error}"))
        })?;
        self.with_receipt_store(|store| {
            Ok(store.record_request_lineage(
                start.session.session_id.as_str(),
                local_lineage.request_id.as_str(),
                local_lineage
                    .parent_request_id
                    .as_ref()
                    .map(|value| value.as_str()),
                Some(anchor.id.as_str()),
                local_lineage.started_at,
                None,
                &lineage_json,
            )?)
        })?;
        Ok(())
    }

    /// Mark an in-flight session request as cancelled.
    pub fn request_session_cancellation(
        &self,
        session_id: &SessionId,
        request_id: &RequestId,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session
                .request_cancellation(request_id)
                .map_err(KernelError::from)
        })
    }

    #[cfg(test)]
    pub(crate) fn request_session_cancellation_with_reason(
        &self,
        session_id: &SessionId,
        request_id: &RequestId,
        reason: &str,
    ) -> Result<(), KernelError> {
        self.with_session_mut(session_id, |session| {
            session
                .request_cancellation_with_reason(request_id, reason)
                .map_err(KernelError::from)
        })
    }

    /// Validate whether a sampling child request is allowed for this session.
    pub fn validate_sampling_request(
        &self,
        context: &OperationContext,
        operation: &CreateMessageOperation,
    ) -> Result<(), KernelError> {
        self.with_sessions_read(|sessions| {
            validate_sampling_request_in_sessions(
                sessions,
                self.config.allow_sampling,
                self.config.allow_sampling_tool_use,
                context,
                operation,
            )
        })
    }

    /// Validate whether an elicitation child request is allowed for this session.
    pub fn validate_elicitation_request(
        &self,
        context: &OperationContext,
        operation: &CreateElicitationOperation,
    ) -> Result<(), KernelError> {
        self.with_sessions_read(|sessions| {
            validate_elicitation_request_in_sessions(
                sessions,
                self.config.allow_elicitation,
                context,
                operation,
            )
        })
    }

    /// Evaluate a normalized operation against a specific session.
    pub fn evaluate_session_operation(
        &self,
        context: &OperationContext,
        operation: &SessionOperation,
    ) -> Result<SessionOperationResponse, KernelError> {
        // Select once, before acquiring a request claim or resolving its security context.
        let snapshot = matches!(
            operation,
            SessionOperation::ToolCall(_)
                | SessionOperation::ReadResource(_)
                | SessionOperation::GetPrompt(_)
                | SessionOperation::Complete(_)
        )
        .then(|| self.authority_snapshot());
        super::kernel_scopes::RECEIPT_EVALUATION_SCOPE_KEY
            .sync_scope(uuid::Uuid::new_v4().to_string(), || {
                self.evaluate_session_operation_scoped(snapshot.as_ref(), context, operation)
            })
    }

    fn evaluate_session_operation_scoped(
        &self,
        snapshot: Option<&Arc<KernelAuthoritySnapshot>>,
        context: &OperationContext,
        operation: &SessionOperation,
    ) -> Result<SessionOperationResponse, KernelError> {
        // Capture tenant and anchor together before the request is registered.
        // A later lookup can corroborate this selection but cannot replace it.
        let read_entry = if matches!(operation, SessionOperation::ReadResource(_)) {
            Some(self.with_session(&context.session_id, |session| {
                session.validate_context(context)?;
                Ok(session.session_anchor_snapshot())
            })?)
        } else {
            None
        };
        let (tool_anchor, tenant_id) = if let SessionOperation::ToolCall(tool_call) = operation {
            validate_caller_receipt_metadata(tool_call.extra_metadata.as_ref())?;
            self.with_session(&context.session_id, |session| {
                session.validate_context(context)?;
                let entry = session.session_anchor_snapshot();
                let tenant = extract_tenant_id_from_auth_context(&entry.auth_context);
                Ok((Some(entry.session_anchor), tenant))
            })?
        } else if let Some(entry) = &read_entry {
            (
                None,
                extract_tenant_id_from_auth_context(&entry.auth_context),
            )
        } else {
            (
                None,
                self.resolve_tenant_id_for_session(Some(&context.session_id)),
            )
        };
        let _tenant_request_scope = self
            .scope_receipt_tenant_id_for_request(context.request_id.as_str(), tenant_id.clone());
        let _tenant_scope = scope_receipt_tenant_id(tenant_id.clone());
        let _session_anchor_scope = self.scope_receipt_session_anchor_for_request(
            context.request_id.as_str(),
            Some(&context.session_id),
        );

        self.validate_web3_evidence_prerequisites()?;
        let operation_kind = operation.kind();
        if let SessionOperation::ToolCall(tool_call) = operation {
            let selection = snapshot.ok_or_else(|| {
                KernelError::Internal("missing session tool authority selection".into())
            })?;
            let anchor = tool_anchor
                .as_ref()
                .ok_or_else(|| KernelError::Internal("missing session tool anchor".into()))?;
            if let Some(response) = self.reject_conflicting_session_authorization(
                selection,
                reports::ConflictEntry::Session {
                    anchor,
                    tenant: tenant_id.as_deref(),
                },
                context,
                tool_call,
            )? {
                return Ok(SessionOperationResponse::ToolCall(response));
            }
        }
        let should_track_inflight = matches!(
            operation,
            SessionOperation::ToolCall(_)
                | SessionOperation::ReadResource(_)
                | SessionOperation::GetPrompt(_)
                | SessionOperation::Complete(_)
        );
        let parsed_dpop_proof = match operation {
            SessionOperation::ToolCall(call) => parse_tool_call_operation_dpop(call)?,
            _ => None,
        };
        let parsed_tool_call_execution_nonce = match operation {
            SessionOperation::ToolCall(tool_call) => {
                parse_tool_call_operation_execution_nonce(tool_call)?
            }
            _ => None,
        };

        let mut retained_threshold = None;
        let mut request_claim = None;
        let mut bound_threshold_intent = None;
        if should_track_inflight {
            if let SessionOperation::ToolCall(tool_call) = operation {
                let claim = self.begin_fresh_session_tool_request(
                    context,
                    tool_call,
                    parsed_tool_call_execution_nonce.as_ref(),
                )?;
                retained_threshold = claim.retained();
                request_claim = Some(claim);
            } else {
                self.begin_session_request(context, operation_kind, true)?;
            }
        } else {
            self.with_session_mut(&context.session_id, |session| {
                session.validate_context(context)?;
                session.ensure_operation_allowed(operation_kind)?;
                Ok(())
            })?;
        }

        // Resolve inside the evaluation result so a missing selection still
        // runs the normal in-flight request cleanup below.
        let non_tool_snapshot = || {
            snapshot.map(Arc::as_ref).ok_or_else(|| {
                KernelError::Internal("missing non-tool session authority selection".into())
            })
        };
        let evaluation = match operation {
            SessionOperation::ToolCall(tool_call) => {
                let mut request = ToolCallRequest {
                    request_id: context.request_id.to_string(),
                    capability: tool_call.capability.clone(),
                    tool_name: tool_call.tool_name.clone(),
                    server_id: tool_call.server_id.clone(),
                    agent_id: context.agent_id.clone(),
                    arguments: tool_call.arguments.clone(),
                    dpop_proof: parsed_dpop_proof,
                    execution_nonce: parsed_tool_call_execution_nonce,
                    governed_intent: tool_call.governed_intent.clone(),
                    approval_token: tool_call.approval_token.clone(),
                    approval_tokens: tool_call.approval_tokens.clone(),
                    threshold_approval_proposal: tool_call.threshold_approval_proposal.clone(),
                    supplemental_authorization: tool_call.supplemental_authorization.clone(),
                    model_metadata: tool_call.model_metadata.clone(),
                    federated_origin_kernel_id: None,
                    declassification_grant: None,
                };
                self.session_tool_request_tenant(context)
                    .and_then(|tenant| {
                        let authority = EvaluationAuthority {
                            snapshot: snapshot.ok_or_else(|| {
                                KernelError::Internal(
                                    "missing session tool authority selection".into(),
                                )
                            })?,
                            tenant: ReceiptTenant::Authenticated(&tenant),
                        };
                        let _checked_tenant = authority.check_tenant(tenant_id)?;
                        self.prepare_session_threshold_intent(
                            context,
                            &mut request,
                            retained_threshold,
                        )?;
                        bound_threshold_intent = request.governed_intent.clone();
                        let session_roots = self
                            .session_enforceable_filesystem_root_paths_owned(&context.session_id)?;
                        let security_context =
                            self.resolve_security_invocation_context(context, tool_call)?;

                        let claim = request_claim.as_ref().ok_or_else(|| {
                            KernelError::Internal("session tool request claim is missing".into())
                        })?;
                        let attempt = claim.guard_invocation_attempt()?;
                        // A refresh during claim or context preparation invalidates even
                        // a same-tenant request. Never rebind it to the new epoch.
                        self.with_session(&context.session_id, |session| {
                            if tool_anchor.as_ref() != Some(&session.session_anchor()) {
                                return Err(KernelError::GuardDenied(
                                    "session tool authority changed during preparation".into(),
                                ));
                            }
                            Ok(())
                        })?;
                        self.evaluate_tool_call_sync_with_session_guard_attempt(
                            authority,
                            &request,
                            Some(session_roots.as_slice()),
                            tool_call.extra_metadata.clone(),
                            Some(&context.session_id),
                            security_context.as_ref(),
                            Some(attempt),
                        )
                        .map(SessionOperationResponse::ToolCall)
                    })
            }
            SessionOperation::CreateMessage(_) => Err(KernelError::Internal(
                "sampling/createMessage must be evaluated by an MCP edge with a client transport"
                    .to_string(),
            )),
            SessionOperation::CreateElicitation(_) => Err(KernelError::Internal(
                "elicitation/create must be evaluated by an MCP edge with a client transport"
                    .to_string(),
            )),
            SessionOperation::ListRoots => {
                let roots = self
                    .session(&context.session_id)
                    .ok_or_else(|| KernelError::UnknownSession(context.session_id.clone()))?
                    .roots();
                Ok(SessionOperationResponse::RootList { roots })
            }
            SessionOperation::ListResources => {
                let resources = self
                    .list_resources_for_session(&context.session_id)?
                    .into_iter()
                    .collect();
                Ok(SessionOperationResponse::ResourceList { resources })
            }
            SessionOperation::ReadResource(resource_read) => {
                non_tool_snapshot().and_then(|snapshot| {
                    let entry = read_entry.as_ref().ok_or_else(|| {
                        KernelError::Internal("missing resource session selection".into())
                    })?;
                    self.evaluate_resource_read(snapshot, entry, context, resource_read)
                })
            }
            SessionOperation::ListResourceTemplates => {
                let templates = self.list_resource_templates_for_session(&context.session_id)?;
                Ok(SessionOperationResponse::ResourceTemplateList { templates })
            }
            SessionOperation::ListPrompts => {
                let prompts = self.list_prompts_for_session(&context.session_id)?;
                Ok(SessionOperationResponse::PromptList { prompts })
            }
            SessionOperation::GetPrompt(prompt_get) => non_tool_snapshot()
                .and_then(|snapshot| self.evaluate_prompt_get(snapshot, context, prompt_get))
                .map(|prompt| SessionOperationResponse::PromptGet { prompt }),
            SessionOperation::Complete(complete) => non_tool_snapshot()
                .and_then(|snapshot| self.evaluate_completion(snapshot, context, complete))
                .map(|completion| SessionOperationResponse::Completion { completion }),
            SessionOperation::ListCapabilities => {
                let capabilities = self
                    .session(&context.session_id)
                    .ok_or_else(|| KernelError::UnknownSession(context.session_id.clone()))?
                    .capabilities()
                    .to_vec();

                Ok(SessionOperationResponse::CapabilityList { capabilities })
            }
            SessionOperation::Heartbeat => Ok(SessionOperationResponse::Heartbeat),
        };

        if should_track_inflight {
            // The sync bridge refused before polling the evaluation, so the
            // claimed threshold wait is untouched. Dropping the armed claim
            // restores its original binding for a retry on a supported runtime.
            if request_claim
                .as_ref()
                .is_some_and(|claim| claim.retained().is_some())
                && matches!(&evaluation, Err(error) if is_unpolled_sync_bridge_refusal(error))
            {
                return evaluation;
            }
            let terminal_state = match &evaluation {
                Ok(SessionOperationResponse::ToolCall(response)) => response.terminal_state.clone(),
                _ => OperationTerminalState::Completed,
            };
            let response = match &evaluation {
                Ok(SessionOperationResponse::ToolCall(response)) => Some(response),
                _ => None,
            };
            let tool_call = match operation {
                SessionOperation::ToolCall(tool_call) => Some(tool_call.as_ref()),
                _ => None,
            };
            self.finish_session_tool_request(
                context,
                tool_call,
                response,
                bound_threshold_intent.as_ref(),
                terminal_state,
            )?;
            if let Some(claim) = request_claim.as_mut() {
                claim.disarm();
            }
        }

        evaluation
    }

    pub(crate) fn list_resources_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<ResourceDefinition>, KernelError> {
        let session = self
            .session(session_id)
            .ok_or_else(|| KernelError::UnknownSession(session_id.clone()))?;

        let mut resources = Vec::new();
        for provider in &self.resource_providers {
            resources.extend(provider.list_resources().into_iter().filter(|resource| {
                session.capabilities().iter().any(|capability| {
                    capability_matches_resource_request(capability, &resource.uri).unwrap_or(false)
                })
            }));
        }

        Ok(resources)
    }

    pub(crate) fn resource_exists(&self, uri: &str) -> Result<bool, KernelError> {
        for provider in &self.resource_providers {
            if provider
                .list_resources()
                .iter()
                .any(|resource| resource.uri == uri)
            {
                return Ok(true);
            }

            if provider.read_resource(uri)?.is_some() {
                return Ok(true);
            }
        }

        Ok(false)
    }

    pub(crate) fn list_resource_templates_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<ResourceTemplateDefinition>, KernelError> {
        let session = self
            .session(session_id)
            .ok_or_else(|| KernelError::UnknownSession(session_id.clone()))?;

        let mut templates = Vec::new();
        for provider in &self.resource_providers {
            templates.extend(
                provider
                    .list_resource_templates()
                    .into_iter()
                    .filter(|template| {
                        session.capabilities().iter().any(|capability| {
                            capability_matches_resource_pattern(capability, &template.uri_template)
                                .unwrap_or(false)
                        })
                    }),
            );
        }

        Ok(templates)
    }

    pub(crate) fn evaluate_resource_read(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        entry: &SessionAnchorSnapshot,
        context: &OperationContext,
        operation: &ReadResourceOperation,
    ) -> Result<SessionOperationResponse, KernelError> {
        let verified =
            self.validate_non_tool_capability(snapshot, &operation.capability, &context.agent_id)?;

        if !verified
            .scope()
            .resource_grants
            .iter()
            .any(|grant| resource_grant_matches_request(grant, &operation.uri))
        {
            return Err(KernelError::OutOfScopeResource {
                uri: operation.uri.clone(),
            });
        }

        match self.enforce_resource_roots(context, operation) {
            Ok(()) => {}
            Err(KernelError::ResourceRootDenied { reason, .. }) => {
                let receipt = self.build_resource_read_deny_receipt(
                    snapshot, &verified, entry, context, operation, &reason,
                )?;
                return Ok(SessionOperationResponse::ResourceReadDenied { receipt });
            }
            Err(error) => return Err(error),
        }

        for provider in &self.resource_providers {
            if let Some(contents) = provider.read_resource(&operation.uri)? {
                return Ok(SessionOperationResponse::ResourceRead { contents });
            }
        }

        Err(KernelError::ResourceNotRegistered(operation.uri.clone()))
    }

    pub(crate) fn list_prompts_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<PromptDefinition>, KernelError> {
        let session = self
            .session(session_id)
            .ok_or_else(|| KernelError::UnknownSession(session_id.clone()))?;

        let mut prompts = Vec::new();
        for provider in &self.prompt_providers {
            prompts.extend(provider.list_prompts().into_iter().filter(|prompt| {
                session.capabilities().iter().any(|capability| {
                    capability_matches_prompt_request(capability, &prompt.name).unwrap_or(false)
                })
            }));
        }

        Ok(prompts)
    }

    pub(crate) fn evaluate_prompt_get(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        context: &OperationContext,
        operation: &GetPromptOperation,
    ) -> Result<PromptResult, KernelError> {
        let verified =
            self.validate_non_tool_capability(snapshot, &operation.capability, &context.agent_id)?;

        if !verified
            .scope()
            .prompt_grants
            .iter()
            .any(|grant| prompt_grant_matches_request(grant, &operation.prompt_name))
        {
            return Err(KernelError::OutOfScopePrompt {
                prompt: operation.prompt_name.clone(),
            });
        }

        for provider in &self.prompt_providers {
            if let Some(prompt) =
                provider.get_prompt(&operation.prompt_name, operation.arguments.clone())?
            {
                return Ok(prompt);
            }
        }

        Err(KernelError::PromptNotRegistered(
            operation.prompt_name.clone(),
        ))
    }

    pub(crate) fn evaluate_completion(
        &self,
        snapshot: &KernelAuthoritySnapshot,
        context: &OperationContext,
        operation: &CompleteOperation,
    ) -> Result<CompletionResult, KernelError> {
        let verified =
            self.validate_non_tool_capability(snapshot, &operation.capability, &context.agent_id)?;

        match &operation.reference {
            CompletionReference::Prompt { name } => {
                if !verified
                    .scope()
                    .prompt_grants
                    .iter()
                    .any(|grant| prompt_grant_matches_request(grant, name))
                {
                    return Err(KernelError::OutOfScopePrompt {
                        prompt: name.clone(),
                    });
                }

                for provider in &self.prompt_providers {
                    if let Some(completion) = provider.complete_prompt_argument(
                        name,
                        &operation.argument.name,
                        &operation.argument.value,
                        &operation.context_arguments,
                    )? {
                        return Ok(completion);
                    }
                }

                Err(KernelError::PromptNotRegistered(name.clone()))
            }
            CompletionReference::Resource { uri } => {
                if !verified
                    .scope()
                    .resource_grants
                    .iter()
                    .any(|grant| resource_grant_matches_request(grant, uri))
                {
                    return Err(KernelError::OutOfScopeResource { uri: uri.clone() });
                }

                for provider in &self.resource_providers {
                    if let Some(completion) = provider.complete_resource_argument(
                        uri,
                        &operation.argument.name,
                        &operation.argument.value,
                        &operation.context_arguments,
                    )? {
                        return Ok(completion);
                    }
                }

                Err(KernelError::ResourceNotRegistered(uri.clone()))
            }
        }
    }
}
