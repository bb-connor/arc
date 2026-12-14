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
//! Durable agent process trees over Chio's existing admission coordinator.
//!
//! The core API is for trusted hosts. The optional `worker-server` feature
//! binds authenticated guests to process ids. The kernel remains responsible
//! for every tool dispatch, including recovery, budgets, guards and receipts.

#![forbid(unsafe_code)]

mod container_launch;
#[cfg(test)]
mod integrity_tests;
#[cfg(feature = "mailboxes")]
pub mod mailboxes;
mod registry;
mod routes;
mod security;
mod state_reader;
mod store;
mod types;
#[cfg(feature = "worker-server")]
pub mod worker;
mod worker_profiles;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chio_core_types::capability::attenuation::{scope_hash, validate_attenuation};
use chio_core_types::capability::attenuation::DelegationLink;
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex};
use chio_kernel::authority::Clock;
use chio_kernel::{ChioKernel, KernelAuthoritySnapshot, ToolCallRequest, ToolCallResponse, Verdict};
use serde::Serialize;
use serde_json::{json, Value};

pub use container_launch::{
    ContainerLaunchFailure, ContainerLaunchRecord, LaunchRef, SignedContainerLaunchRecord,
    WorkerProfile, WorkerProfileKind, CONTAINER_LAUNCH_RECORD_SCHEMA,
};
pub use registry::{ChildSubmission, ChildWork, ProcessRegistry, WorkerWait};
pub use routes::{ProcessLaunchReceipt, ProcessRoute};
pub use security::ProcessSecurityProfile;
pub use state_reader::ProcessStateReader;
use store::Store;
pub use types::{
    Checkpoint, ProcessError, ProcessLimits, ProcessSnapshot, ProcessState, ProcessStateLimits,
    ProcessStorage, StateBlobRef, MAX_STATE_BLOB_BYTES, STATE_BLOB_PROTOCOL,
};

/// The process ABI this crate and the hosts built on it speak. It names one
/// compatibility contract over every durable and wire surface an application
/// or a host depends on: the process journal schema and its checkpoint and
/// blob bounds, the worker protocol and its bootstrap and connection
/// descriptors, the host configuration, run plan, status, log and report
/// documents, and the relocation manifest. A host records the ABI it was
/// initialized under and refuses to serve, run or import state recorded under
/// another; an incompatible change to any covered surface is a new ABI.
pub const PROCESS_ABI: &str = "chio.process.abi.v1";

/// Dispatch attempts one logical operation may consume: the first, plus a bounded
/// number of fresh dispatches after the kernel reports an unknown outcome for a
/// tool classified by the kernel as read-only and free of stateful authority.
/// Retained-response verifiers must use this same bound when checking attempts.
pub const MAX_DISPATCH_ATTEMPTS: u32 = 3;

/// A persistent process namespace bound to one durable kernel authority.
/// Clones share a connection; separate opens serialize mutations in SQLite.
#[derive(Clone)]
pub struct ProcessRuntime {
    kernel: Arc<ChioKernel>,
    store: Arc<Mutex<Store>>,
    namespace: String,
    routes: Arc<BTreeMap<String, ProcessRoute>>,
    launch_receipts: Arc<BTreeMap<String, ProcessLaunchReceipt>>,
    worker_profiles: worker_profiles::WorkerProfiles,
    security_profile: Option<ProcessSecurityProfile>,
    supplemental_routes: Arc<BTreeMap<String, String>>,
}

impl ProcessRuntime {
    /// Share the kernel-owned time source with host lifecycle and evidence owners.
    pub fn authority_clock(&self) -> Arc<dyn chio_kernel::authority::Clock> {
        self.kernel.authority_clock()
    }

    /// Open a process journal. The containing directory must be private to the
    /// trusted host: it stores capabilities and agent checkpoints.
    /// Tool dispatch, including read-only tools, uses durable kernel admission.
    pub fn open(path: impl AsRef<Path>, kernel: Arc<ChioKernel>) -> Result<Self, ProcessError> {
        let registry = ProcessRegistry::open(path, &kernel)?;
        let namespace = registry.namespace.clone();
        Ok(Self {
            kernel,
            store: registry.store,
            namespace,
            routes: Arc::new(BTreeMap::new()),
            launch_receipts: Arc::new(BTreeMap::new()),
            worker_profiles: worker_profiles::WorkerProfiles::default(),
            security_profile: None,
            supplemental_routes: Arc::new(BTreeMap::new()),
        })
    }

    /// Install the host's persistent flow identity. Its digest is part of
    /// every operation binding, so changing or removing it cannot recover an
    /// already admitted call under another tenant or isolation generation.
    pub fn with_security_profile(
        mut self,
        profile: ProcessSecurityProfile,
    ) -> Result<Self, ProcessError> {
        profile.validate()?;
        self.security_profile = Some(profile);
        Ok(self)
    }

    /// Present the exact signed argument envelope to the kernel's independently
    /// installed supplemental verifier on this selected route. This conveys no
    /// authority by itself; malformed or unsigned envelopes still fail there.
    pub fn with_supplemental_authorization_routes(
        mut self,
        routes: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ProcessError> {
        let mut selected = BTreeMap::new();
        for (server, tool) in routes {
            validate_id(&server)?;
            validate_id(&tool)?;
            if selected.len() == 16 || selected.insert(server, tool).is_some() {
                return Err(ProcessError::Invalid(
                    "supplemental routes are duplicated or oversized",
                ));
            }
        }
        if selected.is_empty() {
            return Err(ProcessError::Invalid(
                "supplemental routes must not be empty",
            ));
        }
        self.supplemental_routes = Arc::new(selected);
        Ok(self)
    }

    /// Install the trusted host's route for each registered tool server.
    ///
    /// The host must derive these selections from its actual connections. The
    /// kernel still verifies signed route authority; this API grants none.
    /// Each routed operation freezes the selected route in its existing journal
    /// binding. Reopening with a changed or missing route cannot redirect or
    /// recover that operation. An operation journaled without a route keeps
    /// that binding and cannot gain one.
    pub fn with_routes(
        mut self,
        routes: impl IntoIterator<Item = (String, ProcessRoute)>,
    ) -> Result<Self, ProcessError> {
        let mut selected = BTreeMap::new();
        for (server_id, route) in routes {
            validate_id(&server_id)?;
            if selected.insert(server_id, route).is_some() {
                return Err(ProcessError::Configuration("duplicate host process route"));
            }
        }
        self.routes = Arc::new(selected);
        Ok(self)
    }

    pub fn registry(&self) -> ProcessRegistry {
        ProcessRegistry {
            store: self.store.clone(),
            namespace: self.namespace.clone(),
        }
    }

    /// Attach the launch receipts verified by the trusted host for its actual
    /// connections. Workers cannot select these observations. A restarted tool
    /// has a new launch receipt, while recovery returns the original call's
    /// receipt unchanged. Launch observations do not alter logical call identity.
    pub fn with_launch_receipts(
        mut self,
        receipts: impl IntoIterator<Item = (String, ProcessLaunchReceipt)>,
    ) -> Result<Self, ProcessError> {
        let mut selected = BTreeMap::new();
        for (server_id, receipt) in receipts {
            validate_id(&server_id)?;
            if selected.insert(server_id, receipt).is_some() {
                return Err(ProcessError::Configuration("duplicate host launch receipt"));
            }
        }
        self.launch_receipts = Arc::new(selected);
        Ok(self)
    }

    /// Persistent namespace used to bind logical operation and receipt identities.
    pub fn runtime_id(&self) -> &str {
        &self.namespace
    }

    /// Register a root with a fixed capability and a tree-wide call ceiling.
    /// Repeating the same registration is idempotent; rebinding is rejected.
    pub fn create_root(
        &self,
        id: &str,
        capability: &CapabilityToken,
        limits: ProcessLimits,
    ) -> Result<ProcessSnapshot, ProcessError> {
        validate_id(id)?;
        limits.validate()?;
        self.require_trusted_issuer(capability)?;
        verify_capability(
            capability,
            &self.kernel.authority_snapshot(),
            self.kernel.authority_clock().as_ref(),
        )?;
        if !capability.delegation_chain.is_empty() {
            return Err(ProcessError::Invalid(
                "a root process requires a root capability",
            ));
        }
        self.with_store(|store| store.create_root(id, capability, limits))
    }

    /// Attach a child using a capability already issued by the authority.
    /// It must extend this parent's signed delegation chain by exactly one hop,
    /// retain its issuer and budget family, and narrow scope and validity.
    pub fn spawn(
        &self,
        parent_id: &str,
        child_id: &str,
        capability: &CapabilityToken,
    ) -> Result<ProcessSnapshot, ProcessError> {
        validate_id(child_id)?;
        self.require_trusted_issuer(capability)?;
        verify_capability(
            capability,
            &self.kernel.authority_snapshot(),
            self.kernel.authority_clock().as_ref(),
        )?;
        self.with_store(|store| store.spawn(parent_id, child_id, capability, validate_child))
    }

    /// A presented capability's issuer must be one the kernel trusts; this is
    /// checked before its signature.
    fn require_trusted_issuer(&self, capability: &CapabilityToken) -> Result<(), ProcessError> {
        if !self.kernel.capability_issuer_is_trusted(&capability.issuer) {
            return Err(ProcessError::Invalid(
                "capability issuer is not trusted by the kernel",
            ));
        }
        Ok(())
    }

    pub fn process(&self, id: &str) -> Result<ProcessSnapshot, ProcessError> {
        self.with_store(|store| store.process(id))
    }

    /// Store immutable, process-owned bytes. Identical content reuses its quota slot.
    pub fn put_blob(&self, id: &str, bytes: &[u8]) -> Result<StateBlobRef, ProcessError> {
        if bytes.len() > MAX_STATE_BLOB_BYTES {
            return Err(ProcessError::Invalid("state blob is too large"));
        }
        self.with_store(|store| store.put_blob(id, bytes))
    }

    /// Read only blobs owned by this running process, verifying their content hash.
    pub fn read_blob(&self, id: &str, sha256: &str) -> Result<Vec<u8>, ProcessError> {
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProcessError::Invalid("invalid state blob digest"));
        }
        self.with_store(|store| store.read_blob(id, sha256))
    }

    /// Report immutable state capability, quotas and current process/tree usage.
    pub fn storage(&self, id: &str) -> Result<ProcessStorage, ProcessError> {
        self.with_store(|store| store.storage(id))
    }

    /// Stable request identity of a logical operation's first dispatch, scoped
    /// to the persistent runtime and process. Operation keys name logical
    /// effects (for example `publish-report`), not attempts. Changing arguments
    /// under the same key is rejected.
    pub fn request_id(
        &self,
        process_id: &str,
        operation_key: &str,
    ) -> Result<String, ProcessError> {
        validate_id(process_id)?;
        validate_id(operation_key)?;
        Ok(format!(
            "process:{}",
            digest(&(&self.namespace, process_id, operation_key))?
        ))
    }

    /// Request identity of a later dispatch attempt. The first attempt keeps
    /// the original derivation so existing journals retain their identities.
    fn request_id_for_attempt(
        &self,
        process_id: &str,
        operation_key: &str,
        attempt: u32,
    ) -> Result<String, ProcessError> {
        if attempt <= 1 {
            return self.request_id(process_id, operation_key);
        }
        validate_id(process_id)?;
        validate_id(operation_key)?;
        Ok(format!(
            "process:{}",
            digest(&(&self.namespace, process_id, operation_key, attempt))?
        ))
    }

    /// Construct a kernel request with the process's persisted capability.
    /// Hosts may attach DPoP or governed authorization before invoking it.
    pub fn tool_request(
        &self,
        process_id: &str,
        operation_key: &str,
        server_id: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ToolCallRequest, ProcessError> {
        let process = self.process(process_id)?;
        let attempt = self.with_store(|store| store.call_attempt(process_id, operation_key))?;
        let supplemental_authorization = if self
            .supplemental_routes
            .get(server_id)
            .is_some_and(|tool| tool == tool_name)
        {
            Some(serde_json::from_value(json!({
                "signed_extension": String::from_utf8(canonical_json_bytes(&arguments)?).map_err(|_| ProcessError::Invalid("supplemental authorization is not UTF-8"))?,
            }))?)
        } else {
            None
        };
        Ok(ToolCallRequest {
            request_id: self.request_id_for_attempt(process_id, operation_key, attempt)?,
            agent_id: process.capability.subject.to_hex(),
            capability: process.capability,
            server_id: server_id.to_owned(),
            tool_name: tool_name.to_owned(),
            arguments,
            dpop_proof: None,
            execution_nonce: None,
            declassification_grant: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization,
            model_metadata: None,
            federated_origin_kernel_id: None,
        })
    }

    /// Admit or recover a logical tool call through the kernel. No tool output
    /// cache bypasses the admission coordinator. A crash after dispatch uses
    /// the same kernel operation on restart; an unknown outcome stays
    /// fail-closed for every side-effecting tool. When the tool's server
    /// declares it free of side effects and the kernel excludes all matching
    /// stateful authority and request-id-bound artifacts, the runtime records a
    /// further attempt and dispatches a fresh kernel operation, at most
    /// `MAX_DISPATCH_ATTEMPTS` times in total. The earlier unknown operation
    /// keeps its receipt in the kernel journal.
    ///
    /// Cancellation stops new admissions. Calls admitted before cancellation
    /// may finish their side effect; their output is withheld from the caller.
    pub async fn invoke(
        &self,
        process_id: &str,
        operation_key: &str,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, ProcessError> {
        self.invoke_with_recovery(process_id, operation_key, request, false)
            .await
    }

    /// Dispatch a new logical operation or replay its completed outcome, but
    /// never redispatch an unknown outcome, even for a read-only tool. The
    /// stricter policy is bound durably to the operation key and cannot be
    /// changed when the caller retries it.
    pub async fn invoke_known_only(
        &self,
        process_id: &str,
        operation_key: &str,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, ProcessError> {
        self.invoke_with_recovery(process_id, operation_key, request, true)
            .await
    }

    async fn invoke_with_recovery(
        &self,
        process_id: &str,
        operation_key: &str,
        request: &ToolCallRequest,
        known_outcome_only: bool,
    ) -> Result<ToolCallResponse, ProcessError> {
        let mut attempt = self.with_store(|store| store.call_attempt(process_id, operation_key))?;
        if request.request_id != self.request_id_for_attempt(process_id, operation_key, attempt)? {
            return Err(ProcessError::Invalid(
                "request id does not match the logical operation",
            ));
        }
        // Freeze the request identity, including signed authorization
        // extensions, under the first attempt: every dispatch attempt of one
        // key authorizes the same content. Attempt-scoped credentials (DPoP
        // proofs, execution nonces, approval tokens and threshold proposals)
        // are not part of the identity, so a pending approval resumes under
        // the same key with its collected approvals. Transport-specific
        // refresh/rebinding is deliberately not implicit.
        let mut binding = request.attempt_identity();
        binding.request_id = self.request_id(process_id, operation_key)?;
        let request_hash = digest(&binding)?;
        // Existing callers retain their original binding. A stricter operation
        // uses a distinct binding so the same key cannot later opt into retries.
        let recovery_binding = if known_outcome_only {
            digest(&("chio.process.known-outcome-only.v1", &request_hash))?
        } else {
            request_hash.clone()
        };
        let route = self.routes.get(&request.server_id);
        let binding_hash = match route {
            Some(route) => digest(&("chio.process.host-route.v1", &recovery_binding, route))?,
            None => recovery_binding,
        };
        let binding_hash = match &self.security_profile {
            Some(profile) => digest(&("chio.process.security-context.v1", binding_hash, profile))?,
            None => binding_hash,
        };
        // Validate the persisted process identity and immutable request binding
        // before any kernel receipt attributes this attempt to the process.
        self.with_store(|store| store.admit(process_id, operation_key, request, &binding_hash))?;
        // Restore verified ancestor snapshots and budget-parent registrations
        // root-first. A child can run even if its parent has never invoked a
        // tool, including after the kernel's in-memory registry is recreated.
        let lineage = self.with_store(|store| store.lineage(process_id))?;
        let security_context = self
            .security_profile
            .as_ref()
            .map(|profile| {
                let root = lineage
                    .first()
                    .ok_or(ProcessError::Invalid("missing process lineage"))?;
                profile.context(
                    &self.namespace,
                    request.capability.subject.to_hex(),
                    &root.id,
                )
            })
            .transpose()?;
        let mut ancestor_refusal = None;
        for capability in lineage.iter().take(lineage.len().saturating_sub(1)) {
            if let Err(error) = self.kernel.register_delegation_parent(capability) {
                match error {
                    chio_kernel::KernelError::GuardDenied(_)
                    | chio_kernel::KernelError::CapabilityRevoked(_)
                    | chio_kernel::KernelError::DelegationChainRevoked(_)
                    | chio_kernel::KernelError::DelegationInvalid(_)
                    | chio_kernel::KernelError::SubjectMismatch { .. } => {
                        ancestor_refusal = Some(error.to_string());
                        break;
                    }
                    // Storage, unknown outcomes and infrastructure failures retain
                    // their owning error. Incomplete ancestry never reaches dispatch.
                    _ => return Err(error.into()),
                }
            }
        }
        let mut current = request.clone();
        loop {
            if current.execution_nonce.is_none() && self.kernel.execution_nonce_required() {
                current.execution_nonce = self
                    .with_store(|store| store.retained_nonce(process_id, operation_key, attempt))?;
            }
            let mut attribution = json!({
                "chio_process": {"runtime_id": self.namespace, "process_id": process_id,
                    "operation_key": operation_key, "request_sha256": request_hash,
                    "attempt": attempt}
            });
            let process_fields = attribution
                .get_mut("chio_process")
                .and_then(Value::as_object_mut)
                .ok_or(ProcessError::Invalid(
                    "process attribution must be an object",
                ))?;
            if known_outcome_only {
                process_fields.insert("recovery_policy".into(), json!("known_outcome_only"));
            }
            if let Some(profile) = self.worker_profile_for_attribution(process_id)? {
                process_fields.insert("worker_profile".into(), serde_json::to_value(profile)?);
            }
            let attribution_fields = attribution.as_object_mut().ok_or(ProcessError::Invalid(
                "process attribution must be an object",
            ))?;
            if let Some(route) = route {
                attribution_fields.insert("route".into(), serde_json::to_value(route)?);
            }
            if let Some(receipt) = self.launch_receipts.get(&request.server_id) {
                attribution_fields.insert("native_launch".into(), serde_json::to_value(receipt)?);
            }
            // Keep the kernel evaluation frame out of every enclosing worker
            // future. Durable nonce verification adds a deep synchronous path;
            // embedding its state inline can exhaust ordinary executor stacks.
            let result = if let Some(reason) = &ancestor_refusal {
                self.kernel.sign_planned_deny_response(
                    &current,
                    chio_kernel::ClientDenialCode::Denied,
                    reason,
                    Some(attribution),
                )
            } else if let Some(context) = &security_context {
                let context = self.kernel.refresh_native_security_context(context)?;
                Box::pin(
                    self.kernel
                        .evaluate_tool_call_with_metadata_and_security_context(
                            &current,
                            Some(attribution),
                            &context,
                        ),
                )
                .await
            } else {
                Box::pin(
                    self.kernel
                        .evaluate_tool_call_with_metadata(&current, Some(attribution)),
                )
                .await
            };
            // Even an error can follow a committed side effect. Keep the operation
            // identity and call reservation forever; recovery belongs to the kernel.
            self.with_store(|store| store.require_running(process_id))?;
            let mut response = result?;
            if self.kernel.execution_nonce_required()
                && current.execution_nonce.is_none()
                && response.verdict == Verdict::Allow
                && response.output.is_none()
            {
                let nonce = response
                    .execution_nonce
                    .take()
                    .ok_or(ProcessError::Invalid(
                        "strict nonce preflight returned no execution nonce",
                    ))?;
                // Save the original issuance before dispatch. A restart can only
                // re-present this nonce to the original admission authority.
                self.with_store(|store| {
                    store.retain_nonce(process_id, operation_key, attempt, &binding_hash, &nonce)
                })?;
                current.execution_nonce = Some(*nonce);
                continue;
            }
            // Returning historical nonce material never grants a new dispatch.
            // In particular an unknown outcome still returns its signed refusal.
            if response.execution_nonce.is_none() {
                response.execution_nonce = current.execution_nonce.clone().map(Box::new);
            }
            if attempt >= MAX_DISPATCH_ATTEMPTS
                || known_outcome_only
                || !outcome_unknown(&response)
                || !self.kernel.can_redispatch_unknown_read(&current)
            {
                return Ok(response);
            }
            attempt = self.with_store(|store| {
                store.advance_attempt(
                    process_id,
                    operation_key,
                    &binding_hash,
                    attempt,
                    MAX_DISPATCH_ATTEMPTS,
                )
            })?;
            current.request_id = self.request_id_for_attempt(process_id, operation_key, attempt)?;
        }
    }

    /// Compare-and-swap checkpoint. Returns the new revision. Competing
    /// workers cannot silently overwrite one another's progress.
    pub fn checkpoint(
        &self,
        process_id: &str,
        expected_revision: u64,
        value: Value,
    ) -> Result<Checkpoint, ProcessError> {
        let bytes = canonical_json_bytes(&value)?;
        if bytes.len() > 1_048_576 {
            return Err(ProcessError::Invalid("checkpoint exceeds one MiB"));
        }
        self.with_store(|store| store.checkpoint(process_id, expected_revision, value))
    }

    /// Permanently stop admissions and checkpoints for this process and every
    /// descendant. It does not undo tool effects already admitted.
    pub fn cancel(&self, process_id: &str) -> Result<usize, ProcessError> {
        self.with_store(|store| store.cancel(process_id))
    }

    fn with_store<T>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, ProcessError>,
    ) -> Result<T, ProcessError> {
        let mut store = self.store.lock().map_err(|_| ProcessError::StorePoisoned)?;
        f(&mut store)
    }
}

/// The kernel retains this operation as dispatched without a recorded outcome,
/// so the denial describes uncertainty rather than a policy decision.
fn outcome_unknown(response: &ToolCallResponse) -> bool {
    if response.verdict != Verdict::Deny {
        return false;
    }
    let Some(metadata) = response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("admission_operation"))
    else {
        return false;
    };
    // Old thin or unrecognized markers remain signed evidence, but cannot
    // authorize fresh dispatch. Never rewrite their bytes into the new schema.
    let Ok(projection) = serde_json::from_value::<
        chio_kernel::admission_operation::AdmissionReceiptMetadataV1,
    >(metadata.clone()) else {
        return false;
    };
    projection.projected_state
        == chio_kernel::admission_operation::AdmissionOperationState::OutcomeUnknownAfterDispatch
        && projection.request_id.as_str() == response.request_id
        && projection.retained_dispatch_commit.is_some()
        && projection.tool_outcome_id.is_none()
        && projection.tool_outcome_version.is_none()
}

fn digest(value: &impl Serialize) -> Result<String, ProcessError> {
    Ok(sha256_hex(&canonical_json_bytes(value)?))
}

fn validate_id(id: &str) -> Result<(), ProcessError> {
    if id.is_empty() || id.len() > 256 || id.trim() != id || id.chars().any(char::is_control) {
        return Err(ProcessError::Invalid(
            "identifiers must be 1..256 bytes without edge whitespace or control characters",
        ));
    }
    Ok(())
}

/// Verify the issuer signature under a current kernel Capability key, every
/// delegation hop and the validity window through the kernel's role-aware path.
fn verify_capability(
    capability: &CapabilityToken,
    authorities: &KernelAuthoritySnapshot,
    clock: &dyn Clock,
) -> Result<(), ProcessError> {
    capability.validate_schema()?;
    if authorities
        .current_capability_issuer(&capability.issuer)
        .is_none()
    {
        return Err(ProcessError::Invalid(
            "capability issuer is not a current kernel Capability key",
        ));
    }
    chio_kernel_core::verify_capability(capability, authorities, clock)
        .map_err(|_| ProcessError::Invalid("invalid capability signature"))?;
    Ok(())
}

/// Verify the shape and every signed delegation hop of a host-issued child
/// under the key each hop's delegator id names. The issuer signature is
/// verified by the kernel when the child is presented.
fn verify_capability_links(capability: &CapabilityToken) -> Result<(), ProcessError> {
    capability.validate_schema()?;
    capability.validate_ordinary_delegation()?;
    Ok(())
}

/// Verify the final hop under the trusted parent Subject.
fn verify_parent_link(
    parent: &CapabilityToken,
    child: &CapabilityToken,
    link: &DelegationLink,
) -> Result<bool, ProcessError> {
    let delegator = child
        .keys
        .as_ref()
        .and_then(|keys| keys.get(&parent.subject))
        .ok_or(ProcessError::Invalid("missing parent Subject key"))?;
    Ok(link.verify_signature(delegator)?)
}

fn validate_child(parent: &CapabilityToken, child: &CapabilityToken) -> Result<(), ProcessError> {
    validate_attenuation(&parent.scope, &child.scope)?;
    if child.issuer != parent.issuer
        || child.issued_at < parent.issued_at
        || child.expires_at > parent.expires_at
        || child.issued_at >= child.expires_at
        || digest(&child.aggregate_invocation_budget)?
            != digest(&parent.aggregate_invocation_budget)?
        || child.budget_share_bps.unwrap_or(10_000) > parent.budget_share_bps.unwrap_or(10_000)
        || child.delegation_chain.len() != parent.delegation_chain.len() + 1
    {
        return Err(ProcessError::Invalid(
            "child capability widens or changes its parent authority",
        ));
    }
    let (link, prefix) = child
        .delegation_chain
        .split_last()
        .ok_or(ProcessError::Invalid("missing delegation hop"))?;
    if digest(&prefix)? != digest(&parent.delegation_chain)?
        || link.capability_id != parent.id
        || link.delegator != parent.subject
        || link.delegatee != child.subject
        || link.scope_hash != scope_hash(&parent.scope)?
        || !verify_parent_link(parent, child, link)?
    {
        return Err(ProcessError::Invalid(
            "child is not a signed direct delegation of this parent",
        ));
    }
    Ok(())
}
