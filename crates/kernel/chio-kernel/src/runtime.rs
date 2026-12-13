use chio_core::capability::{
    governance::{
        verify_approvals, ApprovalSetBody, GovernedApprovalToken, GovernedTransactionIntent,
        GovernedTransactionIntentBody, ThresholdApprovalProposal,
    },
    scope::ModelMetadata,
    threshold_approval::{ThresholdApprovalRefusal, MAX_THRESHOLD_APPROVAL_TOKENS},
    token::CapabilityToken,
};
use chio_core::crypto::{KeyId, RoleKeyResolver};
use chio_core::receipt::body::ChioReceipt;
use chio_core::session::{
    CreateElicitationOperation, CreateElicitationResult, CreateMessageOperation,
    CreateMessageResult, OperationContext, OperationTerminalState, RequestId, RootDefinition,
};
use chio_core_types::SignedDeclassificationGrant;

use crate::dpop;
use crate::execution_nonce::SignedExecutionNonce;
use crate::{AgentId, KernelError, ServerId};

mod blocking_connection;
mod blocking_task;
pub(crate) use blocking_connection::{
    blocking_dispatch_deadline_exceeded, with_blocking_tool_dispatch,
};
pub(crate) use blocking_task::AbortOnDrop;
mod connection;
mod dispatch_context;
pub use blocking_connection::{BlockingToolServerAdapter, BlockingToolServerConnection};
pub use dispatch_context::ToolDispatchContext;
mod invocation_context;
pub use connection::ToolServerConnection;
pub use invocation_context::ToolInvocationContext;

/// Verdict of a guard or capability evaluation.
///
/// This is the kernel's own verdict type, distinct from `chio_core::receipt::decision::Decision`.
/// The kernel uses this internally; it maps to `chio_core::receipt::decision::Decision` when
/// building receipts.
///
/// `PendingApproval` is a marker without payload so `Verdict` stays `Copy`;
/// the approval request itself lives in the approval store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The action is allowed.
    Allow,
    /// The action is denied.
    Deny,
    /// The action is suspended pending a human decision. Look up the
    /// associated `ApprovalRequest` via the HITL API.
    PendingApproval,
}

impl From<Verdict> for chio_kernel_core::GuardStep {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Allow => Self::Allow,
            Verdict::Deny => Self::Deny,
            Verdict::PendingApproval => Self::Error,
        }
    }
}

/// A tool call request as seen by the kernel.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolCallRequest {
    /// Unique request identifier.
    pub request_id: String,
    /// The signed capability token authorizing this call.
    pub capability: CapabilityToken,
    /// The tool to invoke.
    pub tool_name: String,
    /// The server hosting the tool.
    pub server_id: ServerId,
    /// The calling agent's identifier (lowercase KeyId hex).
    pub agent_id: AgentId,
    /// Tool arguments.
    pub arguments: serde_json::Value,
    /// Optional DPoP proof. Required when the matched grant has `dpop_required == Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_proof: Option<dpop::DpopProof>,
    /// Optional execution nonce presented for a strict nonce-protected
    /// dispatch. The nonce is minted by an allow evaluation and consumed
    /// exactly once before the tool server is invoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_nonce: Option<SignedExecutionNonce>,
    /// Optional governed transaction intent bound to this invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governed_intent: Option<GovernedTransactionIntent>,
    /// Optional approval token authorizing this governed invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<GovernedApprovalToken>,
    /// Bounded threshold approval set. Requests must not also set `approval_token`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_tokens: Vec<GovernedApprovalToken>,
    /// Policy-authority-signed proposal binding a threshold approval set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_approval_proposal: Option<ThresholdApprovalProposal>,
    /// Opaque authenticated extension for a composition-installed verifier.
    /// The kernel never accepts quota authority directly from this wrapper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplemental_authorization:
        Option<chio_core::capability::supplemental_authorization::OpaqueSupplementalAuthorization>,
    /// Optional metadata describing the model executing the calling
    /// agent. Consumed by `Constraint::ModelConstraint` enforcement.
    ///
    /// Absent when callers omit it; when the matched grant carries a
    /// `ModelConstraint` with any requirement, the call is denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_metadata: Option<ModelMetadata>,
    /// Identifier of the origin kernel when this request crosses a federation
    /// boundary (agent in Org A invoking a tool in Org B). When set, the
    /// local (tool-host) kernel persists the signed receipt locally before
    /// requesting bilateral co-signing from the origin kernel. Absent for
    /// intra-org calls.
    ///
    /// The field is skipped from wire serialization when `None` so the
    /// wire format stays byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_origin_kernel_id: Option<String>,
    /// Optional one-shot declassification grant bound to this invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declassification_grant: Option<SignedDeclassificationGrant>,
}

/// Independently selected verification material for one admitted request.
/// Pins come from the original policy. A historical key may authenticate an
/// earlier record but cannot authorize a new approval or a live dispatch.
pub enum ApprovalArtifactEvidence<'a> {
    /// The enrolled Subject allowed to sign this single approval.
    Singular {
        expected_approver: &'a KeyId,
        keys: &'a dyn RoleKeyResolver,
    },
    /// The original reservation, its stored requirement and the policy's
    /// independently authorized Capability signer.
    Threshold {
        retained: &'a crate::ThresholdApprovalReplayReservationV1,
        expected_policy_authority: &'a KeyId,
        keys: &'a dyn RoleKeyResolver,
    },
}

enum SubmittedApproval<'a> {
    Singular(&'a GovernedApprovalToken),
    Threshold(&'a ThresholdApprovalProposal),
}

impl ToolCallRequest {
    /// The identity of this call across attempts: the request with its
    /// attempt-scoped credentials cleared. DPoP proofs, execution nonces,
    /// approval tokens and threshold proposals are presented per attempt;
    /// every other field, including supplemental authorization and
    /// declassification grants, defines what is being authorized.
    pub fn attempt_identity(&self) -> Self {
        // Explicit construction makes every new field an identity decision.
        Self {
            request_id: self.request_id.clone(),
            capability: self.capability.clone(),
            tool_name: self.tool_name.clone(),
            server_id: self.server_id.clone(),
            agent_id: self.agent_id.clone(),
            arguments: self.arguments.clone(),
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: self.governed_intent.clone(),
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: self.supplemental_authorization.clone(),
            model_metadata: self.model_metadata.clone(),
            federated_origin_kernel_id: self.federated_origin_kernel_id.clone(),
            declassification_grant: self.declassification_grant.clone(),
        }
    }

    /// Fail closed on extensions absent from the host-established peer profile.
    pub fn validate_peer_capabilities(
        &self,
        peer: &chio_core::capability::features::CapabilityNegotiation,
    ) -> Result<(), chio_core::Error> {
        peer.validate_invocation_features(
            &self.capability,
            &self.approval_tokens,
            self.threshold_approval_proposal.as_ref(),
            self.governed_intent.as_ref(),
            self.supplemental_authorization.as_ref(),
        )
    }

    /// Check the shape and internal consistency of the submitted credentials.
    /// This preflight neither authenticates a signer nor produces a set identity.
    pub fn validate_authorization_extensions(&self) -> Result<(), chio_core::Error> {
        use std::collections::BTreeSet;

        match self.submitted_approval()? {
            None => Ok(()),
            Some(SubmittedApproval::Singular(token)) => {
                chio_core::canonical_json_bytes(&token.body())?;
                Ok(())
            }
            Some(SubmittedApproval::Threshold(proposal)) => {
                let body = proposal.body();
                body.validate()?;
                let hash = proposal.proposal_hash()?;
                let mut ids = BTreeSet::new();
                let mut approvers = BTreeSet::new();
                for token in &self.approval_tokens {
                    chio_core::canonical_json_bytes(&token.body())?;
                    if token.threshold_proposal_hash.as_deref() != Some(hash.as_str())
                        || token.request_id != body.request_id
                        || token.subject != body.subject
                        || token.governed_intent_hash != body.governed_intent_hash
                    {
                        return Err(chio_core::Error::ThresholdApprovalRefused(
                            ThresholdApprovalRefusal::ProposalMismatch,
                        ));
                    }
                    if token.id.is_empty()
                        || token.id.trim() != token.id
                        || token.id.chars().any(char::is_control)
                    {
                        return Err(chio_core::Error::ThresholdApprovalRefused(
                            ThresholdApprovalRefusal::InvalidTokenId,
                        ));
                    }
                    if !ids.insert(&token.id) {
                        return Err(chio_core::Error::ThresholdApprovalRefused(
                            ThresholdApprovalRefusal::DuplicateTokenId,
                        ));
                    }
                    if !approvers.insert(token.approver) {
                        return Err(chio_core::Error::ThresholdApprovalRefused(
                            ThresholdApprovalRefusal::DuplicateApprover,
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    fn submitted_approval(&self) -> Result<Option<SubmittedApproval<'_>>, chio_core::Error> {
        if let Some(token) = &self.approval_token {
            if !self.approval_tokens.is_empty()
                || self.threshold_approval_proposal.is_some()
                || token.threshold_proposal_hash.is_some()
            {
                return Err(chio_core::Error::CanonicalJson(
                    "request supplies both singular and threshold approval tokens".to_string(),
                ));
            }
            return Ok(Some(SubmittedApproval::Singular(token)));
        }
        if self.approval_tokens.is_empty() {
            return if self.threshold_approval_proposal.is_none() {
                Ok(None)
            } else {
                Err(chio_core::Error::CanonicalJson(
                    "threshold approval proposal has no approval tokens".to_string(),
                ))
            };
        }
        if self.approval_tokens.len() > MAX_THRESHOLD_APPROVAL_TOKENS {
            return Err(chio_core::Error::CanonicalJson(format!(
                "threshold approval set exceeds {MAX_THRESHOLD_APPROVAL_TOKENS} tokens"
            )));
        }
        let proposal = self.threshold_approval_proposal.as_ref().ok_or_else(|| {
            chio_core::Error::CanonicalJson(
                "threshold approval tokens have no signed proposal".to_string(),
            )
        })?;
        Ok(Some(SubmittedApproval::Threshold(proposal)))
    }

    fn check_approval_binding(
        &self,
        request_id: &str,
        subject: &KeyId,
        intent_hash: &str,
    ) -> Result<(), chio_core::Error> {
        let mismatch =
            || chio_core::Error::CanonicalJson("approval does not bind the tool request".into());
        let intent = self.governed_intent.as_ref().ok_or_else(mismatch)?;
        if request_id != self.request_id
            || subject != &self.capability.subject
            || intent.server_id != self.server_id
            || intent.tool_name != self.tool_name
            || intent.binding_hash()? != intent_hash
        {
            return Err(mismatch());
        }
        match &intent.body {
            GovernedTransactionIntentBody::BoundToolInvocation {
                capability_id,
                parameters_hash,
            } => {
                if capability_id.is_empty()
                    || capability_id != &self.capability.id
                    || chio_core::sha256(&chio_core::canonical_json_bytes(&self.arguments)?)
                        != *parameters_hash
                {
                    return Err(mismatch());
                }
            }
            GovernedTransactionIntentBody::ActiveResponsePlan(_) => {}
            GovernedTransactionIntentBody::ToolInvocation => return Err(mismatch()),
        }
        Ok(())
    }

    /// Authenticate the approval evidence and return its body identity.
    /// This comparison makes no freshness, capability admission, or replay
    /// decision. The execution path still checks live policy and time.
    pub fn approval_artifact_digest(
        &self,
        evidence: Option<&ApprovalArtifactEvidence<'_>>,
    ) -> Result<Option<String>, chio_core::Error> {
        match (self.submitted_approval()?, evidence) {
            (None, None) => Ok(None),
            (
                Some(SubmittedApproval::Singular(token)),
                Some(ApprovalArtifactEvidence::Singular {
                    expected_approver,
                    keys,
                }),
            ) => {
                if !token.verify_signature(expected_approver, *keys)? {
                    return Err(chio_core::Error::SignatureVerificationFailed);
                }
                self.check_approval_binding(
                    &token.request_id,
                    &token.subject,
                    &token.governed_intent_hash,
                )?;
                token.artifact_digest().map(Some)
            }
            (
                Some(SubmittedApproval::Threshold(proposal)),
                Some(ApprovalArtifactEvidence::Threshold {
                    retained,
                    expected_policy_authority,
                    keys,
                }),
            ) => {
                let requirement = retained.requirement();
                requirement.validate().map_err(|_| {
                    chio_core::Error::ThresholdApprovalRefused(
                        ThresholdApprovalRefusal::RequirementInvalid,
                    )
                })?;
                // Rebuild both sets from their own signed evidence. A matching
                // digest alone cannot authenticate either physical signature.
                let verified_set =
                    |votes: &[GovernedApprovalToken], signed: &ThresholdApprovalProposal| {
                        let verified = verify_approvals(
                            votes,
                            signed,
                            requirement,
                            expected_policy_authority,
                            *keys,
                        )?;
                        ApprovalSetBody::new(&verified, signed)
                    };
                let stored = verified_set(retained.tokens(), retained.proposal())?;
                let submitted = verified_set(&self.approval_tokens, proposal)?;
                let body = proposal.body();
                self.check_approval_binding(
                    &body.request_id,
                    &body.subject,
                    &body.governed_intent_hash,
                )?;
                let capability_hash =
                    crate::threshold_approval::authorization_capability_hash(&self.capability)
                        .map_err(|error| chio_core::Error::CanonicalJson(error.to_string()))?;
                if &stored != retained.verified_set()
                    || submitted != stored
                    || body.authorizing_capability_digest != capability_hash
                {
                    return Err(chio_core::Error::ThresholdApprovalRefused(
                        ThresholdApprovalRefusal::ProposalMismatch,
                    ));
                }
                submitted.approval_set_hash().map(Some)
            }
            _ => Err(chio_core::Error::InvalidSignature(
                "approval verification evidence is missing or mismatched".into(),
            )),
        }
    }
}

/// The kernel's response to a tool call request.
///
/// The `execution_nonce` field is a sibling so the `Verdict` enum can keep
/// its `Copy` semantics. The nonce is only populated for `Verdict::Allow`
/// and only when the kernel has an `ExecutionNonceConfig` installed;
/// non-allow responses and nonce-disabled deployments continue to carry
/// `None` here.
#[derive(Debug)]
pub struct ToolCallResponse {
    /// Correlation identifier (matches the request).
    pub request_id: String,
    /// The kernel's verdict.
    pub verdict: Verdict,
    /// The tool's output payload, which may be a direct value or a stream.
    pub output: Option<ToolCallOutput>,
    /// Denial reason (populated when verdict is Deny).
    pub reason: Option<String>,
    /// Client-safe denial family for a deny. Never signed or persisted; the
    /// receipt carries the denial detail.
    pub denial_code: Option<crate::ClientDenialCode>,
    /// Explicit terminal lifecycle state for this request.
    pub terminal_state: OperationTerminalState,
    /// Signed receipt attesting to this decision.
    pub receipt: ChioReceipt,
    /// Short-lived, single-use execution nonce bound to this allow verdict.
    /// Populated only on `Verdict::Allow` when an `ExecutionNonceConfig` is
    /// installed on the kernel. Deployments without a config leave this
    /// `None` and keep working.
    ///
    /// Boxed so the deny/cancel/incomplete hot paths (which all carry
    /// `None`) don't widen the `SessionOperationResponse::ToolCall`
    /// variant and trip clippy's `large_enum_variant`.
    pub execution_nonce: Option<Box<SignedExecutionNonce>>,
}

impl ToolCallResponse {
    /// The closed denial code a client observes for a deny, whatever its
    /// terminal state. A deny without a family code observes `Denied`.
    pub fn client_denial(&self) -> Option<crate::ClientDenialCode> {
        crate::ClientDenialCode::for_verdict(self.verdict, self.denial_code)
    }

    /// The reason a client may observe: the fixed text of the denial code for
    /// a deny, and the response reason otherwise.
    pub fn client_reason(&self) -> Option<String> {
        match self.client_denial() {
            Some(code) => Some(code.text().to_owned()),
            None => self.reason.clone(),
        }
    }

    /// The terminal state a client may observe: a cancelled or incomplete
    /// deny carries the fixed text of its denial code as its reason.
    pub fn client_terminal_state(&self) -> OperationTerminalState {
        match self.client_denial() {
            Some(code) => code.terminal_state(&self.terminal_state),
            None => self.terminal_state.clone(),
        }
    }
}

/// Streamed tool output emitted before the final tool response frame.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallChunk {
    pub data: serde_json::Value,
}

/// Complete streamed output captured by the kernel.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallStream {
    pub chunks: Vec<ToolCallChunk>,
}

impl ToolCallStream {
    #[allow(
        clippy::as_conversions,
        reason = "The supported 32-bit and 64-bit targets widen collection lengths into u64 without loss."
    )]
    pub fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }
}

pub(crate) fn stream_size(size: usize) -> Result<u64, KernelError> {
    u64::try_from(size).map_err(|_| KernelError::Overloaded {
        resource: crate::OverloadResource::StreamBytes,
    })
}

/// Sum the canonical byte size of a materialized stream and deny with
/// `Overloaded { StreamBytes }` if it exceeds `max_total_bytes` (0 = unlimited).
/// Uses the same per-chunk measurement as truncate_stream_to_limits, so the
/// at-arrival count and the finalize-time count agree by construction.
pub fn enforce_stream_byte_limit(
    stream: &ToolCallStream,
    max_total_bytes: u64,
) -> Result<(), KernelError> {
    if max_total_bytes == 0 {
        return Ok(());
    }
    let mut total: u64 = 0;
    for chunk in &stream.chunks {
        let bytes = crate::canonical_json_bytes(&chunk.data)
            .map_err(|e| KernelError::Internal(format!("failed to size stream chunk: {e}")))?;
        total = checked_stream_byte_total(total, stream_size(bytes.len())?)?;
        if total > max_total_bytes {
            return Err(KernelError::Overloaded {
                resource: crate::OverloadResource::StreamBytes,
            });
        }
    }
    Ok(())
}

/// Fallible per-chunk push for KernelError-returning accumulators. Denies before
/// materializing past `max_total_bytes` (StreamBytes) OR past `max_chunks`
/// retained chunks (StreamChunks), and maps a failed allocation under strict
/// overcommit to a typed deny (Allocation) rather than an abort.
///
/// The chunk-count bound closes the tiny-chunk gap in the byte-only bound: a
/// connector using this as its advertised accumulation-time limit could otherwise
/// accept millions of tiny chunks that each stay under `max_total_bytes` while
/// `acc` retains millions of `ToolCallChunk` objects (and receipt signing later
/// allocates a hash per chunk). Both caps use `0 = unlimited`.
pub fn push_chunk_bounded(
    acc: &mut Vec<ToolCallChunk>,
    running_bytes: &mut u64,
    chunk: ToolCallChunk,
    max_total_bytes: u64,
    max_chunks: u64,
) -> Result<(), KernelError> {
    // Chunk-count bound: shed before retaining another chunk when the retained
    // count is already at the cap, so a flood of tiny chunks under the byte cap
    // still cannot grow `acc` (or the per-chunk signing preimage) without bound.
    if max_chunks > 0 && stream_size(acc.len())? >= max_chunks {
        return Err(KernelError::Overloaded {
            resource: crate::OverloadResource::StreamChunks,
        });
    }
    let chunk_bytes = stream_size(
        crate::canonical_json_bytes(&chunk.data)
            .map_err(|e| KernelError::Internal(format!("failed to size stream chunk: {e}")))?
            .len(),
    )?;
    let next = checked_stream_byte_total(*running_bytes, chunk_bytes)?;
    if max_total_bytes > 0 && next > max_total_bytes {
        return Err(KernelError::Overloaded {
            resource: crate::OverloadResource::StreamBytes,
        });
    }
    acc.try_reserve(1).map_err(|_| KernelError::Overloaded {
        resource: crate::OverloadResource::Allocation,
    })?;
    acc.push(chunk);
    *running_bytes = next;
    Ok(())
}

/// Output produced by a tool invocation.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolCallOutput {
    Value(serde_json::Value),
    Stream(ToolCallStream),
}

/// Stream-capable tool-server result.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolServerStreamResult {
    Complete(ToolCallStream),
    Incomplete {
        stream: ToolCallStream,
        reason: String,
    },
}

/// Tool-server output produced after validation and guard checks.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolServerOutput {
    Value(serde_json::Value),
    Stream(ToolServerStreamResult),
}

/// Bridge exposed to tool-server implementations while a parent request is in flight.
///
/// Wrapped servers can use this to trigger negotiated server-to-client requests such as
/// `roots/list` and `sampling/createMessage`, or to surface wrapped MCP notifications,
/// without escaping kernel mediation.
pub trait NestedFlowBridge: Send {
    fn parent_request_id(&self) -> &RequestId;

    fn poll_parent_cancellation(&mut self) -> Result<(), KernelError> {
        Ok(())
    }

    fn list_roots(&mut self) -> Result<Vec<RootDefinition>, KernelError>;

    fn create_message(
        &mut self,
        operation: CreateMessageOperation,
    ) -> Result<CreateMessageResult, KernelError>;

    fn create_elicitation(
        &mut self,
        operation: CreateElicitationOperation,
    ) -> Result<CreateElicitationResult, KernelError>;

    fn notify_elicitation_completed(&mut self, elicitation_id: &str) -> Result<(), KernelError>;

    fn notify_resource_updated(&mut self, uri: &str) -> Result<(), KernelError>;

    fn notify_resources_list_changed(&mut self) -> Result<(), KernelError>;
}

/// Raw client transport used by the kernel to service nested flows on behalf of a parent request.
///
/// The kernel owns lineage, policy, and in-flight bookkeeping. Implementors only move the nested
/// request or notification across the client transport and return the decoded response.
pub trait NestedFlowClient: Send {
    fn poll_parent_cancellation(
        &mut self,
        _parent_context: &OperationContext,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    fn list_roots(
        &mut self,
        parent_context: &OperationContext,
        child_context: &OperationContext,
    ) -> Result<Vec<RootDefinition>, KernelError>;

    fn create_message(
        &mut self,
        parent_context: &OperationContext,
        child_context: &OperationContext,
        operation: &CreateMessageOperation,
    ) -> Result<CreateMessageResult, KernelError>;

    fn create_elicitation(
        &mut self,
        parent_context: &OperationContext,
        child_context: &OperationContext,
        operation: &CreateElicitationOperation,
    ) -> Result<CreateElicitationResult, KernelError>;

    fn notify_elicitation_completed(
        &mut self,
        parent_context: &OperationContext,
        elicitation_id: &str,
    ) -> Result<(), KernelError>;

    fn notify_resource_updated(
        &mut self,
        parent_context: &OperationContext,
        uri: &str,
    ) -> Result<(), KernelError>;

    fn notify_resources_list_changed(
        &mut self,
        parent_context: &OperationContext,
    ) -> Result<(), KernelError>;
}

/// Cost reported by a tool server after invocation.
///
/// Tool servers that track monetary costs override `invoke_with_cost` and
/// return this struct. Servers that do not override return `None` via the
/// default implementation, and the kernel charges `max_cost_per_invocation`
/// as a worst-case debit.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolInvocationCost {
    /// Cost in the currency's smallest unit (e.g. cents for USD).
    pub units: u64,
    /// ISO 4217 currency code.
    pub currency: String,
    /// Optional cost breakdown for audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breakdown: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolServerEvent {
    ElicitationCompleted { elicitation_id: String },
    ResourceUpdated { uri: String },
    ResourcesListChanged,
    ToolsListChanged,
    PromptsListChanged,
}

/// Refuse an unrepresentable stream size before retaining or hashing its chunk.
pub(crate) fn checked_stream_byte_total(current: u64, additional: u64) -> Result<u64, KernelError> {
    current
        .checked_add(additional)
        .ok_or(KernelError::Overloaded {
            resource: crate::OverloadResource::StreamBytes,
        })
}

#[cfg(test)]
mod byte_accounting_tests {
    use super::*;

    #[test]
    fn stream_total_overflow_is_not_an_unlimited_or_maximum_budget() -> Result<(), KernelError> {
        assert_eq!(checked_stream_byte_total(u64::MAX - 1, 1)?, u64::MAX);
        assert!(matches!(
            checked_stream_byte_total(u64::MAX, 1),
            Err(KernelError::Overloaded {
                resource: crate::OverloadResource::StreamBytes
            })
        ));
        Ok(())
    }
}

#[cfg(test)]
#[path = "runtime/attempt_identity_tests.rs"]
mod attempt_identity_tests;
