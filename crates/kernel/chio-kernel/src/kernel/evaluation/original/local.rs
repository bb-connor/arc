//! Explicit boot-time enrollment for a single trusted in-process caller.
//! Only the capability is signed. The host supplies fresh arguments and an
//! ID in its private sequence. Transport callers need separate authentication.

use std::sync::{Arc, Weak};

use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::scope::ChioScope;
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleKeyResolver};

use super::{plain_evaluation_scope, ChioKernel, KernelError, ToolCallRequest};
use crate::admission_operation::{AdmissionIdentifier, DurableAdmissionMode};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::{EvaluationAuthority, EvaluationDisposition};
use crate::kernel::{
    current_receipt_evaluation_scope_key, current_scoped_receipt_federation_admission,
    current_scoped_receipt_tenant_id,
};
use crate::{ToolCallResponse, ToolServerConnection};

mod request_ids;
use request_ids::RequestIds;

#[cfg(test)]
mod tests;

pub(in crate::kernel) struct LocalToolCalls {
    snapshot: Arc<KernelAuthoritySnapshot>,
    subject: KeyId,
    signed_token: Vec<u8>,
    server_id: String,
    tool_name: String,
    connection: Weak<dyn ToolServerConnection>,
    requests: RequestIds,
}

fn invalid_call() -> KernelError {
    KernelError::InvalidConstraint("expected a fresh call under the local boot enrollment".into())
}

fn direct(token: &CapabilityToken) -> bool {
    // Some empty attenuation fields are omitted from canonical encoding.
    token.delegation_chain.is_empty()
        && token.caveats.is_empty()
        && token.scope_attenuations.is_none()
        && token.attenuation_proof.is_none()
        && token.aggregate_invocation_budget.is_none()
        && token.budget_share_bps.is_none()
        && token.keys.is_none()
}

fn signed_bytes(token: &CapabilityToken) -> Result<Vec<u8>, KernelError> {
    chio_core::canonical_json_bytes(token).map_err(|_| invalid_call())
}

impl LocalToolCalls {
    fn check_request(&self, request: &ToolCallRequest) -> Result<(), KernelError> {
        // Every new extension must make an explicit eligibility decision.
        let ToolCallRequest {
            request_id: _,
            capability,
            tool_name,
            server_id,
            agent_id,
            arguments: _,
            dpop_proof: None,
            execution_nonce: None,
            governed_intent: None,
            approval_token: None,
            approval_tokens,
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            model_metadata: None,
            federated_origin_kernel_id: None,
            declassification_grant: None,
        } = request
        else {
            return Err(invalid_call());
        };
        if !approval_tokens.is_empty()
            || server_id != &self.server_id
            || tool_name != &self.tool_name
            || agent_id != &self.subject.to_hex()
            || capability.subject != self.subject
            || !direct(capability)
            || signed_bytes(capability)? != self.signed_token
        {
            return Err(invalid_call());
        }
        Ok(())
    }
}

impl ChioKernel {
    fn require_local_tool_profile(&self) -> Result<(), KernelError> {
        // A receipt writer may be installed independently. A durable
        // admission store or an authority requiring one must use its own
        // original enrollment and replay domain.
        if !self.config.allow_ephemeral_receipt_log
            || self.durable_admission_mode() == DurableAdmissionMode::All
            || self.has_durable_admission_store()
            || self.admission_operation_store.is_some()
            || self.execution_nonce_config.is_some()
            || self.execution_nonce_store.is_some()
            || self.dpop_authority.is_some()
            || self.capability_issuance_admission_authority.is_some()
            || self.security_invocation_context_authority.is_some()
            || self.supplemental_admission_participant.is_some()
            || self.supplemental_quota_verifier.is_some()
            || self.governed_approval_authority.is_some()
            || self.governed_approval_tenant.is_some()
            || !self.governed_approvers.is_empty()
            || self.threshold_approval_requirement_resolver.is_some()
            || self.threshold_approval_policy_configured
            || self.threshold_governed_approvals_enabled
            || self.swarm_admission_required
            || self.federation_cosigner.is_some()
            || !self.federation_peers.load().is_empty()
            || !self.sessions.is_empty()
            || current_receipt_evaluation_scope_key().is_some()
            || current_scoped_receipt_tenant_id().is_some()
            || current_scoped_receipt_federation_admission().is_some()
        {
            return Err(invalid_call());
        }
        Ok(())
    }

    /// Enroll one trusted local subject before sharing this kernel. The host
    /// independently installs its scope root and registers the concrete server
    /// first. Only one literal, unconstrained and unbudgeted Invoke is eligible.
    ///
    /// Request IDs consist of the nonempty prefix followed by a canonical
    /// unsigned decimal index in 0..request_capacity (at most 8,388,608 IDs).
    /// The host owns this namespace exclusively for this kernel's lifetime.
    /// There is no reset or recovery. A new boot issues a new capability and
    /// cannot resume old requests, even with the same subject and keys.
    pub fn enroll_local_tool_calls(
        &mut self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        request_id_prefix: &str,
        request_capacity: usize,
    ) -> Result<CapabilityToken, KernelError> {
        if self.local_tool_calls.is_some() {
            return Err(invalid_call());
        }
        self.require_local_tool_profile()?;
        let [grant] = scope.grants.as_slice() else {
            return Err(invalid_call());
        };
        for name in [&grant.server_id, &grant.tool_name] {
            AdmissionIdentifier::try_new("local_tool_name", name.as_str())?;
            if name.contains('*') {
                return Err(invalid_call());
            }
        }
        let snapshot = self.authority_snapshot();
        let (_, issuer) = snapshot
            .authorities()
            .slot_keys()
            .find(|(role, _)| *role == AuthorityRole::Capability)
            .ok_or(KernelError::UntrustedIssuer)?;
        let root = snapshot
            .trusted_scope_hash(&issuer.id())
            .ok_or(KernelError::UntrustedIssuer)?;
        let expected = plain_evaluation_scope(&grant.server_id, &grant.tool_name, None);
        if !snapshot.matches_active_key(AuthorityRole::Capability, issuer)
            || !snapshot
                .current_capability_issuer(&issuer.id())
                .is_some_and(|key| key.id() == issuer.id() && key.as_bytes() == issuer.as_bytes())
            || AuthorityRole::ALL
                .into_iter()
                .any(|role| snapshot.resolve(role, &subject.id()).is_some())
            || !scope_hash(&expected).is_ok_and(|hash| hash == root)
            || !scope_hash(&scope).is_ok_and(|hash| hash == root)
        {
            return Err(KernelError::UntrustedIssuer);
        }
        let server = self
            .tool_servers
            .get(&grant.server_id)
            .ok_or_else(invalid_call)?;
        if self.recovery_tool_servers.contains_key(&grant.server_id)
            || !server.tool_names().contains(&grant.tool_name)
        {
            return Err(invalid_call());
        }
        let server_id = grant.server_id.clone();
        let tool_name = grant.tool_name.clone();
        let connection = Arc::downgrade(server);
        let requests =
            RequestIds::new(request_id_prefix, request_capacity).ok_or_else(invalid_call)?;

        // Exclusive boot access keeps the normal issuance path on this same
        // installation. No caller-provided token can establish enrollment.
        let token = self.issue_capability(subject, scope, ttl_seconds)?;
        let now = self.read_authority_time()?.as_secs();
        let verified = self
            .verify_capability_full_pre_admit_typed(&snapshot, &token, None, now)
            .map_err(|_| invalid_call())?;
        if !direct(&token)
            || verified.issuer() != issuer.id()
            || verified.subject() != subject.id()
            || !verified.matches_verified_token_body(&token)
            || !scope_hash(verified.scope()).is_ok_and(|hash| hash == root)
            || !Arc::ptr_eq(&snapshot, &self.authority_snapshot())
        {
            return Err(invalid_call());
        }
        self.local_tool_calls = Some(LocalToolCalls {
            snapshot,
            subject: subject.id(),
            signed_token: signed_bytes(&token)?,
            server_id,
            tool_name,
            connection,
            requests,
        });
        Ok(token)
    }

    /// Consume a fresh local request ID once, including on denial or
    /// cancellation. Only a trusted in-process host may originate these calls.
    /// Do not forward untrusted, authenticated-session, or retained requests.
    pub async fn evaluate_local_tool_call(
        &self,
        request: &ToolCallRequest,
    ) -> Result<ToolCallResponse, KernelError> {
        let enrolled = self.local_tool_calls.as_ref().ok_or_else(invalid_call)?;
        self.require_local_tool_profile()?;
        enrolled.check_request(request)?;
        let id = &request.request_id;
        if self.receipt_tenant_id_for_request(Some(id)).is_some()
            || self.receipt_session_anchor_for_request(Some(id)).is_some()
            || !self
                .tool_servers
                .get(&enrolled.server_id)
                .is_some_and(|server| Weak::ptr_eq(&enrolled.connection, &Arc::downgrade(server)))
            || !Arc::ptr_eq(&enrolled.snapshot, &self.authority_snapshot())
        {
            return Err(invalid_call());
        }
        if !enrolled.requests.reserve(id) {
            return Err(invalid_call());
        }
        // The same immutable borrow, including arguments, goes straight into
        // the ordinary stop, signature, revocation, guard and dispatch path
        // under the enrolled snapshot.
        self.evaluate_tool_call_async_with_session_context(
            EvaluationAuthority::local(&enrolled.snapshot),
            request,
            None,
            None,
            None,
            None,
            EvaluationDisposition::kernel(),
        )
        .await
    }
}
