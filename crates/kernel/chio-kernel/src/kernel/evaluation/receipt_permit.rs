//! One ordinary native dispatch, after grant admission and post-effect preparation.
//! The post-effect owner releases this permit only for its terminal mediated Allow.
//! There is no conversion from a verdict, receipt, or stored dispatch record.

use crate::admission_operation::{AdmissionIdentifier, AuthenticatedRequestNamespace};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::effect_obligation::{DischargeBinding, PreparedPostEffect};
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::capability::caveat::CapabilitySecurityBinding;
use chio_core_types::capability::scope::Operation;
use chio_core_types::crypto::{AuthorityRole, KeyId};
use chio_kernel_core::{NativeReceiptBinding, ReceiptSigningError, VerifiedCapability};
use std::sync::Arc;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(in crate::kernel) use tests::fresh_charge;

// Producer boundary deliberately closed until the evaluation path carries
// original possession evidence and the successful transitions below. No
// production constructor accepts projected fields in place of those events.
struct AuthenticatedSession {
    subject: KeyId,
    coordinator: AdmissionIdentifier,
    // None denotes an authenticated local-system context, never a failed lookup.
    tenant_id: Option<String>,
    security_binding: Option<CapabilitySecurityBinding>,
}

// One allocation captured before selection. Revalidation must use this same
// invocation, including its original session and immutable authority selection.
struct Invocation {
    snapshot: Arc<KernelAuthoritySnapshot>,
    session: AuthenticatedSession,
    evaluation_id: String,
    request_id: String,
    server_id: String,
    tool_name: String,
    policy_hash: String,
    parameter_hash: String,
}

// The selected candidate's guards, runtime and governed checks succeeded.
// Its full verification belongs to the scope from which the grant was selected.
struct SelectedGrant {
    invocation: Arc<Invocation>,
    verified: VerifiedCapability,
    index: usize,
}

// Only after native budget authorization, governed reservation and sibling
// admission. The existing evaluation owner retains physical cleanup custody.
struct AdmittedGrant {
    selected: SelectedGrant,
    budget_grant_index: usize,
}

// Only the last successful ordinary dispatch revalidation can consume the
// admitted winner. Never issue for preflight, caller start or durable capture.
pub(super) struct FinalDispatch {
    admitted: AdmittedGrant,
    invocation: Arc<Invocation>,
    verified: VerifiedCapability,
}

#[must_use]
pub(in crate::kernel) struct NativeAllowPermit {
    snapshot: Arc<KernelAuthoritySnapshot>,
    binding: NativeReceiptBinding,
}

impl NativeAllowPermit {
    pub(super) fn seal(
        dispatch: FinalDispatch,
        prepared: &PreparedPostEffect,
    ) -> Result<Self, ReceiptSigningError> {
        let frozen = prepared
            .ordinary_binding()
            .map_err(|_| ReceiptSigningError::AdmissionMismatch)?;
        Self::seal_checked(dispatch, frozen)
    }

    fn seal_checked(
        dispatch: FinalDispatch,
        frozen: &DischargeBinding,
    ) -> Result<Self, ReceiptSigningError> {
        let FinalDispatch {
            admitted,
            invocation,
            verified,
        } = dispatch;
        let selected = admitted.selected;
        let session = &invocation.session;
        let snapshot = &invocation.snapshot;
        let initial = &selected.verified;
        if !Arc::ptr_eq(&selected.invocation, &invocation)
            || frozen.operation_id.is_some()
            || selected.index != admitted.budget_grant_index
            || selected.index != frozen.grant_index
            || !initial.same_verified_body(&verified)
            || initial.id() != verified.id()
            || initial.subject() != verified.subject()
            || initial.issuer() != verified.issuer()
            || initial.issued_at() != verified.issued_at()
            || initial.expires_at() != verified.expires_at()
            || session.subject != verified.subject()
            || snapshot
                .current_capability_issuer(&verified.issuer())
                .is_none()
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        // Do not reselect a grant or charge again. Compare the signed scopes
        // without comparing the clocks of two distinct verification steps.
        let digest = |capability: &VerifiedCapability| {
            scope_hash(capability.scope()).map_err(|_| ReceiptSigningError::AdmissionMismatch)
        };
        if digest(initial)? != digest(&verified)? {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        let grant = verified
            .scope()
            .grants
            .get(selected.index)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        if !grant.operations.contains(&Operation::Invoke)
            || (grant.server_id != "*" && grant.server_id != invocation.server_id)
            || (grant.tool_name != "*" && grant.tool_name != invocation.tool_name)
        {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }

        let namespace = match &session.tenant_id {
            Some(tenant) => AuthenticatedRequestNamespace::from_authentication_context(
                session.coordinator.clone(),
                tenant.clone(),
            ),
            None => AuthenticatedRequestNamespace::for_local_system(session.coordinator.clone()),
        }
        .map_err(|_| ReceiptSigningError::AdmissionMismatch)?;
        let signer = snapshot
            .authorities()
            .key_id(AuthorityRole::Receipt)
            .ok_or(ReceiptSigningError::SignerKeyMismatch)?;
        let permit = Self {
            snapshot: Arc::clone(snapshot),
            binding: NativeReceiptBinding {
                authenticated_subject: session.subject,
                signer,
                capability_id: verified.id().to_owned(),
                verified,
                tenant_id: session.tenant_id.clone(),
                security_binding: session.security_binding.clone(),
                evaluation_id: invocation.evaluation_id.clone(),
                namespace: namespace.digest().as_str().to_owned(),
                request_id: invocation.request_id.clone(),
                operation_id: None,
                server_id: invocation.server_id.clone(),
                tool_name: invocation.tool_name.clone(),
                policy_hash: invocation.policy_hash.clone(),
                parameter_hash: invocation.parameter_hash.clone(),
                grant_index: selected.index,
            },
        };
        if !permit.matches(frozen) {
            return Err(ReceiptSigningError::AdmissionMismatch);
        }
        Ok(permit)
    }

    pub(in crate::kernel) fn matches(&self, frozen: &DischargeBinding) -> bool {
        let bound = &self.binding;
        bound.operation_id.is_none()
            && frozen.operation_id.is_none()
            && frozen.evaluation_id == bound.evaluation_id
            && frozen.namespace == bound.namespace
            && frozen.request_id == bound.request_id
            && frozen.capability_id == bound.capability_id
            && frozen.server_id == bound.server_id
            && frozen.tool_name == bound.tool_name
            && frozen.policy_hash == bound.policy_hash
            && frozen.parameter_hash == bound.parameter_hash
            && frozen.grant_index == bound.grant_index
    }

    // Compare identity before transferring custody. The verified delegation
    // depth is private to the portable signer, which checks it against the
    // signed capability again before deriving the receipt id.
    pub(in crate::kernel) fn matches_identity(
        &self,
        body: &chio_core_types::receipt::body::ChioReceiptBody,
    ) -> bool {
        let bound = &self.binding;
        body.subject == Some(bound.authenticated_subject)
            && body.tenant_id == bound.tenant_id
            && body.signer == bound.signer
            && body.metadata.as_ref().and_then(|metadata| {
                metadata
                    .pointer("/attribution/issuer_key")
                    .and_then(serde_json::Value::as_str)
            }) == Some(bound.verified.issuer().to_hex().as_str())
    }

    pub(in crate::kernel) fn belongs_to(&self, snapshot: &KernelAuthoritySnapshot) -> bool {
        std::ptr::eq(self.snapshot.as_ref(), snapshot)
    }

    pub(in crate::kernel) fn project(self) -> Result<NativeReceiptBinding, ReceiptSigningError> {
        if self.snapshot.authorities().key_id(AuthorityRole::Receipt) != Some(self.binding.signer) {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        Ok(self.binding)
    }
}
