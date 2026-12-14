//! Bridge to the host's final tool authorization. The host owns the permit
//! type and the only code that can issue it. A portable verdict, a verified
//! token, and serialized receipt metadata are all insufficient on their own.

use alloc::string::String;

use chio_core_types::capability::caveat::CapabilitySecurityBinding;
use chio_core_types::crypto::{KeyId, RoleSigner};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::receipt::signing::ReceiptSigningHandle;

use super::{
    check_content, sign_checked_body, valid_digest, valid_text, ReceiptAdmission, ReceiptOperation,
};
use crate::capability_verify::{SecurityBindingState, VerifiedCapability};
use crate::receipts::{ReceiptSigner, ReceiptSigningError};
use crate::scope::grant_covers;

/// Trusted projection of a consumed host permit. The kernel takes the
/// capability and grant from the same completed authorization, the subject
/// and tenant from its authenticated session, and the signer from the frozen
/// authority snapshot. The proposed body supplies none of these fields.
///
/// A projection by itself cannot be used with the portable signing API.
pub struct NativeReceiptBinding {
    pub verified: VerifiedCapability,
    pub authenticated_subject: KeyId,
    pub signer: KeyId,
    pub request_id: String,
    pub tenant_id: Option<String>,
    /// Durable operations require separate evidence and are refused here.
    pub operation_id: Option<String>,
    pub namespace: String,
    pub evaluation_id: String,
    pub capability_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub parameter_hash: String,
    pub policy_hash: String,
    pub grant_index: usize,
    /// Independent, current session projection for a workload-bound grant.
    pub security_binding: Option<CapabilitySecurityBinding>,
}

impl NativeReceiptBinding {
    fn matches_session(&self) -> bool {
        match (self.verified.security_binding(), &self.security_binding) {
            (SecurityBindingState::Absent, None) => true,
            (SecurityBindingState::Bound(signed), Some(expected)) => {
                signed.as_ref() == expected
                    && Some(signed.tenant_id.as_str()) == self.tenant_id.as_deref()
                    && signed.principal_id == self.authenticated_subject.to_hex()
                    && signed.server_id == self.server_id
            }
            _ => false,
        }
    }

    fn validate_grant(&self, body: &ChioReceiptBody) -> Result<(), ReceiptSigningError> {
        let refuse = ReceiptSigningError::AdmissionMismatch;
        if !self.verified.has_full_verification()
            || self.verified.subject() != self.authenticated_subject
            || self.verified.id() != self.capability_id
            || !self.matches_session()
            || self.operation_id.is_some()
            || !valid_digest(&self.namespace)
            || !valid_text(&self.evaluation_id, 512)
            || self.policy_hash.is_empty()
            || self.policy_hash != body.policy_hash
        {
            return Err(refuse);
        }
        let grant = self
            .verified
            .scope()
            .grants
            .get(self.grant_index)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        // Check the selected grant only. Repeating selection, guard execution
        // or sibling admission here could charge an operation twice.
        if !matches!(
            grant_covers(
                grant,
                &self.tool_name,
                &self.server_id,
                &body.action.parameters
            ),
            Ok(true)
        ) {
            return Err(refuse);
        }
        Ok(())
    }

    fn bind(self, body: ChioReceiptBody) -> Result<ChioReceiptBody, ReceiptSigningError> {
        self.validate_grant(&body)?;
        let operation = ReceiptOperation {
            request_id: &self.request_id,
            tenant_id: self.tenant_id.as_deref(),
            operation_id: self.operation_id.as_deref(),
            signer: self.signer,
        };
        let request_id = body
            .metadata
            .as_ref()
            .and_then(|m| m.pointer("/receipt_context/request_id"))
            .and_then(serde_json::Value::as_str)
            .ok_or(ReceiptSigningError::AdmissionMismatch)?;
        operation.validate(request_id)?;
        ReceiptAdmission {
            request_id: self.request_id,
            tenant_id: self.tenant_id,
            operation_id: self.operation_id,
            signer: self.signer,
            subject: self.verified.subject(),
            issuer: self.verified.issuer(),
            grant_index: self.grant_index,
            delegation_depth: self.verified.delegation_depth(),
            host_evaluation: Some(super::HostEvaluation {
                namespace: self.namespace,
                evaluation_id: self.evaluation_id,
            }),
            capability_id: self.capability_id,
            server_id: self.server_id,
            tool_name: self.tool_name,
            parameter_hash: self.parameter_hash,
        }
        .bind(body)
    }
}

/// Receipt authority configured for one private host permit type.
///
/// The authority owner installs a fixed projection at construction. The host
/// must issue a move-only permit only after guard, budget and dispatch checks
/// succeed. It must retain the original permit across queues, and must
/// refuse a changed signer on reload. A projection cannot mint a reusable
/// portable admission or be paired with another signing key at the call site.
pub struct NativeReceiptSigner<'a, Permit> {
    signer: ReceiptSigner<'a>,
    project: fn(Permit) -> Result<NativeReceiptBinding, ReceiptSigningError>,
}

impl<'a, Permit> NativeReceiptSigner<'a, Permit> {
    /// Configure the authority at the host boundary.
    ///
    /// # Errors
    ///
    /// Refuses a non-Receipt role before any key read.
    pub fn new(
        signer: &'a RoleSigner,
        project: fn(Permit) -> Result<NativeReceiptBinding, ReceiptSigningError>,
    ) -> Result<Self, ReceiptSigningError> {
        Ok(Self {
            signer: ReceiptSigner::new(signer)?,
            project,
        })
    }

    /// Consume a host-authorized ordinary invocation and its evaluated output.
    ///
    /// # Errors
    ///
    /// Refuses unverified grants, incomplete context, substituted fields,
    /// mismatched output or keys, and failures reported by the authority.
    pub fn sign_with_handle(
        &self,
        permit: Permit,
        body: ChioReceiptBody,
        handle: ReceiptSigningHandle,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let (_, canonical_content) = handle.into_parts();
        let body = check_content(body, &canonical_content)?;
        let body = (self.project)(permit)?.bind(body)?;
        sign_checked_body(body, &self.signer)
    }
}
