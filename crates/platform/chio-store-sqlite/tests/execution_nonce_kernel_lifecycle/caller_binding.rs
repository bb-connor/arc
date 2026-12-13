//! Executor expectations come from the reserved request and fenced admission.

use chio_core::{canonical_json_bytes, AuthorityRole, Keypair, RoleSigner};
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationStore,
};
use chio_kernel::caller_delivery::{CallerExecutorIdentityV1, CallerInvocationBindingV1};
use chio_kernel::{KernelAuthoritySnapshot, ToolCallRequest};
use chio_store_sqlite::SqliteAuthorityStore;
use std::sync::Arc;

pub fn executor_signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone()))
}

pub fn expected_invocation(
    authority: &SqliteAuthorityStore,
    request: &ToolCallRequest,
    policy_hash: &str,
    original_snapshot: &KernelAuthoritySnapshot,
    executor: &CallerExecutorIdentityV1,
) -> Result<CallerInvocationBindingV1, Box<dyn std::error::Error>> {
    let store = authority.admission_operation_store();
    let fence = authority.mutation_fence();
    let observed = store.observed_authority_time()?.get();
    let (operation, retained) = store
        .load_unambiguous_retained_tool_request(
            &AdmissionIdentifier::try_new("request_id", &request.request_id)?,
            &fence,
            observed,
        )?
        .ok_or("missing retained caller request")?;
    let binding = operation.binding();
    retained.validate_binding(binding)?;
    let reservation = store
        .load_execution_nonce_reservation(binding.operation_id(), &fence, observed)?
        .ok_or("missing caller nonce reservation")?;
    reservation.require_operation_bound_profile()?;
    let issuance = AdmissionDigest::try_new(
        "execution_nonce_issuance_digest",
        chio_core::sha256_hex(reservation.canonical_bytes()),
    )?;
    let original = retained.request_for_revalidation();
    // Match every retained request field. The nonce and approval credentials
    // travel separately and must not enter the immutable invocation digest.
    let expected = ToolCallRequest {
        request_id: request.request_id.clone(),
        capability: request.capability.clone(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        agent_id: request.agent_id.clone(),
        arguments: request.arguments.clone(),
        governed_intent: request.governed_intent.clone(),
        model_metadata: request.model_metadata.clone(),
        federated_origin_kernel_id: request.federated_origin_kernel_id.clone(),
        dpop_proof: None,
        execution_nonce: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        declassification_grant: None,
    };
    let nonce = request.execution_nonce.as_ref().ok_or("reserved nonce")?;
    if canonical_json_bytes(original)? != canonical_json_bytes(&expected)?
        || binding.policy_hash().as_str() != policy_hash
        || retained.authority_profile().caller_executor() != Some(executor)
        || reservation.issuer() != original_snapshot.dispatch_key()
        || operation.execution_nonce_issuance_digest() != Some(&issuance)
        || operation.execution_nonce_id() != Some(reservation.nonce_id())
        || reservation.signed_nonce() != nonce
    {
        return Err(
            "caller reservation differs from original request, policy, executor, Dispatch or nonce"
                .into(),
        );
    }
    Ok(CallerInvocationBindingV1 {
        operation_id: binding.operation_id().clone(),
        request_id: binding.request_id().clone(),
        request_binding_hash: binding.request_binding_hash().clone(),
        capability_id: binding.capability_id().clone(),
        capability_digest: binding.authorization_capability_hash().clone(),
        server_id: AdmissionIdentifier::try_new("server_id", &original.server_id)?,
        tool_name: AdmissionIdentifier::try_new("tool_name", &original.tool_name)?,
        parameters_digest: binding.action_parameter_hash().clone(),
    })
}
