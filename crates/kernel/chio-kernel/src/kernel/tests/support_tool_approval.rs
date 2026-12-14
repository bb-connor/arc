//! Explicit approval policy for monetary and dispatch fixture owners.
use super::*;
use chio_test_support::plain::TestResultOk;

pub(super) fn bind_test_tool_approval(
    kernel: &mut ChioKernel,
    capability: &CapabilityToken,
    arguments: &serde_json::Value,
    request_id: &str,
    intent: &mut GovernedTransactionIntent,
) -> Keypair {
    // Install a fresh reviewer before binding. Replacing the roster retires
    // the previous reviewer, so each caller keeps its own signing key.
    let reviewer = make_keypair();
    let pin = reviewer.public_key();
    assert_ne!(pin.id(), capability.subject);
    assert_ne!(pin.id(), capability.issuer);
    assert!(kernel
        .authority_snapshot()
        .authorities()
        .slot_keys()
        .all(|(_, key)| key.id() != pin.id() && key.as_bytes() != pin.as_bytes()));
    let tenant = "dispatch-fixture-tenant";
    kernel
        .set_governed_approval_policy(tenant.into(), vec![pin])
        .test_unwrap();
    crate::approval::ToolApprovalContext::bind(
        intent,
        capability,
        arguments,
        request_id,
        kernel.policy_hash(),
        tenant,
    )
    .test_unwrap();
    reviewer
}
