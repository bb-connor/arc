use super::*;
use chio_core_types::crypto::Signer as _;
pub(super) fn make_chain_bound_plain_capability(
    kernel: &ChioKernel,
    id: &str,
    subject: PublicKey,
    scope: ChioScope,
    delegation_chain: Vec<DelegationLink>,
    delegators: &[PublicKey],
) -> CapabilityToken {
    let issued_at = current_unix_timestamp();
    let snapshot = kernel.authority_snapshot();
    let issuer = snapshot.authorities().capability();
    CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: id.to_string(),
            issuer: issuer.public_key().unwrap().id(),
            subject: subject.id(),
            scope,
            issued_at,
            expires_at: issued_at.saturating_add(120),
            delegation_chain,
            aggregate_invocation_budget: None,
        },
        chio_core_types::crypto::KeySet::from_untrusted_keys(delegators.iter().cloned()).unwrap(),
        issuer,
    )
    .unwrap()
}

/// A plain chain cannot narrow scope: issuance refuses a leaf whose scope
/// differs from its pass-through links. Issue the leaf at the links' scope,
/// then substitute `scope` and re-sign only the outer issuer signature, so a
/// verifier test sees exactly the token an attacker could present.
pub(super) fn make_escalated_plain_capability(
    kernel: &ChioKernel,
    id: &str,
    subject: PublicKey,
    (link_scope, scope): (ChioScope, ChioScope),
    delegation_chain: Vec<DelegationLink>,
    delegators: &[PublicKey],
) -> CapabilityToken {
    let mut token = make_chain_bound_plain_capability(
        kernel,
        id,
        subject,
        link_scope,
        delegation_chain,
        delegators,
    );
    token.scope = scope;
    let snapshot = kernel.authority_snapshot();
    let issuer = snapshot.authorities().capability();
    token.signature = chio_core_types::crypto::sign_wrapped(
        issuer,
        chio_core_types::capability::token::CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )
    .unwrap()
    .0
    .signature;
    token
}
