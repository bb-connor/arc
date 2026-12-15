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
