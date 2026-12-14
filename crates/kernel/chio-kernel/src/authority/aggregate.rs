//! Explicit aggregate issuance never relaxes validation of ordinary responses.

use super::*;
use chio_core::capability::aggregate_invocation::{
    verify_aggregate_invocation_budget, AggregateInvocationScope,
};

/// Validate a direct family root, including its signed root commitment and
/// exactly the limit requested. Ordinary issuance continues to reject roots.
pub fn validate_issued_aggregate_family_root_response(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    max_invocations: u32,
    now: chio_security_types::clock::UnixMillis,
) -> Result<(), KernelError> {
    let now = now.as_secs();
    validate_issued_response_at(
        capability,
        requested_subject,
        requested_scope,
        requested_ttl_seconds,
        current_issuer,
        now,
        DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS,
        None,
        Some(max_invocations),
    )
}

pub(super) fn validate_requested_aggregate(
    capability: &CapabilityToken,
    current_issuer: &PublicKey,
    expected_limit: Option<u32>,
) -> Result<(), KernelError> {
    match (expected_limit, &capability.aggregate_invocation_budget) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(KernelError::CapabilityIssuanceDenied(
            "aggregate invocation capability issuance requires atomic composite admission enforcement".into(),
        )),
        (Some(limit), Some(budget))
            if budget.scope == AggregateInvocationScope::DelegationFamily
                && budget.max_invocations == limit
                && capability.delegation_chain.is_empty() => {
            let verified = verify_aggregate_invocation_budget(
                capability, std::slice::from_ref(current_issuer), None,
            ).map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
            if verified.is_none() {
                return Err(KernelError::CapabilityIssuanceFailed(
                    "aggregate family-root response omitted verified budget authority".into(),
                ));
            }
            Ok(())
        }
        _ => Err(KernelError::CapabilityIssuanceFailed(
            "issued aggregate family root does not match the requested limit and scope".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use chio_core::capability::scope::{Operation, ToolGrant};
    use chio_core::crypto::{sign_wrapped_for_identity, verify_wrapped, KeySet};

    fn scope() -> ChioScope {
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "tools".into(),
                tool_name: "read".into(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn aggregate_root_response_is_explicit_exact_and_ca_authenticated(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([42; 32]))?;
        let snapshot =
            KernelAuthoritySnapshot::new(Arc::new(slots), &Default::default(), &KeySet::default())?;
        let issuer_id = snapshot
            .authorities()
            .key_id(AuthorityRole::Capability)
            .ok_or("missing Capability slot")?;
        let issuer = snapshot
            .current_capability_issuer(&issuer_id)
            .ok_or("missing Capability issuer")?;
        let subject = Keypair::from_seed(&[43; 32]).public_key();
        let authority = LocalCapabilityAuthority::new(&snapshot);
        let scope = scope();
        let root = authority.issue_aggregate_family_root(&subject, scope.clone(), 300, 2)?;
        let validate = |root: &CapabilityToken, limit| {
            validate_issued_aggregate_family_root_response(
                root,
                &subject,
                &scope,
                300,
                &issuer,
                limit,
                chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
            )
        };
        validate(&root, 2)?;
        assert!(validate(&root, 1).is_err());
        assert!(validate(&root, 3).is_err());
        assert!(matches!(validate_issued_capability_response(
            &root,
            &subject,
            &scope,
            300,
            &issuer,
            chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
        ), Err(KernelError::CapabilityIssuanceDenied(message))
            if message == "aggregate invocation capability issuance requires atomic composite admission enforcement"));
        let plain = authority.issue_capability(&subject, scope.clone(), 300)?;
        assert!(validate(&plain, 2).is_err());
        let mut changed = root.clone();
        changed.subject = Keypair::from_seed(&[44; 32]).public_key().id();
        assert!(validate(&changed, 2).is_err());
        let mut changed = root.clone();
        let budget = changed
            .aggregate_invocation_budget
            .as_mut()
            .ok_or("budget")?;
        budget
            .root_binding
            .as_mut()
            .ok_or("root binding")?
            .body
            .max_invocations = 3;
        // Authenticate the altered outer body while keeping the original root commitment.
        let body = changed.signing_body();
        changed.signature = sign_wrapped_for_identity(
            snapshot.authorities().capability(),
            &issuer,
            CHIO_CAPABILITY_SCHEMA,
            &body,
        )?
        .0
        .signature;
        verify_wrapped(&issuer, CHIO_CAPABILITY_SCHEMA, &body, &changed.signature)?;
        assert!(validate(&changed, 2).is_err());
        assert!(matches!(validate_issued_aggregate_family_root_response(
            &root,
            &subject,
            &scope,
            1,
            &issuer,
            2,
            chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
        ), Err(KernelError::CapabilityIssuanceFailed(message))
            if message.starts_with("issued capability wall-clock expiry ")
                && message.contains("exceeds allowed maximum")));
        Ok(())
    }

    #[test]
    fn backend_aggregate_root_retains_governed_signing_custody(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = Keypair::from_seed(&[45; 32]);
        let issuer = key.public_key();
        let subject = Keypair::from_seed(&[46; 32]).public_key();
        let backend = RoleSigner::new(AuthorityRole::Capability, Arc::new(key));
        let authority = GovernedCapabilityAuthority::new(backend, Arc::new(SystemClock));
        let scope = scope();
        let root = authority.issue_aggregate_family_root(&subject, scope.clone(), 300, 2)?;
        validate_issued_aggregate_family_root_response(
            &root,
            &subject,
            &scope,
            300,
            &issuer,
            2,
            chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
        )?;
        Ok(())
    }

    #[test]
    fn backend_capability_budget_preserves_its_exact_scope_and_limit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let key = Keypair::from_seed(&[45; 32]);
        let issuer = key.public_key();
        let subject = Keypair::from_seed(&[46; 32]).public_key();
        let backend = RoleSigner::new(AuthorityRole::Capability, Arc::new(key));
        let authority = GovernedCapabilityAuthority::new(backend, Arc::new(SystemClock));
        let mut requested_scope = scope();
        assert!(authority
            .issue_capability_with_aggregate_budget(&subject, requested_scope.clone(), 300, 2)
            .is_err());
        requested_scope.grants[0].operations = vec![Operation::Invoke];
        let issued = authority.issue_capability_with_aggregate_budget(
            &subject,
            requested_scope.clone(),
            300,
            2,
        )?;
        let budget = issued
            .aggregate_invocation_budget
            .as_ref()
            .ok_or("budget")?;
        assert_eq!(budget.scope, AggregateInvocationScope::Capability);
        assert_eq!(budget.max_invocations, 2);
        assert!(budget.root_binding.is_none());
        assert_eq!(issued.issuer, issuer.id());
        assert_eq!(issued.subject, subject.id());
        assert_eq!(
            chio_core::canonical_json_bytes(&issued.scope)?,
            chio_core::canonical_json_bytes(&requested_scope)?
        );
        assert_eq!(issued.expires_at - issued.issued_at, 300);
        assert!(issued.verify_signature(&issuer)?);
        let mut changed = issued;
        changed
            .aggregate_invocation_budget
            .as_mut()
            .ok_or("budget")?
            .max_invocations = 3;
        assert!(!changed.verify_signature(&issuer)?);
        Ok(())
    }
}
