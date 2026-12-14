use chio_core::{
    canonical::UntrustedJsonText,
    capability::token::{CapabilityToken, CHIO_CAPABILITY_SCHEMA},
    crypto::{AuthorityRole, KeyId, PublicKey},
    Error as CoreError,
};
use serde::Serialize;

use crate::Result;

/// Direct issuer signature and interval evidence at the supplied time only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityVerification {
    pub issuer: KeyId,
    pub subject: KeyId,
    pub checked_at: u64,
}

/// Decodes capability JSON with the signed-wire contract: a duplicate object
/// key at any depth, or a number token that would change representation,
/// fails before any field is read.
pub fn parse_capability_json(input: &str) -> Result<CapabilityToken> {
    UntrustedJsonText::from_wire(input.as_bytes(), crate::MAX_JSON_INPUT_BYTES)
        .and_then(|text| text.decode_signed())
        .map_err(|error| CoreError::UntrustedInput(error.into()).into())
}

pub fn capability_signing_body_canonical_json(capability: &CapabilityToken) -> Result<String> {
    chio_core::canonical_json_string(&capability.signing_body()).map_err(Into::into)
}

/// Delegated or attenuated tokens need independent parent evidence. Never
/// substitute the token's own scope or carried keys for that evidence.
pub fn verify_capability(
    capability: &CapabilityToken,
    keys: &[(KeyId, PublicKey)],
    trusted_issuers: &[(AuthorityRole, KeyId)],
    now: u64,
    max_depth: u32,
) -> Result<CapabilityVerification> {
    let resolver = crate::trusted_keys(keys, trusted_issuers)?;
    let key = crate::trust::resolve(
        CHIO_CAPABILITY_SCHEMA,
        AuthorityRole::Capability,
        &capability.issuer,
        &resolver,
    )?;
    let depth = u32::try_from(capability.delegation_chain.len()).unwrap_or(u32::MAX);
    if depth > max_depth {
        return Err(CoreError::DelegationDepthExceeded {
            depth,
            max: max_depth,
        }
        .into());
    }
    if depth != 0 || capability.keys.is_some() || capability.requires_chain_binding() {
        return Err(CoreError::DelegationChainBroken {
            reason: "direct issuance requires no link table or parent proof".into(),
        }
        .into());
    }
    if !capability.verify_signature_at(&key, now)? {
        return Err(CoreError::SignatureRejected.into());
    }
    Ok(CapabilityVerification {
        issuer: capability.issuer,
        subject: capability.subject,
        checked_at: now,
    })
}

pub fn verify_capability_json(
    input: &str,
    keys: &[(KeyId, PublicKey)],
    trusted_issuers: &[(AuthorityRole, KeyId)],
    now: u64,
    max_depth: u32,
) -> Result<CapabilityVerification> {
    verify_capability(
        &parse_capability_json(input)?,
        keys,
        trusted_issuers,
        now,
        max_depth,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::{
        capability::{
            scope::{ChioScope, Constraint, Operation, ToolGrant},
            token::CapabilityTokenBody,
        },
        crypto::{Keypair, RoleSigner, Signer},
    };

    fn sample_scope() -> ChioScope {
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv-files".to_string(),
                tool_name: "file_read".to_string(),
                operations: vec![Operation::Invoke, Operation::ReadResult],
                constraints: vec![Constraint::PathPrefix("/workspace/".to_string())],
                max_invocations: Some(3),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        }
    }

    fn sample_capability(issuer: &RoleSigner) -> crate::Result<CapabilityToken> {
        let subject = Keypair::from_seed(&[12u8; 32]);
        Ok(CapabilityToken::sign(
            CapabilityTokenBody {
                id: "cap-bindings-valid".to_string(),
                issuer: issuer.public_key()?.id(),
                subject: subject.public_key().id(),
                scope: sample_scope(),
                issued_at: 1710000200,
                expires_at: 1710000800,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            issuer,
        )?)
    }

    #[test]
    fn direct_capability_requires_independent_root_and_valid_interval() -> Result<()> {
        let role = AuthorityRole::Capability;
        let issuer = crate::tests::signer(role, 11);
        let mut token = sample_capability(&issuer)?;
        let evidence = crate::tests::policy_cases(
            &serde_json::to_string(&token)?,
            role,
            issuer.public_key()?,
            |json, keys, pins| verify_capability_json(json, keys, pins, token.issued_at, 0),
        )?;
        assert_eq!(evidence.issuer, token.issuer);
        assert_eq!(evidence.subject, token.subject);
        let keys = [(token.issuer, issuer.public_key()?)];
        let pins = [(role, token.issuer)];
        assert!(matches!(
            verify_capability(&token, &keys, &pins, token.expires_at, 0),
            Err(crate::Error::Core(CoreError::CapabilityExpired { .. }))
        ));
        assert!(matches!(
            verify_capability(&token, &keys, &pins, token.issued_at - 1, 0),
            Err(crate::Error::Core(CoreError::CapabilityNotYetValid { .. }))
        ));
        token.keys = Some(chio_core::crypto::KeySet::default());
        assert!(matches!(
            verify_capability(&token, &keys, &pins, token.issued_at, 0),
            Err(crate::Error::Core(CoreError::DelegationChainBroken { .. }))
        ));
        Ok(())
    }

    #[test]
    fn capability_requires_independent_root_and_every_link() -> Result<()> {
        use chio_core::capability::attenuation::{scope_hash, DelegationLink, DelegationLinkBody};
        use chio_core::crypto::KeySet;

        let role = AuthorityRole::Capability;
        let issuer = crate::tests::signer(role, 11);
        let pin = issuer.public_key()?;
        let delegator = crate::tests::signer(AuthorityRole::Subject, 13);
        let delegator_pin = delegator.public_key()?;
        let mut body = sample_capability(&issuer)?.body();
        body.scope.grants[0].operations.push(Operation::Delegate);
        body.subject = delegator_pin.id();
        let parent = CapabilityToken::sign(body, &issuer)?;
        let json = serde_json::to_string(&parent)?;
        let evidence =
            crate::tests::policy_cases(&json, role, pin.clone(), |input, keys, pins| {
                verify_capability_json(input, keys, pins, parent.issued_at, 0)
            })?;
        assert_eq!(evidence.issuer, pin.id());
        assert_eq!(evidence.subject, delegator_pin.id());
        assert_eq!(evidence.checked_at, parent.issued_at);

        let pins = [(role, pin.id())];
        let keys = [(pin.id(), pin.clone())];
        let duplicate = json.replacen(
            r#""server_id":"srv-files""#,
            r#""server_id":"srv-files","server_id":"srv-files""#,
            1,
        );
        assert_ne!(duplicate, json);
        assert!(matches!(
            verify_capability_json(&duplicate, &keys, &pins, parent.issued_at, 0),
            Err(crate::Error::Core(CoreError::UntrustedInput(_)))
        ));

        let mut body = parent.body();
        body.id = "cap-bindings-child".into();
        body.subject = Keypair::from_seed(&[14; 32]).public_key().id();
        body.issued_at += 1;
        let link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent.id.clone(),
                delegator: delegator_pin.id(),
                delegatee: body.subject,
                attenuations: vec![],
                timestamp: body.issued_at,
                scope_hash: scope_hash(&parent.scope)?,
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &delegator,
        )?;
        assert!(link.verify_signature(&delegator_pin)?);
        body.delegation_chain.push(link);
        let mut child = CapabilityToken::sign_with_keys(
            body,
            KeySet::from_untrusted_keys([delegator_pin])?,
            &issuer,
        )?;
        let now = child.issued_at;
        assert!(child.verify_signature_at(&pin, now)?);
        child.validate_ordinary_delegation()?;
        assert!(matches!(
            verify_capability(&child, &keys, &pins, now, 0),
            Err(crate::Error::Core(CoreError::DelegationDepthExceeded {
                depth: 1,
                max: 0
            }))
        ));
        // A valid issuer, link and carried key table still supply no independent parent.
        assert!(matches!(
            verify_capability_json(&serde_json::to_string(&child)?, &keys, &pins, now, 1),
            Err(crate::Error::Core(CoreError::DelegationChainBroken { .. }))
        ));
        child.keys = None;
        assert!(matches!(
            verify_capability(&child, &keys, &pins, now, 1),
            Err(crate::Error::Core(CoreError::DelegationChainBroken { .. }))
        ));
        Ok(())
    }

    #[test]
    fn direct_attenuation_witness_cannot_supply_its_own_parent() -> Result<()> {
        use chio_core::capability::{
            attenuation::{compute_attenuation_witness, scope_hash, Attenuation, AttenuationProof},
            token::CapabilityTokenAttenuationBody,
        };

        let issuer = crate::tests::signer(AuthorityRole::Capability, 11);
        let pin = issuer.public_key()?;
        let parent = sample_capability(&issuer)?;
        let mut body = parent.body();
        body.id = "cap-bindings-attenuated".into();
        body.scope.grants[0].operations = vec![Operation::Invoke];
        let proof = AttenuationProof {
            parent_scope_hash: scope_hash(&parent.scope)?,
            child_scope_hash: scope_hash(&body.scope)?,
            normalized_subset_proof: compute_attenuation_witness(&parent.scope, &body.scope)?,
        };
        let child = CapabilityToken::sign_attenuated(
            CapabilityTokenAttenuationBody {
                body,
                caveats: vec![],
                scope_attenuations: vec![Attenuation::RemoveOperation {
                    server_id: "srv-files".into(),
                    tool_name: "file_read".into(),
                    operation: Operation::ReadResult,
                }],
                attenuation_proof: proof,
                budget_share_bps: None,
            },
            &issuer,
        )?;
        assert!(child.verify_signature_at(&pin, child.issued_at)?);
        assert!(child.keys.is_none() && child.delegation_chain.is_empty());
        let pins = [(AuthorityRole::Capability, pin.id())];
        let keys = [(pin.id(), pin)];
        assert!(matches!(
            verify_capability(&child, &keys, &pins, child.issued_at, 0),
            Err(crate::Error::Core(CoreError::DelegationChainBroken { .. }))
        ));
        Ok(())
    }

    // Exercise authenticated malformed inputs that ordinary issuance refuses.
    fn sign_outer_body(token: &mut CapabilityToken, issuer: &RoleSigner) -> Result<()> {
        let pin = issuer.public_key()?;
        let body = token.signing_body();
        let (outcome, _) = chio_core::crypto::sign_wrapped_for_identity(
            issuer,
            &pin,
            CHIO_CAPABILITY_SCHEMA,
            &body,
        )?;
        token.signature = outcome.signature;
        chio_core::crypto::verify_wrapped(&pin, CHIO_CAPABILITY_SCHEMA, &body, &token.signature)?;
        Ok(())
    }

    #[test]
    fn direct_capability_checks_authenticated_fields_and_signature_before_time() -> Result<()> {
        let issuer = crate::tests::signer(AuthorityRole::Capability, 11);
        let pin = issuer.public_key()?;
        let pins = [(AuthorityRole::Capability, pin.id())];
        let keys = [(pin.id(), pin)];
        let token = sample_capability(&issuer)?;
        let mut altered = token.clone();
        altered.id.push_str("-edited");
        assert!(matches!(
            verify_capability(&altered, &keys, &pins, token.expires_at, 0),
            Err(crate::Error::Core(CoreError::SignatureRejected))
        ));
        let mut wrong_schema = token.clone();
        wrong_schema.schema.clear();
        assert!(matches!(
            verify_capability(&wrong_schema, &keys, &pins, token.issued_at, 0),
            Err(crate::Error::Core(CoreError::CanonicalJson(_)))
        ));
        let mut empty_id = token.clone();
        empty_id.id.clear();
        let mut empty_interval = token;
        empty_interval.expires_at = empty_interval.issued_at;
        for mut invalid in [empty_id, empty_interval] {
            sign_outer_body(&mut invalid, &issuer)?;
            assert!(matches!(
                verify_capability(&invalid, &keys, &pins, invalid.issued_at, 0),
                Err(crate::Error::Core(CoreError::AttenuationViolation { .. }))
            ));
        }
        Ok(())
    }

    #[test]
    fn direct_capability_requires_a_verified_aggregate_root() -> Result<()> {
        let issuer = crate::tests::signer(AuthorityRole::Capability, 11);
        let pin = issuer.public_key()?;
        let pins = [(AuthorityRole::Capability, pin.id())];
        let keys = [(pin.id(), pin)];
        let direct = sample_capability(&issuer)?;
        let mut family = CapabilityToken::sign_aggregate_family_root(direct.body(), 3, &issuer)?;
        verify_capability(&family, &keys, &pins, family.issued_at, 0)?;
        let Some(binding) = family
            .aggregate_invocation_budget
            .as_mut()
            .and_then(|budget| budget.root_binding.as_mut())
        else {
            panic!("family root issuance must include the signed binding");
        };
        binding.signature = direct.signature;
        sign_outer_body(&mut family, &issuer)?;
        assert!(matches!(
            verify_capability_json(
                &serde_json::to_string(&family)?,
                &keys,
                &pins,
                family.issued_at,
                0
            ),
            Err(crate::Error::Core(CoreError::SignatureVerificationFailed))
        ));
        Ok(())
    }
}
