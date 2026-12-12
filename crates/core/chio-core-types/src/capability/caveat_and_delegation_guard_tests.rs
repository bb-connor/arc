use alloc::sync::Arc;

use super::attenuation::{compute_attenuation_witness, scope_hash, AttenuationProof};
#[cfg(feature = "delegation")]
use super::attenuation::{delegate, DelegationParent};
use super::caveat::{
    CapabilitySecurityBinding, Caveat, CaveatKind, CAPABILITY_SECURITY_BINDING_SCHEMA,
};
use super::scope::{ChioScope, Operation, ToolGrant};
use super::tests::capability_signer;
use super::token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody};
use crate::crypto::Keypair;
use crate::error::Error;

fn security_binding(issuer: &Keypair) -> CapabilitySecurityBinding {
    CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.to_string(),
        tenant_id: "tenant-1".to_string(),
        lineage_id: "lineage-1".to_string(),
        session_id: "session-1".to_string(),
        principal_id: "agent-1".to_string(),
        isolation_epoch_id: "epoch-1".to_string(),
        context_generation: 7,
        workload_id: "workload-1".to_string(),
        server_id: "server-1".to_string(),
        workload_signer_public_key: issuer.public_key().to_text(),
    }
}

fn direct_body(issuer: &Keypair, subject: &Keypair) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-security-bound".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]),
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

#[test]
fn security_binding_is_canonical_signed_and_strict() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let binding = security_binding(&issuer);
    let token = CapabilityToken::sign_with_security_binding(
        direct_body(&issuer, &subject),
        binding.clone(),
        &capability_signer(&issuer),
    )
    .unwrap();

    assert!(token.keys.is_none());
    assert!(token.verify_signature(&issuer.public_key()).unwrap());
    assert_eq!(token.security_binding().unwrap(), Some(binding));
    assert_eq!(token.caveats.len(), 1);
    assert_eq!(token.caveats[0].kind, CaveatKind::BindSecurityContext);

    let mut noncanonical = token.clone();
    noncanonical.caveats[0].predicate = format!(" {}", noncanonical.caveats[0].predicate);
    assert!(matches!(
        noncanonical.validate_schema(),
        Err(Error::AttenuationViolation { reason }) if reason.contains("not canonical JSON")
    ));

    let wire = serde_json::to_value(&token).unwrap();
    assert!(wire["caveats"][0].get("sig").is_none());
    let restored: CapabilityToken = serde_json::from_value(wire.clone()).unwrap();
    assert!(restored.verify_signature(&issuer.public_key()).unwrap());

    // A detached signature is forbidden even if its value is explicitly null.
    for sig in [
        serde_json::to_value(&token.signature).unwrap(),
        serde_json::Value::Null,
    ] {
        let mut detached = wire.clone();
        detached["caveats"][0]["sig"] = sig;
        let err = serde_json::from_value::<CapabilityToken>(detached).unwrap_err();
        assert!(
            err.is_data() && err.to_string().contains("unknown field `sig`"),
            "{err}"
        );
    }
    for kind in [
        serde_json::json!("restrict_audience"),
        serde_json::json!({"bind_security_context": null}),
    ] {
        let mut unsupported = wire.clone();
        unsupported["caveats"][0]["kind"] = kind;
        let err = serde_json::from_value::<CapabilityToken>(unsupported).unwrap_err();
        assert!(err.is_data(), "{err}");
    }

    let mut unknown = serde_json::to_value(token.security_binding().unwrap().unwrap()).unwrap();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_string(), serde_json::json!(true));
    let mut unknown_token = token;
    unknown_token.caveats[0].predicate =
        String::from_utf8(crate::canonical_json_bytes(&unknown).unwrap()).unwrap();
    assert!(matches!(
        unknown_token.validate_schema(),
        Err(Error::Json(error)) if error.to_string().contains("unknown field `unexpected`")
    ));
}

#[test]
fn security_binding_requires_canonical_workload_key_spelling() {
    let issuer = Keypair::from_seed(&[0x0c; 32]);
    let canonical = issuer.public_key().to_text();
    // `PublicKey::from_text` accepts only the canonical spelling, so every
    // other spelling is refused as an invalid key.
    const REASON: &str = "capability security binding workload signer public key is invalid";
    for spelling in [
        canonical.to_uppercase(),
        format!("0x{canonical}"),
        format!("{canonical}="),
        format!(" {canonical}"),
        hex::encode(issuer.public_key().as_bytes()),
    ] {
        let mut binding = security_binding(&issuer);
        binding.workload_signer_public_key = spelling.clone();
        assert!(
            matches!(binding.validate(), Err(Error::AttenuationViolation { reason }) if reason == REASON),
            "accepted workload key spelling {spelling}"
        );
        assert!(
            matches!(Caveat::bind_security_context(&binding), Err(Error::AttenuationViolation { reason }) if reason == REASON)
        );
    }
}

#[test]
fn security_binding_mutation_invalidates_capability_signature() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let token = CapabilityToken::sign_with_security_binding(
        direct_body(&issuer, &subject),
        security_binding(&issuer),
        &capability_signer(&issuer),
    )
    .unwrap();
    assert!(token.verify_signature(&issuer.public_key()).unwrap());
    let mut mutated = token.clone();
    let mut binding = mutated.security_binding().unwrap().unwrap();
    binding.context_generation += 1;
    mutated.caveats = vec![Caveat::bind_security_context(&binding).unwrap()];
    assert!(!mutated.verify_signature(&issuer.public_key()).unwrap());

    let plain =
        CapabilityToken::sign(direct_body(&issuer, &subject), &capability_signer(&issuer)).unwrap();
    assert!(plain.verify_signature(&issuer.public_key()).unwrap());
    assert_eq!(plain.security_binding().unwrap(), None);
}

fn make_grant(server: &str, tool: &str, ops: Vec<Operation>) -> ToolGrant {
    ToolGrant {
        server_id: server.to_string(),
        tool_name: tool.to_string(),
        operations: ops,
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

fn make_scope(grants: Vec<ToolGrant>) -> ChioScope {
    ChioScope {
        grants,
        ..ChioScope::default()
    }
}

#[test]
fn capability_caveats_reject_fail_closed_until_admission_enforces_them() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let parent = make_scope(vec![make_grant(
        "srv",
        "tool",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let child = make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]);
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent).unwrap(),
        child_scope_hash: scope_hash(&child).unwrap(),
        normalized_subset_proof: compute_attenuation_witness(&parent, &child).unwrap(),
    };
    let body = CapabilityTokenBody {
        id: "cap-caveated".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: child,
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let caveat = Caveat {
        kind: CaveatKind::RestrictAudience,
        predicate: "session:abc".to_string(),
    };

    let err = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: body.clone(),
            caveats: vec![caveat.clone()],
            scope_attenuations: vec![],
            attenuation_proof: proof.clone(),
            budget_share_bps: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
    assert!(err.to_string().contains("caveats are not enforced"));

    let mut token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    assert!(token.verify_signature(&issuer.public_key()).unwrap());
    token.caveats = vec![caveat];
    assert!(matches!(
        token.verify_signature(&issuer.public_key()),
        Err(Error::AttenuationViolation { reason })
            if reason.contains("only one enforced security-context capability caveat")
    ));
}

#[cfg(feature = "delegation")]
fn delegate_parent_token(
    parent_kp: &Arc<Keypair>,
    subject_kp: &Keypair,
    scope: ChioScope,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: "cap-parent".to_string(),
        issuer: parent_kp.public_key().id(),
        subject: subject_kp.public_key().id(),
        scope,
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &capability_signer(parent_kp)).unwrap()
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_child_grant_without_delegate_on_covering_parent_grant() {
    use super::tests::subject_signer;
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![
        make_grant("srv-a", "tool-x", vec![Operation::Invoke]),
        make_grant("srv-b", "delegator-only", vec![Operation::Delegate]),
    ]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
    assert!(err
        .to_string()
        .contains("not covered by a parent grant that authorizes delegation"));
}

// The mint helper is always available, including without the delegation feature.
mod parent_authority {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        capability_signer, compute_attenuation_witness, direct_body, make_grant, make_scope,
        scope_hash, security_binding, Arc, AttenuationProof, CapabilityToken,
        CapabilityTokenAttenuationBody, CapabilityTokenBody, ChioScope, Error, Keypair, Operation,
    };
    use crate::capability::attenuation::{
        delegate, validate_delegation_chain, validate_delegation_chain_with_trust_root,
        Attenuation, DelegationLink, DelegationLinkBody, DelegationParent, ScopeHash,
    };
    use crate::capability::tests::{delegator_keys, subject_signer};
    use crate::capability::token::CHIO_CAPABILITY_SCHEMA;
    use crate::crypto::{
        sign_wrapped_for_identity, AuthorityRole, PublicKey, RoleSigner, Signer, SigningMessage,
        SigningOutcome,
    };
    use crate::delegation_receipt::{DelegationReceipt, ScopeAttenuation};
    use crate::error::Result;

    const MULTI_HOP: &str =
        "multi-hop attenuated delegation chains require per-hop child-scope witnesses";

    fn scope(limit: u32) -> ChioScope {
        let mut grant = make_grant("srv", "tool", vec![Operation::Invoke, Operation::Delegate]);
        grant.max_invocations = Some(limit);
        make_scope(vec![grant])
    }

    // Re-sign one hop while preserving the other links and their exact keys.
    fn ancestor(index: usize) -> Arc<Keypair> {
        Arc::new(Keypair::from_seed(&[u8::try_from(40 + index).unwrap(); 32]))
    }

    struct CountingSubject {
        key: Arc<Keypair>,
        calls: AtomicUsize,
    }

    impl Signer for CountingSubject {
        fn public_key(&self) -> Result<PublicKey> {
            Ok(self.key.public_key())
        }

        fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Signer::sign(self.key.as_ref(), message)
        }
    }

    struct Fixture {
        issuer: Arc<Keypair>,
        subject: Arc<Keypair>,
        delegatee: PublicKey,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                issuer: Arc::new(Keypair::generate()),
                subject: Arc::new(Keypair::generate()),
                delegatee: Keypair::generate().public_key(),
            }
        }

        fn body(&self) -> CapabilityTokenBody {
            CapabilityTokenBody {
                scope: scope(4),
                ..direct_body(&self.issuer, &self.subject)
            }
        }

        fn plain(&self) -> Result<CapabilityToken> {
            CapabilityToken::sign(self.body(), &capability_signer(&self.issuer))
        }

        fn proven(&self, authorized: &ChioScope) -> Result<CapabilityToken> {
            let body = self.body();
            let attenuation_proof = AttenuationProof {
                parent_scope_hash: scope_hash(authorized)?,
                child_scope_hash: scope_hash(&body.scope)?,
                normalized_subset_proof: compute_attenuation_witness(authorized, &body.scope)?,
            };
            CapabilityToken::sign_attenuated(
                CapabilityTokenAttenuationBody {
                    body,
                    caveats: vec![],
                    scope_attenuations: vec![],
                    attenuation_proof,
                    budget_share_bps: None,
                },
                &capability_signer(&self.issuer),
            )
        }

        // Incoming signed evidence may violate rules that local issuance enforces.
        // Wrap the exact altered body and independently verify every signature.
        fn resign(&self, token: &mut CapabilityToken) -> Result<()> {
            let issuer = self.issuer.public_key();
            let (outcome, _) = sign_wrapped_for_identity(
                &capability_signer(&self.issuer),
                &issuer,
                CHIO_CAPABILITY_SCHEMA,
                &token.signing_body(),
            )?;
            token.signature = outcome.signature;
            assert!(token.verify_signature(&issuer)?);
            validate_delegation_chain(
                &token.delegation_chain,
                None,
                &issuer.id(),
                token.keys.as_ref(),
            )
        }

        fn linked(
            &self,
            mut token: CapabilityToken,
            hashes: &[&ScopeHash],
        ) -> Result<CapabilityToken> {
            let mut keys = Vec::new();
            let mut delegator = ancestor(0);
            for (index, &hash) in hashes.iter().enumerate() {
                let next = if index + 1 == hashes.len() {
                    self.subject.clone()
                } else {
                    ancestor(index + 1)
                };
                let body = DelegationLinkBody {
                    capability_id: format!("ancestor-{index}"),
                    delegator: delegator.public_key().id(),
                    delegatee: next.public_key().id(),
                    attenuations: vec![],
                    timestamp: 8 + u64::try_from(index).unwrap(),
                    scope_hash: hash.clone(),
                    aggregate_budget: None,
                    cumulative_approval: None,
                };
                token
                    .delegation_chain
                    .push(DelegationLink::sign(body, &subject_signer(&delegator))?);
                keys.push(delegator.public_key());
                delegator = next;
            }
            let keys = delegator_keys(&keys);
            if token.attenuation_proof.is_none() {
                return CapabilityToken::sign_with_keys(
                    token.body(),
                    keys,
                    &capability_signer(&self.issuer),
                );
            }
            token.keys = Some(keys);
            self.resign(&mut token)?;
            Ok(token)
        }

        fn mint(
            &self,
            token: &CapabilityToken,
            issuer_key: &PublicKey,
            trusted_scope_hash: &ScopeHash,
            child_scope: &ChioScope,
            attenuation: ScopeAttenuation,
        ) -> Result<DelegationReceipt> {
            let backend = Arc::new(CountingSubject {
                key: self.subject.clone(),
                calls: AtomicUsize::new(0),
            });
            let result = delegate(
                DelegationParent {
                    token,
                    issuer_key,
                    trusted_scope_hash,
                },
                child_scope,
                &RoleSigner::new(AuthorityRole::Subject, backend.clone()),
                &self.delegatee,
                attenuation,
                15,
                [7; 16],
            );
            let calls = backend.calls.load(Ordering::SeqCst);
            match &result {
                Err(_) => assert_eq!(calls, 0, "a refused mint reached the Subject signer"),
                Ok(receipt) => {
                    assert_eq!(calls, 1);
                    assert!(receipt
                        .link
                        .verify_signature(&self.subject.public_key())
                        .unwrap());
                    assert_eq!(receipt.link.scope_hash, scope_hash(&token.scope).unwrap());
                    assert_eq!(receipt.link.delegatee, self.delegatee.id());
                }
            }
            result
        }

        fn extend(
            &self,
            token: &CapabilityToken,
            trusted: &ScopeHash,
        ) -> Result<DelegationReceipt> {
            self.mint(
                token,
                &self.issuer.public_key(),
                trusted,
                &scope(4),
                ScopeAttenuation::empty(),
            )
        }
    }

    #[test]
    fn delegate_plain_parent_requires_trusted_scope_and_issuer() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let token = f.plain()?;
        assert!(matches!(
            f.extend(&token, &scope_hash(&scope(1))?),
            Err(Error::AttenuationViolation { reason })
                if reason == "plain parent scope does not match trusted scope hash"
        ));
        assert!(matches!(
            f.mint(
                &token,
                &Keypair::generate().public_key(),
                &trusted,
                &scope(4),
                ScopeAttenuation::empty()
            ),
            Err(Error::SignerKeyMismatch)
        ));
        f.extend(&token, &trusted)?;
        Ok(())
    }

    #[test]
    fn delegate_direct_proof_requires_the_authorized_pre_attenuation_scope() -> Result<()> {
        let f = Fixture::new();
        let authorized = scope(8);
        let trusted = scope_hash(&authorized)?;
        let token = f.proven(&authorized)?;
        assert!(token.verify_signature(&f.issuer.public_key())?);
        token.validate_chain_binding(&trusted)?;
        assert!(matches!(
            f.extend(&token, &scope_hash(&scope(1))?),
            Err(Error::AttenuationViolation { reason })
                if reason.contains("does not match trust-root scope hash")
        ));
        let receipt = f.mint(
            &token,
            &f.issuer.public_key(),
            &trusted,
            &scope(2),
            ScopeAttenuation::empty(),
        )?;
        assert_ne!(receipt.link.scope_hash, trusted);
        Ok(())
    }

    #[test]
    fn delegate_rejects_proof_from_a_different_signed_predecessor() -> Result<()> {
        let f = Fixture::new();
        let authorized = scope_hash(&scope(1))?;
        // The witness proves 8 -> 4, but the actual predecessor only granted 1.
        let token = f.linked(f.proven(&scope(8))?, &[&authorized])?;
        validate_delegation_chain_with_trust_root(
            &token.delegation_chain,
            None,
            &authorized,
            &f.issuer.public_key().id(),
            token.keys.as_ref(),
        )?;
        assert!(matches!(
            f.extend(&token, &authorized),
            Err(Error::AttenuationViolation { reason })
                if reason.contains("does not match last delegation link scope_hash")
        ));
        Ok(())
    }

    #[test]
    fn delegate_checks_first_link_anchor_before_refusing_multi_hop_attenuation() -> Result<()> {
        let f = Fixture::new();
        let authorized = scope(8);
        let trusted = scope_hash(&authorized)?;
        let one = f.linked(f.proven(&authorized)?, &[&trusted])?;
        one.validate_chain_binding(&trusted)?;
        assert!(matches!(
            f.extend(&one, &scope_hash(&scope(1))?),
            Err(Error::DelegationChainBroken { reason })
                if reason.contains("link 0 scope_hash does not match trust root scope hash")
        ));
        let two = f.linked(f.proven(&authorized)?, &[&trusted, &trusted])?;
        two.validate_chain_binding(&trusted)?;
        for parent in [&one, &two] {
            assert!(matches!(f.extend(parent, &trusted),
                Err(Error::DelegationChainBroken { reason }) if reason == MULTI_HOP));
        }
        Ok(())
    }

    #[test]
    fn delegate_plain_pass_through_binds_every_link_and_the_final_scope() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let other = scope_hash(&scope(8))?;
        let valid = f.linked(f.plain()?, &[&trusted, &trusted, &trusted])?;
        assert!(!valid.requires_chain_binding());
        let receipt = f.extend(&valid, &trusted)?;
        assert_eq!(receipt.parent_chain.len(), 3);

        let mut changed = valid.clone();
        let mut middle = valid.delegation_chain[1].body();
        middle.scope_hash = other;
        changed.delegation_chain[1] = DelegationLink::sign(middle, &subject_signer(&ancestor(1)))?;
        f.resign(&mut changed)?;
        assert!(matches!(
            f.extend(&changed, &trusted),
            Err(Error::DelegationChainBroken { reason })
                if reason == "plain delegation link 1 does not match trusted scope hash"
        ));
        let mut forged = valid;
        forged.scope = scope(8);
        f.resign(&mut forged)?;
        assert!(matches!(
            f.mint(&forged, &f.issuer.public_key(), &trusted, &scope(8), ScopeAttenuation::empty()),
            Err(Error::AttenuationViolation { reason })
                if reason == "plain parent scope does not match trusted scope hash"
        ));
        Ok(())
    }

    #[test]
    fn delegate_refuses_an_attenuated_link_in_a_plain_parent() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let mut token = f.linked(f.plain()?, &[&trusted])?;
        f.extend(&token, &trusted)?;
        let mut hop = token.delegation_chain[0].body();
        hop.attenuations
            .push(Attenuation::ShortenExpiry { new_expires_at: 20 });
        token.delegation_chain[0] = DelegationLink::sign(hop, &subject_signer(&ancestor(0)))?;
        f.resign(&mut token)?;
        assert!(!token.requires_chain_binding());
        assert!(matches!(f.extend(&token, &trusted),
            Err(Error::DelegationChainBroken { reason }) if reason == MULTI_HOP));
        Ok(())
    }

    #[test]
    fn delegate_refuses_implicit_and_declared_narrowing_after_a_link() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let token = f.linked(f.plain()?, &[&trusted])?;
        let mint = |child: &ChioScope, attenuation| {
            f.mint(&token, &f.issuer.public_key(), &trusted, child, attenuation)
        };
        let expiry = |at| ScopeAttenuation {
            child_expires_at: Some(at),
            ..ScopeAttenuation::empty()
        };
        mint(&scope(4), expiry(20))?;
        assert!(matches!(
            mint(&scope(2), ScopeAttenuation::empty()),
            Err(Error::DelegationChainBroken { reason }) if reason == MULTI_HOP
        ));
        for attenuation in [
            expiry(19),
            ScopeAttenuation::from_steps(vec![Attenuation::ShortenExpiry { new_expires_at: 20 }]),
            ScopeAttenuation {
                budget_share_bps: Some(10_000),
                ..ScopeAttenuation::empty()
            },
            ScopeAttenuation {
                budget_share_bps: Some(5_000),
                ..ScopeAttenuation::empty()
            },
        ] {
            assert!(matches!(mint(&scope(4), attenuation),
                Err(Error::DelegationChainBroken { reason }) if reason == MULTI_HOP));
        }
        Ok(())
    }

    #[test]
    fn delegate_refuses_to_drop_a_signed_security_binding() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let plain = f.plain()?;
        f.extend(&plain, &trusted)?;
        let binding = security_binding(&f.issuer);
        let bound = CapabilityToken::sign_with_security_binding(
            plain.body(),
            binding.clone(),
            &capability_signer(&f.issuer),
        )?;
        assert!(bound.verify_signature(&f.issuer.public_key())?);
        assert_eq!(bound.security_binding()?, Some(binding));
        assert!(matches!(f.extend(&bound, &trusted),
            Err(Error::AttenuationViolation { reason })
                if reason == "delegation cannot preserve the parent security binding"));
        Ok(())
    }

    #[test]
    fn delegate_parent_issuance_cannot_precede_a_valid_last_link() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let mut token = f.linked(f.plain()?, &[&trusted])?;
        token.issued_at = 8;
        f.resign(&mut token)?;
        f.extend(&token, &trusted)?;
        token.issued_at = 7;
        f.resign(&mut token)?;
        assert!(matches!(f.extend(&token, &trusted),
            Err(Error::DelegationChainBroken { reason })
                if reason == "parent capability was issued before its final delegation link"));
        Ok(())
    }

    #[test]
    fn delegate_checks_parent_lifetime_before_signing() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let mut body = f.body();
        body.issued_at = 16;
        let future = CapabilityToken::sign(body, &capability_signer(&f.issuer))?;
        assert!(matches!(
            f.extend(&future, &trusted),
            Err(Error::CapabilityNotYetValid { not_before: 16 })
        ));
        let mut body = f.body();
        body.expires_at = 15;
        let expired = CapabilityToken::sign(body, &capability_signer(&f.issuer))?;
        assert!(matches!(f.extend(&expired, &trusted),
            Err(Error::AttenuationViolation { reason }) if reason == "signed_at 15 is at or beyond parent expires_at 15"));
        Ok(())
    }

    #[test]
    fn delegate_child_must_expire_strictly_after_signing() -> Result<()> {
        let f = Fixture::new();
        let trusted = scope_hash(&scope(4))?;
        let token = f.plain()?;
        let mint = |at| {
            f.mint(
                &token,
                &f.issuer.public_key(),
                &trusted,
                &scope(4),
                ScopeAttenuation {
                    child_expires_at: Some(at),
                    ..ScopeAttenuation::empty()
                },
            )
        };
        for at in [14, 15] {
            assert!(
                matches!(mint(at), Err(Error::AttenuationViolation { reason })
                if reason == format!("child expires_at {at} must be after signed_at 15"))
            );
        }
        mint(16)?;
        Ok(())
    }
}
