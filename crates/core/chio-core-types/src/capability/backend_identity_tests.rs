//! Pinned capability issuers must survive a selector change during signing.
use super::aggregate_invocation::{
    AggregateBudgetRootBinding, AggregateBudgetRootBindingBody, AGGREGATE_BUDGET_ROOT_SCHEMA,
};
use super::attenuation::scope_hash;
use super::caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA};
use super::cumulative_approval::{
    CumulativeApprovalRootBinding, CumulativeApprovalRootBindingBody,
    CUMULATIVE_APPROVAL_ROOT_SCHEMA,
};
use super::scope::{ChioScope, MonetaryAmount};
use super::token::{CapabilityToken, CapabilityTokenBody};
use crate::crypto::{
    AuthorityRole, Keypair, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use crate::error::{Error, Result};
use alloc::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A signer that reports `original` as its identity and then, per `fault`,
/// returns a faithful outcome or one that names or uses another key.
struct IdentitySigner {
    original: Arc<Keypair>,
    replacement: Keypair,
    fault: u8,
    sign_calls: AtomicUsize,
}

impl IdentitySigner {
    fn new(fault: u8) -> Self {
        Self {
            original: Arc::new(Keypair::from_seed(&[71; 32])),
            replacement: Keypair::from_seed(&[72; 32]),
            fault,
            sign_calls: AtomicUsize::new(0),
        }
    }
}

impl Signer for IdentitySigner {
    fn public_key(&self) -> Result<PublicKey> {
        if self.fault == 5 && self.sign_calls.load(Ordering::SeqCst) != 0 {
            return Ok(self.replacement.public_key());
        }
        Ok(self.original.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        let mut outcome = Signer::sign(self.original.as_ref(), message)?;
        match self.fault {
            0 => {}
            // Names another key over the original key's signature.
            1 => outcome.public_key = self.replacement.public_key(),
            // A consistent outcome from another key. In case 5 the
            // post-signing selector read also reports the replacement.
            2 | 5 => outcome = Signer::sign(&self.replacement, message)?,
            // Another key's signature under the original key.
            3 => outcome.signature = Signer::sign(&self.replacement, message)?.signature,
            _ => return Err(Error::InvalidSignature("original signer retired".into())),
        }
        Ok(outcome)
    }
}

/// JSON of a signed artifact with its top-level `signature` removed.
/// Hedged signing gives a fresh signature each time.
fn unsigned_json(bytes: &[u8]) -> Result<serde_json::Value> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes)?;
    let removed = value
        .as_object_mut()
        .and_then(|object| object.remove("signature"));
    assert!(removed.is_some(), "signed artifact has no signature member");
    Ok(value)
}

fn sign(artifact: u8, signer: &RoleSigner, issuer: &PublicKey) -> Result<(Vec<u8>, bool)> {
    let body = CapabilityTokenBody {
        id: "cap-atomic-identity".into(),
        issuer: issuer.id(),
        subject: Keypair::from_seed(&[73; 32]).public_key().id(),
        scope: ChioScope::default(),
        issued_at: 10,
        expires_at: 100,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    match artifact {
        0 | 1 => {
            let token = if artifact == 0 {
                CapabilityToken::sign(body, signer)?
            } else {
                CapabilityToken::sign_with_security_binding(
                    body,
                    CapabilitySecurityBinding {
                        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
                        tenant_id: "tenant".into(),
                        lineage_id: "lineage".into(),
                        session_id: "session".into(),
                        principal_id: "principal".into(),
                        isolation_epoch_id: "epoch".into(),
                        context_generation: 1,
                        workload_id: "workload".into(),
                        server_id: "server".into(),
                        workload_signer_public_key: issuer.to_text(),
                    },
                    signer,
                )?
            };
            Ok((
                crate::canonical_json_bytes(&token)?,
                token.verify_signature(issuer)?,
            ))
        }
        2 => {
            let root = AggregateBudgetRootBinding::sign(
                AggregateBudgetRootBindingBody {
                    schema: AGGREGATE_BUDGET_ROOT_SCHEMA.into(),
                    root_capability_id: body.id,
                    root_capability_hash: "ab".repeat(32),
                    root_issuer: issuer.id(),
                    root_subject: body.subject,
                    max_invocations: 1,
                    root_expires_at: body.expires_at,
                    root_scope_hash: scope_hash(&body.scope)?,
                },
                signer,
            )?;
            Ok((
                crate::canonical_json_bytes(&root)?,
                root.verify_signature(issuer)?,
            ))
        }
        _ => {
            let root = CumulativeApprovalRootBinding::sign(
                CumulativeApprovalRootBindingBody {
                    schema: CUMULATIVE_APPROVAL_ROOT_SCHEMA.into(),
                    signer_key_epoch: 1,
                    root_capability_id: body.id,
                    root_capability_hash: "ab".repeat(32),
                    root_issuer: issuer.id(),
                    root_subject: body.subject,
                    root_scope_hash: scope_hash(&body.scope)?,
                    root_grant_hash: "cd".repeat(32),
                    approval_budget_id: "budget".into(),
                    approval_budget_epoch: 1,
                    threshold: MonetaryAmount {
                        currency: "USD".into(),
                        units: 100,
                    },
                    root_expires_at: body.expires_at,
                },
                signer,
            )?;
            Ok((
                crate::canonical_json_bytes(&root)?,
                root.verify_signature(issuer)?,
            ))
        }
    }
}

#[test]
fn capability_and_budget_roots_use_the_original_atomic_identity() -> Result<()> {
    for artifact in 0..=3 {
        let signer = Arc::new(IdentitySigner::new(0));
        let pin = signer.original.public_key();
        let role_signer = RoleSigner::new(AuthorityRole::Capability, signer.clone());
        let expected = sign(
            artifact,
            &super::tests::capability_signer(&signer.original),
            &pin,
        )?;
        assert!(
            expected.1,
            "invalid reference signature for artifact {artifact}"
        );
        let actual = sign(artifact, &role_signer, &pin)?;
        assert!(
            actual.1,
            "artifact {artifact} returned an invalid signature"
        );
        assert_eq!(
            unsigned_json(&actual.0)?,
            unsigned_json(&expected.0)?,
            "artifact {artifact} changed signed bytes"
        );
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[test]
fn capability_and_budget_roots_reject_mismatched_atomic_results() {
    for artifact in 0..=3 {
        for fault in 1..=3 {
            let signer = Arc::new(IdentitySigner::new(fault));
            let pin = signer.original.public_key();
            let role_signer = RoleSigner::new(AuthorityRole::Capability, signer.clone());
            assert!(
                match (fault, sign(artifact, &role_signer, &pin)) {
                    (1 | 2, Err(Error::SignerKeyMismatch)) => true,
                    (3, Err(Error::SigningFailed(reason))) =>
                        reason == "signer returned a signature that does not verify under its reported key",
                    _ => false,
                },
                "artifact {artifact}, fault {fault}"
            );
            assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn token_and_budget_roots_bind_the_pre_signing_key_across_rotation() {
    for artifact in 0..=3 {
        let backend = Arc::new(IdentitySigner::new(5));
        let pin = backend.original.public_key();
        let signer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
        assert!(
            matches!(
                sign(artifact, &signer, &pin),
                Err(Error::InvalidPublicKey(reason)) if reason == "signer identity does not match the requested key"
            ),
            "artifact {artifact}"
        );
        assert_eq!(backend.sign_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            backend.public_key().ok(),
            Some(backend.replacement.public_key())
        );
    }
}

#[test]
fn capability_and_budget_roots_refuse_a_retired_original_signer() {
    for artifact in 0..=3 {
        let signer = Arc::new(IdentitySigner::new(4));
        let pin = signer.original.public_key();
        let role_signer = RoleSigner::new(AuthorityRole::Capability, signer.clone());
        assert!(
            matches!(sign(artifact, &role_signer, &pin), Err(Error::InvalidSignature(reason)) if reason == "original signer retired"),
            "artifact {artifact} accepted a replacement signer"
        );
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn token_and_budget_roots_reject_wrong_role_or_identity_before_signing() {
    for artifact in 0..=3 {
        let backend = Arc::new(IdentitySigner::new(0));
        let pin = backend.original.public_key();
        let wrong_role = RoleSigner::new(AuthorityRole::Subject, backend.clone());
        assert!(
            matches!(
                sign(artifact, &wrong_role, &pin),
                Err(Error::RoleRefusedSchema {
                    role: AuthorityRole::Subject
                })
            ),
            "artifact {artifact}"
        );
        let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
        assert!(
            matches!(
                sign(artifact, &issuer, &backend.replacement.public_key()),
                Err(Error::SignerKeyMismatch)
            ),
            "artifact {artifact}"
        );
        assert_eq!(backend.sign_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn attenuated_issuance_checks_exact_delegator_keys_before_signing() -> Result<()> {
    use super::attenuation::{
        compute_attenuation_witness, AttenuationProof, DelegationLink, DelegationLinkBody,
    };
    use super::tests::{delegator_keys, subject_signer};
    use super::token::CapabilityTokenAttenuationBody;
    use crate::crypto::KeySet;

    let backend = Arc::new(IdentitySigner::new(0));
    let pin = backend.original.public_key();
    let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
    let parent = Arc::new(Keypair::from_seed(&[74; 32]));
    let leaf = Keypair::from_seed(&[75; 32]).public_key();
    let scope = issuance_preflight::capped_scope(8);
    let hash = scope_hash(&scope)?;
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "parent".into(),
            delegator: parent.public_key().id(),
            delegatee: leaf.id(),
            attenuations: Vec::new(),
            timestamp: 10,
            scope_hash: hash.clone(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&parent),
    )?;
    let body = CapabilityTokenAttenuationBody {
        body: CapabilityTokenBody {
            id: "child".into(),
            issuer: pin.id(),
            subject: leaf.id(),
            scope: scope.clone(),
            issued_at: 10,
            expires_at: 100,
            delegation_chain: vec![link],
            aggregate_invocation_budget: None,
        },
        caveats: Vec::new(),
        scope_attenuations: Vec::new(),
        attenuation_proof: AttenuationProof {
            parent_scope_hash: hash.clone(),
            child_scope_hash: hash,
            normalized_subset_proof: compute_attenuation_witness(&scope, &scope)?,
        },
        budget_share_bps: Some(5_000),
    };
    assert!(matches!(
        CapabilityToken::sign_attenuated(body.clone(), &issuer),
        Err(Error::InvalidKeyId(_))
    ));
    for keys in [
        KeySet::default(),
        delegator_keys(core::slice::from_ref(&leaf)),
        delegator_keys(&[parent.public_key(), leaf]),
        delegator_keys(&[parent.public_key(), pin.clone()]),
    ] {
        assert!(matches!(
            CapabilityToken::sign_attenuated_with_keys(body.clone(), keys, &issuer),
            Err(Error::InvalidKeyId(_))
        ));
    }
    assert_eq!(backend.sign_calls.load(Ordering::SeqCst), 0);
    let keys = delegator_keys(&[parent.public_key()]);
    let token = CapabilityToken::sign_attenuated_with_keys(body, keys.clone(), &issuer)?;
    assert_eq!(backend.sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(token.keys.as_ref(), Some(&keys));
    assert!(token.verify_signature(&pin)?);
    let restored: CapabilityToken = serde_json::from_slice(&crate::canonical_json_bytes(&token)?)?;
    assert_eq!(restored.keys.as_ref(), Some(&keys));
    assert!(restored.verify_signature(&pin)?);
    restored.validate_chain_binding(&scope_hash(&scope)?)?;
    super::attenuation::validate_delegation_chain(
        &restored.delegation_chain,
        Some(1),
        &pin.id(),
        restored.keys.as_ref(),
    )?;
    Ok(())
}

mod issuance_preflight {
    use super::super::attenuation::{
        compute_attenuation_witness, Attenuation, AttenuationProof, DelegationLink,
        DelegationLinkBody,
    };
    use super::super::scope::{Operation, ToolGrant};
    use super::super::tests::{capability_signer, delegator_keys, subject_signer};
    use super::super::token::CapabilityTokenAttenuationBody;
    use super::*;
    use crate::crypto::KeySet;

    fn hop(
        from: &Arc<Keypair>,
        to: &PublicKey,
        id: &str,
        timestamp: u64,
    ) -> Result<DelegationLink> {
        scoped_hop(from, to, id, timestamp, &capped_scope(8), Vec::new())
    }

    fn scoped_hop(
        from: &Arc<Keypair>,
        to: &PublicKey,
        id: &str,
        timestamp: u64,
        parent_scope: &ChioScope,
        attenuations: Vec<Attenuation>,
    ) -> Result<DelegationLink> {
        let link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: id.into(),
                delegator: from.public_key().id(),
                delegatee: to.id(),
                attenuations,
                timestamp,
                scope_hash: scope_hash(parent_scope)?,
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &subject_signer(from),
        )?;
        assert!(link.verify_signature(&from.public_key())?);
        Ok(link)
    }

    fn direct(subject: &PublicKey) -> CapabilityTokenBody {
        CapabilityTokenBody {
            id: "child".into(),
            issuer: IdentitySigner::new(0).original.public_key().id(),
            subject: subject.id(),
            scope: ChioScope::default(),
            issued_at: 20,
            expires_at: 100,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        }
    }

    #[derive(Clone, Copy)]
    enum Expected {
        Signed,
        Chain(&'static str),
        Violation(&'static str),
    }

    // Independent counters for each constructor. Link and root signatures are
    // made before entering this helper, outside the outer signer's counter.
    fn check(
        body: &CapabilityTokenBody,
        keys: Option<&KeySet>,
        expected: [Expected; 2],
    ) -> Result<()> {
        let [plain, attenuated] = expected;
        check_one(body, keys, None, plain)?;
        check_one(body, keys, Some((&body.scope, Vec::new())), attenuated)
    }

    fn check_one(
        body: &CapabilityTokenBody,
        keys: Option<&KeySet>,
        proof: Option<(&ChioScope, Vec<Attenuation>)>,
        outcome: Expected,
    ) -> Result<()> {
        let is_attenuated = proof.is_some();
        let backend = Arc::new(IdentitySigner::new(0));
        let pin = backend.original.public_key();
        assert_eq!(body.issuer, pin.id());
        let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
        let result = if let Some((parent, scope_attenuations)) = proof {
            let attenuated = CapabilityTokenAttenuationBody {
                body: body.clone(),
                caveats: Vec::new(),
                scope_attenuations,
                attenuation_proof: AttenuationProof {
                    parent_scope_hash: scope_hash(parent)?,
                    child_scope_hash: scope_hash(&body.scope)?,
                    normalized_subset_proof: compute_attenuation_witness(parent, &body.scope)?,
                },
                budget_share_bps: None,
            };
            match keys {
                None => CapabilityToken::sign_attenuated(attenuated, &issuer),
                Some(table) => {
                    CapabilityToken::sign_attenuated_with_keys(attenuated, table.clone(), &issuer)
                }
            }
        } else {
            match keys {
                None => CapabilityToken::sign(body.clone(), &issuer),
                Some(table) => {
                    CapabilityToken::sign_with_keys(body.clone(), table.clone(), &issuer)
                }
            }
        };
        assert_eq!(
            backend.sign_calls.load(Ordering::SeqCst),
            usize::from(matches!(outcome, Expected::Signed)),
            "attenuated={is_attenuated}"
        );
        match outcome {
            Expected::Signed => {
                let token = result?;
                assert_eq!(token.keys.as_ref(), keys);
                assert_eq!(token.attenuation_proof.is_some(), is_attenuated);
                assert_eq!(token.requires_chain_binding(), is_attenuated);
                assert!(token.verify_signature(&pin)?);
            }
            Expected::Chain(want) => assert!(
                matches!(&result, Err(Error::DelegationChainBroken { reason }) if reason == want),
                "attenuated={is_attenuated}, expected {want}, got {:?}",
                result.err()
            ),
            Expected::Violation(want) => assert!(
                matches!(&result, Err(Error::AttenuationViolation { reason }) if reason == want),
                "attenuated={is_attenuated}, expected {want}, got {:?}",
                result.err()
            ),
        }
        Ok(())
    }

    #[test]
    fn exact_keys_do_not_authorize_bad_hops_or_wrong_subject() -> Result<()> {
        use Expected::{Chain, Signed};
        let a = Arc::new(Keypair::from_seed(&[74; 32]));
        let b = Arc::new(Keypair::from_seed(&[75; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[a.public_key()]);
        let mut body = direct(&b.public_key());
        body.scope = capped_scope(8);
        body.delegation_chain
            .push(hop(&a, &b.public_key(), "parent", 10)?);
        check(&body, Some(&keys), [Signed, Signed])?;

        let mut bad = body.clone();
        bad.delegation_chain[0].signature = hop(&a, &b.public_key(), "other", 10)?.signature;
        assert!(!bad.delegation_chain[0].verify_signature(&a.public_key())?);
        check(
            &bad,
            Some(&keys),
            [Chain("signature invalid at link index 0"); 2],
        )?;
        body.subject = leaf.id();
        check(
            &body,
            Some(&keys),
            [Chain("final delegatee does not match token subject"); 2],
        )?;

        let keys = delegator_keys(&[a.public_key(), b.public_key()]);
        body.delegation_chain.push(hop(&b, &leaf, "middle", 20)?);
        check(
            &body,
            Some(&keys),
            [
                Signed,
                Chain(
                    "multi-hop attenuated delegation chains require per-hop child-scope witnesses",
                ),
            ],
        )?;
        let mut bad = body.clone();
        bad.delegation_chain[1].signature = hop(&b, &leaf, "other", 20)?.signature;
        check(
            &bad,
            Some(&keys),
            [Chain("signature invalid at link index 1"); 2],
        )?;
        let mut bad = body.clone();
        bad.delegation_chain[0] = hop(
            &a,
            &Keypair::from_seed(&[77; 32]).public_key(),
            "parent",
            10,
        )?;
        check(
            &bad,
            Some(&keys),
            [Chain("link 1 delegator does not match link 0 delegatee"); 2],
        )?;
        body.delegation_chain[1] = hop(&b, &leaf, "middle", 9)?;
        check(
            &body,
            Some(&keys),
            [Chain("link 1 timestamp (9) precedes link 0 timestamp (10)"); 2],
        )
    }

    #[test]
    fn exact_keys_do_not_authorize_invalid_issuance_time_or_id() -> Result<()> {
        use Expected::{Chain, Signed, Violation};
        let parent = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[75; 32]).public_key();
        let keys = delegator_keys(&[parent.public_key()]);
        let mut body = direct(&leaf);
        body.scope = capped_scope(8);
        body.delegation_chain
            .push(hop(&parent, &leaf, "parent", 20)?);
        check(&body, Some(&keys), [Signed, Signed])?;
        let mut early = body.clone();
        early.issued_at = 19;
        check(
            &early,
            Some(&keys),
            [Chain("token issuance precedes final delegation link"); 2],
        )?;
        for expiry in [19, 20] {
            let mut expired = body.clone();
            expired.expires_at = expiry;
            check(
                &expired,
                Some(&keys),
                [Violation("capability issuance must precede expiry"); 2],
            )?;
        }
        body.id.clear();
        check(
            &body,
            Some(&keys),
            [Violation("capability id must not be empty"); 2],
        )
    }

    #[test]
    fn valid_inner_signature_cannot_bypass_direct_root_checks_before_outer_signing() -> Result<()> {
        use Expected::{Signed, Violation};
        let key = IdentitySigner::new(0).original;
        let signer = capability_signer(&key);
        let subject = Keypair::from_seed(&[75; 32]).public_key();
        let root = CapabilityToken::sign_aggregate_family_root(direct(&subject), 6, &signer)?;
        assert!(root.verify_signature(&key.public_key())?);
        let mut body = root.body();
        check(&body, None, [Signed, Signed])?;
        let mut changed_max = body.clone();
        let budget = changed_max
            .aggregate_invocation_budget
            .as_mut()
            .ok_or_else(|| Error::InvalidSignature("missing test budget".into()))?;
        budget.max_invocations += 1;
        check(
            &changed_max,
            None,
            [Violation("aggregate budget maximum does not match its root binding"); 2],
        )?;

        let binding = body
            .aggregate_invocation_budget
            .as_mut()
            .and_then(|budget| budget.root_binding.as_mut())
            .ok_or_else(|| Error::InvalidSignature("missing test root binding".into()))?;
        binding.body.root_subject = Keypair::from_seed(&[76; 32]).public_key().id();
        *binding = AggregateBudgetRootBinding::sign(binding.body.clone(), &signer)?;
        assert!(binding.verify_signature(&key.public_key())?);
        check(
            &body,
            None,
            [Violation("aggregate budget root binding does not match the direct root token"); 2],
        )
    }

    pub(super) fn capped_scope(max_invocations: u32) -> ChioScope {
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "docs".into(),
                tool_name: "read".into(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: Vec::new(),
                max_invocations: Some(max_invocations),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        }
    }

    fn invoke_scope(max_invocations: u32) -> ChioScope {
        let mut scope = capped_scope(max_invocations);
        scope.grants[0].operations = vec![Operation::Invoke];
        scope
    }

    fn cap_step(max_invocations: u32) -> Attenuation {
        Attenuation::ReduceBudget {
            server_id: "docs".into(),
            tool_name: "read".into(),
            max_invocations,
        }
    }

    #[test]
    fn plain_equal_scope_requires_delegate_on_every_grant_before_signing() -> Result<()> {
        use Expected::{Signed, Violation};
        let holder = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[holder.public_key()]);
        let mut body = direct(&leaf);
        body.scope = invoke_scope(8);
        check(&body, None, [Signed; 2])?;

        let mut covered = capped_scope(8);
        let mut archive = covered.grants[0].clone();
        archive.tool_name = "archive".into();
        covered.grants.push(archive);
        let mut unrelated = covered.clone();
        unrelated.grants[0].operations = vec![Operation::Invoke];
        assert!(unrelated.authorizes_delegation());
        let mut reversed = unrelated.clone();
        reversed.grants.reverse();

        // Each signed link commits to the complete, unchanged child scope.
        // Omitting the identity proof must not change the authorization result.
        let missing = Violation("parent capability scope does not authorize delegation");
        for (scope, expected) in [
            (invoke_scope(8), missing),
            (ChioScope::default(), missing),
            (
                unrelated,
                Violation(
                    "tool grant 0 is not covered by a parent grant that authorizes delegation",
                ),
            ),
            (
                reversed,
                Violation(
                    "tool grant 1 is not covered by a parent grant that authorizes delegation",
                ),
            ),
            (covered, Signed),
        ] {
            body.scope = scope;
            body.delegation_chain = vec![scoped_hop(
                &holder,
                &leaf,
                "parent",
                10,
                &body.scope,
                vec![],
            )?];
            check(&body, Some(&keys), [expected; 2])?;
        }
        Ok(())
    }

    #[test]
    fn plain_chain_checks_all_hashes_and_steps_before_delegation_authority() -> Result<()> {
        use Expected::{Chain, Violation};
        let first = Arc::new(Keypair::from_seed(&[74; 32]));
        let middle = Arc::new(Keypair::from_seed(&[75; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let mut body = direct(&leaf);
        body.scope = invoke_scope(8);
        let keys = delegator_keys(&[first.public_key(), middle.public_key()]);
        body.delegation_chain = vec![
            scoped_hop(
                &first,
                &middle.public_key(),
                "first",
                10,
                &body.scope,
                vec![],
            )?,
            scoped_hop(&middle, &leaf, "second", 15, &invoke_scope(4), vec![])?,
        ];
        check_one(
            &body,
            Some(&keys),
            None,
            Chain("plain delegation link 1 does not match token scope hash"),
        )?;
        body.delegation_chain[1] = scoped_hop(&middle, &leaf, "second", 15, &body.scope, vec![])?;
        check_one(
            &body,
            Some(&keys),
            None,
            Violation("parent capability scope does not authorize delegation"),
        )?;

        let keys = delegator_keys(&[first.public_key()]);
        body.delegation_chain = vec![scoped_hop(
            &first,
            &leaf,
            "parent",
            10,
            &body.scope,
            vec![cap_step(8)],
        )?];
        check_one(
            &body,
            Some(&keys),
            None,
            Chain("plain delegation link 0 declares attenuation steps"),
        )
    }

    #[test]
    fn plain_single_hop_refuses_changed_leaf_and_even_redundant_signed_steps() -> Result<()> {
        use Expected::{Chain, Signed};
        let a = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[a.public_key()]);
        let parent = capped_scope(8);
        let mut body = direct(&leaf);
        body.scope = parent.clone();
        body.delegation_chain = vec![scoped_hop(&a, &leaf, "parent", 10, &parent, vec![])?];
        check_one(&body, Some(&keys), None, Signed)?;
        for limit in [4, 16] {
            let mut changed = body.clone();
            changed.scope = capped_scope(limit);
            check_one(
                &changed,
                Some(&keys),
                None,
                Chain("plain delegation link 0 does not match token scope hash"),
            )?;
        }

        // The grant already caps invocations at eight. Even a reflected, no-op
        // declaration must not take the plain pass-through path.
        for step in [
            cap_step(8),
            Attenuation::ShortenExpiry {
                new_expires_at: 100,
            },
        ] {
            body.delegation_chain = vec![scoped_hop(&a, &leaf, "parent", 10, &parent, vec![step])?];
            check_one(
                &body,
                Some(&keys),
                None,
                Chain("plain delegation link 0 declares attenuation steps"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn plain_repeated_delegator_checks_the_signed_middle_scope() -> Result<()> {
        use Expected::{Chain, Signed};
        let a = Arc::new(Keypair::from_seed(&[74; 32]));
        let b = Arc::new(Keypair::from_seed(&[75; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[a.public_key(), b.public_key()]);
        let scope = capped_scope(8);
        let mut body = direct(&leaf);
        body.scope = scope.clone();
        let first = scoped_hop(&a, &b.public_key(), "first", 10, &scope, vec![])?;
        let last = scoped_hop(&a, &leaf, "third", 14, &scope, vec![])?;
        for (middle, expected) in [
            (&scope, Signed),
            (
                &capped_scope(4),
                Chain("plain delegation link 1 does not match token scope hash"),
            ),
        ] {
            body.delegation_chain = vec![
                first.clone(),
                scoped_hop(&b, &a.public_key(), "second", 12, middle, vec![])?,
                last.clone(),
            ];
            check_one(&body, Some(&keys), None, expected)?;
        }
        Ok(())
    }

    #[test]
    fn linked_proof_requires_delegate_on_the_covering_grant_before_signing() -> Result<()> {
        use Expected::{Signed, Violation};
        let subject = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[subject.public_key()]);
        let mut body = direct(&leaf);
        body.scope = invoke_scope(4);

        // Direct issuance needs no delegation authority, even with a proof.
        let invoke_only = invoke_scope(8);
        check_one(&body, None, None, Signed)?;
        check_one(&body, None, Some((&invoke_only, vec![cap_step(4)])), Signed)?;

        let mut unrelated = invoke_only.clone();
        let mut other = capped_scope(8).grants.remove(0);
        other.tool_name = "archive".into();
        unrelated.grants.push(other);
        assert!(unrelated.authorizes_delegation());

        for (parent, expected) in [
            (
                &invoke_only,
                Violation("parent capability scope does not authorize delegation"),
            ),
            (
                &unrelated,
                Violation(
                    "tool grant 0 is not covered by a parent grant that authorizes delegation",
                ),
            ),
            (&capped_scope(8), Signed),
        ] {
            assert!(body.scope.is_subset_of(parent));
            body.delegation_chain =
                vec![scoped_hop(&subject, &leaf, "parent", 10, parent, vec![])?];
            check_one(&body, Some(&keys), Some((parent, vec![])), expected)?;
        }
        Ok(())
    }

    #[test]
    fn linked_proof_checks_both_budget_declarations_against_the_parent_before_signing() -> Result<()>
    {
        use Expected::{Signed, Violation};
        let subject = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[subject.public_key()]);
        let mut body = direct(&leaf);
        body.scope = invoke_scope(4);
        let refused = Violation("attenuation step raises max_invocations for docs:read to 16, above every covering parent cap");
        // All declarations are reflected by the child's actual cap of four.
        // Vary only one declaration at a time under the same parent cap.
        for (cap, link_cap, token_cap, expected) in [
            (8, 6, 4, Signed),
            (8, 16, 4, refused),
            (8, 6, 16, refused),
            (16, 16, 16, Signed),
        ] {
            let parent = capped_scope(cap);
            body.delegation_chain = vec![scoped_hop(
                &subject,
                &leaf,
                "parent",
                10,
                &parent,
                vec![cap_step(link_cap)],
            )?];
            check_one(
                &body,
                Some(&keys),
                Some((&parent, vec![cap_step(token_cap)])),
                expected,
            )?;
        }
        Ok(())
    }

    #[test]
    fn narrowing_proof_checks_signed_hop_and_token_expiry_steps_independently() -> Result<()> {
        use Expected::{Signed, Violation};
        let a = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[a.public_key()]);
        let parent = capped_scope(8);
        let mut body = direct(&leaf);
        body.scope = capped_scope(4);
        assert_ne!(scope_hash(&parent)?, scope_hash(&body.scope)?);
        let steps =
            |new_expires_at| vec![cap_step(4), Attenuation::ShortenExpiry { new_expires_at }];
        let link = |expiry| scoped_hop(&a, &leaf, "parent", 10, &parent, steps(expiry));
        let refused = Violation("declared ShortenExpiry step (99) is not reflected in the child; child expires_at 100 is later than the declared bound");
        body.delegation_chain = vec![link(100)?];
        check_one(&body, Some(&keys), Some((&parent, steps(100))), Signed)?;
        check_one(&body, Some(&keys), Some((&parent, steps(99))), refused)?;
        body.delegation_chain = vec![link(99)?];
        check_one(&body, Some(&keys), Some((&parent, steps(100))), refused)?;

        // An empty chain must not skip the token's declarations.
        body.delegation_chain.clear();
        check_one(&body, None, Some((&parent, steps(100))), Signed)?;
        check_one(&body, None, Some((&parent, steps(99))), refused)
    }

    #[test]
    fn cumulative_constructor_refuses_plain_family_and_invalid_parent_before_signing() -> Result<()>
    {
        use super::super::attenuation::DelegationParent;

        let backend = Arc::new(IdentitySigner::new(0));
        let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
        let pin = backend.original.public_key();
        let subject = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[subject.public_key()]);
        let policy = capped_scope(8);
        let anchor = scope_hash(&policy)?;
        let mut root = direct(&subject.public_key());
        root.id = "plain-root".into();
        root.scope = policy.clone();
        root.issued_at = 5;
        let root = CapabilityToken::sign(root, &capability_signer(&backend.original))?;
        assert!(root.verify_signature(&pin)?);
        let parent = DelegationParent {
            token: &root,
            issuer_key: &pin,
            trusted_scope_hash: &anchor,
        };
        let mut child = direct(&leaf);
        child.scope = policy.clone();
        child.expires_at = 90;
        let signed_link =
            |timestamp| scoped_hop(&subject, &leaf, "plain-root", timestamp, &policy, vec![]);
        child.delegation_chain = vec![signed_link(10)?];
        // An authentic pass-through is valid for the ordinary constructor.
        check_one(&child, Some(&keys), None, Expected::Signed)?;

        let attempt = |body, authority| {
            let result =
                CapabilityToken::sign_cumulative_descendant(body, keys.clone(), authority, &issuer);
            assert_eq!(backend.sign_calls.load(Ordering::SeqCst), 0);
            result
        };
        assert!(matches!(
            attempt(child.clone(), parent),
            Err(Error::AttenuationViolation { reason }) if reason == "cumulative descendant issuance requires bound root and child constraints"
        ));
        let other_pin = backend.replacement.public_key();
        assert!(matches!(
            attempt(
                child.clone(),
                DelegationParent {
                    issuer_key: &other_pin,
                    ..parent
                }
            ),
            Err(Error::SignerKeyMismatch)
        ));
        let other_anchor = scope_hash(&capped_scope(4))?;
        assert!(matches!(
            attempt(child.clone(), DelegationParent { trusted_scope_hash: &other_anchor, ..parent }),
            Err(Error::AttenuationViolation { reason }) if reason == "plain parent scope does not match trusted scope hash"
        ));
        child.delegation_chain = vec![signed_link(4)?];
        assert!(matches!(
            attempt(child, parent),
            Err(Error::CapabilityNotYetValid { not_before: 5 })
        ));
        Ok(())
    }

    fn cumulative_bodies(
        subject: &PublicKey,
        leaf: &PublicKey,
        authority: &RoleSigner,
    ) -> Result<(CapabilityTokenBody, CapabilityTokenBody)> {
        use super::super::cumulative_approval::bind_family_roots;
        use super::super::scope::Constraint;

        let mut policy = direct(subject);
        policy.id = "family-root".into();
        policy.issued_at = 5;
        policy.expires_at = 100;
        policy.scope = capped_scope(8);
        let [grant] = policy.scope.grants.as_mut_slice() else {
            return Err(Error::InvalidSignature("expected one test grant".into()));
        };
        grant
            .constraints
            .push(Constraint::RequireCumulativeApprovalAbove {
                threshold: MonetaryAmount {
                    units: 100,
                    currency: "USD".into(),
                },
                approval_budget_id: "budget-1".into(),
                approval_budget_epoch: 7,
                cumulative_approval_root_binding: None,
            });
        bind_family_roots(&mut policy, 0, authority)?;
        let mut child = direct(leaf);
        child.expires_at = 90;
        child.scope = policy.scope.clone();
        let [grant] = child.scope.grants.as_mut_slice() else {
            return Err(Error::InvalidSignature("expected one child grant".into()));
        };
        grant.operations = vec![Operation::Invoke];
        Ok((policy, child))
    }

    #[test]
    fn cumulative_issuance_refuses_unreflected_parent_before_child_signing() -> Result<()> {
        use super::super::attenuation::DelegationParent;
        use super::super::cumulative_approval::{
            cumulative_approval_delegation_marker, verify_cumulative_approval_constraints,
        };
        use super::super::token::CHIO_CAPABILITY_SCHEMA;
        use crate::crypto::{sign_wrapped_for_identity, verify_wrapped};

        let key = IdentitySigner::new(0).original;
        let pin = key.public_key();
        let authority = capability_signer(&key);
        let subject = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[subject.public_key()]);
        let (policy, mut child) = cumulative_bodies(&subject.public_key(), &leaf, &authority)?;
        let anchor = scope_hash(&policy.scope)?;
        let proof = AttenuationProof {
            parent_scope_hash: anchor.clone(),
            child_scope_hash: anchor.clone(),
            normalized_subset_proof: compute_attenuation_witness(&policy.scope, &policy.scope)?,
        };
        let link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: policy.id.clone(),
                delegator: subject.public_key().id(),
                delegatee: leaf.id(),
                attenuations: vec![],
                timestamp: 10,
                scope_hash: anchor.clone(),
                aggregate_budget: None,
                cumulative_approval: cumulative_approval_delegation_marker(&child.scope)?,
            },
            &subject_signer(&subject),
        )?;
        assert!(link.verify_signature(&subject.public_key())?);
        child.delegation_chain = vec![link];
        let reflected = CapabilityToken::sign_attenuated(
            CapabilityTokenAttenuationBody {
                body: policy,
                caveats: vec![],
                scope_attenuations: vec![Attenuation::ShortenExpiry {
                    new_expires_at: 100,
                }],
                attenuation_proof: proof,
                budget_share_bps: None,
            },
            &authority,
        )?;
        let trusted = core::slice::from_ref(&pin);
        let issue = |root: &CapabilityToken, calls: usize| {
            let backend = Arc::new(IdentitySigner::new(0));
            let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
            let parent = DelegationParent {
                token: root,
                issuer_key: &pin,
                trusted_scope_hash: &anchor,
            };
            let result = CapabilityToken::sign_cumulative_descendant(
                child.clone(),
                keys.clone(),
                parent,
                &issuer,
            );
            assert_eq!(backend.sign_calls.load(Ordering::SeqCst), calls);
            result
        };
        assert!(reflected.verify_signature(&pin)?);
        reflected.validate_chain_binding(&anchor)?;
        assert_eq!(
            verify_cumulative_approval_constraints(&reflected, trusted, None)?.len(),
            1
        );
        let issued = issue(&reflected, 1)?;
        assert_eq!(issued.keys.as_ref(), Some(&keys));
        assert!(issued.verify_signature(&pin)?);
        assert_eq!(
            verify_cumulative_approval_constraints(&issued, trusted, Some(&reflected))?.len(),
            1
        );

        // Bypass local preflight and re-sign only the outer wrapper. At 99
        // the child (expiry 90) still complies. At 9 even the link is late.
        for new_expires_at in [99, 9] {
            let mut root = reflected.clone();
            root.scope_attenuations = Some(vec![Attenuation::ShortenExpiry { new_expires_at }]);
            let body = root.signing_body();
            let (outcome, _) =
                sign_wrapped_for_identity(&authority, &pin, CHIO_CAPABILITY_SCHEMA, &body)?;
            root.signature = outcome.signature;
            verify_wrapped(&pin, CHIO_CAPABILITY_SCHEMA, &body, &root.signature)?;
            assert!(root.verify_signature(&pin)?);
            root.validate_chain_binding(&anchor)?;
            let want = format!("declared ShortenExpiry step ({new_expires_at}) is not reflected in the child; child expires_at 100 is later than the declared bound");
            let refused = |path: &str, error: Option<Error>| {
                assert!(
                    matches!(&error, Some(Error::AttenuationViolation { reason }) if reason == want.as_str()),
                    "{path} expected {want}, got {error:?}"
                );
            };
            refused("issuance", issue(&root, 0).err());
            refused(
                "direct admission",
                verify_cumulative_approval_constraints(&root, trusted, None).err(),
            );
            refused(
                "descendant admission",
                verify_cumulative_approval_constraints(&issued, trusted, Some(&root)).err(),
            );
        }
        Ok(())
    }

    #[test]
    fn cumulative_family_checks_signed_expiry_before_outer_signing() -> Result<()> {
        use super::super::attenuation::DelegationParent;
        use super::super::cumulative_approval::{
            cumulative_approval_delegation_marker, verify_cumulative_approval_constraints,
        };

        let key = IdentitySigner::new(0).original;
        let pin = key.public_key();
        let authority = capability_signer(&key);
        let subject = Arc::new(Keypair::from_seed(&[74; 32]));
        let leaf = Keypair::from_seed(&[76; 32]).public_key();
        let keys = delegator_keys(&[subject.public_key()]);

        // Bind the authorized policy and pin its scope before issuing the
        // parent. Neither the received token nor a link supplies the anchor.
        let (policy, child) = cumulative_bodies(&subject.public_key(), &leaf, &authority)?;
        let anchor = scope_hash(&policy.scope)?;
        let marker = cumulative_approval_delegation_marker(&child.scope)?;
        assert!(marker.is_some());
        let root = CapabilityToken::sign(policy, &authority)?;
        let trusted = core::slice::from_ref(&pin);
        assert_eq!(
            verify_cumulative_approval_constraints(&root, trusted, None)?.len(),
            1
        );
        let parent = DelegationParent {
            token: &root,
            issuer_key: &pin,
            trusted_scope_hash: &anchor,
        };

        // Every candidate carries a newly signed declaration. Only the bound
        // changes, keeping the actual child expiry and family marker fixed.
        for (new_expires_at, refusal) in [
            (90, None),
            (89, Some("declared ShortenExpiry step (89) is not reflected in the child; child expires_at 90 is later than the declared bound")),
            (101, Some("attenuation step extends expiry to 101, beyond parent expires_at 100")),
        ] {
            let link = DelegationLink::sign(
                DelegationLinkBody {
                    capability_id: "family-root".into(),
                    delegator: subject.public_key().id(),
                    delegatee: leaf.id(),
                    attenuations: vec![Attenuation::ShortenExpiry { new_expires_at }],
                    timestamp: 10,
                    scope_hash: anchor.clone(),
                    aggregate_budget: None,
                    cumulative_approval: marker.clone(),
                },
                &subject_signer(&subject),
            )?;
            assert!(link.verify_signature(&subject.public_key())?);
            let mut candidate = child.clone();
            candidate.delegation_chain = vec![link];
            let backend = Arc::new(IdentitySigner::new(0));
            let issuer = RoleSigner::new(AuthorityRole::Capability, backend.clone());
            let issued = CapabilityToken::sign_cumulative_descendant(candidate, keys.clone(), parent, &issuer);
            assert_eq!(backend.sign_calls.load(Ordering::SeqCst), usize::from(refusal.is_none()), "declared expiry {new_expires_at}");
            if let Some(want) = refusal {
                assert!(matches!(&issued, Err(Error::AttenuationViolation { reason }) if reason == want), "expected {want}, got {:?}", issued.err());
            } else {
                let token = issued?;
                assert_eq!(token.keys.as_ref(), Some(&keys));
                assert!(token.verify_signature(&pin)?);
                assert_eq!(verify_cumulative_approval_constraints(&token, trusted, Some(&root))?.len(), 1);
            }
        }
        Ok(())
    }
}
