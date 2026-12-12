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
    let scope = ChioScope::default();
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
