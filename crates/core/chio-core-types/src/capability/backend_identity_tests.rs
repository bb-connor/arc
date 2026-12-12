//! Embedded capability issuers must survive a selector change during signing.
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
use crate::crypto::{Keypair, PublicKey, Signer, SigningMessage, SigningOutcome};
use crate::error::{Error, Result};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A signer that reports `original` as its identity and then, per `fault`,
/// returns a faithful outcome or one that names or uses another key.
struct IdentitySigner {
    original: Keypair,
    replacement: Keypair,
    fault: u8,
    sign_calls: AtomicUsize,
}

impl IdentitySigner {
    fn new(fault: u8) -> Self {
        Self {
            original: Keypair::from_seed(&[71; 32]),
            replacement: Keypair::from_seed(&[72; 32]),
            fault,
            sign_calls: AtomicUsize::new(0),
        }
    }
}

impl Signer for IdentitySigner {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.original.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        let mut outcome = Signer::sign(&self.original, message)?;
        match self.fault {
            0 => {}
            // Names another key over the original key's signature.
            1 => outcome.public_key = self.replacement.public_key(),
            // A consistent outcome from another key.
            2 => outcome = Signer::sign(&self.replacement, message)?,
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

fn sign(artifact: u8, signer: &dyn Signer) -> Result<(Vec<u8>, bool)> {
    let issuer = signer.public_key()?;
    let body = CapabilityTokenBody {
        id: "cap-atomic-identity".into(),
        issuer: issuer.clone(),
        subject: Keypair::from_seed(&[73; 32]).public_key(),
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
                token.verify_integrity_embedded_key()?,
            ))
        }
        2 => {
            let root = AggregateBudgetRootBinding::sign(
                AggregateBudgetRootBindingBody {
                    schema: AGGREGATE_BUDGET_ROOT_SCHEMA.into(),
                    root_capability_id: body.id,
                    root_capability_hash: "ab".repeat(32),
                    root_issuer: issuer,
                    root_subject: body.subject,
                    max_invocations: 1,
                    root_expires_at: body.expires_at,
                    root_scope_hash: scope_hash(&body.scope)?,
                },
                signer,
            )?;
            Ok((
                crate::canonical_json_bytes(&root)?,
                root.verify_integrity_embedded_key()?,
            ))
        }
        _ => {
            let root = CumulativeApprovalRootBinding::sign(
                CumulativeApprovalRootBindingBody {
                    schema: CUMULATIVE_APPROVAL_ROOT_SCHEMA.into(),
                    signer_key_epoch: 1,
                    root_capability_id: body.id,
                    root_capability_hash: "ab".repeat(32),
                    root_issuer: issuer,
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
                root.verify_integrity_embedded_key()?,
            ))
        }
    }
}

#[test]
fn capability_and_budget_roots_use_the_original_atomic_identity() -> Result<()> {
    for artifact in 0..=3 {
        let signer = IdentitySigner::new(0);
        let expected = sign(artifact, &signer.original)?;
        let actual = sign(artifact, &signer)?;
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
            let signer = IdentitySigner::new(fault);
            assert!(
                matches!(
                    sign(artifact, &signer),
                    Err(Error::InvalidSignature(ref reason))
                        if reason == "signer returned an artifact from a different identity"
                ),
                "artifact {artifact}, fault {fault}"
            );
            assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn capability_and_budget_roots_refuse_a_retired_original_signer() {
    for artifact in 0..=3 {
        let signer = IdentitySigner::new(4);
        assert!(
            sign(artifact, &signer).is_err(),
            "artifact {artifact} accepted a replacement signer"
        );
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
    }
}
