#![allow(clippy::expect_used, clippy::unwrap_used)]

//! A [`Signer`] reports the key it signed with. Every helper checks that
//! report against the signature, and the artifact signers also check it
//! against the issuer id carried by the capability.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{
    sign_wrapped, sign_wrapped_for_identity, AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner,
    Signer, SigningMessage, SigningOutcome,
};
use chio_core_types::{Error, Result};

const SCHEMA: &str = "chio.receipt.v1";

fn value() -> serde_json::Value {
    serde_json::json!({"m": 1})
}

struct UnreadableIdentity {
    signed: AtomicBool,
}

impl Signer for UnreadableIdentity {
    fn public_key(&self) -> Result<PublicKey> {
        Err(Error::InvalidPublicKey("selector unreadable".into()))
    }

    fn sign(&self, _message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.signed.store(true, SeqCst);
        Err(Error::InvalidSignature("unreachable".into()))
    }
}

/// Which way a faulty signer lies about its outcome.
enum Fault {
    /// Advertises `advertised`, then signs and reports as `actual`: a
    /// consistent outcome from another key.
    AnotherKey,
    /// Advertises and reports `advertised`, but the signature is `actual`'s.
    AnotherKeysSignature,
}

struct Faulty {
    advertised: Keypair,
    actual: Keypair,
    fault: Fault,
}

impl Signer for Faulty {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.advertised.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        let outcome = Signer::sign(&self.actual, message)?;
        Ok(match self.fault {
            Fault::AnotherKey => outcome,
            Fault::AnotherKeysSignature => SigningOutcome {
                public_key: self.advertised.public_key(),
                signature: outcome.signature,
            },
        })
    }
}

fn faulty(fault: Fault) -> Faulty {
    Faulty {
        advertised: Keypair::from_seed(&[1u8; 32]),
        actual: Keypair::from_seed(&[2u8; 32]),
        fault,
    }
}

fn capability_body(issuer: KeyId) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-signer-identity".to_string(),
        issuer,
        subject: Keypair::from_seed(&[9u8; 32]).public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "echo".to_string(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        issued_at: 1_792_234_800,
        expires_at: 1_792_238_400,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    }
}

#[test]
fn artifact_signing_fails_before_signing_when_identity_is_unreadable() {
    let inner = Arc::new(UnreadableIdentity {
        signed: AtomicBool::new(false),
    });
    let signer = RoleSigner::new(AuthorityRole::Capability, inner.clone());
    let issuer = Keypair::from_seed(&[7u8; 32]).public_key();
    assert!(matches!(
        CapabilityToken::sign(capability_body(issuer.id()), &signer),
        Err(Error::InvalidPublicKey(ref m)) if m == "selector unreadable"
    ));
    assert!(!inner.signed.load(SeqCst));
}

#[test]
fn keypair_reports_its_identity_through_the_signer_trait() {
    let kp = Keypair::from_seed(&[7u8; 32]);
    assert_eq!(Signer::public_key(&kp).unwrap(), kp.public_key());
    let (outcome, _) = sign_wrapped(&kp, SCHEMA, &value()).unwrap();
    assert_eq!(outcome.public_key, kp.public_key());
    let (outcome, _) = sign_wrapped_for_identity(&kp, &kp.public_key(), SCHEMA, &value()).unwrap();
    assert_eq!(outcome.public_key, kp.public_key());
}

#[test]
fn outcome_from_another_key_is_refused_for_a_requested_identity() {
    let signer = faulty(Fault::AnotherKey);
    let expected = signer.advertised.public_key();
    assert!(matches!(
        sign_wrapped_for_identity(&signer, &expected, SCHEMA, &value()),
        Err(Error::InvalidPublicKey(_))
    ));
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(signer));
    assert!(matches!(
        CapabilityToken::sign(capability_body(expected.id()), &signer),
        Err(Error::SignerKeyMismatch)
    ));
}

#[test]
fn another_keys_signature_under_the_reported_key_is_refused() {
    let signer = faulty(Fault::AnotherKeysSignature);
    let expected = signer.advertised.public_key();
    assert!(matches!(
        sign_wrapped(&signer, SCHEMA, &value()),
        Err(Error::SigningFailed(_))
    ));
    assert!(matches!(
        sign_wrapped_for_identity(&signer, &expected, SCHEMA, &value()),
        Err(Error::SigningFailed(_))
    ));
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(signer));
    assert!(matches!(
        CapabilityToken::sign(capability_body(expected.id()), &signer),
        Err(Error::SigningFailed(_))
    ));
}

#[test]
fn capability_requires_both_the_issuer_identity_and_capability_role() {
    let key = Arc::new(Keypair::from_seed(&[7u8; 32]));
    let issuer = key.public_key();
    let other = Keypair::from_seed(&[8u8; 32]).public_key();
    let wrong_role = RoleSigner::new(AuthorityRole::Receipt, key.clone());
    let signer = RoleSigner::new(AuthorityRole::Capability, key);

    // Keep the key fixed so identity checks alone cannot explain the refusal.
    assert!(matches!(
        CapabilityToken::sign(capability_body(issuer.id()), &wrong_role),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Receipt
        })
    ));
    assert!(matches!(
        CapabilityToken::sign(capability_body(other.id()), &signer),
        Err(Error::SignerKeyMismatch)
    ));

    let token = CapabilityToken::sign(capability_body(issuer.id()), &signer).unwrap();
    assert!(token.verify_signature(&issuer).unwrap());
    assert!(matches!(
        token.verify_signature(&other),
        Err(Error::SignerKeyMismatch)
    ));
}
