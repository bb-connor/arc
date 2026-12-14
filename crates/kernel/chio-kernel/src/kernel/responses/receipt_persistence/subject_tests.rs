use super::validated_receipt_subject;
use crate::kernel::{KernelError, ReceiptParams};
use chio_core_types::capability::{
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleSigner,
};
use chio_core_types::receipt::{
    decision::{Decision, ToolCallAction},
    kinds::TrustLevel,
};
use chio_kernel_core::{verify_capability, CapabilityError, FixedClock, VerifiedCapability};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CAPABILITY_ID: &str = "cap-receipt-subject";
const NOW: u64 = 150;

// Keep the expected subject and issuer pin independent of the submitted token.
fn signed_token() -> TestResult<(CapabilityToken, PublicKey, KeyId)> {
    let issuer = Keypair::from_seed(&[41; 32]);
    let pin = issuer.public_key();
    let subject = Keypair::from_seed(&[43; 32]).public_key().id();
    assert_ne!(subject, pin.id());
    let body = CapabilityTokenBody {
        id: CAPABILITY_ID.into(),
        issuer: pin.id(),
        subject,
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "docs".into(),
                tool_name: "read".into(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: 100,
        expires_at: 200,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
    Ok((CapabilityToken::sign(body, &signer)?, pin, subject))
}

fn verified_admission() -> TestResult<(VerifiedCapability, KeyId)> {
    let (token, pin, subject) = signed_token()?;
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, pin)])?;
    let verified = verify_capability(&token, &policy, &FixedClock::new(NOW))
        .map_err(|error| format!("capability verification failed {error:?}"))?;
    assert_eq!(verified.id(), CAPABILITY_ID);
    assert_eq!(verified.subject(), subject);
    Ok((verified, subject))
}

fn params(subject: Option<KeyId>) -> TestResult<ReceiptParams<'static>> {
    let canonical_content = b"null".to_vec();
    Ok(ReceiptParams {
        request_id: None,
        capability_id: CAPABILITY_ID,
        subject,
        tool_name: "read",
        server_id: "docs",
        decision: Decision::Deny {
            guard: "policy".into(),
            reason: "read refused".into(),
        },
        action: ToolCallAction::from_parameters(serde_json::json!({}))?,
        content_hash: sha256_hex(&canonical_content),
        canonical_content,
        metadata: None,
        timestamp: NOW,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
    })
}

fn refused(params: &ReceiptParams<'_>, verified: Option<&VerifiedCapability>, expected: &str) {
    let result = validated_receipt_subject(params, verified);
    assert!(
        matches!(&result, Err(KernelError::ReceiptSigningFailed(reason)) if reason == expected),
        "expected {expected}, got {result:?}"
    );
}

#[test]
fn receipt_subject_matches_the_verified_capability() -> TestResult {
    let (verified, subject) = verified_admission()?;
    let projected = validated_receipt_subject(&params(Some(subject))?, Some(&verified))?;
    assert_eq!(projected, Some(subject));
    Ok(())
}

#[test]
fn receipt_subject_refuses_another_capability_id_with_the_same_subject() -> TestResult {
    let (verified, subject) = verified_admission()?;
    let mut request = params(Some(subject))?;
    request.capability_id = "cap-receipt-subject-other";
    refused(
        &request,
        Some(&verified),
        "receipt capability ID differs from verified admission",
    );
    Ok(())
}

#[test]
fn receipt_subject_refuses_another_subject_with_the_same_capability_id() -> TestResult {
    let (verified, subject) = verified_admission()?;
    let other = Keypair::from_seed(&[44; 32]).public_key().id();
    assert_ne!(other, subject);
    assert_ne!(other, verified.issuer());
    for projected in [other, verified.issuer()] {
        refused(
            &params(Some(projected))?,
            Some(&verified),
            "receipt subject differs from verified admission",
        );
    }
    Ok(())
}

#[test]
fn receipt_subject_refuses_omission_for_verified_admission() -> TestResult {
    let (verified, _) = verified_admission()?;
    refused(
        &params(None)?,
        Some(&verified),
        "receipt subject missing for verified admission",
    );
    Ok(())
}

#[test]
fn receipt_subject_refuses_a_projection_without_verified_admission() -> TestResult {
    // Even the exact ID and subject of a valid token do not replace evidence.
    let (_, subject) = verified_admission()?;
    refused(
        &params(Some(subject))?,
        None,
        "receipt subject supplied without verified admission",
    );
    Ok(())
}

#[test]
fn receipt_subject_allows_absence_without_verified_admission() -> TestResult {
    assert_eq!(validated_receipt_subject(&params(None)?, None)?, None);
    Ok(())
}

#[test]
fn receipt_subject_evidence_requires_the_capability_role_signature_and_time() -> TestResult {
    let (mut token, pin, _) = signed_token()?;
    let wrong_role = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, pin)])?;
    let clock = FixedClock::new(NOW);
    assert!(verify_capability(&token, &policy, &clock).is_ok());
    assert!(matches!(
        verify_capability(&token, &wrong_role, &clock),
        Err(CapabilityError::UntrustedIssuer)
    ));
    assert!(matches!(
        verify_capability(&token, &policy, &FixedClock::new(token.expires_at)),
        Err(CapabilityError::Expired)
    ));
    token.subject = Keypair::from_seed(&[44; 32]).public_key().id();
    assert!(matches!(
        verify_capability(&token, &policy, &clock),
        Err(CapabilityError::InvalidSignature)
    ));
    Ok(())
}
