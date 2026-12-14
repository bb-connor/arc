#![forbid(unsafe_code)]
use chio_core_types::crypto::{sha256_hex, AuthorityRole, Keypair, RoleSigner, Signer};
use chio_core_types::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::BoundaryClass, kinds::ReceiptKind, kinds::RedactionMode, kinds::ToolOrigin,
    kinds::TrustLevel, metadata::ActorRef,
};
use chio_federation::{
    bilateral::execute_local_bilateral_invocation_fixture, bilateral::BilateralCoSigningProtocol,
    bilateral::InProcessCoSigner, bilateral::LocalBilateralInvocationFixtureRequest,
    bilateral_dsse::BilateralPredicateExtensions, bilateral_dsse::CapabilityLeaseRef,
    bilateral_dsse::PolicyEvaluationSummary, bilateral_dsse::PolicyVerdict,
    bilateral_dsse::ToolHostSigningKeys, bilateral_verifier::ActionClassKind,
    bilateral_verifier::InMemoryGovernanceReceiptStore, bilateral_verifier::InMemoryLeaseRegistry,
    bilateral_verifier::InMemoryReceiptStore, bilateral_verifier::PeerPinSet,
    bilateral_verifier::PinnedEpoch, bilateral_verifier::PinnedPeer,
    bilateral_verifier::ResolvedLease, bilateral_verifier::UnknownActionClassPolicy,
    bilateral_verifier::VerifierConfig, demo::DemoAllowAllRevocationOracle,
};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const ORIGIN_KERNEL_ID: &str = "did:chio:org-a";
pub const TOOL_HOST_KERNEL_ID: &str = "did:chio:org-b";
pub const NOW_UNIX_MS: u64 = 1_734_000_000_000;
pub const LEASE_ID: &str = "lease-c2-demo";
pub const TOOL_NAME: &str = "file_read";

#[derive(Debug, Clone)]
pub struct BilateralDemoSummary {
    pub origin_kernel_id: &'static str,
    /// Key ID of the origin's pinned ExemptDsse signer.
    pub origin_key_id_hex: String,
    pub tool_host_kernel_id: &'static str,
    /// Key ID of the tool host's pinned ExemptDsse signer.
    pub tool_host_key_id_hex: String,
    pub receipt_id: String,
    pub receipt_tool_name: String,
    pub dsse_payload_type: String,
    pub dsse_signature_count: usize,
    pub dsse_payload: String,
    pub joint_verdict: String,
    pub resolved_lease_id: String,
    pub resolved_lease_issuer: String,
    pub resolved_lease_expires_at_unix_ms: u64,
    pub resolved_receipt_id: String,
    pub resolved_receipt_tool_name: String,
}

// Public fixture seeds, distinct for each peer and role in this local demo.
fn demo_signer(role: AuthorityRole, seed_byte: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed_byte; 32])))
}

// The verifier enrolls both fixture identities before any invocation. Do not
// derive these pins from a received statement, signature or embedded receipt.
fn demo_pins() -> Result<PeerPinSet, Box<dyn std::error::Error>> {
    let mut pins = PeerPinSet::new();
    for (kernel_id, passport, receipt) in [
        (ORIGIN_KERNEL_ID, 0xa1, 0xa2),
        (TOOL_HOST_KERNEL_ID, 0xb1, 0xb2),
    ] {
        pins.insert(PinnedPeer {
            kernel_id: kernel_id.to_string(),
            public_key: demo_signer(AuthorityRole::ExemptDsse, passport).public_key()?,
            receipt_public_key: demo_signer(AuthorityRole::Receipt, receipt).public_key()?,
            ladder_manifest_ref: None,
        });
    }
    Ok(pins)
}

pub fn run_demo() -> Result<BilateralDemoSummary, Box<dyn std::error::Error>> {
    run_with_pins(&demo_pins()?)
}

fn run_with_pins(
    peer_pin_set: &PeerPinSet,
) -> Result<BilateralDemoSummary, Box<dyn std::error::Error>> {
    let origin = peer_pin_set
        .lookup(ORIGIN_KERNEL_ID)
        .ok_or("missing origin pin")?;
    let host = peer_pin_set
        .lookup(TOOL_HOST_KERNEL_ID)
        .ok_or("missing tool host pin")?;
    let origin_dsse = demo_signer(AuthorityRole::ExemptDsse, 0xa1);
    let host_dsse = demo_signer(AuthorityRole::ExemptDsse, 0xb1);
    let host_receipt = demo_signer(AuthorityRole::Receipt, 0xb2);
    let receipt = sample_receipt(&host_receipt)?;

    let mut receipt_store = InMemoryReceiptStore::new();
    receipt_store.insert(receipt.clone());

    let mut lease_registry = InMemoryLeaseRegistry::new();
    lease_registry.insert(ResolvedLease {
        lease_id: LEASE_ID.to_string(),
        issuer: ORIGIN_KERNEL_ID.to_string(),
        expires_at_unix_ms: NOW_UNIX_MS + 60_000,
        scope_digest_hex: None,
    });

    let governance_store = InMemoryGovernanceReceiptStore::new();
    let revocation_oracle = DemoAllowAllRevocationOracle;

    let extensions = BilateralPredicateExtensions {
        capability_lease_ref: Some(CapabilityLeaseRef {
            lease_id: LEASE_ID.to_string(),
            issuer: ORIGIN_KERNEL_ID.to_string(),
            expires_at_unix_ms: NOW_UNIX_MS + 60_000,
            scope_digest: None,
        }),
        policy_evaluation_summary: Some(PolicyEvaluationSummary {
            server_a_verdict: PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy.org-a/file-read".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            server_b_verdict: PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy.org-b/host".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            joint_disposition: Some("allow".to_string()),
        }),
        governance_receipt_ref: None,
        consistency_anchor: None,
        consistency_model: None,
        cross_org_visibility: None,
        treaty_binding_ref: None,
    };

    let cosigner = InProcessCoSigner::new(
        ORIGIN_KERNEL_ID,
        origin_dsse,
        host.public_key.clone(),
        host.receipt_public_key.clone(),
    )?;

    let request = LocalBilateralInvocationFixtureRequest {
        origin_kernel_id: ORIGIN_KERNEL_ID,
        origin_public_key: &origin.public_key,
        tool_host_kernel_id: TOOL_HOST_KERNEL_ID,
        tool_host_keys: ToolHostSigningKeys {
            dsse: &host_dsse,
            receipt: &host.receipt_public_key,
        },
        receipt: receipt.clone(),
        tool_name: &receipt.body().tool_name,
        timestamp_unix_ms: NOW_UNIX_MS,
        predicate_extensions: extensions,
        cosigner: &cosigner as &dyn BilateralCoSigningProtocol,
    };

    let mut action_classes = BTreeMap::new();
    action_classes.insert(receipt.body().tool_name.clone(), ActionClassKind::Routine);

    let config = VerifierConfig {
        peer_pin_set,
        receipt_store: &receipt_store,
        lease_registry: &lease_registry,
        governance_receipt_store: &governance_store,
        revocation_oracle: &revocation_oracle,
        pinned_epoch: PinnedEpoch {
            now_unix_ms: NOW_UNIX_MS,
            epoch_height: 0,
        },
        action_classes,
        unknown_action_class_policy: UnknownActionClassPolicy::Reject,
    };

    let outcome = execute_local_bilateral_invocation_fixture(request, &config)?;

    let predicate = &outcome.verified.statement.predicate;
    Ok(BilateralDemoSummary {
        origin_kernel_id: ORIGIN_KERNEL_ID,
        origin_key_id_hex: predicate.tool_server_a.passport_key_fingerprint.to_hex(),
        tool_host_kernel_id: TOOL_HOST_KERNEL_ID,
        tool_host_key_id_hex: predicate.tool_server_b.passport_key_fingerprint.to_hex(),
        receipt_id: receipt.id.clone(),
        receipt_tool_name: receipt.body().tool_name.clone(),
        dsse_payload_type: outcome.dsse_envelope.payload_type,
        dsse_signature_count: outcome.dsse_envelope.signatures.len(),
        dsse_payload: outcome.dsse_envelope.payload,
        joint_verdict: outcome.verified.joint_verdict,
        resolved_lease_id: outcome.verified.resolved_lease.lease_id,
        resolved_lease_issuer: outcome.verified.resolved_lease.issuer,
        resolved_lease_expires_at_unix_ms: outcome.verified.resolved_lease.expires_at_unix_ms,
        resolved_receipt_id: outcome.verified.resolved_receipt.id.clone(),
        resolved_receipt_tool_name: outcome.verified.resolved_receipt.body().tool_name.clone(),
    })
}

fn sample_receipt(signer: &RoleSigner) -> Result<ChioReceipt, Box<dyn std::error::Error>> {
    let body = ChioReceiptBody {
        id: "rcpt-bilateral-c2-demo".to_string(),
        timestamp: 1_734_000_000,
        capability_id: "cap-bilateral-c2-demo".to_string(),
        tool_server: "srv-orgb-files".to_string(),
        tool_name: TOOL_NAME.to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"path":"/etc/hosts"}))
            .map_err(|e| -> Box<dyn std::error::Error> { format!("toolcall: {e}").into() })?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: vec![ActorRef {
            actor_id: "agent:org-a/bilateral-demo".to_string(),
            actor_kind: Some("agent".to_string()),
        }],
        content_hash: sha256_hex(b"{}"),
        policy_hash: "policy:demo".to_string(),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer: signer.public_key()?.id(),
        subject: None,
    };
    ChioReceipt::sign(body, signer)
        .map_err(|e| -> Box<dyn std::error::Error> { format!("receipt sign: {e:?}").into() })
}

pub fn display_prefix(value: &str, bytes: usize) -> &str {
    if value.len() <= bytes {
        return value;
    }
    let mut end = bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_federation::bilateral_dsse::PAYLOAD_TYPE_IN_TOTO;

    #[test]
    fn run_demo_preserves_bilateral_fixture_invariants() {
        let summary = run_demo().unwrap_or_else(|error| panic!("demo should run: {error}"));

        assert_eq!(summary.origin_kernel_id, ORIGIN_KERNEL_ID);
        assert_eq!(summary.tool_host_kernel_id, TOOL_HOST_KERNEL_ID);
        let key_id = |byte| Keypair::from_seed(&[byte; 32]).public_key().id().to_hex();
        assert_eq!(summary.origin_key_id_hex, key_id(0xa1));
        assert_eq!(summary.tool_host_key_id_hex, key_id(0xb1));
        assert_ne!(summary.origin_key_id_hex, summary.tool_host_key_id_hex);
        assert!(!summary.receipt_id.is_empty());
        assert_eq!(summary.receipt_tool_name, TOOL_NAME);
        assert_eq!(summary.dsse_payload_type, PAYLOAD_TYPE_IN_TOTO);
        assert_eq!(summary.dsse_signature_count, 2);
        assert!(!summary.dsse_payload.is_empty());
        assert_eq!(summary.joint_verdict, "allow");
        assert_eq!(summary.resolved_lease_id, LEASE_ID);
        assert_eq!(summary.resolved_lease_issuer, ORIGIN_KERNEL_ID);
        assert_eq!(summary.resolved_receipt_id, summary.receipt_id);
        assert_eq!(
            summary.resolved_receipt_tool_name,
            summary.receipt_tool_name
        );
    }

    #[test]
    fn demo_enrolls_four_independent_keys() -> Result<(), Box<dyn std::error::Error>> {
        let pins = demo_pins()?;
        let mut ids = std::collections::BTreeSet::new();
        for kernel in [ORIGIN_KERNEL_ID, TOOL_HOST_KERNEL_ID] {
            let peer = pins.lookup(kernel).ok_or("missing fixture peer")?;
            assert!(ids.insert(peer.fingerprint()));
            assert!(ids.insert(peer.receipt_public_key.id()));
        }
        assert_eq!(ids.len(), 4);
        Ok(())
    }

    #[test]
    fn changing_either_host_pin_refuses_the_invocation() -> Result<(), Box<dyn std::error::Error>> {
        use chio_federation::bilateral::{BilateralCoSigningError, BilateralInvocationError};

        let pins = demo_pins()?;
        let original = pins.lookup(TOOL_HOST_KERNEL_ID).ok_or("missing host")?;
        let mut changed_passport = original.clone();
        changed_passport.public_key = demo_signer(AuthorityRole::ExemptDsse, 0xc1).public_key()?;
        let mut changed_receipt = original.clone();
        changed_receipt.receipt_public_key =
            demo_signer(AuthorityRole::Receipt, 0xc2).public_key()?;
        for altered in [changed_passport, changed_receipt] {
            let mut wrong = pins.clone();
            wrong.insert(altered);
            let err = run_with_pins(&wrong)
                .err()
                .ok_or("substituted host key was accepted")?;
            assert!(
                matches!(
                    err.downcast_ref::<BilateralInvocationError>(),
                    Some(BilateralInvocationError::CoSigning(
                        BilateralCoSigningError::OrgBSignatureInvalid
                    ))
                ),
                "unexpected error: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn display_prefix_returns_short_values_without_panicking() {
        assert_eq!(display_prefix("short", 40), "short");
    }

    #[test]
    fn display_prefix_preserves_utf8_boundaries() {
        assert_eq!(display_prefix("abcdé", 5), "abcd");
    }
}
