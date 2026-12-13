//! Insurance flow tests: a claim filed against a policy with receipt
//! evidence is processed through the settlement flow.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[path = "support/insurance_flow.rs"]
mod insurance_support;

use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver, RoleSigner,
};
use chio_market::{
    quote_and_bind, BoundPolicy, ClaimDecision, ClaimDenialReason, ClaimEvidence,
    ClaimSettlementRequest, ClaimSettlementSink, InsuranceFlowError, InsuranceSeamError,
    PolicyStatus, ReceiptEvidenceSource, ReceiptFingerprint, ResolvedReceiptEvidence,
    StaticPremiumSource,
};
use chio_underwriting::{LookbackWindow, PremiumInputs};
use insurance_support::{make_receipt, receipt_authority, with_fiscal};

fn window() -> LookbackWindow {
    LookbackWindow::new(1_000_000, 1_000_600).expect("valid lookback window")
}

fn static_source(score: u32) -> StaticPremiumSource {
    StaticPremiumSource::new(PremiumInputs::new(Some(score), None, 1_000, "USD"))
}

struct InMemoryReceipts {
    entries: BTreeMap<String, ResolvedReceiptEvidence>,
}

impl ReceiptEvidenceSource for InMemoryReceipts {
    fn resolve(&self, receipt_id: &str) -> Result<ResolvedReceiptEvidence, InsuranceSeamError> {
        self.entries.get(receipt_id).cloned().ok_or_else(|| {
            InsuranceSeamError::not_found(format!("receipt `{receipt_id}` not found"))
        })
    }
}

struct CapturingSink {
    events: Mutex<Vec<ClaimSettlementRequest>>,
}

impl CapturingSink {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn events(&self) -> Vec<ClaimSettlementRequest> {
        self.events.lock().expect("lock").clone()
    }
}

impl ClaimSettlementSink for CapturingSink {
    fn submit(&self, request: ClaimSettlementRequest) -> Result<String, InsuranceSeamError> {
        let mut events = self
            .events
            .lock()
            .map_err(|error| InsuranceSeamError::unavailable(error.to_string()))?;
        let reference = format!("settle-ref-{}", events.len());
        events.push(request);
        Ok(reference)
    }
}

fn insured_claim(signer: &RoleSigner) -> (BoundPolicy, ClaimEvidence, InMemoryReceipts) {
    let policy: BoundPolicy = with_fiscal(|resolver| {
        quote_and_bind(
            "agent-clean",
            "tool:exec",
            window(),
            &static_source(950),
            resolver,
            1_000_600,
            60 * 60 * 24 * 30,
        )
    })
    .expect("verified fiscal state")
    .expect("clean agent should receive a quote and bind");
    assert_eq!(policy.status, PolicyStatus::Active);

    let (fingerprint, resolved) = make_receipt(signer, "rcpt-42").expect("signed receipt");
    let receipts = InMemoryReceipts {
        entries: BTreeMap::from([(fingerprint.receipt_id.clone(), resolved)]),
    };
    let evidence = ClaimEvidence {
        claim_id: "claim-42".to_string(),
        policy_id: policy.policy_id.clone(),
        requested_amount: MonetaryAmount {
            units: 500_000,
            currency: "USD".to_string(),
        },
        incident_description: "covered incident with verified receipt evidence".to_string(),
        supporting_receipts: vec![fingerprint],
        settlement_chain_id: "ethereum-mainnet".to_string(),
    };
    (policy, evidence, receipts)
}

#[test]
fn bind_then_file_claim_reaches_settlement_flow() {
    let (signer, keys) = receipt_authority().expect("trusted receipt authority");
    let (policy, evidence, receipts) = insured_claim(&signer);
    let receipt_id = &evidence
        .supporting_receipts
        .first()
        .expect("receipt")
        .receipt_id;
    let sink = CapturingSink::new();
    let decision = policy
        .file_claim(&evidence, 1_001_000, &receipts, &sink, &keys)
        .expect("file_claim should not error with valid evidence");
    match &decision {
        ClaimDecision::Approved {
            payable_amount,
            settlement,
            ..
        } => {
            assert_eq!(payable_amount.currency, "USD");
            assert!(payable_amount.units > 0);
            assert_eq!(settlement.request.capability_commitment, policy.policy_id);
            assert_eq!(settlement.request.lane_kind, "chio.insurance.claim.v1");
            assert_eq!(settlement.settlement_reference, "settle-ref-0");
        }
        ClaimDecision::Denied { reason, .. } => {
            panic!("expected approval, got denial reason {reason:?}")
        }
    }

    let events = sink.events();
    assert_eq!(events.len(), 1, "settlement must be submitted exactly once");
    let event = events.first().expect("one settlement");
    assert_eq!(event.chain_id, "ethereum-mainnet");
    assert_eq!(&event.receipt_reference, receipt_id);
}

#[test]
fn insurance_receipt_from_an_untrusted_kernel_is_refused() {
    // Both receipts are genuine and have the same issuer. Its enrollment
    // expires between queries, so reusing the first lookup would pay a claim.
    struct WithdrawAfterFirst<'a> {
        enrolled: &'a DisjointRoleKeys,
        queries: Cell<usize>,
    }

    impl RoleKeyResolver for WithdrawAfterFirst<'_> {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            assert_eq!(role, AuthorityRole::Receipt);
            self.queries.set(self.queries.get() + 1);
            if self.queries.get() == 1 {
                self.enrolled.resolve(role, id)
            } else {
                None
            }
        }
    }

    let (signer, keys) = receipt_authority().expect("trusted receipt authority");
    let (policy, mut evidence, mut receipts) = insured_claim(&signer);
    let (second, stored) = make_receipt(&signer, "rcpt-43").expect("second receipt");
    assert!(receipts
        .entries
        .insert(second.receipt_id.clone(), stored)
        .is_none());
    evidence.supporting_receipts.push(second);
    let rotating = WithdrawAfterFirst {
        enrolled: &keys,
        queries: Cell::new(0),
    };
    let sink = CapturingSink::new();
    let decision = policy
        .file_claim(&evidence, 1_001_000, &receipts, &sink, &rotating)
        .expect("withdrawn issuer must produce a denial");
    assert_eq!(rotating.queries.get(), 2);
    assert!(matches!(
        decision,
        ClaimDecision::Denied {
            reason: ClaimDenialReason::SignatureInvalid,
            ..
        }
    ));
    assert!(sink.events().is_empty());

    let approved = policy
        .file_claim(&evidence, 1_001_000, &receipts, &sink, &keys)
        .expect("same evidence with uninterrupted trust");
    assert!(matches!(approved, ClaimDecision::Approved { .. }));
    assert_eq!(sink.events().len(), 1);
}

#[test]
fn claim_without_receipts_is_denied_and_settlement_is_not_called() {
    let policy = with_fiscal(|resolver| {
        quote_and_bind(
            "agent-clean",
            "tool:exec",
            window(),
            &static_source(950),
            resolver,
            1_000_600,
            60 * 60 * 24 * 30,
        )
    })
    .expect("verified fiscal state")
    .expect("clean agent binds");
    let keys = DisjointRoleKeys::from_pins([]).expect("empty trust store");
    let receipts = InMemoryReceipts {
        entries: BTreeMap::new(),
    };
    let sink = CapturingSink::new();
    let evidence = ClaimEvidence {
        claim_id: "claim-empty".to_string(),
        policy_id: policy.policy_id.clone(),
        requested_amount: MonetaryAmount {
            units: 100,
            currency: "USD".to_string(),
        },
        incident_description: "no evidence".to_string(),
        supporting_receipts: Vec::new(),
        settlement_chain_id: "ethereum-mainnet".to_string(),
    };
    let decision = policy
        .file_claim(&evidence, 1_001_000, &receipts, &sink, &keys)
        .expect("file_claim should not error");
    match decision {
        ClaimDecision::Denied { reason, .. } => {
            assert_eq!(reason, ClaimDenialReason::InsufficientEvidence);
        }
        ClaimDecision::Approved { .. } => panic!("expected denial with no receipts"),
    }
    assert!(sink.events().is_empty());
}

#[test]
fn denied_premium_prevents_binding() {
    let err = with_fiscal(|resolver| {
        quote_and_bind(
            "agent-denials",
            "tool:exec",
            window(),
            &static_source(300),
            resolver,
            1_000_600,
            60 * 60 * 24 * 30,
        )
    })
    .expect("verified fiscal state")
    .expect_err("score below floor should produce a decline");
    assert!(matches!(err, InsuranceFlowError::PremiumDeclined(_)));
}
