//! One immutable operator installation per test, with a new backend and
//! rotation guard for each operation on the policy wrapper.

use super::{
    CapabilityAuthority, CapabilityIssuanceSource, CapabilityRotationGuard, CapabilityToken,
    CapabilityTokenBody, ChioReceipt, ChioScope, Constraint, Decision, KernelError, Keypair,
    MonetaryAmount, Operation, SelectedCapabilityAuthority, TierScopeCeiling, ToolGrant,
};
use crate::{build_kernel_with_clock, kernel_builder::tests::inputs, policy};
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, KeySet, PublicKey, RoleSigner, Signer, SigningMessage,
    SigningOutcome,
};
use chio_core::receipt::{
    body::ChioReceiptBody, decision::ToolCallAction, metadata::ReceiptAttributionMetadata,
};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{ChioKernel, GovernedCapabilityAuthority, KernelAuthorities};
use chio_security_types::clock::Clock;
use chio_test_support::prelude::*;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// The expected public identities come from separate fixture material. No
// backend, signed response or receipt supplies its own verification key.
const RECEIPT: u8 = 41;
const CAPABILITY: u8 = 43;
const HISTORICAL: u8 = 45;
const GENERATION: u64 = 1;

fn pin(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

pub(super) fn receipt_pin() -> PublicKey {
    pin(RECEIPT)
}

pub(super) fn receipt_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[RECEIPT; 32])),
    )
}

pub(super) fn current_signer() -> RoleSigner {
    capability_signer(CAPABILITY)
}

pub(super) fn historical_signer() -> RoleSigner {
    capability_signer(HISTORICAL)
}

fn capability_signer(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Capability,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

pub(super) struct Enrolled {
    // Keep the actual publisher alive for the weak CapabilityIssuerView.
    kernel: ChioKernel,
    slots: Arc<KernelAuthorities>,
    clock: Arc<dyn Clock>,
    selections: Arc<AtomicUsize>,
    pub(super) issuer: PublicKey,
    pub(super) historical: PublicKey,
    pub(super) receipts: ReceiptTrustSource,
}

impl Enrolled {
    pub(super) fn new() -> Self {
        Self::with_clock(chio_test_support::clock::clock())
    }

    pub(super) fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let policy = policy::LoadedPolicy {
            format: policy::PolicyFormat::ChioYaml,
            identity: policy::PolicyIdentity {
                source_hash: "source".into(),
                runtime_hash: "runtime".into(),
            },
            kernel: policy::KernelPolicyConfig::default(),
            default_capabilities: Vec::new(),
            guard_pipeline: chio_guards::GuardPipeline::new(),
            post_invocation_pipeline: chio_kernel::PostInvocationPipeline::new(),
            issuance_policy: None,
            runtime_assurance_policy: None,
            threshold_approval: None,
        };
        let issuer = pin(CAPABILITY);
        let historical = pin(HISTORICAL);
        let pins = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, receipt_pin()),
            (AuthorityRole::Capability, issuer.clone()),
            (AuthorityRole::Capability, historical.clone()),
            (AuthorityRole::Dispatch, pin(42)),
            (AuthorityRole::Checkpoint, pin(44)),
        ])
        .test_expect("distinct fixture roles");
        let receipts = ReceiptTrustSource::fixed(
            TrustedKernelKeys::new([receipt_pin()], &pins).test_expect("independent Receipt key"),
        );
        let mut material = inputs(Keypair::from_seed(&[RECEIPT; 32])).test_expect("fixture slots");
        material.verify_only_keys.insert(
            AuthorityRole::Capability,
            KeySet::from_untrusted_keys([historical.clone()]).test_expect("retired issuer"),
        );
        let slots = Arc::clone(&material.authorities);
        assert_eq!(
            slots.key_id(AuthorityRole::Receipt),
            Some(receipt_pin().id())
        );
        assert_eq!(slots.key_id(AuthorityRole::Capability), Some(issuer.id()));
        let kernel = build_kernel_with_clock(policy, material, Arc::clone(&clock))
            .test_expect("install enrolled issuance slots");
        Self {
            kernel,
            slots,
            clock,
            selections: Arc::new(AtomicUsize::new(0)),
            issuer,
            historical,
            receipts,
        }
    }

    fn acquire(
        &self,
        fresh: impl Fn() -> Box<dyn CapabilityAuthority> + Send + Sync + 'static,
    ) -> Arc<CapabilityIssuanceSource> {
        let slots = Arc::clone(&self.slots);
        let issuer = self.issuer.clone();
        let selections = Arc::clone(&self.selections);
        Arc::new(CapabilityIssuanceSource::new(&self.kernel, move || {
            selections.fetch_add(1, Ordering::SeqCst);
            SelectedCapabilityAuthority::new(
                Arc::clone(&slots),
                GENERATION,
                fresh(),
                Box::new(InstalledHead {
                    slots: Arc::clone(&slots),
                    issuer: issuer.clone(),
                }),
            )
        }))
    }

    pub(super) fn source(&self) -> Arc<CapabilityIssuanceSource> {
        let clock = Arc::clone(&self.clock);
        self.acquire(move || {
            Box::new(GovernedCapabilityAuthority::new(
                current_signer(),
                Arc::clone(&clock),
            ))
        })
    }

    pub(super) fn fixed(&self, authority: FixedResponseAuthority) -> Arc<CapabilityIssuanceSource> {
        self.acquire(move || Box::new(authority.clone()))
    }

    pub(super) fn unreadable(&self) -> Arc<CapabilityIssuanceSource> {
        let clock = Arc::clone(&self.clock);
        self.acquire(move || {
            let backend = UnreadableSelector(Keypair::from_seed(&[CAPABILITY; 32]));
            Box::new(GovernedCapabilityAuthority::new(
                RoleSigner::new(AuthorityRole::Capability, Arc::new(backend)),
                Arc::clone(&clock),
            ))
        })
    }

    pub(super) fn selections(&self) -> usize {
        self.selections.load(Ordering::SeqCst)
    }
}

struct InstalledHead {
    slots: Arc<KernelAuthorities>,
    issuer: PublicKey,
}

impl CapabilityRotationGuard for InstalledHead {
    fn require_current(
        &self,
        slots: &KernelAuthorities,
        generation: NonZeroU64,
        issuer: &PublicKey,
    ) -> Result<(), KernelError> {
        if !std::ptr::eq(self.slots.as_ref(), slots)
            || generation.get() != GENERATION
            || self.issuer.id() != issuer.id()
            || self.issuer.as_bytes() != issuer.as_bytes()
        {
            return Err(KernelError::UntrustedIssuer);
        }
        Ok(())
    }
}

struct UnreadableSelector(Keypair);

impl Signer for UnreadableSelector {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        Err(chio_core::Error::InvalidPublicKey(
            "selector unavailable".into(),
        ))
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        self.0.sign(message)
    }
}

#[derive(Clone)]
pub(super) struct FixedResponseAuthority {
    pub(super) response: CapabilityToken,
    pub(super) current_issuer: PublicKey,
    pub(super) trusted_issuers: Vec<PublicKey>,
}

impl CapabilityAuthority for FixedResponseAuthority {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        Ok(self.current_issuer.id())
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        self.trusted_issuers.iter().map(PublicKey::id).collect()
    }

    fn issue_capability(
        &self,
        _subject: &PublicKey,
        _scope: ChioScope,
        _ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        Ok(self.response.clone())
    }
}

pub(super) fn test_policy() -> policy::ReputationIssuancePolicy {
    policy::ReputationIssuancePolicy {
        scoring: chio_reputation::ReputationConfig {
            history_receipt_target: 10,
            history_day_target: 10,
            ..Default::default()
        },
        probationary_receipt_count: 10,
        probationary_min_days: 10,
        probationary_score_ceiling: 0.60,
        tiers: vec![
            policy::ReputationTierPolicy {
                name: "probationary".to_string(),
                score_range: [0.0, 0.50],
                max_scope: TierScopeCeiling {
                    operations: vec![Operation::Read, Operation::Get],
                    max_invocations: Some(50),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 100,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 1_000,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(0),
                    ttl_seconds: 60,
                    constraints_required: true,
                },
            },
            policy::ReputationTierPolicy {
                name: "trusted".to_string(),
                score_range: [0.50, 1.0],
                max_scope: TierScopeCeiling {
                    operations: vec![
                        Operation::Read,
                        Operation::Get,
                        Operation::Invoke,
                        Operation::ReadResult,
                        Operation::Delegate,
                    ],
                    max_invocations: Some(500),
                    max_cost_per_invocation: Some(MonetaryAmount {
                        units: 1_000,
                        currency: "USD".to_string(),
                    }),
                    max_total_cost: Some(MonetaryAmount {
                        units: 10_000,
                        currency: "USD".to_string(),
                    }),
                    max_delegation_depth: Some(3),
                    ttl_seconds: 300,
                    constraints_required: false,
                },
            },
        ],
    }
}

pub(super) fn make_receipt(id: &str, capability: &CapabilityToken, timestamp: u64) -> ChioReceipt {
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: capability.id.clone(),
            tool_server: "filesystem".to_string(),
            tool_name: "read_file".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({
                "path": "/workspace/safe/data.txt"
            }))
            .test_expect("action"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: format!("content-{id}"),
            policy_hash: "policy-hash".to_string(),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                "attribution": ReceiptAttributionMetadata {
                    subject_key: capability.subject.to_hex(),
                    issuer_key: capability.issuer.to_hex(),
                    delegation_depth: 0,
                    grant_index: Some(0),
                }
            })),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: receipt_pin().id(),
            subject: Some(capability.subject),
        },
        &receipt_signer(),
    )
    .test_expect("sign receipt")
}

pub(super) fn make_subject_capability(
    capability_id: &str,
    subject: &PublicKey,
    issuer: &PublicKey,
    signer: &RoleSigner,
    issued_at: u64,
    max_invocations: Option<u32>,
) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: capability_id.to_string(),
        issuer: issuer.id(),
        subject: subject.id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "filesystem".to_string(),
                tool_name: "read_file".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::PathPrefix("/workspace/safe".to_string())],
                max_invocations,
                max_cost_per_invocation: Some(MonetaryAmount {
                    units: 250,
                    currency: "USD".to_string(),
                }),
                max_total_cost: Some(MonetaryAmount {
                    units: 2_500,
                    currency: "USD".to_string(),
                }),
                dpop_required: None,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        issued_at,
        expires_at: issued_at + 3_600,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, signer).test_expect("sign capability");
    assert!(token
        .verify_signature(issuer)
        .test_expect("verify capability"));
    token
}
