//! End-to-end coverage for a purchased finding reveal: an admitted listing is discovered through the serve router, bid on through the real
//! marketplace path, reserved by the authoritative purchase coordinator,
//! revealed through the mediating kernel under a delivery-committed grant,
//! settled into a signed purchase record, and recorded into buyer memory
//! with a signed lineage statement back to the delivery receipt. The
//! failure lanes cover every way the reveal must refuse.
//! One sqlite authority store provisions both the kernel's durable
//! admission stores and the finding market and purchase stores, so a
//! simulated restart is a genuine re-open of the same database.

use super::super::super::*;
use super::build_router;
use super::finding_evidence_test_support::{
    checkpoint_at, log_checkpoint, make_signed_finding_report as make_signed_report,
    matched_delivery_metadata, FindingReportInputs as ReportInputs,
};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::Request;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chio_core::canonical_json_bytes;
use chio_core::capability::governance::{GovernedTransactionIntent, GovernedTransactionIntentBody};
use chio_core::capability::scope::{
    ChioScope, Constraint, FindingRecoveryMarkerV1, MonetaryAmount, Operation, PromptGrant,
    ResourceGrant, ToolGrant,
};
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, PublicKey, RoleSigner, Signer,
};
use chio_core::merkle::MerkleTree;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::checkpoint::{KernelCheckpoint, ReceiptInclusionProof};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::kinds::TrustLevel;
use chio_core::receipt::lineage::{
    ReceiptLineageRelationKind, SignedBodyRef, SignedExportEnvelope,
};
use chio_core::receipt::metadata::{
    DeliveryContract, DeliveryResult, FindingDelivery, FindingDeliverySettlementMode,
    FindingMediaTypeCheck, FindingRecovery, FindingTransformProfile,
    DELIVERY_CONTRACT_METADATA_KEY, DELIVERY_CONTRACT_SCHEMA, FINDING_DELIVERY_METADATA_KEY,
    FINDING_DELIVERY_SCHEMA, FINDING_RECOVERY_METADATA_KEY,
};
use chio_core::sha256_hex;
use chio_core::AnchorInclusionProof;
use chio_finding::{
    compute_admission_id, compute_allocation_id, compute_authorization_id, compute_finding_id,
    compute_profile_id, compute_terms_id, derive_finding_recovery_id, derive_purchase_key,
    sign_finding, verify_finding, verify_signed_failed_delivery, verify_signed_purchase_record,
    Finding, FindingAdmission, FindingAuthorityKeyPolicy, FindingAuthorityStatus,
    FindingBackingRequirement, FindingBondBacking, FindingBondClass, FindingChallengeBondLimit,
    FindingChallengeVerifierProfile, FindingCheckpointLogPolicy, FindingClaimedVerdict,
    FindingCollateralVault, FindingDescriptor, FindingEvidenceClass, FindingFacetKind,
    FindingFeeEvent, FindingFeeTerminalBinding, FindingGuaranteeClass, FindingMarketTerms,
    FindingOutcomeClass, FindingPayee, FindingPoolBinding, FindingPredicate,
    FindingPurchaseContext, FindingReceiptRole, FindingReceiptSignerRole, FindingRecipeEnvironment,
    FindingRecipePhase, FindingRecipePhaseKind, FindingRecoveryContext, FindingReplayRecipeInput,
    FindingResourceCaps, FindingSellerAuthorization, SignedFindingAdmission,
    SignedFindingAuthorityStatus, SignedFindingBondBacking, SignedFindingChallengeVerifierProfile,
    SignedFindingMarketTerms, SignedFindingSellerAuthorization, SignedFindingVerifierReport,
    FINDING_ADMISSION_SCHEMA_V1, FINDING_AUTHORITY_STATUS_SCHEMA_V1,
    FINDING_BOND_BACKING_SCHEMA_V1, FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1,
    FINDING_MARKET_TERMS_SCHEMA_V1, FINDING_RECOVERY_CONTEXT_SCHEMA_V1,
    FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1, FINDING_SCHEMA_V1,
    FINDING_SELLER_AUTHORIZATION_KEY_EPOCH_V1, FINDING_SELLER_AUTHORIZATION_SCHEMA_V1,
    PURCHASE_CONTEXT_SCHEMA,
};
use chio_finding_verifier::ResolvedReceiptEvidence;
use chio_http_serve::{apply_server_hygiene, ServeHygieneConfig};
use chio_kernel::finding_purchase::{
    FindingPoolFunding, FINDING_PURCHASE_CONTEXT_KEY, FINDING_STATUS_PROOF_CONTEXT_KEY,
};
use chio_kernel::finding_recovery::FINDING_RECOVERY_CONTEXT_ARGUMENT;
use chio_kernel::test_support::RetainedTestOrigins;
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    KernelError, NestedFlowBridge, PaymentAdapter, PaymentAuthorization, PaymentAuthorizationState,
    PaymentAuthorizeRequest, PaymentError, PaymentRailMode, PaymentResult, RailSettlementStatus,
    ToolCallOutput, ToolCallRequest, ToolCallResponse, ToolServerConnection, Verdict,
    DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_kernel_core::evidence_verify::{
    build_inclusion_proof, checkpoint_log_id, CheckpointSigner,
};
use chio_open_market::bidding::{
    BidMintContext, BidRequest, RequestedScope, ReservationReceipt, SellerCapabilityBinding,
    SignedAcceptedBid, SignedAskResponse, SignedBidRequest, SignedReservationReceipt,
    VerifiedReservationReceipt, BID_REQUEST_SCHEMA, RESERVATION_RECEIPT_SCHEMA,
};
use chio_open_market::fee_schedule::{
    build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
    OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope, OpenMarketFeeScheduleIssueRequest,
    SignedOpenMarketFeeSchedule,
};
use chio_open_market::finding_admission::{
    accept_finding_purchase, bid_with_finding_purchase, verify_finding_admission,
    FindingAdmissionContext, FindingAdmissionPenaltyGate,
    FindingAllocationSnapshot as SeamAllocationSnapshot, FindingAllocationStatus,
    FindingConstituentExpiryBounds, FindingFeeScheduleGate, VerifiedFindingAdmission,
};
use chio_open_market::listing::{
    GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
    GenericListingCompatibilityReference, GenericListingFreshnessState,
    GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
    GenericNamespaceArtifact, GenericNamespaceLifecycleState, GenericNamespaceOwnership,
    GenericRegistryPublisher, GenericRegistryPublisherRole, Listing, ListingPricingHint,
    ListingSla, SignedGenericListing, SignedGenericNamespace, SignedListingPricingHint,
    GENERIC_LISTING_ARTIFACT_SCHEMA, GENERIC_NAMESPACE_ARTIFACT_SCHEMA,
    LISTING_PRICING_HINT_SCHEMA,
};
use chio_open_market::purchase_verification::{
    derive_payment_operation_id, derive_purchase_intent_id, PurchaseVerificationAuthorities,
    PurchaseVerificationInputs,
};
use chio_open_market::recovery::{
    mint_verified_finding_recovery_grant, verify_finding_recovery_context,
    RecoveryVerificationAuthorities, RecoveryVerificationInputs,
};
use chio_settle::{
    finding_anchor_checkpoint_statement_sha256, FindingAnchorCheckpointPublication,
    SignedFindingAnchorCheckpointPublication, FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1,
};
use chio_store_sqlite::finding_market_store::FindingAllocationState;
use chio_store_sqlite::{
    FindingPublicPurchaseRequestBinding, FindingPurchaseEncumbranceState,
    FindingPurchaseReservationState, FindingPurchaseSlotState, SqliteFindingStatusStore,
};
use futures_util::stream;

#[path = "finding_wedge_purchase_e2e_tests/dpop_fixture.rs"]
mod dpop_fixture;
use dpop_fixture::{dpop_proof, dpop_proof_at, fixture_dpop_authority};

#[path = "finding_wedge_purchase_e2e_tests/admission_evidence.rs"]
mod admission_evidence;
#[path = "finding_wedge_purchase_e2e_tests/durable_finalization_tests.rs"]
mod durable_finalization_tests;
#[path = "finding_wedge_purchase_e2e_tests/operator_recovery_tests.rs"]
mod operator_recovery_tests;
#[path = "finding_wedge_purchase_e2e_tests/public_route_support.rs"]
mod public_route_support;
#[path = "finding_wedge_purchase_e2e_tests/replay_determinism_tests.rs"]
mod replay_determinism_tests;
#[path = "finding_wedge_purchase_e2e_tests/token_binding_tests.rs"]
mod token_binding_tests;
use public_route_support::{
    assert_terminal_cannot_rebind_public_request, FixedTerminalExecutor, RoutedPurchaseExecutor,
};
include!("finding_wedge_purchase_e2e_tests/listing_authority_regressions.rs");
use tower::ServiceExt;

use crate::test_keys::{key_id, keypair, pins, public_key, role_signer, shared_role_signer};
use crate::trust_control::finding_challenge_coordinator::FindingAuthorityStatusResolver;
use crate::trust_control::finding_purchase_coordinator::{
    derive_reservation_id, CoordinatorPurchaseAuthorityStatus, CoordinatorReservationReader,
    FindingPurchaseCoordinator, PurchaseCoordinatorError,
};
use crate::trust_control::finding_purchase_routes::{
    AuthenticatedFindingBuyer, FindingBuyerAuthenticationError, FindingPurchaseExecutionError,
    FindingPurchaseExecutor, FindingPurchaseRequest, FindingPurchaseResult,
    FindingPurchaseSettlementTerminal, FindingPurchaseVerdict, FindingPurchasedOutput,
    FINDING_PURCHASE_MAX_BODY_BYTES, FINDING_PURCHASE_MAX_OUTPUT_BYTES,
    FINDING_PURCHASE_RESULT_SCHEMA,
};
use crate::trust_control::finding_purchase_verifier::{
    retained_purchase_terms, MarketFindingPurchaseVerifier, PurchaseAuthorityPins,
    RetainedPurchaseOriginal, StorePurchaseAuthority,
};
use crate::trust_control::finding_recovery_verifier::MarketFindingRecoveryVerifier;
use crate::trust_control::finding_reveal_server::{
    FindingRevealServer, SealedFindingPayload, READ_FINDING_TOOL,
};
use crate::trust_control::finding_status_verifier::MarketFindingStatusVerifier;

type AnyError = Box<dyn std::error::Error>;
type TestResult = Result<(), AnyError>;

const SERVICE_TOKEN: &str = "service-secret";
const BUYER_TOKEN: &str = "buyer-secret";
const VENUE_ID: &str = "venue-wedge";
const LISTING_ID: &str = "listing-finding-purchase-0001";
const SERVER_ID: &str = "finding-server.seller.example";
const PUBLISHER_OPERATOR_ID: &str = "seller-operator";
const AUDIT_POOL_PRINCIPAL: &str = "pool:audit";
const AUDIT_POOL_DESTINATION: &str = "rail:venue-ledger:audit-pool";
const COMMUNITY_FUND_DESTINATION: &str = "0xcccccccccccccccccccccccccccccccccccccccc";
const PAYOUT_DESTINATION: &str = "rail:venue-ledger:seller-42";
/// Kernel authority seeds. They match the market roster: Receipt 21,
/// Dispatch 97 and Checkpoint 23, with the seller Capability issuer 92 as
/// the kernel's own Capability slot, as the operator executor composes it.
const KERNEL_RECEIPT_SEED: u8 = 21;
const KERNEL_DISPATCH_SEED: u8 = 97;
const KERNEL_CHECKPOINT_SEED: u8 = 23;
const SELLER_CAPABILITY_SEED: u8 = 92;
const RESERVATION_SEED: u8 = 91;
const PURCHASE_SEED: u8 = 16;
const FAILED_DELIVERY_SEED: u8 = 17;
const LISTING_SEED: u8 = 24;
const BUYER_SEED: u8 = 31;
const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUED_AT: u64 = 1_700_000_000;
const REPORT_MATURATION_SECS: u64 = 5;
const WINDOW_EXPIRES_AT: u64 = 1_900_000_000;
const ADMISSION_EXPIRES_AT: u64 = 1_890_000_000;
const LONG_EPOCH_SECS: u64 = 2_592_000;
const PUBLICATION_FEE_UNITS: u64 = 5;
const PARTICIPATION_FEE_UNITS: u64 = 3;
const STAKE_UNITS: u64 = 50;
const EXPOSURE_UNITS: u64 = 450;
const LOCKED_UNITS: u64 = 500;
const REQUIREMENT_UNITS: u64 = 5_000;
const PRICE_UNITS: u64 = 300;
const RESERVATION_TTL_SECS: u64 = 3_600;
const LIABILITY_RETENTION_SECS: u64 = 604_800 + 2_592_000 + 259_200 + 86_400;
const TOKEN_ID: &str = "finding-purchase-token-0001";
const BUYER_PAYOUT: &str = "0x1111111111111111111111111111111111111111";
const OTHER_BUYER_PAYOUT: &str = "0x2222222222222222222222222222222222222222";
const REVEAL_MEDIA_TYPE: &str = "application/json";
const SEALED_PAYLOAD: &[u8] = br#"{"finding":"same-second revocations require a durable monotonic cursor","repro":"insert cap-revoke-leader and cap-revoke-follower at the same revoked_at after the peer cursor advances"}"#;
const OTHER_PAYLOAD: &[u8] = br#"{"repro":"a different payload entirely"}"#;

// ---------------------------------------------------------------------------
// Shared artifact builders
// ---------------------------------------------------------------------------

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".to_string(),
    }
}

#[path = "finding_wedge_purchase_e2e_tests/canonical_fixture.rs"]
mod canonical_fixture;
use canonical_fixture::{canonical_string, digest_of, reveal_envelope};

/// A buyer fixture, identified by its `test_keys` seed.
#[derive(Clone, Copy)]
struct Buyer(u8);

impl Buyer {
    fn keypair(self) -> Keypair {
        keypair(self.0)
    }

    fn public_key(self) -> PublicKey {
        public_key(self.0)
    }

    /// The buyer's Subject signer for bids, acceptances and DPoP proofs.
    fn subject(self) -> RoleSigner {
        role_signer(self.0, AuthorityRole::Subject)
    }
}

fn missing(context: &'static str) -> AnyError {
    Box::new(std::io::Error::other(context))
}

fn authority_pin(seed: u8, label: &str) -> FindingAuthorityPin {
    FindingAuthorityPin {
        authority_id: format!("authority-{label}"),
        public_key: keypair(seed).public_key().to_text(),
        key_epoch: 1,
        valid_from: ISSUED_AT,
        valid_until: WINDOW_EXPIRES_AT,
        revocation_status_ref: "revocations/finding-market".to_string(),
    }
}

fn listing_authority_pin() -> FindingAuthorityPin {
    let mut pin = authority_pin(24, "listing");
    pin.authority_id = PUBLISHER_OPERATOR_ID.to_string();
    pin
}

fn key_policy(seed: u8, label: &str) -> FindingAuthorityKeyPolicy {
    FindingAuthorityKeyPolicy {
        authority_id: format!("authority-{label}"),
        key: keypair(seed).public_key().id(),
        key_epoch: 1,
        valid_from: ISSUED_AT,
        valid_until: WINDOW_EXPIRES_AT,
        rotation_policy_ref: "rotation-policy-v1".to_string(),
        revocation_status_ref: "revocations/finding-market".to_string(),
    }
}

fn signed_verifier_authority_status(
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = authority_pin(15, "verifier-report");
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_governance_authority_status(
    observed_at: u64,
    revoked_from: Option<u64>,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = authority_pin(1, "governance");
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_venue_authority_status(
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = authority_pin(6, "venue");
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_listing_authority_status(
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = listing_authority_pin();
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_status_operator_authority_status(
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = market_config().status_feed_operator.authority;
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_seller_authorization_status(
    authorization: &SignedFindingSellerAuthorization,
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: authorization.body.revocation_status_ref.clone(),
            authority_id: authorization.body.authorization_id.clone(),
            key: authorization.body.issuer.clone(),
            key_epoch: FINDING_SELLER_AUTHORIZATION_KEY_EPOCH_V1,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

fn signed_collateral_authority_status(
    observed_at: u64,
) -> Result<SignedFindingAuthorityStatus, AnyError> {
    let pin = authority_pin(4, "collateral");
    let key = pin.key()?.id();
    Ok(SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at,
        },
        &role_signer(37, AuthorityRole::Subject),
    )?)
}

struct TestTerminalAuthorityStatusResolver {
    revoked_authority_id: Option<String>,
    observed_at_lag_secs: u64,
}

impl TestTerminalAuthorityStatusResolver {
    fn live() -> Self {
        Self {
            revoked_authority_id: None,
            observed_at_lag_secs: 0,
        }
    }

    fn cached(observed_at_lag_secs: u64) -> Self {
        Self {
            revoked_authority_id: None,
            observed_at_lag_secs,
        }
    }

    fn revoked(authority_id: &str) -> Self {
        Self {
            revoked_authority_id: Some(authority_id.to_owned()),
            observed_at_lag_secs: 0,
        }
    }
}

impl FindingAuthorityStatusResolver for TestTerminalAuthorityStatusResolver {
    fn resolve(
        &self,
        pin: &FindingAuthorityPin,
        now: u64,
    ) -> Result<SignedFindingAuthorityStatus, String> {
        let key = pin.key().map_err(|error| error.to_string())?.id();
        SignedExportEnvelope::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: pin.revocation_status_ref.clone(),
                authority_id: pin.authority_id.clone(),
                key,
                key_epoch: pin.key_epoch,
                revoked_from: (self.revoked_authority_id.as_deref()
                    == Some(pin.authority_id.as_str()))
                .then_some(now),
                observed_at: now.saturating_sub(self.observed_at_lag_secs),
            },
            &role_signer(37, AuthorityRole::Subject),
        )
        .map_err(|error| error.to_string())
    }

    fn checkpoint_publication(
        &self,
        proof: &AnchorInclusionProof,
        now: u64,
    ) -> Result<SignedFindingAnchorCheckpointPublication, String> {
        SignedExportEnvelope::sign(
            FindingAnchorCheckpointPublication {
                schema: FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1.to_string(),
                checkpoint_statement_sha256: finding_anchor_checkpoint_statement_sha256(proof)
                    .map_err(|error| error.to_string())?,
                checkpoint_seq: proof.checkpoint_statement.checkpoint_seq,
                published_at: proof.checkpoint_statement.issued_at,
                observed_at: now.saturating_sub(self.observed_at_lag_secs),
            },
            &role_signer(37, AuthorityRole::Subject),
        )
        .map_err(|error| error.to_string())
    }
}

fn collateral_registration_raw(
    backing: &SignedFindingBondBacking,
    observed_at: u64,
) -> Result<String, AnyError> {
    canonical_string(&serde_json::json!({
        "backing": serde_json::to_value(backing)?,
        "collateralAuthorityStatus": serde_json::to_value(
            signed_collateral_authority_status(observed_at)?,
        )?,
    }))
}

fn profile_registration_raw(
    profile: &SignedFindingChallengeVerifierProfile,
) -> Result<String, AnyError> {
    let pin = authority_pin(1, "governance");
    let governance_key = pin.key()?.id();
    let status = SignedExportEnvelope::sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: pin.revocation_status_ref,
            authority_id: pin.authority_id,
            key: governance_key,
            key_epoch: pin.key_epoch,
            revoked_from: None,
            observed_at: unix_timestamp_now()
                .unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        },
        &role_signer(37, AuthorityRole::Subject),
    )?;
    canonical_string(&serde_json::json!({
        "profile": serde_json::to_value(profile)?,
        "governanceAuthorityStatus": serde_json::to_value(status)?,
    }))
}

/// The single market resolver every coordinator in these tests shares.
fn market_role_keys() -> Arc<DisjointRoleKeys> {
    Arc::new(
        market_config()
            .role_keys()
            .unwrap_or_else(|error| panic!("trusted fixture market roster: {error}")),
    )
}

fn market_config() -> FindingMarketConfig {
    FindingMarketConfig {
        venue_id: VENUE_ID.to_string(),
        venue: authority_pin(6, "venue"),
        listing: listing_authority_pin(),
        governance_root: authority_pin(1, "governance"),
        governance_authority: authority_pin(60, "governance-authority"),
        authority_status: authority_pin(37, "authority-status"),
        verifier_report: authority_pin(15, "verifier-report"),
        collateral: authority_pin(4, "collateral"),
        purchase: authority_pin(16, "purchase"),
        reservation_authority: authority_pin(91, "reservation"),
        seller_capability_issuer: authority_pin(92, "seller-capability-issuer"),
        failed_delivery: authority_pin(17, "failed-delivery"),
        challenge_evaluator: authority_pin(61, "challenge-evaluator"),
        venue_finalization: authority_pin(62, "venue-finalization"),
        market_penalty: authority_pin(33, "market-penalty"),
        settlement_observer: authority_pin(34, "settlement-observer"),
        anchor_publisher: authority_pin(7, "anchor-publisher"),
        bond_operator_key_id: keypair(96).public_key().id(),
        anchor_operator: FindingAnchorOperatorPin {
            subject: keypair(98).public_key().to_text(),
            receipt: keypair(21).public_key().to_text(),
            checkpoint: keypair(23).public_key().to_text(),
        },
        max_snapshot_age_secs: 3_600,
        settlement_finality_requirement: chio_settle::FindingFinalityRequirement::Confirmations {
            min_depth: 64,
        },
        audit_authority: authority_pin(35, "audit-authority"),
        audit_randomness_witness: authority_pin(38, "audit-randomness-witness"),
        audit_pool: FindingPoolPin {
            principal_id: AUDIT_POOL_PRINCIPAL.to_string(),
            rail_destination: AUDIT_POOL_DESTINATION.to_string(),
            currency: "USD".to_string(),
            authority_epoch: 1,
        },
        challenge_administration_pool: FindingPoolPin {
            principal_id: "pool:challenge-admin".to_string(),
            rail_destination: "rail:venue-ledger:challenge-admin".to_string(),
            currency: "USD".to_string(),
            authority_epoch: 1,
        },
        community_fund_destination: COMMUNITY_FUND_DESTINATION.to_string(),
        status_feed_operator_ref: "status-feed/venue-wedge".to_string(),
        status_feed_operator: FindingStatusOperatorPin {
            feed_id: "status-feed/venue-wedge".to_string(),
            role: FINDING_STATUS_OPERATOR_ROLE.to_string(),
            authority: authority_pin(36, "status-operator"),
            rotation_policy_ref: "rotation-policy/status-feed-v1".to_string(),
            authorization_sha256: sha256_hex(b"status-operator-authorization"),
            revoked_from: None,
        },
        status_feed_service_bond: FindingStatusServiceBond {
            bond_id: "status-bond-venue-wedge".to_string(),
            feed_id: "status-feed/venue-wedge".to_string(),
            operator_id: "authority-status-operator".to_string(),
            locked_units: 1_000,
            currency: "USD".to_string(),
            valid_from: ISSUED_AT,
            valid_until: WINDOW_EXPIRES_AT,
            inclusion_sla_secs: 3_600,
            missed_inclusion_slash_units: 100,
            equivocation_slash_units: 1_000,
            evidence_sha256: sha256_hex(b"status-bond-venue-wedge"),
        },
        status_max_epoch_age_secs: 300,
        fee_schedule_operator_keys: vec![keypair(39).public_key().to_text()],
        receipt_signer_keys: vec![keypair(21).public_key().to_text()],
        dispatch_key: keypair(97).public_key().to_text(),
        checkpoint_signer_keys: vec![keypair(23).public_key().to_text()],
        // The Finding issuer and the two buyers. The seller that signs the
        // listing and terms is the listing pin.
        party_keys: vec![
            keypair(3).public_key().to_text(),
            keypair(31).public_key().to_text(),
            keypair(32).public_key().to_text(),
        ],
    }
}

fn market_state(
    joint: Arc<SqliteAuthorityStore>,
    config: FindingMarketConfig,
) -> TrustServiceState {
    let config = TrustServiceConfig {
        transport: Default::default(),
        listen: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        access: crate::trust_control::caller_credentials::tests::test_access(SERVICE_TOKEN),
        receipt_trust: TrustServiceConfig::test_receipt_trust(),
        capability_issuance: None,
        sqlite_authority: None,
        receipt_db_path: None,
        receipt_query_snapshot_quota_bytes: 2_147_483_648,
        revocation_db_path: None,
        authority_seed_path: None,
        authority_db_path: None,
        authority_keyring_config_path: None,
        authority_keyring_receipt_anchor_root: None,
        budget_db_path: None,
        cluster_peer_replay_db_path: None,
        joint_authority_db_path: None,
        fiscal_runtime: None,
        enterprise_providers_file: None,
        federation_policies_file: None,
        federation_identity: None,
        runtime_attestation_import_signers_file: None,
        trust_service_attestation_seed_path: None,
        scim_lifecycle_file: None,
        verifier_policies_file: None,
        verifier_challenge_db_path: None,
        passport_statuses_file: None,
        revocation_partners_file: None,
        trusted_partner_issuers_file: None,
        trusted_passport_verifier_policy_keys_file: None,
        trusted_certifier_keys_file: None,
        trusted_checkpoint_keys_file: None,
        passport_issuance_offers_file: None,
        certification_registry_file: None,
        certification_discovery_file: None,
        issuance_policy: None,
        runtime_assurance_policy: None,
        advertise_url: None,
        allow_local_peer_urls: true,
        certification_public_metadata_ttl_seconds: 300,
        cluster_sync_interval: std::time::Duration::from_millis(25),
        authority_replication_max_future_skew_seconds: 0,
        roster_policy: None,
        capital_authority: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        finding_market: Some(config),
    };
    TrustServiceState {
        finding_challenge_clock: Arc::new(chio_security_types::clock::SystemClock),
        config,
        authority_keyring: None,
        authority_keyring_seed_path: None,
        stop: TrustStop::for_authority(Some(&joint)),
        joint_authority_store: Some(joint),
        fiscal_runtime: None,
        budget_store: None,
        revocation_store: None,
        passport_revocation_oracle: None,
        partner_revocation_door: Arc::new(crate::trust_control::PartnerRevocationDoor::strict()),
        trusted_partner_issuer_keys: Default::default(),
        runtime_attestation_import_keys: None,
        trust_service_attestation: None,
        trusted_passport_verifier_policy_keys: None,
        trusted_certifier_keys: None,
        receipt_store: None,
        receipt_query_snapshots: None,
        receipt_query_lane: Arc::new(tokio::sync::Semaphore::new(4)),
        evidence_export_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        federation_admission_rate_limiter: Arc::new(std::sync::Mutex::new(
            FederationAdmissionRateLimiter::default(),
        )),
        cluster: None,
        peer_nonces: None,
        cluster_progress: None,
        leader_forward_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_health_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        authority_inspection_lane: Arc::new(tokio::sync::Semaphore::new(8)),
        operator_registry_write_lane: BlockingLane::new("operator_registry_write", 2),
        public_passport_issuance_lane: BlockingLane::new("public_passport_issuance", 2),
        wallet_entitlement_lane: crate::trust_control::ingress_lanes::wallet_entitlement_lane(),
        public_passport_challenge_lane: Arc::new(tokio::sync::Semaphore::new(
            crate::trust_control::report_rendering::PUBLIC_PASSPORT_CHALLENGE_PERMITS,
        )),
        finding_rail: Some(Arc::new(VenueLedgerRailObserver)),
        finding_purchase_executor: None,
        finding_purchase_execution_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_proof_egress_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_seller_submission_executor: None,
        finding_seller_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_challenge_submission_lane: Arc::new(tokio::sync::Semaphore::new(1)),
        finding_authority_status_resolver: Some(Arc::new(
            TestTerminalAuthorityStatusResolver::live(),
        )),
        finding_challenge_executor: None,
    }
}
fn secure_directory(path: &std::path::Path) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn hygiene() -> ServeHygieneConfig {
    ServeHygieneConfig {
        max_body_bytes: Some(1024 * 1024),
        request_timeout: None,
        ..ServeHygieneConfig::default()
    }
}

async fn send(
    state: &TrustServiceState,
    request: Request<Body>,
) -> Result<(StatusCode, Vec<u8>), AnyError> {
    let router = apply_server_hygiene(build_router(state.clone()), &hygiene());
    let response = router.oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, bytes.to_vec()))
}

fn authed_post(uri: &str, body: impl Into<Body>) -> Result<Request<Body>, AnyError> {
    Ok(Request::builder()
        .method("POST")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {SERVICE_TOKEN}"))
        .header("content-type", "application/json")
        .body(body.into())?)
}

fn buyer_post(uri: &str, body: impl Into<Body>) -> Result<Request<Body>, AnyError> {
    Ok(Request::builder()
        .method("POST")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {BUYER_TOKEN}"))
        .header("content-type", "application/json")
        .body(body.into())?)
}

fn public_get(uri: &str) -> Result<Request<Body>, AnyError> {
    Ok(Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())?)
}

fn json_body(bytes: &[u8]) -> Result<serde_json::Value, AnyError> {
    Ok(serde_json::from_slice(bytes)?)
}

/// One evidence receipt signed by the admitted kernel key.
fn evidence_receipt(
    kernel: &RoleSigner,
    index: u32,
    payload_sha256: &str,
) -> Result<ChioReceipt, AnyError> {
    let body = ChioReceiptBody {
        id: String::new(),
        timestamp: ISSUED_AT,
        capability_id: format!("cap-evidence-{index}"),
        tool_server: SERVER_ID.to_string(),
        tool_name: "finding.produce".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({ "step": index }))?,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: payload_sha256.to_string(),
        policy_hash: "policy-wedge".to_string(),
        evidence: Vec::new(),
        metadata: Some(matched_delivery_metadata(payload_sha256, index)?),
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: kernel.public_key()?.id(),
        subject: None,
    };
    Ok(ChioReceipt::sign(body, kernel)?)
}

fn resource_caps() -> FindingResourceCaps {
    FindingResourceCaps {
        max_recipe_bytes: 262_144,
        max_evidence_receipts: 64,
        max_runtime_secs: 900,
        max_memory_bytes: 2_147_483_648,
    }
}

fn recipe_environment() -> FindingRecipeEnvironment {
    FindingRecipeEnvironment {
        runtime_image_sha256: HEX64.to_string(),
        platform: "linux/amd64".to_string(),
        network_policy: "deny_all".to_string(),
        clock_policy: "fixed:1700000000".to_string(),
        randomness_policy: "seed:42".to_string(),
        locale: "C".to_string(),
        timezone: "UTC".to_string(),
    }
}

struct RecipeDependencies {
    blobs: Vec<Vec<u8>>,
    baseline_input_sha256: String,
    candidate_input_sha256: String,
    parameters_sha256: String,
    pre_run_template_sha256: String,
    runner_manifest_sha256: String,
    runtime_image_sha256: String,
}

fn recipe_dependencies() -> RecipeDependencies {
    let blobs = vec![
        b"wedge baseline input bundle".to_vec(),
        b"wedge candidate input bundle".to_vec(),
        b"wedge canonical parameter bundle".to_vec(),
        b"wedge cycle-free pre-run template".to_vec(),
        b"wedge pinned runner manifest".to_vec(),
        b"wedge immutable runtime image".to_vec(),
    ];
    RecipeDependencies {
        baseline_input_sha256: sha256_hex(&blobs[0]),
        candidate_input_sha256: sha256_hex(&blobs[1]),
        parameters_sha256: sha256_hex(&blobs[2]),
        pre_run_template_sha256: sha256_hex(&blobs[3]),
        runner_manifest_sha256: sha256_hex(&blobs[4]),
        runtime_image_sha256: sha256_hex(&blobs[5]),
        blobs,
    }
}

fn build_recipe(
    profile_ref: SignedBodyRef,
    payload_sha256: &str,
    dependencies: &RecipeDependencies,
) -> FindingReplayRecipeInput {
    FindingReplayRecipeInput {
        schema: FINDING_REPLAY_RECIPE_INPUT_SCHEMA_V1.to_string(),
        decision_rule_ref: "decision/replay-v1".to_string(),
        verifier_profile_ref: profile_ref,
        context_sha256: HEX64.to_string(),
        payload_sha256: payload_sha256.to_string(),
        runner_server: SERVER_ID.to_string(),
        runner_tool: "finding.replay".to_string(),
        runner_manifest_sha256: dependencies.runner_manifest_sha256.clone(),
        phases: vec![
            FindingRecipePhase {
                phase: FindingRecipePhaseKind::Baseline,
                input_bundle_sha256: dependencies.baseline_input_sha256.clone(),
                payload_application: "not_applied".to_string(),
            },
            FindingRecipePhase {
                phase: FindingRecipePhaseKind::Candidate,
                input_bundle_sha256: dependencies.candidate_input_sha256.clone(),
                payload_application: "apply_patch_v1".to_string(),
            },
        ],
        parameters_sha256: dependencies.parameters_sha256.clone(),
        environment: FindingRecipeEnvironment {
            runtime_image_sha256: dependencies.runtime_image_sha256.clone(),
            ..recipe_environment()
        },
        resource_bounds: resource_caps(),
        predicate: FindingPredicate::BaselineFailsCandidatePassesV1,
        pre_run_template_sha256: dependencies.pre_run_template_sha256.clone(),
        claimed_verdict: FindingClaimedVerdict::PredicateHolds,
    }
}

fn build_profile(
    governance: &RoleSigner,
    log_id: String,
    runner_manifest_sha256: &str,
) -> Result<SignedFindingChallengeVerifierProfile, AnyError> {
    let mut profile = FindingChallengeVerifierProfile {
        schema: FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1.to_string(),
        profile_id: String::new(),
        governance_authority: governance.public_key()?.id(),
        operator: "venue-operator".to_string(),
        receipt_signers: vec![
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Production,
                policy: key_policy(21, "production"),
            },
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Delivery,
                policy: key_policy(12, "delivery"),
            },
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Replay,
                policy: key_policy(13, "replay"),
            },
        ],
        checkpoint_logs: vec![FindingCheckpointLogPolicy {
            log_id,
            signer: key_policy(23, "checkpoint"),
        }],
        allowed_runner_manifests: vec![runner_manifest_sha256.to_string()],
        required_receipt_semantics: "chio.mediated_spend.v1".to_string(),
        resolver_policy_ref: "resolver-policy-v1".to_string(),
        retention_policy_ref: "retention-forever-v1".to_string(),
        resource_caps: resource_caps(),
        predicate_engine: "chio-replay-v1".to_string(),
        allowed_predicates: vec![FindingPredicate::BaselineFailsCandidatePassesV1],
        required_facets: vec![
            FindingFacetKind::ArtifactIntegrity,
            FindingFacetKind::ReceiptAuthenticity,
            FindingFacetKind::CheckpointMembership,
            FindingFacetKind::RecipeBinding,
            FindingFacetKind::BondBacking,
            FindingFacetKind::GuaranteeConsistency,
        ],
        verifier_report_signer: key_policy(15, "verifier-report"),
        reservation_authority: key_policy(91, "reservation"),
        purchase_authority: key_policy(16, "purchase"),
        failed_delivery_authority: key_policy(17, "failed-delivery"),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    profile.profile_id = compute_profile_id(&profile)?;
    Ok(SignedExportEnvelope::sign(profile, governance)?)
}

/// The signed finding, committed to the exact reveal-envelope digest the
/// seller will serve rather than to a placeholder.
fn build_finding(
    issuer: &RoleSigner,
    replay_recipe_sha256: &str,
    receipt_ids: &[String],
    evidence_checkpoint_ref: &str,
    payload_sha256: &str,
    payload_media_type: &str,
) -> Result<Finding, AnyError> {
    let mut finding = Finding {
        schema: FINDING_SCHEMA_V1.to_string(),
        finding_id: String::new(),
        descriptor: FindingDescriptor {
            topic: "repo:backbay/chio#cognition-market-wedge".to_string(),
            context_sha256: HEX64.to_string(),
            outcome_class: FindingOutcomeClass::VerifiedFix,
        },
        guarantee_class: FindingGuaranteeClass::DeterministicReplay,
        payload_sha256: payload_sha256.to_string(),
        payload_media_type: payload_media_type.to_string(),
        evidence_receipt_ids: receipt_ids.to_vec(),
        evidence_checkpoint_ref: evidence_checkpoint_ref.to_string(),
        evidence_cost: usd(10),
        runtime_assurance_tier: None,
        evidence_class: FindingEvidenceClass::Verified,
        replay_recipe_sha256: Some(replay_recipe_sha256.to_string()),
        intent_commitment_receipt_id: None,
        bond_ref: "bond:pending-allocation".to_string(),
        status_feed_ref: "status-feed/venue-wedge".to_string(),
        license_ref: None,
        price_hint_ref: None,
        issuer: issuer.public_key()?.id(),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
        signature: String::new(),
    };
    finding.finding_id = compute_finding_id(&finding)?;
    Ok(sign_finding(finding, issuer)?)
}

fn build_schedule(operator: &RoleSigner) -> Result<SignedOpenMarketFeeSchedule, AnyError> {
    let request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "https://registry.seller.example".to_string(),
            allowed_listing_operator_ids: Vec::new(),
            allowed_actor_kinds: Vec::new(),
            allowed_admission_classes: Vec::new(),
            policy_reference: None,
        },
        publication_fee: usd(PUBLICATION_FEE_UNITS),
        dispute_fee: usd(25),
        market_participation_fee: usd(PARTICIPATION_FEE_UNITS),
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: usd(REQUIREMENT_UNITS),
            collateral_reference_kind: OpenMarketCollateralReferenceKind::ExternalReference,
            slashable: true,
        }],
        issued_by: "governance@seller.example".to_string(),
        issued_at: Some(ISSUED_AT),
        expires_at: None,
        note: None,
    };
    let artifact = build_open_market_fee_schedule_artifact(
        "https://registry.seller.example",
        None,
        &request,
        ISSUED_AT,
    )?;
    Ok(SignedOpenMarketFeeSchedule::sign(artifact, operator)?)
}

fn build_terms(
    seller: &RoleSigner,
    finding: &Finding,
    artifact_ref: SignedBodyRef,
    profile_ref: SignedBodyRef,
) -> Result<SignedFindingMarketTerms, AnyError> {
    let mut terms = FindingMarketTerms {
        schema: FINDING_MARKET_TERMS_SCHEMA_V1.to_string(),
        terms_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: artifact_ref,
        listing_id: LISTING_ID.to_string(),
        seller: seller.public_key()?.id(),
        backing_requirement: FindingBackingRequirement {
            base_finding_stake: usd(STAKE_UNITS),
            maximum_sale_exposure: usd(EXPOSURE_UNITS),
            collateral_policy: "venue_ledger_exclusive_v1".to_string(),
        },
        filing_window_secs: 86_400,
        claim_window_secs: 604_800,
        appeal_window_secs: 259_200,
        audit_epoch_length_secs: LONG_EPOCH_SECS,
        audit_eligible: true,
        decision_rule_refs: vec!["decision/replay-v1".to_string()],
        verifier_profile_ref: profile_ref,
        challenge_bond_limits: vec![FindingChallengeBondLimit {
            guarantee_class: FindingGuaranteeClass::DeterministicReplay,
            min_bond: usd(10),
            max_bond: usd(100),
        }],
        payout_policy: "pro_rata_capped_v1".to_string(),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    terms.terms_id = compute_terms_id(&terms)?;
    Ok(SignedExportEnvelope::sign(terms, seller)?)
}

fn build_authorization(
    issuer: &RoleSigner,
    seller: KeyId,
    finding: &Finding,
    artifact_ref: SignedBodyRef,
) -> Result<SignedFindingSellerAuthorization, AnyError> {
    let mut authorization = FindingSellerAuthorization {
        schema: FINDING_SELLER_AUTHORIZATION_SCHEMA_V1.to_string(),
        authorization_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: artifact_ref,
        listing_id: LISTING_ID.to_string(),
        issuer: issuer.public_key()?.id(),
        seller,
        provider_server_id: SERVER_ID.to_string(),
        provider_tool: READ_FINDING_TOOL.to_string(),
        payee: FindingPayee::Beneficiary {
            destination: PAYOUT_DESTINATION.to_string(),
            currency: "USD".to_string(),
        },
        revocation_status_ref: "revocations/seller-auth".to_string(),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    authorization.authorization_id = compute_authorization_id(&authorization)?;
    Ok(SignedExportEnvelope::sign(authorization, issuer)?)
}

struct BackingRefs {
    authorization: SignedBodyRef,
    terms: SignedBodyRef,
    profile: SignedBodyRef,
    schedule: SignedBodyRef,
}

fn build_backing(
    collateral: &RoleSigner,
    seller: KeyId,
    finding: &Finding,
    schedule: &SignedOpenMarketFeeSchedule,
    refs: &BackingRefs,
) -> Result<SignedFindingBondBacking, AnyError> {
    let listing_requirement = schedule
        .body
        .bond_requirements
        .iter()
        .find(|requirement| requirement.bond_class == OpenMarketBondClass::Listing)
        .ok_or_else(|| std::io::Error::other("listing bond requirement missing"))?;
    let mut backing = FindingBondBacking {
        schema: FINDING_BOND_BACKING_SCHEMA_V1.to_string(),
        allocation_id: String::new(),
        collateral_authority: collateral.public_key()?.id(),
        seller,
        authorization_ref: refs.authorization,
        finding_id: finding.finding_id.clone(),
        listing_id: LISTING_ID.to_string(),
        terms_ref: refs.terms,
        profile_ref: refs.profile,
        fee_requirement_sha256: sha256_hex(&canonical_json_bytes(listing_requirement)?),
        fee_schedule_ref: refs.schedule,
        bond_class: FindingBondClass::Listing,
        locked_amount: usd(LOCKED_UNITS),
        maximum_sale_exposure: usd(EXPOSURE_UNITS),
        claim_horizon_secs: 604_800,
        audit_horizon_secs: 2_592_000,
        appeal_horizon_secs: 259_200,
        settlement_buffer_secs: 86_400,
        vault: FindingCollateralVault::VenueLedger {
            ledger_account: "vault:finding-collateral".to_string(),
            operator_epoch: 1,
        },
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    backing.allocation_id = compute_allocation_id(&backing)?;
    Ok(SignedExportEnvelope::sign(backing, collateral)?)
}

fn metadata_url(finding_id: &str) -> String {
    format!("https://registry.seller.example/finding/{finding_id}")
}

/// The registry governance key, enrolled under `GovernanceAuthority`.
fn governance_authority_signer() -> RoleSigner {
    role_signer(60, AuthorityRole::GovernanceAuthority)
}

/// The venue's namespace record naming `owner` as the listing signer.
fn build_namespace(owner: KeyId) -> Result<SignedGenericNamespace, AnyError> {
    let body = GenericNamespaceArtifact {
        schema: GENERIC_NAMESPACE_ARTIFACT_SCHEMA.to_string(),
        namespace_id: "ns-registry-seller-example".to_string(),
        lifecycle_state: GenericNamespaceLifecycleState::Active,
        ownership: GenericNamespaceOwnership {
            namespace: "https://registry.seller.example".to_string(),
            owner_id: PUBLISHER_OPERATOR_ID.to_string(),
            owner_name: Some("Seller Operator".to_string()),
            registry_url: "https://registry.seller.example".to_string(),
            signer: owner,
            registered_at: 1,
            transferred_from_owner_id: None,
        },
        boundary: GenericListingBoundary::default(),
    };
    Ok(SignedGenericNamespace::sign(
        body,
        &governance_authority_signer(),
    )?)
}

/// The listing body `owner` claims, naming `finding` by its body digest.
fn listing_body(owner: KeyId, finding: &Finding) -> Result<GenericListingArtifact, AnyError> {
    Ok(GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: LISTING_ID.to_string(),
        namespace: "https://registry.seller.example".to_string(),
        published_at: ISSUED_AT,
        expires_at: Some(WINDOW_EXPIRES_AT),
        status: GenericListingStatus::Active,
        namespace_ownership: GenericNamespaceOwnership {
            namespace: "https://registry.seller.example".to_string(),
            owner_id: PUBLISHER_OPERATOR_ID.to_string(),
            owner_name: Some("Seller Operator".to_string()),
            registry_url: "https://registry.seller.example".to_string(),
            signer: owner,
            registered_at: 1,
            transferred_from_owner_id: None,
        },
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: SERVER_ID.to_string(),
            display_name: Some("Finding server".to_string()),
            metadata_url: Some(metadata_url(&finding.finding_id)),
            resolution_url: None,
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: FINDING_SCHEMA_V1.to_string(),
            source_artifact_id: finding.finding_id.clone(),
            // The Finding's body digest: its content-addressed id.
            source_artifact_sha256: compute_finding_id(finding)?,
        },
        boundary: GenericListingBoundary::default(),
    })
}

/// A listing `operator` signs under `Subject`, claiming itself as owner.
fn build_listing(
    operator: &RoleSigner,
    finding: &Finding,
) -> Result<SignedGenericListing, AnyError> {
    Ok(SignedGenericListing::sign(
        listing_body(operator.public_key()?.id(), finding)?,
        operator,
    )?)
}

fn build_pricing_hint(
    operator: &RoleSigner,
    capability_scope: &str,
) -> Result<SignedListingPricingHint, AnyError> {
    Ok(SignedListingPricingHint::sign(
        ListingPricingHint {
            schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
            listing_id: LISTING_ID.to_string(),
            namespace: "https://registry.seller.example".to_string(),
            provider_operator_id: PUBLISHER_OPERATOR_ID.to_string(),
            capability_scope: capability_scope.to_string(),
            price_per_call: usd(PRICE_UNITS),
            sla: ListingSla {
                max_latency_ms: 200,
                availability_bps: 9_995,
                throughput_rps: 100,
            },
            revocation_rate_bps: 5,
            recent_receipts_volume: 2_500,
            issued_at: ISSUED_AT,
            expires_at: WINDOW_EXPIRES_AT,
        },
        operator,
    )?)
}

fn fee_terminal_binding(
    schedule_ref: SignedBodyRef,
    event: FindingFeeEvent,
    amount: MonetaryAmount,
    finding_id: &str,
) -> Result<FindingFeeTerminalBinding, AnyError> {
    let idempotency_key = chio_store_sqlite::finding_market_store::finding_fee_idempotency_key(
        &schedule_ref.to_hex(),
        &event,
        finding_id,
        LISTING_ID,
    );
    let instruction = FindingRailInstruction {
        idempotency_key,
        payer: PUBLISHER_OPERATOR_ID.to_string(),
        amount_units: amount.units,
        currency: amount.currency.clone(),
        pool_principal_id: AUDIT_POOL_PRINCIPAL.to_string(),
        rail_destination: AUDIT_POOL_DESTINATION.to_string(),
    };
    let instruction_sha256 = digest_of(&instruction)?;
    let observation = FindingRailObservation {
        instruction_sha256: instruction_sha256.clone(),
        amount_units: amount.units,
        currency: amount.currency.clone(),
        rail_destination: AUDIT_POOL_DESTINATION.to_string(),
        rail: "venue-ledger".to_string(),
    };
    let observation_sha256 = digest_of(&observation)?;
    Ok(FindingFeeTerminalBinding {
        fee_schedule_ref: schedule_ref,
        event,
        payer: PUBLISHER_OPERATOR_ID.to_string(),
        amount,
        pool_principal_id: AUDIT_POOL_PRINCIPAL.to_string(),
        rail_destination: AUDIT_POOL_DESTINATION.to_string(),
        instruction_sha256,
        observation_sha256,
    })
}

// ---------------------------------------------------------------------------
// The artifact web behind one admitted, purchasable finding listing
// ---------------------------------------------------------------------------

/// How the seller's sealed bytes relate to what the finding committed to.
#[derive(Clone, Copy)]
struct RevealCase {
    /// Media type the signed finding advertises.
    finding_media_type: &'static str,
    /// Media type inside the envelope the finding's digest commits to.
    committed_media_type: &'static str,
    /// Payload inside the envelope the finding's digest commits to.
    committed_payload: &'static [u8],
    /// Media type the seller actually seals.
    sealed_media_type: &'static str,
    /// Payload the seller actually seals.
    sealed_payload: &'static [u8],
}

impl RevealCase {
    /// The seller serves exactly the envelope the finding committed to.
    const fn honest() -> Self {
        Self {
            finding_media_type: REVEAL_MEDIA_TYPE,
            committed_media_type: REVEAL_MEDIA_TYPE,
            committed_payload: SEALED_PAYLOAD,
            sealed_media_type: REVEAL_MEDIA_TYPE,
            sealed_payload: SEALED_PAYLOAD,
        }
    }

    /// The seller seals different bytes than the finding committed to.
    const fn digest_mismatch() -> Self {
        Self {
            sealed_payload: OTHER_PAYLOAD,
            ..Self::honest()
        }
    }

    /// The digest matches but the envelope advertises a media type the
    /// finding does not.
    const fn media_mismatch() -> Self {
        Self {
            finding_media_type: REVEAL_MEDIA_TYPE,
            committed_media_type: "text/markdown",
            committed_payload: SEALED_PAYLOAD,
            sealed_media_type: "text/markdown",
            sealed_payload: SEALED_PAYLOAD,
        }
    }
}

struct MarketWeb {
    fee_schedule_operator: Keypair,
    venue: Keypair,
    finding: Finding,
    finding_id: String,
    raw_finding: String,
    recipe_bytes: Vec<u8>,
    recipe_sha256: String,
    recipe_dependencies: Vec<Vec<u8>>,
    profile: SignedFindingChallengeVerifierProfile,
    profile_raw: String,
    receipts: Vec<ResolvedReceiptEvidence>,
    checkpoint: KernelCheckpoint,
    schedule: SignedOpenMarketFeeSchedule,
    terms: SignedFindingMarketTerms,
    backing: SignedFindingBondBacking,
    allocation_id: String,
    namespace: SignedGenericNamespace,
    listing: SignedGenericListing,
    pricing_hint: SignedListingPricingHint,
    authorization: SignedFindingSellerAuthorization,
    report: SignedFindingVerifierReport,
    admission: SignedFindingAdmission,
    admission_ref: SignedBodyRef,
    admission_json: String,
    admission_sha256: String,
    scope: String,
    case: RevealCase,
}

impl MarketWeb {
    fn build(case: RevealCase) -> Result<Self, AnyError> {
        // The listing operator is also the seller the authorization names.
        // Its offers are minted by the seller Capability issuer the market
        // binds to that seller.
        let operator = key_id(LISTING_SEED);
        let fee_schedule_operator = keypair(39);
        let governance = keypair(1);
        let issuer = keypair(3);
        let collateral = keypair(4);
        let venue = keypair(6);
        let kernel = keypair(21);

        // Production receipts authenticate the exact payload digest later
        // promoted into the Finding and replay recipe.
        let committed_digest = digest_of(&reveal_envelope(
            case.committed_media_type,
            case.committed_payload,
        ))?;
        let first = evidence_receipt(&kernel_receipt_signer(), 0, &committed_digest)?;
        let second = evidence_receipt(&kernel_receipt_signer(), 1, &committed_digest)?;
        let first_bytes = canonical_json_bytes(&first)?;
        let second_bytes = canonical_json_bytes(&second)?;
        let tree = MerkleTree::from_leaves(&[first_bytes.clone(), second_bytes.clone()])?;
        let checkpoint_signer = keypair(23);
        let checkpoint = checkpoint_at(
            log_checkpoint(
                1,
                1,
                2,
                &[first_bytes.clone(), second_bytes.clone()],
                &checkpoint_signer,
            )?,
            ISSUED_AT,
            &checkpoint_signer,
        )?;
        let log_id = checkpoint_log_id(&checkpoint);
        let evidence_checkpoint_ref = format!("{log_id}#1");
        let receipts = vec![
            ResolvedReceiptEvidence {
                receipt: first.clone(),
                canonical_receipt_bytes: first_bytes,
                inclusion_proof: build_inclusion_proof(&tree, 0, 1, 1)?,
            },
            ResolvedReceiptEvidence {
                receipt: second.clone(),
                canonical_receipt_bytes: second_bytes,
                inclusion_proof: build_inclusion_proof(&tree, 1, 1, 2)?,
            },
        ];

        let recipe_dependencies = recipe_dependencies();
        let profile = build_profile(
            &role_signer(1, AuthorityRole::Subject),
            log_id,
            &recipe_dependencies.runner_manifest_sha256,
        )?;
        let profile_raw = canonical_string(&profile)?;
        let profile_ref = profile.body_ref()?;
        // The finding commits to the digest of the whole reveal envelope,
        // which is what the kernel compares the delivered output against,
        // and the replay recipe commits to the same payload.
        let recipe = build_recipe(profile_ref, &committed_digest, &recipe_dependencies);
        let recipe_bytes = canonical_json_bytes(&recipe)?;
        let recipe_sha256 = sha256_hex(&recipe_bytes);
        let receipt_ids = vec![first.id.clone(), second.id.clone()];
        let finding = build_finding(
            &role_signer(3, AuthorityRole::Subject),
            &recipe_sha256,
            &receipt_ids,
            &evidence_checkpoint_ref,
            &committed_digest,
            case.finding_media_type,
        )?;
        let raw_finding = canonical_string(&finding)?;
        let artifact_ref =
            verify_finding(&finding, &issuer.public_key().id(), &*market_role_keys())?;

        let schedule = build_schedule(&role_signer(39, AuthorityRole::OperatorConfig))?;
        let schedule_ref = schedule.body_ref()?;
        let seller_signer = role_signer(LISTING_SEED, AuthorityRole::Subject);
        let terms = build_terms(&seller_signer, &finding, artifact_ref, profile_ref)?;
        let authorization = build_authorization(
            &role_signer(3, AuthorityRole::Subject),
            operator,
            &finding,
            artifact_ref,
        )?;
        let backing = build_backing(
            &role_signer(4, AuthorityRole::Subject),
            operator,
            &finding,
            &schedule,
            &BackingRefs {
                authorization: authorization.body_ref()?,
                terms: terms.body_ref()?,
                profile: profile_ref,
                schedule: schedule_ref,
            },
        )?;
        let allocation_id = backing.body.allocation_id.clone();
        let namespace = build_namespace(operator)?;
        let listing = build_listing(&seller_signer, &finding)?;
        let scope = format!("finding:{}", finding.finding_id);
        let pricing_hint = build_pricing_hint(&seller_signer, &scope)?;

        let report = make_signed_report(
            &ReportInputs {
                governance: &governance,
                kernel: &kernel,
                profile: &profile,
                finding: &finding,
                raw_finding: &raw_finding,
                receipts: &receipts,
                checkpoint: &checkpoint,
                recipe_bytes: &recipe_bytes,
                backing: &backing,
                terms: &terms,
                fee_schedule: &schedule,
                collateral: &collateral,
                fee_schedule_operator: &fee_schedule_operator,
                checkpoint_signer: &checkpoint_signer,
            },
            unix_timestamp_now()
                .unwrap_or_else(|error| panic!("trusted fixture clock: {error}"))
                .saturating_add(REPORT_MATURATION_SECS),
        )?;

        let mut admission = FindingAdmission {
            schema: FINDING_ADMISSION_SCHEMA_V1.to_string(),
            admission_id: String::new(),
            venue: venue.public_key().id(),
            venue_id: VENUE_ID.to_string(),
            finding_id: finding.finding_id.clone(),
            finding_artifact_ref: artifact_ref,
            seller_authorization_ref: authorization.body_ref()?,
            listing_id: LISTING_ID.to_string(),
            listing_ref: listing.body_ref()?,
            server_id: SERVER_ID.to_string(),
            metadata_url: metadata_url(&finding.finding_id),
            pricing_hint_ref: pricing_hint.body_ref()?,
            capability_scope: scope.clone(),
            publisher_operator_id: PUBLISHER_OPERATOR_ID.to_string(),
            payee_destination: PAYOUT_DESTINATION.to_string(),
            fee_schedule_ref: schedule_ref,
            verifier_report_id: report.body.report_id.clone(),
            verifier_report_ref: report.body_ref()?,
            terms_ref: terms.body_ref()?,
            profile_ref,
            fee_terminals: vec![
                fee_terminal_binding(
                    schedule_ref,
                    FindingFeeEvent::Publication,
                    usd(PUBLICATION_FEE_UNITS),
                    &finding.finding_id,
                )?,
                fee_terminal_binding(
                    schedule_ref,
                    FindingFeeEvent::ParticipationEpoch { epoch_index: 0 },
                    usd(PARTICIPATION_FEE_UNITS),
                    &finding.finding_id,
                )?,
            ],
            backing_allocation_id: allocation_id.clone(),
            backing_ref: backing.body_ref()?,
            audit_pool: FindingPoolBinding {
                principal_id: AUDIT_POOL_PRINCIPAL.to_string(),
                rail_destination: AUDIT_POOL_DESTINATION.to_string(),
                currency: "USD".to_string(),
                authority_epoch: 1,
            },
            challenge_administration_pool: FindingPoolBinding {
                principal_id: "pool:challenge-admin".to_string(),
                rail_destination: "rail:venue-ledger:challenge-admin".to_string(),
                currency: "USD".to_string(),
                authority_epoch: 1,
            },
            community_fund_destination: COMMUNITY_FUND_DESTINATION.to_string(),
            status_feed_operator_ref: "status-feed/venue-wedge".to_string(),
            reservation_authority: key_policy(91, "reservation"),
            purchase_authority: key_policy(16, "purchase"),
            failed_delivery_authority: key_policy(17, "failed-delivery"),
            issued_at: ISSUED_AT,
            expires_at: ADMISSION_EXPIRES_AT,
        };
        admission.admission_id = compute_admission_id(&admission)?;
        let admission: SignedFindingAdmission =
            SignedExportEnvelope::sign(admission, &role_signer(6, AuthorityRole::Subject))?;
        let admission_ref = admission.body_ref()?;
        let admission_json = canonical_string(&admission)?;
        let admission_sha256 = sha256_hex(admission_json.as_bytes());

        Ok(MarketWeb {
            fee_schedule_operator,
            venue,
            finding_id: finding.finding_id.clone(),
            finding,
            raw_finding,
            recipe_bytes,
            recipe_sha256,
            recipe_dependencies: recipe_dependencies.blobs,
            profile,
            profile_raw,
            receipts,
            checkpoint,
            schedule,
            terms,
            backing,
            allocation_id,
            namespace,
            listing,
            pricing_hint,
            authorization,
            report,
            admission,
            admission_ref,
            admission_json,
            admission_sha256,
            scope,
            case,
        })
    }

    fn activate_request(&self) -> Result<String, AnyError> {
        Ok(serde_json::json!({
            "admission": serde_json::to_value(&self.admission)?,
            "collateralAuthorityStatus": serde_json::to_value(
                signed_collateral_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")))?,
            )?,
            "profileGovernanceAuthorityStatus": serde_json::to_value(
                signed_governance_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")), None)?,
            )?,
            "venueAuthorityStatus": serde_json::to_value(signed_venue_authority_status(
                unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
            )?)?,
            "listingAuthorityStatus": serde_json::to_value(signed_listing_authority_status(
                unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
            )?)?,
            "statusOperatorAuthorityStatus": serde_json::to_value(
                signed_status_operator_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")))?,
            )?,
            "sellerAuthorization": serde_json::to_value(&self.authorization)?,
            "sellerAuthorizationStatus": serde_json::to_value(
                signed_seller_authorization_status(
                    &self.authorization,
                    unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
                )?,
            )?,
            "terms": serde_json::to_value(&self.terms)?,
            "backing": serde_json::to_value(&self.backing)?,
            "feeSchedule": serde_json::to_value(&self.schedule)?,
            "verifierReport": serde_json::to_value(&self.report)?,
            "verifierAuthorityStatus": serde_json::to_value(signed_verifier_authority_status(
                unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
            )?)?,
            "namespace": serde_json::to_value(&self.namespace)?,
            "listing": serde_json::to_value(&self.listing)?,
            "pricingHint": serde_json::to_value(&self.pricing_hint)?,
        })
        .to_string())
    }

    fn listing_entry(&self) -> Listing {
        Listing {
            rank: 1,
            listing: self.listing.clone(),
            pricing: self.pricing_hint.clone(),
            publisher: GenericRegistryPublisher {
                role: GenericRegistryPublisherRole::Origin,
                operator_id: PUBLISHER_OPERATOR_ID.to_string(),
                operator_name: Some("Seller Operator".to_string()),
                registry_url: "https://registry.seller.example".to_string(),
                upstream_registry_urls: Vec::new(),
            },
            freshness: GenericListingReplicaFreshness {
                state: GenericListingFreshnessState::Fresh,
                age_secs: 20,
                max_age_secs: 300,
                valid_until: WINDOW_EXPIRES_AT,
                generated_at: unix_timestamp_now()
                    .unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
            },
        }
    }

    fn sealed_payloads(&self) -> HashMap<String, SealedFindingPayload> {
        let mut sealed = HashMap::new();
        sealed.insert(
            self.finding_id.clone(),
            SealedFindingPayload {
                media_type: self.case.sealed_media_type.to_string(),
                payload: self.case.sealed_payload.to_vec(),
            },
        );
        sealed
    }
}

// ---------------------------------------------------------------------------
// Deployment: one sqlite authority store behind both halves
// ---------------------------------------------------------------------------

struct Deployment {
    _temp: tempfile::TempDir,
    database: PathBuf,
    lock_root: PathBuf,
    receipt_db: PathBuf,
    memory_provenance_db: PathBuf,
    web: MarketWeb,
}

fn provision(case: RevealCase) -> Result<Deployment, AnyError> {
    let temp = chio_test_support::private_tempdir()?;
    secure_directory(temp.path())?;
    let database = temp.path().join("authority.db");
    let lock_root = temp.path().join("locks");
    std::fs::create_dir(&lock_root)?;
    secure_directory(&lock_root)?;
    SqliteAuthorityStore::provision(&database, &lock_root)?;
    let receipt_db = temp.path().join("buyer-receipts.db");
    let memory_provenance_db = temp.path().join("buyer-memory-provenance.db");
    let web = MarketWeb::build(case)?;
    Ok(Deployment {
        _temp: temp,
        database,
        lock_root,
        receipt_db,
        memory_provenance_db,
        web,
    })
}

impl Deployment {
    fn open(&self) -> Result<Arc<SqliteAuthorityStore>, AnyError> {
        Ok(Arc::new(SqliteAuthorityStore::open_serving_with_clock(
            &self.database,
            &self.lock_root,
            chio_test_support::clock::clock(),
        )?))
    }

    /// Register the profile, retain the recipe, publish the finding,
    /// register the collateral allocation, then activate the admission.
    async fn seed_and_activate(&mut self, state: &TrustServiceState) -> TestResult {
        // Acyclic publication order: profile, then recipe, then finding.
        let web = &self.web;
        let (status, body) = send(
            state,
            authed_post(
                "/v1/findings/profiles",
                profile_registration_raw(&web.profile)?,
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let (status, body) = send(
            state,
            authed_post("/v1/findings/recipes", web.recipe_bytes.clone())?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            json_body(&body)?["canonicalSha256"],
            serde_json::json!(web.recipe_sha256)
        );

        for dependency in &web.recipe_dependencies {
            let expected_digest = sha256_hex(dependency);
            let (status, body) = send(
                state,
                authed_post("/v1/findings/recipes", dependency.clone())?,
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                json_body(&body)?["canonicalSha256"],
                serde_json::json!(expected_digest)
            );
        }

        let (status, body) = send(
            state,
            authed_post("/v1/findings/publish", web.raw_finding.clone())?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let (status, body) = send(
            state,
            authed_post(
                "/v1/findings/collateral",
                collateral_registration_raw(
                    &web.backing,
                    unix_timestamp_now()
                        .unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
                )?,
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        // Scheduling may take longer than any preselected report offset.
        // Construct the report after collateral acceptance, preserving the
        // production causal-order check instead of guessing a longer timeout.
        self.web.refresh_admission_evidence(state).await?;
        let web = &self.web;
        let authority = state
            .joint_authority_store
            .as_ref()
            .ok_or_else(|| missing("joint authority store before activation"))?;
        publish_live_status_proof_b64(
            authority,
            &web.finding_id,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?;

        let (status, body) = send(
            state,
            authed_post(
                &format!("/v1/findings/{}/activate", web.finding_id),
                web.activate_request()?,
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(json_body(&body)?["outcome"], serde_json::json!("Activated"));
        Ok(())
    }
}

/// The recipe is published before the finding, so the finding's
/// deterministic-replay claim resolves. Ordering is handled by
/// `seed_and_activate`; this recovers the admitted allocation snapshot the
/// pure admission verifier needs.
fn allocation_accepted_at(
    authority: &SqliteAuthorityStore,
    web: &MarketWeb,
) -> Result<u64, AnyError> {
    let allocation = authority
        .finding_market_store()
        .get_allocation(&web.allocation_id)?
        .ok_or_else(|| missing("allocation snapshot"))?;
    assert_eq!(allocation.state, FindingAllocationState::Consumed);
    Ok(allocation.accepted_at)
}

async fn wait_until_unix(target: u64) {
    let remaining = target.saturating_sub(
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    );
    if remaining > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(remaining)).await;
    }
}

fn admission_witness(
    web: &MarketWeb,
    accepted_at: u64,
) -> Result<VerifiedFindingAdmission, AnyError> {
    let venue_key = web.venue.public_key().id();
    let collateral_key = key_id(4);
    let role_keys = market_role_keys();
    let governance = key_id(60);
    let authority = chio_open_market::OpenMarketAuthority {
        keys: role_keys.as_ref(),
        listing: key_id(LISTING_SEED),
        activation: governance,
        charter: governance,
        case: governance,
        fee_schedule: web.fee_schedule_operator.public_key().id(),
        penalty: key_id(33),
        prior_penalty: None,
    };
    let context = FindingAdmissionContext {
        venue_authority: &venue_key,
        finding_issuer: &web.finding.issuer,
        seller_capability: seller_capability(web),
        venue_id: VENUE_ID,
        now: unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        fee_schedule: &web.schedule,
        fee_schedule_gate: FindingFeeScheduleGate::Ungoverned,
        authority: &authority,
        seller_authorization: &web.authorization,
        terms: &web.terms,
        backing: &web.backing,
        allocation_snapshot: SeamAllocationSnapshot {
            allocation_id: web.allocation_id.clone(),
            backing_ref: web.admission.body.backing_ref,
            expires_at: web.backing.body.expires_at,
            status: FindingAllocationStatus::Consumed,
            active_admission_id: Some(web.admission.body.admission_id.clone()),
            prepared_admission_id: None,
            accepted_at,
        },
        bond_backing_observed_at: None,
        penalty_gate: FindingAdmissionPenaltyGate::Ungoverned,
        collateral_authority: &collateral_key,
        constituent_expiry_bounds: FindingConstituentExpiryBounds {
            finding: web.finding.expires_at,
            listing: web.listing.body.expires_at.unwrap_or(u64::MAX),
            pricing_hint: web.pricing_hint.body.expires_at,
            seller_authorization: web.authorization.body.expires_at,
            profile: WINDOW_EXPIRES_AT,
        },
    };
    Ok(verify_finding_admission(&web.admission, &context)?)
}

/// The admitted seller bound to the configured seller Capability issuer.
fn seller_capability(web: &MarketWeb) -> SellerCapabilityBinding {
    SellerCapabilityBinding {
        seller: web.authorization.body.seller,
        issuer: key_id(SELLER_CAPABILITY_SEED),
    }
}

// ---------------------------------------------------------------------------
// Kernel-side wiring
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PaymentCalls {
    authorizations: AtomicU64,
    captures: AtomicU64,
    releases: AtomicU64,
}

type AuthorizeHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

struct ReversibleHoldAdapter {
    calls: Arc<PaymentCalls>,
    authorize_hook: Option<AuthorizeHook>,
}

impl PaymentAdapter for ReversibleHoldAdapter {
    fn egress_allowance_digest(&self) -> &str {
        chio_kernel::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }

    fn rail_id(&self) -> &'static str {
        "wedge-reversible-hold"
    }

    fn rail_mode(&self) -> Option<PaymentRailMode> {
        Some(PaymentRailMode::ReversibleHold)
    }

    fn authorize(
        &self,
        request: &PaymentAuthorizeRequest,
    ) -> Result<PaymentAuthorization, PaymentError> {
        self.calls.authorizations.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.authorize_hook.as_ref() {
            hook().map_err(PaymentError::RailError)?;
        }
        Ok(PaymentAuthorization {
            authorization_id: format!("authorization:{}", request.reference),
            state: PaymentAuthorizationState::Held,
            metadata: serde_json::json!({}),
        })
    }

    fn capture(
        &self,
        authorization_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.calls.captures.fetch_add(1, Ordering::SeqCst);
        Ok(PaymentResult {
            transaction_id: authorization_id.to_owned(),
            settlement_status: RailSettlementStatus::Settled,
            metadata: serde_json::json!({}),
        })
    }

    fn release(
        &self,
        authorization_id: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.calls.releases.fetch_add(1, Ordering::SeqCst);
        Ok(PaymentResult {
            transaction_id: format!("release:{authorization_id}"),
            settlement_status: RailSettlementStatus::Released,
            metadata: serde_json::json!({}),
        })
    }

    fn refund(
        &self,
        transaction_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: transaction_id.to_owned(),
            settlement_status: RailSettlementStatus::Refunded,
            metadata: serde_json::json!({}),
        })
    }

    fn replayed_authorization_metadata(&self, _: &str) -> Result<serde_json::Value, PaymentError> {
        Ok(serde_json::json!({}))
    }
}

/// A final-settlement rail: it prepays, so it cannot arbitrate a compare
/// that only runs after the tool returns.
struct PrepaidFinalAdapter {
    calls: Arc<PaymentCalls>,
}

impl PaymentAdapter for PrepaidFinalAdapter {
    fn egress_allowance_digest(&self) -> &str {
        chio_kernel::payment::EMPTY_PRIVATE_NETWORK_ALLOWANCE_DIGEST
    }

    fn rail_id(&self) -> &'static str {
        "wedge-prepaid-final"
    }

    fn rail_mode(&self) -> Option<PaymentRailMode> {
        Some(PaymentRailMode::PrepaidFinal)
    }

    fn authorize(
        &self,
        request: &PaymentAuthorizeRequest,
    ) -> Result<PaymentAuthorization, PaymentError> {
        self.calls.authorizations.fetch_add(1, Ordering::SeqCst);
        Ok(PaymentAuthorization {
            authorization_id: format!("prepaid:{}", request.reference),
            state: PaymentAuthorizationState::PrepaidFinal,
            metadata: serde_json::json!({}),
        })
    }

    fn capture(
        &self,
        authorization_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.calls.captures.fetch_add(1, Ordering::SeqCst);
        Ok(PaymentResult {
            transaction_id: authorization_id.to_owned(),
            settlement_status: RailSettlementStatus::Settled,
            metadata: serde_json::json!({}),
        })
    }

    fn release(
        &self,
        authorization_id: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        self.calls.releases.fetch_add(1, Ordering::SeqCst);
        Ok(PaymentResult {
            transaction_id: format!("release:{authorization_id}"),
            settlement_status: RailSettlementStatus::Released,
            metadata: serde_json::json!({}),
        })
    }

    fn refund(
        &self,
        transaction_id: &str,
        _amount_units: u64,
        _currency: &str,
        _reference: &str,
    ) -> Result<PaymentResult, PaymentError> {
        Ok(PaymentResult {
            transaction_id: transaction_id.to_owned(),
            settlement_status: RailSettlementStatus::Refunded,
            metadata: serde_json::json!({}),
        })
    }

    fn replayed_authorization_metadata(&self, _: &str) -> Result<serde_json::Value, PaymentError> {
        Ok(serde_json::json!({}))
    }
}

/// Counts dispatches into the buyer-blind reveal server without changing
/// what it serves.
struct CountingRevealServer {
    inner: FindingRevealServer,
    invocations: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl ToolServerConnection for CountingRevealServer {
    fn server_id(&self) -> &str {
        self.inner.server_id()
    }

    fn tool_names(&self) -> Vec<String> {
        self.inner.tool_names()
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        self.inner
            .invoke(tool_name, arguments, nested_flow_bridge)
            .await
    }
}

/// Test memory server for Finding writes and exact-value reads.
struct BuyerMemoryServer;
#[async_trait::async_trait]
impl ToolServerConnection for BuyerMemoryServer {
    fn server_id(&self) -> &str {
        "buyer-memory"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["memory_read".to_owned(), "memory_write".to_owned()]
    }
    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        if tool_name == "memory_read" {
            return Ok(reveal_envelope(REVEAL_MEDIA_TYPE, SEALED_PAYLOAD));
        }
        Ok(serde_json::json!({
            "written": true,
            "id": arguments.get("id").cloned().unwrap_or(serde_json::Value::Null),
        }))
    }
}

/// Kernel signing slots over seeded role signers.
fn kernel_authorities(
    receipt: u8,
    dispatch: u8,
    capability: u8,
    checkpoint: u8,
) -> Result<Arc<KernelAuthorities>, AnyError> {
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role_signer(receipt, AuthorityRole::Receipt),
            dispatch: role_signer(dispatch, AuthorityRole::Dispatch),
            capability: role_signer(capability, AuthorityRole::Capability),
            checkpoint: Some(role_signer(checkpoint, AuthorityRole::Checkpoint)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?))
}

fn kernel_config(
    authorities: Arc<KernelAuthorities>,
    capability_issuers: Vec<PublicKey>,
) -> Result<KernelConfig, AnyError> {
    Ok(KernelConfig {
        authorities,
        verify_only_keys: std::collections::BTreeMap::new(),
        capability_issuers: KeySet::from_untrusted_keys(capability_issuers)?,
        capability_trust_roots: std::collections::BTreeMap::new(),
        max_delegation_depth: 5,
        policy_hash: sha256_hex(b"cognition-market-wedge-purchase-policy"),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    })
}

/// The seller-side reveal kernel's Receipt signer, enrolled in the market.
fn kernel_receipt_signer() -> RoleSigner {
    role_signer(KERNEL_RECEIPT_SEED, AuthorityRole::Receipt)
}

/// The evidence Checkpoint signer, enrolled in the market.
fn checkpoint_signer() -> RoleSigner {
    role_signer(KERNEL_CHECKPOINT_SEED, AuthorityRole::Checkpoint)
}

/// Which settlement rail the reveal kernel is wired to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rail {
    ReversibleHold,
    PrepaidFinal,
}

struct RevealKernelInputs<'a> {
    authority: &'a SqliteAuthorityStore,
    web: &'a MarketWeb,
    /// The authenticated buyer and payer of the retained purchase.
    buyer: &'a PublicKey,
    /// Host custody of tool originals, kept across kernels and restarts.
    origins: &'a Arc<RetainedTestOrigins>,
    rail: Rail,
    /// Runs inside the reversible-hold authorization, at the payment boundary.
    authorize_hook: Option<AuthorizeHook>,
    calls: &'a Arc<PaymentCalls>,
    invocations: &'a Arc<AtomicU64>,
    install_verifier: bool,
    install_status_verifier: bool,
}

fn purchase_authorities(web: &MarketWeb) -> PurchaseVerificationAuthorities {
    PurchaseVerificationAuthorities {
        keys: market_role_keys(),
        finding_issuer: web.authorization.body.issuer,
        venue_authority: web.venue.public_key().id(),
        venue_id: VENUE_ID.to_string(),
        listing_signer: key_id(LISTING_SEED),
        governance_authority: key_id(60),
        collateral_authority: key_id(4),
        seller_capability: seller_capability(web),
        reservation_authority: web.profile.body.reservation_authority.clone(),
        purchase_authority: web.profile.body.purchase_authority.clone(),
    }
}

fn recovery_authorities(web: &MarketWeb) -> RecoveryVerificationAuthorities {
    RecoveryVerificationAuthorities {
        purchase: purchase_authorities(web),
        kernel_receipt_authority: key_id(KERNEL_RECEIPT_SEED),
        recovery_authority: key_id(SELLER_CAPABILITY_SEED),
    }
}

/// The purchase carrier a reveal request presents, if any.
fn request_purchase_context(request: &ToolCallRequest) -> Option<&str> {
    request
        .governed_intent
        .as_ref()
        .and_then(|intent| intent.context.as_ref())
        .and_then(|context| context.get(FINDING_PURCHASE_CONTEXT_KEY))
        .and_then(serde_json::Value::as_str)
}

/// The host's retained terms for exactly `request`, as the operator executor
/// retains them before it builds the purchase kernel.
fn retained_purchase(
    inputs: &RevealKernelInputs<'_>,
    request: &ToolCallRequest,
) -> Result<RetainedPurchaseOriginal, AnyError> {
    let web = inputs.web;
    let context_b64 =
        request_purchase_context(request).ok_or_else(|| missing("request purchase context"))?;
    let context: FindingPurchaseContext = serde_json::from_slice(&STANDARD.decode(context_b64)?)?;
    let reservation: SignedReservationReceipt =
        serde_json::from_str(&context.reservation_receipt_envelope_json)?;
    let terms = retained_purchase_terms(
        &PurchaseVerificationInputs {
            marker_finding_id: &web.finding_id,
            marker_listing_id: LISTING_ID,
            expected_output_digest: &web.finding.payload_sha256,
            context_b64,
            caller_subject: inputs.buyer.id(),
            capability: &request.capability,
            server_id: &request.server_id,
            tool_name: &request.tool_name,
            arguments: &request.arguments,
        },
        &purchase_authorities(web),
        inputs.buyer,
    )?;
    Ok(RetainedPurchaseOriginal {
        request: request.clone(),
        buyer: inputs.buyer.clone(),
        purchase: terms.purchase,
        payer: inputs.buyer.clone(),
        funding: FindingPoolFunding::NonPool,
        bid_request_ref: terms.bid_request_ref,
        accepted_bid_ref: terms.accepted_bid_ref,
        venue_admission_ref: terms.venue_admission_ref,
        reservation_ref: reservation.body_ref()?,
        purchase_record_ref: None,
    })
}

/// One purchase kernel per operation, composed as the operator executor
/// composes it. The purchase verifier serves only the retained `original`.
fn build_reveal_kernel(
    inputs: &RevealKernelInputs<'_>,
    original: &ToolCallRequest,
) -> Result<ChioKernel, AnyError> {
    let mut kernel = ChioKernel::new_with_clock(
        kernel_config(
            kernel_authorities(
                KERNEL_RECEIPT_SEED,
                KERNEL_DISPATCH_SEED,
                SELLER_CAPABILITY_SEED,
                KERNEL_CHECKPOINT_SEED,
            )?,
            vec![public_key(SELLER_CAPABILITY_SEED)],
        )?,
        chio_test_support::clock::clock(),
    )?;
    kernel.set_durable_admission_store(
        Arc::new(inputs.authority.admission_operation_store()),
        Arc::new(inputs.authority.tool_outcome_store()),
        inputs.authority.mutation_fence(),
        inputs.origins.clone(),
        inputs.origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(inputs.authority.budget_store()));
    match inputs.rail {
        Rail::ReversibleHold => kernel.set_payment_adapter(Box::new(ReversibleHoldAdapter {
            calls: inputs.calls.clone(),
            authorize_hook: inputs.authorize_hook.clone(),
        })),
        Rail::PrepaidFinal => kernel.set_payment_adapter(Box::new(PrepaidFinalAdapter {
            calls: inputs.calls.clone(),
        })),
    }
    kernel.register_tool_server(Box::new(CountingRevealServer {
        inner: FindingRevealServer::new(SERVER_ID.to_string(), inputs.web.sealed_payloads()),
        invocations: inputs.invocations.clone(),
    }));
    let dpop_authority = fixture_dpop_authority(inputs.authority)?;
    kernel.set_operation_owned_dpop_authority(dpop_authority)?;
    if inputs.install_verifier {
        let status = CoordinatorPurchaseAuthorityStatus::new(
            Arc::new(coordinator(inputs.authority)?),
            inputs.web.admission.clone(),
        );
        let original = StorePurchaseAuthority::new(
            retained_purchase(inputs, original)?,
            PurchaseAuthorityPins::new(public_key(PURCHASE_SEED), public_key(RESERVATION_SEED))?,
            inputs.authority.finding_market_store(),
            Arc::new(status),
            chio_test_support::clock::clock(),
        );
        kernel.set_finding_purchase_verifier(Arc::new(MarketFindingPurchaseVerifier::new(
            purchase_authorities(inputs.web),
            CoordinatorReservationReader::shared(
                inputs.authority.finding_purchase_store(),
                inputs.authority.finding_market_store(),
            ),
            Arc::new(original),
        )));
    }
    if inputs.install_status_verifier {
        let config = market_config();
        kernel.set_finding_status_proof_verifier(Arc::new(MarketFindingStatusVerifier::new(
            config.status_feed_operator,
            config.status_feed_service_bond,
            config.status_max_epoch_age_secs,
            inputs.authority.finding_status_store(),
        )?));
    }
    Ok(kernel)
}

/// Retain `request` as the operation's original, then evaluate it.
fn evaluate_reveal(
    inputs: &RevealKernelInputs<'_>,
    request: &ToolCallRequest,
) -> Result<ToolCallResponse, AnyError> {
    Ok(build_reveal_kernel(inputs, request)?.evaluate_tool_call_blocking(request)?)
}

fn status_operator_signer() -> RoleSigner {
    role_signer(36, AuthorityRole::Subject)
}

fn publish_live_status_proof_b64(
    authority: &SqliteAuthorityStore,
    finding_id: &str,
    now: u64,
) -> Result<String, AnyError> {
    live_status_proof_b64_at(authority, finding_id, now)
}

fn coordinator(authority: &SqliteAuthorityStore) -> Result<FindingPurchaseCoordinator, AnyError> {
    coordinator_with_status(
        authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
    )
}

fn coordinator_with_status(
    authority: &SqliteAuthorityStore,
    authority_status: Arc<dyn FindingAuthorityStatusResolver>,
) -> Result<FindingPurchaseCoordinator, AnyError> {
    coordinator_with_status_pin(
        authority,
        authority_status,
        &authority_pin(37, "authority-status"),
    )
}

fn coordinator_with_status_pin(
    authority: &SqliteAuthorityStore,
    authority_status: Arc<dyn FindingAuthorityStatusResolver>,
    authority_status_pin: &FindingAuthorityPin,
) -> Result<FindingPurchaseCoordinator, AnyError> {
    coordinator_with_pins(
        authority,
        authority_status,
        authority_status_pin,
        &market_config().venue,
    )
}

fn coordinator_with_venue(
    authority: &SqliteAuthorityStore,
    authority_status: Arc<dyn FindingAuthorityStatusResolver>,
    venue: &FindingAuthorityPin,
) -> Result<FindingPurchaseCoordinator, AnyError> {
    coordinator_with_pins(
        authority,
        authority_status,
        &authority_pin(37, "authority-status"),
        venue,
    )
}

fn coordinator_with_pins(
    authority: &SqliteAuthorityStore,
    authority_status: Arc<dyn FindingAuthorityStatusResolver>,
    authority_status_pin: &FindingAuthorityPin,
    venue: &FindingAuthorityPin,
) -> Result<FindingPurchaseCoordinator, AnyError> {
    Ok(FindingPurchaseCoordinator::new(
        authority.finding_purchase_store(),
        authority.finding_market_store(),
        authority.admission_operation_store(),
        authority.tool_outcome_store(),
        shared_role_signer(PURCHASE_SEED, AuthorityRole::Subject),
        &public_key(PURCHASE_SEED),
        shared_role_signer(FAILED_DELIVERY_SEED, AuthorityRole::Subject),
        &public_key(FAILED_DELIVERY_SEED),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        authority_status,
        authority_status_pin,
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        venue,
        VENUE_ID,
        market_role_keys(),
    )?)
}

fn live_status_proof_b64_at(
    authority: &SqliteAuthorityStore,
    finding_id: &str,
    checked_at: u64,
) -> Result<String, AnyError> {
    let config = market_config();
    let publisher =
        crate::trust_control::finding_status_publisher::FindingStatusEpochPublisher::new(
            authority.finding_status_store(),
            config.status_feed_operator,
            config.status_feed_service_bond,
            status_operator_signer(),
            config.status_max_epoch_age_secs,
        )?;
    let live = publisher.publish_non_inclusion(finding_id, &[], checked_at)?;
    Ok(STANDARD.encode(&live.proof_bytes))
}

// ---------------------------------------------------------------------------
// The buyer's half of the handshake
// ---------------------------------------------------------------------------

struct Handshake {
    bid: SignedBidRequest,
    ask: chio_open_market::finding_admission::VerifiedFindingPurchaseAsk,
    ask_digest: String,
    buyer_signature_hex: String,
    reservation_id: String,
}

fn handshake(
    web: &MarketWeb,
    witness: &VerifiedFindingAdmission,
    buyer: &Buyer,
    payout_destination: &str,
    token_id: &str,
) -> Result<Handshake, AnyError> {
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    handshake_at(
        web,
        witness,
        buyer,
        payout_destination,
        token_id,
        now,
        usd(PRICE_UNITS),
        3_600,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn handshake_at(
    web: &MarketWeb,
    witness: &VerifiedFindingAdmission,
    buyer: &Buyer,
    payout_destination: &str,
    token_id: &str,
    now: u64,
    max_price_per_call: MonetaryAmount,
    window_seconds: u64,
) -> Result<Handshake, AnyError> {
    let bid = SignedBidRequest::sign(
        BidRequest {
            schema: BID_REQUEST_SCHEMA.to_string(),
            agent_id: buyer.public_key().id().to_hex(),
            payout_destination: Some(payout_destination.to_string()),
            listing_id: LISTING_ID.to_string(),
            max_price_per_call,
            window_seconds,
            requested_scope: RequestedScope {
                server_id: SERVER_ID.to_string(),
                tool_name: READ_FINDING_TOOL.to_string(),
                max_invocations: Some(1),
                capability_scope_prefix: web.scope.clone(),
            },
            issued_at: now,
        },
        &buyer.subject(),
    )?;
    let side_keys = KeySet::from_untrusted_keys([buyer.public_key(), public_key(LISTING_SEED)])?;
    let ask = bid_with_finding_purchase(
        &bid,
        BidMintContext {
            listing: &web.listing_entry(),
            issuer: &role_signer(SELLER_CAPABILITY_SEED, AuthorityRole::Capability),
            issuer_id: key_id(SELLER_CAPABILITY_SEED),
            listing_signer: key_id(LISTING_SEED),
            agent_subject: buyer.public_key().id(),
            side_keys: &side_keys,
            token_id: token_id.to_string(),
            now,
            grant_constraints: Vec::new(),
            dpop_required: None,
        },
        witness,
        &web.finding,
        market_role_keys().as_ref(),
    )?;
    let ask_digest = digest_of(&ask.body)?;
    let buyer_signature_hex = crate::trust_control::finding_purchase_coordinator::sign_buyer_ask(
        &buyer.keypair(),
        &ask.body,
    )?
    .to_text();
    let reservation_id = derive_reservation_id(&ask_digest, &buyer.public_key().id().to_hex());
    Ok(Handshake {
        bid,
        ask,
        ask_digest,
        buyer_signature_hex,
        reservation_id,
    })
}

struct CarrierInputs<'a> {
    web: &'a MarketWeb,
    handshake: &'a Handshake,
    accepted: &'a SignedAcceptedBid,
    reservation_receipt: &'a SignedReservationReceipt,
}

fn purchase_context_b64(inputs: &CarrierInputs<'_>) -> Result<String, AnyError> {
    let web = inputs.web;
    let context = FindingPurchaseContext {
        schema: PURCHASE_CONTEXT_SCHEMA.to_string(),
        finding_json: web.raw_finding.clone(),
        listing_envelope_json: canonical_string(&web.listing)?,
        pricing_hint_envelope_json: canonical_string(&web.pricing_hint)?,
        venue_admission_envelope_json: web.admission_json.clone(),
        market_terms_envelope_json: canonical_string(&web.terms)?,
        seller_authorization_envelope_json: canonical_string(&web.authorization)?,
        verifier_profile_envelope_json: web.profile_raw.clone(),
        seller_backing_envelope_json: canonical_string(&web.backing)?,
        verifier_report_envelope_json: canonical_string(&web.report)?,
        bid_request_envelope_json: canonical_string(&inputs.handshake.bid)?,
        ask_response_envelope_json: canonical_string(&inputs.handshake.ask)?,
        accepted_bid_envelope_json: canonical_string(inputs.accepted)?,
        reservation_receipt_envelope_json: canonical_string(inputs.reservation_receipt)?,
        reservation_store_key: inputs.handshake.reservation_id.clone(),
        token_offer_json: canonical_string(&inputs.handshake.ask.body.token_offer)?,
    };
    context.validate()?;
    Ok(STANDARD.encode(canonical_json_bytes(&context)?))
}

fn governed_reveal_intent(
    request_id: &str,
    context_b64: &str,
    status_proof_b64: Option<&str>,
) -> GovernedTransactionIntent {
    let mut context = serde_json::json!({
        FINDING_PURCHASE_CONTEXT_KEY: context_b64,
    });
    if let Some(proof) = status_proof_b64 {
        context[FINDING_STATUS_PROOF_CONTEXT_KEY] = serde_json::Value::String(proof.to_owned());
    }
    GovernedTransactionIntent {
        id: format!("intent-{request_id}"),
        server_id: SERVER_ID.to_string(),
        tool_name: READ_FINDING_TOOL.to_string(),
        purpose: "purchased finding reveal".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: Some(context),
        body: GovernedTransactionIntentBody::ToolInvocation,
    }
}

struct RevealRequestInputs<'a> {
    authority: &'a SqliteAuthorityStore,
    request_id: &'a str,
    capability: &'a CapabilityToken,
    buyer: &'a Buyer,
    finding_id: &'a str,
    context_b64: Option<&'a str>,
    status_proof_b64: Option<&'a str>,
    nonce: &'a str,
}

fn reveal_request(inputs: &RevealRequestInputs<'_>) -> Result<ToolCallRequest, AnyError> {
    reveal_request_at(
        inputs,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    )
}

fn reveal_request_at(
    inputs: &RevealRequestInputs<'_>,
    issued_at: u64,
) -> Result<ToolCallRequest, AnyError> {
    let arguments = serde_json::json!({ "finding_id": inputs.finding_id });
    let proof = dpop_proof_at(
        inputs.authority,
        inputs.capability,
        inputs.buyer,
        READ_FINDING_TOOL,
        &arguments,
        inputs.nonce,
        issued_at,
    )?;
    Ok(ToolCallRequest {
        request_id: inputs.request_id.to_string(),
        capability: inputs.capability.clone(),
        tool_name: READ_FINDING_TOOL.to_string(),
        server_id: SERVER_ID.to_string(),
        agent_id: inputs.capability.subject.to_hex(),
        arguments,
        dpop_proof: Some(proof),
        execution_nonce: None,
        governed_intent: inputs.context_b64.map(|context| {
            governed_reveal_intent(inputs.request_id, context, inputs.status_proof_b64)
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    })
}

fn delivery_contract_block(response: &ToolCallResponse) -> Result<DeliveryContract, AnyError> {
    let value = response
        .receipt
        .metadata
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .and_then(|metadata| metadata.get(DELIVERY_CONTRACT_METADATA_KEY))
        .cloned()
        .ok_or_else(|| missing("delivery contract block is absent"))?;
    let block: DeliveryContract = serde_json::from_value(value)?;
    block.validate()?;
    Ok(block)
}

fn finding_delivery_block(response: &ToolCallResponse) -> Result<FindingDelivery, AnyError> {
    let value = response
        .receipt
        .metadata
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .and_then(|metadata| metadata.get(FINDING_DELIVERY_METADATA_KEY))
        .cloned()
        .ok_or_else(|| missing("finding delivery block is absent"))?;
    let block: FindingDelivery = serde_json::from_value(value)?;
    block.validate()?;
    Ok(block)
}

fn finding_recovery_receipt_block(
    response: &ToolCallResponse,
) -> Result<FindingRecovery, AnyError> {
    let value = response
        .receipt
        .metadata
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .and_then(|metadata| metadata.get(FINDING_RECOVERY_METADATA_KEY))
        .cloned()
        .ok_or_else(|| missing("finding recovery block is absent"))?;
    let block: FindingRecovery = serde_json::from_value(value)?;
    block.validate()?;
    Ok(block)
}

fn denial_checkpoint(
    receipt: &ChioReceipt,
) -> Result<(KernelCheckpoint, ReceiptInclusionProof), AnyError> {
    let receipt_bytes = canonical_json_bytes(receipt)?;
    let tree = MerkleTree::from_leaves(std::slice::from_ref(&receipt_bytes))?;
    let checkpoint = log_checkpoint(1, 1, 1, std::slice::from_ref(&receipt_bytes), &keypair(23))?;
    let proof = build_inclusion_proof(&tree, 0, checkpoint.body.checkpoint_seq, 1)?;
    Ok((checkpoint, proof))
}

/// The delivered value, once the response is known to carry a value rather
/// than a stream.
fn delivered_value(response: &ToolCallResponse) -> Result<serde_json::Value, AnyError> {
    match response.output.as_ref() {
        Some(ToolCallOutput::Value(value)) => Ok(value.clone()),
        _ => Err(missing("response did not carry a delivered value")),
    }
}

fn finding_delivery_block_absent(response: &ToolCallResponse) -> bool {
    response
        .receipt
        .metadata
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .and_then(|metadata| metadata.get(FINDING_DELIVERY_METADATA_KEY))
        .is_none()
}

/// One reserved, slot-held purchase ready for reveal.
struct ReadyPurchase {
    handshake: Handshake,
    accepted: SignedAcceptedBid,
    accepted_bid_envelope_sha256: String,
    context_b64: String,
    capability: CapabilityToken,
    slot_ordinal: u64,
}

fn reserve_and_accept(
    web: &MarketWeb,
    witness: &VerifiedFindingAdmission,
    coordinator: &FindingPurchaseCoordinator,
    buyer: &Buyer,
    handshake: Handshake,
) -> Result<ReadyPurchase, AnyError> {
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let reservation_receipt = coordinator.reserve(
        &handshake.bid,
        &handshake.ask,
        &handshake.buyer_signature_hex,
        &web.admission,
        &web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let role_keys = market_role_keys();
    let verified = VerifiedReservationReceipt::from_signed(
        &reservation_receipt,
        &key_id(RESERVATION_SEED),
        role_keys.as_ref(),
    )?;
    assert_eq!(verified.receipt_id(), handshake.reservation_id);
    let accepted = accept_finding_purchase(
        &handshake.ask,
        &verified,
        &buyer.subject(),
        now,
        witness,
        &web.finding,
        role_keys.as_ref(),
    )?;
    let accepted_bid_envelope_sha256 = digest_of(&accepted)?;
    let slot_ordinal = coordinator.reserve_slot(&handshake.reservation_id, now)?;
    let context_b64 = purchase_context_b64(&CarrierInputs {
        web,
        handshake: &handshake,
        accepted: &accepted,
        reservation_receipt: &reservation_receipt,
    })?;
    let capability = handshake.ask.body.token_offer.clone();
    Ok(ReadyPurchase {
        handshake,
        accepted,
        accepted_bid_envelope_sha256,
        context_b64,
        capability,
        slot_ordinal,
    })
}

/// Everything one failure lane needs: an activated market, a wired kernel,
/// and a reserved purchase whose carrier is genuine.
struct Lane {
    deployment: Deployment,
    authority: Arc<SqliteAuthorityStore>,
    state: TrustServiceState,
    coordinator: FindingPurchaseCoordinator,
    options: LaneOptions,
    /// Payment-boundary hook installed in every later reveal kernel.
    authorize_hook: Option<AuthorizeHook>,
    origins: Arc<RetainedTestOrigins>,
    calls: Arc<PaymentCalls>,
    invocations: Arc<AtomicU64>,
    witness: VerifiedFindingAdmission,
    purchase: ReadyPurchase,
    /// The genuine reveal request the host retained for this purchase.
    genuine_request: ToolCallRequest,
    buyer: Buyer,
    buyer_key: PublicKey,
    status_proof_b64: Option<String>,
}

#[derive(Clone, Copy)]
struct LaneOptions {
    case: RevealCase,
    rail: Rail,
    install_verifier: bool,
    install_status_verifier: bool,
    publish_status_proof: bool,
}

impl LaneOptions {
    fn standard() -> Self {
        Self {
            case: RevealCase::honest(),
            rail: Rail::ReversibleHold,
            install_verifier: true,
            install_status_verifier: true,
            publish_status_proof: true,
        }
    }
}

async fn open_lane(options: LaneOptions) -> Result<Lane, AnyError> {
    let mut deployment = provision(options.case)?;
    let authority = deployment.open()?;
    let state = market_state(authority.clone(), market_config());
    state
        .config
        .finding_market
        .as_ref()
        .ok_or_else(|| missing("finding market configuration"))?
        .validate()?;
    deployment.seed_and_activate(&state).await?;
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let status_proof_b64 = if options.publish_status_proof {
        Some(publish_live_status_proof_b64(
            &authority,
            &deployment.web.finding_id,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?)
    } else {
        None
    };

    let calls = Arc::new(PaymentCalls::default());
    let invocations = Arc::new(AtomicU64::new(0));
    let buyer = Buyer(BUYER_SEED);
    let coordinator = coordinator(&authority)?;
    let exchange = handshake(&deployment.web, &witness, &buyer, BUYER_PAYOUT, TOKEN_ID)?;
    let purchase = reserve_and_accept(&deployment.web, &witness, &coordinator, &buyer, exchange)?;
    let genuine_request = reveal_request(&RevealRequestInputs {
        authority: &authority,
        request_id: "wedge-genuine-original",
        capability: &purchase.capability,
        buyer: &buyer,
        finding_id: &deployment.web.finding_id,
        context_b64: Some(&purchase.context_b64),
        status_proof_b64: status_proof_b64.as_deref(),
        nonce: "nonce-genuine-original",
    })?;
    Ok(Lane {
        deployment,
        authority,
        state,
        coordinator,
        options,
        authorize_hook: None,
        origins: RetainedTestOrigins::new(),
        calls,
        invocations,
        witness,
        purchase,
        genuine_request,
        buyer,
        buyer_key: buyer.public_key(),
        status_proof_b64,
    })
}

impl Lane {
    fn kernel_inputs(&self) -> RevealKernelInputs<'_> {
        RevealKernelInputs {
            authority: &self.authority,
            web: &self.deployment.web,
            buyer: &self.buyer_key,
            origins: &self.origins,
            rail: self.options.rail,
            authorize_hook: self.authorize_hook.clone(),
            calls: &self.calls,
            invocations: &self.invocations,
            install_verifier: self.options.install_verifier,
            install_status_verifier: self.options.install_status_verifier,
        }
    }

    /// Evaluate `request` in a purchase kernel that retained it as the
    /// operation's original. A request whose carrier the host cannot retain
    /// (no or a tampered carrier) is presented to the kernel that retained
    /// the genuine purchase instead, as an attacker would present it.
    fn evaluate(&self, request: &ToolCallRequest) -> Result<ToolCallResponse, AnyError> {
        let inputs = self.kernel_inputs();
        let kernel = match build_reveal_kernel(&inputs, request) {
            Ok(kernel) => kernel,
            Err(_) => build_reveal_kernel(&inputs, &self.genuine_request)?,
        };
        Ok(kernel.evaluate_tool_call_blocking(request)?)
    }

    fn reveal(&self, request_id: &str, nonce: &str) -> Result<ToolCallResponse, AnyError> {
        let status_proof_b64 = live_status_proof_b64_at(
            &self.authority,
            &self.deployment.web.finding_id,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?;
        let request = reveal_request(&RevealRequestInputs {
            authority: &self.authority,
            request_id,
            capability: &self.purchase.capability,
            buyer: &self.buyer,
            finding_id: &self.deployment.web.finding_id,
            context_b64: Some(&self.purchase.context_b64),
            status_proof_b64: Some(&status_proof_b64),
            nonce,
        })?;
        self.evaluate(&request)
    }

    fn reveal_without_status(
        &self,
        request_id: &str,
        nonce: &str,
    ) -> Result<ToolCallResponse, AnyError> {
        let request = reveal_request(&RevealRequestInputs {
            authority: &self.authority,
            request_id,
            capability: &self.purchase.capability,
            buyer: &self.buyer,
            finding_id: &self.deployment.web.finding_id,
            context_b64: Some(&self.purchase.context_b64),
            status_proof_b64: self.status_proof_b64.as_deref(),
            nonce,
        })?;
        self.evaluate(&request)
    }

    fn reveal_with_status(
        &self,
        purchase: &ReadyPurchase,
        status_proof_b64: &str,
        request_id: &str,
        nonce: &str,
    ) -> Result<ToolCallResponse, AnyError> {
        let request = reveal_request(&RevealRequestInputs {
            authority: &self.authority,
            request_id,
            capability: &purchase.capability,
            buyer: &self.buyer,
            finding_id: &self.deployment.web.finding_id,
            context_b64: Some(&purchase.context_b64),
            status_proof_b64: Some(status_proof_b64),
            nonce,
        })?;
        self.evaluate(&request)
    }
}

// ---------------------------------------------------------------------------
// The end-to-end wedge purchase
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn cognition_market_live_purchase_route_exit() -> TestResult {
    let mut deployment = provision(RevealCase::honest())?;
    let authority = deployment.open()?;
    let mut state = market_state(authority.clone(), market_config());
    deployment.seed_and_activate(&state).await?;
    let fixed_now =
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let replay_now = deployment
        .web
        .admission
        .body
        .expires_at
        .max(deployment.web.finding.expires_at)
        .max(deployment.web.admission.body.purchase_authority.valid_until)
        .max(fixed_now.saturating_add(901))
        .saturating_add(1);
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let buyer = Buyer(BUYER_SEED);
    let payer = buyer.public_key().id().to_hex();
    let request = FindingPurchaseRequest::new(
        deployment.web.finding_id.clone(),
        PRICE_UNITS + 50,
        "USD".to_owned(),
        Some(payer.clone()),
        Some(900),
    )?;
    let request_body = canonical_json_bytes(&request)?;
    let path = format!("/v1/findings/{}/purchase", deployment.web.finding_id);
    let expected_finding_id = deployment.web.finding_id.clone();
    let expected_payload_sha256 = deployment.web.finding.payload_sha256.clone();

    // Authentication is checked before any request body is consumed.
    let (status, body) = send(
        &state,
        Request::builder()
            .method("POST")
            .uri(&path)
            .header("content-type", "application/json")
            .body(Body::from(vec![b' '; FINDING_PURCHASE_MAX_BODY_BYTES + 1]))?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_unauthorized")
    );

    let mut noncanonical = request_body.clone();
    noncanonical.push(b'\n');
    let (status, body) = send(&state, authed_post(&path, noncanonical)?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_request_not_canonical")
    );

    let (status, body) = send(
        &state,
        authed_post(&path, vec![b' '; FINDING_PURCHASE_MAX_BODY_BYTES + 1])?,
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_request_too_large")
    );

    // Ordinary service startup is deliberately inert: no coordinator or
    // seller adapter is inferred from the mere presence of market config.
    let (status, body) = send(&state, authed_post(&path, request_body.clone())?).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_executor_unavailable")
    );

    // A path/body disagreement is rejected before the adapter can reserve.
    let mismatched_path = format!("/v1/findings/{}/purchase", "f".repeat(64));
    let (status, body) = send(&state, authed_post(&mismatched_path, request_body.clone())?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_path_mismatch")
    );

    let calls = Arc::new(PaymentCalls::default());
    let invocations = Arc::new(AtomicU64::new(0));
    let attempts = Arc::new(AtomicU64::new(0));
    let purchase_clock = Arc::new(AtomicU64::new(fixed_now));
    let status_proof_b64 =
        live_status_proof_b64_at(&authority, &deployment.web.finding_id, fixed_now)?;
    state.finding_purchase_executor = Some(Arc::new(RoutedPurchaseExecutor {
        authority: authority.clone(),
        web: deployment.web,
        witness,
        buyer,
        origins: RetainedTestOrigins::new(),
        calls: calls.clone(),
        invocations: invocations.clone(),
        attempts: attempts.clone(),
        exchange_now: fixed_now,
        now: purchase_clock.clone(),
        status_proof_b64,
    }));

    // Load shedding precedes the mutex-backed market lookup. An unknown
    // Finding would return 404 if the handler touched SQLite before acquiring
    // the non-queued execution lane.
    let busy_finding_id = "e".repeat(64);
    let active_purchase = state
        .finding_purchase_execution_lane
        .clone()
        .try_acquire_owned()?;
    let body_polled = Arc::new(AtomicBool::new(false));
    let body_poll_observation = Arc::clone(&body_polled);
    let unpolled_body = Body::from_stream(stream::once(async move {
        body_poll_observation.store(true, Ordering::SeqCst);
        Ok::<Bytes, std::io::Error>(Bytes::from_static(b"{}"))
    }));
    let (status, body) = send(
        &state,
        buyer_post(
            &format!("/v1/findings/{busy_finding_id}/purchase"),
            unpolled_body,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_busy")
    );
    assert!(!body_polled.load(Ordering::SeqCst));
    drop(active_purchase);
    assert_eq!(attempts.load(Ordering::SeqCst), 0);

    // Once the scoped runtime is installed, the global service token is not a
    // buyer credential.
    let (status, body) = send(&state, authed_post(&path, request_body.clone())?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_unauthorized")
    );

    // The public operator route requires the authenticated payer in the
    // request identity, so payer-omitted requests cannot collide across buyers.
    let payer_omitted = FindingPurchaseRequest::new(
        expected_finding_id.clone(),
        PRICE_UNITS + 50,
        "USD".to_owned(),
        None,
        Some(900),
    )?;
    let (status, body) = send(
        &state,
        buyer_post(&path, canonical_json_bytes(&payer_omitted)?)?,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_payer_required")
    );
    assert_eq!(calls.captures.load(Ordering::SeqCst), 0);
    assert_eq!(calls.releases.load(Ordering::SeqCst), 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(attempts.load(Ordering::SeqCst), 0);

    let (status, first_body) = send(&state, buyer_post(&path, request_body.clone())?).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&first_body)
    );
    let first: FindingPurchaseResult = serde_json::from_slice(&first_body)?;
    assert_eq!(first.request_id, request.request_id);
    assert_eq!(first.finding_id, expected_finding_id);
    assert_eq!(first.payer, payer);
    assert_eq!(first.verdict, FindingPurchaseVerdict::Allow);
    assert_eq!(
        first.settlement,
        FindingPurchaseSettlementTerminal::Captured
    );
    assert_eq!(first.accepted_price, usd(PRICE_UNITS));
    assert_eq!(first.realized_spend, usd(PRICE_UNITS));
    assert_eq!(
        first.output,
        Some(FindingPurchasedOutput {
            media_type: REVEAL_MEDIA_TYPE.to_owned(),
            payload_b64: STANDARD.encode(SEALED_PAYLOAD),
        })
    );
    let record = first
        .purchase_record
        .as_ref()
        .ok_or_else(|| missing("public purchase result omitted its record"))?;
    verify_signed_purchase_record(record, &key_id(PURCHASE_SEED), market_role_keys().as_ref())?;
    assert_eq!(record.body.delivery_receipt_id, first.delivery_receipt.id);
    let dogfood_result = serde_json::json!({
        "formatVersion": 1,
        "scenario": "same-second-revocation-cursor-verified-fix",
        "findingId": expected_finding_id.clone(),
        "payloadSha256": expected_payload_sha256,
        "purchaseRequestId": first.request_id.clone(),
        "reservationId": first.reservation_id.clone(),
        "deliveryReceiptId": first.delivery_receipt.id.clone(),
        "purchaseRecordSha256": digest_of(record)?,
        "settlement": "captured",
        "currency": first.accepted_price.currency.clone(),
        "realizedSpendUnits": first.realized_spend.units,
        "captureCount": 1,
        "sellerInvocationCount": 1,
        "replayByteIdentical": true,
        "sourceRegression": [
            "crates/platform/chio-store-sqlite/src/revocation_store.rs",
            "crates/products/chio-cli/tests/trust_cluster.rs"
        ]
    });
    assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
    assert_eq!(calls.releases.load(Ordering::SeqCst), 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    let stored = authority
        .finding_purchase_store()
        .get_reservation(&first.reservation_id)?
        .ok_or_else(|| missing("public purchase reservation missing"))?;
    assert_eq!(stored.state, FindingPurchaseReservationState::Consumed);
    let slot = authority
        .finding_purchase_store()
        .get_slot(&first.reservation_id)?
        .ok_or_else(|| missing("public purchase slot missing"))?;
    assert_eq!(slot.state, FindingPurchaseSlotState::ClosedRecord);

    // The identical public request rebuilds the same signed exchange, replays
    // the durable kernel terminal, and returns byte-identical result JSON even
    // after the ask, Finding, admission, and admitted purchase authority have
    // expired and the deployment has rotated to another purchase key. Route
    // verification resolves the old key from the retained admission.
    let rotated_purchase = state
        .config
        .finding_market
        .as_mut()
        .ok_or_else(|| missing("finding market config"))?;
    rotated_purchase.purchase.public_key = keypair(18).public_key().to_text();
    rotated_purchase.purchase.key_epoch = 2;
    purchase_clock.store(replay_now, Ordering::SeqCst);
    let (status, replay_body) = send(&state, buyer_post(&path, request_body)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_body, first_body);
    assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
    assert_eq!(calls.releases.load(Ordering::SeqCst), 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    assert_terminal_cannot_rebind_public_request(
        &mut state,
        &authority,
        &path,
        &first,
        &expected_finding_id,
        &payer,
    )
    .await?;

    // A retired purchase key cannot use its retained admission to forge a
    // fresh, backdated terminal. Even a correctly signed and internally
    // consistent record must byte-match the exact joint-authority row.
    let mut forged = first;
    let mut forged_body = forged
        .purchase_record
        .as_ref()
        .ok_or_else(|| missing("public purchase result omitted its record"))?
        .body
        .clone();
    forged_body.recorded_at = forged_body.recorded_at.saturating_sub(1);
    forged.purchase_record = Some(SignedExportEnvelope::sign(
        forged_body,
        &role_signer(PURCHASE_SEED, AuthorityRole::Subject),
    )?);
    state.finding_purchase_executor = Some(Arc::new(FixedTerminalExecutor {
        authority,
        result: forged,
    }));
    let (status, body) = send(&state, buyer_post(&path, canonical_json_bytes(&request)?)?).await?;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        json_body(&body)?["code"],
        serde_json::json!("purchase_terminal_invalid")
    );
    println!(
        "cognition-market-dogfood-result {}",
        canonical_string(&dogfood_result)?
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn cognition_market_wedge_purchase_e2e() -> TestResult {
    run_cognition_market_wedge_purchase_e2e().await
}

pub(super) async fn run_cognition_market_wedge_purchase_e2e() -> TestResult {
    let mut deployment = provision(RevealCase::honest())?;
    let calls = Arc::new(PaymentCalls::default());
    let invocations = Arc::new(AtomicU64::new(0));
    let origins = RetainedTestOrigins::new();
    let buyer = Buyer(BUYER_SEED);
    let buyer_key = buyer.public_key();
    // Epoch one: everything runs against one open serving store.
    let (reveal, delivery_receipt, purchase, status_proof_b64) = {
        let authority = deployment.open()?;
        let state = market_state(authority.clone(), market_config());
        deployment.seed_and_activate(&state).await?;

        // Discovery: the admitted listing carries the qualified-profile
        // marker over the exact admission envelope.
        let uri = format!("/v1/findings/search?contextSha256={HEX64}&limit=50");
        let (status, body) = send(&state, public_get(&uri)?).await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let rows = json_body(&body)?;
        let row = rows["results"]
            .as_array()
            .ok_or_else(|| missing("search results array"))?
            .iter()
            .find(|row| row["findingId"] == serde_json::json!(deployment.web.finding_id))
            .cloned()
            .ok_or_else(|| missing("admitted finding missing from search"))?;
        assert_eq!(
            row["admission"]["envelopeSha256"],
            serde_json::json!(deployment.web.admission_sha256)
        );

        // The admission witness gates the marketplace bid.
        let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
        let witness = admission_witness(&deployment.web, accepted_at)?;
        assert_eq!(witness.capability_scope(), deployment.web.scope);
        assert_eq!(witness.finding_id(), deployment.web.finding_id);
        assert_eq!(witness.listing_id(), LISTING_ID);

        let exchange = handshake(&deployment.web, &witness, &buyer, BUYER_PAYOUT, TOKEN_ID)?;

        // The provider, not the buyer, authored the delivery bindings.
        let grant = exchange
            .ask
            .body
            .token_offer
            .scope
            .grants
            .first()
            .ok_or_else(|| missing("minted grant"))?;
        assert_eq!(grant.server_id, SERVER_ID);
        assert_eq!(grant.tool_name, READ_FINDING_TOOL);
        assert_eq!(grant.max_invocations, Some(1));
        assert_eq!(grant.dpop_required, Some(true));
        assert_eq!(grant.max_cost_per_invocation, Some(usd(PRICE_UNITS)));
        assert_eq!(grant.max_total_cost, Some(usd(PRICE_UNITS)));
        assert!(grant.constraints.iter().any(|constraint| matches!(
            constraint,
            Constraint::OutputDigestSha256(digest)
                if digest == &deployment.web.finding.payload_sha256
        )));
        assert!(grant.constraints.iter().any(|constraint| matches!(
            constraint,
            Constraint::RequireFindingPurchase(marker)
                if marker.finding_id == deployment.web.finding_id
                    && marker.listing_id == LISTING_ID
        )));

        let purchase_store = authority.finding_purchase_store();
        let coordinator = coordinator(&authority)?;
        let purchase =
            reserve_and_accept(&deployment.web, &witness, &coordinator, &buyer, exchange)?;

        // The reservation is open and holds the first pending-purchase slot.
        assert_eq!(purchase.slot_ordinal, 1);
        let reservation = purchase_store
            .get_reservation(&purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("reservation record"))?;
        assert_eq!(
            reservation.state,
            FindingPurchaseReservationState::SlotReserved
        );
        assert_eq!(reservation.amount_units, PRICE_UNITS);
        assert_eq!(reservation.payer_hex, buyer.public_key().id().to_hex());
        let encumbrance = purchase_store
            .get_encumbrance(&purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("exposure encumbrance"))?;
        assert_eq!(encumbrance.state, FindingPurchaseEncumbranceState::Open);
        let slot = purchase_store
            .get_slot(&purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("pending purchase slot"))?;
        assert_eq!(slot.state, FindingPurchaseSlotState::Reserved);
        assert_eq!(slot.slot_ordinal, 1);

        // The reveal itself.
        let status_proof_b64 = live_status_proof_b64_at(
            &authority,
            &deployment.web.finding_id,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?;
        let request = reveal_request(&RevealRequestInputs {
            authority: &authority,
            request_id: "wedge-reveal-1",
            capability: &purchase.capability,
            buyer: &buyer,
            finding_id: &deployment.web.finding_id,
            context_b64: Some(&purchase.context_b64),
            status_proof_b64: Some(&status_proof_b64),
            nonce: "wedge-reveal-nonce-1",
        })?;
        let response = evaluate_reveal(
            &RevealKernelInputs {
                authority: &authority,
                web: &deployment.web,
                buyer: &buyer_key,
                origins: &origins,
                rail: Rail::ReversibleHold,
                authorize_hook: None,
                calls: &calls,
                invocations: &invocations,
                install_verifier: true,
                install_status_verifier: true,
            },
            &request,
        )?;
        assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
        assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
        assert_eq!(calls.releases.load(Ordering::SeqCst), 0);

        // The buyer received exactly the envelope the finding committed to.
        assert_eq!(
            delivered_value(&response)?,
            reveal_envelope(REVEAL_MEDIA_TYPE, SEALED_PAYLOAD)
        );
        assert_eq!(
            response.receipt.content_hash,
            deployment.web.finding.payload_sha256
        );

        let contract = delivery_contract_block(&response)?;
        assert_eq!(contract.schema, DELIVERY_CONTRACT_SCHEMA);
        assert_eq!(contract.result, DeliveryResult::Matched);
        assert_eq!(
            contract.expected_digest,
            deployment.web.finding.payload_sha256
        );
        assert_eq!(contract.observed_digest, contract.expected_digest);

        let delivery = finding_delivery_block(&response)?;
        assert_eq!(delivery.schema, FINDING_DELIVERY_SCHEMA);
        assert_eq!(delivery.finding_id, deployment.web.finding_id);
        assert_eq!(delivery.listing_id, LISTING_ID);
        assert_eq!(
            delivery.transform_profile,
            FindingTransformProfile::Identity
        );
        assert_eq!(delivery.digest_check, DeliveryResult::Matched);
        assert_eq!(delivery.media_type_check, FindingMediaTypeCheck::Matched);
        assert_eq!(
            delivery.settlement_mode,
            FindingDeliverySettlementMode::LocalReversibleHold
        );
        assert_eq!(delivery.reservation_id, purchase.handshake.reservation_id);
        assert_eq!(
            delivery.purchase_intent_id,
            derive_purchase_intent_id(&purchase.handshake.reservation_id)
        );
        assert_eq!(
            delivery.authoritative_payment_operation_id,
            derive_payment_operation_id(&purchase.handshake.reservation_id)
        );
        assert_eq!(
            delivery.accepted_bid_envelope_sha256,
            purchase.accepted_bid_envelope_sha256
        );
        assert_eq!(
            delivery.venue_admission_envelope_sha256,
            deployment.web.admission_sha256
        );

        // The buyer records the payload it just bought, under a governed
        // memory write whose lineage names the delivery receipt.
        buyer_memory_write(
            &deployment,
            &response.receipt,
            &buyer,
            &authority,
            authority.finding_status_store(),
        )?;

        let delivery_receipt = response.receipt.clone();
        (response, delivery_receipt, purchase, status_proof_b64)
    };

    // Epoch two: a restart re-opens the same store, rebuilds the kernel
    // under the same key, and re-presents the identical request.
    let authority = deployment.open()?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &authority,
        request_id: "wedge-reveal-1",
        capability: &purchase.capability,
        buyer: &buyer,
        finding_id: &deployment.web.finding_id,
        context_b64: Some(&purchase.context_b64),
        status_proof_b64: Some(&status_proof_b64),
        nonce: "wedge-reveal-nonce-2",
    })?;
    let replay = evaluate_reveal(
        &RevealKernelInputs {
            authority: &authority,
            web: &deployment.web,
            buyer: &buyer_key,
            origins: &origins,
            rail: Rail::ReversibleHold,
            authorize_hook: None,
            calls: &calls,
            invocations: &invocations,
            install_verifier: true,
            install_status_verifier: true,
        },
        &request,
    )?;
    assert_eq!(replay.verdict, Verdict::Allow, "{:?}", replay.reason);
    assert_eq!(replay.receipt.id, delivery_receipt.id);
    assert_eq!(
        canonical_json_bytes(&replay.receipt)?,
        canonical_json_bytes(&delivery_receipt)?
    );
    assert_eq!(delivered_value(&replay)?, delivered_value(&reveal)?);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(calls.captures.load(Ordering::SeqCst), 1);
    assert_eq!(
        authority
            .finding_purchase_store()
            .get_reservation(&purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("reservation after the restart"))?
            .state,
        FindingPurchaseReservationState::SlotReserved
    );
    Ok(())
}

include!("finding_wedge_purchase_e2e_tests/status_and_settlement_tests.rs");
/// The buyer kernel's Receipt seed.
const BUYER_KERNEL_SEED: u8 = 41;

/// The buyer's receipt store. It trusts the seller kernel's delivery receipts
/// and its own kernel's receipts, each under its enrolled Receipt key, and
/// checkpoints under the enrolled Checkpoint key.
fn buyer_receipt_store(
    path: &std::path::Path,
) -> Result<chio_store_sqlite::SqliteReceiptStore, AnyError> {
    Ok(chio_store_sqlite::SqliteReceiptStore::open(
        path,
        chio_store_sqlite::ReceiptStoreTrust::new(kernel_receipt_trust()?)
            .with_checkpoint_signer_keys(Arc::new(pins(&[(
                AuthorityRole::Checkpoint,
                KERNEL_CHECKPOINT_SEED,
            )]))),
    )?)
}

/// Receipt trust over the seller kernel's and the buyer kernel's enrolled
/// Receipt keys.
fn kernel_receipt_trust() -> Result<chio_kernel::receipt_store::ReceiptTrustSource, AnyError> {
    let receipt_pins = pins(&[
        (AuthorityRole::Receipt, KERNEL_RECEIPT_SEED),
        (AuthorityRole::Receipt, BUYER_KERNEL_SEED),
    ]);
    Ok(chio_kernel::receipt_store::ReceiptTrustSource::fixed(
        chio_kernel::receipt_store::TrustedKernelKeys::new(
            [
                public_key(KERNEL_RECEIPT_SEED),
                public_key(BUYER_KERNEL_SEED),
            ],
            &receipt_pins,
        )?,
    ))
}

/// The buyer's own kernel writes the purchased payload into memory and
/// records a signed lineage statement whose parent is the delivery receipt.
fn buyer_memory_write(
    deployment: &Deployment,
    delivery_receipt: &ChioReceipt,
    buyer: &Buyer,
    authority: &SqliteAuthorityStore,
    status_store: SqliteFindingStatusStore,
) -> TestResult {
    let receipts = Arc::new(buyer_receipt_store(&deployment.receipt_db)?);
    receipts.append_chio_receipt(delivery_receipt)?;
    let checkpoint_role = checkpoint_signer();
    receipts.create_next_receipt_checkpoint(u64::MAX, CheckpointSigner::new(&checkpoint_role)?)?;
    let mut config = kernel_config(
        kernel_authorities(BUYER_KERNEL_SEED, 42, 43, 44)?,
        vec![public_key(43)],
    )?;
    config.checkpoint_batch_size = 0;
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
    kernel.set_receipt_store_handle(receipts.clone())?;
    let origins = RetainedTestOrigins::new();
    kernel.set_durable_admission_store(
        Arc::new(authority.admission_operation_store()),
        Arc::new(authority.tool_outcome_store()),
        authority.mutation_fence(),
        origins.clone(),
        origins,
    )?;
    let status_config = market_config();
    kernel.set_finding_status_proof_verifier(Arc::new(MarketFindingStatusVerifier::new(
        status_config.status_feed_operator,
        status_config.status_feed_service_bond,
        status_config.status_max_epoch_age_secs,
        status_store,
    )?));
    let provenance = Arc::new(chio_store_sqlite::SqliteMemoryProvenanceStore::open(
        &deployment.memory_provenance_db,
    )?);
    kernel.set_memory_provenance_store(provenance);
    kernel.register_tool_server(Box::new(BuyerMemoryServer));
    let capability = kernel.issue_capability(
        &buyer.public_key(),
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "buyer-memory".to_string(),
                tool_name: "memory_write".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::GovernedIntentRequired],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        300,
    )?;
    let arguments = serde_json::json!({
        "collection": "purchased-findings",
        "id": deployment.web.finding_id,
        "content": reveal_envelope(REVEAL_MEDIA_TYPE, SEALED_PAYLOAD),
        (chio_kernel::memory_provenance::FINDING_DELIVERY_RECEIPT_ID_ARGUMENT):
            delivery_receipt.id,
    });
    let mut request = ToolCallRequest {
        request_id: "wedge-memory-write-1".to_string(),
        capability: capability.clone(),
        tool_name: "memory_write".to_string(),
        server_id: "buyer-memory".to_string(),
        agent_id: capability.subject.to_hex(),
        arguments,
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(GovernedTransactionIntent {
            id: "intent-wedge-memory-write-1".to_string(),
            server_id: "buyer-memory".to_string(),
            tool_name: "memory_write".to_string(),
            purpose: "retain the purchased finding payload".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: None,
            body: GovernedTransactionIntentBody::ToolInvocation,
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let untrusted = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(untrusted.verdict, Verdict::Deny);
    assert!(untrusted
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("authentic allow receipt"));
    kernel.set_finding_delivery_receipt_authorities(vec![public_key(KERNEL_RECEIPT_SEED)]);
    request.request_id = "wedge-memory-write-trusted-1".to_string();
    if let Some(intent) = request.governed_intent.as_mut() {
        intent.id = "intent-wedge-memory-write-trusted-1".to_string();
    }
    let write = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(write.verdict, Verdict::Allow, "{:?}", write.reason);
    assert!(write
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("governed_transaction"))
        .is_some());
    let store: &dyn ReceiptStore = receipts.as_ref();
    assert!(store
        .load_retained_chio_receipt_commitment(&write.receipt.id)?
        .is_some());
    let statement = store
        .load_receipt_lineage_statement(&write.receipt.id)?
        .ok_or_else(|| missing("kernel-persisted Finding memory lineage statement"))?;
    // The buyer kernel signs its lineage statements under its Receipt key.
    assert!(statement.verify_signature(&public_key(BUYER_KERNEL_SEED))?);
    let links = store.list_receipt_lineage_statement_links(&write.receipt.id)?;
    let link = links
        .first()
        .ok_or_else(|| missing("persisted lineage statement link"))?;
    assert_eq!(link.child_receipt_id, write.receipt.id);
    assert_eq!(
        link.parent_receipt_id.as_deref(),
        Some(delivery_receipt.id.as_str())
    );
    assert_eq!(link.statement_id.as_deref(), Some(statement.id.as_str()));
    assert_eq!(
        statement.relation_kind,
        ReceiptLineageRelationKind::FindingMemoryWriteToDelivery
    );
    let mut substituted = request.clone();
    substituted.request_id = "wedge-memory-write-substituted".to_string();
    substituted.arguments["content"] = serde_json::json!({
        "media_type": REVEAL_MEDIA_TYPE,
        "payload_b64": STANDARD.encode(OTHER_PAYLOAD),
    });
    if let Some(intent) = substituted.governed_intent.as_mut() {
        intent.id = "intent-wedge-memory-write-substituted".to_string();
    }
    let denied = kernel.evaluate_tool_call_blocking(&substituted)?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("differs from the authenticated delivery"));
    receipts.create_next_receipt_checkpoint(100, CheckpointSigner::new(&checkpoint_role)?)?;
    Ok(())
}
// ---------------------------------------------------------------------------
// Failure lanes
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_digest_mismatch_denies_and_releases() -> TestResult {
    let lane = open_lane(LaneOptions {
        case: RevealCase::digest_mismatch(),
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-digest-mismatch-1", "nonce-digest-1")?;
    assert_denied_with(&response, "committed output digest");
    let contract = delivery_contract_block(&response)?;
    assert_eq!(contract.result, DeliveryResult::Mismatched);
    let delivery = finding_delivery_block(&response)?;
    assert_eq!(delivery.digest_check, DeliveryResult::Mismatched);
    assert_eq!(
        delivery.media_type_check,
        FindingMediaTypeCheck::NotEvaluated
    );
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 1);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.releases.load(Ordering::SeqCst), 1);
    // A durable Deny cannot be selected into a paid terminal.
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    assert!(matches!(
        lane.coordinator.finalize_delivery(
            &lane.purchase.handshake.reservation_id,
            &response.receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &lane.deployment.web.backing,
            now,
        ),
        Err(PurchaseCoordinatorError::TerminalEvidence(_))
    ));

    // The coordinator closes the purchase to its checkpointed denial terminal.
    let reservation_created_at = {
        let purchase_store = lane.authority.finding_purchase_store();
        purchase_store
            .get_reservation(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("purchase reservation"))?
            .created_at
    };
    let mut future_body = response.receipt.body();
    future_body.timestamp = now.saturating_add(1);
    let future_receipt = ChioReceipt::sign(future_body, &kernel_receipt_signer())?;
    let (future_checkpoint, future_proof) = denial_checkpoint(&future_receipt)?;
    assert!(matches!(
        lane.coordinator.finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &future_receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &future_checkpoint,
            &future_proof,
            now,
        ),
        Err(PurchaseCoordinatorError::TerminalEvidence(message))
            if message.contains("ahead of the finalization clock")
    ));
    let mut backdated_body = response.receipt.body();
    backdated_body.timestamp = reservation_created_at.saturating_sub(1);
    let backdated_receipt = ChioReceipt::sign(backdated_body, &kernel_receipt_signer())?;
    let (backdated_checkpoint, backdated_proof) = denial_checkpoint(&backdated_receipt)?;
    assert!(matches!(
        lane.coordinator.finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &backdated_receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &backdated_checkpoint,
            &backdated_proof,
            now,
        ),
        Err(PurchaseCoordinatorError::TerminalEvidence(message))
            if message.contains("denial receipt predates the purchase reservation")
    ));

    let (checkpoint, inclusion_proof) = denial_checkpoint(&response.receipt)?;
    let checkpoint_now = now.max(checkpoint.body.issued_at);
    let future_time = checkpoint_now.saturating_add(1);
    let future_checkpoint = checkpoint_at(
        checkpoint.clone(),
        future_time,
        &keypair(KERNEL_CHECKPOINT_SEED),
    )?;
    assert!(matches!(
        lane.coordinator.finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &response.receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &future_checkpoint,
            &inclusion_proof,
            checkpoint_now,
        ),
        Err(PurchaseCoordinatorError::CheckpointEvidence(message))
            if message.contains("ahead of the finalization clock")
    ));
    let mut wrong_proof = inclusion_proof.clone();
    wrong_proof.receipt_seq = wrong_proof.receipt_seq.saturating_add(1);
    assert!(matches!(
        lane.coordinator.finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &response.receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &checkpoint,
            &wrong_proof,
            checkpoint_now,
        ),
        Err(PurchaseCoordinatorError::CheckpointEvidence(_))
    ));
    let failed = lane.coordinator.finalize_denial(
        &lane.purchase.handshake.reservation_id,
        &response.receipt,
        &lane.deployment.web.admission,
        &lane.purchase.accepted,
        &checkpoint,
        &inclusion_proof,
        checkpoint_now,
    )?;
    verify_signed_failed_delivery(
        &failed,
        &key_id(FAILED_DELIVERY_SEED),
        market_role_keys().as_ref(),
    )?;
    assert!(!failed.body.payout_eligible);
    assert_eq!(failed.body.realized_spend_units, 0);
    assert_eq!(
        failed.body.accepted_bid_ref,
        lane.purchase.accepted.body_ref()?
    );

    {
        let purchase_store = lane.authority.finding_purchase_store();
        let reservation = purchase_store
            .get_reservation(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("denied reservation"))?;
        assert_eq!(reservation.state, FindingPurchaseReservationState::Released);
        assert_eq!(failed.body.recorded_at, response.receipt.timestamp);
        assert_eq!(
            failed.body.venue_admission_ref,
            lane.deployment.web.admission_ref
        );
        assert_eq!(
            failed.body.seller_backing_ref,
            lane.deployment.web.admission.body.backing_ref
        );
        assert!(
            lane.deployment
                .web
                .admission
                .body
                .failed_delivery_authority
                .valid_from
                <= failed.body.recorded_at
        );
        assert!(
            failed.body.recorded_at
                <= lane
                    .deployment
                    .web
                    .admission
                    .body
                    .failed_delivery_authority
                    .valid_until
        );
        let slot = purchase_store
            .get_slot(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("denied slot"))?;
        assert_eq!(slot.state, FindingPurchaseSlotState::ClosedDeny);
        let encumbrance = purchase_store
            .get_encumbrance(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("released encumbrance"))?;
        assert_eq!(encumbrance.state, FindingPurchaseEncumbranceState::Released);
    }

    // The persisted Deny replays byte-identically after a restart, which
    // first requires every handle on the serving store to be released.
    let Lane {
        deployment,
        authority,
        state,
        coordinator,
        options: _,
        authorize_hook: _,
        origins,
        calls,
        invocations,
        witness,
        purchase,
        genuine_request: _,
        buyer,
        buyer_key,
        status_proof_b64: _,
    } = lane;
    drop((state, coordinator, witness, authority));
    let authority = deployment.open()?;
    let status_proof_b64 = live_status_proof_b64_at(
        &authority,
        &deployment.web.finding_id,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    )?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &authority,
        request_id: "wedge-digest-mismatch-1",
        capability: &purchase.capability,
        buyer: &buyer,
        finding_id: &deployment.web.finding_id,
        context_b64: Some(&purchase.context_b64),
        status_proof_b64: Some(&status_proof_b64),
        nonce: "nonce-digest-2",
    })?;
    let replay = evaluate_reveal(
        &RevealKernelInputs {
            authority: &authority,
            web: &deployment.web,
            buyer: &buyer_key,
            origins: &origins,
            rail: Rail::ReversibleHold,
            authorize_hook: None,
            calls: &calls,
            invocations: &invocations,
            install_verifier: true,
            install_status_verifier: true,
        },
        &request,
    )?;
    assert_eq!(replay.verdict, Verdict::Deny, "{:?}", replay.reason);
    assert_eq!(
        canonical_json_bytes(&replay.receipt)?,
        canonical_json_bytes(&response.receipt)?
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(calls.captures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_denial_receipt_cannot_predate_its_reservation() -> TestResult {
    let lane = open_lane(LaneOptions {
        case: RevealCase::digest_mismatch(),
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-backdated-denial-1", "nonce-backdated-denial-1")?;
    assert_denied_with(&response, "committed output digest");

    let reservation = lane
        .coordinator
        .resolve(&lane.purchase.handshake.reservation_id)?;
    let mut body = response.receipt.body();
    body.timestamp = reservation.created_at.saturating_sub(1);
    let receipt = ChioReceipt::sign(body, &kernel_receipt_signer())?;
    let (checkpoint, inclusion_proof) = denial_checkpoint(&receipt)?;

    let error = lane
        .coordinator
        .finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &checkpoint,
            &inclusion_proof,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )
        .err()
        .ok_or_else(|| missing("backdated denial receipt was accepted"))?;
    assert!(
        matches!(
        &error,
        PurchaseCoordinatorError::TerminalEvidence(reason)
            if reason.contains("predates the purchase reservation")
        ),
        "unexpected error: {error}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_denial_cannot_outlive_its_authority_bound_reservation() -> TestResult {
    let lane = open_lane(LaneOptions {
        case: RevealCase::digest_mismatch(),
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-expired-denial-1", "nonce-expired-denial-1")?;
    assert_denied_with(&response, "committed output digest");
    let reservation = lane
        .coordinator
        .resolve(&lane.purchase.handshake.reservation_id)?;
    assert!(
        reservation.expires_at
            <= lane
                .deployment
                .web
                .admission
                .body
                .failed_delivery_authority
                .valid_until
    );

    let mut body = response.receipt.body();
    body.timestamp = reservation.expires_at;
    let receipt = ChioReceipt::sign(body, &kernel_receipt_signer())?;
    let (checkpoint, inclusion_proof) = denial_checkpoint(&receipt)?;
    let error = lane
        .coordinator
        .finalize_denial(
            &lane.purchase.handshake.reservation_id,
            &receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &checkpoint,
            &inclusion_proof,
            reservation.expires_at,
        )
        .err()
        .ok_or_else(|| missing("denial after the authority-bound reservation was accepted"))?;
    assert!(
        matches!(
            &error,
            PurchaseCoordinatorError::TerminalEvidence(reason)
                if reason.contains("outside the reservation settlement window")
        ),
        "unexpected error: {error}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_delivery_cannot_outlive_its_authority_bound_reservation() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let response = lane.reveal("wedge-expired-delivery-1", "nonce-expired-delivery-1")?;
    let reservation = lane
        .coordinator
        .resolve(&lane.purchase.handshake.reservation_id)?;
    assert!(
        reservation.expires_at
            <= lane
                .deployment
                .web
                .admission
                .body
                .purchase_authority
                .valid_until
    );

    let mut body = response.receipt.body();
    body.timestamp = reservation.expires_at;
    let receipt = ChioReceipt::sign(body, &kernel_receipt_signer())?;
    let error = lane
        .coordinator
        .finalize_delivery(
            &lane.purchase.handshake.reservation_id,
            &receipt,
            &lane.deployment.web.admission,
            &lane.purchase.accepted,
            &lane.deployment.web.backing,
            reservation.expires_at,
        )
        .err()
        .ok_or_else(|| missing("delivery after the authority-bound reservation was accepted"))?;
    assert!(
        matches!(
            &error,
            PurchaseCoordinatorError::TerminalEvidence(reason)
                if reason.contains("outside the reservation settlement window")
        ),
        "unexpected error: {error}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_media_type_mismatch_denies() -> TestResult {
    let lane = open_lane(LaneOptions {
        case: RevealCase::media_mismatch(),
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-media-mismatch-1", "nonce-media-1")?;
    assert_denied_with(&response, "media type");
    let delivery = finding_delivery_block(&response)?;
    assert_eq!(delivery.digest_check, DeliveryResult::Matched);
    assert_eq!(delivery.media_type_check, FindingMediaTypeCheck::Mismatched);
    assert_eq!(
        delivery_contract_block(&response)?.result,
        DeliveryResult::Matched
    );
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 1);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.releases.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_without_governed_context_denies_before_dispatch() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &lane.authority,
        request_id: "wedge-no-context-1",
        capability: &lane.purchase.capability,
        buyer: &lane.buyer,
        finding_id: &lane.deployment.web.finding_id,
        context_b64: None,
        status_proof_b64: lane.status_proof_b64.as_deref(),
        nonce: "nonce-no-context-1",
    })?;
    let response = lane.evaluate(&request)?;
    assert_denied_with(&response, "governed purchase context");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_wrong_finding_argument_is_out_of_scope() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &lane.authority,
        request_id: "wedge-wrong-argument-1",
        capability: &lane.purchase.capability,
        buyer: &lane.buyer,
        finding_id: &"f".repeat(64),
        context_b64: Some(&lane.purchase.context_b64),
        status_proof_b64: lane.status_proof_b64.as_deref(),
        nonce: "nonce-wrong-argument-1",
    })?;
    let response = lane.evaluate(&request)?;
    assert_denied_with(&response, "is not in capability scope");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_on_a_prepaid_final_rail_denies_before_dispatch() -> TestResult {
    let lane = open_lane(LaneOptions {
        rail: Rail::PrepaidFinal,
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-prepaid-1", "nonce-prepaid-1")?;
    assert_denied_with(&response, "reversible-hold");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_without_a_verifier_denies() -> TestResult {
    let lane = open_lane(LaneOptions {
        install_verifier: false,
        ..LaneOptions::standard()
    })
    .await?;
    let response = lane.reveal("wedge-no-verifier-1", "nonce-no-verifier-1")?;
    assert_denied_with(&response, "configured purchase verifier");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    Ok(())
}

fn finding_recovery_request(
    authority: &SqliteAuthorityStore,
    request_id: &str,
    capability: &CapabilityToken,
    buyer: &Buyer,
    finding_id: &str,
    context_b64: &str,
    status_proof_b64: Option<&str>,
    nonce: &str,
) -> Result<ToolCallRequest, AnyError> {
    let arguments = serde_json::json!({
        "finding_id": finding_id,
        FINDING_RECOVERY_CONTEXT_ARGUMENT: context_b64,
    });
    let proof = dpop_proof(
        authority,
        capability,
        buyer,
        READ_FINDING_TOOL,
        &arguments,
        nonce,
    )?;
    Ok(ToolCallRequest {
        request_id: request_id.to_owned(),
        capability: capability.clone(),
        tool_name: READ_FINDING_TOOL.to_owned(),
        server_id: SERVER_ID.to_owned(),
        agent_id: capability.subject.to_hex(),
        arguments,
        dpop_proof: Some(proof),
        execution_nonce: None,
        governed_intent: status_proof_b64.map(|proof| GovernedTransactionIntent {
            id: format!("intent-{request_id}"),
            server_id: SERVER_ID.to_string(),
            tool_name: READ_FINDING_TOOL.to_string(),
            purpose: "authorized finding recovery".to_string(),
            max_amount: None,
            commerce: None,
            metered_billing: None,
            runtime_attestation: None,
            call_chain: None,
            autonomy: None,
            context: Some(serde_json::json!({
                FINDING_STATUS_PROOF_CONTEXT_KEY: proof,
            })),
            body: GovernedTransactionIntentBody::ToolInvocation,
        }),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    })
}

include!("finding_wedge_purchase_e2e_tests/recovery_test_support.rs");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "finding recovery needs durable caller binding (card)"]
async fn wedge_purchase_recovery_grant_redelivers_without_charging() -> TestResult {
    let lane = open_lane(LaneOptions {
        install_status_verifier: true,
        ..LaneOptions::standard()
    })
    .await?;
    let finding_id = lane.deployment.web.finding_id.clone();
    let payload_sha256 = lane.deployment.web.finding.payload_sha256.clone();
    let config = market_config();
    let status_store = lane.authority.finding_status_store();
    let publisher =
        crate::trust_control::finding_status_publisher::FindingStatusEpochPublisher::new(
            status_store.clone(),
            config.status_feed_operator.clone(),
            config.status_feed_service_bond.clone(),
            status_operator_signer(),
            config.status_max_epoch_age_secs,
        )?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let live = publisher.publish_non_inclusion(&finding_id, &[], now)?;
    let live_status_proof_b64 = STANDARD.encode(&live.proof_bytes);

    // An out-of-scope request denies before any budget or payment
    // mutation, so it yields a Deny receipt without disturbing the
    // one-shot purchase grant under test.
    let denied = lane.evaluate(&reveal_request(&RevealRequestInputs {
        authority: &lane.authority,
        request_id: "wedge-recovery-denied-1",
        capability: &lane.purchase.capability,
        buyer: &lane.buyer,
        finding_id: &"f".repeat(64),
        context_b64: Some(&lane.purchase.context_b64),
        status_proof_b64: None,
        nonce: "nonce-recovery-denied-1",
    })?)?;
    assert_eq!(denied.verdict, Verdict::Deny, "{:?}", denied.reason);

    let response = lane.reveal_with_status(
        &lane.purchase,
        &live_status_proof_b64,
        "wedge-recovery-origin-1",
        "nonce-recovery-1",
    )?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 1);
    let finalized_at =
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));

    lane.authority
        .finding_purchase_store()
        .register_community_fund_destination(
            &lane.deployment.web.allocation_id,
            COMMUNITY_FUND_DESTINATION,
            finalized_at,
        )?;
    let purchase_record = lane.coordinator.finalize_delivery(
        &lane.purchase.handshake.reservation_id,
        &response.receipt,
        &lane.deployment.web.admission,
        &lane.purchase.accepted,
        &lane.deployment.web.backing,
        finalized_at,
    )?;
    let recovery_id = derive_finding_recovery_id(
        &lane.purchase.capability.id,
        &purchase_record.body.purchase_key,
        &response.receipt.id,
    );
    let context = FindingRecoveryContext {
        schema: FINDING_RECOVERY_CONTEXT_SCHEMA_V1.to_owned(),
        recovery_id: recovery_id.clone(),
        original_capability_json: String::from_utf8(canonical_json_bytes(
            &lane.purchase.capability,
        )?)?,
        purchase_context_json: String::from_utf8(STANDARD.decode(&lane.purchase.context_b64)?)?,
        purchase_record_envelope_json: String::from_utf8(canonical_json_bytes(&purchase_record)?)?,
        original_delivery_receipt_json: String::from_utf8(canonical_json_bytes(
            &response.receipt,
        )?)?,
    };
    let context_b64 = STANDARD.encode(canonical_json_bytes(&context)?);
    let marker = FindingRecoveryMarkerV1 {
        recovery_id,
        finding_id: finding_id.clone(),
        listing_id: LISTING_ID.to_owned(),
        original_capability_id: lane.purchase.capability.id.clone(),
        original_delivery_receipt_id: response.receipt.id.clone(),
        purchase_key: purchase_record.body.purchase_key.clone(),
        max_recoveries: 3,
    };
    let verification_arguments = serde_json::json!({
        "finding_id": finding_id,
        FINDING_RECOVERY_CONTEXT_ARGUMENT: context_b64,
    });
    let recovery_context_b64 = verification_arguments[FINDING_RECOVERY_CONTEXT_ARGUMENT]
        .as_str()
        .ok_or_else(|| missing("recovery context"))?;
    let authorities = recovery_authorities(&lane.deployment.web);
    let recovery_subject = lane.buyer.public_key().id();
    let recovery_issuer = key_id(SELLER_CAPABILITY_SEED);
    let original_admission = chio_kernel_core::verify_capability(
        &lane.purchase.capability,
        market_role_keys().as_ref(),
        &chio_security_types::clock::SystemClock,
    )
    .map_err(|error| format!("original capability does not verify: {error:?}"))?;
    let verified = verify_finding_recovery_context(
        &RecoveryVerificationInputs {
            marker: &marker,
            context_b64: recovery_context_b64,
            original_admission: &original_admission,
            recovery_subject,
            recovery_issuer,
            server_id: SERVER_ID,
            tool_name: READ_FINDING_TOOL,
            arguments: &verification_arguments,
            expected_output_digest: &payload_sha256,
        },
        &authorities,
    )?;

    let mut substituted_marker = marker.clone();
    substituted_marker.original_delivery_receipt_id = denied.receipt.id.clone();
    assert!(verify_finding_recovery_context(
        &RecoveryVerificationInputs {
            marker: &substituted_marker,
            context_b64: recovery_context_b64,
            original_admission: &original_admission,
            recovery_subject,
            recovery_issuer,
            server_id: SERVER_ID,
            tool_name: READ_FINDING_TOOL,
            arguments: &verification_arguments,
            expected_output_digest: &payload_sha256,
        },
        &authorities,
    )
    .is_err());

    let recovery_service = recovery_verifier(&authorities)?;
    let recovery_issuer_signer = role_signer(SELLER_CAPABILITY_SEED, AuthorityRole::Capability);
    let recovery = recovery_service.issue_and_mint(
        &verified,
        &recovery_issuer_signer,
        "recovery-token-0001".to_owned(),
        3,
        now.saturating_sub(5),
        now.saturating_add(600),
    )?;

    let legacy = legacy_custom_recovery_token(
        lane.buyer.public_key().id(),
        &recovery_issuer_signer,
        "legacy-recovery-token-1",
        &finding_id,
        &payload_sha256,
        &response.receipt.id,
        &lane.purchase.capability.id,
        now,
    )?;
    let legacy_arguments = serde_json::json!({
        "finding_id": finding_id,
        "recovery_of_receipt_id": response.receipt.id,
        "recovery_of_capability_id": lane.purchase.capability.id,
    });
    let mut legacy_request = finding_recovery_request(
        &lane.authority,
        "wedge-legacy-recovery-1",
        &legacy,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        None,
        "nonce-unused-legacy",
    )?;
    legacy_request.dpop_proof = Some(dpop_proof(
        &lane.authority,
        &legacy,
        &lane.buyer,
        READ_FINDING_TOOL,
        &legacy_arguments,
        "nonce-legacy-recovery-1",
    )?);
    legacy_request.arguments = legacy_arguments;
    assert_eq!(lane.evaluate(&legacy_request)?.verdict, Verdict::Deny);

    let self_minted = mint_verified_finding_recovery_grant(
        &verified,
        &lane.buyer.subject(),
        "buyer-self-minted-recovery".to_owned(),
        2,
        now.saturating_sub(5),
        now.saturating_add(3_600),
    )?;
    assert_eq!(
        lane.evaluate(&finding_recovery_request(
            &lane.authority,
            "wedge-self-minted-recovery-1",
            &self_minted,
            &lane.buyer,
            &finding_id,
            recovery_context_b64,
            Some(&live_status_proof_b64),
            "nonce-self-minted-recovery-1",
        )?)?
        .verdict,
        Verdict::Deny,
    );

    let missing_status = finding_recovery_request(
        &lane.authority,
        "wedge-recovery-missing-status-1",
        &recovery,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        None,
        "nonce-recovery-grant-1",
    )?;
    let denied = lane.evaluate(&missing_status)?;
    assert_denied_with(&denied, "portable status proof");

    let request = finding_recovery_request(
        &lane.authority,
        "wedge-recovery-1",
        &recovery,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        Some(&live_status_proof_b64),
        "nonce-recovery-grant-1-live",
    )?;
    let recovered = lane.evaluate(&request)?;
    assert_eq!(recovered.verdict, Verdict::Allow, "{:?}", recovered.reason);
    assert_eq!(
        delivery_contract_block(&recovered)?.result,
        DeliveryResult::Matched
    );
    assert!(finding_delivery_block_absent(&recovered));
    let recovery_block = finding_recovery_receipt_block(&recovered)?;
    assert_eq!(recovery_block.recovery_id, marker.recovery_id);
    assert_eq!(
        recovery_block.original_delivery_receipt_id,
        response.receipt.id
    );
    let recovery_lineage = lane
        .authority
        .finding_recovery_store()
        .get_receipt_lineage(&recovered.receipt.id)?
        .ok_or("ordinary recovery receipt lineage was not persisted")?;
    assert_eq!(recovery_lineage.recovery_id, marker.recovery_id);
    assert_eq!(
        recovery_lineage.original_delivery_receipt_id,
        response.receipt.id
    );
    assert_eq!(
        delivered_value(&recovered)?,
        reveal_envelope(REVEAL_MEDIA_TYPE, SEALED_PAYLOAD)
    );
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 1);

    let restarted = build_reveal_kernel(&lane.kernel_inputs(), &lane.genuine_request)?;
    let legacy_remint = legacy_custom_recovery_token(
        lane.buyer.public_key().id(),
        &recovery_issuer_signer,
        "legacy-recovery-token-2",
        &finding_id,
        &payload_sha256,
        &response.receipt.id,
        &lane.purchase.capability.id,
        now,
    )?;
    let legacy_remint_arguments = serde_json::json!({
        "finding_id": finding_id,
        "recovery_of_receipt_id": response.receipt.id,
        "recovery_of_capability_id": lane.purchase.capability.id,
    });
    let mut legacy_remint_request = finding_recovery_request(
        &lane.authority,
        "wedge-legacy-recovery-2",
        &legacy_remint,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        None,
        "nonce-unused-legacy-remint",
    )?;
    legacy_remint_request.dpop_proof = Some(dpop_proof(
        &lane.authority,
        &legacy_remint,
        &lane.buyer,
        READ_FINDING_TOOL,
        &legacy_remint_arguments,
        "nonce-legacy-recovery-2",
    )?);
    legacy_remint_request.arguments = legacy_remint_arguments;
    assert_eq!(
        restarted
            .evaluate_tool_call_blocking(&legacy_remint_request)?
            .verdict,
        Verdict::Deny
    );

    let remint = recovery_service.issue_and_mint(
        &verified,
        &recovery_issuer_signer,
        "recovery-token-0002".to_owned(),
        3,
        now,
        now.saturating_add(600),
    )?;
    let mut late_status_kernel = build_reveal_kernel(
        &RevealKernelInputs {
            install_status_verifier: false,
            ..lane.kernel_inputs()
        },
        &lane.genuine_request,
    )?;
    late_status_kernel.set_finding_status_proof_verifier(Arc::new(
        RejectCurrentRecoveryStatusVerifier {
            inner: MarketFindingStatusVerifier::new(
                config.status_feed_operator.clone(),
                config.status_feed_service_bond.clone(),
                config.status_max_epoch_age_secs,
                status_store.clone(),
            )?,
        },
    ));
    let late_status_denial =
        late_status_kernel.evaluate_tool_call_blocking(&finding_recovery_request(
            &lane.authority,
            "wedge-recovery-late-status-denial",
            &remint,
            &lane.buyer,
            &finding_id,
            recovery_context_b64,
            Some(&live_status_proof_b64),
            "nonce-recovery-late-status-denial",
        )?)?;
    assert_eq!(
        late_status_denial.verdict,
        Verdict::Deny,
        "{:?}",
        late_status_denial.reason
    );
    assert!(late_status_denial.output.is_none());

    let second = restarted.evaluate_tool_call_blocking(&finding_recovery_request(
        &lane.authority,
        "wedge-recovery-2",
        &remint,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        Some(&live_status_proof_b64),
        "nonce-recovery-grant-2",
    )?)?;
    assert_eq!(second.verdict, Verdict::Allow, "{:?}", second.reason);

    let intent_id = sha256_hex(b"m6-recovery-retraction-intent");
    let intent_bytes = canonical_json_bytes(&serde_json::json!({
        "finding_id": finding_id,
        "reason": "recovery_status_gate_regression",
        "schema": "chio.finding.voluntary-retraction.v1",
    }))?;
    let retraction_now = unix_timestamp_now()
        .unwrap_or_else(|error| panic!("trusted fixture clock: {error}"))
        .max(now + 1);
    assert_eq!(
        status_store.issue_retraction_intent(&chio_store_sqlite::FindingRetractionIntentInput {
            intent_id: &intent_id,
            feed_id: &config.status_feed_operator_ref,
            operator_id: &config.status_feed_operator.authority.authority_id,
            finding_id: &finding_id,
            source: chio_store_sqlite::FindingRetractionIntentSource::Voluntary,
            intent_bytes: &intent_bytes,
            issued_at: retraction_now,
            inclusion_deadline: retraction_now + config.status_feed_service_bond.inclusion_sla_secs,
            created_at: retraction_now,
        })?,
        chio_store_sqlite::FindingStatusWriteOutcome::Inserted
    );
    let retracted = publisher.publish_retraction(&intent_id, &[], retraction_now)?;
    let retracted_status_proof_b64 = STANDARD.encode(&retracted.proof_bytes);
    let retracted_recovery = restarted.evaluate_tool_call_blocking(&finding_recovery_request(
        &lane.authority,
        "wedge-recovery-3",
        &remint,
        &lane.buyer,
        &finding_id,
        recovery_context_b64,
        Some(&retracted_status_proof_b64),
        "nonce-recovery-grant-3-retracted",
    )?)?;
    assert_denied_with(&retracted_recovery, "status proof rejected");
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 1);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 1);
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 4);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reservation_authenticates_the_buyer_and_replays() -> TestResult {
    let mut deployment = provision(RevealCase::honest())?;
    let authority = deployment.open()?;
    let state = market_state(authority.clone(), market_config());
    deployment.seed_and_activate(&state).await?;
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let buyer = Buyer(BUYER_SEED);
    let coordinator = coordinator(&authority)?;
    let exchange = handshake(&deployment.web, &witness, &buyer, BUYER_PAYOUT, TOKEN_ID)?;

    // A signature by a key that is not the token subject never reserves.
    let interloper = crate::trust_control::finding_purchase_coordinator::sign_buyer_ask(
        &keypair(9),
        &exchange.ask.body,
    )?
    .to_text();
    let rejected = coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &interloper,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    );
    assert!(matches!(
        rejected,
        Err(PurchaseCoordinatorError::BuyerSignature)
    ));
    assert!(authority
        .finding_purchase_store()
        .get_reservation(&exchange.reservation_id)?
        .is_none());

    // Reserving the same ask for the same payer twice is idempotent.
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let first = coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let second = coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&second)?
    );
    let revoked_status_operator = coordinator_with_status(
        &authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            &market_config().status_feed_operator.authority.authority_id,
        )),
    )?;
    let replay_after_revocation = revoked_status_operator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay_after_revocation)?,
        "an exact committed reservation must replay after operator revocation"
    );
    for authority_id in [
        deployment
            .web
            .admission
            .body
            .purchase_authority
            .authority_id
            .as_str(),
        deployment
            .web
            .admission
            .body
            .failed_delivery_authority
            .authority_id
            .as_str(),
        deployment.web.authorization.body.authorization_id.as_str(),
    ] {
        let revoked_authority = coordinator_with_status(
            &authority,
            Arc::new(TestTerminalAuthorityStatusResolver::revoked(authority_id)),
        )?;
        let replay_after_revocation = revoked_authority.reserve(
            &exchange.bid,
            &exchange.ask,
            &exchange.buyer_signature_hex,
            &deployment.web.admission,
            &deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        )?;
        assert_eq!(
            canonical_json_bytes(&first)?,
            canonical_json_bytes(&replay_after_revocation)?,
            "an exact committed reservation must replay after authority revocation"
        );
    }
    let venue = market_config().venue;
    let revoked_venue = coordinator_with_venue(
        &authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            &venue.authority_id,
        )),
        &venue,
    )?;
    let replay_after_venue_revocation = revoked_venue.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay_after_venue_revocation)?,
        "an exact committed reservation must replay after venue revocation"
    );
    let mut expired_venue = venue;
    expired_venue.valid_until = now;
    let expired_venue_coordinator = coordinator_with_venue(
        &authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &expired_venue,
    )?;
    let replay_after_venue_expiry = expired_venue_coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay_after_venue_expiry)?,
        "an exact committed reservation must replay after venue expiry"
    );
    assert_eq!(first.body.receipt_id, exchange.reservation_id);
    let stored = authority
        .finding_purchase_store()
        .get_reservation(&exchange.reservation_id)?
        .ok_or_else(|| missing("reserved purchase"))?;
    assert_eq!(stored.agent_id, buyer.public_key().id().to_hex());
    assert_eq!(stored.payout_destination, BUYER_PAYOUT);
    assert_ne!(stored.agent_id, stored.payout_destination);
    Ok(())
}

/// Pins the S-3 hold (plan s3-purchase-evidence-proposal): a v1 ask lacks a
/// signature-independent reference, authenticated authority status and
/// separate buyer and payer consent, so acceptance refuses every genuine,
/// reserved finding purchase until purchase evidence lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_accept_refuses_while_purchase_evidence_is_held() -> TestResult {
    let mut deployment = provision(RevealCase::honest())?;
    let authority = deployment.open()?;
    let state = market_state(authority.clone(), market_config());
    deployment.seed_and_activate(&state).await?;
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let buyer = Buyer(BUYER_SEED);
    let coordinator = coordinator(&authority)?;
    let exchange = handshake(&deployment.web, &witness, &buyer, BUYER_PAYOUT, TOKEN_ID)?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let reservation_receipt = coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let role_keys = market_role_keys();
    let verified = VerifiedReservationReceipt::from_signed(
        &reservation_receipt,
        &key_id(RESERVATION_SEED),
        role_keys.as_ref(),
    )?;
    let refused = accept_finding_purchase(
        &exchange.ask,
        &verified,
        &buyer.subject(),
        now,
        &witness,
        &deployment.web.finding,
        role_keys.as_ref(),
    );
    assert!(
        matches!(
            refused,
            Err(
                chio_open_market::finding_admission::FindingAdmissionError::Bidding(
                    chio_open_market::bidding::BiddingError::PurchaseEvidenceUnavailable
                )
            )
        ),
        "accept must refuse while S-3 purchase evidence is held: {refused:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_second_reservation_overcommits_the_allocation() -> TestResult {
    let mut deployment = provision(RevealCase::honest())?;
    let authority = deployment.open()?;
    let state = market_state(authority.clone(), market_config());
    deployment.seed_and_activate(&state).await?;
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let purchase_store = authority.finding_purchase_store();
    let coordinator = coordinator(&authority)?;

    let first_buyer = Buyer(BUYER_SEED);
    let first = handshake(
        &deployment.web,
        &witness,
        &first_buyer,
        BUYER_PAYOUT,
        TOKEN_ID,
    )?;
    coordinator.reserve(
        &first.bid,
        &first.ask,
        &first.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    )?;

    // Two sales at the quoted price exceed the allocation's exposure cap.
    let second_buyer = Buyer(32);
    let second = handshake(
        &deployment.web,
        &witness,
        &second_buyer,
        OTHER_BUYER_PAYOUT,
        "finding-purchase-token-0003",
    )?;
    let overcommitted = coordinator.reserve(
        &second.bid,
        &second.ask,
        &second.buyer_signature_hex,
        &deployment.web.admission,
        &deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    );
    let Err(PurchaseCoordinatorError::Store(reason)) = overcommitted else {
        return Err(missing("second reservation must overcommit the allocation"));
    };
    assert!(reason.contains("exposure"), "{reason}");
    assert!(purchase_store
        .get_reservation(&second.reservation_id)?
        .is_none());
    let surviving = purchase_store
        .get_reservation(&first.reservation_id)?
        .ok_or_else(|| missing("first reservation"))?;
    assert_eq!(surviving.state, FindingPurchaseReservationState::Open);
    assert_eq!(
        purchase_store.list_outstanding_exposure_total(
            &deployment.web.allocation_id,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"))
        )?,
        PRICE_UNITS
    );
    Ok(())
}

/// One activated market, one coordinator, and one genuine handshake: the
/// whole surface a reserve-time refusal needs.
struct ReserveFixture {
    deployment: Deployment,
    authority: Arc<SqliteAuthorityStore>,
    coordinator: FindingPurchaseCoordinator,
    exchange: Handshake,
}

async fn open_reserve_fixture() -> Result<ReserveFixture, AnyError> {
    let mut deployment = provision(RevealCase::honest())?;
    let authority = deployment.open()?;
    let state = market_state(authority.clone(), market_config());
    deployment.seed_and_activate(&state).await?;
    let accepted_at = allocation_accepted_at(&authority, &deployment.web)?;
    let witness = admission_witness(&deployment.web, accepted_at)?;
    let coordinator = coordinator(&authority)?;
    let exchange = handshake(
        &deployment.web,
        &witness,
        &Buyer(BUYER_SEED),
        BUYER_PAYOUT,
        TOKEN_ID,
    )?;
    Ok(ReserveFixture {
        deployment,
        authority,
        coordinator,
        exchange,
    })
}

impl ReserveFixture {
    fn reserve_with(
        &self,
        admission: &SignedFindingAdmission,
        now: u64,
    ) -> Result<SignedReservationReceipt, PurchaseCoordinatorError> {
        self.coordinator.reserve(
            &self.exchange.bid,
            &self.exchange.ask,
            &self.exchange.buyer_signature_hex,
            admission,
            &self.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        )
    }
}

/// The admission chooses the finding and the collateral allocation the
/// reservation binds, so an admission that does not verify under the
/// pinned venue authority, or that is outside its own window, opens
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_refuses_an_unverified_venue_admission() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let purchase_store = fixture.authority.finding_purchase_store();
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));

    // The same body, signed by a key that is not the venue authority.
    let forged: SignedFindingAdmission = SignedExportEnvelope::sign(
        fixture.deployment.web.admission.body.clone(),
        &role_signer(9, AuthorityRole::Subject),
    )?;
    assert!(matches!(
        fixture.reserve_with(&forged, now),
        Err(PurchaseCoordinatorError::AdmissionEnvelope(_))
    ));

    // The venue's signature, over a body that now names a different
    // collateral allocation.
    let mut redirected = fixture.deployment.web.admission.clone();
    redirected.body.backing_allocation_id = HEX64.to_string();
    assert!(matches!(
        fixture.reserve_with(&redirected, now),
        Err(PurchaseCoordinatorError::AdmissionEnvelope(_))
    ));

    // A genuinely venue-signed admission whose window has closed.
    let mut lapsed_body = fixture.deployment.web.admission.body.clone();
    lapsed_body.expires_at = now.saturating_sub(1);
    lapsed_body.admission_id = compute_admission_id(&lapsed_body)?;
    let lapsed: SignedFindingAdmission =
        SignedExportEnvelope::sign(lapsed_body, &role_signer(6, AuthorityRole::Subject))?;
    assert!(matches!(
        fixture.reserve_with(&lapsed, now),
        Err(PurchaseCoordinatorError::AdmissionWindow)
    ));

    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());
    assert_eq!(
        purchase_store
            .list_outstanding_exposure_total(&fixture.deployment.web.allocation_id, now)?,
        0
    );

    // The admission the venue actually issued still reserves.
    let receipt = fixture.reserve_with(&fixture.deployment.web.admission, now)?;
    assert_eq!(receipt.body.receipt_id, fixture.exchange.reservation_id);
    let reservation = purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .ok_or_else(|| missing("reservation under the genuine admission"))?;
    assert_eq!(reservation.finding_id, fixture.deployment.web.finding_id);
    Ok(())
}

/// The admission declares which keys hold the purchase and failed-delivery
/// authorities and for what window, and downstream standing verification
/// accepts a settlement artifact only when the declared key signed it at an
/// instant the declared window covers. Reserve fixes that instant, so
/// reserve must refuse a coordinator signing under any other key and an
/// instant outside either declared window; otherwise the sale settles into
/// artifacts that grant the paying buyer no standing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_binds_the_declared_settlement_authorities() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let purchase_store = fixture.authority.finding_purchase_store();
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));

    // A coordinator holding a purchase key the admission never declared.
    let drifted_purchase = FindingPurchaseCoordinator::new(
        purchase_store.clone(),
        fixture.authority.finding_market_store(),
        fixture.authority.admission_operation_store(),
        fixture.authority.tool_outcome_store(),
        shared_role_signer(18, AuthorityRole::Subject),
        &public_key(18),
        shared_role_signer(17, AuthorityRole::Subject),
        &public_key(17),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &authority_pin(37, "authority-status"),
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        &market_config().venue,
        VENUE_ID,
        market_role_keys(),
    )?;
    assert!(matches!(
        drifted_purchase.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::DeclaredAuthorityMismatch(
            "purchase"
        ))
    ));

    // A coordinator holding a failed-delivery key the admission never
    // declared.
    let drifted_failed_delivery = FindingPurchaseCoordinator::new(
        purchase_store.clone(),
        fixture.authority.finding_market_store(),
        fixture.authority.admission_operation_store(),
        fixture.authority.tool_outcome_store(),
        shared_role_signer(16, AuthorityRole::Subject),
        &public_key(16),
        shared_role_signer(19, AuthorityRole::Subject),
        &public_key(19),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &authority_pin(37, "authority-status"),
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        &market_config().venue,
        VENUE_ID,
        market_role_keys(),
    )?;
    assert!(matches!(
        drifted_failed_delivery.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::DeclaredAuthorityMismatch(
            "failed-delivery"
        ))
    ));

    // A direct consumer cannot let either terminal signer certify its own
    // authority status.
    for aliased_status_pin in [
        authority_pin(16, "purchase-as-status"),
        authority_pin(17, "failed-delivery-as-status"),
    ] {
        assert!(matches!(
            FindingPurchaseCoordinator::new(
                purchase_store.clone(),
                fixture.authority.finding_market_store(),
                fixture.authority.admission_operation_store(),
                fixture.authority.tool_outcome_store(),
                shared_role_signer(16, AuthorityRole::Subject),
                &public_key(16),
                shared_role_signer(17, AuthorityRole::Subject),
                &public_key(17),
                shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
                Arc::new(TestTerminalAuthorityStatusResolver::live()),
                &aliased_status_pin,
                &market_config().status_feed_operator,
                &market_config().status_feed_service_bond,
                market_config().status_max_epoch_age_secs,
                &market_config().listing,
                &market_config().venue,
                VENUE_ID,
                market_role_keys(),
            ),
            Err(PurchaseCoordinatorError::AuthorityStatusPin)
        ));
    }

    for aliased_venue_pin in [
        authority_pin(37, "venue-as-authority-status"),
        authority_pin(36, "venue-as-status-operator"),
    ] {
        assert!(matches!(
            FindingPurchaseCoordinator::new(
                purchase_store.clone(),
                fixture.authority.finding_market_store(),
                fixture.authority.admission_operation_store(),
                fixture.authority.tool_outcome_store(),
                shared_role_signer(16, AuthorityRole::Subject),
                &public_key(16),
                shared_role_signer(17, AuthorityRole::Subject),
                &public_key(17),
                shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
                Arc::new(TestTerminalAuthorityStatusResolver::live()),
                &authority_pin(37, "authority-status"),
                &market_config().status_feed_operator,
                &market_config().status_feed_service_bond,
                market_config().status_max_epoch_age_secs,
                &market_config().listing,
                &aliased_venue_pin,
                VENUE_ID,
                market_role_keys(),
            ),
            Err(PurchaseCoordinatorError::VenuePin)
        ));
    }

    assert!(matches!(
        FindingPurchaseCoordinator::new(
            purchase_store.clone(),
            fixture.authority.finding_market_store(),
            fixture.authority.admission_operation_store(),
            fixture.authority.tool_outcome_store(),
            shared_role_signer(16, AuthorityRole::Subject),
            &public_key(16),
            shared_role_signer(16, AuthorityRole::Subject),
            &public_key(16),
            shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
            Arc::new(TestTerminalAuthorityStatusResolver::live()),
            &authority_pin(37, "authority-status"),
            &market_config().status_feed_operator,
            &market_config().status_feed_service_bond,
            market_config().status_max_epoch_age_secs,
            &market_config().listing,
            &market_config().venue,
            VENUE_ID,
            market_role_keys(),
        ),
        Err(PurchaseCoordinatorError::AuthorityPinMismatch)
    ));

    // A venue-signed admission whose declared purchase window has lapsed
    // by the reservation instant.
    let mut lapsed_body = fixture.deployment.web.admission.body.clone();
    lapsed_body.purchase_authority.valid_until = ISSUED_AT.saturating_add(1);
    lapsed_body.admission_id = compute_admission_id(&lapsed_body)?;
    let lapsed: SignedFindingAdmission =
        SignedExportEnvelope::sign(lapsed_body, &role_signer(6, AuthorityRole::Subject))?;
    assert!(matches!(
        fixture.reserve_with(&lapsed, now),
        Err(PurchaseCoordinatorError::DeclaredAuthorityWindow(
            "purchase"
        ))
    ));
    let mut boundary_body = fixture.deployment.web.admission.body.clone();
    boundary_body.purchase_authority.valid_until = now;
    boundary_body.admission_id = compute_admission_id(&boundary_body)?;
    let boundary: SignedFindingAdmission =
        SignedExportEnvelope::sign(boundary_body, &role_signer(6, AuthorityRole::Subject))?;
    assert!(matches!(
        fixture.reserve_with(&boundary, now),
        Err(PurchaseCoordinatorError::DeclaredAuthorityWindow(
            "purchase"
        ))
    ));
    let mut future_body = fixture.deployment.web.admission.body.clone();
    future_body.purchase_authority.valid_from = now.saturating_add(1);
    future_body.admission_id = compute_admission_id(&future_body)?;
    let future: SignedFindingAdmission =
        SignedExportEnvelope::sign(future_body, &role_signer(6, AuthorityRole::Subject))?;
    assert!(matches!(
        fixture.reserve_with(&future, now),
        Err(PurchaseCoordinatorError::DeclaredAuthorityWindow(
            "purchase"
        ))
    ));
    let mut failed_lapsed_body = fixture.deployment.web.admission.body.clone();
    failed_lapsed_body.failed_delivery_authority.valid_until = ISSUED_AT.saturating_add(1);
    failed_lapsed_body.admission_id = compute_admission_id(&failed_lapsed_body)?;
    let failed_lapsed: SignedFindingAdmission =
        SignedExportEnvelope::sign(failed_lapsed_body, &role_signer(6, AuthorityRole::Subject))?;
    assert!(matches!(
        fixture.reserve_with(&failed_lapsed, now),
        Err(PurchaseCoordinatorError::DeclaredAuthorityWindow(
            "failed-delivery"
        ))
    ));

    // No refusal opened durable state; the declared coordinator still
    // reserves under the genuine admission.
    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());
    fixture.reserve_with(&fixture.deployment.web.admission, now)?;
    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_some());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reservation_cannot_outlive_authority_status_signer() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let mut authority_status_pin = authority_pin(37, "authority-status");
    authority_status_pin.valid_until = now.saturating_add(1);
    let coordinator = FindingPurchaseCoordinator::new(
        fixture.authority.finding_purchase_store(),
        fixture.authority.finding_market_store(),
        fixture.authority.admission_operation_store(),
        fixture.authority.tool_outcome_store(),
        shared_role_signer(16, AuthorityRole::Subject),
        &public_key(16),
        shared_role_signer(17, AuthorityRole::Subject),
        &public_key(17),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &authority_status_pin,
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        &market_config().venue,
        VENUE_ID,
        market_role_keys(),
    )?;

    coordinator.reserve(
        &fixture.exchange.bid,
        &fixture.exchange.ask,
        &fixture.exchange.buyer_signature_hex,
        &fixture.deployment.web.admission,
        &fixture.deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let reservation = coordinator.resolve(&fixture.exchange.reservation_id)?;
    assert_eq!(reservation.expires_at, authority_status_pin.valid_until);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_requires_live_terminal_and_status_operator_standing() -> TestResult
{
    let fixture = open_reserve_fixture().await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let status_operator = market_config().status_feed_operator;
    let venue = market_config().venue;
    for (authority_id, expected_role) in [
        (
            fixture
                .deployment
                .web
                .admission
                .body
                .purchase_authority
                .authority_id
                .as_str(),
            "purchase",
        ),
        (
            fixture
                .deployment
                .web
                .admission
                .body
                .failed_delivery_authority
                .authority_id
                .as_str(),
            "failed-delivery",
        ),
        (
            status_operator.authority.authority_id.as_str(),
            "status-operator",
        ),
        (venue.authority_id.as_str(), "venue"),
    ] {
        let coordinator = coordinator_with_status(
            &fixture.authority,
            Arc::new(TestTerminalAuthorityStatusResolver::revoked(authority_id)),
        )?;
        assert!(matches!(
            coordinator.reserve(
                &fixture.exchange.bid,
                &fixture.exchange.ask,
                &fixture.exchange.buyer_signature_hex,
                &fixture.deployment.web.admission,
                &fixture.deployment.web.authorization,
                EXPOSURE_UNITS,
                RESERVATION_TTL_SECS,
                now,
            ),
            Err(PurchaseCoordinatorError::AuthorityLifecycle { role, .. })
                if role == expected_role
        ));
        assert!(fixture
            .authority
            .finding_purchase_store()
            .get_reservation(&fixture.exchange.reservation_id)?
            .is_none());
    }

    let mut expired_venue = market_config().venue;
    expired_venue.valid_until = now;
    let expired_venue_coordinator = FindingPurchaseCoordinator::new(
        fixture.authority.finding_purchase_store(),
        fixture.authority.finding_market_store(),
        fixture.authority.admission_operation_store(),
        fixture.authority.tool_outcome_store(),
        shared_role_signer(16, AuthorityRole::Subject),
        &public_key(16),
        shared_role_signer(17, AuthorityRole::Subject),
        &public_key(17),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &authority_pin(37, "authority-status"),
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        &expired_venue,
        VENUE_ID,
        market_role_keys(),
    )?;
    assert!(matches!(
        expired_venue_coordinator.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle { role: "venue", .. })
    ));
    assert!(fixture
        .authority
        .finding_purchase_store()
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());

    let mut expired_bond = market_config().status_feed_service_bond;
    expired_bond.valid_until = now;
    let expired_bond_coordinator = FindingPurchaseCoordinator::new(
        fixture.authority.finding_purchase_store(),
        fixture.authority.finding_market_store(),
        fixture.authority.admission_operation_store(),
        fixture.authority.tool_outcome_store(),
        shared_role_signer(16, AuthorityRole::Subject),
        &public_key(16),
        shared_role_signer(17, AuthorityRole::Subject),
        &public_key(17),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &authority_pin(37, "authority-status"),
        &status_operator,
        &expired_bond,
        market_config().status_max_epoch_age_secs,
        &market_config().listing,
        &market_config().venue,
        VENUE_ID,
        market_role_keys(),
    )?;
    assert!(matches!(
        expired_bond_coordinator.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "status-operator",
            ..
        })
    ));
    assert!(fixture
        .authority
        .finding_purchase_store()
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());

    let live_status_coordinator = coordinator_with_status(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
    )?;
    let receipt = live_status_coordinator.reserve(
        &fixture.exchange.bid,
        &fixture.exchange.ask,
        &fixture.exchange.buyer_signature_hex,
        &fixture.deployment.web.admission,
        &fixture.deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(receipt.body.receipt_id, fixture.exchange.reservation_id);
    Ok(())
}

/// An ask outside its own window never opens a reservation: the seller's
/// collateral would be held for a full TTL against a quote that no longer
/// stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_refuses_an_ask_outside_its_window() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let purchase_store = fixture.authority.finding_purchase_store();
    let issued_at = fixture.exchange.ask.body.issued_at;
    let expires_at = fixture.exchange.ask.body.expires_at;
    for now in [
        issued_at.saturating_sub(1),
        expires_at,
        expires_at.saturating_add(LONG_EPOCH_SECS),
    ] {
        assert!(
            matches!(
                fixture.reserve_with(&fixture.deployment.web.admission, now),
                Err(PurchaseCoordinatorError::AskWindow)
            ),
            "ask must not reserve at {now}"
        );
    }
    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());
    assert_eq!(
        purchase_store
            .list_outstanding_exposure_total(&fixture.deployment.web.allocation_id, issued_at)?,
        0
    );

    // The same ask inside its window reserves.
    fixture.reserve_with(&fixture.deployment.web.admission, issued_at)?;
    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_some());
    Ok(())
}

/// Reserve must bind the ask to a minter the finding issuer authorized:
/// otherwise any holder of the live admission envelope can re-mint the
/// token under its own issuer key, to itself, at its own price, and book
/// exposure against the seller's collateral allocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_refuses_a_self_minted_ask() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let purchase_store = fixture.authority.finding_purchase_store();
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));

    // The interloper holds one key and signs every role it can claim.
    const INTERLOPER_SEED: u8 = 9;
    let interloper = keypair(INTERLOPER_SEED);
    let interloper_capability = role_signer(INTERLOPER_SEED, AuthorityRole::Capability);
    let mut forged_body = fixture.exchange.ask.body.clone();
    let mut token = forged_body.token_offer.clone();
    token.issuer = interloper.public_key().id();
    token.subject = interloper.public_key().id();
    for grant in &mut token.scope.grants {
        grant.max_cost_per_invocation = Some(usd(1));
        grant.max_total_cost = Some(usd(1));
    }
    forged_body.token_offer = CapabilityToken::sign(token.body(), &interloper_capability)?;
    forged_body.quoted_price = usd(1);
    let forged: SignedAskResponse =
        SignedExportEnvelope::sign(forged_body, &interloper_capability)?;
    let forged_bid = SignedBidRequest::sign(
        fixture.exchange.bid.body.clone(),
        &role_signer(INTERLOPER_SEED, AuthorityRole::Subject),
    )?;
    let forged_digest = digest_of(&forged.body)?;
    let forged_signature = crate::trust_control::finding_purchase_coordinator::sign_buyer_ask(
        &interloper,
        &forged.body,
    )?
    .to_text();

    assert!(matches!(
        fixture.coordinator.reserve(
            &forged_bid,
            &forged,
            &forged_signature,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AskMinterUnauthorized)
    ));
    let forged_reservation_id =
        derive_reservation_id(&forged_digest, &interloper.public_key().id().to_hex());
    assert!(purchase_store
        .get_reservation(&forged_reservation_id)?
        .is_none());
    assert_eq!(
        purchase_store
            .list_outstanding_exposure_total(&fixture.deployment.web.allocation_id, now)?,
        0
    );

    // A seller authorization that is not the admission-bound envelope
    // refuses even when internally valid.
    let unrelated = build_authorization(
        &role_signer(3, AuthorityRole::Subject),
        key_id(INTERLOPER_SEED),
        &fixture.deployment.web.finding,
        fixture.deployment.web.admission.body.finding_artifact_ref,
    )?;
    assert!(matches!(
        fixture.coordinator.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &unrelated,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::SellerAuthorizationBinding)
    ));

    // The authorized minter's genuine ask still reserves.
    fixture.reserve_with(&fixture.deployment.web.admission, now)?;
    assert!(purchase_store
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_some());
    Ok(())
}

/// The reserved grant must be the one-shot, DPoP-bound, output-committed,
/// purchase-marked delivery grant: anything looser books seller exposure
/// for a sale the reveal gate would never admit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_refuses_a_malformed_purchase_grant() -> TestResult {
    type MalformedGrantCase = (&'static str, &'static str, fn(&mut ToolGrant));

    let fixture = open_reserve_fixture().await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let buyer = Buyer(BUYER_SEED);
    let operator = role_signer(SELLER_CAPABILITY_SEED, AuthorityRole::Capability);

    let reissue = |mutate: fn(&mut ToolGrant)| -> Result<(SignedAskResponse, String), AnyError> {
        let mut body = fixture.exchange.ask.body.clone();
        let mut token = body.token_offer.clone();
        let grant = token
            .scope
            .grants
            .first_mut()
            .ok_or_else(|| missing("minted grant"))?;
        mutate(grant);
        body.token_offer = CapabilityToken::sign(token.body(), &operator)?;
        let signed: SignedAskResponse = SignedExportEnvelope::sign(body, &operator)?;
        let signature = crate::trust_control::finding_purchase_coordinator::sign_buyer_ask(
            &buyer.keypair(),
            &signed.body,
        )?
        .to_text();
        Ok((signed, signature))
    };

    let cases: [MalformedGrantCase; 8] = [
        ("max_invocations", "max_invocations", |grant| {
            grant.max_invocations = Some(2);
        }),
        ("extra_operation", "operations", |grant| {
            grant.operations.push(Operation::Delegate);
        }),
        ("dpop_required", "dpop_required", |grant| {
            grant.dpop_required = None;
        }),
        ("missing_output_digest", "output_digest", |grant| {
            grant
                .constraints
                .retain(|constraint| !matches!(constraint, Constraint::OutputDigestSha256(_)));
        }),
        ("wrong_output_digest", "output_digest", |grant| {
            for constraint in &mut grant.constraints {
                if let Constraint::OutputDigestSha256(digest) = constraint {
                    *digest = HEX64.to_owned();
                }
            }
        }),
        ("duplicate_output_digest", "output_digest", |grant| {
            grant
                .constraints
                .push(Constraint::OutputDigestSha256(HEX64.to_owned()));
        }),
        ("missing_purchase_marker", "purchase_marker", |grant| {
            grant
                .constraints
                .retain(|constraint| !matches!(constraint, Constraint::RequireFindingPurchase(_)));
        }),
        ("duplicate_purchase_marker", "purchase_marker", |grant| {
            if let Some(marker) = grant.constraints.iter().find_map(|constraint| {
                if let Constraint::RequireFindingPurchase(marker) = constraint {
                    Some(marker.clone())
                } else {
                    None
                }
            }) {
                grant
                    .constraints
                    .push(Constraint::RequireFindingPurchase(marker));
            }
        }),
    ];
    for (label, expected_shape, mutate) in cases {
        let (ask, signature) = reissue(mutate)?;
        assert!(
            matches!(
                fixture.coordinator.reserve(
                    &fixture.exchange.bid,
                    &ask,
                    &signature,
                    &fixture.deployment.web.admission,
                    &fixture.deployment.web.authorization,
                    EXPOSURE_UNITS,
                    RESERVATION_TTL_SECS,
                    now,
                ),
                Err(PurchaseCoordinatorError::AskGrantShape(shape)) if shape == expected_shape
            ),
            "grant mutation {label} must refuse"
        );
    }
    let sign_ask_with_token =
        |token: CapabilityToken| -> Result<(SignedAskResponse, String), AnyError> {
            let mut body = fixture.exchange.ask.body.clone();
            body.token_offer = token;
            let ask: SignedAskResponse = SignedExportEnvelope::sign(body, &operator)?;
            let signature = crate::trust_control::finding_purchase_coordinator::sign_buyer_ask(
                &buyer.keypair(),
                &ask.body,
            )?
            .to_text();
            Ok((ask, signature))
        };
    let mut resource_token = fixture.exchange.ask.body.token_offer.clone();
    resource_token.scope.resource_grants.push(ResourceGrant {
        uri_pattern: "resource://extra".to_owned(),
        operations: vec![Operation::Read],
    });
    let resource_token = CapabilityToken::sign(resource_token.body(), &operator)?;
    let mut prompt_token = fixture.exchange.ask.body.token_offer.clone();
    prompt_token.scope.prompt_grants.push(PromptGrant {
        prompt_name: "extra".to_owned(),
        operations: vec![Operation::Get],
    });
    let prompt_token = CapabilityToken::sign(prompt_token.body(), &operator)?;
    for (label, token) in [("resource", resource_token), ("prompt", prompt_token)] {
        let (ask, signature) = sign_ask_with_token(token)?;
        assert!(
            matches!(
                fixture.coordinator.reserve(
                    &fixture.exchange.bid,
                    &ask,
                    &signature,
                    &fixture.deployment.web.admission,
                    &fixture.deployment.web.authorization,
                    EXPOSURE_UNITS,
                    RESERVATION_TTL_SECS,
                    now,
                ),
                Err(PurchaseCoordinatorError::AskGrantShape("grant_families"))
            ),
            "extra {label} grant must refuse"
        );
    }

    let mut stale_signature_token = fixture.exchange.ask.body.token_offer.clone();
    stale_signature_token.scope.grants[0].max_invocations = Some(2);
    let (stale_signature_ask, stale_signature) = sign_ask_with_token(stale_signature_token)?;
    assert!(matches!(
        fixture.coordinator.reserve(
            &fixture.exchange.bid,
            &stale_signature_ask,
            &stale_signature,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::TokenOffer)
    ));

    let mut window_body = fixture.exchange.ask.body.token_offer.body();
    window_body.issued_at = fixture.exchange.ask.body.issued_at.saturating_add(1);
    let window_token = CapabilityToken::sign(window_body, &operator)?;
    let (window_ask, window_signature) = sign_ask_with_token(window_token)?;
    assert!(matches!(
        fixture.coordinator.reserve(
            &fixture.exchange.bid,
            &window_ask,
            &window_signature,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::TokenOffer)
    ));
    assert!(fixture
        .authority
        .finding_purchase_store()
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());
    Ok(())
}

/// The bid envelope must be signed by the token offer subject. Re-signing
/// the same body under another key fails the deterministic handshake
/// binding before the reservation gate, payment, or dispatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_rejects_a_resigned_bid_envelope() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let resigned = SignedBidRequest::sign(
        lane.purchase.handshake.bid.body.clone(),
        &role_signer(32, AuthorityRole::Subject),
    )?;
    let context_bytes = STANDARD.decode(&lane.purchase.context_b64)?;
    let mut context: FindingPurchaseContext = serde_json::from_slice(&context_bytes)?;
    context.bid_request_envelope_json = canonical_string(&resigned)?;
    context.validate()?;
    let substituted_context = STANDARD.encode(canonical_json_bytes(&context)?);
    let status_proof_b64 = live_status_proof_b64_at(
        &lane.authority,
        &lane.deployment.web.finding_id,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    )?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &lane.authority,
        request_id: "wedge-resigned-bid-1",
        capability: &lane.purchase.capability,
        buyer: &lane.buyer,
        finding_id: &lane.deployment.web.finding_id,
        context_b64: Some(&substituted_context),
        status_proof_b64: Some(&status_proof_b64),
        nonce: "nonce-resigned-bid-1",
    })?;
    let response = lane.evaluate(&request)?;
    assert_denied_with(&response, "purchase context verification failed");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    Ok(())
}

/// Activating a newer admission supersedes the one a purchase was
/// reserved under. A superseded admission carries retired terms, fees,
/// collateral bindings, and authority pins, so it must stop transacting
/// everywhere money could still move: a reveal reserved under it denies
/// before dispatch, an exact committed reservation remains replayable, and
/// a new reserve presenting the retired envelope refuses while the current
/// one still reserves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_superseded_admission_stops_transacting() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let web = &lane.deployment.web;

    // The seller re-collateralizes: a fresh allocation backs a newer
    // admission for the same finding and listing.
    let mut backing_body = web.backing.body.clone();
    backing_body.issued_at = backing_body.issued_at.saturating_add(1);
    backing_body.allocation_id = String::new();
    backing_body.allocation_id = compute_allocation_id(&backing_body)?;
    let second_backing: SignedFindingBondBacking =
        SignedExportEnvelope::sign(backing_body, &role_signer(4, AuthorityRole::Subject))?;
    let (status, body) = send(
        &lane.state,
        authed_post(
            "/v1/findings/collateral",
            collateral_registration_raw(
                &second_backing,
                unix_timestamp_now()
                    .unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
            )?,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let second_report = make_signed_report(
        &ReportInputs {
            governance: &keypair(1),
            kernel: &keypair(21),
            profile: &web.profile,
            finding: &web.finding,
            raw_finding: &web.raw_finding,
            receipts: &web.receipts,
            checkpoint: &web.checkpoint,
            recipe_bytes: &web.recipe_bytes,
            backing: &second_backing,
            terms: &web.terms,
            fee_schedule: &web.schedule,
            collateral: &keypair(4),
            fee_schedule_operator: &web.fee_schedule_operator,
            checkpoint_signer: &keypair(23),
        },
        unix_timestamp_now()
            .unwrap_or_else(|error| panic!("trusted fixture clock: {error}"))
            .saturating_add(1),
    )?;
    let mut admission_body = web.admission.body.clone();
    admission_body.backing_allocation_id = second_backing.body.allocation_id.clone();
    admission_body.backing_ref = second_backing.body_ref()?;
    admission_body.verifier_report_id = second_report.body.report_id.clone();
    admission_body.verifier_report_ref = second_report.body_ref()?;
    admission_body.admission_id = String::new();
    admission_body.admission_id = compute_admission_id(&admission_body)?;
    let second_admission: SignedFindingAdmission =
        SignedExportEnvelope::sign(admission_body, &role_signer(6, AuthorityRole::Subject))?;
    wait_until_unix(second_report.body.evaluation_time).await;
    let activate = serde_json::json!({
        "admission": serde_json::to_value(&second_admission)?,
        "collateralAuthorityStatus": serde_json::to_value(
            signed_collateral_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")))?,
        )?,
        "profileGovernanceAuthorityStatus": serde_json::to_value(
            signed_governance_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")), None)?,
        )?,
        "venueAuthorityStatus": serde_json::to_value(signed_venue_authority_status(
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?)?,
        "listingAuthorityStatus": serde_json::to_value(signed_listing_authority_status(
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?)?,
        "statusOperatorAuthorityStatus": serde_json::to_value(
            signed_status_operator_authority_status(unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")))?,
        )?,
        "sellerAuthorization": serde_json::to_value(&web.authorization)?,
        "sellerAuthorizationStatus": serde_json::to_value(
            signed_seller_authorization_status(&web.authorization, unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")))?,
        )?,
        "terms": serde_json::to_value(&web.terms)?,
        "backing": serde_json::to_value(&second_backing)?,
        "feeSchedule": serde_json::to_value(&web.schedule)?,
        "verifierReport": serde_json::to_value(&second_report)?,
        "verifierAuthorityStatus": serde_json::to_value(signed_verifier_authority_status(
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        )?)?,
        "namespace": serde_json::to_value(&web.namespace)?,
        "listing": serde_json::to_value(&web.listing)?,
        "pricingHint": serde_json::to_value(&web.pricing_hint)?,
    })
    .to_string();
    let (status, body) = send(
        &lane.state,
        authed_post(
            &format!("/v1/findings/{}/activate", web.finding_id),
            activate,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    assert_superseded_reservation_replays(&lane, web)?;

    // The reveal reserved under the first admission denies before
    // dispatch: no invocation and no payment authorization.
    let response = lane.reveal("wedge-superseded-1", "nonce-superseded-1")?;
    assert_denied_with(&response, "superseded");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    let released_at =
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    lane.coordinator
        .release(&lane.purchase.handshake.reservation_id, released_at)?;
    let purchase_store = lane.authority.finding_purchase_store();
    assert_eq!(
        purchase_store
            .get_reservation(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("released superseded reservation"))?
            .state,
        FindingPurchaseReservationState::Released
    );
    assert_eq!(
        purchase_store
            .get_slot(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("closed superseded slot"))?
            .state,
        FindingPurchaseSlotState::ClosedDeny
    );
    assert_eq!(
        purchase_store
            .get_encumbrance(&lane.purchase.handshake.reservation_id)?
            .ok_or_else(|| missing("released superseded encumbrance"))?
            .state,
        FindingPurchaseEncumbranceState::Released
    );

    // A new reservation presenting the retired envelope refuses; the same
    // handshake reserves under the current admission.
    let second_buyer = Buyer(32);
    let exchange = handshake(
        web,
        &lane.witness,
        &second_buyer,
        OTHER_BUYER_PAYOUT,
        "finding-purchase-token-0004",
    )?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    assert!(matches!(
        lane.coordinator.reserve(
            &exchange.bid,
            &exchange.ask,
            &exchange.buyer_signature_hex,
            &web.admission,
            &web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AdmissionNotCurrent)
    ));
    let reservation_receipt = lane.coordinator.reserve(
        &exchange.bid,
        &exchange.ask,
        &exchange.buyer_signature_hex,
        &second_admission,
        &web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let verified = VerifiedReservationReceipt::from_signed(
        &reservation_receipt,
        &key_id(RESERVATION_SEED),
        market_role_keys().as_ref(),
    )?;
    let accepted = accept_finding_purchase(
        &exchange.ask,
        &verified,
        &second_buyer.subject(),
        now,
        &lane.witness,
        &web.finding,
        market_role_keys().as_ref(),
    )?;
    lane.coordinator
        .reserve_slot(&exchange.reservation_id, now)?;
    let stale_carrier = purchase_context_b64(&CarrierInputs {
        web,
        handshake: &exchange,
        accepted: &accepted,
        reservation_receipt: &reservation_receipt,
    })?;
    let status_proof_b64 = live_status_proof_b64_at(&lane.authority, &web.finding_id, now)?;
    let request = reveal_request(&RevealRequestInputs {
        authority: &lane.authority,
        request_id: "wedge-superseded-substitution-1",
        capability: &exchange.ask.body.token_offer,
        buyer: &second_buyer,
        finding_id: &web.finding_id,
        context_b64: Some(&stale_carrier),
        status_proof_b64: Some(&status_proof_b64),
        nonce: "nonce-superseded-substitution-1",
    })?;
    let substituted = lane.evaluate(&request)?;
    assert_denied_with(&substituted, "reservation does not bind this purchase");
    assert_eq!(lane.invocations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.authorizations.load(Ordering::SeqCst), 0);
    assert_eq!(lane.calls.captures.load(Ordering::SeqCst), 0);
    Ok(())
}

/// Terminal selection and realized spend come from the durable kernel
/// verdict and outcome, never from coordinator-call parameters.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_terminal_closure_requires_live_authority_status() -> TestResult {
    let delivered = open_lane(LaneOptions::standard()).await?;
    let delivered_response = delivered.reveal("wedge-revoked-purchase-1", "nonce-revoked-1")?;
    assert_eq!(delivered_response.verdict, Verdict::Allow);
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    delivered
        .authority
        .finding_purchase_store()
        .register_community_fund_destination(
            &delivered.deployment.web.allocation_id,
            COMMUNITY_FUND_DESTINATION,
            now,
        )?;
    let revoked_purchase = coordinator_with_status(
        &delivered.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            "authority-purchase",
        )),
    )?;
    assert!(matches!(
        revoked_purchase.finalize_delivery(
            &delivered.purchase.handshake.reservation_id,
            &delivered_response.receipt,
            &delivered.deployment.web.admission,
            &delivered.purchase.accepted,
            &delivered.deployment.web.backing,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "purchase",
            reason: "authority is revoked at finalization",
        })
    ));
    let pre_terminal_reading = coordinator_with_status(
        &delivered.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::cached(
            now.saturating_sub(delivered_response.receipt.timestamp)
                .saturating_add(1),
        )),
    )?;
    assert!(matches!(
        pre_terminal_reading.finalize_delivery(
            &delivered.purchase.handshake.reservation_id,
            &delivered_response.receipt,
            &delivered.deployment.web.admission,
            &delivered.purchase.accepted,
            &delivered.deployment.web.backing,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "purchase",
            reason: "revocation status is not a fresh post-terminal reading",
        })
    ));
    let mut expired_status_pin = authority_pin(37, "authority-status");
    expired_status_pin.valid_until = now;
    let expired_status = coordinator_with_status_pin(
        &delivered.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &expired_status_pin,
    )?;
    assert!(matches!(
        expired_status.finalize_delivery(
            &delivered.purchase.handshake.reservation_id,
            &delivered_response.receipt,
            &delivered.deployment.web.admission,
            &delivered.purchase.accepted,
            &delivered.deployment.web.backing,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "purchase",
            reason: "authority-status signer window is not live",
        })
    ));

    let denied = open_lane(LaneOptions {
        case: RevealCase::digest_mismatch(),
        ..LaneOptions::standard()
    })
    .await?;
    let denied_response = denied.reveal("wedge-revoked-denial-1", "nonce-revoked-2")?;
    assert_eq!(denied_response.verdict, Verdict::Deny);
    let (checkpoint, inclusion_proof) = denial_checkpoint(&denied_response.receipt)?;
    let revoked_failed_delivery = coordinator_with_status(
        &denied.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            "authority-failed-delivery",
        )),
    )?;
    assert!(matches!(
        revoked_failed_delivery.finalize_denial(
            &denied.purchase.handshake.reservation_id,
            &denied_response.receipt,
            &denied.deployment.web.admission,
            &denied.purchase.accepted,
            &checkpoint,
            &inclusion_proof,
            unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "failed-delivery",
            reason: "authority is revoked at finalization",
        })
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_reservation_rechecks_seller_authorization_status() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    lane.coordinator.release(
        &lane.purchase.handshake.reservation_id,
        unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}")),
    )?;

    let buyer = Buyer(32);
    let exchange = handshake(
        &lane.deployment.web,
        &lane.witness,
        &buyer,
        OTHER_BUYER_PAYOUT,
        "finding-purchase-token-revoked-seller",
    )?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let revoked = coordinator_with_status(
        &lane.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            &lane.deployment.web.authorization.body.authorization_id,
        )),
    )?;
    assert!(matches!(
        revoked.reserve(
            &exchange.bid,
            &exchange.ask,
            &exchange.buyer_signature_hex,
            &lane.deployment.web.admission,
            &lane.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::SellerAuthorizationLifecycle(
            "seller authorization is revoked"
        ))
    ));
    assert!(lane
        .authority
        .finding_purchase_store()
        .get_reservation(&exchange.reservation_id)?
        .is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_reservation_atomically_rejects_retracted_finding() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    lane.coordinator
        .release(&lane.purchase.handshake.reservation_id, now)?;

    let config = market_config();
    let status_store = lane.authority.finding_status_store();
    let intent_id = sha256_hex(b"reservation-gate-retraction-intent");
    let intent_bytes = canonical_json_bytes(&serde_json::json!({
        "finding_id": lane.deployment.web.finding_id,
        "reason": "reservation_gate_regression",
        "schema": "chio.finding.voluntary-retraction.v1",
    }))?;
    status_store.issue_retraction_intent(&chio_store_sqlite::FindingRetractionIntentInput {
        intent_id: &intent_id,
        feed_id: &config.status_feed_operator_ref,
        operator_id: &config.status_feed_operator.authority.authority_id,
        finding_id: &lane.deployment.web.finding_id,
        source: chio_store_sqlite::FindingRetractionIntentSource::Voluntary,
        intent_bytes: &intent_bytes,
        issued_at: now,
        inclusion_deadline: now.saturating_add(config.status_feed_service_bond.inclusion_sla_secs),
        created_at: now,
    })?;
    let publisher =
        crate::trust_control::finding_status_publisher::FindingStatusEpochPublisher::new(
            status_store,
            config.status_feed_operator,
            config.status_feed_service_bond,
            status_operator_signer(),
            config.status_max_epoch_age_secs,
        )?;
    publisher.publish_retraction(&intent_id, &[], now)?;

    let buyer = Buyer(32);
    let exchange = handshake(
        &lane.deployment.web,
        &lane.witness,
        &buyer,
        OTHER_BUYER_PAYOUT,
        "finding-purchase-token-retracted",
    )?;
    let error = lane
        .coordinator
        .reserve(
            &exchange.bid,
            &exchange.ask,
            &exchange.buyer_signature_hex,
            &lane.deployment.web.admission,
            &lane.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            exchange.ask.body.issued_at,
        )
        .err()
        .ok_or("retracted finding opened a reservation")?;
    assert!(
        matches!(
            error,
            PurchaseCoordinatorError::Store(ref message) if message.contains("finding is retracted")
        ),
        "unexpected reservation rejection: {error:?}"
    );
    assert!(lane
        .authority
        .finding_purchase_store()
        .get_reservation(&exchange.reservation_id)?
        .is_none());
    Ok(())
}

/// Invalid admission-bound backing and a terminal-selection mismatch are
/// refused before either immutable payout admission or slot close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "S-3 purchase evidence held (plan s3-purchase-evidence-proposal)"]
async fn wedge_purchase_refuses_to_persist_an_unvalidatable_artifact() -> TestResult {
    let lane = open_lane(LaneOptions::standard()).await?;
    let response = lane.reveal("wedge-invalid-artifact-1", "nonce-invalid-artifact-1")?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);

    let purchase_store = lane.authority.finding_purchase_store();
    let allocation_id = lane.deployment.web.allocation_id.clone();
    let reservation_id = lane.purchase.handshake.reservation_id.clone();
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    purchase_store.register_community_fund_destination(
        &allocation_id,
        COMMUNITY_FUND_DESTINATION,
        now,
    )?;

    let mut tampered_backing = lane.deployment.web.backing.clone();
    tampered_backing.body.maximum_sale_exposure.units = tampered_backing
        .body
        .maximum_sale_exposure
        .units
        .saturating_sub(1);
    let refused = lane.coordinator.finalize_delivery(
        &reservation_id,
        &response.receipt,
        &lane.deployment.web.admission,
        &lane.purchase.accepted,
        &tampered_backing,
        now,
    );
    assert!(matches!(
        refused,
        Err(PurchaseCoordinatorError::SellerBacking(_))
    ));

    let (checkpoint, inclusion_proof) = denial_checkpoint(&response.receipt)?;
    let refused_denial = lane.coordinator.finalize_denial(
        &reservation_id,
        &response.receipt,
        &lane.deployment.web.admission,
        &lane.purchase.accepted,
        &checkpoint,
        &inclusion_proof,
        now,
    );
    assert!(matches!(
        refused_denial,
        Err(PurchaseCoordinatorError::TerminalEvidence(_))
    ));

    // Neither refusal moved the purchase beyond its pre-payment reservation
    // or admitted the buyer payout as an immutable distribution slot.
    assert_eq!(
        purchase_store.list_payout_destinations(&allocation_id)?,
        vec![(0_u8, COMMUNITY_FUND_DESTINATION.to_string())]
    );
    let slot = purchase_store
        .get_slot(&reservation_id)?
        .ok_or_else(|| missing("slot after the refused artifacts"))?;
    assert_eq!(slot.state, FindingPurchaseSlotState::Reserved);
    let reservation = purchase_store
        .get_reservation(&reservation_id)?
        .ok_or_else(|| missing("reservation after the refused artifacts"))?;
    assert_eq!(
        reservation.state,
        FindingPurchaseReservationState::SlotReserved
    );
    let purchase_key = derive_purchase_key(
        &lane.purchase.accepted.body_ref()?,
        &derive_payment_operation_id(&reservation_id),
    );
    assert!(purchase_store.get_purchase_record(&purchase_key)?.is_none());

    // The purchase is still settleable under a valid record.
    let record = lane.coordinator.finalize_delivery(
        &reservation_id,
        &response.receipt,
        &lane.deployment.web.admission,
        &lane.purchase.accepted,
        &lane.deployment.web.backing,
        now,
    )?;
    verify_signed_purchase_record(&record, &key_id(PURCHASE_SEED), market_role_keys().as_ref())?;
    assert!(purchase_store
        .get_purchase_record(&record.body.purchase_key)?
        .is_some());
    assert_eq!(
        purchase_store.list_payout_destinations(&allocation_id)?,
        vec![
            (0_u8, COMMUNITY_FUND_DESTINATION.to_string()),
            (1_u8, BUYER_PAYOUT.to_string()),
        ]
    );
    Ok(())
}

#[path = "finding_wedge_purchase_e2e_tests/status_clocks.rs"]
mod status_clocks;
use status_clocks::*;
