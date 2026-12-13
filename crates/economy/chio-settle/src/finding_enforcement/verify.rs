//! Fail-closed verification of finding enforcement authority.

use std::collections::BTreeSet;

use chio_core::crypto::{KeyId, RoleKeyResolver};
use chio_core::receipt::lineage::SignedBodyRef;
use chio_finding::{
    derive_seller_impair_intent_id, verify_pinned_envelope, verify_signed_authority_status,
    verify_signed_challenge_enforcement, verify_signed_finalized_bond_snapshot,
    FindingChallengeEnforcement, FindingEffectIntentKind, FindingFinalizedBondSnapshot,
    FindingObservedFinality, SignedFindingAuthorityStatus, SignedFindingChallengeEnforcement,
    SignedFindingFinalizedBondSnapshot, FINDING_AUTHORITY_STATUS_SCHEMA_V1,
};
use chio_open_market::evidence::OpenMarketEvidenceKind;
use chio_open_market::fee_schedule::OpenMarketBondClass;
use chio_open_market::penalty::{
    OpenMarketAbuseClass, OpenMarketPenaltyAction, OpenMarketPenaltyState, SignedOpenMarketPenalty,
};

use super::{parse_evm_address, reject, require_authenticated_allocation_hold};
use crate::SettlementError;

/// Finality policy naming deterministic chain finality.
const DETERMINISTIC_FINALITY_POLICY: &str = "finalized";

pub(super) const MAX_FINALITY_DEPTH: u64 = (1 << 53) - 1;

/// Prefix of the probabilistic finality policy, completed by the minimum
/// confirmation depth the observer must have seen.
const CONFIRMATION_FINALITY_PREFIX: &str = "confirmations>=";

/// Externally pinned inputs for the finding settlement choke point.
///
/// Nothing here is read out of either artifact. The signer roles, the seller,
/// and the freshness bound are operator configuration, so a forged artifact
/// cannot widen its own authorization, and a key trusted to sign snapshots
/// cannot sign the instruction that spends against them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingEnforcementPins {
    /// The only key that may sign an enforcement instruction.
    pub finalization_authority: KeyId,
    /// The only key that may sign a finalized bond snapshot.
    pub settlement_observer: KeyId,
    /// Seller whose allocation this liability may impair, taken from the
    /// liability head. The enforcement instruction names the allocation but
    /// not its owner, so the owner is pinned here and checked against the
    /// snapshot rather than inferred.
    pub seller: KeyId,
    /// Operator selected independently for the retained bond offer and vault.
    pub operator_key_id: KeyId,
    /// Chain finality the deployment requires before collateral may be
    /// impaired. This is operator configuration, never a value selected by
    /// the observer signing the snapshot.
    pub finality_requirement: FindingFinalityRequirement,
    /// Oldest bond observation this choke point will spend against, in
    /// seconds. Collateral moves between blocks, so an observation older than
    /// this bound is treated as unknown state rather than as available money.
    pub max_snapshot_age_secs: u64,
}

impl FindingEnforcementPins {
    /// Validate the pinned configuration itself.
    ///
    /// Role disjointness is checked here rather than at each use: one key
    /// holding two roles would let a single compromise both observe the
    /// collateral and authorize spending it.
    pub fn validate(&self) -> Result<(), SettlementError> {
        let roles = [
            (
                &self.finalization_authority,
                &self.settlement_observer,
                "finalization_authority and settlement_observer",
            ),
            (
                &self.finalization_authority,
                &self.seller,
                "finalization_authority and seller",
            ),
            (
                &self.settlement_observer,
                &self.seller,
                "settlement_observer and seller",
            ),
        ];
        for (left, right, label) in roles {
            if left == right {
                return Err(SettlementError::InvalidInput(format!(
                    "{label} must be distinct keys"
                )));
            }
        }
        if self.operator_key_id == KeyId::from_bytes([0; 32]) {
            return Err(SettlementError::InvalidInput(
                "the pinned bond operator must be nonzero".to_owned(),
            ));
        }
        if self.max_snapshot_age_secs == 0 {
            return Err(SettlementError::InvalidInput(
                "max_snapshot_age_secs must be nonzero".to_string(),
            ));
        }
        self.finality_requirement.validate()?;
        Ok(())
    }
}

/// Independently pinned policy required only when an enforcement can create a
/// new dispatch. Reconciliation carries no such authority and therefore does
/// not depend on a later mutable policy reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDispatchPolicy {
    /// Independently retained lifecycle policy that assigned the penalty
    /// signer its role. This must come from durable governance state keyed by
    /// the authenticated penalty statement, never from the enforcement itself.
    pub penalty_authority: FindingPenaltyAuthorityPolicy,
    /// Independently retained lifecycle policy that assigned the
    /// finalization signer its role. The enforcement repeats these fields,
    /// but cannot select the policy that authenticates them.
    pub finalization_authority: FindingPenaltyAuthorityPolicy,
    /// Independently retained lifecycle policy for the settlement observer.
    /// The snapshot signer cannot select the policy that authenticates it.
    pub settlement_observer: FindingPenaltyAuthorityPolicy,
    /// Fresh status reading for the settlement observer's exact retained
    /// policy. Fresh dispatch requires the observer to remain unrevoked.
    pub settlement_observer_status: SignedFindingAuthorityStatus,
    /// Independent authority that signs revocation-source readings for the
    /// historical penalty key named by the enforcement.
    pub authority_status_authority: KeyId,
    /// Oldest authenticated penalty-authority status reading this choke point
    /// accepts, in seconds.
    pub max_authority_status_age_secs: u64,
    /// Durable sanction case that still governs this liability.
    pub expected_sanction_case_id: String,
    /// Durable hold penalty the final appeal penalty must supersede.
    pub expected_held_penalty_id: String,
    /// Operator policy for destinations that may receive impaired collateral.
    /// The coordinator derives this set from durable payout admissions rather
    /// than from the enforcement being verified.
    pub allowed_destinations: BTreeSet<String>,
}

/// Durable governance assignment for the penalty signer used by one
/// dispatch. The enforcement repeats these fields for historical
/// reproducibility, but only exact equality with this retained policy grants
/// the key its penalty role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingPenaltyAuthorityPolicy {
    pub authority_id: String,
    pub key: KeyId,
    pub key_epoch: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub revocation_status_ref: String,
}

/// Independently authenticated observer lifecycle evidence supplied to the
/// public collateral verifier.
#[derive(Debug, Clone, Copy)]
pub struct FindingSettlementObserverEvidence<'a> {
    pub retained_policy: &'a FindingPenaltyAuthorityPolicy,
    pub signed_status: &'a SignedFindingAuthorityStatus,
    pub status_authority: &'a KeyId,
    /// Seller selected by the authenticated allocation, independently of the snapshot.
    pub seller: &'a KeyId,
    /// Expected immutable operator, independent of the signed snapshot.
    pub operator_key_id: &'a KeyId,
    pub max_status_age_secs: u64,
}

impl FindingPenaltyAuthorityPolicy {
    pub(super) fn validate(&self, role: &str) -> Result<(), SettlementError> {
        if self.authority_id.trim().is_empty() {
            return Err(SettlementError::InvalidInput(format!(
                "{role} authority id must be non-empty"
            )));
        }
        if self.key_epoch == 0 {
            return Err(SettlementError::InvalidInput(format!(
                "{role} authority key epoch must be nonzero"
            )));
        }
        if self.valid_until <= self.valid_from {
            return Err(SettlementError::InvalidInput(format!(
                "{role} authority validity window is inverted"
            )));
        }
        if self.revocation_status_ref.trim().is_empty() {
            return Err(SettlementError::InvalidInput(format!(
                "{role} authority revocation status ref must be non-empty"
            )));
        }
        Ok(())
    }
}

impl FindingDispatchPolicy {
    /// Reject unusable status and destination policy before any artifact can
    /// inherit dispatch authority from it.
    pub fn validate(&self, pins: &FindingEnforcementPins) -> Result<(), SettlementError> {
        self.penalty_authority.validate("penalty")?;
        self.finalization_authority.validate("finalization")?;
        self.settlement_observer.validate("settlement observer")?;
        if self.finalization_authority.key != pins.finalization_authority {
            return Err(SettlementError::InvalidInput(
                "retained finalization policy does not match the pinned finalization key"
                    .to_owned(),
            ));
        }
        if self.settlement_observer.key != pins.settlement_observer {
            return Err(SettlementError::InvalidInput(
                "retained settlement observer policy does not match the pinned observer key"
                    .to_owned(),
            ));
        }
        for (left, right, label) in [
            (
                &self.penalty_authority.key,
                &self.finalization_authority.key,
                "penalty and finalization authorities",
            ),
            (
                &self.penalty_authority.key,
                &self.settlement_observer.key,
                "penalty authority and settlement observer",
            ),
            (
                &self.penalty_authority.key,
                &pins.seller,
                "penalty authority and seller",
            ),
        ] {
            if left == right {
                return Err(SettlementError::InvalidInput(format!(
                    "{label} must be distinct keys"
                )));
            }
        }
        if self.authority_status_authority == self.penalty_authority.key
            || self.authority_status_authority == self.finalization_authority.key
        {
            return Err(SettlementError::InvalidInput(
                "authority_status_authority and dispatch authorities must be distinct keys"
                    .to_owned(),
            ));
        }
        for (other, label) in [
            (
                &pins.finalization_authority,
                "authority_status_authority and finalization_authority",
            ),
            (
                &pins.settlement_observer,
                "authority_status_authority and settlement_observer",
            ),
            (&pins.seller, "authority_status_authority and seller"),
        ] {
            if &self.authority_status_authority == other {
                return Err(SettlementError::InvalidInput(format!(
                    "{label} must be distinct keys"
                )));
            }
        }
        if self.max_authority_status_age_secs == 0 {
            return Err(SettlementError::InvalidInput(
                "max_authority_status_age_secs must be nonzero".to_string(),
            ));
        }
        if self.expected_sanction_case_id.trim().is_empty()
            || self.expected_held_penalty_id.trim().is_empty()
        {
            return Err(SettlementError::InvalidInput(
                "dispatch appeal lineage must be non-empty".to_owned(),
            ));
        }
        if self.allowed_destinations.is_empty() {
            return Err(SettlementError::InvalidInput(
                "allowed_destinations must not be empty".to_string(),
            ));
        }
        let mut normalized_destinations = BTreeSet::new();
        for destination in &self.allowed_destinations {
            let parsed = parse_evm_address(destination, "allowed_destinations")?;
            if !normalized_destinations.insert(parsed) {
                return Err(SettlementError::InvalidInput(
                    "allowed_destinations contains the same address more than once".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// An enforcement instruction and bond snapshot that verified together.
///
/// There is no public constructor: the only way to hold one is to have run
/// [`verify_finding_enforcement`], so downstream preparation cannot be handed
/// an unverified pair.
#[derive(Debug, Clone)]
pub struct VerifiedFindingEnforcement {
    enforcement: FindingChallengeEnforcement,
    snapshot: FindingFinalizedBondSnapshot,
    enforcement_body_ref: SignedBodyRef,
    bond_snapshot_body_ref: SignedBodyRef,
    live_allocated_collateral: u64,
    seller_impair_intent_id: String,
    root_intent_id: String,
    expected_operator: KeyId,
    finality_requirement: FindingFinalityRequirement,
}

impl VerifiedFindingEnforcement {
    /// The verified enforcement instruction body.
    #[must_use]
    pub const fn enforcement(&self) -> &FindingChallengeEnforcement {
        &self.enforcement
    }

    /// The verified bond snapshot body.
    #[must_use]
    pub const fn snapshot(&self) -> &FindingFinalizedBondSnapshot {
        &self.snapshot
    }

    /// Verified enforcement statement, independent of its signature bytes.
    #[must_use]
    pub const fn enforcement_body_ref(&self) -> SignedBodyRef {
        self.enforcement_body_ref
    }

    /// Verified snapshot statement bound by the enforcement.
    #[must_use]
    pub const fn bond_snapshot_body_ref(&self) -> SignedBodyRef {
        self.bond_snapshot_body_ref
    }

    /// Collateral remaining after independently checked holds and slashing.
    #[must_use]
    pub const fn live_allocated_collateral(&self) -> u64 {
        self.live_allocated_collateral
    }

    /// Domain-keyed identity of the seller-impairment effect.
    #[must_use]
    pub fn seller_impair_intent_id(&self) -> &str {
        &self.seller_impair_intent_id
    }

    /// Domain-keyed identity of the enforcement-root effect.
    ///
    /// The vault verifies the impairment against a published root, so this
    /// intent has to be confirmed before the call is broadcast. The
    /// instruction names it; whether it was published is durable state the
    /// coordinator holds.
    #[must_use]
    pub fn root_intent_id(&self) -> &str {
        &self.root_intent_id
    }

    /// Deployment-pinned finality requirement authenticated with the pair.
    #[must_use]
    pub const fn finality_requirement(&self) -> FindingFinalityRequirement {
        self.finality_requirement
    }
}

/// A previously dispatched enforcement authenticated for reconciliation.
///
/// This capability deliberately cannot be passed to
/// [`plan_finding_impairment`](super::plan_finding_impairment). Recovery may
/// use an aged snapshot to reconstruct and re-observe the exact frozen call,
/// but it cannot turn that historical observation into fresh dispatch
/// authority.
#[derive(Debug, Clone)]
pub struct ReconciledFindingEnforcement {
    verified: VerifiedFindingEnforcement,
}

impl ReconciledFindingEnforcement {
    /// The authenticated enforcement instruction body.
    #[must_use]
    pub const fn enforcement(&self) -> &FindingChallengeEnforcement {
        self.verified.enforcement()
    }

    /// Domain-keyed identity of the seller-impairment effect.
    #[must_use]
    pub fn seller_impair_intent_id(&self) -> &str {
        self.verified.seller_impair_intent_id()
    }

    /// Domain-keyed identity of the enforcement-root effect.
    #[must_use]
    pub fn root_intent_id(&self) -> &str {
        self.verified.root_intent_id()
    }

    pub(super) const fn verified(&self) -> &VerifiedFindingEnforcement {
        &self.verified
    }
}

/// Verify one enforcement instruction against its penalty, historical
/// lifecycle witness, destination policy, and bound bond snapshot.
///
/// `trusted_now_secs` is supplied by the caller because this crate owns no
/// clock. It must come from the coordinator's trusted time source, not from
/// any artifact: a snapshot or status witness that dated itself would
/// otherwise certify its own freshness.
#[allow(clippy::too_many_arguments)]
pub fn verify_finding_enforcement(
    signed_enforcement: &SignedFindingChallengeEnforcement,
    signed_penalty: &SignedOpenMarketPenalty,
    penalty_authority_status: &SignedFindingAuthorityStatus,
    finalization_authority_status: &SignedFindingAuthorityStatus,
    signed_snapshot: &SignedFindingFinalizedBondSnapshot,
    pins: &FindingEnforcementPins,
    dispatch_policy: &FindingDispatchPolicy,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedFindingEnforcement, SettlementError> {
    verify_finding_enforcement_inner(
        signed_enforcement,
        signed_snapshot,
        pins,
        trusted_now_secs,
        Some(DispatchEvidence {
            signed_penalty,
            penalty_authority_status,
            finalization_authority_status,
            policy: dispatch_policy,
        }),
        keys,
    )
}

/// Validate the observer's evidence before using collateral to size a penalty.
///
/// The allocation's seller and the observer must be pinned independently.
/// A signed snapshot alone never proves the allocation hold, including zero.
/// Until settlement can authenticate that hold, this returns a typed refusal.
pub fn verify_finding_collateral_snapshot(
    signed_snapshot: &SignedFindingFinalizedBondSnapshot,
    settlement_observer: &KeyId,
    observer_evidence: FindingSettlementObserverEvidence<'_>,
    finality_requirement: FindingFinalityRequirement,
    max_snapshot_age_secs: u64,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<u64, SettlementError> {
    finality_requirement.validate()?;
    if max_snapshot_age_secs == 0 {
        return Err(SettlementError::InvalidInput(
            "max_snapshot_age_secs must be nonzero".to_owned(),
        ));
    }
    observer_evidence.validate_pins(signed_snapshot, settlement_observer)?;
    verify_signed_finalized_bond_snapshot(signed_snapshot, settlement_observer, keys)
        .map_err(|error| reject(format!("finalized bond snapshot rejected: {error}")))?;
    ensure_snapshot_is_fresh(
        &signed_snapshot.body,
        max_snapshot_age_secs,
        trusted_now_secs,
    )?;
    verify_settlement_observer_lifecycle(
        &signed_snapshot.body,
        observer_evidence,
        trusted_now_secs,
        keys,
    )?;
    ensure_observed_finality_satisfies_policy(&signed_snapshot.body, finality_requirement)?;
    let available = signed_snapshot
        .body
        .live_allocated_collateral()
        .map_err(|error| {
            reject(format!(
                "bond snapshot collateral is not computable: {error}"
            ))
        })?;
    let snapshot_ref = signed_snapshot
        .body_ref()
        .map_err(|error| reject(format!("bond snapshot reference failed: {error}")))?;
    require_authenticated_allocation_hold(snapshot_ref)?;
    Ok(available)
}

/// Verify a previously dispatched enforcement for post-dispatch recovery.
///
/// Once the exact seller impairment is durably confirmed, an aged
/// pre-dispatch snapshot cannot authorize another dispatch. Recovery still
/// authenticates and binds that snapshot, rejects a future observation, and
/// requires the original authority pins and historical role resolver.
/// The caller must supply both from the retained disposition. A historical
/// match cannot clear quarantine while the allocation hold is unavailable.
pub fn verify_finding_enforcement_for_reconciliation(
    signed_enforcement: &SignedFindingChallengeEnforcement,
    signed_snapshot: &SignedFindingFinalizedBondSnapshot,
    pins: &FindingEnforcementPins,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<ReconciledFindingEnforcement, SettlementError> {
    verify_finding_enforcement_inner(
        signed_enforcement,
        signed_snapshot,
        pins,
        trusted_now_secs,
        None,
        keys,
    )
    .map(|verified| ReconciledFindingEnforcement { verified })
}

/// The dispatch-only witnesses are inseparable from the retained policy.
/// Recovery cannot supply a partial set or opt into fresh dispatch.
#[derive(Clone, Copy)]
struct DispatchEvidence<'a> {
    signed_penalty: &'a SignedOpenMarketPenalty,
    penalty_authority_status: &'a SignedFindingAuthorityStatus,
    finalization_authority_status: &'a SignedFindingAuthorityStatus,
    policy: &'a FindingDispatchPolicy,
}

impl DispatchEvidence<'_> {
    fn observer<'a>(
        &'a self,
        pins: &'a FindingEnforcementPins,
    ) -> FindingSettlementObserverEvidence<'a> {
        FindingSettlementObserverEvidence {
            retained_policy: &self.policy.settlement_observer,
            signed_status: &self.policy.settlement_observer_status,
            status_authority: &self.policy.authority_status_authority,
            seller: &pins.seller,
            operator_key_id: &pins.operator_key_id,
            max_status_age_secs: self.policy.max_authority_status_age_secs,
        }
    }

    fn validate_pins(
        &self,
        pins: &FindingEnforcementPins,
        enforcement: &FindingChallengeEnforcement,
        snapshot: &SignedFindingFinalizedBondSnapshot,
    ) -> Result<(), SettlementError> {
        self.policy.validate(pins)?;
        let penalty_pin = self.policy.penalty_authority.key;
        if self.signed_penalty.signer != penalty_pin || enforcement.penalty_key != penalty_pin {
            return Err(reject(
                "market penalty does not match the retained penalty authority",
            ));
        }
        if self.penalty_authority_status.signer != self.policy.authority_status_authority
            || self.finalization_authority_status.signer != self.policy.authority_status_authority
            || self.penalty_authority_status.body.key != penalty_pin
            || self.finalization_authority_status.body.key != pins.finalization_authority
        {
            return Err(reject(
                "dispatch status does not match its independent authority pins",
            ));
        }
        self.observer(pins)
            .validate_pins(snapshot, &pins.settlement_observer)
    }
}

fn verify_finding_enforcement_inner(
    signed_enforcement: &SignedFindingChallengeEnforcement,
    signed_snapshot: &SignedFindingFinalizedBondSnapshot,
    pins: &FindingEnforcementPins,
    trusted_now_secs: u64,
    dispatch: Option<DispatchEvidence<'_>>,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedFindingEnforcement, SettlementError> {
    pins.validate()?;
    let enforcement = &signed_enforcement.body;
    let snapshot = &signed_snapshot.body;
    // A substituted participant anywhere in the bundle must fail before the
    // first key lookup, including a penalty presented under a different key.
    if signed_enforcement.signer != pins.finalization_authority
        || enforcement.finalization_key != pins.finalization_authority
    {
        return Err(reject(
            "enforcement does not match the pinned finalization authority",
        ));
    }
    if signed_snapshot.signer != pins.settlement_observer {
        return Err(reject(
            "bond snapshot does not match the pinned settlement observer",
        ));
    }
    if snapshot.seller != pins.seller {
        return Err(reject(
            "bond snapshot seller does not match the pinned seller",
        ));
    }
    require_pinned_operator(snapshot, &pins.operator_key_id)?;
    if let Some(evidence) = dispatch {
        evidence.validate_pins(pins, enforcement, signed_snapshot)?;
    }

    verify_signed_challenge_enforcement(signed_enforcement, &pins.finalization_authority, keys)
        .map_err(|error| reject(format!("challenge enforcement rejected: {error}")))?;
    verify_signed_finalized_bond_snapshot(signed_snapshot, &pins.settlement_observer, keys)
        .map_err(|error| reject(format!("finalized bond snapshot rejected: {error}")))?;
    ensure_snapshot_is_not_from_future(snapshot, trusted_now_secs)?;

    if let Some(evidence) = dispatch {
        verify_settlement_observer_lifecycle(
            snapshot,
            evidence.observer(pins),
            trusted_now_secs,
            keys,
        )?;
        verify_finalization_dispatch_authority(
            enforcement,
            evidence.finalization_authority_status,
            evidence.policy,
            trusted_now_secs,
            keys,
        )?;
        verify_penalty_dispatch_authority(
            enforcement,
            evidence.signed_penalty,
            evidence.penalty_authority_status,
            evidence.policy,
            trusted_now_secs,
            keys,
        )?;
        ensure_destinations_allowed(enforcement, &evidence.policy.allowed_destinations)?;
    }

    let bond_snapshot_body_ref = signed_snapshot
        .body_ref()
        .map_err(|error| reject(format!("bond snapshot reference failed: {error}")))?;
    if bond_snapshot_body_ref != enforcement.bond_snapshot_ref {
        return Err(reject(
            "enforcement bond_snapshot_ref does not bind the presented snapshot",
        ));
    }
    let enforcement_body_ref = signed_enforcement
        .body_ref()
        .map_err(|error| reject(format!("enforcement reference failed: {error}")))?;

    if snapshot.vault() != enforcement.vault {
        return Err(reject(
            "bond snapshot vault does not match the enforcement vault",
        ));
    }
    if snapshot.allocation_id != enforcement.seller_allocation_id {
        return Err(reject(
            "bond snapshot allocation_id does not match the enforcement seller_allocation_id",
        ));
    }

    ensure_observed_finality_satisfies_policy(snapshot, pins.finality_requirement)?;

    if enforcement.amount.currency != snapshot.currency {
        return Err(reject(
            "enforcement amount currency does not match the bond snapshot currency",
        ));
    }
    let live_allocated_collateral = snapshot.live_allocated_collateral().map_err(|error| {
        reject(format!(
            "bond snapshot collateral is not computable: {error}"
        ))
    })?;
    if enforcement.amount.units > live_allocated_collateral {
        return Err(reject(
            "enforcement amount exceeds the live allocated collateral",
        ));
    }
    ensure_destinations_sum_exactly(enforcement)?;
    if dispatch.is_some() {
        ensure_snapshot_is_fresh(snapshot, pins.max_snapshot_age_secs, trusted_now_secs)?;
    }

    let seller_impair_intent_id =
        bound_intent_id(enforcement, FindingEffectIntentKind::SellerImpair)
            .ok_or_else(|| reject("enforcement carries no seller-impairment effect intent"))?;
    let expected_seller_impair_intent_id = derive_seller_impair_intent_id(
        &enforcement.vault.chain_id,
        &enforcement.vault.vault_contract,
        &enforcement.liability_key,
        &enforcement.deterministic_allocation_digest,
    );
    if seller_impair_intent_id != expected_seller_impair_intent_id {
        return Err(reject(
            "seller-impairment intent id does not match the independently derived effect key",
        ));
    }
    let root_intent_id = bound_intent_id(enforcement, FindingEffectIntentKind::RootIntent)
        .ok_or_else(|| reject("enforcement carries no enforcement-root effect intent"))?;

    // A historical match is also insufficient to confirm settlement. No
    // verified capability may escape without the independently observed hold.
    require_authenticated_allocation_hold(bond_snapshot_body_ref)?;
    Ok(VerifiedFindingEnforcement {
        enforcement: enforcement.clone(),
        snapshot: snapshot.clone(),
        enforcement_body_ref,
        bond_snapshot_body_ref,
        live_allocated_collateral,
        seller_impair_intent_id,
        root_intent_id,
        expected_operator: pins.operator_key_id,
        finality_requirement: pins.finality_requirement,
    })
}

fn require_pinned_operator(
    snapshot: &FindingFinalizedBondSnapshot,
    expected_operator: &KeyId,
) -> Result<(), SettlementError> {
    if *expected_operator == KeyId::from_bytes([0; 32])
        || snapshot.operator_key_id != *expected_operator
    {
        return Err(reject(
            "bond snapshot operator_key_id differs from the pinned operator",
        ));
    }
    Ok(())
}

impl FindingSettlementObserverEvidence<'_> {
    fn validate_pins(
        &self,
        snapshot: &SignedFindingFinalizedBondSnapshot,
        observer: &KeyId,
    ) -> Result<(), SettlementError> {
        self.retained_policy.validate("settlement observer")?;
        if self.status_authority == observer
            || self.seller == observer
            || self.status_authority == self.seller
        {
            return Err(SettlementError::InvalidInput(
                "settlement observer, seller and status signer must be distinct keys".to_owned(),
            ));
        }
        if self.max_status_age_secs == 0 {
            return Err(SettlementError::InvalidInput(
                "max_authority_status_age_secs must be nonzero".to_owned(),
            ));
        }
        if self.retained_policy.key != *observer || snapshot.signer != *observer {
            return Err(reject(
                "settlement observer does not match retained governance policy",
            ));
        }
        if snapshot.body.seller != *self.seller {
            return Err(reject(
                "bond snapshot seller does not match the pinned seller",
            ));
        }
        require_pinned_operator(&snapshot.body, self.operator_key_id)?;
        if self.signed_status.signer != *self.status_authority
            || self.signed_status.body.key != *observer
        {
            return Err(reject(
                "settlement observer status does not match its authority pins",
            ));
        }
        Ok(())
    }
}

/// Authenticate the observer policy and current lifecycle reading behind a
/// snapshot before it can grant fresh dispatch authority.
fn verify_settlement_observer_lifecycle(
    snapshot: &FindingFinalizedBondSnapshot,
    evidence: FindingSettlementObserverEvidence<'_>,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<(), SettlementError> {
    let retained = evidence.retained_policy;
    let signed_status = evidence.signed_status;
    if trusted_now_secs < retained.valid_from || trusted_now_secs >= retained.valid_until {
        return Err(reject(
            "settlement observer is outside its retained validity window",
        ));
    }
    if snapshot.observed_at < retained.valid_from || snapshot.observed_at >= retained.valid_until {
        return Err(reject(
            "bond snapshot was signed outside the retained settlement observer window",
        ));
    }
    verify_signed_authority_status(signed_status, evidence.status_authority, keys)
        .map_err(|error| reject(format!("settlement observer status rejected: {error}")))?;
    let status = &signed_status.body;
    if status.schema != FINDING_AUTHORITY_STATUS_SCHEMA_V1
        || status.status_ref != retained.revocation_status_ref
        || status.authority_id != retained.authority_id
        || status.key != retained.key
        || status.key_epoch != retained.key_epoch
    {
        return Err(reject(
            "settlement observer status does not bind the retained governance policy",
        ));
    }
    if status.observed_at < snapshot.observed_at || status.observed_at > trusted_now_secs {
        return Err(reject(
            "settlement observer status is not a post-snapshot trusted-time reading",
        ));
    }
    if trusted_now_secs.saturating_sub(status.observed_at) > evidence.max_status_age_secs {
        return Err(reject(
            "settlement observer status is older than the configured maximum age",
        ));
    }
    if status.revoked_from.is_some() {
        return Err(reject(
            "settlement observer is revoked and cannot authorize fresh dispatch",
        ));
    }
    Ok(())
}

/// Authenticate the exact penalty and historical authority lifecycle that
/// make an enforcement dispatchable.
fn verify_penalty_dispatch_authority(
    enforcement: &FindingChallengeEnforcement,
    signed_penalty: &SignedOpenMarketPenalty,
    penalty_authority_status: &SignedFindingAuthorityStatus,
    dispatch_policy: &FindingDispatchPolicy,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<(), SettlementError> {
    let retained = &dispatch_policy.penalty_authority;
    if enforcement.penalty_authority_id != retained.authority_id
        || enforcement.penalty_key != retained.key
        || enforcement.penalty_key_epoch != retained.key_epoch
        || enforcement.penalty_valid_from != retained.valid_from
        || enforcement.penalty_valid_until != retained.valid_until
        || enforcement.penalty_revocation_status_ref != retained.revocation_status_ref
    {
        return Err(reject(
            "enforcement penalty authority does not match retained governance policy",
        ));
    }
    signed_penalty
        .body
        .validate()
        .map_err(|error| reject(format!("market penalty rejected: {error}")))?;
    verify_pinned_envelope(signed_penalty, &retained.key, "market penalty", keys)
        .map_err(|error| reject(format!("market penalty rejected: {error}")))?;
    let penalty_ref = signed_penalty
        .body_ref()
        .map_err(|error| reject(format!("market penalty reference failed: {error}")))?;
    if penalty_ref != enforcement.penalty_ref {
        return Err(reject(
            "enforcement penalty_ref does not bind the presented penalty",
        ));
    }
    let penalty = &signed_penalty.body;
    if penalty.listing_id != enforcement.listing_id
        || penalty.bond_class != OpenMarketBondClass::Listing
        || penalty.abuse_class != OpenMarketAbuseClass::FraudulentListing
        || penalty.action != OpenMarketPenaltyAction::SlashBond
        || penalty.state != OpenMarketPenaltyState::Enforced
        || penalty.penalty_amount != enforcement.amount
    {
        return Err(reject(
            "presented penalty does not authorize this enforcement",
        ));
    }
    if penalty.case_id != dispatch_policy.expected_sanction_case_id
        || penalty.supersedes_penalty_id.as_deref()
            != Some(dispatch_policy.expected_held_penalty_id.as_str())
    {
        return Err(reject(
            "presented penalty does not match the retained appeal lineage",
        ));
    }
    let [evidence] = penalty.evidence_refs.as_slice() else {
        return Err(reject(
            "finding penalty must carry exactly one challenge-outcome reference",
        ));
    };
    // This external evidence field carries the canonical signed statement
    // reference for the adjudicated outcome. No physical envelope digest
    // or alternate spelling is accepted.
    let outcome_ref = evidence
        .sha256
        .as_deref()
        .and_then(|text| SignedBodyRef::from_hex(text).ok());
    if evidence.kind != OpenMarketEvidenceKind::External
        || evidence.reference_id != enforcement.outcome_id
        || outcome_ref != Some(enforcement.outcome_ref)
    {
        return Err(reject(
            "finding penalty does not bind the adjudicated challenge outcome",
        ));
    }
    if penalty.updated_at < enforcement.penalty_valid_from
        || penalty.updated_at >= enforcement.penalty_valid_until
    {
        return Err(reject(
            "market penalty was signed outside its historical authority window",
        ));
    }
    if penalty
        .expires_at
        .is_some_and(|expires_at| expires_at <= trusted_now_secs)
    {
        return Err(reject("market penalty expired before dispatch"));
    }

    verify_signed_authority_status(
        penalty_authority_status,
        &dispatch_policy.authority_status_authority,
        keys,
    )
    .map_err(|error| reject(format!("penalty authority status rejected: {error}")))?;
    let status = &penalty_authority_status.body;
    if status.schema != FINDING_AUTHORITY_STATUS_SCHEMA_V1
        || status.status_ref != enforcement.penalty_revocation_status_ref
        || status.authority_id != enforcement.penalty_authority_id
        || status.key != enforcement.penalty_key
        || status.key_epoch != enforcement.penalty_key_epoch
    {
        return Err(reject(
            "penalty authority status does not bind the historical policy",
        ));
    }
    if status.observed_at < penalty.updated_at || status.observed_at > trusted_now_secs {
        return Err(reject(
            "penalty authority status is not a post-action trusted-time reading",
        ));
    }
    if trusted_now_secs.saturating_sub(status.observed_at)
        > dispatch_policy.max_authority_status_age_secs
    {
        return Err(reject(
            "penalty authority status is older than the configured maximum age",
        ));
    }
    if status
        .revoked_from
        .is_some_and(|revoked_from| revoked_from <= penalty.updated_at)
    {
        return Err(reject(
            "penalty authority was revoked when the penalty was signed",
        ));
    }
    Ok(())
}

/// Authenticate the finalization signer under lifecycle policy retained
/// independently from the enforcement it signed.
fn verify_finalization_dispatch_authority(
    enforcement: &FindingChallengeEnforcement,
    finalization_authority_status: &SignedFindingAuthorityStatus,
    dispatch_policy: &FindingDispatchPolicy,
    trusted_now_secs: u64,
    keys: &dyn RoleKeyResolver,
) -> Result<(), SettlementError> {
    let retained = &dispatch_policy.finalization_authority;
    if enforcement.finalization_authority_id != retained.authority_id
        || enforcement.finalization_key != retained.key
        || enforcement.finalization_key_epoch != retained.key_epoch
        || enforcement.finalization_valid_from != retained.valid_from
        || enforcement.finalization_valid_until != retained.valid_until
        || enforcement.finalization_revocation_status_ref != retained.revocation_status_ref
    {
        return Err(reject(
            "enforcement finalization authority does not match retained governance policy",
        ));
    }
    if enforcement.finalized_at < retained.valid_from
        || enforcement.finalized_at >= retained.valid_until
    {
        return Err(reject(
            "enforcement was signed outside its historical finalization authority window",
        ));
    }
    verify_signed_authority_status(
        finalization_authority_status,
        &dispatch_policy.authority_status_authority,
        keys,
    )
    .map_err(|error| reject(format!("finalization authority status rejected: {error}")))?;
    let status = &finalization_authority_status.body;
    if status.schema != FINDING_AUTHORITY_STATUS_SCHEMA_V1
        || status.status_ref != retained.revocation_status_ref
        || status.authority_id != retained.authority_id
        || status.key != retained.key
        || status.key_epoch != retained.key_epoch
    {
        return Err(reject(
            "finalization authority status does not bind the retained historical policy",
        ));
    }
    if status.observed_at < enforcement.finalized_at || status.observed_at > trusted_now_secs {
        return Err(reject(
            "finalization authority status is not a post-action trusted-time reading",
        ));
    }
    if trusted_now_secs.saturating_sub(status.observed_at)
        > dispatch_policy.max_authority_status_age_secs
    {
        return Err(reject(
            "finalization authority status is older than the configured maximum age",
        ));
    }
    if status
        .revoked_from
        .is_some_and(|revoked_from| revoked_from <= enforcement.finalized_at)
    {
        return Err(reject(
            "finalization authority was revoked when the enforcement was signed",
        ));
    }
    Ok(())
}

/// Apply the independently derived operator policy to every destination that
/// the verified enforcement would send to the vault.
fn ensure_destinations_allowed(
    enforcement: &FindingChallengeEnforcement,
    allowed_destinations: &BTreeSet<String>,
) -> Result<(), SettlementError> {
    let allowed = allowed_destinations
        .iter()
        .map(|destination| parse_evm_address(destination, "allowed_destinations"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    for destination in &enforcement.destinations {
        let parsed = parse_evm_address(
            &destination.destination,
            "finding impairment enforcement destination",
        )?;
        if !allowed.contains(&parsed) {
            return Err(reject(
                "finding impairment enforcement destination is not operator-allowlisted",
            ));
        }
    }
    Ok(())
}

/// The single intent id an enforcement binds for one effect kind.
///
/// A duplicate binding is not a preference to resolve: two ids for one
/// effect mean the instruction does not say which intent fences it, so the
/// pair is refused rather than read as naming the first.
fn bound_intent_id(
    enforcement: &FindingChallengeEnforcement,
    kind: FindingEffectIntentKind,
) -> Option<String> {
    let mut bound = enforcement
        .effect_intents
        .iter()
        .filter(|intent| intent.kind == kind);
    let first = bound.next()?;
    if bound.next().is_some() {
        return None;
    }
    Some(first.intent_id.clone())
}

/// Externally pinned chain finality this choke point spends against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FindingFinalityRequirement {
    /// The chain proves deterministic finality for the observed block.
    Deterministic,
    /// The chain is probabilistic and the observer must have seen at least
    /// this confirmation depth.
    Confirmations { min_depth: u64 },
}

impl FindingFinalityRequirement {
    /// Reject a deployment policy that cannot establish finality.
    pub fn validate(self) -> Result<(), SettlementError> {
        if matches!(self, Self::Confirmations { min_depth } if !(1..=MAX_FINALITY_DEPTH).contains(&min_depth))
        {
            return Err(SettlementError::InvalidInput(
                "finding finality confirmation depth must be a positive JSON safe integer"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Require the observer's declaration and observation to satisfy the policy
/// pinned by the deployment.
///
/// A deterministic claim under a confirmation-count policy is rejected rather
/// than accepted as "stronger": that policy exists precisely because the
/// chain cannot prove finality, so the claim would be an assertion the
/// deployment already said it cannot make.
fn ensure_observed_finality_satisfies_policy(
    snapshot: &FindingFinalizedBondSnapshot,
    requirement: FindingFinalityRequirement,
) -> Result<(), SettlementError> {
    let declared = parse_finality_policy(&snapshot.finality_policy)?;
    if declared != requirement {
        return Err(reject(
            "bond snapshot finality policy does not match the pinned finality requirement",
        ));
    }
    if observed_finality_satisfies(requirement, snapshot.observed_finality) {
        Ok(())
    } else {
        Err(reject(
            "observed finality does not satisfy the snapshot finality policy",
        ))
    }
}

const fn observed_finality_satisfies(
    requirement: FindingFinalityRequirement,
    observed: FindingObservedFinality,
) -> bool {
    match (requirement, observed) {
        (FindingFinalityRequirement::Deterministic, FindingObservedFinality::Finalized) => true,
        (
            FindingFinalityRequirement::Confirmations { min_depth },
            FindingObservedFinality::Confirmations { depth },
        ) => min_depth > 0 && depth >= min_depth && depth <= MAX_FINALITY_DEPTH,
        _ => false,
    }
}

fn parse_finality_policy(policy: &str) -> Result<FindingFinalityRequirement, SettlementError> {
    if policy == DETERMINISTIC_FINALITY_POLICY {
        return Ok(FindingFinalityRequirement::Deterministic);
    }
    let Some(depth) = policy.strip_prefix(CONFIRMATION_FINALITY_PREFIX) else {
        return Err(reject("unrecognized bond snapshot finality policy"));
    };
    if depth.is_empty()
        || depth.starts_with('0')
        || !depth.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(reject(
            "bond snapshot finality policy carries a non-canonical confirmation depth",
        ));
    }
    let min_depth = depth
        .parse::<u64>()
        .map_err(|_| reject("bond snapshot finality policy confirmation depth is out of range"))?;
    if min_depth > MAX_FINALITY_DEPTH {
        return Err(reject(
            "bond snapshot finality policy confirmation depth exceeds the JSON safe integer range",
        ));
    }
    Ok(FindingFinalityRequirement::Confirmations { min_depth })
}

/// Re-derive the destination sum at the choke point.
///
/// The artifact validator already enforces this, and it runs first. Money
/// leaves the vault on the strength of this list, so the total is recomputed
/// here rather than inherited from an upstream validator: a short sum strands
/// slashed collateral and a long one overdraws the vault.
fn ensure_destinations_sum_exactly(
    enforcement: &FindingChallengeEnforcement,
) -> Result<(), SettlementError> {
    let mut total = 0_u64;
    for destination in &enforcement.destinations {
        if destination.amount.currency != enforcement.amount.currency {
            return Err(reject("enforcement destination currency is inconsistent"));
        }
        total = total
            .checked_add(destination.amount.units)
            .ok_or_else(|| reject("enforcement destination amounts overflowed"))?;
    }
    if total != enforcement.amount.units {
        return Err(reject(
            "enforcement destinations do not sum exactly to the enforcement amount",
        ));
    }
    Ok(())
}

fn ensure_snapshot_is_fresh(
    snapshot: &FindingFinalizedBondSnapshot,
    max_snapshot_age_secs: u64,
    trusted_now_secs: u64,
) -> Result<(), SettlementError> {
    let age_secs = trusted_now_secs
        .checked_sub(snapshot.observed_at)
        .ok_or_else(|| reject("bond snapshot was observed after the trusted current time"))?;
    if age_secs > max_snapshot_age_secs {
        return Err(reject(
            "bond snapshot is older than the configured maximum observation age",
        ));
    }
    Ok(())
}

fn ensure_snapshot_is_not_from_future(
    snapshot: &FindingFinalizedBondSnapshot,
    trusted_now_secs: u64,
) -> Result<(), SettlementError> {
    if trusted_now_secs.checked_sub(snapshot.observed_at).is_none() {
        return Err(reject(
            "bond snapshot was observed after the trusted current time",
        ));
    }
    Ok(())
}

/// Independent read of the canonical block and its immutable bond terms.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingBondObservationRecheck {
    /// Null denotes a missing block. Omitting the field is malformed.
    pub block_hash: Option<String>,
    pub observed_finality: FindingObservedFinality,
    /// Observed on the finalized chain by the configured source.
    pub operator_key_id: KeyId,
}

impl<'de> serde::Deserialize<'de> for FindingBondObservationRecheck {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use chio_core::canonical::JsonObject;
        use serde::Deserialize;

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            #[serde(deserialize_with = "Option::<String>::deserialize")]
            block_hash: Option<String>,
            observed_finality: FindingObservedFinality,
            operator_key_id: KeyId,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        Ok(Self {
            block_hash: wire.block_hash,
            observed_finality: wire.observed_finality,
            operator_key_id: wire.operator_key_id,
        })
    }
}

/// Typed result of re-reading the chain and identity state behind a verified
/// snapshot.
///
/// Every non-qualified verdict returns the liability to reconciliation. None
/// of them is evidence that an impairment happened or that one is still
/// authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingBondObservationVerdict {
    /// The observed block and the operator qualification are unchanged.
    Qualified,
    /// The observation cannot prove an independent matching allocation hold.
    AllocationHoldUnavailable,
    /// The block the snapshot observed is no longer the canonical block at
    /// that height, so the collateral state it reported is unknown.
    Reorged {
        /// Block hash the snapshot observed.
        expected_block_hash: String,
        /// Block hash the chain now carries, or `None` when the height is
        /// gone entirely.
        observed_block_hash: Option<String>,
    },
    /// The block remains canonical but no longer meets the deployment's
    /// pinned finality requirement.
    FinalityRegressed {
        required: FindingFinalityRequirement,
        observed: FindingObservedFinality,
    },
    /// The finalized bond or the signed snapshot names another operator.
    OperatorTermsMismatch,
    /// The independent operator policy no longer authorizes this operator.
    OperatorNotActive,
}

impl FindingBondObservationVerdict {
    /// Return whether the observation still qualifies for anchoring or
    /// impairment.
    #[must_use]
    pub const fn is_qualified(&self) -> bool {
        matches!(self, Self::Qualified)
    }

    /// A stable one-line reason a caller can report a refusal with.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Qualified => "observation still qualifies",
            Self::AllocationHoldUnavailable => "authenticated allocation hold is unavailable",
            Self::Reorged { .. } => "the block the bond snapshot observed is no longer canonical",
            Self::FinalityRegressed { .. } => {
                "the bond snapshot block no longer meets the pinned finality requirement"
            }
            Self::OperatorTermsMismatch => {
                "the immutable bond operator differs from the pinned operator"
            }
            Self::OperatorNotActive => "the pinned bond operator is no longer authorized",
        }
    }
}

/// Live re-read of the chain and identity state one verified snapshot rests
/// on.
///
/// The trait is dyn-compatible so a coordinator can hold an
/// `Arc<dyn FindingBondObservationSource>`. It exists because the recheck has
/// to run twice against genuinely different reads: once before the impairment
/// is planned, and once after its receipt has finalized. Handing the same
/// captured observation to both would make the second check vacuous, which is
/// exactly the window a reorg lands in.
///
/// Implementations read the chain and the identity registry. This crate opens
/// no sockets and ships no adapter.
pub trait FindingBondObservationSource: Send + Sync {
    /// Read the state currently behind the verified snapshot.
    ///
    /// An implementation that cannot complete the read returns an error
    /// rather than a stale or partial observation: unknown chain state must
    /// deny, never qualify.
    fn observe(
        &self,
        verified: &VerifiedFindingEnforcement,
    ) -> Result<FindingBondObservationRecheck, SettlementError>;

    /// Read the state behind a previously dispatched enforcement without
    /// converting reconciliation authority back into fresh dispatch
    /// authority.
    fn observe_reconciliation(
        &self,
        _reconciled: &ReconciledFindingEnforcement,
    ) -> Result<FindingBondObservationRecheck, SettlementError> {
        // Passing the wrapped dispatch type to observe would let an external
        // implementation clone it and obtain fresh planning authority.
        Err(SettlementError::FindingAllocationHoldUnavailable)
    }
}

/// Compare fresh observations with the independent pin retained at admission.
#[must_use]
pub fn recheck_finding_bond_observation(
    verified: &VerifiedFindingEnforcement,
    observed: &FindingBondObservationRecheck,
) -> FindingBondObservationVerdict {
    classify_bond_observation(
        verified.snapshot(),
        &verified.expected_operator,
        verified.finality_requirement(),
        observed,
    )
}

pub(super) fn classify_bond_observation(
    snapshot: &FindingFinalizedBondSnapshot,
    expected_operator: &KeyId,
    required: FindingFinalityRequirement,
    observed: &FindingBondObservationRecheck,
) -> FindingBondObservationVerdict {
    let expected_block_hash = normalize_chain_hash(&snapshot.block_hash);
    let observed_block_hash = observed.block_hash.as_deref().map(normalize_chain_hash);
    if observed_block_hash.as_deref() != Some(expected_block_hash.as_str()) {
        return FindingBondObservationVerdict::Reorged {
            expected_block_hash: snapshot.block_hash.clone(),
            observed_block_hash: observed.block_hash.clone(),
        };
    }
    if !observed_finality_satisfies(required, observed.observed_finality) {
        return FindingBondObservationVerdict::FinalityRegressed {
            required,
            observed: observed.observed_finality,
        };
    }
    if require_pinned_operator(snapshot, expected_operator).is_err()
        || observed.operator_key_id != *expected_operator
    {
        return FindingBondObservationVerdict::OperatorTermsMismatch;
    }
    // Matching terms alone cannot prove a fresh authenticated allocation hold.
    FindingBondObservationVerdict::AllocationHoldUnavailable
}

/// Recheck the live observation behind a previously dispatched enforcement.
///
/// This keeps the wrapped [`VerifiedFindingEnforcement`] private, so a caller
/// can validate recovery without gaining a capability accepted by fresh
/// dispatch planning.
#[must_use]
pub fn recheck_reconciled_finding_bond_observation(
    reconciled: &ReconciledFindingEnforcement,
    observed: &FindingBondObservationRecheck,
) -> FindingBondObservationVerdict {
    recheck_finding_bond_observation(reconciled.verified(), observed)
}

/// Normalize a chain hash for comparison: the `0x` prefix is optional in the
/// artifact shape, so two renderings of the same hash must compare equal.
fn normalize_chain_hash(value: &str) -> String {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value)
        .to_ascii_lowercase()
}

#[cfg(test)]
mod trusted_roles {
    use super::*;
    use chio_core::capability::scope::MonetaryAmount;
    use chio_core::crypto::{
        AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner, Signer,
    };
    use chio_finding::{
        compute_enforcement_id, compute_snapshot_id, FindingAuthorityStatus,
        FindingEffectIntentBinding, FindingEnforcementDestination,
        FINDING_CHALLENGE_ENFORCEMENT_SCHEMA_V1, FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1,
    };
    use chio_open_market::evidence::OpenMarketEvidenceReference;
    use chio_open_market::penalty::{
        OpenMarketPenaltyArtifact, OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA,
    };
    use std::cell::Cell;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const NOW: u64 = 100;
    const DESTINATION: &str = "0x1000000000000000000000000000000000000006";

    struct CountingKeys<'a> {
        keys: &'a DisjointRoleKeys,
        lookups: Cell<usize>,
    }

    impl RoleKeyResolver for CountingKeys<'_> {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.lookups.set(self.lookups.get() + 1);
            self.keys.resolve(role, id)
        }
    }

    struct Bundle {
        keys: DisjointRoleKeys,
        pins: FindingEnforcementPins,
        policy: FindingDispatchPolicy,
        finalizer: RoleSigner,
        penalty_signer: RoleSigner,
        alternative_penalty_signer: RoleSigner,
        enforcement: SignedFindingChallengeEnforcement,
        penalty: SignedOpenMarketPenalty,
        snapshot: SignedFindingFinalizedBondSnapshot,
        penalty_status: SignedFindingAuthorityStatus,
        finalization_status: SignedFindingAuthorityStatus,
    }

    impl Bundle {
        fn verify(
            &self,
            keys: &dyn RoleKeyResolver,
        ) -> Result<VerifiedFindingEnforcement, SettlementError> {
            verify_finding_enforcement(
                &self.enforcement,
                &self.penalty,
                &self.penalty_status,
                &self.finalization_status,
                &self.snapshot,
                &self.pins,
                &self.policy,
                NOW,
                keys,
            )
        }

        fn verify_collateral(&self, keys: &dyn RoleKeyResolver) -> Result<u64, SettlementError> {
            verify_finding_collateral_snapshot(
                &self.snapshot,
                &self.pins.settlement_observer,
                FindingSettlementObserverEvidence {
                    retained_policy: &self.policy.settlement_observer,
                    signed_status: &self.policy.settlement_observer_status,
                    status_authority: &self.policy.authority_status_authority,
                    seller: &self.pins.seller,
                    operator_key_id: &self.pins.operator_key_id,
                    max_status_age_secs: self.policy.max_authority_status_age_secs,
                },
                self.pins.finality_requirement,
                self.pins.max_snapshot_age_secs,
                NOW,
                keys,
            )
        }

        fn sign_enforcement(&mut self) -> TestResult {
            let mut body = self.enforcement.body.clone();
            body.enforcement_id = compute_enforcement_id(&body)?;
            self.enforcement = SignedFindingChallengeEnforcement::sign(body, &self.finalizer)?;
            Ok(())
        }
    }

    fn policy(authority: &str, key: KeyId) -> FindingPenaltyAuthorityPolicy {
        FindingPenaltyAuthorityPolicy {
            authority_id: authority.to_owned(),
            key,
            key_epoch: 1,
            valid_from: 1,
            valid_until: 200,
            revocation_status_ref: format!("status/{authority}"),
        }
    }

    fn status(
        retained: &FindingPenaltyAuthorityPolicy,
        status_authority: &RoleSigner,
    ) -> TestResult<SignedFindingAuthorityStatus> {
        Ok(SignedFindingAuthorityStatus::sign(
            FindingAuthorityStatus {
                schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_owned(),
                status_ref: retained.revocation_status_ref.clone(),
                authority_id: retained.authority_id.clone(),
                key: retained.key,
                key_epoch: retained.key_epoch,
                revoked_from: None,
                observed_at: NOW,
            },
            status_authority,
        )?)
    }

    fn fixture(held_amount: u64) -> TestResult<Bundle> {
        let signer = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
        let finalizer = signer(AuthorityRole::Subject);
        let observer = signer(AuthorityRole::Subject);
        let status_authority = signer(AuthorityRole::Subject);
        let seller = signer(AuthorityRole::Subject);
        let penalty_signer = signer(AuthorityRole::GovernanceAuthority);
        let alternative_penalty_signer = signer(AuthorityRole::GovernanceAuthority);
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, finalizer.public_key()?),
            (AuthorityRole::Subject, observer.public_key()?),
            (AuthorityRole::Subject, status_authority.public_key()?),
            (AuthorityRole::Subject, seller.public_key()?),
            (
                AuthorityRole::GovernanceAuthority,
                penalty_signer.public_key()?,
            ),
            (
                AuthorityRole::GovernanceAuthority,
                alternative_penalty_signer.public_key()?,
            ),
        ])?;
        let pins = FindingEnforcementPins {
            finalization_authority: finalizer.public_key()?.id(),
            settlement_observer: observer.public_key()?.id(),
            seller: seller.public_key()?.id(),
            operator_key_id: KeyId::from_bytes([0xa5; 32]),
            finality_requirement: FindingFinalityRequirement::Deterministic,
            max_snapshot_age_secs: 20,
        };
        let observer_policy = policy("observer", pins.settlement_observer);
        let policy = FindingDispatchPolicy {
            penalty_authority: policy("penalty", penalty_signer.public_key()?.id()),
            finalization_authority: policy("finalizer", pins.finalization_authority),
            settlement_observer_status: status(&observer_policy, &status_authority)?,
            settlement_observer: observer_policy,
            authority_status_authority: status_authority.public_key()?.id(),
            max_authority_status_age_secs: 10,
            expected_sanction_case_id: "case".into(),
            expected_held_penalty_id: "hold".into(),
            allowed_destinations: BTreeSet::from([DESTINATION.to_owned()]),
        };
        let mut snapshot = FindingFinalizedBondSnapshot {
            schema: FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1.into(),
            snapshot_id: String::new(),
            chain_id: "chain".into(),
            vault_contract: "0x2000000000000000000000000000000000000002".into(),
            vault_id: "a2".repeat(32),
            seller: pins.seller,
            allocation_id: "a3".repeat(32),
            locked_amount: 100,
            held_amount,
            slashed_amount: 0,
            currency: "USD".into(),
            block_number: 3,
            block_hash: "a4".repeat(32),
            finality_policy: "finalized".into(),
            observed_finality: FindingObservedFinality::Finalized,
            operator_key_id: pins.operator_key_id,
            observed_at: 90,
        };
        snapshot.snapshot_id = compute_snapshot_id(&snapshot)?;
        let snapshot = SignedFindingFinalizedBondSnapshot::sign(snapshot, &observer)?;
        let amount = MonetaryAmount {
            units: 10,
            currency: "USD".into(),
        };
        let outcome_id = "ab".repeat(32);
        let outcome_ref = SignedBodyRef::from_hex(&"bc".repeat(32))?;
        let penalty = SignedOpenMarketPenalty::sign(
            OpenMarketPenaltyArtifact {
                schema: OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA.into(),
                penalty_id: "penalty".into(),
                fee_schedule_id: "fees".into(),
                charter_id: "charter".into(),
                case_id: policy.expected_sanction_case_id.clone(),
                governing_operator_id: "operator".into(),
                namespace: "market".into(),
                listing_id: "listing".into(),
                activation_id: None,
                subject_operator_id: None,
                abuse_class: OpenMarketAbuseClass::FraudulentListing,
                bond_class: OpenMarketBondClass::Listing,
                action: OpenMarketPenaltyAction::SlashBond,
                state: OpenMarketPenaltyState::Enforced,
                penalty_amount: amount.clone(),
                opened_at: 80,
                updated_at: 91,
                expires_at: None,
                evidence_refs: vec![OpenMarketEvidenceReference {
                    kind: OpenMarketEvidenceKind::External,
                    reference_id: outcome_id.clone(),
                    uri: None,
                    sha256: Some(outcome_ref.to_hex()),
                }],
                supersedes_penalty_id: Some(policy.expected_held_penalty_id.clone()),
                issued_by: policy.penalty_authority.authority_id.clone(),
                note: None,
            },
            &penalty_signer,
        )?;
        let liability_key = "c1".repeat(32);
        let deterministic_allocation_digest = "c2".repeat(32);
        let seller_intent = derive_seller_impair_intent_id(
            &snapshot.body.chain_id,
            &snapshot.body.vault_contract,
            &liability_key,
            &deterministic_allocation_digest,
        );
        let finalization = &policy.finalization_authority;
        let historical = &policy.penalty_authority;
        let mut enforcement = FindingChallengeEnforcement {
            schema: FINDING_CHALLENGE_ENFORCEMENT_SCHEMA_V1.into(),
            enforcement_id: String::new(),
            liability_key,
            finding_id: "c3".repeat(32),
            listing_id: penalty.body.listing_id.clone(),
            outcome_id,
            outcome_ref,
            penalty_ref: penalty.body_ref()?,
            bond_snapshot_ref: snapshot.body_ref()?,
            purchase_snapshot_digest: "c4".repeat(32),
            deterministic_allocation_digest,
            seller_allocation_id: snapshot.body.allocation_id.clone(),
            vault: snapshot.body.vault(),
            amount: amount.clone(),
            destinations: vec![FindingEnforcementDestination {
                destination: DESTINATION.to_string(),
                amount,
            }],
            effect_intents: vec![
                FindingEffectIntentBinding {
                    kind: FindingEffectIntentKind::SellerImpair,
                    intent_id: seller_intent,
                },
                FindingEffectIntentBinding {
                    kind: FindingEffectIntentKind::RootIntent,
                    intent_id: "c5".repeat(32),
                },
                FindingEffectIntentBinding {
                    kind: FindingEffectIntentKind::Retraction,
                    intent_id: "c6".repeat(32),
                },
            ],
            penalty_authority_id: historical.authority_id.clone(),
            penalty_key: historical.key,
            penalty_key_epoch: historical.key_epoch,
            penalty_valid_from: historical.valid_from,
            penalty_valid_until: historical.valid_until,
            penalty_revocation_status_ref: historical.revocation_status_ref.clone(),
            finalization_authority_id: finalization.authority_id.clone(),
            finalization_key: finalization.key,
            finalization_key_epoch: finalization.key_epoch,
            finalization_valid_from: finalization.valid_from,
            finalization_valid_until: finalization.valid_until,
            finalization_revocation_status_ref: finalization.revocation_status_ref.clone(),
            finalized_at: 95,
        };
        enforcement.enforcement_id = compute_enforcement_id(&enforcement)?;
        let enforcement = SignedFindingChallengeEnforcement::sign(enforcement, &finalizer)?;
        Ok(Bundle {
            keys,
            pins,
            finalizer,
            penalty_signer,
            alternative_penalty_signer,
            enforcement,
            penalty,
            snapshot,
            penalty_status: status(historical, &status_authority)?,
            finalization_status: status(finalization, &status_authority)?,
            policy,
        })
    }

    #[test]
    fn enforcement_body_ref_is_signature_independent() -> TestResult {
        let mut bundle = fixture(0)?;
        let original = bundle.enforcement.clone();
        bundle.sign_enforcement()?;
        for value in [&original, &bundle.enforcement] {
            verify_signed_challenge_enforcement(
                value,
                &bundle.pins.finalization_authority,
                &bundle.keys,
            )?;
        }
        assert_ne!(original.signature, bundle.enforcement.signature);
        assert_eq!(original.body_ref()?, bundle.enforcement.body_ref()?);
        assert!(matches!(
            bundle.verify(&bundle.keys),
            Err(SettlementError::FindingAllocationHoldUnavailable)
        ));
        Ok(())
    }

    #[test]
    fn enforcement_with_tampered_body_is_refused() -> TestResult {
        let mut bundle = fixture(0)?;
        bundle.enforcement.body.finding_id = "da".repeat(32);
        bundle.enforcement.body.enforcement_id = compute_enforcement_id(&bundle.enforcement.body)?;
        bundle.enforcement.body.validate()?;
        assert!(matches!(
            bundle.verify(&bundle.keys),
            Err(SettlementError::Verification(_))
        ));
        bundle.sign_enforcement()?;
        assert!(matches!(
            bundle.verify(&bundle.keys),
            Err(SettlementError::FindingAllocationHoldUnavailable)
        ));
        Ok(())
    }

    #[test]
    fn penalty_from_wrong_authority_key_id_is_refused_before_signature_verification() -> TestResult
    {
        let mut bundle = fixture(0)?;
        bundle.penalty = SignedOpenMarketPenalty::sign(
            bundle.penalty.body.clone(),
            &bundle.alternative_penalty_signer,
        )?;
        bundle.penalty.clone().verify(&bundle.keys)?;
        bundle.enforcement.body.penalty_ref = bundle.penalty.body_ref()?;
        bundle.sign_enforcement()?;
        let counting = CountingKeys {
            keys: &bundle.keys,
            lookups: Cell::new(0),
        };
        assert!(matches!(
            bundle.verify(&counting),
            Err(SettlementError::Verification(_))
        ));
        assert_eq!(counting.lookups.get(), 0);
        Ok(())
    }

    #[test]
    fn role_disjoint_pins_refuse_a_shared_key_id() -> TestResult {
        let bundle = fixture(0)?;
        let pins = &bundle.pins;
        pins.validate()?;
        for invalid in [
            FindingEnforcementPins {
                seller: pins.finalization_authority,
                ..pins.clone()
            },
            FindingEnforcementPins {
                seller: pins.settlement_observer,
                ..pins.clone()
            },
            FindingEnforcementPins {
                settlement_observer: pins.finalization_authority,
                ..pins.clone()
            },
        ] {
            assert!(matches!(
                invalid.validate(),
                Err(SettlementError::InvalidInput(_))
            ));
        }
        let mut policy = bundle.policy;
        policy.penalty_authority.key = pins.seller;
        assert!(matches!(
            policy.validate(pins),
            Err(SettlementError::InvalidInput(_))
        ));
        Ok(())
    }

    #[test]
    fn unproven_allocation_hold_blocks_collateral_dispatch_and_recovery_even_at_zero() -> TestResult
    {
        for held in [0, 15] {
            let bundle = fixture(held)?;
            let counting = CountingKeys {
                keys: &bundle.keys,
                lookups: Cell::new(0),
            };
            assert!(matches!(
                bundle.verify(&counting),
                Err(SettlementError::FindingAllocationHoldUnavailable)
            ));
            // Enforcement, snapshot, penalty and their three lifecycle readings.
            assert_eq!(counting.lookups.get(), 6);
            assert!(matches!(
                bundle.verify_collateral(&bundle.keys),
                Err(SettlementError::FindingAllocationHoldUnavailable)
            ));
            assert!(matches!(
                verify_finding_enforcement_for_reconciliation(
                    &bundle.enforcement,
                    &bundle.snapshot,
                    &bundle.pins,
                    NOW + 200,
                    &bundle.keys,
                ),
                Err(SettlementError::FindingAllocationHoldUnavailable)
            ));
        }
        Ok(())
    }

    #[test]
    fn bond_confirmation_depth_is_a_positive_safe_integer() {
        for min_depth in [0, MAX_FINALITY_DEPTH + 1, u64::MAX] {
            assert!(FindingFinalityRequirement::Confirmations { min_depth }
                .validate()
                .is_err());
            assert!(
                parse_finality_policy(&format!("{CONFIRMATION_FINALITY_PREFIX}{min_depth}"))
                    .is_err()
            );
        }
        let max = FindingFinalityRequirement::Confirmations {
            min_depth: MAX_FINALITY_DEPTH,
        };
        assert!(max.validate().is_ok());
        assert!(observed_finality_satisfies(
            max,
            FindingObservedFinality::Confirmations {
                depth: MAX_FINALITY_DEPTH
            }
        ));
        assert!(!observed_finality_satisfies(
            max,
            FindingObservedFinality::Confirmations {
                depth: MAX_FINALITY_DEPTH + 1
            }
        ));
    }

    #[test]
    fn substituted_bond_operator_is_refused_before_lookup() -> TestResult {
        let mut bundle = fixture(0)?;
        for operator in [KeyId::from_bytes([0x55; 32]), KeyId::from_bytes([0; 32])] {
            bundle.pins.operator_key_id = operator;
            let counting = CountingKeys {
                keys: &bundle.keys,
                lookups: Cell::new(0),
            };
            assert!(bundle.verify(&counting).is_err());
            assert!(bundle.verify_collateral(&counting).is_err());
            assert!(verify_finding_enforcement_for_reconciliation(
                &bundle.enforcement,
                &bundle.snapshot,
                &bundle.pins,
                NOW,
                &counting,
            )
            .is_err());
            assert_eq!(counting.lookups.get(), 0);
        }
        Ok(())
    }

    #[test]
    fn bond_terms_and_hold_are_independent_of_block_finality() -> TestResult {
        let bundle = fixture(0)?;
        let snapshot = &bundle.snapshot.body;
        let operator = &bundle.pins.operator_key_id;
        let mut observed = FindingBondObservationRecheck {
            block_hash: Some(snapshot.block_hash.clone()),
            observed_finality: snapshot.observed_finality,
            operator_key_id: *operator,
        };
        let classify = |observation: &FindingBondObservationRecheck| {
            classify_bond_observation(
                snapshot,
                operator,
                bundle.pins.finality_requirement,
                observation,
            )
        };
        assert_eq!(
            classify(&observed),
            FindingBondObservationVerdict::AllocationHoldUnavailable
        );
        observed.operator_key_id = KeyId::from_bytes([0x66; 32]);
        assert_eq!(
            classify(&observed),
            FindingBondObservationVerdict::OperatorTermsMismatch
        );
        observed.block_hash = None;
        assert!(matches!(
            classify(&observed),
            FindingBondObservationVerdict::Reorged { .. }
        ));
        Ok(())
    }

    #[test]
    fn standalone_collateral_refuses_a_substituted_seller_before_lookup() -> TestResult {
        let mut bundle = fixture(0)?;
        bundle.pins.seller = Keypair::generate().public_key().id();
        let counting = CountingKeys {
            keys: &bundle.keys,
            lookups: Cell::new(0),
        };
        assert!(matches!(
            bundle.verify_collateral(&counting),
            Err(SettlementError::Verification(_))
        ));
        assert_eq!(counting.lookups.get(), 0);
        Ok(())
    }

    #[test]
    fn signed_penalty_requires_the_exact_canonical_outcome_reference() -> TestResult {
        let mut bundle = fixture(0)?;
        for replacement in [
            None,
            Some(
                bundle
                    .enforcement
                    .body
                    .outcome_ref
                    .to_hex()
                    .to_ascii_uppercase(),
            ),
            Some(bundle.snapshot.body_ref()?.to_hex()),
        ] {
            let mut penalty = bundle.penalty.body.clone();
            penalty
                .evidence_refs
                .first_mut()
                .ok_or("missing evidence")?
                .sha256 = replacement;
            // The market accepts these spellings generically. Finding
            // enforcement requires the exact outcome statement reference.
            penalty.validate()?;
            bundle.penalty = SignedOpenMarketPenalty::sign(penalty, &bundle.penalty_signer)?;
            bundle.enforcement.body.penalty_ref = bundle.penalty.body_ref()?;
            bundle.sign_enforcement()?;
            assert!(matches!(
                bundle.verify(&bundle.keys),
                Err(SettlementError::Verification(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn signed_enforcement_cannot_substitute_its_snapshot_or_penalty_reference() -> TestResult {
        let mut bundle = fixture(0)?;
        let genuine = bundle.enforcement.body.clone();
        bundle.enforcement.body.bond_snapshot_ref = genuine.penalty_ref;
        bundle.sign_enforcement()?;
        assert!(matches!(
            bundle.verify(&bundle.keys),
            Err(SettlementError::Verification(_))
        ));
        bundle.enforcement.body = genuine;
        bundle.enforcement.body.penalty_ref = bundle.enforcement.body.bond_snapshot_ref;
        bundle.sign_enforcement()?;
        assert!(matches!(
            bundle.verify(&bundle.keys),
            Err(SettlementError::Verification(_))
        ));
        Ok(())
    }
}
