//! Frozen authoritative-spend contract (`chio.mediated_spend.v1`).
//!
//! This module defines the stable shape that the comptroller surface-report
//! and settlement-receipt consumers pin against. Any advisory or label-only
//! receipt fails `is_authoritative_spend_receipt`, making advisory-only
//! consumption a machine-visible conformance failure.

use alloc::string::{String, ToString};

use crate::crypto::{ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use crate::message::{SignedExecutionNonce, CHIO_EXECUTION_NONCE_SCHEMA};
use crate::receipt::body::{ChioReceipt, CHIO_RECEIPT_SCHEMA};
use crate::receipt::kinds::{BoundaryClass, ReceiptKind, TrustLevel};

/// Receipt-profile identifier for a fully authoritative mediated-spend receipt.
pub const MEDIATED_SPEND_PROFILE: &str = "chio.mediated_spend.v1";

/// Projected budget-hold lineage carried by an authoritative spend receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAuthorityReceiptRef {
    pub hold_id: String,
    pub authorize_event_id: Option<String>,
    pub reconcile_event_id: Option<String>,
    pub capability_id: String,
    pub grant_index: u32,
    pub exposed_units: u64,
    pub realized_units: u64,
    pub execution_nonce_id: Option<String>,
    pub guarantee_level: String,
}

impl BudgetAuthorityReceiptRef {
    /// Project the frozen linkage from a receipt's typed budget-authority
    /// metadata. Returns `None` when the receipt carries no budget-authority
    /// block (a label-only receipt).
    #[must_use]
    pub fn from_receipt(receipt: &ChioReceipt) -> Option<Self> {
        let authority = receipt.financial_budget_authority_metadata()?;
        let grant_index = receipt
            .financial_metadata()
            .map_or(0, |financial| financial.grant_index);
        // `reconcile_event_id` is `Some` only when the terminal mutation was a
        // reconcile (not a reverse/release), so `is_none()` means "not
        // reconciled".
        let (reconcile_event_id, realized_units) = match authority.terminal.as_ref() {
            Some(terminal) if terminal.disposition == "reconciled" => {
                (terminal.event_id.clone(), terminal.realized_spend_units)
            }
            _ => (None, 0),
        };
        let execution_nonce_id = receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("budget_authority"))
            .and_then(|block| block.get("execution_nonce_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        Some(Self {
            hold_id: authority.hold_id.clone(),
            authorize_event_id: authority.authorize.event_id.clone(),
            reconcile_event_id,
            capability_id: receipt.capability_id.clone(),
            grant_index,
            exposed_units: authority.authorize.exposure_units,
            realized_units,
            execution_nonce_id,
            guarantee_level: authority.guarantee_level.clone(),
        })
    }
}

/// Read-only access to execution nonce fields. Implementing this interface
/// does not confer authority to validate spend.
pub trait PresentedNonceView {
    fn nonce_id(&self) -> &str;
    fn bound_capability_id(&self) -> &str;
    fn bound_tool_server(&self) -> &str;
    fn bound_tool_name(&self) -> &str;
    fn bound_parameter_hash(&self) -> &str;
    /// The reserved budget hold this nonce cryptographically names, or `None`
    /// when the nonce was minted on a non-reserving allow path. The
    /// reconcile-by-nonce path binds the settled hold's id into the signed nonce
    /// body, so an authoritative reconciled receipt built from such a nonce must
    /// commit that exact hold. Non-reserving allow paths (single-shot mediated
    /// spend, strict-retry completion) return `None` and bind the nonce to the
    /// receipt through the nonce-id link alone.
    fn bound_reserved_hold_id(&self) -> Option<&str>;
    fn verify_signed_by(&self, key: &PublicKey) -> bool;
}

/// Distinct rejection reasons; each of the (a)-(f) conjunction fragments maps to
/// at least one variant so a conformance matrix can flip them independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAuthoritativeReason {
    ReceiptSignatureInvalid,
    SignerNotAdmitted,
    NotMediatedDecision,
    NotPreventBoundary,
    ObservationOutcomePresent,
    NotMediatedTrustLevel,
    NotAllowDecision,
    MissingBudgetAuthority,
    HoldNotReconciled,
    ExposureNotCommitted,
    NonceLinkMissing,
    NonceLinkMismatch,
    /// The presented nonce cryptographically names a reserved budget hold that
    /// differs from the receipt's committed `budget_authority.hold_id`. The
    /// nonce id links the two artifacts, but the hold the nonce reserved is not
    /// the hold this receipt settled, so the receipt is not authoritative for
    /// the presented nonce. Fail-closed on this cross-binding inconsistency.
    ReservedHoldMismatch,
    NonceBindingMismatch {
        field: &'static str,
    },
    NonceSignatureInvalid,
    /// The receipt's budget-authority block does not pin the frozen
    /// `MEDIATED_SPEND_PROFILE`, so its contract shape is unversioned or a
    /// different version than the consumer requires.
    MissingOrWrongMediatedSpendProfile,
    /// The receipt's guarantee level is weaker than the operator-configured
    /// floor. Unrelated to `TrustLevel::Mediated`.
    GuaranteeLevelBelowFloor {
        minimum: String,
        actual: String,
    },
    /// The operator-configured guarantee floor is not a recognized level, so it
    /// cannot be ranked. Fail-closed rather than admitting every receipt.
    UnknownGuaranteeFloor {
        minimum: String,
    },
    /// The receipt's own guarantee level is not a recognized level, so its
    /// truthfulness claim cannot be ranked. An unrecognized level ranks as the
    /// weakest, which would silently clear the weakest valid floor; fail-closed
    /// instead so a typoed or forged level never passes as authoritative.
    UnknownGuaranteeLevel {
        actual: String,
    },
}

/// Project the raw `budget_authority.mediated_spend.profile` string from a
/// receipt's metadata. `None` when any level of that path is absent or the
/// leaf is not a string.
fn mediated_spend_profile(receipt: &ChioReceipt) -> Option<&str> {
    receipt
        .metadata
        .as_ref()?
        .get("budget_authority")?
        .get("mediated_spend")?
        .get("profile")?
        .as_str()
}

/// Verify a mediated spend under the independent Receipt and Dispatch authorities.
///
/// Supply the role resolver and selected Dispatch id from one immutable request
/// snapshot. A verify-only Dispatch key cannot replace the selected key.
/// Only the concrete signed nonce can supply the binding and signature together.
/// Nonce freshness, consumption and request admission are enforced by the kernel.
pub fn is_authoritative_spend_receipt(
    receipt: &ChioReceipt,
    keys: &dyn RoleKeyResolver,
    dispatch_id: &KeyId,
    presented_nonce: &SignedExecutionNonce,
) -> Result<(), NotAuthoritativeReason> {
    // (e) Neither artifact selects the nonce authority. Refuse overlapping
    // identities even when a custom resolver admits the same key in both roles.
    if receipt.signer == *dispatch_id
        || ensure_schema_role(CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt).is_err()
        || ensure_schema_role(CHIO_EXECUTION_NONCE_SCHEMA, AuthorityRole::Dispatch).is_err()
    {
        return Err(NotAuthoritativeReason::SignerNotAdmitted);
    }
    let receipt_key = keys
        .resolve(AuthorityRole::Receipt, &receipt.signer)
        .filter(|key| key.id() == receipt.signer)
        .ok_or(NotAuthoritativeReason::SignerNotAdmitted)?;
    let dispatch_key = keys
        .resolve(AuthorityRole::Dispatch, dispatch_id)
        .filter(|key| key.id() == *dispatch_id)
        .ok_or(NotAuthoritativeReason::SignerNotAdmitted)?;
    // A valid nonce alone cannot authenticate the receipt's budget metadata.
    if !matches!(receipt.verify_signature(&receipt_key), Ok(true)) {
        return Err(NotAuthoritativeReason::ReceiptSignatureInvalid);
    }
    // (a) mediated-decision semantics (mirrors sidecar.rs:796-799 verify side).
    if receipt.receipt_kind != ReceiptKind::MediatedDecision {
        return Err(NotAuthoritativeReason::NotMediatedDecision);
    }
    if receipt.boundary_class != BoundaryClass::Prevent {
        return Err(NotAuthoritativeReason::NotPreventBoundary);
    }
    if receipt.observation_outcome.is_some() {
        return Err(NotAuthoritativeReason::ObservationOutcomePresent);
    }
    if receipt.trust_level != TrustLevel::Mediated {
        return Err(NotAuthoritativeReason::NotMediatedTrustLevel);
    }
    if !receipt.is_allowed() {
        return Err(NotAuthoritativeReason::NotAllowDecision);
    }
    // (b) an atomically committed, reconciled hold that actually moved exposure.
    let budget = BudgetAuthorityReceiptRef::from_receipt(receipt)
        .ok_or(NotAuthoritativeReason::MissingBudgetAuthority)?;
    if budget.hold_id.is_empty() {
        return Err(NotAuthoritativeReason::MissingBudgetAuthority);
    }
    // The budget-authority block must pin the frozen contract profile exactly.
    // A missing or differently versioned profile means the consumer would be
    // accepting an unversioned or foreign contract shape.
    if mediated_spend_profile(receipt) != Some(MEDIATED_SPEND_PROFILE) {
        return Err(NotAuthoritativeReason::MissingOrWrongMediatedSpendProfile);
    }
    if budget.reconcile_event_id.is_none() {
        return Err(NotAuthoritativeReason::HoldNotReconciled);
    }
    if budget.exposed_units == 0 {
        return Err(NotAuthoritativeReason::ExposureNotCommitted);
    }
    // (d) hold <-> nonce cross-binding: the receipt must name the nonce.
    let linked_nonce_id = budget
        .execution_nonce_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or(NotAuthoritativeReason::NonceLinkMissing)?;
    if linked_nonce_id != presented_nonce.nonce_id() {
        return Err(NotAuthoritativeReason::NonceLinkMismatch);
    }
    // (d cont.) reserved-hold cross-binding. When the presented nonce
    // cryptographically names a reserved hold (the reconcile-by-nonce path binds
    // the settled hold's id into the signed nonce body), it MUST equal the
    // receipt's committed hold. A nonce that reserved a different hold links this
    // receipt by id yet is authoritative for a hold this receipt did not settle,
    // so accepting it would break the advertised hold <-> nonce binding. A nonce
    // that names no reserved hold (single-shot mediated spend and strict-retry
    // completion mint a nonce with no reserved hold) is bound to the receipt
    // through the nonce-id link alone and is permitted here.
    if let Some(reserved_hold_id) = presented_nonce.bound_reserved_hold_id() {
        if reserved_hold_id != budget.hold_id {
            return Err(NotAuthoritativeReason::ReservedHoldMismatch);
        }
    }
    // (c) the nonce binding must match the exact call the receipt authorized.
    if presented_nonce.bound_capability_id() != receipt.capability_id {
        return Err(NotAuthoritativeReason::NonceBindingMismatch {
            field: "capability_id",
        });
    }
    if presented_nonce.bound_tool_server() != receipt.tool_server {
        return Err(NotAuthoritativeReason::NonceBindingMismatch {
            field: "tool_server",
        });
    }
    if presented_nonce.bound_tool_name() != receipt.tool_name {
        return Err(NotAuthoritativeReason::NonceBindingMismatch { field: "tool_name" });
    }
    // The two signers can agree on a digest without that digest describing
    // the parameters actually carried in the receipt.
    if presented_nonce.bound_parameter_hash() != receipt.action.parameter_hash
        || !matches!(receipt.action.verify_hash(), Ok(true))
    {
        return Err(NotAuthoritativeReason::NonceBindingMismatch {
            field: "parameter_hash",
        });
    }
    // (e) Verify the nonce independently under the selected Dispatch key.
    if !presented_nonce.verify_signed_by(&dispatch_key) {
        return Err(NotAuthoritativeReason::NonceSignatureInvalid);
    }
    Ok(())
}

/// Guarantee-level truthfulness: refuse a receipt claiming a guarantee level
/// stronger than the operator's configured floor. Levels are ordered
/// advisory_posthoc < single_node_atomic < partition_escrowed < ha_linearizable.
#[must_use]
pub fn guarantee_level_rank(level: &str) -> u8 {
    match level {
        "ha_linearizable" => 3,
        "partition_escrowed" => 2,
        "single_node_atomic" => 1,
        _ => 0,
    }
}

/// Whether `level` names a defined guarantee level. `advisory_posthoc` is the
/// weakest defined level and ranks 0, so a bare rank cannot distinguish it from
/// an unrecognized string; callers pinning an operator floor must use this to
/// fail closed on a misconfigured level.
#[must_use]
pub fn is_recognized_guarantee_level(level: &str) -> bool {
    matches!(
        level,
        "advisory_posthoc" | "single_node_atomic" | "partition_escrowed" | "ha_linearizable"
    )
}

/// Returns `Ok(())` only when the receipt's guarantee level is at least the
/// operator floor. Fail-closed on a missing budget-authority block or on an
/// unrecognized floor (a misconfigured floor must not silently admit every
/// receipt by ranking as the weakest level).
pub fn receipt_meets_guarantee_floor(
    receipt: &ChioReceipt,
    minimum_level: &str,
) -> Result<(), NotAuthoritativeReason> {
    if !is_recognized_guarantee_level(minimum_level) {
        return Err(NotAuthoritativeReason::UnknownGuaranteeFloor {
            minimum: minimum_level.to_string(),
        });
    }
    let budget = BudgetAuthorityReceiptRef::from_receipt(receipt)
        .ok_or(NotAuthoritativeReason::MissingBudgetAuthority)?;
    // The receipt's own guarantee level must be a recognized level before it can
    // be ranked. An unrecognized level ranks 0 (weakest), so against the weakest
    // valid floor (`advisory_posthoc`, also rank 0) the rank comparison below is
    // `0 < 0 == false` and a typoed or forged claim would pass. Reject it here so
    // the verifier fails closed on a malformed truthfulness claim.
    if !is_recognized_guarantee_level(&budget.guarantee_level) {
        return Err(NotAuthoritativeReason::UnknownGuaranteeLevel {
            actual: budget.guarantee_level.clone(),
        });
    }
    if guarantee_level_rank(&budget.guarantee_level) < guarantee_level_rank(minimum_level) {
        return Err(NotAuthoritativeReason::GuaranteeLevelBelowFloor {
            minimum: minimum_level.to_string(),
            actual: budget.guarantee_level.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests {
    use super::*;
    use crate::crypto::{sign_wrapped_for_identity, DisjointRoleKeys, Keypair, RoleSigner};
    use crate::message::{ExecutionNonce, NonceBinding};
    use crate::receipt::body::{ChioReceipt, ChioReceiptBody};
    use crate::receipt::decision::{Decision, ToolCallAction};
    use crate::receipt::kinds::{
        BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
    };
    #[cfg(not(target_has_atomic = "ptr"))]
    use alloc::boxed::Box as Shared;
    #[cfg(target_has_atomic = "ptr")]
    use alloc::sync::Arc as Shared;

    fn sign_receipt(body: ChioReceiptBody, kp: &Keypair) -> ChioReceipt {
        let signer = RoleSigner::new(AuthorityRole::Receipt, Shared::new(kp.clone()));
        ChioReceipt::sign(body, &signer).unwrap()
    }

    fn resign_receipt(mut body: ChioReceiptBody, kp: &Keypair) -> ChioReceipt {
        // The original caller nonce is already bound in the signed metadata.
        // Never substitute the last receipt's derived ID as the next nonce.
        body.id.clear();
        let signed = sign_receipt(body, kp);
        assert!(signed.verify_signature(&kp.public_key()).unwrap());
        signed
    }

    fn authoritative_receipt(kp: &Keypair) -> ChioReceipt {
        let action = ToolCallAction::from_parameters(serde_json::json!({"x": 1})).unwrap();
        let content_hash = crate::sha256_hex(b"content");
        let metadata = serde_json::json!({
            "financial": { "grant_index": 0, "cost_charged": 50, "currency": "USD",
                "budget_remaining": 50, "budget_total": 100, "delegation_depth": 0,
                "root_budget_holder": "root", "settlement_status": "settled" },
            "budget_authority": {
                "guarantee_level": "single_node_atomic",
                "authority_profile": "authoritative_hold_event",
                "metering_profile": "max_cost_preauthorize_then_reconcile_actual",
                "hold_id": "budget-hold:req-1:cap-1:0",
                "execution_nonce_id": "nonce-1",
                "mediated_spend": { "profile": MEDIATED_SPEND_PROFILE },
                "authorize": { "event_id": "budget-hold:req-1:cap-1:0:authorize",
                    "exposure_units": 100, "committed_cost_units_after": 100 },
                "terminal": { "disposition": "reconciled",
                    "event_id": "budget-hold:req-1:cap-1:0:reconcile",
                    "exposure_units": 100, "realized_spend_units": 50,
                    "committed_cost_units_after": 50 }
            }
        });
        let body = ChioReceiptBody {
            id: "rcpt-1".to_string(),
            timestamp: 1,
            capability_id: "cap-1".to_string(),
            tool_server: "srv".to_string(),
            tool_name: "tool".to_string(),
            action,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash,
            policy_hash: crate::sha256_hex(b"policy"),
            evidence: Vec::new(),
            metadata: Some(metadata),
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: kp.public_key().id(),
            subject: None,
        };
        sign_receipt(body, kp)
    }

    fn good_nonce(receipt: &ChioReceipt) -> ExecutionNonce {
        ExecutionNonce {
            schema: CHIO_EXECUTION_NONCE_SCHEMA.to_string(),
            nonce_id: "nonce-1".to_string(),
            issued_at: 1,
            expires_at: 61,
            bound_to: NonceBinding {
                subject_id: "subject-1".to_string(),
                request_id: "req-1".to_string(),
                capability_id: receipt.capability_id.clone(),
                tool_server: receipt.tool_server.clone(),
                tool_name: receipt.tool_name.clone(),
                parameter_hash: receipt.action.parameter_hash.clone(),
            },
            reserved_hold_id: BudgetAuthorityReceiptRef::from_receipt(receipt)
                .map(|budget| budget.hold_id),
            reserving_request_id: Some("req-1".to_string()),
        }
    }

    fn sign_nonce(nonce: ExecutionNonce, dispatch: &Keypair) -> SignedExecutionNonce {
        let signer = RoleSigner::new(AuthorityRole::Dispatch, Shared::new(dispatch.clone()));
        let (outcome, _) = sign_wrapped_for_identity(
            &signer,
            &dispatch.public_key(),
            CHIO_EXECUTION_NONCE_SCHEMA,
            &nonce,
        )
        .unwrap();
        SignedExecutionNonce {
            nonce,
            signature: outcome.signature,
        }
    }

    fn check_spend(
        receipt: &ChioReceipt,
        receipt_key: PublicKey,
        nonce: ExecutionNonce,
    ) -> Result<(), NotAuthoritativeReason> {
        let dispatch = Keypair::generate();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, receipt_key),
            (AuthorityRole::Dispatch, dispatch.public_key()),
        ])
        .unwrap();
        is_authoritative_spend_receipt(
            receipt,
            &keys,
            &dispatch.public_key().id(),
            &sign_nonce(nonce, &dispatch),
        )
    }

    #[test]
    fn crossed_missing_and_misresolved_keys_are_rejected() {
        let issuer = Keypair::generate();
        let dispatch = Keypair::generate();
        let receipt = authoritative_receipt(&issuer);
        let nonce = sign_nonce(good_nonce(&receipt), &dispatch);
        let dispatch_id = dispatch.public_key().id();
        let denied = Err(NotAuthoritativeReason::SignerNotAdmitted);
        let receipt_pin = (AuthorityRole::Receipt, issuer.public_key());
        let dispatch_pin = (AuthorityRole::Dispatch, dispatch.public_key());
        for pins in [
            vec![receipt_pin],
            vec![dispatch_pin],
            vec![
                (AuthorityRole::Receipt, dispatch.public_key()),
                (AuthorityRole::Dispatch, issuer.public_key()),
            ],
        ] {
            let keys = DisjointRoleKeys::from_pins(pins).unwrap();
            assert_eq!(
                is_authoritative_spend_receipt(&receipt, &keys, &dispatch_id, &nonce),
                denied
            );
        }

        // This resolver deliberately ignores the requested id. Both artifacts
        // can still verify when the resolver substitutes an unselected key.
        struct Unchecked(PublicKey, PublicKey);
        impl RoleKeyResolver for Unchecked {
            fn resolve(&self, role: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
                match role {
                    AuthorityRole::Receipt => Some(self.0.clone()),
                    AuthorityRole::Dispatch => Some(self.1.clone()),
                    _ => None,
                }
            }
        }
        let unrelated = Keypair::generate().public_key();
        let keys = Unchecked(unrelated.clone(), dispatch.public_key());
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &dispatch_id, &nonce),
            denied
        );
        let keys = Unchecked(issuer.public_key(), dispatch.public_key());
        let other_id = unrelated.id();
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &other_id, &nonce),
            denied
        );

        // Even two valid signatures under a single key are not sufficient.
        let shared = Unchecked(issuer.public_key(), issuer.public_key());
        let shared_nonce = sign_nonce(good_nonce(&receipt), &issuer);
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &shared, &receipt.signer, &shared_nonce),
            denied
        );
    }

    #[test]
    fn nonce_signature_invalid_under_the_selected_dispatch_key() {
        let issuer = Keypair::generate();
        let current = Keypair::generate();
        let previous = Keypair::generate();
        let receipt = authoritative_receipt(&issuer);
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, issuer.public_key()),
            (AuthorityRole::Dispatch, current.public_key()),
            (AuthorityRole::Dispatch, previous.public_key()),
        ])
        .unwrap();
        let selected = current.public_key().id();
        for other in [&issuer, &previous] {
            let nonce = sign_nonce(good_nonce(&receipt), other);
            assert!(nonce.verify_signed_by(&other.public_key()));
            assert_eq!(
                is_authoritative_spend_receipt(&receipt, &keys, &selected, &nonce),
                Err(NotAuthoritativeReason::NonceSignatureInvalid)
            );
        }
        let mut nonce = sign_nonce(good_nonce(&receipt), &current);
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &selected, &nonce),
            Ok(())
        );
        nonce.nonce.expires_at += 1;
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &selected, &nonce),
            Err(NotAuthoritativeReason::NonceSignatureInvalid)
        );
    }

    #[test]
    fn authoritative_receipt_with_bound_nonce_passes() {
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(check_spend(&receipt, kp.public_key(), nonce), Ok(()));
        let resigned = resign_receipt(receipt.body(), &kp);
        assert_eq!(resigned.id, receipt.id);
        assert_eq!(resigned.metadata, receipt.metadata);
        assert_eq!(
            check_spend(&resigned, kp.public_key(), good_nonce(&receipt)),
            Ok(())
        );
    }

    #[test]
    fn spend_rejects_valid_dispatch_wrapper_with_wrong_inner_schema() {
        let kp = Keypair::generate();
        let dispatch = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, kp.public_key()),
            (AuthorityRole::Dispatch, dispatch.public_key()),
        ])
        .unwrap();
        let dispatch_key = dispatch.public_key();
        let mut body = good_nonce(&receipt);
        let valid = sign_nonce(body.clone(), &dispatch);
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &dispatch_key.id(), &valid),
            Ok(())
        );
        body.schema = "chio.execution_nonce.v2".to_string();
        let invalid = sign_nonce(body, &dispatch);
        crate::crypto::verify_wrapped(
            &dispatch_key,
            CHIO_EXECUTION_NONCE_SCHEMA,
            &invalid.nonce,
            &invalid.signature,
        )
        .unwrap();
        assert!(!invalid.verify_signed_by(&dispatch_key));
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &dispatch_key.id(), &invalid),
            Err(NotAuthoritativeReason::NonceSignatureInvalid)
        );
    }

    #[test]
    fn signed_spend_requires_allow_and_an_explicit_nonce_link() {
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let mut denied = receipt.body();
        denied.decision = Some(Decision::Deny {
            reason: "blocked".to_string(),
            guard: "policy".to_string(),
        });
        let denied = resign_receipt(denied, &kp);
        assert_eq!(
            check_spend(&denied, kp.public_key(), good_nonce(&receipt)),
            Err(NotAuthoritativeReason::NotAllowDecision)
        );

        let mut unlinked = receipt.body();
        let block = unlinked.metadata.as_mut().unwrap()["budget_authority"]
            .as_object_mut()
            .unwrap();
        assert!(block.remove("execution_nonce_id").is_some());
        let unlinked = resign_receipt(unlinked, &kp);
        assert_eq!(
            check_spend(&unlinked, kp.public_key(), good_nonce(&receipt)),
            Err(NotAuthoritativeReason::NonceLinkMissing)
        );
    }

    #[test]
    fn spend_rejects_matching_empty_nonce_ids_under_two_valid_signatures() {
        let kp = Keypair::generate();
        let dispatch = Keypair::generate();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, kp.public_key()),
            (AuthorityRole::Dispatch, dispatch.public_key()),
        ])
        .unwrap();
        let mut body = authoritative_receipt(&kp).body();
        body.metadata.as_mut().unwrap()["budget_authority"]["execution_nonce_id"] =
            serde_json::json!("");
        let receipt = resign_receipt(body, &kp);
        let mut nonce = good_nonce(&receipt);
        nonce.nonce_id.clear();
        let signed = sign_nonce(nonce, &dispatch);
        assert!(signed.verify_signed_by(&dispatch.public_key()));
        let budget = BudgetAuthorityReceiptRef::from_receipt(&receipt).unwrap();
        assert_eq!(
            budget.execution_nonce_id.as_deref(),
            Some(signed.nonce_id())
        );
        assert_eq!(signed.reserved_hold_id(), Some(budget.hold_id.as_str()));
        assert_eq!(
            is_authoritative_spend_receipt(&receipt, &keys, &dispatch.public_key().id(), &signed),
            Err(NotAuthoritativeReason::NonceLinkMissing)
        );
    }

    #[test]
    fn spend_rejects_independently_signed_call_binding_changes() {
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        for field in ["tool_server", "tool_name", "parameter_hash"] {
            let mut nonce = good_nonce(&receipt);
            match field {
                "tool_server" => nonce.bound_to.tool_server.push_str("-other"),
                "tool_name" => nonce.bound_to.tool_name.push_str("-other"),
                _ => nonce.bound_to.parameter_hash = crate::sha256_hex(b"other"),
            }
            assert_eq!(
                check_spend(&receipt, kp.public_key(), nonce),
                Err(NotAuthoritativeReason::NonceBindingMismatch { field })
            );
        }
    }

    #[test]
    fn signed_spend_cannot_substitute_parameters_under_the_reserved_hash() {
        let kp = Keypair::generate();
        let original = authoritative_receipt(&kp);
        let nonce = good_nonce(&original);
        let mut body = original.body();
        body.id.clear();
        body.action.parameters = serde_json::json!({"x": 2});
        let changed = sign_receipt(body, &kp);
        assert_eq!(nonce.bound_to.parameter_hash, changed.action.parameter_hash);
        // The signature binds parameter_hash, not the parameters, so receipt
        // verification refuses the substituted parameters before any nonce
        // binding is compared.
        assert!(matches!(
            changed.verify_signature(&kp.public_key()),
            Err(crate::error::Error::ReceiptParameterHashMismatch)
        ));
        assert_eq!(
            check_spend(&changed, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::ReceiptSignatureInvalid)
        );
    }

    #[test]
    fn nonce_reserving_a_different_hold_is_rejected() {
        // The presented nonce is signed, its id links the receipt, and its call
        // binding matches, but it cryptographically reserved a DIFFERENT hold
        // than the one this receipt committed. The receipt is authoritative for
        // the hold the nonce reserved, not for this one, so it must be rejected
        // even though every other conjunct holds.
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let mut nonce = good_nonce(&receipt);
        nonce.reserved_hold_id = Some("budget-hold:attacker:cap-1:0".to_string());
        assert_eq!(
            check_spend(&receipt, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::ReservedHoldMismatch)
        );
    }

    #[test]
    fn nonce_reserving_the_committed_hold_passes() {
        // A reconcile-by-nonce nonce names exactly the committed hold id.
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(
            nonce.reserved_hold_id.as_deref(),
            Some("budget-hold:req-1:cap-1:0")
        );
        assert_eq!(check_spend(&receipt, kp.public_key(), nonce), Ok(()));
    }

    #[test]
    fn nonce_without_reserved_hold_is_permitted() {
        // Non-reserving allow paths (single-shot mediated spend, strict-retry
        // completion) mint a nonce that names no reserved hold and bind it to
        // the receipt through the nonce-id link alone. Such a nonce stays
        // authoritative: the reserved-hold cross-binding only constrains a nonce
        // that DOES claim a reserved hold.
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        let mut nonce = good_nonce(&receipt);
        nonce.reserved_hold_id = None;
        nonce.reserving_request_id = None;
        assert_eq!(check_spend(&receipt, kp.public_key(), nonce), Ok(()));
    }

    #[test]
    fn mediated_spend_profile_absent_is_rejected() {
        // A reconciled receipt carrying budget_authority + nonce link but no
        // pinned mediated_spend profile must not be accepted as authoritative.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        if let Some(obj) = receipt
            .metadata
            .as_mut()
            .and_then(|m| m.get_mut("budget_authority"))
            .and_then(|b| b.as_object_mut())
        {
            obj.remove("mediated_spend");
        }
        let receipt = resign_receipt(receipt.body(), &kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(
            check_spend(&receipt, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::MissingOrWrongMediatedSpendProfile)
        );
    }

    #[test]
    fn mediated_spend_profile_mismatch_is_rejected() {
        // A different (or unversioned) contract shape must not satisfy a
        // consumer pinned to the frozen profile.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        if let Some(obj) = receipt
            .metadata
            .as_mut()
            .and_then(|m| m.get_mut("budget_authority"))
            .and_then(|b| b.get_mut("mediated_spend"))
            .and_then(|b| b.as_object_mut())
        {
            obj.insert(
                "profile".to_string(),
                serde_json::json!("chio.mediated_spend.v9"),
            );
        }
        let receipt = resign_receipt(receipt.body(), &kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(
            check_spend(&receipt, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::MissingOrWrongMediatedSpendProfile)
        );
    }

    #[test]
    fn r1_forged_mediated_label_without_budget_authority_is_rejected() {
        // A trusted signer stamps advisory content as Mediated with zero budget movement.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        // Strip the budget_authority metadata but keep the Mediated label. The
        // trusted signer re-signs the stripped body, so the rejection is the
        // structural one and not the signature precondition.
        receipt.metadata = Some(serde_json::json!({}));
        let receipt = resign_receipt(receipt.body(), &kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(
            check_spend(&receipt, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::MissingBudgetAuthority)
        );
    }

    #[test]
    fn tampered_receipt_body_with_admitted_key_is_rejected() {
        // A client holding a legitimately signed execution nonce cannot forge a
        // spend receipt: inflating a signed budget field without re-signing must
        // be rejected even though the Receipt key is admitted and every
        // structural field still checks out.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        if let Some(metadata) = receipt.metadata.as_mut() {
            metadata["budget_authority"]["terminal"]["realized_spend_units"] =
                serde_json::json!(9_999);
        }
        let nonce = good_nonce(&receipt);
        assert_eq!(
            check_spend(&receipt, kp.public_key(), nonce),
            Err(NotAuthoritativeReason::ReceiptSignatureInvalid)
        );

        // The untampered, correctly-signed receipt still passes.
        let receipt = authoritative_receipt(&kp);
        let nonce = good_nonce(&receipt);
        assert_eq!(check_spend(&receipt, kp.public_key(), nonce), Ok(()));
    }

    #[test]
    fn guarantee_level_rank_ordering() {
        // Unknown strings rank 0 (fail-closed: treated as weakest).
        assert_eq!(guarantee_level_rank("advisory_posthoc"), 0);
        assert_eq!(guarantee_level_rank("unknown_level"), 0);
        assert_eq!(guarantee_level_rank("single_node_atomic"), 1);
        assert_eq!(guarantee_level_rank("partition_escrowed"), 2);
        assert_eq!(guarantee_level_rank("ha_linearizable"), 3);
        // Ordering is strictly monotone across all four levels.
        assert!(
            guarantee_level_rank("advisory_posthoc") < guarantee_level_rank("single_node_atomic")
        );
        assert!(
            guarantee_level_rank("single_node_atomic") < guarantee_level_rank("partition_escrowed")
        );
        assert!(
            guarantee_level_rank("partition_escrowed") < guarantee_level_rank("ha_linearizable")
        );
    }

    #[test]
    fn guarantee_floor_passes_when_at_or_above_minimum() {
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        // Base receipt carries "single_node_atomic". Same level must pass.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "single_node_atomic"),
            Ok(())
        );
        // Weaker floor also passes.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "advisory_posthoc"),
            Ok(())
        );
    }

    #[test]
    fn guarantee_floor_fails_when_below_minimum() {
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        // Base receipt carries "single_node_atomic"; a stronger floor rejects it.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "ha_linearizable"),
            Err(NotAuthoritativeReason::GuaranteeLevelBelowFloor {
                minimum: "ha_linearizable".to_string(),
                actual: "single_node_atomic".to_string(),
            })
        );
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "partition_escrowed"),
            Err(NotAuthoritativeReason::GuaranteeLevelBelowFloor {
                minimum: "partition_escrowed".to_string(),
                actual: "single_node_atomic".to_string(),
            })
        );
    }

    #[test]
    fn guarantee_floor_with_unrecognized_minimum_is_rejected() {
        // A misspelled or unversioned operator floor must fail closed rather
        // than silently ranking as the weakest level and admitting everything.
        let kp = Keypair::generate();
        let receipt = authoritative_receipt(&kp);
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "ha_lienarizable"),
            Err(NotAuthoritativeReason::UnknownGuaranteeFloor {
                minimum: "ha_lienarizable".to_string(),
            })
        );
        // An unrecognized floor fails closed even when the receipt would clear a
        // valid floor at the same intended strength.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "linearizable"),
            Err(NotAuthoritativeReason::UnknownGuaranteeFloor {
                minimum: "linearizable".to_string(),
            })
        );
    }

    #[test]
    fn receipt_with_unrecognized_guarantee_level_is_rejected() {
        // A receipt whose own guarantee level is an unrecognized string must
        // fail closed, even against the weakest valid floor. Without an explicit
        // recognized-level check the unrecognized level ranks 0 and the
        // `advisory_posthoc` floor also ranks 0, so `0 < 0 == false` would let
        // the malformed truthfulness claim pass as authoritative.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        if let Some(obj) = receipt
            .metadata
            .as_mut()
            .and_then(|m| m.get_mut("budget_authority"))
            .and_then(|b| b.as_object_mut())
        {
            obj.insert(
                "guarantee_level".to_string(),
                serde_json::json!("single_node_atmoic"),
            );
        }
        let receipt = resign_receipt(receipt.body(), &kp);
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "advisory_posthoc"),
            Err(NotAuthoritativeReason::UnknownGuaranteeLevel {
                actual: "single_node_atmoic".to_string(),
            })
        );
        // A recognized level at or above the floor still passes.
        let recognized = authoritative_receipt(&kp);
        assert_eq!(
            receipt_meets_guarantee_floor(&recognized, "advisory_posthoc"),
            Ok(())
        );
        assert_eq!(
            receipt_meets_guarantee_floor(&recognized, "single_node_atomic"),
            Ok(())
        );
    }

    #[test]
    fn r4_receipt_claiming_ha_linearizable_fails_single_node_operator_floor() {
        // HaLinearizable is a labeled claim; a single-node store must not be
        // accepted where the operator requires linearizable, and a receipt must
        // not claim a level above the backing store.
        let kp = Keypair::generate();
        let mut receipt = authoritative_receipt(&kp);
        // Operator floor is ha_linearizable; the receipt is single_node_atomic.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "ha_linearizable"),
            Err(NotAuthoritativeReason::GuaranteeLevelBelowFloor {
                minimum: "ha_linearizable".to_string(),
                actual: "single_node_atomic".to_string(),
            })
        );
        // A single_node floor accepts the single_node receipt.
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "single_node_atomic"),
            Ok(())
        );
        // A forged higher claim still ranks correctly once re-signed.
        if let Some(obj) = receipt
            .metadata
            .as_mut()
            .and_then(|m| m.get_mut("budget_authority"))
            .and_then(|b| b.as_object_mut())
        {
            obj.insert(
                "guarantee_level".to_string(),
                serde_json::json!("ha_linearizable"),
            );
        }
        let receipt = resign_receipt(receipt.body(), &kp);
        assert_eq!(
            receipt_meets_guarantee_floor(&receipt, "ha_linearizable"),
            Ok(())
        );
    }

    /// Table-driven negative tests for security-critical rejection reasons.
    /// Each case mutates one field at a time from a valid baseline receipt.
    /// The full a-f conformance matrix is a later task; this covers the
    /// rejection paths most likely to mask a bypass.
    #[test]
    fn security_critical_rejections() {
        let kp = Keypair::generate();
        let other_kp = Keypair::generate();
        let base = authoritative_receipt(&kp);

        struct Case {
            name: &'static str,
            patch_receipt: Box<dyn Fn(&mut ChioReceipt)>,
            patch_nonce: Box<dyn Fn(&mut ExecutionNonce)>,
            admitted: PublicKey,
            expected: NotAuthoritativeReason,
        }

        let cases: Vec<Case> = vec![
            Case {
                name: "signer_not_admitted",
                patch_receipt: Box::new(|_| {}),
                patch_nonce: Box::new(|_| {}),
                admitted: other_kp.public_key(),
                expected: NotAuthoritativeReason::SignerNotAdmitted,
            },
            Case {
                name: "hold_not_reconciled",
                patch_receipt: Box::new(|r| {
                    if let Some(m) = r.metadata.as_mut() {
                        m["budget_authority"]["terminal"]["disposition"] =
                            serde_json::json!("released");
                    }
                }),
                patch_nonce: Box::new(|_| {}),
                admitted: kp.public_key(),
                expected: NotAuthoritativeReason::HoldNotReconciled,
            },
            Case {
                name: "exposure_not_committed",
                patch_receipt: Box::new(|r| {
                    if let Some(m) = r.metadata.as_mut() {
                        m["budget_authority"]["authorize"]["exposure_units"] =
                            serde_json::json!(0_u64);
                    }
                }),
                patch_nonce: Box::new(|_| {}),
                admitted: kp.public_key(),
                expected: NotAuthoritativeReason::ExposureNotCommitted,
            },
            Case {
                name: "nonce_link_mismatch",
                patch_receipt: Box::new(|_| {}),
                patch_nonce: Box::new(|n| {
                    n.nonce_id = "wrong-nonce-id".to_string();
                }),
                admitted: kp.public_key(),
                expected: NotAuthoritativeReason::NonceLinkMismatch,
            },
            Case {
                name: "nonce_binding_mismatch_capability",
                patch_receipt: Box::new(|_| {}),
                patch_nonce: Box::new(|n| {
                    n.bound_to.capability_id = "wrong-cap".to_string();
                }),
                admitted: kp.public_key(),
                expected: NotAuthoritativeReason::NonceBindingMismatch {
                    field: "capability_id",
                },
            },
        ];

        for case in &cases {
            let mut receipt = base.clone();
            let mut nonce = good_nonce(&base);
            (case.patch_receipt)(&mut receipt);
            (case.patch_nonce)(&mut nonce);
            // Re-sign after mutating the body so each structural rejection is
            // exercised with a valid signature rather than masked by the
            // signature precondition.
            let receipt = resign_receipt(receipt.body(), &kp);
            assert_eq!(
                check_spend(&receipt, case.admitted.clone(), nonce),
                Err(case.expected.clone()),
                "case: {}",
                case.name,
            );
        }
    }
}
