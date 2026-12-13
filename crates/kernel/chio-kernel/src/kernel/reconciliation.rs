//! Reconcile-by-nonce: the entry point where a mediated pre-execution
//! authorization becomes an authoritative spend.
//!
//! The mediated `/v1/evaluate` route reserves a durable budget hold at the
//! worst-case cost and mints a signed execution nonce bound to that hold
//! (`reserved_hold_id`). The caller executes the real tool downstream at a
//! server that shares the budget store, then presents the nonce back here with
//! the measured realized cost. This module settles the exact reserved hold at
//! that realized cost, releases the reserved-minus-realized difference back to
//! the grant, and signs a completed, authoritative mediated-spend receipt.
//!
//! It also exposes the reserved-hold TTL reaper: a wrapper that settles expired,
//! unreconciled reserved holds at their reserved worst-case (forfeit). The TTL
//! deadline itself is stamped from the minted nonce's exact expiry at reserve
//! time, so a hold never expires before its own nonce. Fail-closed on the money
//! path.

use chio_core_types::crypto::AuthorityRole;
use chio_kernel_core::VerifiedCapability;
use chio_log_redact::redacted;
use std::sync::{Mutex, OnceLock};

use super::authorities::KernelAuthoritySnapshot;

use super::*;

use crate::budget_store::{
    BudgetCaptureInvocationRequest, BudgetEventAuthority, BudgetHoldSnapshot,
    BudgetInvocationCaptureDecision, BudgetReconcileHoldRequest,
};
use crate::execution_nonce::{
    consume_execution_nonce, verify_execution_nonce_without_consume, ExecutionNonce,
    SignedExecutionNonce,
};

/// Canonical inert currency stamped onto the signed receipt for a zero-exposure
/// invocation reconcile. Such a reserve carries no reserved currency, so its
/// realized currency is never validated (see step 3); using this fixed,
/// attacker-uncontrollable value keeps an unchecked caller-supplied string off
/// the signed artifact while still marking the receipt as carrying no monetary
/// envelope.
const INVOCATION_RECONCILE_RECEIPT_CURRENCY: &str = "";

/// The request ID indexes a single kernel-owned issuance. Neither the bearer
/// nonce nor a reopened budget row contains the verified capability or the
/// original selection. A standalone hold surviving a restart stays reserved
/// until forfeiture. Durable caller operations use their own recovery protocol.
#[derive(Default)]
pub(super) struct MediatedReservations {
    entries: Mutex<HashMap<String, Arc<MediatedReservation>>>,
}

struct MediatedReservation {
    snapshot: Arc<KernelAuthoritySnapshot>,
    verified: VerifiedCapability,
    grant_index: usize,
    hold_id: String,
    exposure: u64,
    budget_total: Option<u64>,
    currency: String,
    authority: BudgetEventAuthority,
    issued: OnceLock<ExecutionNonce>,
}

/// Reserve capacity before taking credentials or capturing a prepayment. A
/// cancelled or failed attempt releases its slot without touching a replacement.
pub(super) struct PendingMediatedReservation<'a> {
    registry: &'a MediatedReservations,
    request: &'a ToolCallRequest,
    original: Arc<MediatedReservation>,
}

impl PendingMediatedReservation<'_> {
    /// Only the minting operation holds this handle. Record its unsigned body
    /// after stamping the hold. Signature bytes are never the nonce identity.
    pub(super) fn publish(self, nonce: &SignedExecutionNonce) -> Result<(), KernelError> {
        if nonce.reserving_request_id() != Some(self.request.request_id.as_str())
            || nonce.reserved_hold_id() != Some(self.original.hold_id.as_str())
            || nonce.nonce.bound_to.request_id != self.request.request_id
            || nonce.nonce.bound_to.tool_server != self.request.server_id
            || nonce.nonce.bound_to.tool_name != self.request.tool_name
            || nonce.nonce.bound_to.capability_id != self.original.verified.id()
            || nonce.nonce.bound_to.subject_id != self.original.verified.subject().to_hex()
        {
            return Err(KernelError::Internal(
                "issued nonce differs from the original reservation".into(),
            ));
        }
        self.original
            .issued
            .set(nonce.nonce.clone())
            .map_err(|_| KernelError::Internal("reservation already has an issued nonce".into()))
    }
}

impl Drop for PendingMediatedReservation<'_> {
    fn drop(&mut self) {
        if self.original.issued.get().is_none() {
            self.registry
                .remove(&self.request.request_id, &self.original);
        }
    }
}

impl MediatedReservations {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<MediatedReservation>>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn remove(&self, request_id: &str, original: &Arc<MediatedReservation>) {
        let mut entries = self.entries();
        if entries
            .get(request_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, original))
        {
            entries.remove(request_id);
        }
    }

    fn original(
        &self,
        presented: &SignedExecutionNonce,
        active: &KernelAuthoritySnapshot,
    ) -> Result<Arc<MediatedReservation>, KernelError> {
        let missing = || {
            KernelError::Internal("execution nonce lacks its original mediated reservation".into())
        };
        let request_id = presented.reserving_request_id().ok_or_else(missing)?;
        let original = self
            .entries()
            .get(request_id)
            .cloned()
            .ok_or_else(missing)?;
        if original.issued.get() != Some(&presented.nonce) {
            return Err(missing());
        }
        // A verification-only key cannot replace either active slot. Check IDs
        // and full enrolled bytes, then use only the original for this attempt.
        let snapshot = original.snapshot.as_ref();
        for role in [AuthorityRole::Dispatch, AuthorityRole::Receipt] {
            let selected = snapshot
                .authorities()
                .slot_keys()
                .find(|(slot, _)| *slot == role)
                .map(|(_, key)| key)
                .ok_or_else(missing)?;
            if !snapshot.matches_active_key(role, selected)
                || !active.matches_active_key(role, selected)
            {
                return Err(KernelError::OperationConflict {
                    operation_id: request_id.to_owned(),
                });
            }
        }
        Ok(original)
    }
}

impl ChioKernel {
    pub(super) fn require_local_mediated_scope(&self, request_id: &str) -> Result<(), KernelError> {
        if !self.execution_nonce_required()
            || self.has_durable_admission_store()
            || self
                .receipt_tenant_id_for_request(Some(request_id))
                .is_some()
            || current_scoped_receipt_tenant_id().is_some()
            || self
                .receipt_session_anchor_for_request(Some(request_id))
                .is_some()
        {
            return Err(KernelError::InvalidConstraint(
                "standalone mediation requires local scope and strict execution nonces".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn reserve_mediated_authority<'a>(
        &'a self,
        request: &'a ToolCallRequest,
        snapshot: &Arc<KernelAuthoritySnapshot>,
        verified: &VerifiedCapability,
        grant_index: usize,
        mutation: &PreExecutionBudgetMutation,
        now: u64,
    ) -> Result<Option<PendingMediatedReservation<'a>>, KernelError> {
        if matches!(mutation, PreExecutionBudgetMutation::None) {
            return Ok(None);
        }
        if self.has_durable_admission_store()
            || !verified.matches_verified_token_body(&request.capability)
            || !self.execution_nonce_required()
            || self.execution_nonce_store.is_none()
        {
            return Err(KernelError::InvalidConstraint(
                "mediated reservation requires a verified standalone nonce preflight".into(),
            ));
        }
        // Strict preflight uses a physical hold even for invocation-only
        // grants. A replayed budget event cannot establish fresh issuance.
        let charge = mutation.durable_hold_result().ok_or_else(|| {
            KernelError::InvalidConstraint("mediated reservation lacks its original hold".into())
        })?;
        super::validation::ensure_fresh_budget_cleanup_custody(charge)?;
        let authority = charge
            .authorize_metadata
            .authority
            .as_ref()
            .ok_or_else(|| {
                KernelError::InvalidConstraint(
                    "mediated reservation lacks its budget authority".into(),
                )
            })?;
        authority.validate()?;
        if charge.grant_index != grant_index || charge.budget_hold_id.is_empty() {
            return Err(KernelError::InvalidConstraint(
                "mediated reservation differs from the admitted hold".into(),
            ));
        }
        let now =
            i64::try_from(now).map_err(|_| chio_security_types::clock::ClockError::Overflow)?;
        let capacity = self
            .execution_nonce_config
            .as_ref()
            .map_or(0, |config| config.nonce_store_capacity);
        let registry = &self.mediated_reservations;
        let mut entries = registry.entries();
        if entries.len() >= capacity || entries.contains_key(&request.request_id) {
            entries.retain(|_, entry| {
                entry
                    .issued
                    .get()
                    .is_none_or(|issued| issued.expires_at > now)
            });
        }
        if entries.len() >= capacity || entries.contains_key(&request.request_id) {
            return Err(KernelError::InvalidConstraint(
                "mediated nonce reservation is full or already pending".into(),
            ));
        }
        entries
            .try_reserve(1)
            .map_err(|_| KernelError::Overloaded {
                resource: crate::OverloadResource::Allocation,
            })?;
        let original = Arc::new(MediatedReservation {
            snapshot: Arc::clone(snapshot),
            verified: verified.clone(),
            grant_index,
            hold_id: charge.budget_hold_id.clone(),
            exposure: charge.cost_charged,
            budget_total: charge.budget_total,
            currency: charge.currency.clone(),
            authority: authority.clone(),
            issued: OnceLock::new(),
        });
        entries.insert(request.request_id.clone(), Arc::clone(&original));
        Ok(Some(PendingMediatedReservation {
            registry,
            request,
            original,
        }))
    }

    /// Settle every expired, unreconciled reserved budget hold at its reserved
    /// worst-case, forfeiting the reserved amount to realized spend. In the
    /// two-phase reserve/reconcile flow the only evidence a spend occurred is the
    /// caller's reconcile; an expired-and-unreconciled hold may correspond to a
    /// call that executed and spent, so releasing it would under-count real spend
    /// and fail open for a cumulative spend cap. Self-healing and fail-closed: a
    /// still-valid reserved hold and any reconciled/reversed/released hold are
    /// never touched, and a settled hold is idempotent under repeated reaps.
    /// Returns the number of holds settled. The sidecar drives this on a timer
    /// (startup wiring is a later task); this method is the reachable primitive.
    pub fn reap_expired_reserved_budget_holds(
        &self,
        now_unix_secs: i64,
    ) -> Result<usize, KernelError> {
        // Reserved holds this reap will settle (open, past their reserved expiry)
        // still hold their delegated child's sibling-sum share admitted. Capture
        // that set before settling so the parent's headroom is released once, and
        // only, for the holds the store actually forfeits. The predicate mirrors
        // the store reaper's contract (open + reserved_until <= now).
        let tracked = self.tracked_reserved_sibling_hold_ids();
        let (expiring, already_closed) = self.with_budget_store(|store| {
            let mut expiring = Vec::new();
            let mut already_closed = Vec::new();
            for hold_id in &tracked {
                match store.get_budget_hold(hold_id)? {
                    Some(hold)
                        if hold.disposition.is_open()
                            && hold
                                .reserved_until
                                .is_some_and(|until| until <= now_unix_secs) =>
                    {
                        expiring.push(hold_id.clone());
                    }
                    Some(hold) if !hold.disposition.is_open() => {
                        already_closed.push(hold_id.clone());
                    }
                    None => already_closed.push(hold_id.clone()),
                    Some(_) => {}
                }
            }
            Ok((expiring, already_closed))
        })?;
        for hold_id in already_closed {
            self.release_reserved_sibling_share_for_hold(&hold_id);
        }
        // Run the store reap but do NOT propagate its error yet. If the store
        // settled some holds before failing partway through the sweep, those
        // closed holds' sibling shares must still be released, or a closed hold's
        // admitted share leaks (the next sweep no longer sees it as open) and
        // wrongly denies valid sibling reservations until restart.
        let reap_result =
            self.with_budget_store(|store| Ok(store.reap_expired_reserved_holds(now_unix_secs)?));

        // Release the sibling share for exactly those expiring holds the store
        // actually closed. Re-query each hold's disposition: a hold now closed or
        // missing was forfeited, so its share is freed; a hold still open was not
        // settled by the store, so its share is retained. Fail-closed on the
        // re-query itself: a hold whose disposition cannot be read keeps its share
        // held, so a read error never frees a share for a still-open hold.
        for hold_id in &expiring {
            let closed = match self.with_budget_store(|store| Ok(store.get_budget_hold(hold_id)?)) {
                Ok(Some(hold)) => !hold.disposition.is_open(),
                Ok(None) => true,
                Err(_) => false,
            };
            if closed {
                self.release_reserved_sibling_share_for_hold(hold_id);
            }
        }

        // Propagate any store reap error only after the settled holds' shares are
        // released.
        let settled = reap_result?;
        self.mediated_reservations.entries().retain(|_, entry| {
            entry
                .issued
                .get()
                .is_none_or(|issued| issued.expires_at > now_unix_secs)
        });
        Ok(settled)
    }

    /// Reconcile the reserved budget hold named by a presented execution nonce
    /// at its measured realized cost, producing an authoritative mediated-spend
    /// receipt. Fail-closed at every step.
    ///
    /// Order of checks:
    /// 1. The presented `arguments` must hash to the nonce's bound parameter
    ///    hash (the caller must have executed the exact call the nonce authorizes).
    /// 2. The nonce must match the retained local issuance and reserved hold.
    ///    Dispatch and Receipt must still be active under their original keys.
    /// 3. The realized currency must equal the currency the grant/hold was
    ///    authorized in. This is checked BEFORE the nonce is consumed, so a
    ///    mismatch is rejected fail-closed without burning the nonce or settling,
    ///    and an unchecked caller-supplied currency never reaches a signed receipt.
    /// 4. The nonce is verified (schema, expiry, original Dispatch signature,
    ///    and that it has not already been consumed) but is NOT yet marked
    ///    consumed. A forged or tampered nonce fails the signature check; an
    ///    previously settled nonce has no live reservation. Neither is marked.
    /// 5. The named hold must still be open. A missing or already-closed hold is
    ///    rejected. This open-to-closed settle is the mutual-exclusion point: two
    ///    concurrent presentations of the same nonce cannot both settle because
    ///    the store closes the hold atomically (the second finds it closed and is
    ///    rejected here), so deferring the nonce mark opens no double-settle window.
    /// 6. The hold is settled at `min(realized_cost, reserved)` -- realized cost
    ///    is CLAMPED to the reserved worst-case, since the payer never authorized
    ///    more than the reserved envelope. A realized cost of zero settles the
    ///    hold at zero, releasing the entire reserved amount back to the grant.
    /// 7. The nonce is marked consumed (single-use replay) ONLY after the settle
    ///    succeeds. A transient store error at step 6 therefore leaves the nonce
    ///    unconsumed, so the caller can re-present the same signed nonce and settle
    ///    at realized cost instead of forfeiting the reservation. Once the hold is
    ///    closed a replay is already rejected at step 5, so marking after
    ///    settlement is safe.
    /// 8. A completed allow receipt is signed with the reconciled hold lineage
    ///    and the nonce id, so `is_authoritative_spend_receipt` accepts it.
    pub fn reconcile_reserved_authorization_by_nonce(
        &self,
        presented_nonce: &SignedExecutionNonce,
        arguments: &serde_json::Value,
        realized_cost: &ToolInvocationCost,
    ) -> Result<ToolCallResponse, KernelError> {
        // (1) The caller must present the exact arguments the nonce authorized.
        // The nonce binding carries the signed parameter hash; comparing it to
        // the presented arguments ties the realized-cost claim to the signed call.
        let action = ToolCallAction::from_parameters(arguments.clone()).map_err(|e| {
            KernelError::ReceiptSigningFailed(format!(
                "failed to hash arguments for reconcile-by-nonce binding: {e}"
            ))
        })?;
        if action.parameter_hash != presented_nonce.nonce.bound_to.parameter_hash {
            return Err(KernelError::Internal(
                "reconcile-by-nonce arguments do not match the nonce parameter binding".to_string(),
            ));
        }

        // (2) The nonce must name a reserved hold. Read the signed hold id up
        // front so the caller-supplied realized currency can be validated against
        // the reserved grant currency BEFORE the nonce is verified and consumed.
        let reserved_hold_id = presented_nonce.reserved_hold_id().ok_or_else(|| {
            KernelError::Internal(
                "presented nonce does not name a reserved budget hold; nothing to reconcile"
                    .to_string(),
            )
        })?;
        let active = self.authority_snapshot();
        let original = self
            .mediated_reservations
            .original(presented_nonce, &active)?;
        let issued = original.issued.get().ok_or_else(|| {
            KernelError::Internal("execution nonce issuance is still pending".into())
        })?;
        let snapshot = original.snapshot.as_ref();
        let bound_capability_id = original.verified.id();
        let request_id = issued.bound_to.request_id.as_str();
        self.require_local_mediated_scope(request_id)?;

        // (3) Currency check (fail-closed): reject a realized currency that
        // differs from the currency the grant/hold was authorized in, before
        // settling or signing, so an unchecked caller-supplied currency is never
        // stamped onto a signed authoritative receipt. Doing this ahead of nonce
        // consumption means a mismatch does not burn the nonce (the caller can
        // retry with the correct currency). Defers to the signature check below
        // when the named hold is absent, so a forged/tampered nonce is still
        // rejected as a nonce error rather than masked by hold-not-found.
        self.with_budget_store(|store| {
            let Some(hold) = store.get_budget_hold(reserved_hold_id)? else {
                return Ok(());
            };
            if hold.authorized_exposure_units == 0 {
                return Ok(());
            }
            match hold.reserved_currency.as_deref() {
                Some(reserved) if reserved == realized_cost.currency => Ok(()),
                Some(reserved) => Err(KernelError::Internal(format!(
                    "reconcile-by-nonce realized currency `{}` does not match the reserved grant currency `{reserved}`",
                    realized_cost.currency
                ))),
                // A non-monetary invocation reservation carries zero exposure and
                // no currency, so there is no monetary envelope to validate; it
                // settles the invocation at zero. A monetary hold always records
                // its currency when reserved, so a missing currency alongside a
                // non-zero exposure is a corrupted reserved hold and stays
                // fail-closed.
                None => Err(KernelError::Internal(format!(
                    "reconcile-by-nonce cannot validate realized currency for reserved hold `{reserved_hold_id}`: no reserved grant currency recorded"
                ))),
            }
        })?;

        // (4) Verify against the binding retained at issuance and its selected
        // Dispatch key. Peek at replay state without consuming it until step 7.
        let store = self.execution_nonce_store.as_deref().ok_or_else(|| {
            KernelError::Internal(
                "execution nonce store is not installed; cannot reconcile by nonce".to_string(),
            )
        })?;
        let now_unix = self.read_authority_time()?.as_secs();
        let now = i64::try_from(now_unix)
            .map_err(|_| chio_security_types::clock::ClockError::Overflow)?;
        verify_execution_nonce_without_consume(
            presented_nonce,
            snapshot,
            &issued.bound_to,
            now,
            store,
        )
        .map_err(|error| {
            KernelError::Internal(format!("reconcile-by-nonce rejected the nonce: {error}"))
        })?;

        // (5)+(6) Look up the exact hold and reconcile it, all under one budget
        // store lock so the open-state check and the settle are atomic.
        let realized_units = realized_cost.units;
        let (hold, committed_before, reconcile, guarantee_level, budget_profile, metering_profile) =
            self.with_budget_store(|store| {
                let hold: BudgetHoldSnapshot =
                    store.get_budget_hold(reserved_hold_id)?.ok_or_else(|| {
                        KernelError::Internal(format!(
                            "reserved budget hold `{reserved_hold_id}` not found for reconcile-by-nonce"
                        ))
                    })?;
                if !hold.disposition.is_open() {
                    return Err(KernelError::Internal(format!(
                        "reserved budget hold `{reserved_hold_id}` is {} and cannot be reconciled",
                        hold.disposition.as_str()
                    )));
                }
                if hold.hold_id != reserved_hold_id
                    || hold.capability_id != bound_capability_id
                    || hold.grant_index != original.grant_index
                    || hold.reserved_until != Some(issued.expires_at)
                    || hold.authorized_exposure_units != original.exposure
                    || hold.reserved_budget_total != original.budget_total
                    || hold.remaining_exposure_units > original.exposure
                    || (original.exposure != 0
                        && (hold.reserved_currency.as_ref() != Some(&original.currency)
                            || realized_cost.currency != original.currency))
                    || hold.authority.as_ref() != Some(&original.authority)
                {
                    return Err(KernelError::Internal(format!(
                        "reserved budget hold `{reserved_hold_id}` does not match the original nonce reservation"
                    )));
                }

                let exposed = hold.remaining_exposure_units;
                // CLAMP: the payer authorized only the reserved worst-case.
                let realized = realized_units.min(exposed);
                let committed_before = match store.get_usage(&hold.capability_id, hold.grant_index)? {
                    Some(usage) => usage.committed_cost_units()?,
                    None => exposed,
                };
                let capture = store.capture_invocation_reservations(BudgetCaptureInvocationRequest {
                    capability_id: hold.capability_id.clone(),
                    grant_index: hold.grant_index,
                    hold_id: hold.hold_id.clone(),
                    event_id: format!("{}:capture-invocation", hold.hold_id),
                    trusted_time: None,
                    authority: hold.authority.clone(),
                })?;
                let capture = match capture {
                    BudgetInvocationCaptureDecision::Captured(mutation)
                    | BudgetInvocationCaptureDecision::AlreadyCaptured(mutation) => mutation,
                };
                let reconcile = if exposed == 0 {
                    capture
                } else {
                    store.reconcile_budget_hold(BudgetReconcileHoldRequest {
                        capability_id: hold.capability_id.clone(),
                        grant_index: hold.grant_index,
                        exposed_cost_units: exposed,
                        realized_spend_units: realized,
                        hold_id: Some(hold.hold_id.clone()),
                        event_id: Some(format!("{}:reconcile", hold.hold_id)),
                        authority: hold.authority.clone(),
                    })?
                };
                Ok((
                    hold,
                    committed_before,
                    reconcile,
                    store.budget_guarantee_level(),
                    store.budget_authority_profile(),
                    store.budget_metering_profile(),
                ))
            })?;

        // (7) The hold settled successfully and is now closed, so take the
        // single-use nonce mark. Deferring it to here means a transient store
        // error at the settle above left the nonce unconsumed, so the caller can
        // re-present the same signed nonce and settle at realized cost rather than
        // forfeiting the reservation. A consume failure now is non-fatal: the
        // settle is already irreversible and the closed hold alone rejects any
        // replay (a second presentation fails the open-hold check at step 5), so
        // log it and continue rather than deny a spend that truly committed.
        self.mediated_reservations.remove(request_id, &original);
        if let Err(error) = consume_execution_nonce(
            store,
            presented_nonce.nonce_id(),
            presented_nonce.expires_at(),
        ) {
            warn!(
                nonce_id = %presented_nonce.nonce_id(),
                hold_id = %hold.hold_id,
                reason = %redacted!(&error),
                "failed to mark the reconcile nonce consumed after an irreversible settlement; \
                 the closed hold still rejects any replay"
            );
        }

        // The reserved hold is now settled (closed), so release the sibling-sum
        // share it kept admitted, freeing the parent's headroom for a sibling.
        // Done before the receipt is built so a later signing error still frees
        // the headroom; a no-op for a root hold that never held a share.
        self.release_reserved_sibling_share_for_hold(reserved_hold_id);

        let exposed = hold.remaining_exposure_units;
        let realized = realized_units.min(exposed);

        // Currency stamped onto the signed receipt. A monetary hold validated the
        // realized currency against the reserved grant currency in step 3, so it is
        // safe to echo. A zero-exposure invocation reserve carries no reserved
        // currency and never validated the realized currency, so normalize it to the
        // inert value rather than land an unchecked caller-supplied string on a
        // signed artifact (the step-3 guarantee).
        let receipt_currency = if hold.authorized_exposure_units == 0 {
            INVOCATION_RECONCILE_RECEIPT_CURRENCY.to_string()
        } else {
            realized_cost.currency.clone()
        };

        // Reconstruct the authorize lineage from the reserved hold so the
        // receipt records the same guarantee/authority context the reserving
        // authorization committed, plus the reconcile terminal and the nonce id.
        let authorize_metadata = BudgetCommitMetadata {
            authority: hold.authority.clone(),
            guarantee_level,
            budget_profile,
            metering_profile,
            budget_commit_index: None,
            event_id: Some(format!("{}:authorize", hold.hold_id)),
            recorded_at_unix_seconds: Some(now_unix),
        };
        let charge = BudgetChargeResult {
            cleanup_custody: crate::budget_store::BudgetHoldCleanupCustody::Replayed,
            grant_index: hold.grant_index,
            cost_charged: exposed,
            currency: receipt_currency.clone(),
            budget_total: hold.reserved_budget_total,
            new_committed_cost_units: committed_before,
            budget_hold_id: hold.hold_id.clone(),
            authorize_metadata,
            invocation_capture: None,
        };
        let budget_metadata = self.budget_execution_receipt_metadata(
            &charge,
            Some(("reconciled", &reconcile)),
            Some(presented_nonce.nonce_id()),
        );

        // None is an uncapped grant; every Some value, including u64::MAX,
        // is an actual ceiling captured at authorization.
        let grant_budget_total = hold.reserved_budget_total;
        let committed_after = reconcile.committed_cost_units_after;
        let financial = FinancialReceiptMetadata {
            grant_index: crate::receipt_support::checked_receipt_count(
                hold.grant_index,
                "grant index",
            )?,
            cost_charged: realized,
            currency: receipt_currency,
            budget_remaining: financial_budget_remaining(grant_budget_total, committed_after)?,
            budget_total: grant_budget_total,
            delegation_depth: hold.reserved_delegation_depth.ok_or_else(|| {
                KernelError::Internal("reserved hold omitted delegation depth".into())
            })?,
            root_budget_holder: hold.reserved_root_budget_holder.clone().ok_or_else(|| {
                KernelError::Internal("reserved hold omitted root budget holder".into())
            })?,
            // Stamp the rail transaction id captured for a prepaid MustPrepay
            // reservation (recorded on the reserved hold at reserve time), so the
            // authoritative reconciled receipt ties the spend to the payment that
            // funded it. `None` for a mediated reserve that carried no prepayment.
            payment_reference: hold.reserved_payment_reference.clone(),
            settlement_status: SettlementStatus::Settled,
            cost_breakdown: realized_cost.breakdown.clone(),
            oracle_evidence: None,
            attempted_cost: None,
        };
        let metadata = merge_metadata_objects(
            Some(serde_json::json!({ "financial": financial })),
            Some(budget_metadata),
        );

        let receipt_content = receipt_content_for_output(None, None)?;
        let receipt = self.build_and_sign_receipt(
            snapshot,
            Some(&original.verified),
            ReceiptParams {
                request_id: Some(request_id),
                capability_id: bound_capability_id,
                subject: Some(original.verified.subject()),
                tool_name: &issued.bound_to.tool_name,
                server_id: &issued.bound_to.tool_server,
                decision: Decision::Allow,
                action,
                content_hash: receipt_content.content_hash,
                canonical_content: receipt_content.canonical_content,
                metadata,
                timestamp: now_unix,
                trust_level: chio_core::receipt::kinds::TrustLevel::Mediated,
                tenant_id: None,
            },
        )?;

        let request_id = request_id.to_owned();

        // The nonce is already consumed and the hold closed: settlement is
        // IRREVERSIBLE by this point. If the durable receipt persist fails now, a
        // retry cannot recreate the receipt (the nonce is a replay, the hold is
        // closed), so the caller would be left with no authoritative receipt for a
        // spend that really settled. Return the signed authoritative receipt and log
        // the persist failure rather than surfacing only the error. A settlement
        // FAILURE earlier (forged/replayed nonce, closed hold, currency mismatch)
        // still fails closed above, before this point.
        if let Err(error) = self.record_chio_receipt(snapshot, &receipt) {
            warn!(
                request_id = %request_id,
                hold_id = %hold.hold_id,
                nonce_id = %presented_nonce.nonce_id(),
                receipt_id = %receipt.id,
                reason = %redacted!(&error),
                "durable receipt persistence failed after an irreversible reconcile settlement; \
                 returning the signed authoritative receipt"
            );
        }

        info!(
            request_id = %request_id,
            hold_id = %hold.hold_id,
            nonce_id = %presented_nonce.nonce_id(),
            realized,
            reserved = exposed,
            "reconciled reserved authorization by nonce"
        );

        Ok(ToolCallResponse {
            request_id,
            verdict: Verdict::Allow,
            output: None,
            reason: None,
            terminal_state: OperationTerminalState::Completed,
            receipt,
            execution_nonce: None,
            denial_code: None,
        })
    }
}
