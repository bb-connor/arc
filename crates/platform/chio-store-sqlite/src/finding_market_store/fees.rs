use super::*;

impl SqliteFindingMarketStore {
    /// Fence one fee charge before dispatch. Absent key inserts an
    /// `intent` row. An identical retry returns the existing row under a
    /// discriminated [`FindingFeeIntentOutcome`] so a caller can tell a
    /// fresh intent from a replay, and a still-open replay from one
    /// already reconciled (which it must not re-dispatch to the rail);
    /// conflicting parameters under the same key reject regardless of
    /// outcome.
    pub fn begin_fee_intent(
        &self,
        intent: &FindingFeeIntent<'_>,
    ) -> Result<FindingFeeIntentResult, FindingMarketStoreError> {
        self.begin_fee_intent_inner(intent, None)
    }

    /// Fence a participation charge only if the same immediate transaction
    /// observes a current non-retraction proof under the governance-pinned
    /// status-operator authorization. A concurrent status update therefore
    /// wins before an unsellable listing can open another fee intent.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn begin_live_participation_fee_intent(
        &self,
        intent: &FindingFeeIntent<'_>,
        admission_fence: &FindingParticipationAdmissionFence<'_>,
        status_feed_id: &str,
        status_operator_authorization_sha256: &str,
        status_operator_observed_at: u64,
        trusted_now: u64,
        status_max_epoch_age_secs: u64,
    ) -> Result<FindingFeeIntentResult, FindingMarketStoreError> {
        self.begin_fee_intent_inner(
            intent,
            Some((
                admission_fence,
                status_feed_id,
                status_operator_authorization_sha256,
                status_operator_observed_at,
                trusted_now,
                status_max_epoch_age_secs,
            )),
        )
    }

    fn begin_fee_intent_inner(
        &self,
        intent: &FindingFeeIntent<'_>,
        status_gate: Option<(
            &FindingParticipationAdmissionFence<'_>,
            &str,
            &str,
            u64,
            u64,
            u64,
        )>,
    ) -> Result<FindingFeeIntentResult, FindingMarketStoreError> {
        require_hex64(
            intent.fee_schedule_envelope_sha256,
            "fee_schedule_envelope_sha256",
        )?;
        require_hex64(intent.finding_id, "finding_id")?;
        require_hex64(intent.instruction_sha256, "instruction_sha256")?;
        require_non_empty(intent.listing_id, "listing_id")?;
        require_non_empty(intent.payer, "payer")?;
        require_non_empty(intent.pool_principal_id, "pool_principal_id")?;
        require_non_empty(intent.rail_destination, "rail_destination")?;
        require_currency(&intent.amount.currency)?;
        if intent.amount.units == 0 {
            return Err(invariant("fee amount must be nonzero"));
        }
        let key = finding_fee_idempotency_key(
            intent.fee_schedule_envelope_sha256,
            intent.event,
            intent.finding_id,
            intent.listing_id,
        );
        let (event_kind, epoch_index) = fee_event_parts(intent.event);
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        if let Some(existing) = load_fee_event_tx(&transaction, &key)? {
            if fee_intent_matches(&existing, intent) {
                let outcome = match existing.state {
                    FindingFeeState::Reconciled => FindingFeeIntentOutcome::AlreadyReconciled,
                    FindingFeeState::Intent | FindingFeeState::Failed => {
                        FindingFeeIntentOutcome::ExistingIntent
                    }
                };
                return Ok(FindingFeeIntentResult {
                    record: existing,
                    outcome,
                });
            }
            return Err(FindingMarketStoreError::Conflict(
                "conflicting fee parameters under an existing idempotency key".to_owned(),
            ));
        }
        if let Some((
            admission_fence,
            feed_id,
            operator_authorization_sha256,
            operator_status_observed_at,
            trusted_now,
            max_epoch_age_secs,
        )) = status_gate
        {
            // Participation is meaningful only while the listing can sell.
            // Check the joint purchase-authority block in the same immediate
            // transaction that inserts the fee intent. Exact intent replays
            // returned above remain recoverable after a later block.
            if sales_blocked_tx(&transaction, intent.listing_id)
                .map_err(|error| FindingMarketStoreError::Conflict(error.to_string()))?
            {
                return Err(FindingMarketStoreError::Conflict(
                    "listing sales are blocked".to_owned(),
                ));
            }
            require_verified_live_status_tx(
                &transaction,
                feed_id,
                intent.finding_id,
                operator_authorization_sha256,
                operator_status_observed_at,
                trusted_now,
                max_epoch_age_secs,
            )?;
            require_current_participation_admission_tx(
                &transaction,
                intent,
                admission_fence,
                trusted_now,
            )?;
        }
        let inserted = transaction
            .execute(
                r#"
                INSERT INTO fee_events (
                    idempotency_key, fee_schedule_envelope_sha256, event_kind,
                    epoch_index, finding_id, listing_id, payer, amount_units,
                    currency, pool_principal_id, rail_destination,
                    instruction_sha256, observation_sha256, state
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL, 'intent')
                "#,
                params![
                    &key,
                    intent.fee_schedule_envelope_sha256,
                    event_kind,
                    sqlite_i64(epoch_index, "epoch_index")?,
                    intent.finding_id,
                    intent.listing_id,
                    intent.payer,
                    sqlite_i64(intent.amount.units, "amount_units")?,
                    &intent.amount.currency,
                    intent.pool_principal_id,
                    intent.rail_destination,
                    intent.instruction_sha256,
                ],
            )
            .map_err(sqlite_error)?;
        if inserted != 1 {
            return Err(invariant("fee intent insert did not affect one row"));
        }
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(FindingFeeIntentResult {
            record: FindingFeeEventRecord {
                idempotency_key: key,
                fee_schedule_envelope_sha256: intent.fee_schedule_envelope_sha256.to_owned(),
                event: intent.event.clone(),
                finding_id: intent.finding_id.to_owned(),
                listing_id: intent.listing_id.to_owned(),
                payer: intent.payer.to_owned(),
                amount_units: intent.amount.units,
                currency: intent.amount.currency.clone(),
                pool_principal_id: intent.pool_principal_id.to_owned(),
                rail_destination: intent.rail_destination.to_owned(),
                instruction_sha256: intent.instruction_sha256.to_owned(),
                observation_sha256: None,
                state: FindingFeeState::Intent,
            },
            outcome: FindingFeeIntentOutcome::Inserted,
        })
    }

    /// Mark one fee event reconciled against its matched rail observation.
    /// The stored amount, currency, and rail destination are re-checked
    /// exactly; a mismatch rejects without touching the row. Reconciling
    /// an already-reconciled event with the same observation is a no-op.
    pub fn mark_fee_reconciled(
        &self,
        idempotency_key: &str,
        observation_sha256: &str,
        amount: &MonetaryAmount,
        rail_destination: &str,
    ) -> Result<(), FindingMarketStoreError> {
        require_hex64(observation_sha256, "observation_sha256")?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        let existing = load_fee_event_tx(&transaction, idempotency_key)?
            .ok_or(FindingMarketStoreError::NotFound)?;
        if existing.amount_units != amount.units
            || existing.currency != amount.currency
            || existing.rail_destination != rail_destination
        {
            return Err(FindingMarketStoreError::Conflict(
                "rail observation does not match the fee intent exactly".to_owned(),
            ));
        }
        match existing.state {
            FindingFeeState::Reconciled => {
                if existing.observation_sha256.as_deref() == Some(observation_sha256) {
                    return Ok(());
                }
                return Err(FindingMarketStoreError::Conflict(
                    "fee event was reconciled against a different observation".to_owned(),
                ));
            }
            FindingFeeState::Intent | FindingFeeState::Failed => {}
        }
        let changed = transaction
            .execute(
                r#"
                UPDATE fee_events
                SET state = 'reconciled', observation_sha256 = ?2
                WHERE idempotency_key = ?1 AND state IN ('intent', 'failed')
                "#,
                params![idempotency_key, observation_sha256],
            )
            .map_err(sqlite_error)?;
        if changed != 1 {
            return Err(invariant("fee reconciliation did not affect one row"));
        }
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(())
    }

    /// Mark one fee event failed. Idempotent on an already-failed event;
    /// a reconciled event cannot fail.
    pub fn mark_fee_failed(&self, idempotency_key: &str) -> Result<(), FindingMarketStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection)?;
        let existing = load_fee_event_tx(&transaction, idempotency_key)?
            .ok_or(FindingMarketStoreError::NotFound)?;
        match existing.state {
            FindingFeeState::Failed => return Ok(()),
            FindingFeeState::Reconciled => {
                return Err(FindingMarketStoreError::Conflict(
                    "a reconciled fee event cannot fail".to_owned(),
                ));
            }
            FindingFeeState::Intent => {}
        }
        let changed = transaction
            .execute(
                r#"
                UPDATE fee_events SET state = 'failed'
                WHERE idempotency_key = ?1 AND state = 'intent'
                "#,
                [idempotency_key],
            )
            .map_err(sqlite_error)?;
        if changed != 1 {
            return Err(invariant("fee failure did not affect one row"));
        }
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(())
    }

    /// Load one fee event by its idempotency key.
    pub fn get_fee_event(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<FindingFeeEventRecord>, FindingMarketStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        load_fee_event_tx(&transaction, idempotency_key)
    }

    /// Report whether an exact participation-fee intent is already durable.
    /// Current Finding liveness gates only creation; a caller must be able to
    /// resume an already dispatched intent after status changes.
    pub fn is_exact_fee_intent_replay(
        &self,
        intent: &FindingFeeIntent<'_>,
    ) -> Result<bool, FindingMarketStoreError> {
        require_hex64(
            intent.fee_schedule_envelope_sha256,
            "fee_schedule_envelope_sha256",
        )?;
        require_hex64(intent.finding_id, "finding_id")?;
        require_hex64(intent.instruction_sha256, "instruction_sha256")?;
        let key = finding_fee_idempotency_key(
            intent.fee_schedule_envelope_sha256,
            intent.event,
            intent.finding_id,
            intent.listing_id,
        );
        let Some(existing) = self.get_fee_event(&key)? else {
            return Ok(false);
        };
        if fee_intent_matches(&existing, intent) {
            return Ok(true);
        }
        Err(FindingMarketStoreError::Conflict(
            "conflicting fee parameters under an existing idempotency key".to_owned(),
        ))
    }

    /// Highest participation epoch reconciled contiguously from epoch 0
    /// for one finding listing and fee schedule; a gap stops the count.
    /// `None` means epoch 0 itself is unpaid.
    pub fn paid_through_epoch(
        &self,
        finding_id: &str,
        listing_id: &str,
        fee_schedule_envelope_sha256: &str,
    ) -> Result<Option<u64>, FindingMarketStoreError> {
        require_hex64(finding_id, "finding_id")?;
        require_non_empty(listing_id, "listing_id")?;
        require_hex64(fee_schedule_envelope_sha256, "fee_schedule_envelope_sha256")?;
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection)?;
        paid_through_epoch_tx(
            &transaction,
            finding_id,
            listing_id,
            fee_schedule_envelope_sha256,
        )
    }
}
