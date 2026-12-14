//! Physical preflight taint joins under the original Prepared operation lease.
use super::*;

impl SqliteAdmissionOperationStore {
    /// Commit one monotone input join before issuing an execution nonce. Retries return history, never fresh permission.
    /// This neither releases egress/credentials nor publishes tool output.
    pub fn join_security_participant_nonce_preflight(
        &self,
        operation: &AdmissionOperationV1,
        lease: &AdmissionRecoveryLease,
        initialized: &SecurityParticipantStateInitialization,
        context: &chio_kernel::SecurityInvocationContext,
        intent: &NativeSecurityNoncePreflightJoinRequestV1,
        decision_at: u64,
    ) -> Result<NativeSecurityNoncePreflightJoinRecordV1, AdmissionOperationStoreError> {
        let mut connection = self.connection()?;
        let tx = self.begin_write(&mut connection, Some(lease.store_fence()))?;
        observed_time(&tx, decision_at, &self.serving_owner)?;
        verify_participant_recovery_tx(&tx, &self.serving_owner, operation, lease, decision_at)?;
        ensure_no_reserved_terminal_stage(&tx, operation.binding().operation_id())?;
        verify_catalog(&tx)?;
        let actual = super::super::records::load_metadata(&tx, initialized.authority.as_str())?
            .ok_or_else(|| invalid("native nonce preflight initialization is absent"))?;
        if &actual != initialized || actual.fence.store_uuid != lease.store_fence().store_uuid {
            return Err(invalid(
                "native nonce preflight initialization changed destination history",
            ));
        }
        contract::require_original(&tx, operation, &actual, context, intent)?;
        if let Some(record) = load_operation(&tx, operation.binding().operation_id())? {
            if record.intent != *intent || record.context != *context {
                return Err(invalid(
                    "native nonce preflight retry replaced its original intent",
                ));
            }
            return record.evidence(&actual);
        }
        let (_, generation) = crate::security_state::observe_native_flow_state(
            &tx,
            actual.authority.as_str(),
            intent.key(),
        )
        .map_err(invalid)?;
        if generation != context.as_v1().flow_state_generation() {
            return Err(invalid(
                "native nonce preflight flow observation is stale or absent",
            ));
        }
        if super::super::occupancy::transition_occupied(
            &tx,
            actual.authority.as_str(),
            intent.key().tenant_id.as_str(),
            intent.transition_id().as_str(),
        )? {
            return Err(invalid(
                "native nonce preflight transition belongs to other history",
            ));
        }
        let nonce_preflight_head = head(&tx, actual.authority.as_str())?;
        let previous = if nonce_preflight_head == 0 {
            actual.digest.clone()
        } else {
            load(&tx, actual.authority.as_str(), nonce_preflight_head)?
                .ok_or_else(|| invalid("native nonce preflight head absent"))?
                .digest()?
        };
        let (mut current_rows, mut current_bytes) = super::super::history::ordered::latest_totals(
            &tx,
            &actual,
            self.original_authorities(),
        )?;
        // Read all inherited labels in this same write transaction. A current
        // lineage or principal may be more restrictive than the classified label.
        let request = crate::security_state::resolve_native_label_join(
            &tx,
            actual.authority.as_str(),
            intent.key(),
            intent.input_label(),
            intent.transition_id(),
        )
        .map_err(invalid)?;
        let before = footprint(&tx)?;
        let observed_at = observed_time(&tx, decision_at, &self.serving_owner)?;
        verify_participant_recovery_tx(&tx, &self.serving_owner, operation, lease, decision_at)?;
        let authorization = NativeNoncePreflightJoinAuthority {
            authority: actual.authority.clone(),
            request: request.clone(),
        };
        let (tx, result, changes) =
            crate::security_state::join_native_nonce_preflight(tx, authorization)
                .map_err(invalid)?;
        verify_participant_recovery_tx(&tx, &self.serving_owner, operation, lease, decision_at)?;
        checkpoint(&tx, 22)?;
        if footprint(&tx)? != before {
            return Err(invalid(
                "native nonce preflight mutation escaped its journal boundary",
            ));
        }
        intent.validate_resolution(operation.binding().operation_id(), &request, &result)?;
        for change in &changes {
            if let Some(image) = &change.before {
                current_rows = current_rows
                    .checked_sub(1)
                    .ok_or_else(|| invalid("native row count underflow"))?;
                current_bytes = current_bytes
                    .checked_sub(u64::try_from(image.len()).map_err(invalid)?)
                    .ok_or_else(|| invalid("native byte count underflow"))?;
            }
            if let Some(image) = &change.after {
                current_rows = current_rows
                    .checked_add(1)
                    .ok_or_else(|| invalid("native row count overflow"))?;
                current_bytes = current_bytes
                    .checked_add(u64::try_from(image.len()).map_err(invalid)?)
                    .ok_or_else(|| invalid("native byte count overflow"))?;
            }
        }
        // A preflight is always its operation's first native write.
        let opens = super::super::storage::opens_identity(
            changes
                .iter()
                .filter(|change| change.before.is_none())
                .map(|change| change.table.as_str()),
        );
        if opens {
            super::super::storage::admit_principal_share(
                &tx,
                actual.authority.as_str(),
                intent.key().tenant_id.as_str(),
                intent.key().principal_id.as_str(),
            )?;
        }
        super::super::storage::admit_operation(&tx, true, opens)?;
        let record = Record {
            schema: Record::format(),
            authority: actual.authority.clone(),
            sequence: nonce_preflight_head
                .checked_add(1)
                .ok_or_else(|| invalid("native nonce preflight sequence overflow"))?,
            initialization: actual.digest.clone(),
            previous,
            operation: operation.to_persisted(),
            lease: super::super::history::LeaseHistory::new(lease),
            context: context.clone(),
            intent: intent.clone(),
            request,
            result,
            observed_at,
            decision_at,
            changes: BoundedVec::new(changes).map_err(invalid)?,
            current_rows,
            current_bytes,
        };
        record.validate(&tx)?;
        record.insert(&tx)?;
        let mut expected = before;
        expected[4] = expected[4]
            .checked_add(1)
            .ok_or_else(|| invalid("native nonce preflight count overflow"))?;
        if head(&tx, actual.authority.as_str())? != record.sequence || footprint(&tx)? != expected {
            return Err(invalid(
                "native nonce preflight append introduced other history",
            ));
        }
        super::super::history::ordered::validate_history_bounds(&tx, actual.authority.as_str())?;
        super::super::storage::verify_no_orphans(&tx)?;
        checkpoint(&tx, 23)?;
        self.serving_owner
            .append_global_commit(
                &tx,
                MUTATION,
                PROJECTION,
                actual.authority.as_str(),
                record.sequence,
            )
            .map_err(map_owner_error)?;
        expected[5] = expected[5]
            .checked_add(1)
            .ok_or_else(|| invalid("native global count overflow"))?;
        if footprint(&tx)? != expected {
            return Err(invalid(
                "native nonce preflight global append introduced other history",
            ));
        }
        // Expiry is checked again at the physical commit boundary, not renewed
        // merely because policy evaluation or the monotone join succeeded.
        verify_participant_recovery_tx(&tx, &self.serving_owner, operation, lease, decision_at)?;
        checkpoint(&tx, 24)?;
        self.commit_write(tx)?;
        if let Err(error) = checkpoint(&connection, 25) {
            return Err(map_owner_error(
                self.serving_owner.outcome_unknown(error.to_string()),
            ));
        }
        self.sync_after_write(&connection)?;
        checkpoint(&connection, 26)?;
        let loaded = load_operation(&connection, operation.binding().operation_id())?
            .ok_or_else(|| invalid("native nonce preflight physical acknowledgement is absent"))?;
        if loaded.bytes()? != record.bytes()? {
            return Err(invalid(
                "native nonce preflight physical acknowledgement differs",
            ));
        }
        loaded.evidence(&actual)
    }

    /// Independent anchored readback. No policy is evaluated or lease minted.
    pub fn load_security_participant_nonce_preflight(
        &self,
        operation: &AdmissionOperationId,
        fence: &StoreMutationFence,
        now: u64,
    ) -> Result<Option<NativeSecurityNoncePreflightJoinRecordV1>, AdmissionOperationStoreError>
    {
        self.load_native_nonce_preflight_join_record(operation, fence, now)
            .map(|stored| stored.and_then(|(_, history)| history))
    }

    pub(in crate::admission_operation_store) fn load_native_nonce_preflight_join_record(
        &self,
        operation: &AdmissionOperationId,
        fence: &StoreMutationFence,
        now: u64,
    ) -> Result<
        Option<(
            AdmissionOperationV1,
            Option<NativeSecurityNoncePreflightJoinRecordV1>,
        )>,
        AdmissionOperationStoreError,
    > {
        let mut connection = self.connection()?;
        let tx = self.begin_read(&mut connection)?;
        verify_active_owner(&tx, &self.serving_owner, Some(fence))?;
        observed_time(&tx, now, &self.serving_owner)?;
        super::super::verify_coverage(&tx, self.original_authorities()).map_err(map_owner_error)?;
        let Some(stored) = load_by_operation_id_tx(&tx, operation, self.original_authorities())?
        else {
            return Ok(None);
        };
        stored.verify_decision_time(now)?;
        let history = load_operation(&tx, operation)?
            .map(|record| {
                let initialized =
                    super::super::records::load_metadata(&tx, record.authority.as_str())?
                        .ok_or_else(|| {
                            invalid("native nonce preflight readback lost initialization")
                        })?;
                record.evidence(&initialized)
            })
            .transpose()?;
        Ok(Some((stored.operation, history)))
    }
}

fn footprint(connection: &Connection) -> Result<[i64; 6], AdmissionOperationStoreError> {
    connection.query_row("SELECT (SELECT COUNT(*) FROM security_participant_state_initializations),
        (SELECT COUNT(*) FROM security_participant_state_mutations), (SELECT COUNT(*) FROM security_participant_egress_events),
        (SELECT COUNT(*) FROM security_participant_output_events), (SELECT COUNT(*) FROM security_participant_nonce_preflight_events), (SELECT COUNT(*) FROM authority_global_commits)", [],
        |row| Ok([row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?])).map_err(sqlite_error)
}
