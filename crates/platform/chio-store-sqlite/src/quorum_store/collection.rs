//! Coordinator collection sessions: claim, renew, accept member signatures,
//! complete with an assembled certificate, or burn. Each external slot
//! transition goes through the `chio_federation::quorum_cert` checks.
use std::collections::BTreeMap;

use chio_core::crypto::Signature;
use chio_core::{sha256_hex, StoreMutationFence};
use chio_federation::quorum_cert::{
    assemble_certificate, quorum_authorization_session_id, quorum_authorization_slot_id,
    quorum_registration, signing_message_digest, verify_bound_quorum_authorization_slot,
    verify_burned_quorum_authorization_slot, verify_completed_quorum_authorization_slot,
    verify_quorum_authorization_slot_bind, verify_quorum_authorization_slot_burn,
    verify_quorum_authorization_slot_completion, verify_roster_chain, MemberId,
    QuorumAuthorizationBodyV1, QuorumAuthorizationV1, QuorumExecutionContext,
    QuorumMemberSignatureV1, QuorumSlotAnchorWriter, QuorumSlotCheckpointV1, QuorumSlotState,
    VerifiedQuorumRoster, VerifiedRosterCache,
};
use serde::Serialize;

use super::{
    canonical, commit::prefixed_digest, invalid, sqlite_error, validate_time,
    QuorumCollectionCancellation, QuorumCollectionLease, QuorumCollectionSessionRecord,
    QuorumCollectionState, QuorumStoreError, SqliteQuorumStore,
};

mod persistence;

use super::rotation::live_rotation_blocks;
use persistence::{
    append_collection_commit, insert_collection, load_collection_by_slot, update_collection,
};

const COLLECTION_RECORD_PREFIX: &[u8] = b"chio.quorum.collection-record.digest.v1\0";
const MAX_RUNTIME_IDENTIFIER_BYTES: usize = 128;
const MAX_LEASE_TTL_MS: u64 = 5 * 60 * 1_000;
const MAX_BURN_REASON_BYTES: usize = 256;

/// One coordinator call. Quorum checks take the store's trusted clock,
/// converted once by [`quorum_time`].
pub struct QuorumCollectionRequest<'a> {
    pub body: &'a QuorumAuthorizationBodyV1,
    pub context: &'a QuorumExecutionContext<'a>,
    pub slot_anchor: &'a dyn QuorumSlotAnchorWriter,
    pub coordinator_id: &'a str,
}

struct ValidatedRequest {
    session_id: String,
    authorization_slot_id: String,
    authorization_body_json: Vec<u8>,
    signing_message_digest: String,
}

#[derive(Debug, Clone)]
pub(super) struct StoredCollection {
    session_id: String,
    authorization_slot_id: String,
    scope_id: String,
    key_epoch: u64,
    authorization_id: String,
    signing_message_digest: String,
    roster_digest: String,
    coordinator_id: String,
    resource_fence: u64,
    authorization_body_json: Vec<u8>,
    bound_checkpoint_id: String,
    bound_checkpoint_json: Vec<u8>,
    state: QuorumCollectionState,
    row_version: u64,
    signatures: BTreeMap<MemberId, Signature>,
    authorization_blob: Option<Vec<u8>>,
    signer_set_digest: Option<String>,
    availability_receipt: Option<String>,
    burn_reason: Option<String>,
    coordinator_worker_id: String,
    coordinator_lease_id: String,
    coordinator_owner_epoch: u64,
    lease_expires_at_unix_ms: u64,
    source_fence: StoreMutationFence,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
    record_digest: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectionRecordPreimage<'a> {
    format: &'static str,
    session_id: &'a str,
    authorization_slot_id: &'a str,
    scope_id: &'a str,
    key_epoch: u64,
    authorization_id: &'a str,
    signing_message_digest: &'a str,
    roster_digest: &'a str,
    coordinator_id: &'a str,
    resource_fence: u64,
    authorization_body_json_digest: String,
    bound_checkpoint_id: &'a str,
    bound_checkpoint_json_digest: String,
    state: QuorumCollectionState,
    row_version: u64,
    signatures_json_digest: String,
    authorization_blob_digest: Option<String>,
    signer_set_digest: Option<&'a str>,
    availability_receipt: Option<&'a str>,
    burn_reason: Option<&'a str>,
    coordinator_worker_id: &'a str,
    coordinator_lease_id: &'a str,
    coordinator_owner_epoch: u64,
    lease_expires_at_unix_ms: u64,
    source_store_uuid: &'a str,
    source_lease_id: &'a str,
    source_owner_epoch: u64,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

impl SqliteQuorumStore {
    pub fn claim_collection_session(
        &self,
        request: &QuorumCollectionRequest<'_>,
        worker_id: &str,
        lease_id: &str,
        lease_ttl_ms: u64,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionLease, QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        validate_lease(worker_id, lease_id, lease_ttl_ms)?;
        let validated = validate_request(request)?;
        if let Some(stored) = self.load_by_slot(&validated.authorization_slot_id, Some(fence))? {
            if !matches_request(&stored, request, &validated) {
                let won = self.claim_existing_lease(
                    stored,
                    worker_id,
                    lease_id,
                    lease_ttl_ms,
                    fence,
                    trusted_now_unix_ms,
                )?;
                let existing = self
                    .load_by_slot(&validated.authorization_slot_id, Some(fence))?
                    .ok_or(QuorumStoreError::Conflict("collection session is absent"))?;
                verify_lease(&existing, &won, trusted_now_unix_ms)?;
                self.burn_conflicting_request(
                    existing,
                    request,
                    fence,
                    trusted_now_unix_ms,
                    "collection input changed after slot binding",
                )?;
                return Err(QuorumStoreError::Conflict(
                    "collection input changed after slot binding",
                ));
            }
            return self.claim_and_reconcile_existing(
                stored,
                request,
                worker_id,
                lease_id,
                lease_ttl_ms,
                fence,
                trusted_now_unix_ms,
            );
        }
        if self.rotation_blocks(&request.body.scope_id, request.body.key_epoch, fence)? {
            return Err(QuorumStoreError::Conflict(
                "the roster epoch is draining for rotation",
            ));
        }

        let bind = verify_quorum_authorization_slot_bind(
            request.body,
            request.context,
            quorum_time(trusted_now_unix_ms),
        )?;
        let anchored = request
            .slot_anchor
            .compare_and_swap_bind(bind)
            .map_err(anchor_error)?;
        let bound = verify_bound_quorum_authorization_slot(
            request.body,
            request.context,
            quorum_time(trusted_now_unix_ms),
        )?;
        let bound_checkpoint_id = bound.checkpoint().checkpoint_id()?;
        if anchored.checkpoint.checkpoint_id()? != bound_checkpoint_id {
            return Err(QuorumStoreError::Conflict(
                "slot anchor returned another binding",
            ));
        }
        let mut stored = StoredCollection {
            session_id: validated.session_id,
            authorization_slot_id: validated.authorization_slot_id,
            scope_id: request.body.scope_id.clone(),
            key_epoch: request.body.key_epoch,
            authorization_id: request.body.authorization_id.to_hex(),
            signing_message_digest: validated.signing_message_digest,
            roster_digest: request.body.roster_digest.to_hex(),
            coordinator_id: request.coordinator_id.to_owned(),
            resource_fence: request.body.resource_fence,
            authorization_body_json: validated.authorization_body_json,
            bound_checkpoint_id: bound_checkpoint_id.to_hex(),
            bound_checkpoint_json: canonical(bound.checkpoint())?,
            state: QuorumCollectionState::Collecting,
            row_version: 1,
            signatures: BTreeMap::new(),
            authorization_blob: None,
            signer_set_digest: None,
            availability_receipt: None,
            burn_reason: None,
            coordinator_worker_id: worker_id.to_owned(),
            coordinator_lease_id: lease_id.to_owned(),
            coordinator_owner_epoch: 1,
            lease_expires_at_unix_ms: lease_expiry(trusted_now_unix_ms, lease_ttl_ms)?,
            source_fence: fence.clone(),
            created_at_unix_ms: trusted_now_unix_ms,
            updated_at_unix_ms: trusted_now_unix_ms,
            record_digest: String::new(),
        };
        stored.record_digest = collection_record_digest(&stored)?;
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        if let Some(existing) =
            load_collection_by_slot(&transaction, &stored.authorization_slot_id)?
        {
            transaction.commit().map_err(sqlite_error)?;
            drop(connection);
            if !matches_request(&existing, request, &validate_request(request)?) {
                return Err(QuorumStoreError::Conflict(
                    "another collection session claimed the authorization slot",
                ));
            }
            return self.claim_and_reconcile_existing(
                existing,
                request,
                worker_id,
                lease_id,
                lease_ttl_ms,
                fence,
                trusted_now_unix_ms,
            );
        }
        if live_rotation_blocks(&transaction, &stored.scope_id, stored.key_epoch)? {
            return Err(QuorumStoreError::Conflict(
                "the roster epoch is draining for rotation",
            ));
        }
        insert_collection(&transaction, &stored)?;
        append_collection_commit(
            &transaction,
            self,
            &stored,
            "quorum.collection.claim",
            fence,
        )?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)?;
        Ok(public_lease(&stored))
    }

    pub fn renew_collection_lease(
        &self,
        request: &QuorumCollectionRequest<'_>,
        lease: &QuorumCollectionLease,
        lease_ttl_ms: u64,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionLease, QuorumStoreError> {
        validate_lease(&lease.worker_id, &lease.lease_id, lease_ttl_ms)?;
        let mut stored = self.load_exact(request, lease, fence, trusted_now_unix_ms)?;
        if matches!(
            stored.state,
            QuorumCollectionState::Completed | QuorumCollectionState::Burned
        ) {
            return Err(QuorumStoreError::Conflict(
                "terminal collection session cannot be mutated",
            ));
        }
        let expires_at = lease_expiry(trusted_now_unix_ms, lease_ttl_ms)?;
        if expires_at <= stored.lease_expires_at_unix_ms {
            return Err(QuorumStoreError::Conflict(
                "collection lease renewal does not advance expiry",
            ));
        }
        let previous_version = stored.row_version;
        stored.lease_expires_at_unix_ms = expires_at;
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        self.persist_transition(
            &stored,
            previous_version,
            "quorum.collection.renew_lease",
            fence,
        )?;
        Ok(public_lease(&stored))
    }

    /// Accepts one member signature for the session's exact body. The
    /// signature is checked cryptographically when the certificate is
    /// assembled, which refuses unless `t` of them verify.
    pub fn submit_member_signature(
        &self,
        request: &QuorumCollectionRequest<'_>,
        lease: &QuorumCollectionLease,
        signature: &QuorumMemberSignatureV1,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionSessionRecord, QuorumStoreError> {
        let mut stored = self.load_exact(request, lease, fence, trusted_now_unix_ms)?;
        if stored.state != QuorumCollectionState::Collecting {
            return Err(QuorumStoreError::Conflict(
                "collection session is not accepting signatures",
            ));
        }
        let roster = session_roster(request)?;
        if roster.roster().members.get(&signature.member_id).is_none() {
            return Err(QuorumStoreError::Conflict(
                "signature member is outside the roster",
            ));
        }
        if let Some(existing) = stored.signatures.get(&signature.member_id) {
            if *existing == signature.signature {
                return Ok(public_record(&stored));
            }
            return Err(QuorumStoreError::Conflict(
                "member signature changed after submission",
            ));
        }
        let previous_version = stored.row_version;
        stored
            .signatures
            .insert(signature.member_id.clone(), signature.signature.clone());
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        self.persist_transition(
            &stored,
            previous_version,
            "quorum.collection.accept_signature",
            fence,
        )?;
        Ok(public_record(&stored))
    }

    pub fn complete_collection_session(
        &self,
        request: &QuorumCollectionRequest<'_>,
        lease: &QuorumCollectionLease,
        availability_receipt: &str,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumAuthorizationV1, QuorumStoreError> {
        let mut stored = self.load_exact(request, lease, fence, trusted_now_unix_ms)?;
        if stored.state == QuorumCollectionState::Completed {
            return stored_authorization(&stored);
        }
        let bound = stored_bound_checkpoint(&stored)?;
        let (proof, completion) = match stored.state {
            QuorumCollectionState::Collecting => {
                let roster = session_roster(request)?;
                let received = stored
                    .signatures
                    .iter()
                    .map(|(member_id, signature)| QuorumMemberSignatureV1 {
                        member_id: member_id.clone(),
                        signature: signature.clone(),
                    })
                    .collect();
                let proof = assemble_certificate(request.body.clone(), received, &roster)?;
                let completion = verify_quorum_authorization_slot_completion(
                    &bound,
                    &proof,
                    request.context,
                    availability_receipt,
                    quorum_time(trusted_now_unix_ms),
                )?;
                let previous_version = stored.row_version;
                stored.state = QuorumCollectionState::CertificateReady;
                stored.authorization_blob = Some(proof.canonical_bytes()?);
                stored.signer_set_digest = Some(completion.signer_set_digest().to_hex());
                stored.availability_receipt = Some(availability_receipt.to_owned());
                advance_record(&mut stored, fence, trusted_now_unix_ms)?;
                self.persist_transition(
                    &stored,
                    previous_version,
                    "quorum.collection.assemble",
                    fence,
                )?;
                (proof, completion)
            }
            QuorumCollectionState::CertificateReady => {
                if stored.availability_receipt.as_deref() != Some(availability_receipt) {
                    return Err(QuorumStoreError::Conflict(
                        "availability receipt changed after certificate assembly",
                    ));
                }
                let proof = stored_authorization(&stored)?;
                let completion = verify_quorum_authorization_slot_completion(
                    &bound,
                    &proof,
                    request.context,
                    availability_receipt,
                    quorum_time(trusted_now_unix_ms),
                )?;
                (proof, completion)
            }
            QuorumCollectionState::Completed | QuorumCollectionState::Burned => {
                return Err(QuorumStoreError::Conflict(
                    "collection cannot be completed in the current state",
                ));
            }
        };
        request
            .slot_anchor
            .compare_and_swap_complete(completion)
            .map_err(anchor_error)?;
        verify_completed_quorum_authorization_slot(
            &proof,
            &bound,
            request.context,
            quorum_time(trusted_now_unix_ms),
        )?;
        let previous_version = stored.row_version;
        stored.state = QuorumCollectionState::Completed;
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        self.persist_transition(
            &stored,
            previous_version,
            "quorum.collection.complete",
            fence,
        )?;
        Ok(proof)
    }

    pub fn cancel_collection_session(
        &self,
        request: &QuorumCollectionRequest<'_>,
        lease: &QuorumCollectionLease,
        reason: &str,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionCancellation, QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        validate_burn_reason(reason)?;
        let validated = validate_request(request)?;
        let mut stored = self
            .load_by_slot(&validated.authorization_slot_id, Some(fence))?
            .ok_or(QuorumStoreError::Conflict("collection session is absent"))?;
        if !matches_request(&stored, request, &validated) {
            return Err(QuorumStoreError::Conflict(
                "cancellation differs from the collection session",
            ));
        }
        verify_lease(&stored, lease, trusted_now_unix_ms)?;
        if stored.state == QuorumCollectionState::Completed {
            return Err(QuorumStoreError::Conflict(
                "completed collection session cannot be canceled",
            ));
        }
        self.burn_external_slot(&stored, request, trusted_now_unix_ms)?;
        if stored.state != QuorumCollectionState::Burned {
            self.mark_burned(
                &mut stored,
                reason,
                fence,
                trusted_now_unix_ms,
                "quorum.collection.cancel",
            )?;
        }
        Ok(QuorumCollectionCancellation {
            session: public_record(&stored),
            member_ids: stored
                .signatures
                .keys()
                .map(|member| member.as_str().to_owned())
                .collect(),
        })
    }

    pub fn load_collection_session(
        &self,
        session_id: &str,
    ) -> Result<Option<QuorumCollectionSessionRecord>, QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection, None)?;
        let stored = persistence::load_collection(&transaction, session_id)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(stored.as_ref().map(public_record))
    }

    fn rotation_blocks(
        &self,
        scope_id: &str,
        key_epoch: u64,
        fence: &StoreMutationFence,
    ) -> Result<bool, QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection, Some(fence))?;
        let blocked = live_rotation_blocks(&transaction, scope_id, key_epoch)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(blocked)
    }

    /// Burn the bound external slot, or verify it is already burned.
    fn burn_external_slot(
        &self,
        stored: &StoredCollection,
        request: &QuorumCollectionRequest<'_>,
        trusted_now_unix_ms: u64,
    ) -> Result<(), QuorumStoreError> {
        let bound = stored_bound_checkpoint(stored)?;
        let trust = request.context.history.trust;
        let slot_id = quorum_authorization_slot_id(request.body)?;
        let anchored = request
            .context
            .slot_anchor
            .resolve_authorization_slot(&stored.scope_id, &slot_id)
            .map_err(anchor_error)?;
        let burned = match anchored.checkpoint.body.state {
            QuorumSlotState::Completed { .. } => {
                return Err(QuorumStoreError::Conflict(
                    "completed authorization slot cannot be canceled",
                ));
            }
            QuorumSlotState::Bound => {
                let burn = verify_quorum_authorization_slot_burn(
                    request.body,
                    &bound,
                    trust,
                    quorum_time(trusted_now_unix_ms),
                )?;
                request
                    .slot_anchor
                    .compare_and_swap_burn(burn)
                    .map_err(anchor_error)?
            }
            QuorumSlotState::Burned => anchored,
        };
        verify_burned_quorum_authorization_slot(
            request.body,
            &bound,
            &burned,
            trust,
            quorum_time(trusted_now_unix_ms),
        )?;
        Ok(())
    }

    fn claim_existing_lease(
        &self,
        mut stored: StoredCollection,
        worker_id: &str,
        lease_id: &str,
        lease_ttl_ms: u64,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionLease, QuorumStoreError> {
        if stored.coordinator_worker_id == worker_id
            && stored.coordinator_lease_id == lease_id
            && stored.lease_expires_at_unix_ms > trusted_now_unix_ms
        {
            return Ok(public_lease(&stored));
        }
        if stored.lease_expires_at_unix_ms > trusted_now_unix_ms {
            return Err(QuorumStoreError::Conflict(
                "collection session is leased by another worker",
            ));
        }
        if stored.coordinator_worker_id == worker_id && stored.coordinator_lease_id == lease_id {
            return Err(QuorumStoreError::Conflict(
                "expired collection lease must be replaced",
            ));
        }
        let previous_version = stored.row_version;
        stored.coordinator_worker_id = worker_id.to_owned();
        stored.coordinator_lease_id = lease_id.to_owned();
        stored.coordinator_owner_epoch = stored
            .coordinator_owner_epoch
            .checked_add(1)
            .ok_or_else(|| invalid("collection owner epoch overflow"))?;
        stored.lease_expires_at_unix_ms = lease_expiry(trusted_now_unix_ms, lease_ttl_ms)?;
        advance_record(&mut stored, fence, trusted_now_unix_ms)?;
        self.persist_transition(
            &stored,
            previous_version,
            "quorum.collection.takeover",
            fence,
        )?;
        Ok(public_lease(&stored))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The lease and fence parameters are the explicit coordinator boundary."
    )]
    fn claim_and_reconcile_existing(
        &self,
        stored: StoredCollection,
        request: &QuorumCollectionRequest<'_>,
        worker_id: &str,
        lease_id: &str,
        lease_ttl_ms: u64,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<QuorumCollectionLease, QuorumStoreError> {
        let lease = self.claim_existing_lease(
            stored,
            worker_id,
            lease_id,
            lease_ttl_ms,
            fence,
            trusted_now_unix_ms,
        )?;
        let stored = self
            .load_by_slot(&lease.authorization_slot_id, Some(fence))?
            .ok_or(QuorumStoreError::Conflict("collection session is absent"))?;
        verify_lease(&stored, &lease, trusted_now_unix_ms)?;
        self.reconcile_external(stored, request, fence, trusted_now_unix_ms)?;
        Ok(lease)
    }

    fn load_exact(
        &self,
        request: &QuorumCollectionRequest<'_>,
        lease: &QuorumCollectionLease,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<StoredCollection, QuorumStoreError> {
        validate_time(trusted_now_unix_ms)?;
        let validated = validate_request(request)?;
        let stored = self
            .load_by_slot(&validated.authorization_slot_id, Some(fence))?
            .ok_or(QuorumStoreError::Conflict("collection session is absent"))?;
        if !matches_request(&stored, request, &validated) {
            return Err(QuorumStoreError::Conflict(
                "request differs from the collection session",
            ));
        }
        verify_lease(&stored, lease, trusted_now_unix_ms)?;
        self.reconcile_external(stored, request, fence, trusted_now_unix_ms)
    }

    fn reconcile_external(
        &self,
        mut stored: StoredCollection,
        request: &QuorumCollectionRequest<'_>,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
    ) -> Result<StoredCollection, QuorumStoreError> {
        let slot_id = quorum_authorization_slot_id(request.body)?;
        let anchored = request
            .context
            .slot_anchor
            .resolve_authorization_slot(&stored.scope_id, &slot_id)
            .map_err(anchor_error)?;
        let bound = stored_bound_checkpoint(&stored)?;
        match &anchored.checkpoint.body.state {
            QuorumSlotState::Bound => {
                let verified = verify_bound_quorum_authorization_slot(
                    request.body,
                    request.context,
                    quorum_time(trusted_now_unix_ms),
                )?;
                if verified.checkpoint().checkpoint_id()?.to_hex() != stored.bound_checkpoint_id {
                    return Err(QuorumStoreError::Conflict(
                        "external bound checkpoint changed after collection claim",
                    ));
                }
                if matches!(
                    stored.state,
                    QuorumCollectionState::Completed | QuorumCollectionState::Burned
                ) {
                    return Err(invalid(
                        "terminal collection session has a nonterminal external slot",
                    ));
                }
            }
            QuorumSlotState::Burned => {
                verify_burned_quorum_authorization_slot(
                    request.body,
                    &bound,
                    &anchored,
                    request.context.history.trust,
                    quorum_time(trusted_now_unix_ms),
                )?;
                if stored.state == QuorumCollectionState::Completed {
                    return Err(invalid(
                        "completed collection session has a burned external slot",
                    ));
                }
                if stored.state != QuorumCollectionState::Burned {
                    self.mark_burned(
                        &mut stored,
                        "external authorization slot was already burned",
                        fence,
                        trusted_now_unix_ms,
                        "quorum.collection.reconcile_burn",
                    )?;
                }
            }
            QuorumSlotState::Completed {
                signer_set_digest,
                availability_receipt,
            } => {
                let blob = anchored
                    .authorization_blob
                    .as_deref()
                    .ok_or_else(|| invalid("completed external slot lacks its authorization"))?;
                let proof = QuorumAuthorizationV1::decode_canonical(blob)?;
                verify_completed_quorum_authorization_slot(
                    &proof,
                    &bound,
                    request.context,
                    quorum_time(trusted_now_unix_ms),
                )?;
                match stored.state {
                    QuorumCollectionState::CertificateReady | QuorumCollectionState::Completed => {
                        if stored.authorization_blob.as_deref() != Some(blob) {
                            return Err(QuorumStoreError::Conflict(
                                "external authorization differs from the local certificate",
                            ));
                        }
                    }
                    QuorumCollectionState::Collecting => {
                        stored.authorization_blob = Some(blob.to_vec());
                        stored.signer_set_digest = Some(signer_set_digest.to_hex());
                        stored.availability_receipt = Some(availability_receipt.clone());
                    }
                    QuorumCollectionState::Burned => {
                        return Err(invalid(
                            "burned collection session has a completed external slot",
                        ));
                    }
                }
                if stored.state != QuorumCollectionState::Completed {
                    let previous_version = stored.row_version;
                    stored.state = QuorumCollectionState::Completed;
                    advance_record(&mut stored, fence, trusted_now_unix_ms)?;
                    self.persist_transition(
                        &stored,
                        previous_version,
                        "quorum.collection.reconcile_completion",
                        fence,
                    )?;
                }
            }
        }
        Ok(stored)
    }

    fn burn_conflicting_request(
        &self,
        mut stored: StoredCollection,
        request: &QuorumCollectionRequest<'_>,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
        reason: &str,
    ) -> Result<(), QuorumStoreError> {
        if stored.coordinator_id != request.coordinator_id {
            return Err(QuorumStoreError::Conflict(
                "coordinator identity differs from the claimed session",
            ));
        }
        if stored.state == QuorumCollectionState::Completed {
            return Err(QuorumStoreError::Conflict(
                "completed collection session cannot be burned",
            ));
        }
        // The stored body, not the conflicting request, names the bound slot.
        let body: QuorumAuthorizationBodyV1 =
            super::decode_record(&stored.authorization_body_json)?;
        let original = QuorumCollectionRequest {
            body: &body,
            context: request.context,
            slot_anchor: request.slot_anchor,
            coordinator_id: request.coordinator_id,
        };
        self.burn_external_slot(&stored, &original, trusted_now_unix_ms)?;
        if stored.state != QuorumCollectionState::Burned {
            self.mark_burned(
                &mut stored,
                reason,
                fence,
                trusted_now_unix_ms,
                "quorum.collection.burn_conflict",
            )?;
        }
        Ok(())
    }

    fn mark_burned(
        &self,
        stored: &mut StoredCollection,
        reason: &str,
        fence: &StoreMutationFence,
        trusted_now_unix_ms: u64,
        mutation_kind: &str,
    ) -> Result<(), QuorumStoreError> {
        validate_burn_reason(reason)?;
        let previous_version = stored.row_version;
        stored.state = QuorumCollectionState::Burned;
        stored.burn_reason = Some(reason.to_owned());
        advance_record(stored, fence, trusted_now_unix_ms)?;
        self.persist_transition(stored, previous_version, mutation_kind, fence)
    }

    fn load_by_slot(
        &self,
        slot_id: &str,
        fence: Option<&StoreMutationFence>,
    ) -> Result<Option<StoredCollection>, QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_read(&mut connection, fence)?;
        let stored = load_collection_by_slot(&transaction, slot_id)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(stored)
    }

    fn persist_transition(
        &self,
        stored: &StoredCollection,
        previous_version: u64,
        mutation_kind: &str,
        fence: &StoreMutationFence,
    ) -> Result<(), QuorumStoreError> {
        let mut connection = self.connection()?;
        let transaction = self.begin_write(&mut connection, fence)?;
        update_collection(&transaction, stored, previous_version)?;
        append_collection_commit(&transaction, self, stored, mutation_kind, fence)?;
        self.commit_write(transaction)?;
        self.sync_after_write(&connection)
    }
}

/// Chain-verify the roster the body names. Current-epoch selection is the
/// slot transition checks' job; this only fixes seats and keys.
fn session_roster(
    request: &QuorumCollectionRequest<'_>,
) -> Result<VerifiedQuorumRoster, QuorumStoreError> {
    let history = &request.context.history;
    Ok(verify_roster_chain(
        &request.body.roster_digest,
        history.resolver,
        history.log,
        history.trust,
        &mut VerifiedRosterCache::new(),
    )?)
}

fn validate_request(
    request: &QuorumCollectionRequest<'_>,
) -> Result<ValidatedRequest, QuorumStoreError> {
    request
        .body
        .validate()
        .map_err(chio_federation::quorum_cert::QuorumVerificationError::from)?;
    validate_runtime_identifier(request.coordinator_id, "coordinator id")?;
    Ok(ValidatedRequest {
        session_id: quorum_authorization_session_id(request.body)?.to_hex(),
        authorization_slot_id: quorum_authorization_slot_id(request.body)?.to_hex(),
        authorization_body_json: canonical(request.body)?,
        signing_message_digest: signing_message_digest(request.body)?.to_hex(),
    })
}

fn matches_request(
    stored: &StoredCollection,
    request: &QuorumCollectionRequest<'_>,
    validated: &ValidatedRequest,
) -> bool {
    stored.session_id == validated.session_id
        && stored.authorization_slot_id == validated.authorization_slot_id
        && stored.signing_message_digest == validated.signing_message_digest
        && stored.authorization_body_json == validated.authorization_body_json
        && stored.coordinator_id == request.coordinator_id
}

fn verify_lease(
    stored: &StoredCollection,
    lease: &QuorumCollectionLease,
    trusted_now_unix_ms: u64,
) -> Result<(), QuorumStoreError> {
    if stored.session_id != lease.session_id
        || stored.authorization_slot_id != lease.authorization_slot_id
        || stored.coordinator_id != lease.coordinator_id
        || stored.coordinator_worker_id != lease.worker_id
        || stored.coordinator_lease_id != lease.lease_id
        || stored.coordinator_owner_epoch != lease.owner_epoch
        || stored.lease_expires_at_unix_ms != lease.expires_at_unix_ms
        || trusted_now_unix_ms >= stored.lease_expires_at_unix_ms
    {
        return Err(QuorumStoreError::Fenced);
    }
    Ok(())
}

fn validate_lease(
    worker_id: &str,
    lease_id: &str,
    lease_ttl_ms: u64,
) -> Result<(), QuorumStoreError> {
    validate_runtime_identifier(worker_id, "worker id")?;
    validate_runtime_identifier(lease_id, "lease id")?;
    if lease_ttl_ms == 0 || lease_ttl_ms > MAX_LEASE_TTL_MS {
        return Err(QuorumStoreError::Conflict(
            "collection lease TTL is outside the supported range",
        ));
    }
    Ok(())
}

fn validate_runtime_identifier(value: &str, field: &'static str) -> Result<(), QuorumStoreError> {
    if value.is_empty()
        || value.len() > MAX_RUNTIME_IDENTIFIER_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid(format!("{field} must be unpadded printable ASCII")));
    }
    Ok(())
}

fn validate_burn_reason(reason: &str) -> Result<(), QuorumStoreError> {
    if reason.is_empty()
        || reason.len() > MAX_BURN_REASON_BYTES
        || reason.trim() != reason
        || reason.bytes().any(|byte| byte.is_ascii_control())
    {
        Err(QuorumStoreError::Conflict(
            "collection burn reason is invalid",
        ))
    } else {
        Ok(())
    }
}

fn advance_record(
    stored: &mut StoredCollection,
    fence: &StoreMutationFence,
    trusted_now_unix_ms: u64,
) -> Result<(), QuorumStoreError> {
    if trusted_now_unix_ms < stored.updated_at_unix_ms {
        return Err(QuorumStoreError::Conflict(
            "trusted time regressed behind the collection session",
        ));
    }
    stored.row_version = stored
        .row_version
        .checked_add(1)
        .ok_or_else(|| invalid("collection row version overflow"))?;
    stored.source_fence = fence.clone();
    stored.updated_at_unix_ms = trusted_now_unix_ms;
    stored.record_digest = collection_record_digest(stored)?;
    Ok(())
}

/// Quorum bodies, rosters and checkpoints count whole seconds. This is the
/// one place the store's millisecond clock enters them, rounded down so a
/// window never opens early.
pub(super) const fn quorum_time(trusted_now_unix_ms: u64) -> u64 {
    trusted_now_unix_ms / 1_000
}

fn lease_expiry(now: u64, ttl: u64) -> Result<u64, QuorumStoreError> {
    now.checked_add(ttl)
        .ok_or_else(|| invalid("collection lease expiry overflow"))
}

fn stored_bound_checkpoint(
    stored: &StoredCollection,
) -> Result<QuorumSlotCheckpointV1, QuorumStoreError> {
    super::decode_record(&stored.bound_checkpoint_json)
}

fn stored_authorization(
    stored: &StoredCollection,
) -> Result<QuorumAuthorizationV1, QuorumStoreError> {
    let blob = stored
        .authorization_blob
        .as_deref()
        .ok_or_else(|| invalid("collection authorization bytes are absent"))?;
    Ok(QuorumAuthorizationV1::decode_canonical(blob)?)
}

fn public_record(stored: &StoredCollection) -> QuorumCollectionSessionRecord {
    QuorumCollectionSessionRecord {
        session_id: stored.session_id.clone(),
        authorization_slot_id: stored.authorization_slot_id.clone(),
        state: stored.state,
        row_version: stored.row_version,
        signature_count: stored.signatures.len(),
    }
}

fn public_lease(stored: &StoredCollection) -> QuorumCollectionLease {
    QuorumCollectionLease {
        session_id: stored.session_id.clone(),
        authorization_slot_id: stored.authorization_slot_id.clone(),
        coordinator_id: stored.coordinator_id.clone(),
        worker_id: stored.coordinator_worker_id.clone(),
        lease_id: stored.coordinator_lease_id.clone(),
        owner_epoch: stored.coordinator_owner_epoch,
        expires_at_unix_ms: stored.lease_expires_at_unix_ms,
    }
}

fn signatures_json(stored: &StoredCollection) -> Result<Vec<u8>, QuorumStoreError> {
    let entries: Vec<_> = stored
        .signatures
        .iter()
        .map(|(member_id, signature)| QuorumMemberSignatureV1 {
            member_id: member_id.clone(),
            signature: signature.clone(),
        })
        .collect();
    canonical(&entries)
}

fn collection_record_digest(stored: &StoredCollection) -> Result<String, QuorumStoreError> {
    prefixed_digest(
        COLLECTION_RECORD_PREFIX,
        &CollectionRecordPreimage {
            format: "chio.quorum.collection-record.v1",
            session_id: &stored.session_id,
            authorization_slot_id: &stored.authorization_slot_id,
            scope_id: &stored.scope_id,
            key_epoch: stored.key_epoch,
            authorization_id: &stored.authorization_id,
            signing_message_digest: &stored.signing_message_digest,
            roster_digest: &stored.roster_digest,
            coordinator_id: &stored.coordinator_id,
            resource_fence: stored.resource_fence,
            authorization_body_json_digest: sha256_hex(&stored.authorization_body_json),
            bound_checkpoint_id: &stored.bound_checkpoint_id,
            bound_checkpoint_json_digest: sha256_hex(&stored.bound_checkpoint_json),
            state: stored.state,
            row_version: stored.row_version,
            signatures_json_digest: sha256_hex(&signatures_json(stored)?),
            authorization_blob_digest: stored.authorization_blob.as_deref().map(sha256_hex),
            signer_set_digest: stored.signer_set_digest.as_deref(),
            availability_receipt: stored.availability_receipt.as_deref(),
            burn_reason: stored.burn_reason.as_deref(),
            coordinator_worker_id: &stored.coordinator_worker_id,
            coordinator_lease_id: &stored.coordinator_lease_id,
            coordinator_owner_epoch: stored.coordinator_owner_epoch,
            lease_expires_at_unix_ms: stored.lease_expires_at_unix_ms,
            source_store_uuid: &stored.source_fence.store_uuid,
            source_lease_id: &stored.source_fence.lease_id,
            source_owner_epoch: stored.source_fence.owner_epoch,
            created_at_unix_ms: stored.created_at_unix_ms,
            updated_at_unix_ms: stored.updated_at_unix_ms,
        },
    )
}

fn collection_projection_key(session_id: &str) -> String {
    format!("collection/{session_id}")
}

fn anchor_error(error: impl std::fmt::Display) -> QuorumStoreError {
    QuorumStoreError::Unavailable(error.to_string())
}

/// Re-derive every stored identity from the canonical body and evidence.
pub(super) fn verify_collection_invariants(
    connection: &rusqlite::Connection,
) -> Result<(), QuorumStoreError> {
    for stored in persistence::load_all_collections(connection)? {
        verify_stored_collection(&stored)?;
        persistence::verify_projection_head(connection, &stored)?;
    }
    Ok(())
}

fn verify_stored_collection(stored: &StoredCollection) -> Result<(), QuorumStoreError> {
    let body: QuorumAuthorizationBodyV1 = super::decode_record(&stored.authorization_body_json)?;
    body.validate()
        .map_err(chio_federation::quorum_cert::QuorumVerificationError::from)?;
    let bound = stored_bound_checkpoint(stored)?;
    if canonical(&body)? != stored.authorization_body_json
        || canonical(&bound)? != stored.bound_checkpoint_json
        || body.scope_id != stored.scope_id
        || body.key_epoch != stored.key_epoch
        || body.authorization_id.to_hex() != stored.authorization_id
        || body.roster_digest.to_hex() != stored.roster_digest
        || body.resource_fence != stored.resource_fence
        || quorum_authorization_session_id(&body)?.to_hex() != stored.session_id
        || quorum_authorization_slot_id(&body)?.to_hex() != stored.authorization_slot_id
        || signing_message_digest(&body)?.to_hex() != stored.signing_message_digest
        || bound.checkpoint_id()?.to_hex() != stored.bound_checkpoint_id
        || bound.body.slot_id.to_hex() != stored.authorization_slot_id
        || bound.body.state != QuorumSlotState::Bound
        || stored.signatures.len() > usize::from(quorum_registration(body.domain).size.members())
    {
        return Err(invalid("collection record binding is invalid"));
    }
    if let Some(blob) = stored.authorization_blob.as_deref() {
        let proof = QuorumAuthorizationV1::decode_canonical(blob)?;
        if proof.body != body
            || proof.canonical_bytes()? != blob
            || stored.signer_set_digest.as_deref()
                != Some(
                    proof
                        .signatures
                        .signer_set_digest()
                        .map_err(chio_federation::quorum_cert::QuorumVerificationError::from)?
                        .to_hex()
                        .as_str(),
                )
        {
            return Err(invalid("collection authorization bytes are invalid"));
        }
    }
    if collection_record_digest(stored)? != stored.record_digest {
        return Err(invalid("collection record digest is invalid"));
    }
    Ok(())
}
