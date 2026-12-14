//! Transactional persistence for the HTTP threshold approval collector.

use super::SqliteApprovalStore;
use chio_kernel::{
    ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorState,
    ThresholdApprovalCollectorStore, ThresholdApprovalCollectorStoreError,
};
use rusqlite::{params, TransactionBehavior};

mod snapshot;
use snapshot::{load_collector, validate_record};

// Keep the aggregate read ceiling and apply the kernel's per-artifact limit
// independently to the proposal, its exact requirement and each vote.
const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 262_144;

fn collector_state_name(state: ThresholdApprovalCollectorState) -> &'static str {
    match state {
        ThresholdApprovalCollectorState::Collecting => "collecting",
        ThresholdApprovalCollectorState::Ready => "ready",
        ThresholdApprovalCollectorState::Delivered => "delivered",
        ThresholdApprovalCollectorState::Cancelled => "cancelled",
    }
}

fn collector_error(error: impl std::fmt::Display) -> ThresholdApprovalCollectorStoreError {
    ThresholdApprovalCollectorStoreError::Backend(error.to_string())
}

fn encode_bounded<T: serde::Serialize>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>, ThresholdApprovalCollectorStoreError> {
    let bytes = chio_core::canonical::canonical_json_bytes(value)
        .map_err(|error| ThresholdApprovalCollectorStoreError::Serialization(error.to_string()))?;
    if bytes.len() > limit {
        return Err(ThresholdApprovalCollectorStoreError::Serialization(
            "threshold approval record exceeds its storage bound".into(),
        ));
    }
    Ok(bytes)
}

fn encode_artifact<T: serde::Serialize>(
    value: &T,
) -> Result<Vec<u8>, ThresholdApprovalCollectorStoreError> {
    encode_bounded(value, MAX_ARTIFACT_BYTES)
}

fn encode_record(
    record: &ThresholdApprovalCollectorProposal,
) -> Result<Vec<u8>, ThresholdApprovalCollectorStoreError> {
    validate_record(record)?;
    encode_bounded(record, MAX_RECORD_BYTES)
}

fn decode_collector(
    bytes: &[u8],
) -> Result<ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorStoreError> {
    chio_core::canonical::UntrustedJsonText::from_wire(bytes, MAX_RECORD_BYTES)
        .and_then(|input| input.decode_signed())
        .map_err(ThresholdApprovalCollectorStoreError::from)
}

impl ThresholdApprovalCollectorStore for SqliteApprovalStore {
    fn create(
        &self,
        proposal: &ThresholdApprovalCollectorProposal,
    ) -> Result<ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorStoreError> {
        if proposal.request_route.is_none()
            || !proposal.tokens.is_empty()
            || proposal.version != 0
            || proposal.state != ThresholdApprovalCollectorState::Collecting
        {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "new threshold approval proposal must start collecting with a bound route and no votes".to_string(),
            ));
        }
        let proposal_json = encode_artifact(&proposal.proposal)?;
        let requirement_json = encode_artifact(&proposal.requirement)?;
        let record_json = encode_record(proposal)?;
        let mut conn = self.pool.get().map_err(collector_error)?;
        super::configure_reservation_connection(&conn).map_err(collector_error)?;
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(collector_error)?;
        if let Some(existing) = load_collector(&transaction, &proposal.proposal.body.proposal_id)? {
            if !existing.registration_matches(proposal)? {
                return Err(ThresholdApprovalCollectorStoreError::Conflict(
                    "proposal id already exists with different content".to_string(),
                ));
            }
            transaction.commit().map_err(collector_error)?;
            return Ok(existing);
        }
        let body = &proposal.proposal.body;
        transaction
            .execute(
                r#"
            INSERT INTO chio_threshold_approval_collectors (
                proposal_id, request_id, governed_intent_hash, subject_fingerprint,
                authorizing_capability_digest, policy_hash, threshold,
                eligible_set_digest, proposal_created_at, proposal_deadline,
                submitter_fingerprint, require_submitter_separation, state,
                version, updated_at, proposal_json, requirement_json, record_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18
            )
            "#,
                params![
                    &body.proposal_id,
                    &body.request_id,
                    &body.governed_intent_hash,
                    body.subject.to_hex(),
                    &body.authorizing_capability_digest,
                    &body.policy_hash,
                    i64::from(body.threshold),
                    &body.eligible_set_digest,
                    i64::try_from(body.proposal_created_at).map_err(collector_error)?,
                    i64::try_from(body.proposal_deadline).map_err(collector_error)?,
                    proposal.submitter.as_ref().map(|key| key.id().to_hex()),
                    i64::from(proposal.require_submitter_separation),
                    collector_state_name(proposal.state),
                    i64::try_from(proposal.version).map_err(collector_error)?,
                    i64::try_from(proposal.updated_at).map_err(collector_error)?,
                    proposal_json,
                    requirement_json,
                    record_json,
                ],
            )
            .map_err(collector_error)?;
        transaction.commit().map_err(collector_error)?;
        Ok(proposal.clone())
    }

    fn bind_request_route(
        &self,
        proposal_id: &str,
        expected_version: u64,
        route: &chio_kernel::threshold_approval::ThresholdApprovalRequest,
    ) -> Result<ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorStoreError> {
        let mut conn = self.pool.get().map_err(collector_error)?;
        super::configure_reservation_connection(&conn).map_err(collector_error)?;
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(collector_error)?;
        let mut record = load_collector(&transaction, proposal_id)?
            .ok_or_else(|| ThresholdApprovalCollectorStoreError::NotFound(proposal_id.into()))?;
        if record.version != expected_version || record.request_route.is_some() {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold proposal changed or already has an authenticated route".to_string(),
            ));
        }
        record.version = record.version.checked_add(1).ok_or_else(|| {
            ThresholdApprovalCollectorStoreError::Conflict("proposal version overflowed".into())
        })?;
        record.request_route = Some(route.clone());
        let changed = transaction
            .execute(
                "UPDATE chio_threshold_approval_collectors SET version = ?1, record_json = ?2
             WHERE proposal_id = ?3 AND version = ?4",
                params![
                    i64::try_from(record.version).map_err(collector_error)?,
                    encode_record(&record)?,
                    proposal_id,
                    i64::try_from(expected_version).map_err(collector_error)?,
                ],
            )
            .map_err(collector_error)?;
        if changed != 1 {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold proposal changed concurrently".into(),
            ));
        }
        transaction.commit().map_err(collector_error)?;
        Ok(record)
    }

    fn get(
        &self,
        proposal_id: &str,
    ) -> Result<Option<ThresholdApprovalCollectorProposal>, ThresholdApprovalCollectorStoreError>
    {
        let mut conn = self.pool.get().map_err(collector_error)?;
        super::configure_reservation_connection(&conn).map_err(collector_error)?;
        let transaction = conn.transaction().map_err(collector_error)?;
        let record = load_collector(&transaction, proposal_id)?;
        transaction.commit().map_err(collector_error)?;
        Ok(record)
    }

    fn append_token(
        &self,
        proposal_id: &str,
        expected_version: u64,
        token: &chio_core::capability::governance::GovernedApprovalToken,
        replaced_token_id: Option<&str>,
        next_state: ThresholdApprovalCollectorState,
        updated_at: u64,
    ) -> Result<ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorStoreError> {
        let mut conn = self.pool.get().map_err(collector_error)?;
        super::configure_reservation_connection(&conn).map_err(collector_error)?;
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(collector_error)?;
        let mut record = load_collector(&transaction, proposal_id)?
            .ok_or_else(|| ThresholdApprovalCollectorStoreError::NotFound(proposal_id.into()))?;
        if record.version != expected_version || record.state.is_terminal() {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval proposal changed concurrently".to_string(),
            ));
        }
        if record.request_route.is_none()
            || updated_at < record.updated_at
            || next_state.is_terminal()
            || !token.is_valid_at(updated_at)
        {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "invalid threshold approval vote update".into(),
            ));
        }
        if record.tokens.iter().any(|existing| {
            existing.id == token.id
                || (existing.approver == token.approver
                    && Some(existing.id.as_str()) != replaced_token_id)
        }) {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval token id or signer is not unique".into(),
            ));
        }
        let previous_state = collector_state_name(record.state);
        let token_digest = token.artifact_digest().map_err(|error| {
            ThresholdApprovalCollectorStoreError::Serialization(error.to_string())
        })?;
        let token_json = encode_artifact(token)?;
        let approver_fingerprint = token.approver.to_hex();
        if let Some(replaced_token_id) = replaced_token_id {
            let existing = record
                .tokens
                .iter_mut()
                .find(|existing| existing.id == replaced_token_id)
                .ok_or_else(|| {
                    ThresholdApprovalCollectorStoreError::Conflict(
                        "threshold approval replacement token disappeared".to_string(),
                    )
                })?;
            if existing.approver != token.approver || existing.expires_at > updated_at {
                return Err(ThresholdApprovalCollectorStoreError::Conflict(
                    "replacement requires an expired vote by the same approver and a new token id"
                        .into(),
                ));
            }
            *existing = token.clone();
        } else {
            record.tokens.push(token.clone());
        }
        record.state = next_state;
        record.version = record.version.checked_add(1).ok_or_else(|| {
            ThresholdApprovalCollectorStoreError::Conflict("proposal version overflowed".into())
        })?;
        record.updated_at = updated_at;
        let record_json = encode_record(&record)?;
        let write_result = if let Some(replaced_token_id) = replaced_token_id {
            transaction.execute(
                r#"
                UPDATE chio_threshold_approval_collector_votes
                SET token_id = ?1, approver_fingerprint = ?2,
                    canonical_token_digest = ?3, token_json = ?4, received_at = ?5
                WHERE proposal_id = ?6 AND token_id = ?7 AND approver_fingerprint = ?2
                "#,
                params![
                    &token.id,
                    approver_fingerprint,
                    token_digest,
                    token_json,
                    i64::try_from(updated_at).map_err(collector_error)?,
                    proposal_id,
                    replaced_token_id,
                ],
            )
        } else {
            transaction.execute(
                r#"
                INSERT INTO chio_threshold_approval_collector_votes (
                    proposal_id, token_id, approver_fingerprint,
                    canonical_token_digest, token_json, received_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
                params![
                    proposal_id,
                    &token.id,
                    approver_fingerprint,
                    token_digest,
                    token_json,
                    i64::try_from(updated_at).map_err(collector_error)?,
                ],
            )
        };
        let changed_vote = write_result.map_err(|error| {
            if matches!(
                &error,
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error {
                        code: rusqlite::ErrorCode::ConstraintViolation,
                        ..
                    },
                    _
                )
            ) {
                ThresholdApprovalCollectorStoreError::Conflict(
                    "threshold approval token id, digest, or signer is not unique".to_string(),
                )
            } else {
                collector_error(error)
            }
        })?;
        if changed_vote != 1 {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval replacement token disappeared".to_string(),
            ));
        }
        let changed = transaction
            .execute(
                r#"
                UPDATE chio_threshold_approval_collectors
                SET state = ?1, version = ?2, updated_at = ?3, record_json = ?4
                WHERE proposal_id = ?5 AND version = ?6 AND state = ?7
                "#,
                params![
                    collector_state_name(next_state),
                    i64::try_from(record.version).map_err(collector_error)?,
                    i64::try_from(updated_at).map_err(collector_error)?,
                    record_json,
                    proposal_id,
                    i64::try_from(expected_version).map_err(collector_error)?,
                    previous_state,
                ],
            )
            .map_err(collector_error)?;
        if changed != 1 {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval proposal changed concurrently".to_string(),
            ));
        }
        transaction.commit().map_err(collector_error)?;
        Ok(record)
    }

    fn transition(
        &self,
        proposal_id: &str,
        expected_version: u64,
        next_state: ThresholdApprovalCollectorState,
        updated_at: u64,
    ) -> Result<ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorStoreError> {
        let mut conn = self.pool.get().map_err(collector_error)?;
        super::configure_reservation_connection(&conn).map_err(collector_error)?;
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(collector_error)?;
        let mut record = load_collector(&transaction, proposal_id)?
            .ok_or_else(|| ThresholdApprovalCollectorStoreError::NotFound(proposal_id.into()))?;
        if record.version != expected_version || record.state.is_terminal() {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval proposal changed concurrently".to_string(),
            ));
        }
        if record.request_route.is_none()
            || updated_at < record.updated_at
            || !next_state.is_terminal()
            || (next_state == ThresholdApprovalCollectorState::Delivered
                && record.state != ThresholdApprovalCollectorState::Ready)
        {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "invalid threshold approval terminal transition".into(),
            ));
        }
        let previous_state = collector_state_name(record.state);
        record.state = next_state;
        record.version = record.version.checked_add(1).ok_or_else(|| {
            ThresholdApprovalCollectorStoreError::Conflict("proposal version overflowed".into())
        })?;
        record.updated_at = updated_at;
        let record_json = encode_record(&record)?;
        let changed = transaction
            .execute(
                r#"
                UPDATE chio_threshold_approval_collectors
                SET state = ?1, version = ?2, updated_at = ?3, record_json = ?4
                WHERE proposal_id = ?5 AND version = ?6 AND state = ?7
                "#,
                params![
                    collector_state_name(next_state),
                    i64::try_from(record.version).map_err(collector_error)?,
                    i64::try_from(updated_at).map_err(collector_error)?,
                    record_json,
                    proposal_id,
                    i64::try_from(expected_version).map_err(collector_error)?,
                    previous_state,
                ],
            )
            .map_err(collector_error)?;
        if changed != 1 {
            return Err(ThresholdApprovalCollectorStoreError::Conflict(
                "threshold approval proposal changed concurrently".to_string(),
            ));
        }
        transaction.commit().map_err(collector_error)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SqliteApprovalStore, ThresholdApprovalCollectorProposal,
        ThresholdApprovalCollectorState::{Collecting, Delivered, Ready},
        ThresholdApprovalCollectorStore, ThresholdApprovalCollectorStoreError, MAX_ARTIFACT_BYTES,
    };
    use chio_core::{
        canonical::canonical_json_bytes,
        capability::{
            governance::{
                GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
                ThresholdApprovalProposal, ThresholdApprovalProposalBody,
                THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
            },
            threshold_approval::{
                ThresholdApprovalRequest, ThresholdApprovalRequirement, ThresholdApproverIdentity,
            },
        },
        crypto::{sha256_hex, AuthorityRole, Keypair, RoleSigner},
    };
    use rusqlite::params;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct Fixture {
        store: SqliteApprovalStore,
        _directory: tempfile::TempDir,
        initial: ThresholdApprovalCollectorProposal,
        alice: Arc<Keypair>,
        bob: Arc<Keypair>,
    }

    impl Fixture {
        fn new() -> TestResult<Self> {
            let directory = tempfile::tempdir()?;
            let store = SqliteApprovalStore::open(directory.path().join("collector.db"))?;
            let alice = Arc::new(Keypair::generate());
            let bob = Arc::new(Keypair::generate());
            let policy = Arc::new(Keypair::generate());
            let requirement = ThresholdApprovalRequirement::new(
                sha256_hex(b"policy"),
                1,
                vec![
                    ThresholdApproverIdentity {
                        identifier: "alice".into(),
                        public_key: alice.public_key(),
                    },
                    ThresholdApproverIdentity {
                        identifier: "bob".into(),
                        public_key: bob.public_key(),
                    },
                ],
                "directory-v1".into(),
                100,
            )?;
            let proposal = ThresholdApprovalProposal::sign(
                ThresholdApprovalProposalBody {
                    schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                    proposal_id: "proposal".into(),
                    request_id: "request".into(),
                    governed_intent_hash: sha256_hex(b"intent"),
                    subject: Keypair::generate().public_key().id(),
                    authorizing_capability_digest: sha256_hex(b"capability"),
                    policy_hash: requirement.policy_hash.clone(),
                    threshold: requirement.threshold,
                    eligible_set_digest: requirement.eligible_set_digest.clone(),
                    proposal_created_at: 100,
                    proposal_deadline: 200,
                    policy_authority: policy.public_key().id(),
                },
                &RoleSigner::new(AuthorityRole::Capability, policy),
            )?;
            let initial = ThresholdApprovalCollectorProposal {
                proposal,
                request_route: Some(ThresholdApprovalRequest::new("request", "server", "tool")?),
                requirement,
                submitter: Some(Keypair::generate().public_key()),
                require_submitter_separation: true,
                state: Collecting,
                tokens: Vec::new(),
                version: 0,
                updated_at: 100,
            };
            assert_eq!(store.create(&initial)?, initial);
            Ok(Self {
                store,
                _directory: directory,
                initial,
                alice,
                bob,
            })
        }

        fn vote(
            &self,
            signer: &Arc<Keypair>,
            id: &str,
            expires_at: u64,
        ) -> TestResult<GovernedApprovalToken> {
            let proposal = &self.initial.proposal;
            Ok(GovernedApprovalToken::sign(
                GovernedApprovalTokenBody {
                    id: id.into(),
                    approver: signer.public_key().id(),
                    subject: proposal.body.subject,
                    governed_intent_hash: proposal.body.governed_intent_hash.clone(),
                    request_id: proposal.body.request_id.clone(),
                    threshold_proposal_hash: Some(proposal.proposal_hash()?),
                    issued_at: 101,
                    expires_at,
                    decision: GovernedApprovalDecision::Approved,
                },
                &RoleSigner::new(AuthorityRole::Subject, signer.clone()),
            )?)
        }

        fn ready(&self) -> TestResult<ThresholdApprovalCollectorProposal> {
            let vote = self.vote(&self.alice, "first", 125)?;
            let record = self
                .store
                .append_token("proposal", 0, &vote, None, Ready, 110)?;
            assert_eq!(self.store.get("proposal")?.as_ref(), Some(&record));
            Ok(record)
        }

        fn assert_inconsistent(&self) {
            assert!(matches!(
                self.store.get("proposal"),
                Err(ThresholdApprovalCollectorStoreError::Serialization(_))
            ));
            assert!(self.store.create(&self.initial).is_err());
        }
    }

    #[test]
    fn collector_registration_requires_exact_requirement_even_at_equal_eligibility() -> TestResult {
        let fixture = Fixture::new()?;
        let mut changed = fixture.initial.clone();
        changed.requirement.directory_version = "directory-v2".into();
        changed.requirement.validate()?;
        assert_eq!(
            changed.requirement.eligible_set_digest,
            fixture.initial.requirement.eligible_set_digest
        );
        assert!(matches!(
            fixture.store.create(&changed),
            Err(ThresholdApprovalCollectorStoreError::Conflict(_))
        ));
        assert_eq!(fixture.store.create(&fixture.initial)?, fixture.initial);
        Ok(())
    }

    #[test]
    fn collector_recomputes_eligibility_even_if_both_requirement_copies_agree() -> TestResult {
        let fixture = Fixture::new()?;
        let mut changed = fixture.initial.clone();
        changed
            .requirement
            .eligible_approvers
            .first_mut()
            .ok_or("missing approver")?
            .public_key = Keypair::generate().public_key();
        fixture.store.pool.get()?.execute(
            "UPDATE chio_threshold_approval_collectors SET requirement_json = ?1, record_json = ?2",
            params![
                canonical_json_bytes(&changed.requirement)?,
                canonical_json_bytes(&changed)?
            ],
        )?;
        fixture.assert_inconsistent();
        Ok(())
    }

    #[test]
    fn collector_requires_exact_signed_proposal_even_at_equal_body_digest() -> TestResult {
        let fixture = Fixture::new()?;
        let original = &fixture.initial.proposal;
        let mut changed = original.clone();
        changed.signature = fixture.vote(&fixture.alice, "other", 125)?.signature;
        assert_ne!(changed, *original);
        assert_eq!(changed.proposal_hash()?, original.proposal_hash()?);
        fixture.store.pool.get()?.execute(
            "UPDATE chio_threshold_approval_collectors SET proposal_json = ?1",
            [canonical_json_bytes(&changed)?],
        )?;
        fixture.assert_inconsistent();
        Ok(())
    }

    #[test]
    fn collector_requires_exact_signed_vote_even_at_equal_body_digest() -> TestResult {
        let fixture = Fixture::new()?;
        let record = fixture.ready()?;
        let original = record.tokens.first().ok_or("missing vote")?;
        let mut changed = original.clone();
        changed.signature = fixture.vote(&fixture.alice, "other", 125)?.signature;
        assert_ne!(changed, *original);
        assert_eq!(changed.artifact_digest()?, original.artifact_digest()?);
        fixture.store.pool.get()?.execute(
            "UPDATE chio_threshold_approval_collector_votes SET token_json = ?1",
            [canonical_json_bytes(&changed)?],
        )?;
        fixture.assert_inconsistent();
        Ok(())
    }

    #[test]
    fn collector_refuses_rebound_signed_vote_even_if_indices_match() -> TestResult {
        let fixture = Fixture::new()?;
        let mut record = fixture.ready()?;
        let vote = record.tokens.first_mut().ok_or("missing vote")?;
        let mut body = vote.body();
        body.threshold_proposal_hash = Some(sha256_hex(b"foreign proposal"));
        *vote = GovernedApprovalToken::sign(
            body,
            &RoleSigner::new(AuthorityRole::Subject, fixture.alice.clone()),
        )?;
        let connection = fixture.store.pool.get()?;
        connection.execute(
            "UPDATE chio_threshold_approval_collector_votes SET token_json = ?1, canonical_token_digest = ?2",
            params![canonical_json_bytes(vote)?, vote.artifact_digest()?],
        )?;
        connection.execute(
            "UPDATE chio_threshold_approval_collectors SET record_json = ?1",
            [canonical_json_bytes(&record)?],
        )?;
        drop(connection);
        fixture.assert_inconsistent();
        Ok(())
    }

    #[test]
    fn collector_replaces_only_expired_votes_by_the_same_key_id() -> TestResult {
        let fixture = Fixture::new()?;
        let record = fixture.ready()?;
        let replacement = fixture.vote(&fixture.alice, "second", 170)?;
        let other = fixture.vote(&fixture.bob, "other", 170)?;
        for (vote, replaced_id, time) in [
            (&replacement, None, 111),
            (&replacement, Some("first"), 124),
            (&other, Some("first"), 125),
        ] {
            assert!(matches!(
                fixture
                    .store
                    .append_token("proposal", 1, vote, replaced_id, Ready, time),
                Err(ThresholdApprovalCollectorStoreError::Conflict(_))
            ));
            assert_eq!(fixture.store.get("proposal")?.as_ref(), Some(&record));
        }
        let updated =
            fixture
                .store
                .append_token("proposal", 1, &replacement, Some("first"), Ready, 125)?;
        assert_eq!(updated.tokens, vec![replacement]);
        let delivered = fixture.store.transition("proposal", 2, Delivered, 130)?;
        assert_eq!(fixture.store.get("proposal")?, Some(delivered));
        Ok(())
    }

    #[test]
    fn collector_requires_received_time_and_bounded_artifacts() -> TestResult {
        let fixture = Fixture::new()?;
        fixture.ready()?;
        let connection = fixture.store.pool.get()?;
        connection.execute(
            "UPDATE chio_threshold_approval_collector_votes SET received_at = 109",
            [],
        )?;
        fixture.assert_inconsistent();
        connection.execute(
            "UPDATE chio_threshold_approval_collector_votes SET received_at = 110, token_json = zeroblob(?1)",
            [i64::try_from(MAX_ARTIFACT_BYTES + 1)?],
        )?;
        fixture.assert_inconsistent();
        Ok(())
    }
}
