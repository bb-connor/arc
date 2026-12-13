//! The durable collector rejects inconsistent snapshots before delivery or updates.

use std::sync::{Arc, Barrier};

use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    ThresholdApprovalProposal, ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequest, ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core::crypto::{
    sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner,
};
use chio_kernel::approval::{
    ThresholdApprovalProposalCreationContext, ThresholdApprovalProposalCreationParameters,
};
use chio_kernel::ThresholdApprovalContextResolver;
use chio_kernel::{
    ThresholdApprovalCollector, ThresholdApprovalCollectorProposal,
    ThresholdApprovalCollectorState, ThresholdApprovalCollectorStore,
    ThresholdApprovalCollectorStoreError,
};
use chio_store_sqlite::SqliteApprovalStore;
use rusqlite::Connection;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    directory: tempfile::TempDir,
    authority: Arc<Keypair>,
    approver: Arc<Keypair>,
    keys: Arc<DisjointRoleKeys>,
    initial: ThresholdApprovalCollectorProposal,
    vote: GovernedApprovalToken,
    context: ThresholdApprovalProposalCreationContext,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::with_submitter(None)
    }

    fn with_submitter(submitter: Option<PublicKey>) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let authority = Arc::new(Keypair::generate());
        let approver = Arc::new(Keypair::generate());
        let subject = Keypair::generate().public_key();
        let keys = Arc::new(DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, authority.public_key()),
            (AuthorityRole::Subject, approver.public_key()),
        ])?);
        let requirement = ThresholdApprovalRequirement::new(
            sha256_hex(b"policy"),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "approver".into(),
                public_key: approver.public_key(),
            }],
            "directory-v1".into(),
            100,
        )?;
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "proposal-1".into(),
                request_id: "request-1".into(),
                governed_intent_hash: sha256_hex(b"intent"),
                subject: subject.id(),
                authorizing_capability_digest: sha256_hex(b"capability"),
                policy_hash: requirement.policy_hash.clone(),
                threshold: 1,
                eligible_set_digest: requirement.eligible_set_digest.clone(),
                proposal_created_at: 100,
                proposal_deadline: 200,
                policy_authority: authority.public_key().id(),
            },
            &RoleSigner::new(AuthorityRole::Capability, authority.clone()),
        )?;
        let vote = GovernedApprovalToken::sign(
            GovernedApprovalTokenBody {
                id: "vote-1".into(),
                approver: approver.public_key().id(),
                subject: subject.id(),
                governed_intent_hash: proposal.body.governed_intent_hash.clone(),
                request_id: proposal.body.request_id.clone(),
                threshold_proposal_hash: Some(proposal.proposal_hash()?),
                issued_at: 101,
                expires_at: 199,
                decision: GovernedApprovalDecision::Approved,
            },
            &RoleSigner::new(AuthorityRole::Subject, approver.clone()),
        )?;
        let context = ThresholdApprovalProposalCreationContext::new(
            ThresholdApprovalProposalCreationParameters {
                matched_request: ThresholdApprovalRequest::new("request-1", "server", "tool")?,
                requirement,
                subject,
                governed_intent_hash: proposal.body.governed_intent_hash.clone(),
                authorization_capability_hash: proposal.body.authorizing_capability_digest.clone(),
                authorizing_capability_expires_at: 200,
                governed_operation_expires_at: 200,
                separation_of_duties: submitter.is_some(),
                submitter,
            },
        )?;
        let store = Arc::new(SqliteApprovalStore::open(
            directory.path().join("approvals.db"),
        )?);
        let collector = ThresholdApprovalCollector::new(
            store,
            sha256_hex(b"policy"),
            authority.public_key().id(),
            keys.clone(),
            fixed_context_resolver(context.clone()),
        );
        let initial = collector.create_proposal(proposal, 100)?;
        collector.submit_token("proposal-1", vote.clone(), 110)?;
        Ok(Self {
            directory,
            authority,
            approver,
            keys,
            initial,
            vote,
            context,
        })
    }

    fn connection(&self) -> TestResult<Connection> {
        Ok(Connection::open(
            self.directory.path().join("approvals.db"),
        )?)
    }

    fn reopen(&self) -> TestResult<(Arc<SqliteApprovalStore>, ThresholdApprovalCollector)> {
        let store = Arc::new(SqliteApprovalStore::open(
            self.directory.path().join("approvals.db"),
        )?);
        let collector = ThresholdApprovalCollector::new(
            store.clone(),
            sha256_hex(b"policy"),
            self.authority.public_key().id(),
            self.keys.clone(),
            fixed_context_resolver(self.context.clone()),
        );
        Ok((store, collector))
    }

    fn assert_indexed_vote(&self, vote: &GovernedApprovalToken, now: u64) -> TestResult {
        let (_, collector) = self.reopen()?;
        let restored = collector
            .get_proposal("proposal-1", now)?
            .ok_or("missing proposal")?;
        assert_eq!(restored.proposal, self.initial.proposal);
        assert_eq!(restored.submitter.as_ref(), self.context.submitter());
        assert_eq!(restored.tokens.as_slice(), std::slice::from_ref(vote));
        assert_eq!(restored.proposal.body.subject, self.context.subject().id());
        assert_eq!(&restored.requirement, self.context.requirement());
        assert!(restored
            .proposal
            .verify_signature(&self.authority.public_key().id(), self.keys.as_ref())?);
        assert!(vote.verify_signature_at(
            &self.approver.public_key().id(),
            now,
            self.keys.as_ref()
        )?);

        let conn = self.connection()?;
        let mut statement = conn.prepare(
            "SELECT c.subject_fingerprint, c.submitter_fingerprint, v.approver_fingerprint,
                    c.proposal_json, c.requirement_json, c.record_json,
                    v.canonical_token_digest, v.token_json
             FROM chio_threshold_approval_collectors c
             JOIN chio_threshold_approval_collector_votes v USING (proposal_id)
             WHERE c.proposal_id = ?1",
        )?;
        let mut rows = statement.query(["proposal-1"])?;
        let row = rows.next()?.ok_or("missing indexed vote")?;
        assert_eq!(
            row.get::<_, String>("subject_fingerprint")?,
            self.context.subject().id().to_hex()
        );
        assert_eq!(
            row.get::<_, Option<String>>("submitter_fingerprint")?,
            self.context.submitter().map(|key| key.id().to_hex())
        );
        assert_eq!(
            row.get::<_, String>("approver_fingerprint")?,
            self.approver.public_key().id().to_hex()
        );
        assert_eq!(
            row.get::<_, Vec<u8>>("proposal_json")?,
            chio_core::canonical_json_bytes(&self.initial.proposal)?
        );
        assert_eq!(
            row.get::<_, Vec<u8>>("requirement_json")?,
            chio_core::canonical_json_bytes(&self.initial.requirement)?
        );
        assert_eq!(
            row.get::<_, Vec<u8>>("record_json")?,
            chio_core::canonical_json_bytes(&restored)?
        );
        assert_eq!(
            row.get::<_, String>("canonical_token_digest")?,
            vote.artifact_digest()?
        );
        assert_eq!(
            row.get::<_, Vec<u8>>("token_json")?,
            chio_core::canonical_json_bytes(vote)?
        );
        assert!(rows.next()?.is_none());
        Ok(())
    }

    fn assert_rejected_without_writes(&self) -> TestResult {
        let conn = self.connection()?;
        let before = persisted_rows(&conn)?;
        let (store, collector) = self.reopen()?;
        let read = store.get("proposal-1");
        assert!(
            matches!(&read, Err(ThresholdApprovalCollectorStoreError::Serialization(reason))
                if reason == "threshold approval persisted records are inconsistent"),
            "{read:?}"
        );
        assert!(store.create(&self.initial).is_err());
        assert!(collector.get_proposal("proposal-1", 120).is_err());
        assert!(collector.deliver("proposal-1", 120).is_err());
        assert!(collector.cancel("proposal-1", 120).is_err());
        assert!(store
            .append_token(
                "proposal-1",
                1,
                &self.vote,
                Some("vote-1"),
                ThresholdApprovalCollectorState::Ready,
                120,
            )
            .is_err());
        assert!(store
            .transition(
                "proposal-1",
                1,
                ThresholdApprovalCollectorState::Delivered,
                120,
            )
            .is_err());
        assert_eq!(before, persisted_rows(&conn)?);
        Ok(())
    }
}

fn persisted_rows(connection: &Connection) -> TestResult<Vec<Vec<rusqlite::types::Value>>> {
    let mut rows = Vec::new();
    for sql in [
        "SELECT * FROM chio_threshold_approval_collectors ORDER BY proposal_id",
        "SELECT * FROM chio_threshold_approval_collector_votes ORDER BY proposal_id, token_id",
    ] {
        let mut statement = connection.prepare(sql)?;
        let columns = statement.column_count();
        let mut cursor = statement.query([])?;
        while let Some(row) = cursor.next()? {
            rows.push(
                (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
    }
    Ok(rows)
}

fn fixed_context_resolver(
    context: ThresholdApprovalProposalCreationContext,
) -> Arc<dyn ThresholdApprovalContextResolver> {
    Arc::new(move |_: &str, _: u64| Ok(context.clone()))
}

#[test]
fn indexed_key_ids_preserve_signed_material_on_insert_and_vote_replacement() -> TestResult {
    let fixture = Fixture::with_submitter(Some(Keypair::generate().public_key()))?;
    fixture.assert_indexed_vote(&fixture.vote, 110)?;
    let mut body = fixture.vote.body();
    body.id = "replacement".into();
    body.issued_at = fixture.vote.expires_at;
    body.expires_at = fixture.initial.proposal.body.proposal_deadline;
    let replacement = GovernedApprovalToken::sign(
        body,
        &RoleSigner::new(AuthorityRole::Subject, fixture.approver.clone()),
    )?;
    let (_, collector) = fixture.reopen()?;
    let updated =
        collector.submit_token("proposal-1", replacement.clone(), replacement.issued_at)?;
    assert_eq!(updated.version, 2);
    drop(collector);
    fixture.assert_indexed_vote(&replacement, replacement.issued_at)
}

#[test]
fn recovery_refuses_swapped_key_ids_and_full_keys_in_each_fingerprint_index() -> TestResult {
    let submitter = Keypair::generate().public_key();
    let fixture = Fixture::with_submitter(Some(submitter.clone()))?;
    let conn = fixture.connection()?;
    // Keep the original full pins for the legacy spelling controls. Signed
    // proposal and vote fields carry only their independently derived ids.
    let subject = fixture.context.subject();
    let approver_key = fixture.approver.public_key();
    let approver = &approver_key;
    assert_eq!(fixture.initial.proposal.body.subject, subject.id());
    assert_eq!(fixture.vote.approver, approver.id());
    for (sql, key, wrong_key) in [
        (
            "UPDATE chio_threshold_approval_collectors SET subject_fingerprint = ?1",
            subject,
            approver,
        ),
        (
            "UPDATE chio_threshold_approval_collectors SET submitter_fingerprint = ?1",
            &submitter,
            subject,
        ),
        (
            "UPDATE chio_threshold_approval_collector_votes SET approver_fingerprint = ?1",
            approver,
            &submitter,
        ),
    ] {
        let expected = key.id().to_hex();
        for wrong in [
            wrong_key.id().to_hex(),
            key.to_text(),
            hex::encode(key.as_bytes()),
            sha256_hex(key.as_bytes()),
            format!(" {expected}"),
        ] {
            assert_ne!(wrong, expected);
            assert_eq!(conn.execute(sql, [&wrong])?, 1);
            fixture.assert_rejected_without_writes()?;
            assert_eq!(conn.execute(sql, [&expected])?, 1);
        }
    }
    fixture.assert_indexed_vote(&fixture.vote, 110)
}

#[test]
fn recovery_requires_submitter_index_presence_to_match_the_typed_record() -> TestResult {
    let submitter = Keypair::generate().public_key();
    for (record, index) in [
        (None, Some(submitter.id().to_hex())),
        (Some(submitter), None),
    ] {
        let fixture = Fixture::with_submitter(record)?;
        fixture.assert_indexed_vote(&fixture.vote, 110)?;
        assert_eq!(
            fixture.connection()?.execute(
                "UPDATE chio_threshold_approval_collectors SET submitter_fingerprint = ?1",
                [index],
            )?,
            1
        );
        fixture.assert_rejected_without_writes()?;
    }
    Ok(())
}

#[test]
fn recovery_rejects_index_and_aggregate_disagreement() -> TestResult {
    for mutation in [
        "UPDATE chio_threshold_approval_collectors SET request_id = 'different-request'",
        "UPDATE chio_threshold_approval_collectors SET policy_hash = 'different-policy'",
        "UPDATE chio_threshold_approval_collectors SET state = 'collecting'",
        "UPDATE chio_threshold_approval_collectors SET version = 9",
        "UPDATE chio_threshold_approval_collectors SET updated_at = 109",
        "UPDATE chio_threshold_approval_collectors SET updated_at = -1",
        "UPDATE chio_threshold_approval_collectors SET submitter_fingerprint = 'different-submitter'",
        "UPDATE chio_threshold_approval_collectors SET proposal_json = x'7b7d'",
        "UPDATE chio_threshold_approval_collectors SET requirement_json = x'7b7d'",
    ] {
        let fixture = Fixture::new()?;
        assert_eq!(fixture.connection()?.execute(mutation, [])?, 1);
        fixture.assert_rejected_without_writes()?;
    }
    Ok(())
}

#[test]
fn recovery_rejects_missing_or_rebound_vote_rows() -> TestResult {
    for mutation in [
        "DELETE FROM chio_threshold_approval_collector_votes",
        "UPDATE chio_threshold_approval_collector_votes SET token_id = 'different-token'",
        "UPDATE chio_threshold_approval_collector_votes SET canonical_token_digest = 'different-digest'",
        "UPDATE chio_threshold_approval_collector_votes SET approver_fingerprint = 'different-approver'",
        "UPDATE chio_threshold_approval_collector_votes SET token_json = x'7b7d'",
        "UPDATE chio_threshold_approval_collector_votes SET received_at = 100",
        "UPDATE chio_threshold_approval_collector_votes SET received_at = -1",
        "UPDATE chio_threshold_approval_collector_votes SET received_at = 111",
    ] {
        let fixture = Fixture::new()?;
        assert_eq!(fixture.connection()?.execute(mutation, [])?, 1);
        fixture.assert_rejected_without_writes()?;
    }
    Ok(())
}

#[test]
fn recovered_creation_retry_rechecks_all_persisted_material() -> TestResult {
    let fixture = Fixture::new()?;
    let initial = chio_core::canonical_json_bytes(&fixture.initial)?;
    fixture.connection()?.execute(
        "UPDATE chio_threshold_approval_collectors SET record_json = ?1",
        [&initial],
    )?;
    let (store, _) = fixture.reopen()?;
    assert!(store.create(&fixture.initial).is_err());
    Ok(())
}

#[test]
fn recovered_delivery_preserves_signed_tokens_and_terminal_state() -> TestResult {
    let fixture = Fixture::new()?;
    let (_, collector) = fixture.reopen()?;
    let delivered = collector.deliver("proposal-1", 120)?;
    assert_eq!(delivered.proposal, fixture.initial.proposal);
    assert_eq!(delivered.tokens, vec![fixture.vote.clone()]);
    drop(collector);
    let (_, collector) = fixture.reopen()?;
    let restored = collector
        .get_proposal("proposal-1", 120)?
        .ok_or("missing proposal")?;
    assert_eq!(restored.state, ThresholdApprovalCollectorState::Delivered);
    assert_eq!(collector.deliver("proposal-1", 121)?, delivered);
    Ok(())
}

#[test]
fn concurrent_identical_creations_are_idempotent() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, _) = fixture.reopen()?;
    let mut initial = fixture.initial.clone();
    let mut body = initial.proposal.body.clone();
    body.proposal_id = "concurrent-proposal".into();
    initial.proposal = ThresholdApprovalProposal::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, fixture.authority.clone()),
    )?;
    let barrier = Arc::new(Barrier::new(8));
    let workers = (0..8)
        .map(|_| {
            let store = store.clone();
            let initial = initial.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.create(&initial)
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().map_err(|_| "creation worker panicked")??;
    }
    assert_eq!(store.get("concurrent-proposal")?, Some(initial));
    Ok(())
}

#[test]
fn concurrent_delivery_transitions_have_exactly_one_winner() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, _) = fixture.reopen()?;
    let barrier = Arc::new(Barrier::new(8));
    let workers = (0..8)
        .map(|_| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.transition(
                    "proposal-1",
                    1,
                    ThresholdApprovalCollectorState::Delivered,
                    120,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut winners = 0;
    for worker in workers {
        match worker.join().map_err(|_| "delivery worker panicked")? {
            Ok(_) => winners += 1,
            Err(ThresholdApprovalCollectorStoreError::Conflict(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert_eq!(winners, 1);
    let persisted = store.get("proposal-1")?.ok_or("missing proposal")?;
    assert_eq!(persisted.state, ThresholdApprovalCollectorState::Delivered);
    assert_eq!(persisted.version, 2);
    Ok(())
}

#[test]
fn integer_overflow_rolls_back_vote_and_parent_changes() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, _) = fixture.reopen()?;
    let mut record = store.get("proposal-1")?.ok_or("missing proposal")?;
    record.version = u64::try_from(i64::MAX)?;
    fixture.connection()?.execute(
        "UPDATE chio_threshold_approval_collectors SET version = ?1, record_json = ?2",
        rusqlite::params![i64::MAX, chio_core::canonical_json_bytes(&record)?],
    )?;
    assert!(store
        .append_token(
            "proposal-1",
            record.version,
            &fixture.vote,
            Some("vote-1"),
            ThresholdApprovalCollectorState::Ready,
            120,
        )
        .is_err());
    // A duplicate vote is refused before SQL. Also exercise a valid
    // replacement so the overflow occurs after the vote row has changed.
    let mut replacement = fixture.vote.body();
    replacement.id = "vote-replacement".into();
    replacement.issued_at = fixture.vote.expires_at;
    replacement.expires_at = fixture.initial.proposal.body.proposal_deadline;
    let replacement = GovernedApprovalToken::sign(
        replacement,
        &RoleSigner::new(AuthorityRole::Subject, fixture.approver.clone()),
    )?;
    assert!(matches!(
        store.append_token(
            "proposal-1",
            record.version,
            &replacement,
            Some(&fixture.vote.id),
            ThresholdApprovalCollectorState::Ready,
            replacement.issued_at,
        ),
        Err(ThresholdApprovalCollectorStoreError::Backend(_))
    ));
    assert!(store
        .transition(
            "proposal-1",
            record.version,
            ThresholdApprovalCollectorState::Delivered,
            120,
        )
        .is_err());
    assert_eq!(store.get("proposal-1")?, Some(record));
    let received_at: i64 = fixture.connection()?.query_row(
        "SELECT received_at FROM chio_threshold_approval_collector_votes",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(received_at, 110);
    Ok(())
}

#[test]
fn creation_retry_compares_canonical_artifacts() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, _) = fixture.reopen()?;
    let mut initial = fixture.initial.clone();
    let mut body = initial.proposal.body.clone();
    body.proposal_id = "canonical-proposal".into();
    initial.proposal = ThresholdApprovalProposal::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, fixture.authority.clone()),
    )?;
    store.create(&initial)?;
    store.create(&initial)?;
    assert_eq!(store.get("canonical-proposal")?, Some(initial));
    Ok(())
}

#[test]
fn trusted_context_migration_survives_reopen_without_rewriting_delivery_time() -> TestResult {
    let fixture = Fixture::new()?;
    let (_, collector) = fixture.reopen()?;
    let response = collector.deliver("proposal-1", 120)?;
    let mut retained = collector
        .get_proposal("proposal-1", 120)?
        .ok_or("missing proposal")?;
    retained.request_route = None;
    drop(collector);
    fixture.connection()?.execute(
        "UPDATE chio_threshold_approval_collectors SET record_json = ?1",
        [chio_core::canonical_json_bytes(&retained)?],
    )?;
    let (_, collector) = fixture.reopen()?;
    assert!(collector.get_proposal("proposal-1", 121).is_err());
    let bound = collector.bind_existing_proposal("proposal-1", 122)?;
    assert_eq!(bound.updated_at, 120);
    assert_eq!(bound.tokens, retained.tokens);
    assert_eq!(bound.version, retained.version + 1);
    drop(collector);
    let (_, collector) = fixture.reopen()?;
    assert_eq!(collector.bind_existing_proposal("proposal-1", 123)?, bound);
    assert_eq!(collector.deliver("proposal-1", 124)?, response);
    Ok(())
}

#[test]
fn creation_and_vote_acknowledgement_retries_survive_reopen() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, collector) = fixture.reopen()?;
    let ready = store.get("proposal-1")?.ok_or("missing proposal")?;
    assert_eq!(
        collector.create_proposal(fixture.initial.proposal.clone(), 120)?,
        ready
    );
    assert_eq!(
        collector.submit_token("proposal-1", fixture.vote.clone(), 121)?,
        ready
    );
    assert_eq!(store.get("proposal-1")?, Some(ready));
    let received_at: i64 = fixture.connection()?.query_row(
        "SELECT received_at FROM chio_threshold_approval_collector_votes",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(received_at, 110);
    Ok(())
}

#[test]
fn context_migration_overflow_rolls_back_without_rewriting_votes() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, collector) = fixture.reopen()?;
    let mut retained = store.get("proposal-1")?.ok_or("missing proposal")?;
    retained.request_route = None;
    retained.version = u64::try_from(i64::MAX)?;
    fixture.connection()?.execute(
        "UPDATE chio_threshold_approval_collectors SET version = ?1, record_json = ?2",
        rusqlite::params![i64::MAX, chio_core::canonical_json_bytes(&retained)?],
    )?;
    assert!(collector.bind_existing_proposal("proposal-1", 120).is_err());
    drop(collector);
    drop(store);
    let (store, _) = fixture.reopen()?;
    assert_eq!(store.get("proposal-1")?, Some(retained));
    let received_at: i64 = fixture.connection()?.query_row(
        "SELECT received_at FROM chio_threshold_approval_collector_votes",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(received_at, 110);
    Ok(())
}

#[test]
fn equal_body_retries_authenticate_the_presented_signatures_without_rewriting_history() -> TestResult
{
    let fixture = Fixture::new()?;
    let connection = fixture.connection()?;
    let before = persisted_rows(&connection)?;
    let (store, collector) = fixture.reopen()?;
    let ready = store.get("proposal-1")?.ok_or("missing proposal")?;
    let proposal = ThresholdApprovalProposal::sign(
        fixture.initial.proposal.body.clone(),
        &RoleSigner::new(AuthorityRole::Capability, fixture.authority.clone()),
    )?;
    let vote = GovernedApprovalToken::sign(
        fixture.vote.body(),
        &RoleSigner::new(AuthorityRole::Subject, fixture.approver.clone()),
    )?;
    assert_eq!(
        proposal.proposal_hash()?,
        fixture.initial.proposal.proposal_hash()?
    );
    assert_eq!(vote.artifact_digest()?, fixture.vote.artifact_digest()?);
    assert_eq!(collector.create_proposal(proposal.clone(), 120)?, ready);
    assert_eq!(
        collector.submit_token("proposal-1", vote.clone(), 121)?,
        ready
    );

    let mut wrong_proposal = proposal;
    wrong_proposal.signature = vote.signature.clone();
    assert_eq!(
        wrong_proposal.proposal_hash()?,
        fixture.initial.proposal.proposal_hash()?
    );
    assert!(collector.create_proposal(wrong_proposal, 122).is_err());
    let mut wrong_vote = vote;
    wrong_vote.signature = fixture.initial.proposal.signature.clone();
    assert_eq!(
        wrong_vote.artifact_digest()?,
        fixture.vote.artifact_digest()?
    );
    assert!(collector
        .submit_token("proposal-1", wrong_vote, 123)
        .is_err());
    assert_eq!(persisted_rows(&connection)?, before);
    Ok(())
}

#[test]
fn recovery_requires_the_selected_capability_pin_even_with_the_original_key_available() -> TestResult
{
    let fixture = Fixture::new()?;
    let connection = fixture.connection()?;
    let before = persisted_rows(&connection)?;
    let (store, original) = fixture.reopen()?;
    assert!(original.get_proposal("proposal-1", 120)?.is_some());
    let previous = fixture.authority.public_key();
    let replacement = Keypair::generate().public_key();
    let overlap = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, previous.clone()),
        (AuthorityRole::Capability, replacement.clone()),
        (AuthorityRole::Subject, fixture.approver.public_key()),
    ])?;
    let wrong_role = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, previous.clone()),
        (AuthorityRole::Subject, fixture.approver.public_key()),
    ])?;
    for (pin, keys) in [(replacement.id(), overlap), (previous.id(), wrong_role)] {
        let collector = ThresholdApprovalCollector::new(
            store.clone(),
            sha256_hex(b"policy"),
            pin,
            Arc::new(keys),
            fixed_context_resolver(fixture.context.clone()),
        );
        assert!(collector.get_proposal("proposal-1", 120).is_err());
        assert!(collector.deliver("proposal-1", 120).is_err());
        assert_eq!(persisted_rows(&connection)?, before);
    }
    Ok(())
}

#[test]
fn recovery_cannot_substitute_a_consistent_stored_requirement_for_live_context() -> TestResult {
    let fixture = Fixture::new()?;
    let (store, _) = fixture.reopen()?;
    let mut retained = store.get("proposal-1")?.ok_or("missing proposal")?;
    retained.requirement.directory_version = "unapproved-directory".into();
    retained.requirement.validate()?;
    assert_eq!(
        retained.requirement.eligible_set_digest,
        fixture.initial.requirement.eligible_set_digest
    );
    let connection = fixture.connection()?;
    connection.execute(
        "UPDATE chio_threshold_approval_collectors SET record_json = ?1, requirement_json = ?2",
        rusqlite::params![
            chio_core::canonical_json_bytes(&retained)?,
            chio_core::canonical_json_bytes(&retained.requirement)?,
        ],
    )?;
    let before = persisted_rows(&connection)?;
    let (store, collector) = fixture.reopen()?;
    assert_eq!(store.get("proposal-1")?, Some(retained));
    assert!(collector.get_proposal("proposal-1", 120).is_err());
    assert!(collector.deliver("proposal-1", 120).is_err());
    assert_eq!(persisted_rows(&connection)?, before);
    Ok(())
}

#[test]
fn recovery_authenticates_both_signatures_when_all_copies_agree() -> TestResult {
    for change_proposal in [false, true] {
        let fixture = Fixture::new()?;
        let (store, _) = fixture.reopen()?;
        let mut retained = store.get("proposal-1")?.ok_or("missing proposal")?;
        let vote = retained.tokens.first_mut().ok_or("missing vote")?;
        if change_proposal {
            retained.proposal.signature = fixture.vote.signature.clone();
        } else {
            vote.signature = fixture.initial.proposal.signature.clone();
        }
        assert_eq!(vote.artifact_digest()?, fixture.vote.artifact_digest()?);
        assert_eq!(
            retained.proposal.proposal_hash()?,
            fixture.initial.proposal.proposal_hash()?
        );
        let connection = fixture.connection()?;
        connection.execute(
            "UPDATE chio_threshold_approval_collector_votes SET token_json = ?1",
            [chio_core::canonical_json_bytes(vote)?],
        )?;
        connection.execute(
            "UPDATE chio_threshold_approval_collectors SET record_json = ?1, proposal_json = ?2",
            rusqlite::params![
                chio_core::canonical_json_bytes(&retained)?,
                chio_core::canonical_json_bytes(&retained.proposal)?,
            ],
        )?;
        let before = persisted_rows(&connection)?;
        let (store, collector) = fixture.reopen()?;
        assert_eq!(store.get("proposal-1")?, Some(retained));
        assert!(collector.get_proposal("proposal-1", 120).is_err());
        assert!(collector
            .create_proposal(fixture.initial.proposal.clone(), 120)
            .is_err());
        assert!(collector.deliver("proposal-1", 120).is_err());
        assert_eq!(persisted_rows(&connection)?, before);
    }
    Ok(())
}
