//! Budget provenance belongs to both the authenticated authority stream and
//! an independent, live election. Recheck both on replay as well as append.
use super::*;
use crate::budget_store::{AnchorSelection, BudgetAnchorAuthorization};
use chio_core::crypto::{sign_wrapped_for_identity, AuthorityRole, RoleKeyResolver};
use chio_kernel::BudgetStoreError;

const SCHEMA: &str = "chio.budget-snapshot-anchor-commitment.v1";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

fn unauthorized(_: BudgetStoreError) -> AuthorityStoreError {
    refused("independent budget anchor authorization failed")
}

struct ApprovedHead<'a> {
    digest: &'a str,
    leader: &'a str,
    term: u64,
    signer: KeyId,
}

impl ApprovedHead<'_> {
    fn matches(&self, body: &BudgetSnapshotAnchorCommitment) -> bool {
        body.schema == SCHEMA
            && body.leader_url == self.leader
            && body.election_term == self.term
            && body.signer == self.signer
            && body.anchor_set_digest == self.digest
    }

    fn next(
        &self,
        previous: Option<&BudgetSnapshotAnchorCommitment>,
        committed_at: u64,
    ) -> Result<BudgetSnapshotAnchorCommitment, AuthorityStoreError> {
        let sequence = previous
            .map_or(0, |p| p.commit_sequence)
            .checked_add(1)
            .ok_or_else(|| refused("budget anchor sequence overflow"))?;
        authority_sqlite_integer(sequence, "anchor sequence")?;
        authority_sqlite_integer(committed_at, "anchor commit time")?;
        let mut body = BudgetSnapshotAnchorCommitment {
            schema: SCHEMA.into(),
            commit_sequence: sequence,
            previous_chain_digest: previous
                .map_or(GENESIS, |p| p.chain_digest.as_str())
                .to_owned(),
            chain_digest: String::new(),
            anchor_set_digest: self.digest.to_owned(),
            leader_url: self.leader.to_owned(),
            election_term: self.term,
            committed_at,
            signer: self.signer,
        };
        body.chain_digest = budget_snapshot_anchor_chain_digest(&body).map_err(unauthorized)?;
        Ok(body)
    }
}

impl SqliteCapabilityAuthority {
    /// The host must acquire authorization independently of these arguments,
    /// the database rows and the imported snapshot. A retry revalidates the
    /// retained result and never needs another signature for the same head.
    pub fn commit_budget_snapshot_anchor_set(
        &self,
        anchor_set_digest: &str,
        leader_url: &str,
        election_term: u64,
        committed_at: u64,
        authorization: &dyn BudgetAnchorAuthorization,
    ) -> Result<Vec<SignedBudgetSnapshotAnchorCommitment>, AuthorityStoreError> {
        if anchor_set_digest.len() != 64
            || !anchor_set_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || leader_url.is_empty()
            || election_term == 0
        {
            return Err(refused(
                "budget snapshot anchor commitment identity is invalid",
            ));
        }
        authority_sqlite_integer(election_term, "anchor election term")?;
        let mut approval = AnchorSelection::new(authorization).map_err(unauthorized)?;
        let lease = self.select_signer()?;
        if !matches!(lease.head().election(), Some((url, term)) if url == leader_url && term.get()==election_term)
        {
            return Err(refused("budget anchor requires the current elected leader"));
        }
        let mut connection = Self::open_connection(&self.custody)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?;
        let selected = self.signing_state(&tx, &lease, now)?;
        let snapshot = &selected.snapshot;
        if approval.authority() != snapshot || committed_at > now.as_secs() {
            return Err(refused(
                "budget anchor authority or time differs from the current selection",
            ));
        }
        for entry in &snapshot.trusted_keys {
            let enrolled = self.enrollment.issuer(&entry.key_id)?;
            let approved = approval
                .policy()
                .resolve(AuthorityRole::Capability, &entry.key_id)
                .ok_or_else(|| refused("budget issuer is not pinned"))?;
            if approved.id() != enrolled.id() || approved.as_bytes() != enrolled.as_bytes() {
                return Err(refused("budget issuer differs from the operator key"));
            }
        }
        let intended = ApprovedHead {
            digest: anchor_set_digest,
            leader: leader_url,
            term: election_term,
            signer: lease.key_id(),
        };
        let mut chain = Self::read_budget_anchor_commit_chain(&tx)?;
        let previous = chain.last().map(|signed| &signed.body);
        if !previous.is_some_and(|head| intended.matches(head)) {
            let proposal = intended.next(previous, committed_at)?;
            approval
                .verify_proposed(&chain, &proposal)
                .map_err(unauthorized)?;
            lease.check_backend()?;
            lease.require_current(snapshot)?;
            approval.require_current().map_err(unauthorized)?;
            let (outcome, _) =
                sign_wrapped_for_identity(lease.signer(), lease.head().issuer(), SCHEMA, &proposal)
                    .map_err(|_| {
                        refused("budget authority did not sign the selected commitment")
                    })?;
            lease.check_backend()?;
            lease.require_current(snapshot)?;
            self.enrollment
                .keys()
                .verify_single_role(
                    AuthorityRole::Capability,
                    lease.head().issuer(),
                    SCHEMA,
                    &proposal,
                    &outcome.signature,
                )
                .map_err(|_| refused("budget authority returned an invalid signature"))?;
            let (floor, _) = lifecycle::persisted_time_floor(&tx)?;
            approval.require_current().map_err(unauthorized)?;
            write_authority_row(
                &tx,
                "INSERT INTO authority_budget_anchor_commits (
                    commit_sequence, previous_chain_digest, chain_digest,
                    anchor_set_digest, leader_url, election_term, committed_at,
                    signer_key_id, signature
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    authority_sqlite_integer(proposal.commit_sequence, "anchor sequence")?,
                    proposal.previous_chain_digest,
                    proposal.chain_digest,
                    proposal.anchor_set_digest,
                    proposal.leader_url,
                    authority_sqlite_integer(proposal.election_term, "anchor election term")?,
                    authority_sqlite_integer(proposal.committed_at, "anchor commit time")?,
                    proposal.signer.to_hex(),
                    outcome.signature.to_text(),
                ],
            )?;
            // The exact signature is part of this result even if a different
            // signature for the same approved body would also verify.
            chain.push(SignedBudgetSnapshotAnchorCommitment {
                body: proposal,
                signature: outcome.signature,
            });
            Self::require_retained_chain(&tx, &chain)?;
            self.require_signing_readback(&tx, &lease, &selected, now, floor)?;
        }
        let retained = approval.verify_commitments(&chain).map_err(unauthorized)?;
        if !intended.matches(retained) || retained.committed_at > now.as_secs() {
            return Err(refused("persisted budget anchor differs from the request"));
        }
        let after = self.clock.unix_millis()?;
        if after.get() < now.get() {
            return Err(refused(
                "budget authority clock regressed during commitment",
            ));
        }
        self.require_live_signer(&lease, snapshot, after)?;
        lifecycle::persist_observed_time(&tx, after)?;
        self.require_signing_readback(&tx, &lease, &selected, after, after.get())?;
        Self::require_retained_chain(&tx, &chain)?;
        self.custody.validate(&tx)?;
        approval.require_current().map_err(unauthorized)?;
        lease.require_current(snapshot)?;
        tx.commit()?;
        self.custody.validate(&connection)?;
        approval.require_current().map_err(unauthorized)?;
        lease.require_current(snapshot)?;
        Ok(chain)
    }

    fn require_retained_chain(
        connection: &Connection,
        expected: &[SignedBudgetSnapshotAnchorCommitment],
    ) -> Result<(), AuthorityStoreError> {
        if Self::read_budget_anchor_commit_chain(connection)?.as_slice() != expected {
            return Err(refused(
                "stored budget commitments differ from the signed chain",
            ));
        }
        Ok(())
    }

    fn read_budget_anchor_commit_chain(
        connection: &Connection,
    ) -> Result<Vec<SignedBudgetSnapshotAnchorCommitment>, AuthorityStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT commit_sequence, previous_chain_digest, chain_digest,
                   anchor_set_digest, leader_url, election_term, committed_at,
                   signer_key_id, signature
            FROM authority_budget_anchor_commits
            ORDER BY commit_sequence
            "#,
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })?;
        rows.map(|row| {
            let (sequence, previous, chain, anchors, leader, term, at, signer, signature) = row?;
            Ok(SignedBudgetSnapshotAnchorCommitment {
                body: BudgetSnapshotAnchorCommitment {
                    schema: "chio.budget-snapshot-anchor-commitment.v1".to_string(),
                    commit_sequence: authority_unsigned(sequence, "anchor sequence")?,
                    previous_chain_digest: previous,
                    chain_digest: chain,
                    anchor_set_digest: anchors,
                    leader_url: leader,
                    election_term: authority_unsigned(term, "anchor election term")?,
                    committed_at: authority_unsigned(at, "anchor commit time")?,
                    signer: KeyId::from_hex(&signer)?,
                },
                signature: Signature::from_text(&signature)?,
            })
        })
        .collect()
    }
}

#[cfg(test)]
mod tests;
