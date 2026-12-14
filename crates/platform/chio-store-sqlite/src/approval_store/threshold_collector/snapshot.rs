//! Reconcile the aggregate and indexed records inside the caller's transaction.
//!
//! These checks establish internal consistency only. The kernel authenticates
//! the retained proposal and approvals against independently trusted authority
//! and rechecks the current request context before collection or delivery.

use super::{
    collector_error, collector_state_name, decode_collector, encode_artifact, encode_record,
    ThresholdApprovalCollectorProposal, ThresholdApprovalCollectorState,
    ThresholdApprovalCollectorStoreError, MAX_ARTIFACT_BYTES, MAX_RECORD_BYTES,
};
use chio_core::capability::governance::GovernedApprovalDecision;
use chio_core::capability::threshold_approval::{
    ThresholdApprovalRequest, MAX_THRESHOLD_APPROVAL_IDENTIFIER_BYTES,
    MAX_THRESHOLD_APPROVAL_TOKENS,
};
use rusqlite::{params, types::ValueRef, Connection, Row};
use std::collections::BTreeSet;

type StoreResult<T> = Result<T, ThresholdApprovalCollectorStoreError>;

fn inconsistent() -> ThresholdApprovalCollectorStoreError {
    ThresholdApprovalCollectorStoreError::Serialization(
        "threshold approval persisted records are inconsistent".to_string(),
    )
}

// Match the kernel's governed approval reservation identifier bound.
const MAX_TOKEN_ID_BYTES: usize = 512;

/// Validate immutable bindings and mutable history at the recorded time.
/// The eligible set is a retained part of the statement, never a key provider.
pub(super) fn validate_record(record: &ThresholdApprovalCollectorProposal) -> StoreResult<()> {
    let body = &record.proposal.body;
    let requirement = &record.requirement;
    if requirement.eligible_approvers.len() > MAX_THRESHOLD_APPROVAL_TOKENS
        || record.tokens.len() > requirement.eligible_approvers.len()
    {
        return Err(inconsistent());
    }
    body.validate().map_err(|_| inconsistent())?;
    // F1 rebuilds the sorted directory, checks distinct keys and identifiers,
    // recomputes its digest and compares the complete canonical requirement.
    requirement.validate().map_err(|_| inconsistent())?;
    let deadline = body
        .proposal_created_at
        .checked_add(requirement.timeout_seconds)
        .ok_or_else(inconsistent)?;
    if body.proposal_id.chars().count() > 512
        || body.proposal_id.chars().any(char::is_control)
        || body.request_id.len() > MAX_THRESHOLD_APPROVAL_IDENTIFIER_BYTES
        || body.request_id.chars().any(char::is_control)
        || body.policy_hash != requirement.policy_hash
        || body.threshold != requirement.threshold
        || body.eligible_set_digest != requirement.eligible_set_digest
        || body.proposal_deadline > deadline
        || requirement
            .eligible_approvers
            .iter()
            .any(|entry| entry.public_key.id() == body.policy_authority)
        || (record.require_submitter_separation && record.submitter.is_none())
        || record.updated_at < body.proposal_created_at
        || (record.state != ThresholdApprovalCollectorState::Cancelled
            && record.updated_at >= body.proposal_deadline)
    {
        return Err(inconsistent());
    }

    // Unbound history may be read for explicit authenticated route binding.
    // Never infer a missing route from the proposal or the SQLite index.
    if let Some(route) = &record.request_route {
        if route.request_id() != body.request_id {
            return Err(inconsistent());
        }
        ThresholdApprovalRequest::new(route.request_id(), route.server_id(), route.tool_name())
            .map_err(|_| inconsistent())?;
    }
    validate_token_bindings(record)
}

fn validate_token_bindings(record: &ThresholdApprovalCollectorProposal) -> StoreResult<()> {
    let body = &record.proposal.body;
    let proposal_hash = record
        .proposal
        .proposal_hash()
        .map_err(|_| inconsistent())?;
    let mut ids = BTreeSet::new();
    let mut signers = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for token in &record.tokens {
        if token.id.is_empty()
            || token.id.len() > MAX_TOKEN_ID_BYTES
            || token.id.trim() != token.id
            || token.id.chars().any(char::is_control)
            || token.subject != body.subject
            || token.request_id != body.request_id
            || token.governed_intent_hash != body.governed_intent_hash
            || token.threshold_proposal_hash.as_deref() != Some(proposal_hash.as_str())
            || token.decision != GovernedApprovalDecision::Approved
            || token.issued_at < body.proposal_created_at
            || token.issued_at > record.updated_at
            || token.issued_at >= token.expires_at
            || token.expires_at > body.proposal_deadline
            || !record
                .requirement
                .eligible_approvers
                .iter()
                .any(|entry| entry.public_key.id() == token.approver)
            || (record.require_submitter_separation
                && record
                    .submitter
                    .as_ref()
                    .is_some_and(|key| key.id() == token.approver))
            || !ids.insert(token.id.as_str())
            || !signers.insert(token.approver)
            || !digests.insert(token.artifact_digest().map_err(|_| inconsistent())?)
        {
            return Err(inconsistent());
        }
    }

    // An expired vote may still be retained in a previously ready snapshot.
    // Count only at the historical transition time, never at reload time.
    let active = record
        .tokens
        .iter()
        .filter(|token| token.is_valid_at(record.updated_at))
        .count();
    let threshold = usize::try_from(body.threshold).map_err(|_| inconsistent())?;
    let state_consistent = match record.state {
        ThresholdApprovalCollectorState::Collecting => active < threshold,
        ThresholdApprovalCollectorState::Ready | ThresholdApprovalCollectorState::Delivered => {
            active >= threshold
        }
        ThresholdApprovalCollectorState::Cancelled => true,
    };
    let minimum_version = u64::try_from(record.tokens.len())
        .map_err(|_| inconsistent())?
        .checked_add(u64::from(record.state.is_terminal()))
        .ok_or_else(inconsistent)?;
    if !state_consistent || record.version < minimum_version {
        return Err(inconsistent());
    }
    Ok(())
}

pub(super) fn load_collector(
    connection: &Connection,
    proposal_id: &str,
) -> StoreResult<Option<ThresholdApprovalCollectorProposal>> {
    let mut statement = connection
        .prepare("SELECT * FROM chio_threshold_approval_collectors WHERE proposal_id = ?1")
        .map_err(collector_error)?;
    let mut rows = statement.query([proposal_id]).map_err(collector_error)?;
    let Some(row) = rows.next().map_err(collector_error)? else {
        return Ok(None);
    };
    let record_bytes = blob(row, "record_json", MAX_RECORD_BYTES)?;
    let record = decode_collector(record_bytes)?;
    // Retain the signed JSON parser's duplicate and number checks, then
    // require this exact typed snapshot to reproduce the complete blob.
    if record_bytes != encode_record(&record)? {
        return Err(inconsistent());
    }
    let body = &record.proposal.body;
    let submitter = record.submitter.as_ref().map(|key| key.id().to_hex());
    if body.proposal_id != proposal_id
        || text(row, "request_id")? != body.request_id
        || text(row, "governed_intent_hash")? != body.governed_intent_hash
        || text(row, "subject_fingerprint")? != body.subject.to_hex()
        || text(row, "authorizing_capability_digest")? != body.authorizing_capability_digest
        || text(row, "policy_hash")? != body.policy_hash
        || unsigned_column(row, "threshold")? != u64::from(body.threshold)
        || text(row, "eligible_set_digest")? != body.eligible_set_digest
        || unsigned_column(row, "proposal_created_at")? != body.proposal_created_at
        || unsigned_column(row, "proposal_deadline")? != body.proposal_deadline
        || row
            .get_ref("submitter_fingerprint")
            .map_err(collector_error)?
            .as_str_or_null()
            .map_err(|_| inconsistent())?
            != submitter.as_deref()
        || unsigned_column(row, "require_submitter_separation")?
            != u64::from(record.require_submitter_separation)
        || text(row, "state")? != collector_state_name(record.state)
        || unsigned_column(row, "version")? != record.version
        || unsigned_column(row, "updated_at")? != record.updated_at
        || blob(row, "proposal_json", MAX_ARTIFACT_BYTES)? != encode_artifact(&record.proposal)?
        || blob(row, "requirement_json", MAX_ARTIFACT_BYTES)?
            != encode_artifact(&record.requirement)?
    {
        return Err(inconsistent());
    }
    validate_votes(connection, &record)?;
    Ok(Some(record))
}

fn validate_votes(
    connection: &Connection,
    record: &ThresholdApprovalCollectorProposal,
) -> StoreResult<()> {
    let mut statement = connection
        .prepare(
            "SELECT token_id, approver_fingerprint, canonical_token_digest, token_json, received_at
         FROM chio_threshold_approval_collector_votes WHERE proposal_id = ?1 ORDER BY token_id",
        )
        .map_err(collector_error)?;
    let mut rows = statement
        .query(params![record.proposal.body.proposal_id])
        .map_err(collector_error)?;
    let mut expected = record.tokens.iter().collect::<Vec<_>>();
    expected.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    let mut latest_received = None;
    for token in expected {
        let row = rows
            .next()
            .map_err(collector_error)?
            .ok_or_else(inconsistent)?;
        let received_at = unsigned_column(row, "received_at")?;
        // Artifact identity excludes signature bytes. The two stored copies
        // of the signed token must nevertheless agree byte for byte.
        if text(row, "token_id")? != token.id
            || text(row, "approver_fingerprint")? != token.approver.to_hex()
            || text(row, "canonical_token_digest")?
                != token.artifact_digest().map_err(|_| inconsistent())?
            || blob(row, "token_json", MAX_ARTIFACT_BYTES)? != encode_artifact(token)?
            || !token.is_valid_at(received_at)
            || received_at > record.updated_at
            || received_at < record.proposal.body.proposal_created_at
            || received_at >= record.proposal.body.proposal_deadline
        {
            return Err(inconsistent());
        }
        latest_received = Some(received_at.max(latest_received.unwrap_or(0)));
    }
    // Only a vote advances a nonterminal timestamp. Binding a historical route
    // preserves it, and delivery or cancellation can advance it independently.
    if rows.next().map_err(collector_error)?.is_some()
        || (!record.state.is_terminal()
            && latest_received.is_some_and(|time| time != record.updated_at))
    {
        return Err(inconsistent());
    }
    Ok(())
}

fn text<'row>(row: &'row Row<'_>, name: &str) -> StoreResult<&'row str> {
    row.get_ref(name)
        .map_err(collector_error)?
        .as_str()
        .map_err(|_| inconsistent())
}

fn blob<'row>(row: &'row Row<'_>, name: &str, limit: usize) -> StoreResult<&'row [u8]> {
    match row.get_ref(name).map_err(collector_error)? {
        ValueRef::Blob(bytes) if !bytes.is_empty() && bytes.len() <= limit => Ok(bytes),
        _ => Err(inconsistent()),
    }
}

fn unsigned_column(row: &Row<'_>, name: &str) -> StoreResult<u64> {
    let value = row
        .get_ref(name)
        .map_err(collector_error)?
        .as_i64()
        .map_err(|_| inconsistent())?;
    u64::try_from(value).map_err(|_| inconsistent())
}
