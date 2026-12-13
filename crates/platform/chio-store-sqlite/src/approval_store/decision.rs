//! Verify ordinary approval records before using their indexes for policy.
//! Each read joins the artifacts and consumption record in one SQLite snapshot.
//! An absent artifact fails a present decision instead of hiding it.
use super::*;
use chio_core::canonical::UntrustedJsonText;
use chio_core::capability::governance::{GovernedApprovalDecision, GovernedApprovalToken};
use chio_kernel::ApprovalToken;

// The existing storage reader bounds both canonical artifacts at one MiB.
// Apply the same limit before accepting data the store could never read back.
pub(super) const ARTIFACT_LIMIT: usize = 1 << 20;

pub(super) const PENDING: &str = "
    SELECT approval_id, policy_id, subject_id, tool_server, tool_name, parameter_hash,
           expires_at, created_at,
           CASE WHEN typeof(payload) = 'text' AND octet_length(payload) <= 1048576
                THEN payload END
    FROM chio_hitl_pending";

pub(super) struct Pending {
    id: String,
    policy: String,
    subject: String,
    server: String,
    tool: String,
    hash: String,
    expires: i64,
    created: i64,
    payload: String,
}

impl Pending {
    pub(super) fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            policy: row.get(1)?,
            subject: row.get(2)?,
            server: row.get(3)?,
            tool: row.get(4)?,
            hash: row.get(5)?,
            expires: row.get(6)?,
            created: row.get(7)?,
            payload: row.get(8)?,
        })
    }

    pub(super) fn verify(self) -> Result<(ApprovalRequest, String), ApprovalStoreError> {
        let request: ApprovalRequest =
            UntrustedJsonText::from_wire(self.payload.as_bytes(), ARTIFACT_LIMIT)?
                .decode_canonical()?;
        if self.id != request.approval_id
            || self.policy != request.policy_id
            || self.subject != request.subject_id
            || self.server != request.tool_server
            || self.tool != request.tool_name
            || self.hash != request.parameter_hash
            || u64::try_from(self.expires).ok() != Some(request.expires_at)
            || u64::try_from(self.created).ok() != Some(request.created_at)
        {
            return Err(ApprovalStoreError::Invalid(
                "pending approval indexes disagree with retained request".into(),
            ));
        }
        Ok((request, self.payload))
    }
}

pub(super) fn pending(
    conn: &Connection,
    id: &str,
) -> Result<Option<(ApprovalRequest, String)>, ApprovalStoreError> {
    conn.query_row(
        &format!("{PENDING} WHERE approval_id = ?1"),
        params![id],
        Pending::read,
    )
    .optional()
    .map_err(|e| ApprovalStoreError::Backend(format!("select pending: {e}")))?
    .map(Pending::verify)
    .transpose()
}

pub(super) fn verify_decision(
    request: &ApprovalRequest,
    token: &ApprovalToken,
    received: u64,
    outcome: &ApprovalOutcome,
) -> Result<(), ApprovalStoreError> {
    if received < request.created_at {
        return Err(ApprovalStoreError::Invalid(
            "decision precedes approval request".into(),
        ));
    }
    let signed = token
        .verify_against(request, received)
        .map_err(|error| ApprovalStoreError::Invalid(error.to_string()))?;
    match (signed, outcome) {
        (GovernedApprovalDecision::Approved, ApprovalOutcome::Approved)
        | (GovernedApprovalDecision::Denied, ApprovalOutcome::Denied) => Ok(()),
        _ => Err(ApprovalStoreError::Invalid(
            "signed decision disagrees with resolution".into(),
        )),
    }
}

// Both right-hand tables have unique keys. Match the full consumption key:
// the same token ID can occur for a different parameter hash. The JSON lookup
// is only an index hint. Canonical decoding and signed bindings are mandatory.
pub(super) const RESOLUTIONS: &str = "
    SELECT r.approval_id, r.policy_id, r.subject_id, r.outcome, r.resolved_at,
           r.approver_hex, r.token_id,
           CASE WHEN typeof(a.request_json) = 'text' AND octet_length(a.request_json) <= 1048576
                THEN a.request_json END,
           CASE WHEN typeof(a.token_json) = 'text' AND octet_length(a.token_json) <= 1048576
                THEN a.token_json END,
           c.parameter_hash, c.token_digest, c.consumed_at
    FROM chio_hitl_resolved AS r
    LEFT JOIN chio_hitl_decision_artifacts AS a ON a.approval_id = r.approval_id
    LEFT JOIN chio_hitl_consumed_tokens AS c
      ON c.token_id = r.token_id AND c.parameter_hash =
        CASE WHEN typeof(a.request_json) = 'text' AND octet_length(a.request_json) <= 1048576
             THEN json_extract(a.request_json, '$.parameter_hash') END";

pub(super) struct Resolution {
    id: String,
    policy: String,
    subject: String,
    outcome: String,
    resolved: i64,
    approver: String,
    token_id: String,
    request: Option<String>,
    token: Option<String>,
    consumed_hash: Option<String>,
    consumed_digest: Option<String>,
    consumed_at: Option<i64>,
}

fn inconsistent() -> ApprovalStoreError {
    ApprovalStoreError::Serialization("approval resolution disagrees with retained evidence".into())
}

impl Resolution {
    pub(super) fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            policy: row.get(1)?,
            subject: row.get(2)?,
            outcome: row.get(3)?,
            resolved: row.get(4)?,
            approver: row.get(5)?,
            token_id: row.get(6)?,
            request: row.get(7)?,
            token: row.get(8)?,
            consumed_hash: row.get(9)?,
            consumed_digest: row.get(10)?,
            consumed_at: row.get(11)?,
        })
    }

    pub(super) fn verify(self) -> Result<ResolvedApproval, ApprovalStoreError> {
        let (Some(request), Some(token)) = (self.request, self.token) else {
            return Err(ApprovalStoreError::Serialization(format!(
                "resolved approval {} has no retained request and signed decision",
                self.id
            )));
        };
        let request: ApprovalRequest =
            UntrustedJsonText::from_wire(request.as_bytes(), ARTIFACT_LIMIT)?.decode_canonical()?;
        let token: GovernedApprovalToken =
            UntrustedJsonText::from_wire(token.as_bytes(), ARTIFACT_LIMIT)?.decode_canonical()?;
        let resolved_at = u64::try_from(self.resolved).map_err(|_| inconsistent())?;
        let outcome = match self.outcome.as_str() {
            "approved" => ApprovalOutcome::Approved,
            "denied" => ApprovalOutcome::Denied,
            _ => return Err(inconsistent()),
        };
        let digest = token.artifact_digest().map_err(|_| inconsistent())?;
        if self.id != request.approval_id
            || self.policy != request.policy_id
            || self.subject != request.subject_id
            || self.approver != token.approver.id().to_hex()
            || self.token_id != token.id
            || self.consumed_hash.as_ref() != Some(&request.parameter_hash)
            || self.consumed_digest.as_ref() != Some(&digest)
            || self.consumed_at != Some(self.resolved)
        {
            return Err(inconsistent());
        }
        // Historical read. Validate at the durable decision time using the
        // request's original approver roster, never a caller's current clock.
        let approval = ApprovalToken {
            approval_id: self.id,
            approver: token.approver.clone(),
            governed_token: token,
        };
        verify_decision(&request, &approval, resolved_at, &outcome)?;
        Ok(ResolvedApproval {
            request,
            token: approval.governed_token,
            approval_id: approval.approval_id,
            outcome,
            resolved_at,
            approver_hex: self.approver,
            token_id: self.token_id,
        })
    }
}
