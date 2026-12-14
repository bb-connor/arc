//! Verify ordinary approval records before using their indexes for policy.
//! Each read joins the artifacts and consumption record in one SQLite snapshot.
//! An absent artifact fails a present decision instead of hiding it.
use super::*;
use chio_core::canonical::UntrustedJsonText;
use chio_core::capability::governance::{GovernedApprovalDecision, GovernedApprovalToken};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use chio_kernel::ApprovalToken;
use chio_security_types::clock::{Clock, ClockError, ClockFence};
use std::ops::Deref;
use std::sync::{Arc, Mutex};

/// Whether the caller intends to mutate authorization state or audit a prior decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalRequestUse {
    Fresh,
    Historical,
}

/// A host archive independent of this database, the decision packet and current policy.
/// Enroll the complete immutable request, including the full Subject roster, before
/// opening it for approval. Keep the same selection available across restarts.
pub trait OriginalApprovalRequests: Send + Sync {
    /// Return the unique original for this ID. Refuse missing or ambiguous
    /// bindings. A Fresh guard must exclude revocation and rotation until
    /// dropped, or refuse if its authority is no longer active. Historical
    /// guards can attest old selections but cannot authorize mutations.
    /// Called under the store's transaction. Never re-enter this store.
    fn acquire(
        &self,
        approval_id: &str,
        usage: ApprovalRequestUse,
    ) -> Result<Box<dyn Deref<Target = ApprovalRequest> + '_>, ApprovalStoreError>;
}

pub(super) struct Authority {
    originals: Arc<dyn OriginalApprovalRequests>,
    clock: Arc<dyn Clock>,
    fence: Mutex<ClockFence>,
}

impl Authority {
    pub(super) fn new(originals: Arc<dyn OriginalApprovalRequests>, clock: Arc<dyn Clock>) -> Self {
        Self {
            originals,
            clock,
            fence: Mutex::default(),
        }
    }

    pub(super) fn now(&self) -> Result<u64, ApprovalStoreError> {
        let mut fence = self.fence.lock().map_err(|_| ClockError::Unavailable)?;
        Ok(fence.observe(self.clock.read()?)?.unix_millis().as_secs())
    }

    pub(super) fn bind<'a>(
        &'a self,
        id: &str,
        payload: String,
        usage: ApprovalRequestUse,
    ) -> Result<BoundRequest<'a>, ApprovalStoreError> {
        let original = self.originals.acquire(id, usage)?;
        // Exact wire equality also checks full key bytes. PublicKey equality alone
        // compares key IDs. The database may only corroborate an existing binding.
        if original.approval_id != id || serialize_payload(&original)? != payload {
            return Err(ApprovalStoreError::Invalid(
                "approval request does not match its original binding".into(),
            ));
        }
        if original.subject_public_key.is_none() || original.trusted_approvers.is_empty() {
            return Err(ApprovalStoreError::Invalid(
                "missing original approval subject or roster".into(),
            ));
        }
        let keys = DisjointRoleKeys::from_pins(
            original
                .trusted_approvers
                .iter()
                .cloned()
                .map(|key| (AuthorityRole::Subject, key)),
        )
        .map_err(|_| ApprovalStoreError::Invalid("duplicate original approver".into()))?;
        Ok(BoundRequest {
            original,
            payload,
            keys,
        })
    }
}

pub(super) struct BoundRequest<'a> {
    original: Box<dyn Deref<Target = ApprovalRequest> + 'a>,
    pub(super) payload: String,
    keys: DisjointRoleKeys,
}

impl BoundRequest<'_> {
    pub(super) fn request(&self) -> &ApprovalRequest {
        &self.original
    }

    fn approver(&self, id: &KeyId) -> Result<PublicKey, ApprovalStoreError> {
        self.keys
            .resolve(AuthorityRole::Subject, id)
            .filter(|key| key.id() == *id)
            .ok_or_else(|| {
                ApprovalStoreError::Invalid(
                    "decision signer is not an original eligible Subject".into(),
                )
            })
    }

    pub(super) fn check_live(&self, now: u64) -> Result<(), ApprovalStoreError> {
        if now < self.original.created_at || now >= self.original.expires_at {
            return Err(ApprovalStoreError::Invalid(
                "approval request is not active".into(),
            ));
        }
        Ok(())
    }
}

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

    pub(super) fn verify(
        self,
        authority: &Authority,
        usage: ApprovalRequestUse,
    ) -> Result<BoundRequest<'_>, ApprovalStoreError> {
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
        authority.bind(&request.approval_id, self.payload, usage)
    }
}

pub(super) fn pending<'a>(
    conn: &Connection,
    id: &str,
    authority: &'a Authority,
    usage: ApprovalRequestUse,
) -> Result<Option<BoundRequest<'a>>, ApprovalStoreError> {
    conn.query_row(
        &format!("{PENDING} WHERE approval_id = ?1"),
        params![id],
        Pending::read,
    )
    .optional()
    .map_err(|e| ApprovalStoreError::Backend(format!("select pending: {e}")))?
    .map(|row| row.verify(authority, usage))
    .transpose()
}

pub(super) fn verify_decision(
    bound: &BoundRequest<'_>,
    token: &ApprovalToken,
    received: u64,
    outcome: &ApprovalOutcome,
) -> Result<(), ApprovalStoreError> {
    let request = bound.request();
    let expected = bound.approver(&token.governed_token.approver)?;
    if expected.as_bytes() != token.approver.as_bytes() {
        return Err(ApprovalStoreError::Invalid(
            "approval decision does not match the original signer".into(),
        ));
    }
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

    pub(super) fn verify(
        self,
        authority: &Authority,
    ) -> Result<ResolvedApproval, ApprovalStoreError> {
        let (Some(payload), Some(token)) = (self.request, self.token) else {
            return Err(ApprovalStoreError::Serialization(format!(
                "resolved approval {} has no retained request and signed decision",
                self.id
            )));
        };
        let request: ApprovalRequest =
            UntrustedJsonText::from_wire(payload.as_bytes(), ARTIFACT_LIMIT)?.decode_canonical()?;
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
            || self.approver != token.approver.to_hex()
            || self.token_id != token.id
            || self.consumed_hash.as_ref() != Some(&request.parameter_hash)
            || self.consumed_digest.as_ref() != Some(&digest)
            || self.consumed_at != Some(self.resolved)
        {
            return Err(inconsistent());
        }
        // Historical read. Validate at the durable decision time using the
        // request's original approver roster, never a caller's current clock.
        let original = authority.bind(&self.id, payload, ApprovalRequestUse::Historical)?;
        let approval = ApprovalToken {
            approval_id: self.id,
            approver: original.approver(&token.approver)?,
            governed_token: token,
        };
        verify_decision(&original, &approval, resolved_at, &outcome)?;
        Ok(ResolvedApproval {
            request: original.request().clone(),
            token: approval.governed_token,
            approval_id: approval.approval_id,
            outcome,
            resolved_at,
            approver_hex: self.approver,
            token_id: self.token_id,
        })
    }
}

// Token IDs can recur for different parameter hashes. Use the token ID only
// to find candidate rows, and authenticate the complete consumption binding
// in this same transaction before reporting a result.
pub(super) fn consumed(
    tx: &rusqlite::Transaction<'_>,
    authority: &Authority,
    token_id: &str,
    parameter_hash: &str,
) -> Result<bool, ApprovalStoreError> {
    let expected: i64 = tx
        .query_row(
            "SELECT count(*) FROM chio_hitl_consumed_tokens WHERE token_id = ?1",
            [token_id],
            |row| row.get(0),
        )
        .map_err(|e| ApprovalStoreError::Backend(format!("read consumption: {e}")))?;
    let expected = u64::try_from(expected)
        .map_err(|_| ApprovalStoreError::Backend("read consumption: negative count".into()))?;
    let mut statement = tx
        .prepare(&format!("{RESOLUTIONS} WHERE r.token_id = ?1"))
        .map_err(|e| ApprovalStoreError::Backend(format!("prepare consumption: {e}")))?;
    let rows = statement
        .query_map([token_id], Resolution::read)
        .map_err(|e| ApprovalStoreError::Backend(format!("read token decisions: {e}")))?;
    let mut verified = 0_u64;
    let mut found = false;
    for row in rows {
        let resolution = row
            .map_err(|e| ApprovalStoreError::Backend(format!("consumption row: {e}")))?
            .verify(authority)?;
        verified += 1;
        if resolution.request.parameter_hash == parameter_hash {
            if found {
                return Err(inconsistent());
            }
            found = true;
        }
    }
    if verified != expected {
        return Err(inconsistent());
    }
    Ok(found)
}
