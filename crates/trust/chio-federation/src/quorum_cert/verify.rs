//! Live authority, historical completion evidence and plain references are
//! deliberately different types. Only a fresh verification reads the anchors.
use super::{
    quorum_authorization_slot_id, quorum_registration, slot, verify_roster_chain, wire, Digest32,
    LogPosition, QuorumActionPreimageV1, QuorumAnchoredSlot, QuorumAuthorizationBodyV1,
    QuorumAuthorizationDomain, QuorumAuthorizationError, QuorumEpochAnchor, QuorumLogError,
    QuorumLogInclusion, QuorumLogLeafKind, QuorumMemberSignatureV1, QuorumRosterLinkResolver,
    QuorumSignatures, QuorumSlotAnchor, QuorumSlotCheckpointV1, QuorumTrustError, QuorumTrustStore,
    SealedLogRoots, VerifiedQuorumRoster, VerifiedRosterCache,
};
use chio_core_types::crypto::{ensure_schema_role, verify_wrapped, AuthorityRole};
use std::sync::Arc;

pub const CHIO_QUORUM_AUTHORIZATION_SCHEMA: &str = "chio.quorum.authorization.v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QuorumVerificationError {
    #[error(transparent)]
    Authorization(#[from] QuorumAuthorizationError),
    #[error(transparent)]
    Trust(#[from] QuorumTrustError),
    #[error(transparent)]
    Log(#[from] QuorumLogError),
    #[error("invalid bounded canonical quorum record")]
    InvalidEncoding,
    #[error("missing required authenticated evidence")]
    MissingEvidence,
    #[error("invalid roster: {0}")]
    Roster(&'static str),
    #[error("invalid quorum member signature")]
    MemberSignature,
    #[error("invalid certificate schema or signer count")]
    Certificate,
    #[error("authorization does not match the requested action")]
    ExpectedMismatch,
    #[error("authorization or roster expired, premature, or behind an anchor clock")]
    NotCurrent,
    #[error("inconsistent epoch checkpoint")]
    Epoch,
    #[error("inconsistent slot checkpoint or transition")]
    Slot,
}

use QuorumVerificationError as Error;

wire_record! { QuorumAuthorizationV1 {
    schema: String, body: QuorumAuthorizationBodyV1, signatures: QuorumSignatures,
} => validate }

impl QuorumAuthorizationV1 {
    /// Structural checks only. Authority also requires a verified roster,
    /// all member signatures, anchor signatures and sealed inclusions.
    pub fn validate(&self) -> Result<(), Error> {
        self.body.validate()?;
        let t = quorum_registration(self.body.domain).size.threshold();
        if self.schema != CHIO_QUORUM_AUTHORIZATION_SCHEMA
            || self.signatures.len() != usize::from(t)
        {
            return Err(Error::Certificate);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(wire::canonical(self)?)
    }

    pub fn decode_canonical(input: &[u8]) -> Result<Self, Error> {
        wire::decode(input)
    }

    pub(super) fn reference(&self) -> Result<QuorumAuthorizationRef, Error> {
        Ok(QuorumAuthorizationRef {
            authorization_id: self.body.authorization_id,
            slot_id: quorum_authorization_slot_id(&self.body)?,
            signer_set_digest: self.signatures.signer_set_digest()?,
            roster_digest: self.body.roster_digest,
            key_epoch: self.body.key_epoch,
            domain: self.body.domain,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExpectedQuorumAuthorization<'a> {
    pub domain: QuorumAuthorizationDomain,
    pub ladder_action_class: &'a str,
    pub ladder_contract_digest: Digest32,
    pub scope_id: &'a str,
    pub resource_id: &'a str,
    pub resource_version: u64,
    pub resource_fence: u64,
    pub action_digest: Digest32,
}

impl ExpectedQuorumAuthorization<'_> {
    fn check(&self, body: &QuorumAuthorizationBodyV1) -> Result<(), Error> {
        if self.domain != body.domain
            || self.ladder_action_class != body.ladder_action_class
            || self.ladder_contract_digest != body.ladder_contract_digest
            || self.scope_id != body.scope_id
            || self.resource_id != body.resource_id
            || self.resource_version != body.resource_version
            || self.resource_fence != body.resource_fence
            || self.action_digest != body.action_digest
        {
            return Err(Error::ExpectedMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct QuorumHistoryContext<'a> {
    pub resolver: &'a dyn QuorumRosterLinkResolver,
    pub log: &'a dyn SealedLogRoots,
    pub trust: &'a QuorumTrustStore,
}

impl QuorumHistoryContext<'_> {
    pub(super) fn roster(&self, target: &Digest32) -> Result<VerifiedQuorumRoster, Error> {
        verify_roster_chain(
            target,
            self.resolver,
            self.log,
            self.trust,
            &mut VerifiedRosterCache::new(),
        )
    }
}

/// Owned host inputs for historical verification. No part is read from the
/// evidence being verified.
pub struct QuorumHistory {
    resolver: Arc<dyn QuorumRosterLinkResolver + Send + Sync>,
    log: Arc<dyn SealedLogRoots + Send + Sync>,
    trust: Arc<QuorumTrustStore>,
}

impl QuorumHistory {
    pub fn new(
        resolver: Arc<dyn QuorumRosterLinkResolver + Send + Sync>,
        log: Arc<dyn SealedLogRoots + Send + Sync>,
        trust: Arc<QuorumTrustStore>,
    ) -> Self {
        Self {
            resolver,
            log,
            trust,
        }
    }

    pub fn context(&self) -> QuorumHistoryContext<'_> {
        QuorumHistoryContext {
            resolver: self.resolver.as_ref(),
            log: self.log.as_ref(),
            trust: self.trust.as_ref(),
        }
    }
}

pub struct QuorumExecutionContext<'a> {
    pub history: QuorumHistoryContext<'a>,
    pub epoch_anchor: &'a dyn QuorumEpochAnchor,
    pub slot_anchor: &'a dyn QuorumSlotAnchor,
    /// Trusted host clock for member signing, never read from a sign request.
    pub signing_time: u64,
}

wire_record! { QuorumAuthorizationRef {
    authorization_id:Digest32, slot_id:Digest32, signer_set_digest:Digest32,
    roster_digest:Digest32, key_epoch:u64, domain:QuorumAuthorizationDomain,
} }

/// Live authority, consumed by the effect.
///
/// ```compile_fail,E0277
/// use chio_federation::quorum_cert::VerifiedQuorumAuthorization;
/// fn require_clone<T: Clone>() {}
/// require_clone::<VerifiedQuorumAuthorization>();
/// ```
///
/// ```compile_fail,E0277
/// use chio_federation::quorum_cert::{QuorumAuthorizationRef, VerifiedQuorumAuthorization};
/// fn upgrade(record: QuorumAuthorizationRef) -> VerifiedQuorumAuthorization { record.into() }
/// ```
#[derive(Debug)]
pub struct VerifiedQuorumAuthorization {
    body: QuorumAuthorizationBodyV1,
    reference: QuorumAuthorizationRef,
    roster_position: LogPosition,
    epoch_checkpoint_id: Digest32,
    trust_token: Arc<()>,
    log_snapshot: Digest32,
    completion_leaf: Digest32,
    completion_inclusion: QuorumLogInclusion,
    clock_floor: u64,
    roster_expiry: u64,
}

impl VerifiedQuorumAuthorization {
    pub fn body(&self) -> &QuorumAuthorizationBodyV1 {
        &self.body
    }
    pub fn authorization_id(&self) -> Digest32 {
        self.reference.authorization_id
    }
    pub fn authorization_slot_id(&self) -> Digest32 {
        self.reference.slot_id
    }
    pub fn signer_set_digest(&self) -> Digest32 {
        self.reference.signer_set_digest
    }
    pub fn roster_digest(&self) -> Digest32 {
        self.body.roster_digest
    }
    pub fn roster_position(&self) -> LogPosition {
        self.roster_position
    }
    pub fn epoch_checkpoint_id(&self) -> Digest32 {
        self.epoch_checkpoint_id
    }
    pub fn domain(&self) -> QuorumAuthorizationDomain {
        self.body.domain
    }
    pub fn action_digest(&self) -> Digest32 {
        self.body.action_digest
    }
    pub fn ladder_action_class(&self) -> &str {
        &self.body.ladder_action_class
    }
    pub fn quorum_scope(&self) -> &str {
        &self.body.quorum_scope
    }
    pub fn scope_id(&self) -> &str {
        &self.body.scope_id
    }
    pub fn resource_id(&self) -> &str {
        &self.body.resource_id
    }
    pub fn resource_version(&self) -> u64 {
        self.body.resource_version
    }
    pub fn resource_fence(&self) -> u64 {
        self.body.resource_fence
    }
    pub fn key_epoch(&self) -> u64 {
        self.body.key_epoch
    }
    pub fn quorum_n(&self) -> u16 {
        self.body.quorum_n
    }
    pub fn quorum_m(&self) -> u16 {
        self.body.quorum_m
    }
    pub fn issued_at(&self) -> u64 {
        self.body.issued_at
    }
    pub fn is_current_at(&self, now: u64) -> bool {
        now >= self.clock_floor && now < self.body.expires_at && now < self.roster_expiry
    }
    pub fn verify_action_preimage(
        &self,
        action: &QuorumActionPreimageV1,
    ) -> Result<(), QuorumAuthorizationError> {
        self.body.validate_action_preimage(action)
    }
    pub(super) fn recheck_completion(
        &self,
        ctx: &QuorumHistoryContext<'_>,
    ) -> Result<LogPosition, Error> {
        if !Arc::ptr_eq(&self.trust_token, &ctx.trust.snapshot)
            || self.log_snapshot != ctx.log.snapshot_id()?
        {
            return Err(QuorumLogError::ContextMismatch.into());
        }
        QuorumLogLeafKind::CompletedSlot.verify(
            ctx.log,
            self.completion_leaf,
            &self.completion_inclusion,
        )
    }

    pub fn into_reference(self) -> QuorumAuthorizationRef {
        self.reference
    }
}

/// Evidence that a slot completed under the roster active at its log position.
/// It cannot be used as a live execution authorization.
///
/// ```compile_fail,E0308
/// use chio_federation::quorum_cert::{VerifiedHistoricalQuorumAuthorization, VerifiedQuorumAuthorization};
/// fn execute(_: VerifiedQuorumAuthorization) {}
/// fn replay(historical: VerifiedHistoricalQuorumAuthorization) { execute(historical); }
/// ```
#[derive(Debug)]
pub struct VerifiedHistoricalQuorumAuthorization {
    body: QuorumAuthorizationBodyV1,
    reference: QuorumAuthorizationRef,
    completed_at: u64,
    position: LogPosition,
}

impl VerifiedHistoricalQuorumAuthorization {
    pub fn body(&self) -> &QuorumAuthorizationBodyV1 {
        &self.body
    }
    pub fn reference(&self) -> &QuorumAuthorizationRef {
        &self.reference
    }
    pub fn completed_at(&self) -> u64 {
        self.completed_at
    }
    pub fn position(&self) -> LogPosition {
        self.position
    }
    pub fn verify_action_preimage(
        &self,
        action: &QuorumActionPreimageV1,
    ) -> Result<(), QuorumAuthorizationError> {
        self.body.validate_action_preimage(action)
    }
}

pub(super) fn check_binding(
    body: &QuorumAuthorizationBodyV1,
    roster: &VerifiedQuorumRoster,
) -> Result<(), Error> {
    body.validate()?;
    let current = roster.roster();
    let size = quorum_registration(body.domain).size;
    if body.roster_digest != current.roster_digest
        || body.key_epoch != current.key_epoch
        || body.scope_id != current.scope_id
        || body.quorum_scope != current.authority_scope
        || !current.allowed_domains.contains(&body.domain)
        || current.threshold != size.threshold()
        || current.members.len() != usize::from(size.members())
    {
        return Err(Error::Roster("authorization binding"));
    }
    if !current.is_current_at(body.issued_at) {
        return Err(Error::NotCurrent);
    }
    Ok(())
}

pub(super) fn valid_member(
    body: &QuorumAuthorizationBodyV1,
    roster: &VerifiedQuorumRoster,
    sig: &QuorumMemberSignatureV1,
) -> bool {
    let Some(seat) = roster.roster().members.get(&sig.member_id) else {
        return false;
    };
    let Some(key) = roster.keys().get(&seat.key) else {
        return false;
    };
    key.id() == seat.key
        && ensure_schema_role(
            CHIO_QUORUM_AUTHORIZATION_SCHEMA,
            AuthorityRole::QuorumMember,
        )
        .is_ok()
        && verify_wrapped(key, CHIO_QUORUM_AUTHORIZATION_SCHEMA, body, &sig.signature).is_ok()
}

/// Verify one member's signature over `body` under a chain-verified roster:
/// the body must bind that roster, and the seat's key must verify the
/// signature. A valid signature counts toward no quorum by itself.
pub fn verify_quorum_member_signature(
    body: &QuorumAuthorizationBodyV1,
    roster: &VerifiedQuorumRoster,
    signature: &QuorumMemberSignatureV1,
) -> Result<(), Error> {
    check_binding(body, roster)?;
    if !valid_member(body, roster, signature) {
        return Err(Error::MemberSignature);
    }
    Ok(())
}

pub(super) fn verify_quorum_signatures(
    proof: &QuorumAuthorizationV1,
    roster: &VerifiedQuorumRoster,
) -> Result<(), Error> {
    ensure_schema_role(
        CHIO_QUORUM_AUTHORIZATION_SCHEMA,
        AuthorityRole::QuorumMember,
    )
    .map_err(|_| Error::MemberSignature)?;
    proof.validate()?;
    check_binding(&proof.body, roster)?;
    // Do not identify the first failing signature by an early return.
    let mut valid = true;
    for sig in &proof.signatures {
        valid &= valid_member(&proof.body, roster, sig);
    }
    if !valid {
        return Err(Error::MemberSignature);
    }
    Ok(())
}

pub(super) struct Active {
    pub roster: VerifiedQuorumRoster,
    pub checkpoint_id: Digest32,
    pub clock: u64,
}

impl QuorumExecutionContext<'_> {
    pub(super) fn current_epoch(
        &self,
        body: &QuorumAuthorizationBodyV1,
        now: u64,
    ) -> Result<Active, Error> {
        body.validate()?;
        super::types::validate_safe_integer(now, "now")?;
        if now < body.issued_at || now >= body.expires_at {
            return Err(Error::NotCurrent);
        }
        let epoch = self.epoch_anchor.resolve_epoch_checkpoint(&body.scope_id)?;
        let roster = epoch.verify(&self.history)?;
        check_binding(body, &roster)?;
        let clock = epoch.checkpoint.body.clock_high_water;
        if now < clock || !roster.roster().is_current_at(now) {
            return Err(Error::NotCurrent);
        }
        Ok(Active {
            roster,
            checkpoint_id: epoch.checkpoint.checkpoint_id()?,
            clock,
        })
    }

    pub(super) fn current_slot(
        &self,
        body: &QuorumAuthorizationBodyV1,
    ) -> Result<QuorumAnchoredSlot, Error> {
        self.slot_anchor
            .resolve_authorization_slot(&body.scope_id, &quorum_authorization_slot_id(body)?)
    }
}

pub fn verify_for_execution(
    proof: &QuorumAuthorizationV1,
    expected: &ExpectedQuorumAuthorization<'_>,
    ctx: &QuorumExecutionContext<'_>,
    now: u64,
) -> Result<VerifiedQuorumAuthorization, Error> {
    proof.validate()?;
    expected.check(&proof.body)?;
    let active = ctx.current_epoch(&proof.body, now)?;
    let slot = ctx.current_slot(&proof.body)?;
    let bound = slot.bound.as_ref().ok_or(Error::Slot)?;
    slot::check_completion(proof, bound, &slot, &active.roster, &ctx.history, now)?;
    Ok(VerifiedQuorumAuthorization {
        body: proof.body.clone(),
        reference: proof.reference()?,
        roster_position: active.roster.position(),
        epoch_checkpoint_id: active.checkpoint_id,
        clock_floor: active.clock.max(slot.checkpoint.body.clock_high_water),
        roster_expiry: active.roster.roster().valid_until,
        trust_token: Arc::clone(&ctx.history.trust.snapshot),
        log_snapshot: ctx.history.log.snapshot_id()?,
        completion_leaf: slot.checkpoint.body.completed_leaf_hash()?,
        completion_inclusion: slot.inclusion.ok_or(Error::MissingEvidence)?,
    })
}

pub fn verify_historical_completed_authorization(
    proof: &QuorumAuthorizationV1,
    bound: &QuorumSlotCheckpointV1,
    completed: &QuorumAnchoredSlot,
    ctx: &QuorumHistoryContext<'_>,
) -> Result<VerifiedHistoricalQuorumAuthorization, Error> {
    proof.validate()?;
    let roster = ctx.roster(&proof.body.roster_digest)?;
    let completed_at = completed.checkpoint.body.clock_high_water;
    let position = slot::check_completion(proof, bound, completed, &roster, ctx, completed_at)?;
    Ok(VerifiedHistoricalQuorumAuthorization {
        body: proof.body.clone(),
        reference: proof.reference()?,
        completed_at,
        position,
    })
}
