//! Advancing an epoch requires the old anchor, a chain-verified successor,
//! and a live, completed authorization for the exact rotation action.
use super::{
    quorum_registration,
    types::{validate_identifier, validate_positive_safe_integer, validate_safe_integer},
    wire, Digest32, QuorumActionPreimageV1, QuorumAuthorizationDomain, QuorumHistoryContext,
    QuorumLogInclusion, QuorumLogLeafKind, QuorumRosterRotateActionV1, QuorumRosterV1,
    QuorumVerificationError as Error, VerifiedQuorumAuthorization, VerifiedQuorumRoster,
};
use chio_core_types::crypto::{AuthorityRole, KeyId, Signature};
use serde::Serialize;

pub const CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA: &str = "chio.quorum.epoch-checkpoint.v1";
pub const CHIO_QUORUM_SESSION_BURN_SUMMARY_SCHEMA: &str = "chio.quorum.session-burn-summary.v1";

wire_record! { QuorumEpochCheckpointBodyV1 {
    schema:String, anchor_id:String, scope_id:String, key_epoch:u64, active_roster_digest:Digest32,
    activation_fence:u64, checkpoint_sequence:u64, clock_high_water:u64, anchor_key_id:KeyId,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="super::wire::present")]
    predecessor_checkpoint_id:Option<Digest32>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="super::wire::present")]
    rotation_authorization_id:Option<Digest32>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="super::wire::present")]
    rotation_signer_set_digest:Option<Digest32>,
} => validate }

impl QuorumEpochCheckpointBodyV1 {
    pub fn validate(&self) -> Result<(), Error> {
        validate_identifier(&self.anchor_id, "anchorId")?;
        validate_identifier(&self.scope_id, "scopeId")?;
        validate_positive_safe_integer(self.key_epoch, "keyEpoch")?;
        validate_positive_safe_integer(self.checkpoint_sequence, "checkpointSequence")?;
        validate_safe_integer(self.activation_fence, "activationFence")?;
        validate_safe_integer(self.clock_high_water, "clockHighWater")?;
        if self.schema != CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA
            || (self.checkpoint_sequence == 1) != self.predecessor_checkpoint_id.is_none()
            || (self.key_epoch == 1) != self.rotation_authorization_id.is_none()
            || (self.key_epoch == 1) != self.rotation_signer_set_digest.is_none()
        {
            return Err(Error::Epoch);
        }
        Ok(())
    }

    pub fn leaf_hash(&self) -> Result<Digest32, Error> {
        self.validate()?;
        QuorumLogLeafKind::EpochCheckpoint.hash(self)
    }
}

wire_record! { QuorumEpochCheckpointV1 { body:QuorumEpochCheckpointBodyV1, signature:Signature } }

impl QuorumEpochCheckpointV1 {
    pub fn checkpoint_id(&self) -> Result<Digest32, Error> {
        self.body.validate()?;
        Ok(wire::prefixed(
            b"chio.quorum.epoch-checkpoint.id.v1\0",
            &self.body,
        )?)
    }
}

#[derive(Debug, Clone)]
pub struct QuorumAnchoredEpoch {
    pub checkpoint: QuorumEpochCheckpointV1,
    pub inclusion: QuorumLogInclusion,
}

pub trait QuorumEpochAnchor {
    fn resolve_epoch_checkpoint(&self, scope_id: &str) -> Result<QuorumAnchoredEpoch, Error>;
}

impl QuorumAnchoredEpoch {
    /// Verify the anchor signature, the checkpoint's sealed inclusion and
    /// the chain of the roster it activates, and return that roster. The
    /// roster precedes the checkpoint in the log and is current at the
    /// checkpoint's clock.
    pub fn verify(
        &self,
        ctx: &QuorumHistoryContext<'_>,
    ) -> Result<VerifiedQuorumRoster, Error> {
        let body = &self.checkpoint.body;
        body.validate()?;
        ctx.trust.verify_anchor(
            CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA,
            AuthorityRole::EpochAnchor,
            &body.anchor_key_id,
            body,
            &self.checkpoint.signature,
        )?;
        let position = QuorumLogLeafKind::EpochCheckpoint.verify(
            ctx.log,
            body.leaf_hash()?,
            &self.inclusion,
        )?;
        let verified = ctx.roster(&body.active_roster_digest)?;
        let roster = verified.roster();
        if verified.position() >= position
            || body.scope_id != roster.scope_id
            || body.key_epoch != roster.key_epoch
            || body.rotation_authorization_id != verified.rotation().map(|r| r.authorization_id)
            || body.rotation_signer_set_digest != verified.rotation().map(|r| r.signer_set_digest)
            || !roster.is_current_at(body.clock_high_water)
        {
            return Err(Error::Epoch);
        }
        Ok(verified)
    }
}

wire_record! { QuorumSessionBurnSummaryV1 {
    schema:String, scope_id:String, key_epoch:u64, burned_session_ids:Vec<Digest32>, burn_root:Digest32,
} => validate }

fn burn_root(
    scope_id: &str,
    key_epoch: u64,
    burned_session_ids: &[Digest32],
) -> Result<Digest32, Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Burn<'a> {
        scope_id: &'a str,
        key_epoch: u64,
        burned_session_ids: &'a [Digest32],
    }
    Ok(wire::prefixed(
        b"chio.quorum.session-burn-root.v1\0",
        &Burn {
            scope_id,
            key_epoch,
            burned_session_ids,
        },
    )?)
}

impl QuorumSessionBurnSummaryV1 {
    /// Construct from a drained collection store. The anchor writer must
    /// atomically recheck the drain before committing the new epoch.
    pub fn new(
        scope_id: impl Into<String>,
        key_epoch: u64,
        mut burned_session_ids: Vec<Digest32>,
    ) -> Result<Self, Error> {
        let scope_id = scope_id.into();
        burned_session_ids.sort_unstable();
        let summary = Self {
            schema: CHIO_QUORUM_SESSION_BURN_SUMMARY_SCHEMA.to_owned(),
            burn_root: burn_root(&scope_id, key_epoch, &burned_session_ids)?,
            scope_id,
            key_epoch,
            burned_session_ids,
        };
        summary.validate()?;
        Ok(summary)
    }

    pub fn validate(&self) -> Result<(), Error> {
        validate_identifier(&self.scope_id, "scopeId")?;
        validate_positive_safe_integer(self.key_epoch, "keyEpoch")?;
        if self.schema != CHIO_QUORUM_SESSION_BURN_SUMMARY_SCHEMA
            || !self.burned_session_ids.is_sorted_by(|a, b| a < b)
            || self.burn_root
                != burn_root(&self.scope_id, self.key_epoch, &self.burned_session_ids)?
        {
            return Err(Error::Epoch);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QuorumEpochAdvanceError {
    #[error(transparent)]
    Verification(#[from] Error),
    #[error("invalid epoch advance: {0}")]
    Invalid(&'static str),
}

#[derive(Debug)]
pub struct VerifiedQuorumEpochAdvance {
    predecessor: QuorumEpochCheckpointV1,
    target_roster: QuorumRosterV1,
    rotation_authorization_id: Digest32,
    rotation_signer_set_digest: Digest32,
    burn_summary: QuorumSessionBurnSummaryV1,
    activation_fence: u64,
    clock_high_water: u64,
    expected_checkpoint_sequence: u64,
}

impl VerifiedQuorumEpochAdvance {
    pub fn predecessor(&self) -> &QuorumEpochCheckpointV1 {
        &self.predecessor
    }
    pub fn target_roster(&self) -> &QuorumRosterV1 {
        &self.target_roster
    }
    pub fn rotation_authorization_id(&self) -> Digest32 {
        self.rotation_authorization_id
    }
    pub fn rotation_signer_set_digest(&self) -> Digest32 {
        self.rotation_signer_set_digest
    }
    pub fn burn_summary(&self) -> &QuorumSessionBurnSummaryV1 {
        &self.burn_summary
    }
    pub fn activation_fence(&self) -> u64 {
        self.activation_fence
    }
    pub fn clock_high_water(&self) -> u64 {
        self.clock_high_water
    }
    pub fn expected_checkpoint_sequence(&self) -> u64 {
        self.expected_checkpoint_sequence
    }
}

/// A durable writer must require the exact predecessor, no live old-epoch
/// collections and this exact burn set, all in the same compare-and-swap.
/// A summary from the caller alone cannot prove that the store is drained.
pub trait QuorumEpochAnchorWriter: QuorumEpochAnchor {
    fn compare_and_swap_epoch(
        &self,
        advance: VerifiedQuorumEpochAdvance,
    ) -> Result<QuorumAnchoredEpoch, Error>;
}

pub fn verify_quorum_epoch_advance(
    predecessor: &QuorumAnchoredEpoch,
    target_roster: &QuorumRosterV1,
    authorization: VerifiedQuorumAuthorization,
    action: &QuorumRosterRotateActionV1,
    burn_summary: &QuorumSessionBurnSummaryV1,
    ctx: &QuorumHistoryContext<'_>,
    clock_high_water: u64,
) -> Result<VerifiedQuorumEpochAdvance, QuorumEpochAdvanceError> {
    use QuorumEpochAdvanceError::Invalid;
    let old = predecessor.verify(ctx)?;
    target_roster.validate()?;
    burn_summary.validate()?;
    let next = ctx.roster(&target_roster.roster_digest)?;
    let previous = &predecessor.checkpoint.body;
    let rotation = next
        .rotation()
        .ok_or(Invalid("missing rotation certificate"))?;
    let row = quorum_registration(QuorumAuthorizationDomain::RosterRotate);
    authorization
        .verify_action_preimage(&QuorumActionPreimageV1::RosterRotate(action.clone()))
        .map_err(Error::from)?;
    if authorization.domain() != row.domain
        || authorization.quorum_n() != row.size.threshold()
        || authorization.quorum_m() != row.size.members()
        || authorization.quorum_scope() != row.quorum_scope
        || authorization.ladder_action_class() != row.ladder_action_class
        || authorization.scope_id() != old.roster().rotation_scope_id
        || authorization.authorization_id() != rotation.authorization_id
        || authorization.signer_set_digest() != rotation.signer_set_digest
    {
        return Err(Invalid("registered rotation or signer set"));
    }
    let previous_position = QuorumLogLeafKind::EpochCheckpoint.verify(
        ctx.log,
        previous.leaf_hash()?,
        &predecessor.inclusion,
    )?;
    if previous_position >= next.position()
        || authorization.recheck_completion(ctx)? >= next.position()
    {
        return Err(Invalid("rotation log order"));
    }
    if next.roster() != target_roster
        || target_roster.predecessor_roster_digest != Some(previous.active_roster_digest)
        || target_roster.scope_id != previous.scope_id
        || previous.key_epoch.checked_add(1) != Some(target_roster.key_epoch)
        || action.current_checkpoint_sequence != previous.checkpoint_sequence
        || action.current_checkpoint_digest != predecessor.checkpoint.checkpoint_id()?.to_hex()
        || action.activation_fence <= previous.activation_fence
    {
        return Err(Invalid("predecessor or activation fence"));
    }
    if burn_summary.scope_id != previous.scope_id
        || burn_summary.key_epoch != previous.key_epoch
        || action.old_session_burn_root != burn_summary.burn_root.to_hex()
    {
        return Err(Invalid("session burns"));
    }
    let expected_checkpoint_sequence = previous
        .checkpoint_sequence
        .checked_add(1)
        .ok_or(Invalid("checkpoint sequence"))?;
    validate_positive_safe_integer(expected_checkpoint_sequence, "checkpointSequence")
        .map_err(Error::from)?;
    // Delegated governance can outlive the roster it is authorized to rotate.
    if !authorization.is_current_at(clock_high_water)
        || clock_high_water < previous.clock_high_water
        || !old.roster().is_current_at(clock_high_water)
        || !target_roster.is_current_at(clock_high_water)
    {
        return Err(Invalid("clock high water"));
    }
    Ok(VerifiedQuorumEpochAdvance {
        predecessor: predecessor.checkpoint.clone(),
        target_roster: target_roster.clone(),
        rotation_authorization_id: rotation.authorization_id,
        rotation_signer_set_digest: rotation.signer_set_digest,
        burn_summary: burn_summary.clone(),
        activation_fence: action.activation_fence,
        clock_high_water,
        expected_checkpoint_sequence,
    })
}
