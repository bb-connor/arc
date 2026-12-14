//! A signed binding has exactly one terminal successor, at version two.
//! Slot storage owns the durable compare-and-swap. The completed artifact
//! is independently decoded and verified, including after a hedged re-sign.
use super::{
    quorum_registration,
    types::{validate_identifier, validate_positive_safe_integer, validate_safe_integer},
    verify::verify_quorum_signatures,
    wire, Digest32, LogPosition, QuorumAuthorizationBodyV1, QuorumAuthorizationDomain,
    QuorumAuthorizationV1, QuorumExecutionContext, QuorumHistoryContext, QuorumLogInclusion,
    QuorumLogLeafKind, QuorumTrustStore, QuorumVerificationError as Error, VerifiedQuorumRoster,
};
use chio_core_types::crypto::{AuthorityRole, KeyId, Signature};
use serde::{Deserialize, Serialize};

pub const CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA: &str = "chio.quorum.authorization-slot-checkpoint.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum QuorumSlotState {
    Bound,
    Completed {
        signer_set_digest: Digest32,
        availability_receipt: String,
    },
    Burned,
}

impl<'de> Deserialize<'de> for QuorumSlotState {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct State {
            status: String,
            #[serde(default, deserialize_with = "super::wire::present")]
            signer_set_digest: Option<Digest32>,
            #[serde(default, deserialize_with = "super::wire::present")]
            availability_receipt: Option<String>,
        }
        let chio_core_types::canonical::JsonObject(state) =
            chio_core_types::canonical::JsonObject::<State>::deserialize(d)?;
        match (
            state.status.as_str(),
            state.signer_set_digest,
            state.availability_receipt,
        ) {
            ("bound", None, None) => Ok(Self::Bound),
            ("burned", None, None) => Ok(Self::Burned),
            ("completed", Some(signer_set_digest), Some(availability_receipt)) => {
                validate_identifier(&availability_receipt, "availabilityReceipt")
                    .map_err(serde::de::Error::custom)?;
                Ok(Self::Completed {
                    signer_set_digest,
                    availability_receipt,
                })
            }
            _ => Err(serde::de::Error::custom("invalid quorum slot state")),
        }
    }
}

wire_record! { QuorumSlotCheckpointBodyV1 {
    schema:String, anchor_id:String, slot_id:Digest32, slot_version:u64,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="super::wire::present")]
    predecessor_checkpoint_id:Option<Digest32>,
    domain:QuorumAuthorizationDomain, scope_id:String, resource_id:String, resource_version:u64,
    resource_fence:u64, ladder_action_class:String, authorization_id:Digest32, action_digest:Digest32,
    roster_digest:Digest32, key_epoch:u64, session_id:Digest32, signing_message_digest:Digest32,
    clock_high_water:u64, anchor_key_id:KeyId, state:QuorumSlotState,
} => validate }

wire_record! { QuorumSlotCheckpointV1 { body:QuorumSlotCheckpointBodyV1, signature:Signature } }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Slot<'a> {
    domain: QuorumAuthorizationDomain,
    scope_id: &'a str,
    resource_id: &'a str,
    resource_version: u64,
    resource_fence: u64,
}

impl Slot<'_> {
    fn id(&self) -> Result<Digest32, Error> {
        Ok(wire::prefixed(
            b"chio.quorum.authorization.slot.id.v1\0",
            self,
        )?)
    }
}

pub fn quorum_authorization_slot_id(body: &QuorumAuthorizationBodyV1) -> Result<Digest32, Error> {
    body.validate()?;
    Slot {
        domain: body.domain,
        scope_id: &body.scope_id,
        resource_id: &body.resource_id,
        resource_version: body.resource_version,
        resource_fence: body.resource_fence,
    }
    .id()
}

fn session_id(
    authorization_id: Digest32,
    signing_message_digest: Digest32,
    roster_digest: Digest32,
) -> Result<Digest32, Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Session {
        authorization_id: Digest32,
        signing_message_digest: Digest32,
        roster_digest: Digest32,
    }
    Ok(wire::prefixed(
        b"chio.quorum.authorization.session.id.v1\0",
        &Session {
            authorization_id,
            signing_message_digest,
            roster_digest,
        },
    )?)
}

pub fn signing_message_digest(body: &QuorumAuthorizationBodyV1) -> Result<Digest32, Error> {
    Ok(Digest32::hash(&body.signing_bytes()?))
}

pub fn quorum_authorization_session_id(
    body: &QuorumAuthorizationBodyV1,
) -> Result<Digest32, Error> {
    session_id(
        body.authorization_id,
        signing_message_digest(body)?,
        body.roster_digest,
    )
}

impl QuorumSlotCheckpointBodyV1 {
    pub fn validate(&self) -> Result<(), Error> {
        validate_identifier(&self.anchor_id, "anchorId")?;
        validate_identifier(&self.scope_id, "scopeId")?;
        validate_identifier(&self.resource_id, "resourceId")?;
        validate_positive_safe_integer(self.resource_version, "resourceVersion")?;
        validate_positive_safe_integer(self.resource_fence, "resourceFence")?;
        validate_positive_safe_integer(self.key_epoch, "keyEpoch")?;
        validate_safe_integer(self.clock_high_water, "clockHighWater")?;
        let slot = Slot {
            domain: self.domain,
            scope_id: &self.scope_id,
            resource_id: &self.resource_id,
            resource_version: self.resource_version,
            resource_fence: self.resource_fence,
        };
        if self.schema != CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA
            || self.slot_id != slot.id()?
            || self.ladder_action_class != quorum_registration(self.domain).ladder_action_class
            || self.session_id
                != session_id(
                    self.authorization_id,
                    self.signing_message_digest,
                    self.roster_digest,
                )?
        {
            return Err(Error::Slot);
        }
        match (
            &self.state,
            self.slot_version,
            self.predecessor_checkpoint_id,
        ) {
            (QuorumSlotState::Bound, 1, None) | (QuorumSlotState::Burned, 2, Some(_)) => Ok(()),
            (
                QuorumSlotState::Completed {
                    availability_receipt,
                    ..
                },
                2,
                Some(_),
            ) => {
                validate_identifier(availability_receipt, "availabilityReceipt")?;
                Ok(())
            }
            _ => Err(Error::Slot),
        }
    }

    fn check_message(&self, body: &QuorumAuthorizationBodyV1) -> Result<(), Error> {
        let digest = signing_message_digest(body)?;
        if self.slot_id != quorum_authorization_slot_id(body)?
            || self.domain != body.domain
            || self.scope_id != body.scope_id
            || self.resource_id != body.resource_id
            || self.resource_version != body.resource_version
            || self.resource_fence != body.resource_fence
            || self.ladder_action_class != body.ladder_action_class
            || self.authorization_id != body.authorization_id
            || self.action_digest != body.action_digest
            || self.roster_digest != body.roster_digest
            || self.key_epoch != body.key_epoch
            || self.signing_message_digest != digest
            || self.session_id != session_id(body.authorization_id, digest, body.roster_digest)?
        {
            return Err(Error::Slot);
        }
        Ok(())
    }

    pub fn completed_leaf_hash(&self) -> Result<Digest32, Error> {
        self.validate()?;
        if !matches!(self.state, QuorumSlotState::Completed { .. }) {
            return Err(Error::Slot);
        }
        QuorumLogLeafKind::CompletedSlot.hash(self)
    }
}

impl QuorumSlotCheckpointV1 {
    pub fn checkpoint_id(&self) -> Result<Digest32, Error> {
        self.body.validate()?;
        Ok(wire::prefixed(
            b"chio.quorum.authorization-slot-checkpoint.id.v1\0",
            &self.body,
        )?)
    }

    fn verify(&self, trust: &QuorumTrustStore) -> Result<(), Error> {
        self.body.validate()?;
        trust.verify_anchor(
            CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
            AuthorityRole::SlotAnchor,
            &self.body.anchor_key_id,
            &self.body,
            &self.signature,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct QuorumAnchoredSlot {
    pub checkpoint: QuorumSlotCheckpointV1,
    /// A live terminal read includes its original signed binding, atomically.
    pub bound: Option<QuorumSlotCheckpointV1>,
    pub authorization_blob: Option<Vec<u8>>,
    pub inclusion: Option<QuorumLogInclusion>,
}

pub trait QuorumSlotAnchor {
    fn resolve_authorization_slot(
        &self,
        scope_id: &str,
        slot_id: &Digest32,
    ) -> Result<QuorumAnchoredSlot, Error>;
}

fn check_bound(
    bound: &QuorumSlotCheckpointV1,
    body: &QuorumAuthorizationBodyV1,
    trust: &QuorumTrustStore,
    now: u64,
) -> Result<(), Error> {
    bound.verify(trust)?;
    bound.body.check_message(body)?;
    if bound.body.state != QuorumSlotState::Bound
        || bound.body.clock_high_water > now
        || bound.body.clock_high_water < body.issued_at
        || bound.body.clock_high_water >= body.expires_at
    {
        return Err(Error::Slot);
    }
    Ok(())
}

fn check_successor(
    bound: &QuorumSlotCheckpointV1,
    current: &QuorumAnchoredSlot,
    trust: &QuorumTrustStore,
    now: u64,
) -> Result<(), Error> {
    bound.verify(trust)?;
    current.checkpoint.verify(trust)?;
    if let Some(attached) = &current.bound {
        if !std::ptr::eq(attached, bound) {
            attached.verify(trust)?;
        }
    }
    let successor = &current.checkpoint.body;
    if bound.body.state != QuorumSlotState::Bound
        || current.bound.as_ref().is_some_and(|b| b.body != bound.body)
        || successor.clock_high_water < bound.body.clock_high_water
        || successor.clock_high_water > now
    {
        return Err(Error::Slot);
    }
    // Only these four members may change, even if a new binding field is
    // added in the future.
    let mut expected = bound.body.clone();
    expected.slot_version = 2;
    expected.predecessor_checkpoint_id = Some(bound.checkpoint_id()?);
    expected.clock_high_water = successor.clock_high_water;
    expected.state = successor.state.clone();
    if expected != *successor {
        return Err(Error::Slot);
    }
    Ok(())
}

pub(super) fn check_completion(
    proof: &QuorumAuthorizationV1,
    bound: &QuorumSlotCheckpointV1,
    completed: &QuorumAnchoredSlot,
    roster: &VerifiedQuorumRoster,
    ctx: &QuorumHistoryContext<'_>,
    now: u64,
) -> Result<LogPosition, Error> {
    check_successor(bound, completed, ctx.trust, now)?;
    let terminal = &completed.checkpoint.body;
    let QuorumSlotState::Completed {
        signer_set_digest, ..
    } = &terminal.state
    else {
        return Err(Error::Slot);
    };
    bound.body.check_message(&proof.body)?;
    if bound.body.clock_high_water < proof.body.issued_at
        || terminal.clock_high_water >= proof.body.expires_at
        || !roster.roster().is_current_at(terminal.clock_high_water)
    {
        return Err(Error::NotCurrent);
    }
    let inclusion = completed.inclusion.as_ref().ok_or(Error::MissingEvidence)?;
    let position = QuorumLogLeafKind::CompletedSlot.verify(
        ctx.log,
        terminal.completed_leaf_hash()?,
        inclusion,
    )?;
    if position <= roster.position()
        || ctx.log.roster_before(&terminal.scope_id, position)? != terminal.roster_digest
    {
        return Err(Error::Slot);
    }
    let bytes = completed
        .authorization_blob
        .as_deref()
        .ok_or(Error::MissingEvidence)?;
    let stored = QuorumAuthorizationV1::decode_canonical(bytes)?;
    if stored.body != proof.body
        || *signer_set_digest != stored.signatures.signer_set_digest()?
        || *signer_set_digest != proof.signatures.signer_set_digest()?
    {
        return Err(Error::Slot);
    }
    verify_quorum_signatures(&stored, roster)?;
    verify_quorum_signatures(proof, roster)?;
    Ok(position)
}

#[derive(Debug)]
pub struct VerifiedBoundQuorumAuthorizationSlot {
    checkpoint: QuorumSlotCheckpointV1,
}

impl VerifiedBoundQuorumAuthorizationSlot {
    pub fn checkpoint(&self) -> &QuorumSlotCheckpointV1 {
        &self.checkpoint
    }
}

#[derive(Debug)]
pub struct VerifiedCompletedQuorumAuthorizationSlot {
    checkpoint: QuorumSlotCheckpointV1,
    proof: QuorumAuthorizationV1,
}

impl VerifiedCompletedQuorumAuthorizationSlot {
    pub fn checkpoint(&self) -> &QuorumSlotCheckpointV1 {
        &self.checkpoint
    }
    pub fn proof(&self) -> &QuorumAuthorizationV1 {
        &self.proof
    }
}

#[derive(Debug)]
pub struct VerifiedBurnedQuorumAuthorizationSlot {
    checkpoint: QuorumSlotCheckpointV1,
}

impl VerifiedBurnedQuorumAuthorizationSlot {
    pub fn checkpoint(&self) -> &QuorumSlotCheckpointV1 {
        &self.checkpoint
    }
}

pub(super) fn current_bound(
    body: &QuorumAuthorizationBodyV1,
    ctx: &QuorumExecutionContext<'_>,
    now: u64,
) -> Result<VerifiedBoundQuorumAuthorizationSlot, Error> {
    let slot = ctx.current_slot(body)?;
    if slot.bound.is_some() || slot.authorization_blob.is_some() || slot.inclusion.is_some() {
        return Err(Error::Slot);
    }
    check_bound(&slot.checkpoint, body, ctx.history.trust, now)?;
    Ok(VerifiedBoundQuorumAuthorizationSlot {
        checkpoint: slot.checkpoint,
    })
}

pub fn verify_bound_quorum_authorization_slot(
    body: &QuorumAuthorizationBodyV1,
    ctx: &QuorumExecutionContext<'_>,
    now: u64,
) -> Result<VerifiedBoundQuorumAuthorizationSlot, Error> {
    ctx.current_epoch(body, now)?;
    current_bound(body, ctx, now)
}

pub fn verify_completed_quorum_authorization_slot(
    proof: &QuorumAuthorizationV1,
    bound: &QuorumSlotCheckpointV1,
    ctx: &QuorumExecutionContext<'_>,
    now: u64,
) -> Result<VerifiedCompletedQuorumAuthorizationSlot, Error> {
    let active = ctx.current_epoch(&proof.body, now)?;
    let slot = ctx.current_slot(&proof.body)?;
    check_completion(proof, bound, &slot, &active.roster, &ctx.history, now)?;
    Ok(VerifiedCompletedQuorumAuthorizationSlot {
        checkpoint: slot.checkpoint,
        proof: proof.clone(),
    })
}

pub fn verify_burned_quorum_authorization_slot(
    body: &QuorumAuthorizationBodyV1,
    bound: &QuorumSlotCheckpointV1,
    burned: &QuorumAnchoredSlot,
    trust: &QuorumTrustStore,
    now: u64,
) -> Result<VerifiedBurnedQuorumAuthorizationSlot, Error> {
    check_bound(bound, body, trust, now)?;
    check_successor(bound, burned, trust, now)?;
    if burned.checkpoint.body.state != QuorumSlotState::Burned
        || burned.authorization_blob.is_some()
        || burned.inclusion.is_some()
    {
        return Err(Error::Slot);
    }
    Ok(VerifiedBurnedQuorumAuthorizationSlot {
        checkpoint: burned.checkpoint.clone(),
    })
}

/// Writer requests are produced by the transition checks. The writer must
/// durably enforce absent -> bound -> exactly one of completed or burned.
#[derive(Debug)]
pub struct VerifiedQuorumAuthorizationSlotBind {
    body: QuorumAuthorizationBodyV1,
    slot_id: Digest32,
    signing_message_digest: Digest32,
    session_id: Digest32,
    clock_high_water: u64,
}

impl VerifiedQuorumAuthorizationSlotBind {
    pub fn body(&self) -> &QuorumAuthorizationBodyV1 {
        &self.body
    }
    pub fn slot_id(&self) -> Digest32 {
        self.slot_id
    }
    pub fn signing_message_digest(&self) -> Digest32 {
        self.signing_message_digest
    }
    pub fn session_id(&self) -> Digest32 {
        self.session_id
    }
    pub fn clock_high_water(&self) -> u64 {
        self.clock_high_water
    }
}

#[derive(Debug)]
pub struct VerifiedQuorumAuthorizationSlotCompletion {
    expected_bound_checkpoint_id: Digest32,
    authorization_blob: Vec<u8>,
    signer_set_digest: Digest32,
    availability_receipt: String,
    clock_high_water: u64,
}

impl VerifiedQuorumAuthorizationSlotCompletion {
    pub fn expected_bound_checkpoint_id(&self) -> Digest32 {
        self.expected_bound_checkpoint_id
    }
    pub fn authorization_blob(&self) -> &[u8] {
        &self.authorization_blob
    }
    pub fn signer_set_digest(&self) -> Digest32 {
        self.signer_set_digest
    }
    pub fn availability_receipt(&self) -> &str {
        &self.availability_receipt
    }
    pub fn clock_high_water(&self) -> u64 {
        self.clock_high_water
    }
}

#[derive(Debug)]
pub struct VerifiedQuorumAuthorizationSlotBurn {
    expected_bound_checkpoint_id: Digest32,
    clock_high_water: u64,
}

impl VerifiedQuorumAuthorizationSlotBurn {
    pub fn expected_bound_checkpoint_id(&self) -> Digest32 {
        self.expected_bound_checkpoint_id
    }
    pub fn clock_high_water(&self) -> u64 {
        self.clock_high_water
    }
}

pub trait QuorumSlotAnchorWriter: QuorumSlotAnchor {
    fn compare_and_swap_bind(
        &self,
        bind: VerifiedQuorumAuthorizationSlotBind,
    ) -> Result<QuorumAnchoredSlot, Error>;
    fn compare_and_swap_complete(
        &self,
        completion: VerifiedQuorumAuthorizationSlotCompletion,
    ) -> Result<QuorumAnchoredSlot, Error>;
    fn compare_and_swap_burn(
        &self,
        burn: VerifiedQuorumAuthorizationSlotBurn,
    ) -> Result<QuorumAnchoredSlot, Error>;
}

pub fn verify_quorum_authorization_slot_bind(
    body: &QuorumAuthorizationBodyV1,
    ctx: &QuorumExecutionContext<'_>,
    now: u64,
) -> Result<VerifiedQuorumAuthorizationSlotBind, Error> {
    ctx.current_epoch(body, now)?;
    let signing_message_digest = signing_message_digest(body)?;
    Ok(VerifiedQuorumAuthorizationSlotBind {
        body: body.clone(),
        slot_id: quorum_authorization_slot_id(body)?,
        signing_message_digest,
        session_id: session_id(
            body.authorization_id,
            signing_message_digest,
            body.roster_digest,
        )?,
        clock_high_water: now,
    })
}

pub fn verify_quorum_authorization_slot_completion(
    bound: &QuorumSlotCheckpointV1,
    proof: &QuorumAuthorizationV1,
    ctx: &QuorumExecutionContext<'_>,
    availability_receipt: impl Into<String>,
    now: u64,
) -> Result<VerifiedQuorumAuthorizationSlotCompletion, Error> {
    let active = ctx.current_epoch(&proof.body, now)?;
    let availability_receipt = availability_receipt.into();
    validate_identifier(&availability_receipt, "availabilityReceipt")?;
    check_bound(bound, &proof.body, ctx.history.trust, now)?;
    verify_quorum_signatures(proof, &active.roster)?;
    Ok(VerifiedQuorumAuthorizationSlotCompletion {
        expected_bound_checkpoint_id: bound.checkpoint_id()?,
        authorization_blob: proof.canonical_bytes()?,
        signer_set_digest: proof.signatures.signer_set_digest()?,
        availability_receipt,
        clock_high_water: now,
    })
}

pub fn verify_quorum_authorization_slot_burn(
    body: &QuorumAuthorizationBodyV1,
    bound: &QuorumSlotCheckpointV1,
    trust: &QuorumTrustStore,
    now: u64,
) -> Result<VerifiedQuorumAuthorizationSlotBurn, Error> {
    validate_safe_integer(now, "clockHighWater")?;
    check_bound(bound, body, trust, now)?;
    Ok(VerifiedQuorumAuthorizationSlotBurn {
        expected_bound_checkpoint_id: bound.checkpoint_id()?,
        clock_high_water: now,
    })
}
