//! Test support: genuine quorum authorizations over a sealed key log.
//!
//! Built only with the `test-support` feature, which only dev-dependencies
//! enable. [`QuorumFixture`] builds real artifacts and checks them through
//! the production paths: ML-DSA-87 member, acceptance and anchor signatures
//! by deterministic test keys; the genesis roster link, epoch checkpoint and
//! completed slot as leaves of a `chio_keyring::test_support::TestKeyLog`
//! whose head is SLH-DSA sealed under a real cold-root delegation and
//! accepted only by `SealedKeyLog::verify`; and [`SealedQuorumLog`] as the
//! reader. Nothing here bypasses a check.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use chio_core_types::crypto::{
    sign_wrapped, AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, PublicKey, RoleSigner,
    Signature, Signer,
};
use chio_core_types::{CanonicalBytes, MerkleProof};
use chio_keyring::test_support::TestKeyLog;
use chio_keyring::{KeyLogLeafKind, KeyringError};
use serde::Serialize;

use crate::quorum_cert::*;

/// Fixture clock, in quorum seconds. Rosters are valid over
/// `[QUORUM_FIXTURE_ROSTER_FROM, QUORUM_FIXTURE_ROSTER_UNTIL)`.
pub const QUORUM_FIXTURE_ROSTER_FROM: u64 = 90;
pub const QUORUM_FIXTURE_ROSTER_UNTIL: u64 = 300;
/// The certificate's `issuedAt`.
pub const QUORUM_FIXTURE_ISSUED_AT: u64 = 100;
/// The slot anchor's clock when it bound the slot.
pub const QUORUM_FIXTURE_BOUND_AT: u64 = 105;
/// The slot anchor's clock when it completed the slot.
pub const QUORUM_FIXTURE_COMPLETED_AT: u64 = 110;
/// The time at which [`QuorumFixture::verified_authorization`] verifies.
pub const QUORUM_FIXTURE_NOW: u64 = 120;
/// The certificate's `expiresAt`.
pub const QUORUM_FIXTURE_EXPIRES_AT: u64 = 200;

const EPOCH_CLOCK: u64 = 90;
const FIRST_MEMBER_SEED: u8 = 0x10;
const EPOCH_ANCHOR_SEED: u8 = 0xe1;
const SLOT_ANCHOR_SEED: u8 = 0xe2;

#[derive(Debug, thiserror::Error)]
pub enum QuorumFixtureError {
    #[error(transparent)]
    Keyring(#[from] KeyringError),
    #[error(transparent)]
    Verification(#[from] QuorumVerificationError),
    #[error(transparent)]
    Authorization(#[from] QuorumAuthorizationError),
    #[error(transparent)]
    Signer(#[from] QuorumSignerError),
    #[error(transparent)]
    Trust(#[from] QuorumTrustError),
    #[error(transparent)]
    Core(#[from] chio_core_types::Error),
    #[error("quorum fixture: {0}")]
    Request(&'static str),
}

type Result<T> = std::result::Result<T, QuorumFixtureError>;

/// The replay evidence of a completed authorization.
#[derive(Clone, Debug)]
pub struct CompletedQuorumEvidence {
    pub authorization: QuorumAuthorizationV1,
    pub bound_slot: QuorumSlotCheckpointV1,
    pub completed_slot: QuorumSlotCheckpointV1,
    pub completed_slot_inclusion: MerkleProof,
}

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

fn sign(key: &RoleSigner, schema: &str, value: &impl Serialize) -> Result<Signature> {
    Ok(sign_wrapped(key, schema, value)?.0.signature)
}

fn canonical(value: &impl Serialize) -> Result<CanonicalBytes> {
    Ok(CanonicalBytes::from_serializable(value)?)
}

struct Links(BTreeMap<Digest32, ResolvedQuorumRosterLink>);

impl QuorumRosterLinkResolver for Links {
    fn resolve_link(
        &self,
        digest: &Digest32,
    ) -> std::result::Result<ResolvedQuorumRosterLink, QuorumVerificationError> {
        self.0
            .get(digest)
            .cloned()
            .ok_or(QuorumVerificationError::MissingEvidence)
    }
}

/// Everything sealed for the one authorization a fixture issues.
struct Issued {
    action: QuorumActionPreimageV1,
    scope_id: String,
    evidence: CompletedQuorumEvidence,
    epoch: QuorumAnchoredEpoch,
    slot: QuorumAnchoredSlot,
    links: Arc<Links>,
    log: Arc<SealedQuorumLog>,
    trust: Arc<QuorumTrustStore>,
}

/// One quorum authorization for one registered domain, issued on first
/// request for an action and scope and then sealed: a genesis roster for
/// the scope, an anchored epoch, and a completed slot holding a
/// certificate signed by exactly the registered threshold of members.
///
/// A fixture issues one authorization. A request for any other action or
/// scope is refused. Accessors that read the sealed history are refused
/// until the authorization has been issued.
pub struct QuorumFixture {
    domain: QuorumAuthorizationDomain,
    members: Vec<(MemberId, RoleSigner)>,
    epoch_anchor: RoleSigner,
    slot_anchor: RoleSigner,
    issued: OnceLock<Issued>,
}

impl QuorumFixture {
    pub fn new(domain: QuorumAuthorizationDomain) -> Result<Self> {
        let size = quorum_registration(domain).size;
        let mut members = Vec::new();
        for index in 0..size.members() {
            let seed = u8::try_from(index)
                .ok()
                .and_then(|offset| FIRST_MEMBER_SEED.checked_add(offset))
                .ok_or(QuorumFixtureError::Request("too many roster seats"))?;
            members.push((
                MemberId::try_from(format!("member-{index:03}"))?,
                signer(AuthorityRole::QuorumMember, seed),
            ));
        }
        Ok(Self {
            domain,
            members,
            epoch_anchor: signer(AuthorityRole::EpochAnchor, EPOCH_ANCHOR_SEED),
            slot_anchor: signer(AuthorityRole::SlotAnchor, SLOT_ANCHOR_SEED),
            issued: OnceLock::new(),
        })
    }

    fn issued(&self) -> Result<&Issued> {
        self.issued
            .get()
            .ok_or(QuorumFixtureError::Request("no authorization issued yet"))
    }

    fn issue(&self, action: &QuorumActionPreimageV1, scope_id: &str) -> Result<&Issued> {
        if self.issued.get().is_none() {
            let issued = self.build(action, scope_id)?;
            // A concurrent first request may have won; the check below
            // compares against whichever was stored.
            let _ = self.issued.set(issued);
        }
        let issued = self.issued()?;
        if issued.action != *action || issued.scope_id != scope_id {
            return Err(QuorumFixtureError::Request(
                "this fixture issued a different action or scope",
            ));
        }
        Ok(issued)
    }

    fn build(&self, action: &QuorumActionPreimageV1, scope_id: &str) -> Result<Issued> {
        action.validate()?;
        if action.domain() != self.domain {
            return Err(QuorumFixtureError::Request(
                "the action is not in the fixture's domain",
            ));
        }
        let roster = self.genesis_roster(scope_id)?;
        let link = self.roster_link(roster)?;
        let authorization = self.certificate(action, &link.roster)?;
        let (bound_slot, completed_slot) = self.slot_checkpoints(&authorization)?;
        let epoch = self.epoch_checkpoint(&link.roster)?;

        let mut log = TestKeyLog::new(AuthorityRole::EpochAnchor)?;
        let roster_index = log.push(KeyLogLeafKind::QuorumRosterLink, canonical(&link.roster)?)?;
        let epoch_index = log.push(KeyLogLeafKind::QuorumEpochCheckpoint, canonical(&epoch.body)?)?;
        let slot_index = log.push(
            KeyLogLeafKind::QuorumCompletedSlot,
            canonical(&completed_slot.body)?,
        )?;
        let inclusion = |kind, index| -> Result<QuorumLogInclusion> {
            Ok(QuorumLogInclusion {
                proof: log.inclusion_proof(index)?,
                leaf_kind: kind,
            })
        };
        let slot_inclusion = inclusion(QuorumLogLeafKind::CompletedSlot, slot_index)?;
        let epoch = QuorumAnchoredEpoch {
            inclusion: inclusion(QuorumLogLeafKind::EpochCheckpoint, epoch_index)?,
            checkpoint: epoch,
        };
        let roster_digest = link.roster.roster_digest;
        let links = Arc::new(Links(BTreeMap::from([(
            roster_digest,
            ResolvedQuorumRosterLink {
                inclusion: inclusion(QuorumLogLeafKind::RosterLink, roster_index)?,
                link,
                rotation_action: None,
            },
        )])));
        let pins = DisjointRoleKeys::from_pins([
            (AuthorityRole::EpochAnchor, self.epoch_anchor.public_key()?),
            (AuthorityRole::SlotAnchor, self.slot_anchor.public_key()?),
        ])?;
        let trust = Arc::new(QuorumTrustStore::new(
            [(scope_id.to_string(), roster_digest)],
            &pins,
            vec![self.epoch_anchor.public_key()?.id()],
            vec![self.slot_anchor.public_key()?.id()],
        )?);
        let log = Arc::new(SealedQuorumLog::new(log.seal()?)?);
        let slot = QuorumAnchoredSlot {
            checkpoint: completed_slot.clone(),
            bound: Some(bound_slot.clone()),
            authorization_blob: Some(authorization.canonical_bytes()?),
            inclusion: Some(slot_inclusion.clone()),
        };
        Ok(Issued {
            action: action.clone(),
            scope_id: scope_id.to_string(),
            evidence: CompletedQuorumEvidence {
                authorization,
                bound_slot,
                completed_slot,
                completed_slot_inclusion: slot_inclusion.proof,
            },
            epoch,
            slot,
            links,
            log,
            trust,
        })
    }

    fn genesis_roster(&self, scope_id: &str) -> Result<QuorumRosterV1> {
        let row = quorum_registration(self.domain);
        let members = self
            .members
            .iter()
            .map(|(member_id, key)| {
                Ok(QuorumMemberV1 {
                    member_id: member_id.clone(),
                    key: key.public_key()?.id(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut roster = QuorumRosterV1 {
            schema: CHIO_QUORUM_ROSTER_SCHEMA.into(),
            roster_digest: Digest32::new([0; 32]),
            authority_scope: row.quorum_scope.into(),
            scope_id: scope_id.into(),
            rotation_scope_id: scope_id.into(),
            allowed_domains: vec![self.domain],
            key_epoch: 1,
            threshold: row.size.threshold(),
            members: QuorumMembers::try_from(members)?,
            predecessor_roster_digest: None,
            retired_member_keys: Vec::new(),
            valid_from: QUORUM_FIXTURE_ROSTER_FROM,
            valid_until: QUORUM_FIXTURE_ROSTER_UNTIL,
        };
        roster.roster_digest = roster.recompute_roster_digest()?;
        roster.validate()?;
        Ok(roster)
    }

    fn roster_link(&self, roster: QuorumRosterV1) -> Result<QuorumRosterLinkV1> {
        let acceptances = self
            .members
            .iter()
            .map(|(member_id, key)| {
                let expected = RosterExpectation {
                    roster_digest: roster.roster_digest,
                    own_seat: member_id.clone(),
                };
                Ok(accept_roster(&roster, &expected, key)?)
            })
            .collect::<Result<Vec<_>>>()?;
        let keys = self
            .members
            .iter()
            .map(|(_, key)| key.public_key())
            .collect::<std::result::Result<Vec<PublicKey>, _>>()?;
        Ok(QuorumRosterLinkV1 {
            schema: CHIO_QUORUM_ROSTER_LINK_SCHEMA.into(),
            keys: KeySet::from_untrusted_keys(keys)?,
            roster,
            acceptances: QuorumSignatures::try_from(acceptances)?,
            rotation: None,
        })
    }

    fn certificate(
        &self,
        action: &QuorumActionPreimageV1,
        roster: &QuorumRosterV1,
    ) -> Result<QuorumAuthorizationV1> {
        let row = quorum_registration(self.domain);
        let mut body = QuorumAuthorizationBodyV1 {
            schema: CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA.into(),
            authorization_id: Digest32::new([0; 32]),
            domain: self.domain,
            ladder_action_class: row.ladder_action_class.into(),
            ladder_contract_digest: row.ladder_contract_digest()?,
            quorum_n: row.size.threshold(),
            quorum_m: row.size.members(),
            quorum_scope: row.quorum_scope.into(),
            scope_id: roster.scope_id.clone(),
            resource_id: action.resource_id().into(),
            resource_version: action.resource_version(),
            resource_fence: action.resource_fence(),
            action_digest: action.action_digest()?,
            roster_digest: roster.roster_digest,
            key_epoch: roster.key_epoch,
            issued_at: QUORUM_FIXTURE_ISSUED_AT,
            expires_at: QUORUM_FIXTURE_EXPIRES_AT,
        };
        body.authorization_id = body.recompute_authorization_id()?;
        body.validate_action_preimage(action)?;
        let signatures = self
            .members
            .iter()
            .take(usize::from(row.size.threshold()))
            .map(|(member_id, key)| {
                Ok(QuorumMemberSignatureV1 {
                    member_id: member_id.clone(),
                    signature: sign(key, CHIO_QUORUM_AUTHORIZATION_SCHEMA, &body)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let authorization = QuorumAuthorizationV1 {
            schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.into(),
            signatures: QuorumSignatures::try_from(signatures)?,
            body,
        };
        authorization.validate()?;
        Ok(authorization)
    }

    fn epoch_checkpoint(&self, roster: &QuorumRosterV1) -> Result<QuorumEpochCheckpointV1> {
        let body = QuorumEpochCheckpointBodyV1 {
            schema: CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA.into(),
            anchor_id: "epoch".into(),
            scope_id: roster.scope_id.clone(),
            key_epoch: roster.key_epoch,
            active_roster_digest: roster.roster_digest,
            activation_fence: 1,
            checkpoint_sequence: 1,
            clock_high_water: EPOCH_CLOCK,
            anchor_key_id: self.epoch_anchor.public_key()?.id(),
            predecessor_checkpoint_id: None,
            rotation_authorization_id: None,
            rotation_signer_set_digest: None,
        };
        Ok(QuorumEpochCheckpointV1 {
            signature: sign(&self.epoch_anchor, CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA, &body)?,
            body,
        })
    }

    fn slot_checkpoints(
        &self,
        proof: &QuorumAuthorizationV1,
    ) -> Result<(QuorumSlotCheckpointV1, QuorumSlotCheckpointV1)> {
        let body = &proof.body;
        let bound = QuorumSlotCheckpointBodyV1 {
            schema: CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA.into(),
            anchor_id: "slot".into(),
            slot_id: quorum_authorization_slot_id(body)?,
            slot_version: 1,
            predecessor_checkpoint_id: None,
            domain: body.domain,
            scope_id: body.scope_id.clone(),
            resource_id: body.resource_id.clone(),
            resource_version: body.resource_version,
            resource_fence: body.resource_fence,
            ladder_action_class: body.ladder_action_class.clone(),
            authorization_id: body.authorization_id,
            action_digest: body.action_digest,
            roster_digest: body.roster_digest,
            key_epoch: body.key_epoch,
            session_id: quorum_authorization_session_id(body)?,
            signing_message_digest: signing_message_digest(body)?,
            clock_high_water: QUORUM_FIXTURE_BOUND_AT,
            anchor_key_id: self.slot_anchor.public_key()?.id(),
            state: QuorumSlotState::Bound,
        };
        let bound = QuorumSlotCheckpointV1 {
            signature: sign(&self.slot_anchor, CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA, &bound)?,
            body: bound,
        };
        let completed = QuorumSlotCheckpointBodyV1 {
            slot_version: 2,
            predecessor_checkpoint_id: Some(bound.checkpoint_id()?),
            clock_high_water: QUORUM_FIXTURE_COMPLETED_AT,
            state: QuorumSlotState::Completed {
                signer_set_digest: proof.signatures.signer_set_digest()?,
                availability_receipt: "archive".into(),
            },
            ..bound.body.clone()
        };
        let completed = QuorumSlotCheckpointV1 {
            signature: sign(&self.slot_anchor, CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA, &completed)?,
            body: completed,
        };
        Ok((bound, completed))
    }

    /// Issue `action` in `scope_id` if needed, and verify it through
    /// `verify_for_execution` at [`QUORUM_FIXTURE_NOW`].
    pub fn verified_authorization(
        &self,
        action: &QuorumActionPreimageV1,
        scope_id: &str,
    ) -> Result<VerifiedQuorumAuthorization> {
        let issued = self.issue(action, scope_id)?;
        Ok(verify_for_execution(
            &issued.evidence.authorization,
            &self.expected(action, scope_id)?,
            &self.execution(QUORUM_FIXTURE_NOW)?,
            QUORUM_FIXTURE_NOW,
        )?)
    }

    /// Issue `action` in `scope_id` if needed, and return its completed
    /// authorization, slot checkpoints and slot inclusion proof.
    pub fn completed_evidence(
        &self,
        action: &QuorumActionPreimageV1,
        scope_id: &str,
    ) -> Result<CompletedQuorumEvidence> {
        Ok(self.issue(action, scope_id)?.evidence.clone())
    }

    /// The expectation a host derives independently for `action` in
    /// `scope_id`.
    pub fn expected<'a>(
        &self,
        action: &'a QuorumActionPreimageV1,
        scope_id: &'a str,
    ) -> Result<ExpectedQuorumAuthorization<'a>> {
        let row = quorum_registration(action.domain());
        Ok(ExpectedQuorumAuthorization {
            domain: action.domain(),
            ladder_action_class: row.ladder_action_class,
            ladder_contract_digest: row.ladder_contract_digest()?,
            scope_id,
            resource_id: action.resource_id(),
            resource_version: action.resource_version(),
            resource_fence: action.resource_fence(),
            action_digest: action.action_digest()?,
        })
    }

    pub fn history(&self) -> Result<QuorumHistoryContext<'_>> {
        let issued = self.issued()?;
        Ok(QuorumHistoryContext {
            resolver: issued.links.as_ref(),
            log: issued.log.as_ref(),
            trust: issued.trust.as_ref(),
        })
    }

    /// Execution context with this fixture as both anchors.
    pub fn execution(&self, signing_time: u64) -> Result<QuorumExecutionContext<'_>> {
        Ok(QuorumExecutionContext {
            history: self.history()?,
            epoch_anchor: self,
            slot_anchor: self,
            signing_time,
        })
    }

    pub fn roster_resolver(&self) -> Result<Arc<dyn QuorumRosterLinkResolver + Send + Sync>> {
        Ok(self.issued()?.links.clone())
    }

    pub fn sealed_log(&self) -> Result<Arc<dyn SealedLogRoots + Send + Sync>> {
        Ok(self.issued()?.log.clone())
    }

    pub fn trust_store(&self) -> Result<Arc<QuorumTrustStore>> {
        Ok(self.issued()?.trust.clone())
    }

    /// An owned history over the issued authorization's sealed log.
    pub fn quorum_history(&self) -> Result<QuorumHistory> {
        Ok(QuorumHistory::new(
            self.roster_resolver()?,
            self.sealed_log()?,
            self.trust_store()?,
        ))
    }

    /// The pinned epoch and slot anchor key ids.
    pub fn anchor_key_ids(&self) -> Result<(KeyId, KeyId)> {
        Ok((
            self.epoch_anchor.public_key()?.id(),
            self.slot_anchor.public_key()?.id(),
        ))
    }
}

impl QuorumEpochAnchor for QuorumFixture {
    fn resolve_epoch_checkpoint(
        &self,
        scope_id: &str,
    ) -> std::result::Result<QuorumAnchoredEpoch, QuorumVerificationError> {
        match self.issued.get() {
            Some(issued) if issued.scope_id == scope_id => Ok(issued.epoch.clone()),
            _ => Err(QuorumVerificationError::MissingEvidence),
        }
    }
}

impl QuorumSlotAnchor for QuorumFixture {
    fn resolve_authorization_slot(
        &self,
        scope_id: &str,
        slot_id: &Digest32,
    ) -> std::result::Result<QuorumAnchoredSlot, QuorumVerificationError> {
        match self.issued.get() {
            Some(issued)
                if issued.scope_id == scope_id
                    && issued.evidence.bound_slot.body.slot_id == *slot_id =>
            {
                Ok(issued.slot.clone())
            }
            _ => Err(QuorumVerificationError::MissingEvidence),
        }
    }
}
