//! Test-only authenticated-prefix model. Real member and anchor signatures
//! and real Merkle paths, with no claim of a production delegated seal.
use super::*;
use chio_core_types::crypto::{
    sign_wrapped, AuthorityRole, DisjointRoleKeys, KeySet, Keypair, PublicKey, RoleSigner,
    Signature, Signer,
};
use chio_core_types::{Hash, MerkleTree};
use chio_keyring::KeyLogLeafKind;
use serde::Serialize;
use std::{cell::Cell, collections::BTreeMap, sync::Arc};

mod certificate;
mod execution;
mod inclusion;
mod mixed_history;
mod rotations;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("unexpected fixture failure {error:?}"),
    }
}

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

fn member(seed: u8) -> RoleSigner {
    signer(AuthorityRole::QuorumMember, seed)
}
fn public(seed: u8) -> PublicKey {
    ok(member(seed).public_key())
}
fn seat(index: usize) -> MemberId {
    ok(MemberId::try_from(format!("member-{index:03}")))
}
fn sign(key: &RoleSigner, schema: &str, value: &impl Serialize) -> Signature {
    ok(sign_wrapped(key, schema, value)).0.signature
}

const EPOCH: u8 = 91;
const SLOT: u8 = 92;
const SCOPE: &str = "treaty-1";
const CLEARING: QuorumAuthorizationDomain = QuorumAuthorizationDomain::ClearingRoundFinalize;
const ROTATE: QuorumAuthorizationDomain = QuorumAuthorizationDomain::RosterRotate;
const ZERO: Digest32 = Digest32::new([0; 32]);

fn trust(genesis: Vec<(String, Digest32)>) -> QuorumTrustStore {
    let pins = ok(DisjointRoleKeys::from_pins([
        (AuthorityRole::EpochAnchor, public(EPOCH)),
        (AuthorityRole::SlotAnchor, public(SLOT)),
    ]));
    ok(QuorumTrustStore::new(
        genesis,
        &pins,
        vec![public(EPOCH).id()],
        vec![public(SLOT).id()],
    ))
}

#[derive(Clone)]
struct Leaf {
    kind: KeyLogLeafKind,
    input: Vec<u8>,
    roster: Option<(String, Digest32)>,
}

#[derive(Default, Clone)]
struct TestLog {
    leaves: Vec<Leaf>,
    missing: Option<usize>,
}

impl TestLog {
    fn tree(&self, size: usize) -> MerkleTree {
        let inputs: Vec<_> = self
            .leaves
            .iter()
            .take(size)
            .map(|leaf| &leaf.input)
            .collect();
        ok(MerkleTree::from_leaves(&inputs))
    }

    fn proof(&self, leaf_kind: QuorumLogLeafKind, index: usize) -> QuorumLogInclusion {
        QuorumLogInclusion {
            proof: ok(self.tree(self.leaves.len()).inclusion_proof(index)),
            leaf_kind,
        }
    }

    fn push(&mut self, kind: QuorumLogLeafKind, body: &impl Serialize) -> QuorumLogInclusion {
        let index = self.leaves.len();
        self.leaves.push(Leaf {
            kind: kind.key_log_kind(),
            input: ok(kind.key_log_kind().leaf_input(&ok(wire::canonical(body)))),
            roster: None,
        });
        self.proof(kind, index)
    }

    fn insert_link(
        &mut self,
        links: &mut Links,
        link: QuorumRosterLinkV1,
        rotation_action: Option<QuorumRosterRotateActionV1>,
    ) {
        let inclusion = self.push(QuorumLogLeafKind::RosterLink, &link.roster);
        let digest = link.roster.roster_digest;
        self.leaves[inclusion.proof.leaf_index].roster =
            Some((link.roster.scope_id.clone(), digest));
        links.0.insert(
            digest,
            ResolvedQuorumRosterLink {
                link,
                inclusion,
                rotation_action,
            },
        );
    }
}

impl log::sealed::Reader for TestLog {
    fn sealed_snapshot(&self) -> Result<Digest32, QuorumLogError> {
        if self.leaves.is_empty() {
            return Err(QuorumLogError::Unsealed);
        }
        Ok(Digest32::new(
            *self.tree(self.leaves.len()).root().as_bytes(),
        ))
    }
    fn sealed_leaf(
        &self,
        index: usize,
        size: usize,
    ) -> Result<(KeyLogLeafKind, Hash), QuorumLogError> {
        if index >= size || size > self.leaves.len() || self.missing == Some(index) {
            return Err(QuorumLogError::Inclusion);
        }
        Ok((self.leaves[index].kind, self.tree(size).root()))
    }
    fn preceding_roster(
        &self,
        scope: &str,
        position: LogPosition,
    ) -> Result<(Digest32, usize), QuorumLogError> {
        let end = position.leaf_index()?;
        if self.missing.is_some_and(|index| index < end) || end >= self.leaves.len() {
            return Err(QuorumLogError::MissingHistory);
        }
        self.leaves[..end]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, leaf)| {
                let (name, digest) = leaf.roster.as_ref()?;
                (name == scope).then_some((*digest, index))
            })
            .ok_or(QuorumLogError::MissingHistory)
    }

    fn first_roster_index(&self, scope: &str, digest: Digest32) -> Result<usize, QuorumLogError> {
        self.leaves
            .iter()
            .position(|leaf| {
                leaf.roster
                    .as_ref()
                    .is_some_and(|(name, id)| name == scope && *id == digest)
            })
            .filter(|index| self.missing.is_none_or(|missing| missing > *index))
            .ok_or(QuorumLogError::MissingHistory)
    }
}

#[derive(Default, Clone)]
struct Links(BTreeMap<Digest32, ResolvedQuorumRosterLink>);

impl QuorumRosterLinkResolver for Links {
    fn resolve_link(
        &self,
        digest: &Digest32,
    ) -> Result<ResolvedQuorumRosterLink, QuorumVerificationError> {
        self.0
            .get(digest)
            .cloned()
            .ok_or(QuorumVerificationError::MissingEvidence)
    }
}

fn members(seeds: &[u8]) -> QuorumMembers {
    ok(QuorumMembers::try_from(
        seeds
            .iter()
            .enumerate()
            .map(|(i, seed)| QuorumMemberV1 {
                member_id: seat(i),
                key: public(*seed).id(),
            })
            .collect::<Vec<_>>(),
    ))
}

fn genesis(scope: &str, domain: QuorumAuthorizationDomain, seeds: &[u8]) -> QuorumRosterV1 {
    let row = quorum_registration(domain);
    let mut roster = QuorumRosterV1 {
        schema: CHIO_QUORUM_ROSTER_SCHEMA.into(),
        roster_digest: ZERO,
        authority_scope: row.quorum_scope.into(),
        scope_id: scope.into(),
        rotation_scope_id: scope.into(),
        allowed_domains: vec![domain],
        key_epoch: 1,
        threshold: row.size.threshold(),
        members: members(seeds),
        predecessor_roster_digest: None,
        retired_member_keys: vec![],
        valid_from: 90,
        valid_until: 300,
    };
    roster.roster_digest = ok(roster.recompute_roster_digest());
    roster
}

fn link(
    roster: QuorumRosterV1,
    seeds: &[u8],
    rotation: Option<QuorumAuthorizationV1>,
) -> QuorumRosterLinkV1 {
    let acceptances: Vec<_> = seeds
        .iter()
        .enumerate()
        .map(|(i, seed)| {
            ok(accept_roster(
                &roster,
                &RosterExpectation {
                    roster_digest: roster.roster_digest,
                    own_seat: seat(i),
                },
                &member(*seed),
            ))
        })
        .collect();
    QuorumRosterLinkV1 {
        schema: CHIO_QUORUM_ROSTER_LINK_SCHEMA.into(),
        keys: ok(KeySet::from_untrusted_keys(
            seeds.iter().copied().map(public),
        )),
        roster,
        acceptances: ok(QuorumSignatures::try_from(acceptances)),
        rotation,
    }
}

fn clearing() -> QuorumActionPreimageV1 {
    QuorumActionPreimageV1::ClearingRoundFinalize(QuorumClearingRoundFinalizeActionV1 {
        schema: CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA.into(),
        round_finalization_body_digest: "11".repeat(32),
        output_manifest_root: "22".repeat(32),
        acceptance_root: "33".repeat(32),
        round_id: "invocation-1".into(),
        resource_version: 1,
        resource_fence: 1,
    })
}

fn body(
    roster: &QuorumRosterV1,
    domain: QuorumAuthorizationDomain,
    action: Option<&QuorumActionPreimageV1>,
) -> QuorumAuthorizationBodyV1 {
    let row = quorum_registration(domain);
    let mut body = QuorumAuthorizationBodyV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_BODY_SCHEMA.into(),
        authorization_id: ZERO,
        domain,
        ladder_action_class: row.ladder_action_class.into(),
        ladder_contract_digest: ok(row.ladder_contract_digest()),
        quorum_n: row.size.threshold(),
        quorum_m: row.size.members(),
        quorum_scope: row.quorum_scope.into(),
        scope_id: roster.scope_id.clone(),
        resource_id: action.map_or("test-resource", |a| a.resource_id()).into(),
        resource_version: action.map_or(1, |a| a.resource_version()),
        resource_fence: action.map_or(1, |a| a.resource_fence()),
        action_digest: action.map_or(Digest32::new([8; 32]), |a| ok(a.action_digest())),
        roster_digest: roster.roster_digest,
        key_epoch: roster.key_epoch,
        issued_at: 100,
        expires_at: 200,
    };
    body.authorization_id = ok(body.recompute_authorization_id());
    body
}

fn votes(body: &QuorumAuthorizationBodyV1, seeds: &[u8]) -> Vec<QuorumMemberSignatureV1> {
    seeds
        .iter()
        .enumerate()
        .map(|(i, seed)| QuorumMemberSignatureV1 {
            member_id: seat(i),
            signature: sign(&member(*seed), CHIO_QUORUM_AUTHORIZATION_SCHEMA, body),
        })
        .collect()
}

fn certificate(body: QuorumAuthorizationBodyV1, seeds: &[u8]) -> QuorumAuthorizationV1 {
    let t = usize::from(quorum_registration(body.domain).size.threshold());
    QuorumAuthorizationV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.into(),
        signatures: ok(QuorumSignatures::try_from(votes(&body, &seeds[..t]))),
        body,
    }
}

fn epoch(roster: &QuorumRosterV1, log: &mut TestLog) -> QuorumAnchoredEpoch {
    let key = signer(AuthorityRole::EpochAnchor, EPOCH);
    let body = QuorumEpochCheckpointBodyV1 {
        schema: CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA.into(),
        anchor_id: "epoch".into(),
        scope_id: roster.scope_id.clone(),
        key_epoch: 1,
        active_roster_digest: roster.roster_digest,
        activation_fence: 1,
        checkpoint_sequence: 1,
        clock_high_water: 90,
        anchor_key_id: ok(key.public_key()).id(),
        predecessor_checkpoint_id: None,
        rotation_authorization_id: None,
        rotation_signer_set_digest: None,
    };
    let inclusion = log.push(QuorumLogLeafKind::EpochCheckpoint, &body);
    let signature = sign(&key, CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA, &body);
    QuorumAnchoredEpoch {
        checkpoint: QuorumEpochCheckpointV1 { body, signature },
        inclusion,
    }
}

fn signed_slot(body: QuorumSlotCheckpointBodyV1) -> QuorumSlotCheckpointV1 {
    let signature = sign(
        &signer(AuthorityRole::SlotAnchor, SLOT),
        CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA,
        &body,
    );
    QuorumSlotCheckpointV1 { body, signature }
}

fn bound(body: &QuorumAuthorizationBodyV1) -> QuorumSlotCheckpointV1 {
    signed_slot(QuorumSlotCheckpointBodyV1 {
        schema: CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA.into(),
        anchor_id: "slot".into(),
        slot_id: ok(quorum_authorization_slot_id(body)),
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
        session_id: ok(quorum_authorization_session_id(body)),
        signing_message_digest: ok(signing_message_digest(body)),
        clock_high_water: 105,
        anchor_key_id: public(SLOT).id(),
        state: QuorumSlotState::Bound,
    })
}

fn completed(proof: &QuorumAuthorizationV1, log: &mut TestLog) -> QuorumAnchoredSlot {
    let original = bound(&proof.body);
    let mut body = original.body.clone();
    body.state = QuorumSlotState::Completed {
        signer_set_digest: ok(proof.signatures.signer_set_digest()),
        availability_receipt: "archive".into(),
    };
    body.slot_version = 2;
    body.predecessor_checkpoint_id = Some(ok(original.checkpoint_id()));
    body.clock_high_water = 110;
    let inclusion = Some(log.push(QuorumLogLeafKind::CompletedSlot, &body));
    QuorumAnchoredSlot {
        checkpoint: signed_slot(body),
        bound: Some(original),
        authorization_blob: Some(ok(proof.canonical_bytes())),
        inclusion,
    }
}

struct Fixture {
    roster: QuorumRosterV1,
    proof: QuorumAuthorizationV1,
    log: TestLog,
    links: Links,
    trust: QuorumTrustStore,
    epoch: QuorumAnchoredEpoch,
    slot: QuorumAnchoredSlot,
    epoch_reads: Cell<usize>,
    slot_reads: Cell<usize>,
}

impl QuorumEpochAnchor for Fixture {
    fn resolve_epoch_checkpoint(
        &self,
        _: &str,
    ) -> Result<QuorumAnchoredEpoch, QuorumVerificationError> {
        self.epoch_reads.set(self.epoch_reads.get() + 1);
        Ok(self.epoch.clone())
    }
}

impl QuorumSlotAnchor for Fixture {
    fn resolve_authorization_slot(
        &self,
        _: &str,
        _: &Digest32,
    ) -> Result<QuorumAnchoredSlot, QuorumVerificationError> {
        self.slot_reads.set(self.slot_reads.get() + 1);
        Ok(self.slot.clone())
    }
}

impl Fixture {
    fn new() -> Self {
        let seeds = [1, 2, 3];
        let roster = genesis(SCOPE, CLEARING, &seeds);
        let proof = certificate(body(&roster, CLEARING, Some(&clearing())), &seeds);
        Self::with_proof(roster, proof, &seeds)
    }

    fn with_proof(roster: QuorumRosterV1, proof: QuorumAuthorizationV1, seeds: &[u8]) -> Self {
        Self::with_log(roster, proof, seeds, TestLog::default())
    }

    fn with_log(
        roster: QuorumRosterV1,
        proof: QuorumAuthorizationV1,
        seeds: &[u8],
        mut log: TestLog,
    ) -> Self {
        let mut links = Links::default();
        log.insert_link(&mut links, link(roster.clone(), seeds, None), None);
        let trust = trust(vec![(roster.scope_id.clone(), roster.roster_digest)]);
        let epoch = epoch(&roster, &mut log);
        let slot = completed(&proof, &mut log);
        Self {
            roster,
            proof,
            log,
            links,
            trust,
            epoch,
            slot,
            epoch_reads: Cell::new(0),
            slot_reads: Cell::new(0),
        }
    }

    fn history(&self) -> QuorumHistoryContext<'_> {
        QuorumHistoryContext {
            resolver: &self.links,
            log: &self.log,
            trust: &self.trust,
        }
    }

    fn context(&self) -> QuorumExecutionContext<'_> {
        QuorumExecutionContext {
            history: self.history(),
            epoch_anchor: self,
            slot_anchor: self,
            signing_time: 120,
        }
    }

    fn expected(&self) -> ExpectedQuorumAuthorization<'_> {
        let b = &self.proof.body;
        ExpectedQuorumAuthorization {
            domain: b.domain,
            ladder_action_class: &b.ladder_action_class,
            ladder_contract_digest: b.ladder_contract_digest,
            scope_id: &b.scope_id,
            resource_id: &b.resource_id,
            resource_version: b.resource_version,
            resource_fence: b.resource_fence,
            action_digest: b.action_digest,
        }
    }

    fn execute(&self) -> Result<VerifiedQuorumAuthorization, QuorumVerificationError> {
        verify_for_execution(&self.proof, &self.expected(), &self.context(), 120)
    }

    fn verify(&self) -> VerifiedQuorumRoster {
        ok(self.history().roster(&self.roster.roster_digest))
    }

    fn set_bound(&mut self, body: &QuorumAuthorizationBodyV1) {
        self.slot = QuorumAnchoredSlot {
            checkpoint: bound(body),
            authorization_blob: None,
            inclusion: None,
            bound: None,
        };
    }
}

pub(crate) fn verified_bilateral_test_authorization() -> VerifiedQuorumAuthorization {
    let fixture = Fixture::new();
    let verified = ok(fixture.execute());
    assert_eq!(
        verified.action_digest().to_hex(),
        "44baa74fe20cf279f10b42cf40de23d8fd58664756ad112cd0439a4011e142b6"
    );
    verified
}
