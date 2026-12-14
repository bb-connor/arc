//! Roster identities commit to membership, scope, predecessor and retirement.
//! The side table, consents and rotation evidence are verified independently
//! on every supplied link, even if its leaf already has a cached prefix.
use super::types::{validate_identifier, validate_positive_safe_integer, validate_safe_integer};
use super::{
    quorum_registration, verify::verify_quorum_signatures, wire, Digest32, LogPosition,
    QuorumActionPreimageV1, QuorumAuthorizationDomain, QuorumAuthorizationRef,
    QuorumAuthorizationV1, QuorumLogError, QuorumLogInclusion, QuorumLogLeafKind, QuorumMembers,
    QuorumRosterAcceptanceBodyV1, QuorumRosterRotateActionV1, QuorumSignatures, QuorumTrustStore,
    QuorumVerificationError as Error, SealedLogRoots, CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
};
use chio_core_types::crypto::{ensure_schema_role, verify_wrapped, AuthorityRole, KeyId, KeySet};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[cfg(test)]
std::thread_local! {
    pub(super) static CHECKS: std::cell::Cell<(usize,usize)> = const { std::cell::Cell::new((0,0)) };
}

pub const CHIO_QUORUM_ROSTER_SCHEMA: &str = "chio.quorum.roster.v1";
pub const CHIO_QUORUM_ROSTER_LINK_SCHEMA: &str = "chio.quorum.roster-link.v1";
pub const MAX_ROSTER_LIFETIME_SECS: u64 = 7_776_000;
pub const MAX_ROSTER_CHAIN_DEPTH: usize = 4_096;
const MAX_CROSS_SCOPE_DEPTH: usize = 2;

wire_record! { QuorumRosterV1 {
    schema: String,
    roster_digest: Digest32,
    authority_scope: String,
    scope_id: String,
    rotation_scope_id: String,
    allowed_domains: Vec<QuorumAuthorizationDomain>,
    key_epoch: u64,
    threshold: u16,
    members: QuorumMembers,
    #[serde(default, skip_serializing_if="Option::is_none", deserialize_with="super::wire::present")]
    predecessor_roster_digest: Option<Digest32>,
    retired_member_keys: Vec<KeyId>,
    valid_from: u64,
    valid_until: u64,
} => validate }

impl QuorumRosterV1 {
    pub fn recompute_roster_digest(&self) -> Result<Digest32, Error> {
        Ok(wire::identity(
            b"chio.quorum.roster.digest.v1\0",
            self,
            "rosterDigest",
        )?)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.schema != CHIO_QUORUM_ROSTER_SCHEMA {
            return Err(Error::Roster("roster tag"));
        }
        for (field, value) in [
            ("authorityScope", &self.authority_scope),
            ("scopeId", &self.scope_id),
            ("rotationScopeId", &self.rotation_scope_id),
        ] {
            validate_identifier(value, field)?;
        }
        validate_positive_safe_integer(self.key_epoch, "keyEpoch")?;
        validate_safe_integer(self.valid_from, "validFrom")?;
        validate_safe_integer(self.valid_until, "validUntil")?;
        if self.valid_until <= self.valid_from
            || self.valid_until - self.valid_from > MAX_ROSTER_LIFETIME_SECS
        {
            return Err(Error::Roster("lifetime"));
        }
        if self.allowed_domains.is_empty()
            || !self.allowed_domains.is_sorted_by(|a, b| a < b)
            || self.retired_member_keys.len() > 255
            || !self.retired_member_keys.is_sorted_by(|a, b| a < b)
            || (self.key_epoch == 1) != self.predecessor_roster_digest.is_none()
            || (self.key_epoch == 1 && !self.retired_member_keys.is_empty())
            || self
                .members
                .iter()
                .any(|seat| self.retired_member_keys.binary_search(&seat.key).is_ok())
        {
            return Err(Error::Roster("domains, predecessor or retirement"));
        }
        for domain in &self.allowed_domains {
            let row = quorum_registration(*domain);
            if row.size.threshold() != self.threshold
                || usize::from(row.size.members()) != self.members.len()
                || row.quorum_scope != self.authority_scope
            {
                return Err(Error::Roster("registered size or scope"));
            }
        }
        if self.roster_digest != self.recompute_roster_digest()? {
            return Err(Error::Roster("digest"));
        }
        Ok(())
    }

    pub fn is_current_at(&self, time: u64) -> bool {
        self.valid_from <= time && time < self.valid_until
    }

    pub fn leaf_hash(&self) -> Result<Digest32, Error> {
        self.validate()?;
        QuorumLogLeafKind::RosterLink.hash(self)
    }
}

wire_record! { QuorumRosterLinkV1 {
    schema: String,
    roster: QuorumRosterV1,
    keys: KeySet,
    acceptances: QuorumSignatures,
    #[serde(default, skip_serializing_if="Option::is_none", deserialize_with="super::wire::present")]
    rotation: Option<QuorumAuthorizationV1>,
} => validate }

impl QuorumRosterLinkV1 {
    pub fn decode_canonical(input: &[u8]) -> Result<Self, Error> {
        wire::decode(input)
    }

    /// Structural checks only. The link does not grant authority.
    pub fn validate(&self) -> Result<(), Error> {
        self.roster.validate()?;
        let members = &self.roster.members;
        if self.schema != CHIO_QUORUM_ROSTER_LINK_SCHEMA
            || self.keys.len() != members.len()
            || self.acceptances.len() != members.len()
            || (self.roster.key_epoch == 1) != self.rotation.is_none()
        {
            return Err(Error::Roster("link tag or cardinality"));
        }
        if let Some(certificate) = &self.rotation {
            certificate.validate()?;
            if certificate.body.domain != QuorumAuthorizationDomain::RosterRotate {
                return Err(Error::Roster("rotation domain"));
            }
        }
        for (member, acceptance) in members.iter().zip(&self.acceptances) {
            if member.member_id != acceptance.member_id
                || self
                    .keys
                    .get(&member.key)
                    .is_none_or(|public| public.id() != member.key)
            {
                return Err(Error::Roster("seat or key table"));
            }
        }
        Ok(())
    }

    fn check_consents(&self, trust: &QuorumTrustStore) -> Result<(), Error> {
        self.validate()?;
        ensure_schema_role(
            CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
            AuthorityRole::QuorumMember,
        )
        .map_err(|_| Error::MemberSignature)?;
        let mut accepted = true;
        for (member, consent) in self.roster.members.iter().zip(&self.acceptances) {
            trust.check_member(&member.key)?;
            let key = self.keys.get(&member.key).ok_or(Error::MemberSignature)?;
            let body = QuorumRosterAcceptanceBodyV1 {
                roster_digest: self.roster.roster_digest,
                member_id: member.member_id.clone(),
            };
            #[cfg(test)]
            CHECKS.with(|checks| {
                let (consents, rotations) = checks.get();
                checks.set((consents + 1, rotations));
            });
            accepted &= verify_wrapped(
                key,
                CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
                &body,
                &consent.signature,
            )
            .is_ok();
        }
        if !accepted {
            return Err(Error::MemberSignature);
        }
        Ok(())
    }
}

/// Side evidence is outside the frozen link. The action is authenticated by
/// the certificate's signed action digest, never by the source of this object.
#[derive(Debug, Clone)]
pub struct ResolvedQuorumRosterLink {
    pub link: QuorumRosterLinkV1,
    pub inclusion: QuorumLogInclusion,
    pub rotation_action: Option<QuorumRosterRotateActionV1>,
}

pub trait QuorumRosterLinkResolver {
    fn resolve_link(&self, digest: &Digest32) -> Result<ResolvedQuorumRosterLink, Error>;
}

#[derive(Debug)]
struct Prefix {
    roster: QuorumRosterV1,
    keys: KeySet,
    position: LogPosition,
    tree_size: usize,
    retired: BTreeSet<KeyId>,
    rotation: Option<QuorumAuthorizationRef>,
    cross_depth: usize,
}

/// Historical roster proof. Only a fresh epoch anchor may select it for use.
#[derive(Debug)]
pub struct VerifiedQuorumRoster(Arc<Prefix>);

impl VerifiedQuorumRoster {
    pub fn roster(&self) -> &QuorumRosterV1 {
        &self.0.roster
    }
    pub fn position(&self) -> LogPosition {
        self.0.position
    }
    pub fn proof_tree_size(&self) -> usize {
        self.0.tree_size
    }
    pub fn retired(&self) -> &BTreeSet<KeyId> {
        &self.0.retired
    }
    pub fn rotation(&self) -> Option<&QuorumAuthorizationRef> {
        self.0.rotation.as_ref()
    }
    pub(super) fn keys(&self) -> &KeySet {
        &self.0.keys
    }
}

/// Only prior verified prefixes may be reused. No cache entry represents
/// current epoch selection or permits a caller to skip its own supplied link.
#[derive(Default)]
pub struct VerifiedRosterCache {
    context: Option<(Digest32, Arc<()>)>,
    prefixes: BTreeMap<Digest32, Arc<Prefix>>,
}

impl VerifiedRosterCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn bind(&mut self, log: &dyn SealedLogRoots, trust: &QuorumTrustStore) -> Result<(), Error> {
        let snapshot = log.snapshot_id()?;
        if let Some((old, pins)) = &self.context {
            if *old != snapshot || !Arc::ptr_eq(pins, &trust.snapshot) {
                return Err(QuorumLogError::ContextMismatch.into());
            }
        } else {
            self.context = Some((snapshot, Arc::clone(&trust.snapshot)));
        }
        Ok(())
    }
}

pub fn verify_roster_chain(
    target: &Digest32,
    resolver: &dyn QuorumRosterLinkResolver,
    log: &dyn SealedLogRoots,
    trust: &QuorumTrustStore,
    cache: &mut VerifiedRosterCache,
) -> Result<VerifiedQuorumRoster, Error> {
    cache.bind(log, trust)?;
    let mut walk = Walk {
        resolver,
        log,
        trust,
        cache,
    };
    let result = walk.verify(*target, 0)?;
    walk.cache.bind(log, trust)?;
    Ok(result)
}

struct Walk<'a> {
    resolver: &'a dyn QuorumRosterLinkResolver,
    log: &'a dyn SealedLogRoots,
    trust: &'a QuorumTrustStore,
    cache: &'a mut VerifiedRosterCache,
}

impl Walk<'_> {
    // Walk the potentially long predecessor chain iteratively. Recursion is
    // reserved for a change of rotation scope, with its own small bound.
    fn verify(&mut self, target: Digest32, depth: usize) -> Result<VerifiedQuorumRoster, Error> {
        if depth > MAX_CROSS_SCOPE_DEPTH {
            return Err(Error::Roster("cross-scope depth"));
        }
        let mut pending = Vec::new();
        let mut seen = BTreeSet::new();
        let mut digest = target;
        let mut prior = loop {
            if pending.len() >= MAX_ROSTER_CHAIN_DEPTH || !seen.insert(digest) {
                return Err(Error::Roster("chain depth or cycle"));
            }
            let supplied = self.resolver.resolve_link(&digest)?;
            let roster = &supplied.link.roster;
            if roster.roster_digest != digest || roster.key_epoch > MAX_ROSTER_CHAIN_DEPTH as u64 {
                return Err(Error::Roster("unexpected digest or excessive epoch"));
            }
            supplied.link.check_consents(self.trust)?;
            let position = QuorumLogLeafKind::RosterLink.verify(
                self.log,
                roster.leaf_hash()?,
                &supplied.inclusion,
            )?;
            // A repeated leaf must not move the link to a different point
            // in rotation history, even on a cold cache.
            if self.log.first_roster_index(&roster.scope_id, digest)?
                != supplied.inclusion.proof.leaf_index
                || self
                    .cache
                    .prefixes
                    .get(&digest)
                    .is_some_and(|cached| cached.position != position)
            {
                return Err(Error::Roster("ambiguous link position"));
            }
            let predecessor = roster.predecessor_roster_digest;
            pending.push((supplied, position));
            let Some(previous) = predecessor else {
                break None;
            };
            if let Some(cached) = self.cache.prefixes.get(&previous) {
                if cached.cross_depth + depth > MAX_CROSS_SCOPE_DEPTH {
                    return Err(Error::Roster("cached cross-scope depth"));
                }
                break Some(VerifiedQuorumRoster(Arc::clone(cached)));
            }
            digest = previous;
        };
        while let Some((supplied, position)) = pending.pop() {
            let next = self.extend(prior, supplied, position, depth)?;
            prior = Some(next);
        }
        let verified = prior.ok_or(Error::Roster("absent chain"))?;
        self.cache.prefixes.insert(target, Arc::clone(&verified.0));
        Ok(verified)
    }

    fn extend(
        &mut self,
        previous: Option<VerifiedQuorumRoster>,
        supplied: ResolvedQuorumRosterLink,
        position: LogPosition,
        depth: usize,
    ) -> Result<VerifiedQuorumRoster, Error> {
        let QuorumRosterLinkV1 {
            roster,
            keys,
            rotation,
            ..
        } = supplied.link;
        let (retired, rotation, cross_depth) = match (previous, rotation, supplied.rotation_action)
        {
            (None, None, None) if roster.key_epoch == 1 => {
                self.trust
                    .check_genesis(&roster.scope_id, roster.roster_digest)?;
                (BTreeSet::new(), None, 0)
            }
            (Some(previous), Some(certificate), Some(action)) => {
                check_successor(&previous, &roster, position)?;
                let authority = self
                    .log
                    .roster_before(&previous.roster().rotation_scope_id, position)?;
                let across = previous.roster().rotation_scope_id != previous.roster().scope_id;
                let external;
                let signer = if across {
                    external = self.verify(authority, depth + 1)?;
                    &external
                } else {
                    if authority != previous.roster().roster_digest {
                        return Err(Error::Roster("superseded rotation signer"));
                    }
                    &previous
                };
                let reference =
                    check_rotation(&previous, &roster, position, &certificate, &action, signer)?;
                let cross_depth = previous
                    .0
                    .cross_depth
                    .max(signer.0.cross_depth + usize::from(across));
                // Move the cumulative set where possible. Intermediate links
                // need no cache entry and no quadratic copies of retired keys.
                let mut retired = match Arc::try_unwrap(previous.0) {
                    Ok(prefix) => prefix.retired,
                    Err(shared) => shared.retired.clone(),
                };
                retired.extend(&roster.retired_member_keys);
                (retired, Some(reference), cross_depth)
            }
            _ => return Err(Error::Roster("missing or extraneous rotation evidence")),
        };
        Ok(VerifiedQuorumRoster(Arc::new(Prefix {
            roster,
            keys,
            position,
            tree_size: supplied.inclusion.proof.tree_size,
            retired,
            rotation,
            cross_depth,
        })))
    }
}

fn check_successor(
    previous: &VerifiedQuorumRoster,
    next: &QuorumRosterV1,
    position: LogPosition,
) -> Result<(), Error> {
    let old = previous.roster();
    if previous.position() >= position
        || old.key_epoch.checked_add(1) != Some(next.key_epoch)
        || next.predecessor_roster_digest != Some(old.roster_digest)
        || old.scope_id != next.scope_id
        || old.authority_scope != next.authority_scope
        || old.rotation_scope_id != next.rotation_scope_id
        || old.allowed_domains != next.allowed_domains
    {
        return Err(Error::Roster("discontinuous successor"));
    }
    let old_keys: BTreeSet<_> = old.members.iter().map(|seat| seat.key).collect();
    let new_keys: BTreeSet<_> = next.members.iter().map(|seat| seat.key).collect();
    if !new_keys.is_disjoint(previous.retired())
        || old_keys
            .difference(&new_keys)
            .copied()
            .ne(next.retired_member_keys.iter().copied())
    {
        return Err(Error::Roster("retirement mismatch or retired key reused"));
    }
    Ok(())
}

fn check_rotation(
    previous: &VerifiedQuorumRoster,
    next: &QuorumRosterV1,
    position: LogPosition,
    certificate: &QuorumAuthorizationV1,
    action: &QuorumRosterRotateActionV1,
    signer: &VerifiedQuorumRoster,
) -> Result<QuorumAuthorizationRef, Error> {
    let old = previous.roster();
    let body = &certificate.body;
    body.validate_action_preimage(&QuorumActionPreimageV1::RosterRotate(action.clone()))?;
    if body.scope_id != old.rotation_scope_id
        || signer.position() >= position
        || !old.is_current_at(body.issued_at)
        || next.valid_from < body.issued_at
        || action.scope_id != old.scope_id
        || action.current_key_epoch != old.key_epoch
        || action.new_key_epoch != next.key_epoch
        || action.predecessor_roster_digest != old.roster_digest.to_hex()
        || action.new_roster_digest != next.roster_digest.to_hex()
    {
        return Err(Error::Roster("rotation binding or time"));
    }
    #[cfg(test)]
    CHECKS.with(|checks| {
        let (consents, rotations) = checks.get();
        checks.set((consents, rotations + 1));
    });
    verify_quorum_signatures(certificate, signer)?;
    certificate.reference()
}
