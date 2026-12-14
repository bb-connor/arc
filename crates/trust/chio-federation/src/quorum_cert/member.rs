//! Every member checks its independently configured seat and the authenticated
//! binding before making a durable sign-once record.
use super::{
    quorum_registration, slot,
    verify::{check_binding, valid_member, verify_quorum_signatures},
    Digest32, MemberId, QuorumActionPreimageV1, QuorumAuthorizationBodyV1, QuorumAuthorizationV1,
    QuorumExecutionContext, QuorumMemberSignatureV1, QuorumRosterAcceptanceBodyV1, QuorumRosterV1,
    QuorumSignatures, QuorumVerificationError, VerifiedQuorumRoster,
    CHIO_QUORUM_AUTHORIZATION_SCHEMA,
};
use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, AuthorityRole, KeyId, RoleSigner, Signer,
};

pub const CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA: &str = "chio.quorum.roster-acceptance.v1";

#[derive(Debug, thiserror::Error)]
#[error("member already signed another authorization for this slot or the durable write failed")]
pub struct AlreadySignedOther;

pub trait SignOnceLedger {
    /// Atomically persist (slot, member) -> authorization before success.
    /// Only the exact same authorization is an idempotent retry. A storage
    /// error must refuse. Neither session nor epoch may reset the key.
    fn record(
        &self,
        slot_id: Digest32,
        member_id: &MemberId,
        authorization_id: Digest32,
    ) -> Result<(), AlreadySignedOther>;
}

/// The operator supplies a pin of the entire proposed roster, including
/// scope, seats, thresholds, validity, domains, predecessor and retired keys.
pub struct RosterExpectation {
    pub roster_digest: Digest32,
    pub own_seat: MemberId,
}

#[derive(Debug, thiserror::Error)]
pub enum QuorumSignerError {
    #[error(transparent)]
    Verification(#[from] QuorumVerificationError),
    #[error(transparent)]
    Ledger(#[from] AlreadySignedOther),
    #[error("the proposed roster or the member seat does not match local policy")]
    Seat,
    #[error("the member signer refused the pinned key or schema")]
    Signer,
}

wire_record! { QuorumSignRequestV1 { body:QuorumAuthorizationBodyV1, action_preimage:QuorumActionPreimageV1 } => validate }

impl QuorumSignRequestV1 {
    pub fn validate(&self) -> Result<(), QuorumVerificationError> {
        self.body.validate_action_preimage(&self.action_preimage)?;
        Ok(())
    }
}

fn member_key(
    member: &RoleSigner,
    schema: &str,
    id: KeyId,
) -> Result<chio_core_types::crypto::PublicKey, QuorumSignerError> {
    if member.role() != AuthorityRole::QuorumMember {
        return Err(QuorumSignerError::Signer);
    }
    ensure_schema_role(schema, AuthorityRole::QuorumMember)
        .map_err(|_| QuorumSignerError::Signer)?;
    let key = member.public_key().map_err(|_| QuorumSignerError::Signer)?;
    if key.id() != id {
        return Err(QuorumSignerError::Seat);
    }
    Ok(key)
}

pub fn accept_roster(
    roster: &QuorumRosterV1,
    expected: &RosterExpectation,
    member: &RoleSigner,
) -> Result<QuorumMemberSignatureV1, QuorumSignerError> {
    roster.validate()?;
    if expected.roster_digest != roster.roster_digest {
        return Err(QuorumSignerError::Seat);
    }
    let seat = roster
        .members
        .get(&expected.own_seat)
        .ok_or(QuorumSignerError::Seat)?;
    let key = member_key(member, CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA, seat.key)?;
    let acceptance = QuorumRosterAcceptanceBodyV1 {
        roster_digest: roster.roster_digest,
        member_id: seat.member_id.clone(),
    };
    let (outcome, _) = sign_wrapped_for_identity(
        member,
        &key,
        CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA,
        &acceptance,
    )
    .map_err(|_| QuorumSignerError::Signer)?;
    Ok(QuorumMemberSignatureV1 {
        member_id: seat.member_id.clone(),
        signature: outcome.signature,
    })
}

pub fn authorize_and_sign(
    request: &QuorumSignRequestV1,
    ctx: &QuorumExecutionContext<'_>,
    own_seat: &MemberId,
    member: &RoleSigner,
    sign_once: &dyn SignOnceLedger,
) -> Result<QuorumMemberSignatureV1, QuorumSignerError> {
    request.validate()?;
    let body = &request.body;
    let active = ctx.current_epoch(body, ctx.signing_time)?;
    let seat = active
        .roster
        .roster()
        .members
        .get(own_seat)
        .ok_or(QuorumSignerError::Seat)?;
    let key = member_key(member, CHIO_QUORUM_AUTHORIZATION_SCHEMA, seat.key)?;
    if active.roster.keys().get(&seat.key) != Some(&key) {
        return Err(QuorumSignerError::Seat);
    }
    let bound = slot::current_bound(body, ctx, ctx.signing_time)?;
    sign_once.record(
        bound.checkpoint().body.slot_id,
        own_seat,
        body.authorization_id,
    )?;
    let (outcome, _) =
        sign_wrapped_for_identity(member, &key, CHIO_QUORUM_AUTHORIZATION_SCHEMA, body)
            .map_err(|_| QuorumSignerError::Signer)?;
    Ok(QuorumMemberSignatureV1 {
        member_id: own_seat.clone(),
        signature: outcome.signature,
    })
}

pub fn assemble_certificate(
    body: QuorumAuthorizationBodyV1,
    mut received: Vec<QuorumMemberSignatureV1>,
    roster: &VerifiedQuorumRoster,
) -> Result<QuorumAuthorizationV1, QuorumVerificationError> {
    check_binding(&body, roster)?;
    let size = quorum_registration(body.domain).size;
    received.sort_unstable_by(|a, b| a.member_id.cmp(&b.member_id));
    if received.len() > usize::from(size.members())
        || !received.is_sorted_by(|a, b| a.member_id < b.member_id)
    {
        return Err(QuorumVerificationError::Certificate);
    }
    // Validate the entire pool before choosing any subset. No signature
    // from a different slot can count toward this body's threshold.
    received.retain(|signature| valid_member(&body, roster, signature));
    if received.len() < usize::from(size.threshold()) {
        return Err(QuorumVerificationError::MemberSignature);
    }
    received.truncate(usize::from(size.threshold()));
    let proof = QuorumAuthorizationV1 {
        schema: CHIO_QUORUM_AUTHORIZATION_SCHEMA.to_owned(),
        body,
        signatures: QuorumSignatures::try_from(received)?,
    };
    verify_quorum_signatures(&proof, roster)?;
    Ok(proof)
}
