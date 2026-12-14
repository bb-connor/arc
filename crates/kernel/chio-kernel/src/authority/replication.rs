//! Signed verification-state replication rooted in an operator-pinned checkpoint.
//!
//! Service tokens and keys advertised by a peer cannot authorize this chain.
use super::lifecycle::{
    apply_lifecycle_change, AuthorityLifecycleChange, DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS,
};
use super::{AuthoritySnapshot, AuthorityStoreError};
use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::{
    ensure_schema_role, sha256_hex, sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys,
    KeyId, PublicKey, RoleKeyResolver, RoleSigner, Signature, Signer,
};
use chio_security_types::clock::{validate_future_skew, UnixMillis};
use serde::{Deserialize, Serialize};

pub const MAX_AUTHORITY_CHAIN: usize = 1024;
pub const MAX_AUTHORITY_KEYS: usize = 4096;
pub const MAX_AUTHORITY_WIRE_BYTES: usize = 4 * 1024 * 1024;
pub const AUTHORITY_ENVELOPE_LIFETIME_SECONDS: u64 = 300;
/// Future issue skew cannot exceed the authenticated cluster peer's minute
/// window. It is opt-in and never extends an envelope's signed expiry.
pub const MAX_AUTHORITY_ENVELOPE_FUTURE_SKEW_SECONDS: u64 = 60;

/// Receiver-owned policy for future-issued authority envelopes. The default
/// keeps strict zero skew; callers must explicitly configure any tolerance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorityEnvelopeClockPolicy {
    maximum_future_skew_ms: u64,
}

impl AuthorityEnvelopeClockPolicy {
    pub fn new(maximum_future_skew_seconds: u64) -> Result<Self, AuthorityStoreError> {
        if maximum_future_skew_seconds > MAX_AUTHORITY_ENVELOPE_FUTURE_SKEW_SECONDS {
            return Err(refused("authority envelope future skew exceeds 60 seconds"));
        }
        let maximum_future_skew_ms = maximum_future_skew_seconds
            .checked_mul(1_000)
            .ok_or_else(|| refused("authority envelope future skew overflow"))?;
        Ok(Self {
            maximum_future_skew_ms,
        })
    }

    fn validate_issue_time(self, issued_at: u64, now: u64) -> Result<(), AuthorityStoreError> {
        let outside = || refused("authority envelope outside freshness window");
        validate_future_skew(
            UnixMillis::from_secs(issued_at).map_err(|_| outside())?,
            UnixMillis::from_secs(now).map_err(|_| outside())?,
            self.maximum_future_skew_ms,
        )
        .map_err(|_| outside())
    }
}
const ANCHOR_SCHEMA: &str = "chio.authority-replication-anchor.v1";
const TRANSITION_SCHEMA: &str = "chio.authority-lifecycle.v1";
const RECOVERY_SCHEMA: &str = "chio.authority-recovery.v1";
const ENVELOPE_SCHEMA: &str = "chio.authority-snapshot.v1";
const TRANSITION_DOMAIN: &[u8] = b"chio.authority-transition-commitment.v2\0";
const ENVELOPE_DOMAIN: &[u8] = b"chio.authority-envelope-digest.v2\0";
const RECOVERY_PENDING: &str = "authority recovery requires the CR-7 body and trust freeze";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityReplicationAnchor {
    pub schema: String,
    pub stream_id: String,
    pub snapshot: AuthoritySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_id: Option<KeyId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityTransitionBody {
    pub schema: String,
    pub stream_id: String,
    pub anchor_digest: String,
    pub previous_commitment: String,
    pub generation: u64,
    pub key_id: KeyId,
    pub signer: KeyId,
    pub rotated_at: u64,
    pub issuer_set_digest: String,
    pub change: AuthorityLifecycleChange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedAuthorityTransition {
    pub body: AuthorityTransitionBody,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthoritySnapshotProof {
    pub schema: String,
    pub signer: KeyId,
    pub stream_id: String,
    pub anchor_digest: String,
    pub chain_commitment: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub transitions: Vec<SignedAuthorityTransition>,
    pub signature: Signature,
}

/// Unsigned wire input can decode, but can never pass `verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedAuthoritySnapshot {
    #[serde(flatten)]
    pub snapshot: AuthoritySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<AuthoritySnapshotProof>,
}

// Decode a closed, flat object. Flattening on input can silently discard
// legacy key fields alongside the required key ID.
impl<'de> Deserialize<'de> for SignedAuthoritySnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            key_id: KeyId,
            generation: u64,
            rotated_at: u64,
            trusted_keys: Vec<super::AuthorityTrustedKeySnapshot>,
            proof: Option<AuthoritySnapshotProof>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            snapshot: AuthoritySnapshot {
                key_id: wire.key_id,
                generation: wire.generation,
                rotated_at: wire.rotated_at,
                trusted_keys: wire.trusted_keys,
            },
            proof: wire.proof,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnvelopeBody<'a> {
    schema: &'a str,
    signer: KeyId,
    stream_id: &'a str,
    anchor_digest: &'a str,
    chain_commitment: &'a str,
    issued_at: u64,
    expires_at: u64,
    snapshot: &'a AuthoritySnapshot,
}

impl AuthorityReplicationAnchor {
    pub fn new(
        stream_id: String,
        snapshot: AuthoritySnapshot,
    ) -> Result<Self, AuthorityStoreError> {
        let anchor = Self {
            schema: ANCHOR_SCHEMA.into(),
            stream_id,
            snapshot,
            recovery_key_id: None,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    pub fn validate(&self) -> Result<(), AuthorityStoreError> {
        if self.schema != ANCHOR_SCHEMA
            || self.stream_id.is_empty()
            || self.stream_id.len() > 128
            || !self
                .stream_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
        {
            return Err(refused("invalid replication anchor domain"));
        }
        validate_state(&self.snapshot)?;
        for key in &self.snapshot.trusted_keys {
            require_distinct_recovery_root(self, key.key_id)?;
        }
        Ok(())
    }

    fn require_enrollment(&self, policy: &DisjointRoleKeys) -> Result<(), AuthorityStoreError> {
        validate_enrolled_state(&self.snapshot, policy)?;
        if let Some(id) = self.recovery_key_id {
            enrolled_key(policy, AuthorityRole::AuthorityRecovery, id)?;
        }
        Ok(())
    }

    pub fn commitment(&self) -> Result<String, AuthorityStoreError> {
        self.validate()?;
        digest(self)
    }
}

impl SignedAuthorityTransition {
    pub fn sign(
        anchor: &AuthorityReplicationAnchor,
        previous: &AuthoritySnapshot,
        previous_commitment: &str,
        next_key: &PublicKey,
        rotated_at: u64,
        signer: &RoleSigner,
        policy: &DisjointRoleKeys,
    ) -> Result<Self, AuthorityStoreError> {
        let verify_until = rotated_at
            .checked_add(DEFAULT_ISSUER_VERIFICATION_GRACE_SECONDS)
            .ok_or_else(|| refused("issuer deadline overflow"))?;
        Self::sign_change(
            anchor,
            previous,
            previous_commitment,
            AuthorityLifecycleChange::Rotate { verify_until },
            next_key,
            rotated_at,
            signer,
            policy,
        )
    }

    /// The caller authenticates the previous state and commitment against
    /// the retained chain in the same transaction before signing.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the predecessor, enrolled successor and independent policy explicit."
    )]
    pub fn sign_change(
        anchor: &AuthorityReplicationAnchor,
        previous: &AuthoritySnapshot,
        previous_commitment: &str,
        change: AuthorityLifecycleChange,
        next_key: &PublicKey,
        at: u64,
        signer: &RoleSigner,
        policy: &DisjointRoleKeys,
    ) -> Result<Self, AuthorityStoreError> {
        // No backend lookup or signing for Recover before both freezes.
        if matches!(change, AuthorityLifecycleChange::Recover) {
            return Err(refused(RECOVERY_PENDING));
        }
        let anchor_digest = anchor.commitment()?;
        anchor.require_enrollment(policy)?;
        validate_enrolled_state(previous, policy)?;
        let depth = previous
            .generation
            .checked_sub(anchor.snapshot.generation)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| refused("authority transition precedes the anchor"))?;
        if depth >= MAX_AUTHORITY_CHAIN
            || previous.rotated_at < anchor.snapshot.rotated_at
            || previous_commitment.len() != 64
            || !previous_commitment
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            || (depth == 0
                && (previous != &anchor.snapshot || previous_commitment != anchor_digest))
            || (depth != 0 && previous_commitment == anchor_digest)
        {
            return Err(refused("invalid authority transition predecessor"));
        }
        require_distinct_recovery_root(anchor, next_key.id())?;
        let successor = enrolled_key(policy, AuthorityRole::Capability, next_key.id())?;
        if successor.as_bytes() != next_key.as_bytes() {
            return Err(refused("authority successor differs from enrollment"));
        }
        let next = apply_lifecycle_change(previous, &change, successor.id(), at)?;
        let body = AuthorityTransitionBody {
            schema: TRANSITION_SCHEMA.into(),
            stream_id: anchor.stream_id.clone(),
            anchor_digest,
            previous_commitment: previous_commitment.into(),
            generation: next.generation,
            key_id: next.key_id,
            signer: previous.key_id,
            rotated_at: at,
            issuer_set_digest: digest(&next.trusted_keys)?,
            change,
        };
        let signature = sign_capability(signer, policy, previous.key_id, TRANSITION_SCHEMA, &body)?;
        Ok(Self { body, signature })
    }

    /// A stable chain link. Authenticate the signed transition separately.
    pub fn commitment(&self) -> Result<String, AuthorityStoreError> {
        body_digest(TRANSITION_DOMAIN, &self.body)
    }
}

/// Verify every retained rotation from the pinned checkpoint, returning the
/// authenticated final state and commitment. No network-supplied trust anchors.
pub fn verify_authority_chain(
    anchor: &AuthorityReplicationAnchor,
    chain: &[SignedAuthorityTransition],
    policy: &DisjointRoleKeys,
) -> Result<(AuthoritySnapshot, String), AuthorityStoreError> {
    let anchor_digest = anchor.commitment()?;
    if chain.len() > MAX_AUTHORITY_CHAIN {
        return Err(refused("authority chain limit exceeded"));
    }
    anchor.require_enrollment(policy)?;
    let mut state = anchor.snapshot.clone();
    let mut commitment = anchor_digest.clone();
    for transition in chain {
        let body = &transition.body;
        let (role, schema, signer) = match &body.change {
            AuthorityLifecycleChange::Recover => (
                AuthorityRole::AuthorityRecovery,
                RECOVERY_SCHEMA,
                anchor
                    .recovery_key_id
                    .ok_or_else(|| refused("no independent recovery root is pinned"))?,
            ),
            AuthorityLifecycleChange::Rotate { .. }
            | AuthorityLifecycleChange::Retire { .. }
            | AuthorityLifecycleChange::Revoke { .. } => {
                (AuthorityRole::Capability, TRANSITION_SCHEMA, state.key_id)
            }
        };
        if body.schema != schema
            || body.signer != signer
            || body.stream_id != anchor.stream_id
            || body.anchor_digest != anchor_digest
            || body.previous_commitment != commitment
            || state.generation.checked_add(1) != Some(body.generation)
        {
            return Err(refused(
                "authority transition predecessor or domain mismatch",
            ));
        }
        let pinned = enrolled_key(policy, role, signer)?;
        policy
            .verify_single_role(role, &pinned, schema, body, &transition.signature)
            .map_err(|_| refused("authority transition signature invalid"))?;
        // A well-formed offline proof still cannot change live state until
        // both the CR-7 body and its trust checks are frozen.
        if matches!(body.change, AuthorityLifecycleChange::Recover) {
            return Err(refused(RECOVERY_PENDING));
        }
        require_distinct_recovery_root(anchor, body.key_id)?;
        enrolled_key(policy, AuthorityRole::Capability, body.key_id)?;
        state = apply_lifecycle_change(&state, &body.change, body.key_id, body.rotated_at)?;
        if digest(&state.trusted_keys)? != body.issuer_set_digest {
            return Err(refused("authority issuer-set digest mismatch"));
        }
        commitment = transition.commitment()?;
    }
    Ok((state, commitment))
}

fn require_distinct_recovery_root(
    anchor: &AuthorityReplicationAnchor,
    issuer: KeyId,
) -> Result<(), AuthorityStoreError> {
    if anchor.recovery_key_id == Some(issuer) {
        return Err(refused("recovery root cannot be a capability issuer"));
    }
    Ok(())
}

impl SignedAuthoritySnapshot {
    pub fn sign(
        anchor: &AuthorityReplicationAnchor,
        chain: Vec<SignedAuthorityTransition>,
        now: u64,
        signer: &RoleSigner,
        policy: &DisjointRoleKeys,
    ) -> Result<Self, AuthorityStoreError> {
        let (snapshot, commitment) = verify_authority_chain(anchor, &chain, policy)?;
        if now < snapshot.rotated_at {
            return Err(refused(
                "snapshot signing requires current head custody and time",
            ));
        }
        let expires_at = now
            .checked_add(AUTHORITY_ENVELOPE_LIFETIME_SECONDS)
            .ok_or_else(|| refused("authority envelope time overflow"))?;
        let anchor_digest = anchor.commitment()?;
        let body = EnvelopeBody {
            schema: ENVELOPE_SCHEMA,
            signer: snapshot.key_id,
            stream_id: &anchor.stream_id,
            anchor_digest: &anchor_digest,
            chain_commitment: &commitment,
            issued_at: now,
            expires_at,
            snapshot: &snapshot,
        };
        let signer_id = snapshot.key_id;
        let signature = sign_capability(signer, policy, signer_id, ENVELOPE_SCHEMA, &body)?;
        Ok(Self {
            snapshot,
            proof: Some(AuthoritySnapshotProof {
                schema: ENVELOPE_SCHEMA.into(),
                signer: signer_id,
                stream_id: anchor.stream_id.clone(),
                anchor_digest,
                chain_commitment: commitment,
                issued_at: now,
                expires_at,
                transitions: chain,
                signature,
            }),
        })
    }

    /// Stable identity of the authenticated snapshot, history and time window.
    /// Verify every signature before using this identity to accept an envelope.
    pub fn envelope_digest(&self) -> Result<String, AuthorityStoreError> {
        let proof = self
            .proof
            .as_ref()
            .ok_or_else(|| refused("unsigned authority snapshot"))?;
        body_digest(
            ENVELOPE_DOMAIN,
            &(
                &proof.anchor_digest,
                &proof.chain_commitment,
                proof.issued_at,
                proof.expires_at,
                &self.snapshot,
            ),
        )
    }

    /// The expected state and commitment come from the receiver's transaction.
    /// Returning success authorizes only this exact snapshot, never extra keys.
    pub fn verify(
        &self,
        anchor: &AuthorityReplicationAnchor,
        current: &AuthoritySnapshot,
        current_commitment: &str,
        now: u64,
        policy: &DisjointRoleKeys,
    ) -> Result<&AuthoritySnapshotProof, AuthorityStoreError> {
        self.verify_with_clock_policy(
            anchor,
            current,
            current_commitment,
            now,
            AuthorityEnvelopeClockPolicy::default(),
            policy,
        )
    }

    /// Future issuance alone receives the receiver's configured tolerance.
    /// Expiry, lifetime, chain, domain and replay checks stay strict.
    pub fn verify_with_clock_policy(
        &self,
        anchor: &AuthorityReplicationAnchor,
        current: &AuthoritySnapshot,
        current_commitment: &str,
        now: u64,
        clock_policy: AuthorityEnvelopeClockPolicy,
        policy: &DisjointRoleKeys,
    ) -> Result<&AuthoritySnapshotProof, AuthorityStoreError> {
        let proof = self
            .proof
            .as_ref()
            .ok_or_else(|| refused("unsigned authority snapshot"))?;
        if proof.schema != ENVELOPE_SCHEMA
            || proof.stream_id != anchor.stream_id
            || proof.anchor_digest != anchor.commitment()?
        {
            return Err(refused("authority envelope domain mismatch"));
        }
        clock_policy.validate_issue_time(proof.issued_at, now)?;
        if proof.expires_at <= now
            || proof.expires_at <= proof.issued_at
            || proof.expires_at - proof.issued_at > AUTHORITY_ENVELOPE_LIFETIME_SECONDS
            || proof.issued_at < self.snapshot.rotated_at
        {
            return Err(refused("authority envelope outside freshness window"));
        }
        let (derived, commitment) = verify_authority_chain(anchor, &proof.transitions, policy)?;
        if derived != self.snapshot
            || commitment != proof.chain_commitment
            || proof.signer != derived.key_id
        {
            return Err(refused(
                "authority snapshot differs from authenticated chain",
            ));
        }
        let prefix_len = current
            .generation
            .checked_sub(anchor.snapshot.generation)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| refused("authority replay regression"))?;
        let prefix = proof
            .transitions
            .get(..prefix_len)
            .ok_or_else(|| refused("authority replay regression"))?;
        let (prefix_state, prefix_commitment) = verify_authority_chain(anchor, prefix, policy)?;
        if &prefix_state != current || prefix_commitment != current_commitment {
            return Err(refused("authority history conflict"));
        }
        let body = EnvelopeBody {
            schema: &proof.schema,
            signer: proof.signer,
            stream_id: &proof.stream_id,
            anchor_digest: &proof.anchor_digest,
            chain_commitment: &proof.chain_commitment,
            issued_at: proof.issued_at,
            expires_at: proof.expires_at,
            snapshot: &self.snapshot,
        };
        let pinned = enrolled_key(policy, AuthorityRole::Capability, derived.key_id)?;
        policy
            .verify_single_role(
                AuthorityRole::Capability,
                &pinned,
                ENVELOPE_SCHEMA,
                &body,
                &proof.signature,
            )
            .map_err(|_| refused("authority envelope signature invalid"))?;
        Ok(proof)
    }
}

#[cfg(test)]
mod clock_policy_tests;
#[cfg(test)]
mod role_tests;

/// Check the shape and lifecycle of a snapshot. Structural validation alone
/// does not authenticate its issuer IDs.
pub fn validate_state(state: &AuthoritySnapshot) -> Result<(), AuthorityStoreError> {
    if state.generation == 0
        || state.generation > i64::MAX.unsigned_abs()
        || state.rotated_at > i64::MAX.unsigned_abs()
        || state.trusted_keys.is_empty()
        || state.trusted_keys.len() > MAX_AUTHORITY_KEYS
    {
        return Err(refused("invalid authority state bounds"));
    }
    let mut last_generation = 0;
    let mut last_time = 0;
    let mut keys = std::collections::BTreeSet::new();
    for key in &state.trusted_keys {
        if key.generation <= last_generation
            || key.generation > state.generation
            || key.activated_at < last_time
            || key.activated_at > state.rotated_at
            || !keys.insert(key.key_id)
        {
            return Err(refused("invalid authority history"));
        }
        last_generation = key.generation;
        last_time = key.activated_at;
    }
    if !state.trusted_keys.last().is_some_and(|key| {
        key.key_id == state.key_id
            && key.generation <= state.generation
            && key.activated_at <= state.rotated_at
    }) {
        return Err(refused("authority head missing from history"));
    }
    super::lifecycle::validate_lifecycle(state)
}

/// Check every retained Capability identity against the local role policy.
/// Chain verification separately binds this state to the pinned anchor.
pub fn validate_enrolled_state(
    state: &AuthoritySnapshot,
    policy: &DisjointRoleKeys,
) -> Result<(), AuthorityStoreError> {
    validate_state(state)?;
    for key in &state.trusted_keys {
        enrolled_key(policy, AuthorityRole::Capability, key.key_id)?;
    }
    Ok(())
}

fn enrolled_key(
    policy: &DisjointRoleKeys,
    role: AuthorityRole,
    id: KeyId,
) -> Result<PublicKey, AuthorityStoreError> {
    policy
        .resolve(role, &id)
        .filter(|key| key.id() == id)
        .ok_or_else(|| refused("authority key is not enrolled for the required role"))
}

fn sign_capability(
    signer: &RoleSigner,
    policy: &DisjointRoleKeys,
    id: KeyId,
    schema: &str,
    body: &impl Serialize,
) -> Result<Signature, AuthorityStoreError> {
    if signer.role() != AuthorityRole::Capability {
        return Err(refused("authority signing requires the Capability role"));
    }
    ensure_schema_role(schema, AuthorityRole::Capability)?;
    let pinned = enrolled_key(policy, AuthorityRole::Capability, id)?;
    if signer.public_key()?.as_bytes() != pinned.as_bytes() {
        return Err(refused("authority signer differs from the current head"));
    }
    let (outcome, _) = sign_wrapped_for_identity(signer, &pinned, schema, body)?;
    if outcome.public_key.as_bytes() != pinned.as_bytes() {
        return Err(refused("authority signing identity changed"));
    }
    policy.verify_single_role(
        AuthorityRole::Capability,
        &pinned,
        schema,
        body,
        &outcome.signature,
    )?;
    Ok(outcome.signature)
}

fn body_digest(domain: &[u8], value: &impl Serialize) -> Result<String, AuthorityStoreError> {
    let canonical = CanonicalBytes::from_serializable(value)?;
    Ok(sha256_hex(&[domain, canonical.as_bytes()].concat()))
}

fn digest(value: &impl Serialize) -> Result<String, AuthorityStoreError> {
    Ok(sha256_hex(
        CanonicalBytes::from_serializable(value)?.as_bytes(),
    ))
}
fn refused(message: &str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(message.into())
}
