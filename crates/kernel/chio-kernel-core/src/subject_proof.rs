//! Portable proof of possession for a verified capability's subject.
//!
//! The host owns a policy and one nonce store for the lifetime of a replay
//! authority. It supplies a trusted platform clock on every call. A proof
//! binds the invocation, but does not itself authorize the requested tool.

use alloc::{collections::BTreeMap, string::String};
use base64ct::{Base64UrlUnpadded, Encoding};
pub use chio_core_types::signed_artifact::CHIO_DPOP_PROOF_SCHEMA;
use chio_core_types::{
    canonical::{JsonObject, UntrustedJsonText},
    crypto::{
        canonical_json_bytes, ensure_schema_role, sha256_hex, verify_wrapped, AuthorityRole, KeyId,
        PublicKey, Signature,
    },
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{dpop_freshness_valid, Clock, VerifiedCapability};

/// Maximum decoded proof length, in bytes.
pub const MAX_CALLER_PROOF_BYTES: usize = 16 * 1024;
/// Bound the base64url input before allocating a decode buffer.
pub const MAX_CALLER_PROOF_TEXT_BYTES: usize = MAX_CALLER_PROOF_BYTES * 4 / 3 + 4;
/// Maximum proof lifetime in seconds.
pub const MAX_PORTABLE_PROOF_TTL_SECS: u64 = 300;
/// Maximum permitted future issuance offset in seconds.
pub const MAX_PORTABLE_PROOF_SKEW_SECS: u64 = 30;
/// Default per-instance replay capacity.
pub const DEFAULT_PORTABLE_NONCE_CAPACITY: usize = 4_096;
/// Hard upper bound on retained nonces.
pub const MAX_PORTABLE_NONCE_CAPACITY: usize = 65_536;

// Serde's derived struct decoder accepts positional arrays. Require a map
// for each record, including when a consumer decodes that record by itself.
// Keep the public record and its private decoding projection in lockstep.
macro_rules! proof_record {
    ($(#[$attr:meta])* pub struct $name:ident { $(pub $field:ident: $ty:ty),+ $(,)? }) => {
        $(#[$attr])*
        pub struct $name {
            $(pub $field: $ty),+
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    $($field: $ty),+
                }
                let JsonObject(wire) = JsonObject::<Wire>::deserialize(decoder)?;
                Ok(Self { $($field: wire.$field),+ })
            }
        }
    };
}

proof_record! {
    /// All five members identify the host's configured replay domain.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct ProofReplayAuthority {
        pub destination_store_uuid: String,
        pub dpop_authority_id: String,
        pub expectation_id: String,
        pub proof_ttl_secs: u64,
        pub max_clock_skew_secs: u64,
    }
}

proof_record! {
    /// Signed invocation and subject identity for `chio.dpop_proof.v1`.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct DpopProofBody {
        pub schema: String,
        pub replay_authority: ProofReplayAuthority,
        pub capability_id: String,
        pub tool_server: String,
        pub tool_name: String,
        pub action_hash: String,
        pub nonce: String,
        pub issued_at: u64,
        pub agent_key_id: KeyId,
    }
}

proof_record! {
    /// Unverified proof envelope. Decode untrusted bytes through the signed JSON parser.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct DpopProof {
        pub body: DpopProofBody,
        pub signature: Signature,
    }
}

impl DpopProofBody {
    /// The portable proof profile permits 16 to 128 graphic ASCII bytes.
    #[must_use]
    pub fn has_valid_nonce(&self) -> bool {
        (16..=128).contains(&self.nonce.len())
            && self.nonce.bytes().all(|byte| byte.is_ascii_graphic())
    }

    /// The action commitment is exactly one lowercase SHA-256 digest.
    #[must_use]
    pub fn has_valid_action_hash(&self) -> bool {
        self.action_hash.len() == 64
            && self
                .action_hash
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }
}

/// Invocation as received independently by the adapter.
pub struct ProofRequest<'a> {
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub arguments: &'a serde_json::Value,
}

/// The first check that refused a portable proof or its configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubjectProofError {
    Malformed,
    Binding,
    SignerNotSubject,
    Stale,
    Signature,
    Replayed,
    StoreFull,
    Clock,
    Policy,
}

fn read_seconds(clock: &dyn Clock) -> Result<u64, SubjectProofError> {
    clock
        .unix_millis()
        .map(|time| time.as_secs())
        .map_err(|_| SubjectProofError::Clock)
}

/// Host-selected replay authority and exclusive lower bound on issuance.
#[derive(Debug)]
pub struct SubjectProofPolicy {
    authority: ProofReplayAuthority,
    started_at: u64,
}

impl SubjectProofPolicy {
    /// Refuse an invalid authority, unsupported signing role or unavailable clock.
    pub fn new(
        authority: ProofReplayAuthority,
        clock: &dyn Clock,
    ) -> Result<Self, SubjectProofError> {
        let ids = [
            &authority.destination_store_uuid,
            &authority.dpop_authority_id,
            &authority.expectation_id,
        ];
        if ids
            .iter()
            .any(|id| id.is_empty() || id.trim() != id.as_str() || id.chars().any(char::is_control))
            || authority.proof_ttl_secs > MAX_PORTABLE_PROOF_TTL_SECS
            || authority.max_clock_skew_secs > MAX_PORTABLE_PROOF_SKEW_SECS
        {
            return Err(SubjectProofError::Policy);
        }
        ensure_schema_role(CHIO_DPOP_PROOF_SCHEMA, AuthorityRole::Subject)
            .map_err(|_| SubjectProofError::Policy)?;
        Ok(Self {
            authority,
            started_at: read_seconds(clock)?,
        })
    }

    /// The replay domain the verifier requires on every proof.
    #[must_use]
    pub fn authority(&self) -> &ProofReplayAuthority {
        &self.authority
    }
}

/// Bounded replay state for one host instance. Never evicts a live entry.
pub struct PortableNonceStore {
    entries: BTreeMap<(KeyId, String), u64>,
    capacity: usize,
    last_accepted: u64,
    earliest_expiry: u64,
}

impl PortableNonceStore {
    /// Create an empty store with a fixed, nonzero capacity.
    pub fn new(capacity: usize) -> Result<Self, SubjectProofError> {
        if !(1..=MAX_PORTABLE_NONCE_CAPACITY).contains(&capacity) {
            return Err(SubjectProofError::Policy);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
            last_accepted: 0,
            earliest_expiry: u64::MAX,
        })
    }

    /// Count retained entries as of the last successful insertion.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether any nonces are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn consume(
        &mut self,
        subject: KeyId,
        nonce: String,
        now: u64,
        expiry: u64,
    ) -> Result<(), SubjectProofError> {
        let key = (subject, nonce);
        // Freshness is inclusive. A nonce is still live at its expiry second.
        if self.entries.get(&key).is_some_and(|end| *end >= now) {
            return Err(SubjectProofError::Replayed);
        }
        // Only scan when at least one slot can be reclaimed. Pruning then
        // guarantees a free slot, so no failed call changes replay state.
        if self.earliest_expiry < now {
            let mut earliest = u64::MAX;
            self.entries.retain(|_, end| {
                if *end < now {
                    return false;
                }
                earliest = earliest.min(*end);
                true
            });
            self.earliest_expiry = earliest;
        } else if self.entries.len() >= self.capacity {
            return Err(SubjectProofError::StoreFull);
        }
        self.entries.insert(key, expiry);
        self.earliest_expiry = self.earliest_expiry.min(expiry);
        self.last_accepted = now;
        Ok(())
    }
}

/// Possession verified for one capability and invocation.
///
/// ```compile_fail,E0451
/// use chio_kernel_core::subject_proof::ProvenSubject;
/// fn fabricate(subject: chio_core_types::crypto::KeyId) -> ProvenSubject {
///     ProvenSubject { subject, capability_id: String::from("test") }
/// }
/// ```
///
/// ```compile_fail,E0277
/// use chio_kernel_core::subject_proof::ProvenSubject;
/// let _ = serde_json::from_str::<ProvenSubject>("{}");
/// ```
#[derive(Debug)]
pub struct ProvenSubject {
    subject: KeyId,
    capability_id: String,
}

impl ProvenSubject {
    /// Identity checked against both the verified subject and the signing key.
    #[must_use]
    pub fn subject(&self) -> KeyId {
        self.subject
    }

    /// Capability to which the proof was bound.
    #[must_use]
    pub fn capability_id(&self) -> &str {
        &self.capability_id
    }
}

fn decode_proof(text: &str) -> Result<DpopProof, SubjectProofError> {
    use SubjectProofError::Malformed;
    if text.len() > MAX_CALLER_PROOF_TEXT_BYTES {
        return Err(Malformed);
    }
    let bytes = Base64UrlUnpadded::decode_vec(text).map_err(|_| Malformed)?;
    let proof: DpopProof = UntrustedJsonText::from_wire(&bytes, MAX_CALLER_PROOF_BYTES)
        .and_then(|input| input.decode_signed())
        .map_err(|_| Malformed)?;
    let body = &proof.body;
    if !body.has_valid_nonce() || !body.has_valid_action_hash() {
        return Err(Malformed);
    }
    Ok(proof)
}

fn proof_expiry(
    now: u64,
    issued_at: u64,
    policy: &SubjectProofPolicy,
) -> Result<u64, SubjectProofError> {
    let ttl = policy.authority.proof_ttl_secs;
    let expiry = issued_at.checked_add(ttl).ok_or(SubjectProofError::Stale)?;
    if issued_at <= policy.started_at
        || !dpop_freshness_valid(now, issued_at, ttl, policy.authority.max_clock_skew_secs)
    {
        return Err(SubjectProofError::Stale);
    }
    Ok(expiry)
}

/// Verify a subject's signed invocation and consume its nonce exactly once.
///
/// # Errors
///
/// Refuses malformed, unbound, stale, unauthenticated or replayed proofs.
/// Clock failure, rollback and a full store also fail closed. No refusal
/// consumes a nonce.
pub fn verify_subject_proof(
    caller_proof: &str,
    subject_key: &PublicKey,
    capability: &VerifiedCapability,
    request: &ProofRequest<'_>,
    policy: &SubjectProofPolicy,
    clock: &dyn Clock,
    nonces: &mut PortableNonceStore,
) -> Result<ProvenSubject, SubjectProofError> {
    verify_inner(
        caller_proof,
        subject_key,
        capability,
        request,
        policy,
        clock,
        (nonces, || {}),
    )
}

#[cfg(test)]
pub(super) fn verify_subject_proof_with(
    caller_proof: &str,
    subject_key: &PublicKey,
    capability: &VerifiedCapability,
    request: &ProofRequest<'_>,
    policy: &SubjectProofPolicy,
    clock: &dyn Clock,
    state: (&mut PortableNonceStore, impl FnOnce()),
) -> Result<ProvenSubject, SubjectProofError> {
    verify_inner(
        caller_proof,
        subject_key,
        capability,
        request,
        policy,
        clock,
        state,
    )
}

fn verify_inner(
    caller_proof: &str,
    subject_key: &PublicKey,
    capability: &VerifiedCapability,
    request: &ProofRequest<'_>,
    policy: &SubjectProofPolicy,
    clock: &dyn Clock,
    (nonces, before_verify): (&mut PortableNonceStore, impl FnOnce()),
) -> Result<ProvenSubject, SubjectProofError> {
    let proof = decode_proof(caller_proof)?;
    let body = proof.body;
    if body.schema != CHIO_DPOP_PROOF_SCHEMA
        || body.replay_authority != policy.authority
        || body.tool_server != request.server_id
        || body.tool_name != request.tool_name
        || body.capability_id != capability.id()
        || body.action_hash
            != sha256_hex(
                &canonical_json_bytes(request.arguments).map_err(|_| SubjectProofError::Binding)?,
            )
    {
        return Err(SubjectProofError::Binding);
    }
    let subject = capability.subject();
    if body.agent_key_id != subject || subject_key.id() != subject {
        return Err(SubjectProofError::SignerNotSubject);
    }
    let now = read_seconds(clock)?;
    // A backward clock must never revive a previously pruned proof.
    if now < policy.started_at || now < nonces.last_accepted {
        return Err(SubjectProofError::Clock);
    }
    let expiry = proof_expiry(now, body.issued_at, policy)?;
    before_verify();
    verify_wrapped(subject_key, CHIO_DPOP_PROOF_SCHEMA, &body, &proof.signature)
        .map_err(|_| SubjectProofError::Signature)?;
    nonces.consume(subject, body.nonce, now, expiry)?;
    Ok(ProvenSubject {
        subject,
        capability_id: body.capability_id,
    })
}

#[cfg(test)]
mod tests;
