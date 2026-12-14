use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chio_core_types::{
    canonical_json_bytes, leaf_hash, sha256, AuthorityRole, CanonicalBytes, Hash, KeyId, PublicKey,
    RoleSigner, Signature, Signer,
};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::signing::{
    sign_own_custody_value, sign_role_canonical, verify_own_custody_value, verify_role_canonical,
};
use crate::{KeyringError, Result};

/// Recovery-quorum authorizations over the unsigned event body. Signed by
/// [`AuthorityRole::KeyLogRecovery`] only.
pub const KEY_LOG_EVENT_SCHEMA: &str = "chio.key-log.event.v1";
/// A key's statement about its own custody that it authorizes one event
/// in one slot. Any wrapper role may sign it, for its own key only.
pub const KEY_AUTHORIZATION_SCHEMA: &str = "chio.key-log.key-authorization.v1";
/// Domain of [`SignedKeyLogEvent::event_hash`]: the identity of an event,
/// over its unsigned body only, so re-signing never changes it.
const EVENT_BODY_DIGEST_DOMAIN: &[u8] = b"chio.key-log.event-body-digest.v1\0";
const MAX_IDENTIFIER_LENGTH: usize = 128;
const MAX_REASON_LENGTH: usize = 512;
pub const MAX_RECOVERY_AUTHORIZATIONS: usize = 64;

macro_rules! identifier_type {
    ($name:ident, $kind:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self> {
                let value = value.into();
                validate_identifier(&value, $kind)?;
                Ok(Self(value))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct IdentifierVisitor;

                impl Visitor<'_> for IdentifierVisitor {
                    type Value = $name;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str(concat!("a valid ", $kind))
                    }

                    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        $name::new(value.to_string()).map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(IdentifierVisitor)
            }
        }
    };
}

identifier_type!(LogId, "log identifier");
identifier_type!(EventId, "event identifier");
identifier_type!(AuthorityId, "authority identifier");
identifier_type!(WitnessRosterId, "witness roster identifier");
identifier_type!(WitnessId, "witness identifier");
identifier_type!(RecoveryPolicyId, "recovery policy identifier");
identifier_type!(RecoveryAuthorizerId, "recovery authorizer identifier");
identifier_type!(AnchorId, "time anchor identifier");

fn validate_identifier(value: &str, kind: &'static str) -> Result<()> {
    if value.is_empty() {
        return Err(KeyringError::InvalidIdentifier {
            kind,
            reason: "value is empty",
        });
    }
    if value.len() > MAX_IDENTIFIER_LENGTH {
        return Err(KeyringError::InvalidIdentifier {
            kind,
            reason: "value exceeds 128 bytes",
        });
    }
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
    }) {
        return Err(KeyringError::InvalidIdentifier {
            kind,
            reason: "value contains an unsupported character",
        });
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct EventReason(String);

impl EventReason {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_REASON_LENGTH
            || value.chars().any(char::is_control)
        {
            return Err(KeyringError::InvalidIdentifier {
                kind: "event reason",
                reason: "value must contain 1 to 512 printable bytes",
            });
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for EventReason {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ReasonVisitor;

        impl Visitor<'_> for ReasonVisitor {
            type Value = EventReason;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a printable event reason of at most 512 bytes")
            }

            fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                EventReason::new(value.to_string()).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ReasonVisitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyLogOperation {
    /// The first event. It names the log's authority role, so the derived
    /// log id binds the role (f1-key-log).
    Genesis {
        role: AuthorityRole,
    },
    Rotate {
        previous_key_id: KeyId,
        witness_roster_id: WitnessRosterId,
        witness_roster_binding: Hash,
    },
    AbortRotation {
        previous_key_id: KeyId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_policy_id: Option<RecoveryPolicyId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_policy_binding: Option<Hash>,
    },
    Retire,
    Revoke,
    /// Stops the current key being honoured until a sealed `Recover`.
    /// Authorized by the recovery quorum alone.
    Suspend {
        recovery_policy_id: RecoveryPolicyId,
        recovery_policy_binding: Hash,
    },
    Recover {
        previous_key_id: KeyId,
        witness_roster_id: WitnessRosterId,
        witness_roster_binding: Hash,
        recovery_policy_id: RecoveryPolicyId,
        recovery_policy_binding: Hash,
    },
}

impl KeyLogOperation {
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "genesis",
            Self::Rotate { .. } => "rotate",
            Self::AbortRotation { .. } => "abort_rotation",
            Self::Retire => "retire",
            Self::Revoke => "revoke",
            Self::Suspend { .. } => "suspend",
            Self::Recover { .. } => "recover",
        }
    }
}

/// An unsigned key-log event body.
///
/// On the wire a `Genesis` body omits `log_id` and `previous_event_hash`
/// (f1-key-log K7): its `log_id` is derived from the rest of the body, and
/// decoding fills it in. Every other body carries both. Here `log_id` is
/// always the log's id, and serialization omits it for `Genesis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLogEventBody {
    pub schema: String,
    pub log_id: LogId,
    pub sequence: u64,
    pub event_id: EventId,
    pub previous_event_hash: Option<Hash>,
    pub authority_id: AuthorityId,
    pub key_id: KeyId,
    pub public_key: PublicKey,
    pub operation: KeyLogOperation,
    pub effective_at: u64,
    pub verify_until: Option<u64>,
    pub reason: Option<EventReason>,
    pub issued_at: u64,
}

#[derive(Serialize)]
struct KeyLogEventBodyRef<'a> {
    schema: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_id: Option<&'a LogId>,
    sequence: u64,
    event_id: &'a EventId,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_event_hash: Option<&'a Hash>,
    authority_id: &'a AuthorityId,
    key_id: &'a KeyId,
    public_key: &'a PublicKey,
    operation: &'a KeyLogOperation,
    effective_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_until: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a EventReason>,
    issued_at: u64,
}

impl Serialize for KeyLogEventBody {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let genesis = matches!(self.operation, KeyLogOperation::Genesis { .. });
        KeyLogEventBodyRef {
            schema: &self.schema,
            log_id: (!genesis).then_some(&self.log_id),
            sequence: self.sequence,
            event_id: &self.event_id,
            previous_event_hash: self.previous_event_hash.as_ref(),
            authority_id: &self.authority_id,
            key_id: &self.key_id,
            public_key: &self.public_key,
            operation: &self.operation,
            effective_at: self.effective_at,
            verify_until: self.verify_until,
            reason: self.reason.as_ref(),
            issued_at: self.issued_at,
        }
        .serialize(serializer)
    }
}

/// An optional member is absent or a value, never `null`.
fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyLogEventBodyWire {
    schema: String,
    #[serde(default, deserialize_with = "present")]
    log_id: Option<LogId>,
    sequence: u64,
    event_id: EventId,
    #[serde(default, deserialize_with = "present")]
    previous_event_hash: Option<Hash>,
    authority_id: AuthorityId,
    key_id: KeyId,
    public_key: PublicKey,
    operation: KeyLogOperation,
    effective_at: u64,
    #[serde(default, deserialize_with = "present")]
    verify_until: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    reason: Option<EventReason>,
    issued_at: u64,
}

impl<'de> Deserialize<'de> for KeyLogEventBody {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let wire = KeyLogEventBodyWire::deserialize(deserializer)?;
        let genesis = matches!(wire.operation, KeyLogOperation::Genesis { .. });
        let log_id = match (genesis, wire.log_id, &wire.previous_event_hash) {
            (true, None, None) => None,
            (false, Some(log_id), Some(_)) => Some(log_id),
            (true, _, _) => {
                return Err(D::Error::custom(
                    "a Genesis body carries no log_id or previous_event_hash",
                ))
            }
            (false, _, _) => {
                return Err(D::Error::custom(
                    "a successor body carries log_id and previous_event_hash",
                ))
            }
        };
        let mut body = Self {
            schema: wire.schema,
            log_id: match log_id {
                Some(log_id) => log_id,
                None => LogId::new(GENESIS_LOG_ID_PLACEHOLDER).map_err(D::Error::custom)?,
            },
            sequence: wire.sequence,
            event_id: wire.event_id,
            previous_event_hash: wire.previous_event_hash,
            authority_id: wire.authority_id,
            key_id: wire.key_id,
            public_key: wire.public_key,
            operation: wire.operation,
            effective_at: wire.effective_at,
            verify_until: wire.verify_until,
            reason: wire.reason,
            issued_at: wire.issued_at,
        };
        if genesis {
            body.log_id = genesis_derived_log_id(&body).map_err(D::Error::custom)?;
        }
        Ok(body)
    }
}

/// Domain of the derived key-log id (f1-key-log, K7).
const LOG_ID_DOMAIN: &[u8] = b"chio.key-log.log-id.v1\0";
/// Stands in for a decoded Genesis body's id until it is derived. It is
/// never serialized: a Genesis body omits `log_id`.
const GENESIS_LOG_ID_PLACEHOLDER: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// The f1-key-log derived id of a Genesis body: `0x` and lowercase hex
/// SHA-256(`chio.key-log.log-id.v1\0` || canonical body), where the
/// canonical Genesis body omits `log_id` and `previous_event_hash`.
pub fn genesis_derived_log_id(body: &KeyLogEventBody) -> Result<LogId> {
    if !matches!(body.operation, KeyLogOperation::Genesis { .. })
        || body.sequence != 0
        || body.previous_event_hash.is_some()
    {
        return Err(KeyringError::StateInvariant(
            "only a first Genesis body derives a log id",
        ));
    }
    LogId::new(domain_hash(LOG_ID_DOMAIN, body.signing_body()?.as_bytes())?.to_string())
}

impl KeyLogEventBody {
    /// Canonical unsigned body: the recovery quorum signs it under
    /// `chio.key-log.event.v1`, and the event's identity, leaf and key
    /// authorizations all bind it.
    pub fn signing_body(&self) -> Result<CanonicalBytes> {
        Ok(CanonicalBytes::from_serializable(self)?)
    }

    /// SHA-256(`chio.key-log.event-body-digest.v1\0` || canonical unsigned
    /// body). The body carries the log id, the sequence and the previous
    /// event hash, so this names one position in one log. No signature
    /// byte is an input.
    pub fn body_digest(&self) -> Result<Hash> {
        domain_hash(EVENT_BODY_DIGEST_DOMAIN, self.signing_body()?.as_bytes())
    }
}

/// The slot a key authorization fills. The verifier rebuilds the statement
/// from the event and the slot it reads it from, so an authorization made
/// for one slot never verifies in another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAuthorizationSlot {
    /// The pinned bootstrap key authorizes `Genesis`.
    Bootstrap,
    /// The replaced key authorizes `Rotate`, or the active key co-signs
    /// `AbortRotation`.
    OldKey,
    /// The new key proves possession in `Rotate` and `Recover`, or the
    /// pending key co-signs `AbortRotation`.
    NewKey,
    /// The active key authorizes `Retire` or `Revoke` of another key.
    ActiveKey,
}

/// Body of `chio.key-log.key-authorization.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyAuthorizationStatement {
    pub schema: String,
    pub log_id: LogId,
    pub event_body_hash: Hash,
    pub authorizer_key_id: KeyId,
    pub slot: KeyAuthorizationSlot,
}

impl KeyAuthorizationStatement {
    fn for_event(
        body: &KeyLogEventBody,
        authorizer_key_id: KeyId,
        slot: KeyAuthorizationSlot,
    ) -> Result<Self> {
        Ok(Self {
            schema: KEY_AUTHORIZATION_SCHEMA.to_string(),
            log_id: body.log_id.clone(),
            event_body_hash: body.body_digest()?,
            authorizer_key_id,
            slot,
        })
    }
}

macro_rules! key_authorization {
    ($name:ident, $slot:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            pub key_id: KeyId,
            pub signature: Signature,
        }

        impl $name {
            /// The slot this authorization fills.
            pub const SLOT: KeyAuthorizationSlot = $slot;

            /// `signer` states that its own key authorizes `body` in this
            /// slot, under `chio.key-log.key-authorization.v1`.
            pub fn sign(body: &KeyLogEventBody, signer: &dyn Signer) -> Result<Self> {
                let key_id = signer.public_key()?.id();
                let statement = KeyAuthorizationStatement::for_event(body, key_id, Self::SLOT)?;
                let outcome = sign_own_custody_value(signer, KEY_AUTHORIZATION_SCHEMA, &statement)?;
                if outcome.public_key.id() != key_id {
                    return Err(KeyringError::InvalidSignature);
                }
                Ok(Self {
                    key_id,
                    signature: outcome.signature,
                })
            }

            fn verify(&self, body: &KeyLogEventBody, slot_key: &PublicKey) -> Result<()> {
                let statement =
                    KeyAuthorizationStatement::for_event(body, self.key_id, Self::SLOT)?;
                verify_own_custody_value(
                    slot_key,
                    &statement.authorizer_key_id,
                    KEY_AUTHORIZATION_SCHEMA,
                    &statement,
                    &self.signature,
                )
            }
        }
    };
}

key_authorization!(BootstrapAuthorization, KeyAuthorizationSlot::Bootstrap);
key_authorization!(OldKeyAuthorization, KeyAuthorizationSlot::OldKey);
key_authorization!(NewKeyProofOfPossession, KeyAuthorizationSlot::NewKey);
key_authorization!(ActiveKeyAuthorization, KeyAuthorizationSlot::ActiveKey);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAuthorization {
    pub authorizer_id: RecoveryAuthorizerId,
    pub signature: Signature,
}

impl RecoveryAuthorization {
    /// A recovery-quorum member signs the unsigned body under
    /// `chio.key-log.event.v1`. `signer` must be bound to
    /// [`AuthorityRole::KeyLogRecovery`].
    pub fn sign(
        body: &KeyLogEventBody,
        authorizer_id: RecoveryAuthorizerId,
        signer: &RoleSigner,
    ) -> Result<Self> {
        let outcome = sign_role_canonical(
            signer,
            AuthorityRole::KeyLogRecovery,
            KEY_LOG_EVENT_SCHEMA,
            &body.signing_body()?,
        )?;
        Ok(Self {
            authorizer_id,
            signature: outcome.signature,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogAuthorizations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key: Option<OldKeyAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key: Option<NewKeyProofOfPossession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_key: Option<ActiveKeyAuthorization>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery: Vec<RecoveryAuthorization>,
}

impl KeyLogAuthorizations {
    #[must_use]
    pub fn bootstrap(authorization: BootstrapAuthorization) -> Self {
        Self {
            bootstrap: Some(authorization),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn rotation(old_key: OldKeyAuthorization, new_key: NewKeyProofOfPossession) -> Self {
        Self {
            old_key: Some(old_key),
            new_key: Some(new_key),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn active_key(authorization: ActiveKeyAuthorization) -> Self {
        Self {
            active_key: Some(authorization),
            ..Self::default()
        }
    }

    /// The recovery quorum alone; `new_key` is the new key's proof of
    /// possession, which `Recover` requires and `Suspend` and
    /// `AbortRotation` refuse.
    #[must_use]
    pub fn recovery_with_new_key(
        authorizations: Vec<RecoveryAuthorization>,
        new_key: NewKeyProofOfPossession,
    ) -> Self {
        Self {
            new_key: Some(new_key),
            ..Self::recovery(authorizations)
        }
    }

    #[must_use]
    pub fn recovery(mut authorizations: Vec<RecoveryAuthorization>) -> Self {
        authorizations.sort_by(|left, right| left.authorizer_id.cmp(&right.authorizer_id));
        Self {
            recovery: authorizations,
            ..Self::default()
        }
    }

    fn is_bootstrap_only(&self) -> bool {
        self.bootstrap.is_some()
            && self.old_key.is_none()
            && self.new_key.is_none()
            && self.active_key.is_none()
            && self.recovery.is_empty()
    }

    fn is_rotation_only(&self) -> bool {
        self.bootstrap.is_none()
            && self.old_key.is_some()
            && self.new_key.is_some()
            && self.active_key.is_none()
            && self.recovery.is_empty()
    }

    fn is_active_key_only(&self) -> bool {
        self.bootstrap.is_none()
            && self.old_key.is_none()
            && self.new_key.is_none()
            && self.active_key.is_some()
            && self.recovery.is_empty()
    }

    fn is_recovery_authorized(&self, requires_new_key_proof: bool) -> bool {
        self.bootstrap.is_none()
            && self.old_key.is_none()
            && self.active_key.is_none()
            && self.new_key.is_some() == requires_new_key_proof
            && !self.recovery.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyLogAuthorizationsWire {
    #[serde(default)]
    bootstrap: Option<BootstrapAuthorization>,
    #[serde(default)]
    old_key: Option<OldKeyAuthorization>,
    #[serde(default)]
    new_key: Option<NewKeyProofOfPossession>,
    #[serde(default)]
    active_key: Option<ActiveKeyAuthorization>,
    #[serde(default, deserialize_with = "deserialize_recovery_authorizations")]
    recovery: Vec<RecoveryAuthorization>,
}

impl<'de> Deserialize<'de> for KeyLogAuthorizations {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = KeyLogAuthorizationsWire::deserialize(deserializer)?;
        if wire
            .recovery
            .array_windows::<2>()
            .any(|pair| pair[0].authorizer_id >= pair[1].authorizer_id)
        {
            return Err(serde::de::Error::custom(
                "recovery authorizations must be unique and sorted by authorizer identifier",
            ));
        }
        Ok(Self {
            bootstrap: wire.bootstrap,
            old_key: wire.old_key,
            new_key: wire.new_key,
            active_key: wire.active_key,
            recovery: wire.recovery,
        })
    }
}

fn deserialize_recovery_authorizations<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<RecoveryAuthorization>, D::Error>
where
    D: Deserializer<'de>,
{
    struct RecoveryVisitor;

    impl<'de> Visitor<'de> for RecoveryVisitor {
        type Value = Vec<RecoveryAuthorization>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 64 sorted recovery authorizations")
        }

        fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if sequence
                .size_hint()
                .is_some_and(|size| size > MAX_RECOVERY_AUTHORIZATIONS)
            {
                return Err(serde::de::Error::custom(
                    "recovery authorization count exceeds 64",
                ));
            }
            let capacity = sequence
                .size_hint()
                .unwrap_or(0)
                .min(MAX_RECOVERY_AUTHORIZATIONS);
            let mut authorizations = Vec::with_capacity(capacity);
            while let Some(authorization) = sequence.next_element()? {
                if authorizations.len() == MAX_RECOVERY_AUTHORIZATIONS {
                    return Err(serde::de::Error::custom(
                        "recovery authorization count exceeds 64",
                    ));
                }
                authorizations.push(authorization);
            }
            Ok(authorizations)
        }
    }

    deserializer.deserialize_seq(RecoveryVisitor)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyLogEvent {
    pub body: KeyLogEventBody,
    pub authorizations: KeyLogAuthorizations,
}

impl SignedKeyLogEvent {
    pub fn from_canonical_envelope_bytes(bytes: &[u8]) -> Result<Self> {
        crate::from_bounded_json(bytes)
    }

    pub fn canonical_envelope_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json_bytes(self)?)
    }

    /// The event's identity: [`KeyLogEventBody::body_digest`]. The next
    /// event's `previous_event_hash` names it. Two signings of one body have
    /// one identity, because hedged ML-DSA signatures differ every time.
    pub fn event_hash(&self) -> Result<Hash> {
        self.body.body_digest()
    }

    /// The bytes the key-log Merkle tree hashes as this event's leaf:
    /// `chio.key-log.leaf.key-event.v1\0` || canonical unsigned body.
    pub fn merkle_leaf_input(&self) -> Result<Vec<u8>> {
        crate::KeyLogLeafKind::KeyEvent.leaf_input(self.body.signing_body()?.as_bytes())
    }

    /// SHA-256(`0x00` || leaf input).
    pub fn merkle_leaf_hash(&self) -> Result<Hash> {
        Ok(leaf_hash(&self.merkle_leaf_input()?))
    }

    pub fn validate_common(
        &self,
        expected_sequence: u64,
        expected_previous: Option<&Hash>,
        expected_log_id: &LogId,
        expected_authority_id: &AuthorityId,
        last_issued_at: Option<u64>,
    ) -> Result<()> {
        if self.body.schema != KEY_LOG_EVENT_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(self.body.schema.clone()));
        }
        if &self.body.log_id != expected_log_id || &self.body.authority_id != expected_authority_id
        {
            return Err(KeyringError::IdentityMismatch);
        }
        if self.body.sequence != expected_sequence {
            return Err(KeyringError::SequenceMismatch {
                expected: expected_sequence,
                actual: self.body.sequence,
            });
        }
        if self.body.previous_event_hash.as_ref() != expected_previous {
            return Err(KeyringError::PredecessorMismatch);
        }
        if self.body.effective_at < self.body.issued_at
            || self
                .body
                .verify_until
                .is_some_and(|until| until <= self.body.effective_at)
            || last_issued_at.is_some_and(|last| self.body.issued_at < last)
        {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        if self.body.public_key.id() != self.body.key_id {
            return Err(KeyringError::KeyIdMismatch);
        }
        Ok(())
    }

    /// Check the bootstrap signature and the event's own Genesis invariants.
    /// Replay separately checks the log and authority against trusted policy.
    pub fn verify_genesis(&self, bootstrap_key: &PublicKey) -> Result<()> {
        if !matches!(self.body.operation, KeyLogOperation::Genesis { .. })
            || !self.authorizations.is_bootstrap_only()
        {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        self.authorizations
            .bootstrap
            .as_ref()
            .ok_or(KeyringError::InvalidAuthorizationSet)?
            .verify(&self.body, bootstrap_key)?;
        self.validate_common(0, None, &self.body.log_id, &self.body.authority_id, None)?;
        if self.body.key_id == bootstrap_key.id() {
            return Err(KeyringError::DuplicateIdentifier);
        }
        Ok(())
    }

    /// Verify both authorizations and the replacement key's identity.
    /// Replay additionally checks reuse of keys from earlier rotations.
    pub fn verify_rotation(&self, old_key: &PublicKey) -> Result<()> {
        let KeyLogOperation::Rotate {
            previous_key_id, ..
        } = &self.body.operation
        else {
            return Err(KeyringError::InvalidAuthorizationSet);
        };
        if old_key.id() != *previous_key_id {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        self.verify_dual_key_authorization(old_key, &self.body.public_key)?;
        if self.body.public_key.id() != self.body.key_id {
            return Err(KeyringError::KeyIdMismatch);
        }
        if self.body.key_id == *previous_key_id {
            return Err(KeyringError::DuplicateIdentifier);
        }
        Ok(())
    }

    /// `Retire` and `Revoke`: the active key alone, in the `active_key` slot.
    pub(crate) fn verify_active_key_authorization(&self, active_key: &PublicKey) -> Result<()> {
        if !self.authorizations.is_active_key_only() {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        self.authorizations
            .active_key
            .as_ref()
            .ok_or(KeyringError::InvalidAuthorizationSet)?
            .verify(&self.body, active_key)
    }

    /// `Rotate` and the unsealed `AbortRotation`: the old (active) key in the
    /// `old_key` slot and the new (pending) key in the `new_key` slot.
    pub(crate) fn verify_dual_key_authorization(
        &self,
        old_key: &PublicKey,
        new_key: &PublicKey,
    ) -> Result<()> {
        if !self.authorizations.is_rotation_only() {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        self.authorizations
            .old_key
            .as_ref()
            .ok_or(KeyringError::InvalidAuthorizationSet)?
            .verify(&self.body, old_key)?;
        self.authorizations
            .new_key
            .as_ref()
            .ok_or(KeyringError::InvalidAuthorizationSet)?
            .verify(&self.body, new_key)
    }

    /// The recovery quorum over the unsigned body under
    /// `chio.key-log.event.v1` (role `KeyLogRecovery`). `Recover` also needs the
    /// new key's proof of possession; `Suspend` and `AbortRotation` refuse
    /// one.
    pub(crate) fn verify_recovery(
        &self,
        recovery_keys: &BTreeMap<RecoveryAuthorizerId, PublicKey>,
        threshold: usize,
    ) -> Result<()> {
        let requires_new_key_proof =
            matches!(&self.body.operation, KeyLogOperation::Recover { .. });
        if !self
            .authorizations
            .is_recovery_authorized(requires_new_key_proof)
            || threshold == 0
            || threshold > recovery_keys.len()
            || self.authorizations.recovery.len() > recovery_keys.len()
            || self.authorizations.recovery.len() > MAX_RECOVERY_AUTHORIZATIONS
            || self
                .authorizations
                .recovery
                .array_windows::<2>()
                .any(|pair| pair[0].authorizer_id >= pair[1].authorizer_id)
        {
            return Err(KeyringError::InvalidAuthorizationSet);
        }
        let body = self.body.signing_body()?;
        let mut verified = BTreeSet::new();
        for authorization in &self.authorizations.recovery {
            if !verified.insert(authorization.authorizer_id.clone()) {
                return Err(KeyringError::DuplicateIdentifier);
            }
            let key = recovery_keys
                .get(&authorization.authorizer_id)
                .ok_or(KeyringError::InvalidSignature)?;
            verify_role_canonical(
                AuthorityRole::KeyLogRecovery,
                key,
                KEY_LOG_EVENT_SCHEMA,
                &body,
                &authorization.signature,
            )?;
        }
        if verified.len() < threshold {
            return Err(KeyringError::InvalidSignature);
        }
        if requires_new_key_proof {
            self.authorizations
                .new_key
                .as_ref()
                .ok_or(KeyringError::InvalidAuthorizationSet)?
                .verify(&self.body, &self.body.public_key)?;
        }
        Ok(())
    }
}

pub(crate) fn domain_hash(domain: &[u8], bytes: &[u8]) -> Result<Hash> {
    let capacity = domain
        .len()
        .checked_add(bytes.len())
        .ok_or(KeyringError::NumericRange)?;
    let mut input = Vec::with_capacity(capacity);
    input.extend_from_slice(domain);
    input.extend_from_slice(bytes);
    Ok(sha256(&input))
}
