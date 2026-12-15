//! Preparing unsigned key-log events and the checks made before a key
//! authorizes one (card w8k, events: prepare, authorize, append).
//!
//! Preparation only builds a body and refuses one that replay would refuse
//! for its position or lifecycle. It signs nothing. Append replays the
//! signed event inside the write transaction, and that replay decides.

use chio_core_types::crypto::{OperatorEnrolmentAction, OperatorEnrolmentBody};
use chio_core_types::PublicKey;

use super::{KeyLogPolicy, KeyLogState};
use crate::{
    genesis_derived_log_id, EventId, EventReason, KeyAuthorizationSlot, KeyLogEventBody,
    KeyLogOperation, KeyStatus, KeyringError, RecoveryAuthorizerId, Result, KEY_LOG_EVENT_SCHEMA,
};

/// The log's own id for the event at `sequence`: the operation name and
/// the sequence, unique within one log.
fn derived_event_id(operation: &KeyLogOperation, sequence: u64) -> Result<EventId> {
    EventId::new(format!("{}.{sequence}", operation.name()))
}

impl KeyLogEventBody {
    /// The unsigned Genesis body at sequence 0 for `public_key`. It carries
    /// its derived log id; the policy must pin that id before the event is
    /// authorized or appended.
    pub fn prepare_genesis(
        policy: &KeyLogPolicy,
        public_key: PublicKey,
        verify_until: Option<u64>,
        issued_at: u64,
    ) -> Result<Self> {
        let operation = KeyLogOperation::Genesis { role: policy.role };
        let mut body = Self {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: policy.log_id.clone(),
            sequence: 0,
            event_id: derived_event_id(&operation, 0)?,
            previous_event_hash: None,
            authority_id: policy.authority_id.clone(),
            key_id: public_key.id(),
            public_key,
            operation,
            effective_at: issued_at,
            verify_until,
            reason: None,
            issued_at,
        };
        check_times(&body)?;
        policy.check_new_leaf_key(&body)?;
        body.log_id = genesis_derived_log_id(&body)?;
        Ok(body)
    }
}

fn check_times(body: &KeyLogEventBody) -> Result<()> {
    if body
        .verify_until
        .is_some_and(|until| until <= body.effective_at)
    {
        return Err(KeyringError::InvalidTimeOrdering);
    }
    Ok(())
}

impl KeyLogPolicy {
    /// The pinned bootstrap (enrolment) key, binding `key_log_bootstrap`.
    #[must_use]
    pub fn bootstrap_public_key(&self) -> &PublicKey {
        &self.bootstrap_key
    }

    #[must_use]
    pub fn recovery_public_key(&self, authorizer_id: &RecoveryAuthorizerId) -> Option<&PublicKey> {
        self.recovery_keys.get(authorizer_id)
    }

    #[must_use]
    pub fn recovery_threshold(&self) -> usize {
        self.recovery_threshold
    }

    /// The key that must sign `slot` of `body`. `state` is the replayed log
    /// before `body`, and is `None` only for Genesis. A slot the operation
    /// does not take is refused.
    pub fn slot_key(
        &self,
        state: Option<&KeyLogState>,
        body: &KeyLogEventBody,
        slot: KeyAuthorizationSlot,
    ) -> Result<PublicKey> {
        use KeyAuthorizationSlot::{ActiveKey, Bootstrap, NewKey, OldKey};
        let Some(state) = state else {
            return match (&body.operation, slot) {
                (KeyLogOperation::Genesis { .. }, Bootstrap) => Ok(self.bootstrap_key.clone()),
                _ => Err(KeyringError::InvalidAuthorizationSet),
            };
        };
        state.check_next(self, body)?;
        let active = || Ok::<_, KeyringError>(state.active_signing_key()?.public_key.clone());
        match (&body.operation, slot) {
            (KeyLogOperation::Rotate { .. }, OldKey) => active(),
            (KeyLogOperation::Rotate { .. } | KeyLogOperation::Recover { .. }, NewKey) => {
                Ok(body.public_key.clone())
            }
            (
                KeyLogOperation::AbortRotation {
                    recovery_policy_id: None,
                    ..
                },
                OldKey,
            ) => active(),
            (
                KeyLogOperation::AbortRotation {
                    recovery_policy_id: None,
                    ..
                },
                NewKey,
            ) => Ok(state
                .pending_rotation_key()
                .ok_or(KeyringError::StateInvariant("no pending rotation to abort"))?
                .public_key
                .clone()),
            (KeyLogOperation::Retire | KeyLogOperation::Revoke, ActiveKey) => active(),
            _ => Err(KeyringError::InvalidAuthorizationSet),
        }
    }

    /// K7 / w2a B2: the Genesis body names this log's role and derived id
    /// and a leaf key distinct from every policy key, and the pinned cold
    /// root has enrolled the bootstrap key for that id with no revocation.
    /// A policy pin alone confers no trust.
    pub fn verify_genesis_enrolment(&self, body: &KeyLogEventBody) -> Result<()> {
        if body.operation != (KeyLogOperation::Genesis { role: self.role }) {
            return Err(KeyringError::RoleRefused);
        }
        let derived = genesis_derived_log_id(body)?;
        if body.log_id != derived || self.log_id != derived {
            return Err(KeyringError::IdentityMismatch);
        }
        if body.schema != KEY_LOG_EVENT_SCHEMA || body.authority_id != self.authority_id {
            return Err(KeyringError::IdentityMismatch);
        }
        check_times(body)?;
        if body.effective_at < body.issued_at {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        self.check_new_leaf_key(body)?;
        self.verify_bootstrap_enrolment()
    }

    /// The cold root enrolled exactly this policy's bootstrap key for this
    /// log id, and no known revocation ends it. Every revocation must be
    /// a cold-root revocation of this same pair, whatever its order.
    fn verify_bootstrap_enrolment(&self) -> Result<()> {
        let enrolment = &self
            .bootstrap_enrolment
            .as_ref()
            .ok_or(KeyringError::SealRejected(
                "the bootstrap key has no cold-root enrolment",
            ))?
            .body;
        if !self.bootstrap_enrolment_sealed {
            return Err(KeyringError::SealRejected(
                "enrolment is not sealed by the cold root",
            ));
        }
        let names_this_pair = |body: &OperatorEnrolmentBody| {
            body.log_id == self.log_id.as_str() && body.operator_key == self.bootstrap_key
        };
        if enrolment.action != OperatorEnrolmentAction::Enrol || !names_this_pair(enrolment) {
            return Err(KeyringError::SealRejected(
                "enrolment does not enrol this log's bootstrap key",
            ));
        }
        if self.bootstrap_key == self.operator_key {
            return Err(KeyringError::DuplicateIdentifier);
        }
        if let Some(revocation) = self.bootstrap_enrolment_revocations.first() {
            if self.bootstrap_revocations_sealed.first() != Some(&true) {
                return Err(KeyringError::SealRejected(
                    "revocation is not sealed by the cold root",
                ));
            }
            if revocation.body.action != OperatorEnrolmentAction::Revoke
                || !names_this_pair(&revocation.body)
            {
                return Err(KeyringError::SealRejected(
                    "revocation evidence names another enrolment",
                ));
            }
            return Err(KeyringError::SealRejected(
                "the bootstrap key's enrolment is revoked",
            ));
        }
        Ok(())
    }

    /// The body's leaf key is its own and differs from every policy key.
    fn check_new_leaf_key(&self, body: &KeyLogEventBody) -> Result<()> {
        if body.public_key.id() != body.key_id {
            return Err(KeyringError::KeyIdMismatch);
        }
        if self.independent_role_key_ids.contains(&body.key_id) {
            return Err(KeyringError::DuplicateIdentifier);
        }
        Ok(())
    }
}

impl KeyLogState {
    /// Refuse `body` as the next event of this log for any reason replay
    /// would refuse it that does not depend on its signatures.
    pub(crate) fn check_next(&self, policy: &KeyLogPolicy, body: &KeyLogEventBody) -> Result<()> {
        if body.schema != KEY_LOG_EVENT_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(body.schema.clone()));
        }
        if body.log_id != policy.log_id || body.authority_id != policy.authority_id {
            return Err(KeyringError::IdentityMismatch);
        }
        let expected = self.tree_size.tree_size();
        if body.sequence != expected {
            return Err(KeyringError::SequenceMismatch {
                expected,
                actual: body.sequence,
            });
        }
        if body.previous_event_hash != self.key_event_tip {
            return Err(KeyringError::PredecessorMismatch);
        }
        if body.effective_at < body.issued_at {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        check_times(body)?;
        if body.public_key.id() != body.key_id {
            return Err(KeyringError::KeyIdMismatch);
        }
        if policy.independent_role_key_ids.contains(&body.key_id) {
            return Err(KeyringError::StateInvariant(
                "lifecycle key overlaps an independent trust role",
            ));
        }
        if self.unsealed_recover.is_some() {
            return Err(KeyringError::StateInvariant(
                "an unsealed recover blocks the log until a sealed head covers it",
            ));
        }
        if self.is_suspended()? && !matches!(body.operation, KeyLogOperation::Recover { .. }) {
            return Err(KeyringError::StateInvariant(
                "a suspended log accepts only a sealed recover",
            ));
        }
        let no_pending = || {
            if self.pending_key_id.is_some() || self.pending_event_id.is_some() {
                return Err(KeyringError::StateInvariant("a rotation is pending"));
            }
            Ok(())
        };
        let new_key = || {
            if self.keys.contains_key(&body.key_id) {
                return Err(KeyringError::DuplicateIdentifier);
            }
            Ok(())
        };
        match &body.operation {
            KeyLogOperation::Genesis { .. } => {
                Err(KeyringError::StateInvariant("genesis must be first"))
            }
            KeyLogOperation::Rotate {
                previous_key_id,
                witness_roster_id,
                witness_roster_binding,
            } => {
                no_pending()?;
                if self.active_signing_key()?.key_id != *previous_key_id
                    || witness_roster_id != &policy.witness_roster_id
                    || *witness_roster_binding != policy.witness_roster_binding()?
                {
                    return Err(KeyringError::StateInvariant(
                        "rotation does not name active key and configured roster",
                    ));
                }
                new_key()
            }
            KeyLogOperation::Suspend {
                recovery_policy_id,
                recovery_policy_binding,
            } => {
                if recovery_policy_id != &policy.recovery_policy_id
                    || *recovery_policy_binding != policy.recovery_policy_binding()?
                {
                    return Err(KeyringError::InvalidAuthorizationSet);
                }
                let current = self.active_signing_key()?;
                if body.key_id != current.key_id || body.public_key != current.public_key {
                    return Err(KeyringError::StateInvariant(
                        "suspend does not name the current key",
                    ));
                }
                Ok(())
            }
            KeyLogOperation::Recover {
                previous_key_id,
                witness_roster_id,
                witness_roster_binding,
                recovery_policy_id,
                recovery_policy_binding,
            } => {
                if witness_roster_id != &policy.witness_roster_id
                    || *witness_roster_binding != policy.witness_roster_binding()?
                    || recovery_policy_id != &policy.recovery_policy_id
                    || *recovery_policy_binding != policy.recovery_policy_binding()?
                    || self.current_key()?.key_id != *previous_key_id
                {
                    return Err(KeyringError::StateInvariant(
                        "recovery policy, roster, or prior key mismatch",
                    ));
                }
                new_key()
            }
            KeyLogOperation::AbortRotation {
                previous_key_id,
                recovery_policy_id,
                recovery_policy_binding,
            } => {
                let pending = self
                    .pending_rotation_key()
                    .ok_or(KeyringError::StateInvariant("no pending rotation to abort"))?;
                if *previous_key_id != self.active_signing_key()?.key_id
                    || body.key_id != pending.key_id
                    || body.public_key != pending.public_key
                {
                    return Err(KeyringError::StateInvariant(
                        "abort does not bind active and pending keys",
                    ));
                }
                match (recovery_policy_id, recovery_policy_binding) {
                    (None, None) => Ok(()),
                    (Some(id), Some(binding))
                        if id == &policy.recovery_policy_id
                            && *binding == policy.recovery_policy_binding()? =>
                    {
                        Ok(())
                    }
                    _ => Err(KeyringError::InvalidAuthorizationSet),
                }
            }
            KeyLogOperation::Retire | KeyLogOperation::Revoke => {
                no_pending()?;
                if body.key_id == self.active_signing_key()?.key_id {
                    return Err(KeyringError::StateInvariant(
                        "active key cannot be retired or revoked without recovery",
                    ));
                }
                let target = self.key(&body.key_id)?;
                if target.public_key != body.public_key {
                    return Err(KeyringError::KeyIdMismatch);
                }
                let revoke = matches!(body.operation, KeyLogOperation::Revoke);
                if !matches!(
                    (target.status, revoke),
                    (KeyStatus::VerificationOnly, _) | (KeyStatus::Retired, true)
                ) {
                    return Err(KeyringError::StateInvariant(
                        "retire or revoke does not follow the key's lifecycle",
                    ));
                }
                Ok(())
            }
        }
    }

    /// The unsigned body of the next event of this log: sequence = tree
    /// size, predecessor = authenticated key-event tip, ids from `policy`,
    /// event id and effective time derived here. Refused when replay would
    /// refuse it for its position or lifecycle.
    pub(crate) fn prepare_next(
        &self,
        policy: &KeyLogPolicy,
        operation: KeyLogOperation,
        public_key: PublicKey,
        reason: Option<EventReason>,
        verify_until: Option<u64>,
        issued_at: u64,
    ) -> Result<KeyLogEventBody> {
        let sequence = self.tree_size.tree_size();
        let body = KeyLogEventBody {
            schema: KEY_LOG_EVENT_SCHEMA.to_string(),
            log_id: policy.log_id.clone(),
            sequence,
            event_id: derived_event_id(&operation, sequence)?,
            previous_event_hash: self.key_event_tip,
            authority_id: policy.authority_id.clone(),
            key_id: public_key.id(),
            public_key,
            operation,
            effective_at: issued_at,
            verify_until,
            reason,
            issued_at,
        };
        self.check_next(policy, &body)?;
        Ok(body)
    }
}
