use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use chio_core_types::canonical::JsonObject;

use chio_core_types::{
    canonical_json_bytes, sha256, AuthorityRole, CanonicalBytes, Hash, KeyId, PublicKey,
    RoleSigner, Signature, SigningWrapper,
};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::signing::{sign_role_value, verify_role_value};
use crate::{KeyringError, LogId, Result, WitnessId};

mod wire;

pub const KEY_LOG_CHECKPOINT_SCHEMA: &str = "chio.key-log.checkpoint.v1";
pub const KEY_ACTIVATION_COMMIT_SCHEMA: &str = "chio.key-log.activation-commit.v1";
const CHECKPOINT_BODY_HASH_DOMAIN: &[u8] = b"chio.key-log.checkpoint-body.v1\0";
pub const KEY_LOG_WITNESS_STATEMENT_SCHEMA: &str = "chio.key-log.witness-statement.v1";
pub const MAX_WITNESS_SIGNATURES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyLogCheckpointBody {
    pub schema: String,
    pub log_id: LogId,
    pub checkpoint_sequence: u64,
    pub tree_size: u64,
    pub root_hash: Hash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_checkpoint_hash: Option<Hash>,
    pub issued_at: u64,
}

impl KeyLogCheckpointBody {
    fn validate_shape(&self) -> Result<()> {
        if self.schema != KEY_LOG_CHECKPOINT_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(self.schema.clone()));
        }
        if (self.checkpoint_sequence == 0) != self.previous_checkpoint_hash.is_none() {
            return Err(KeyringError::InvalidCheckpoint(
                "only the genesis checkpoint omits its predecessor",
            ));
        }
        Ok(())
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        crate::from_bounded_json(bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessSignature {
    pub witness_id: WitnessId,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyLogCheckpoint {
    pub body: KeyLogCheckpointBody,
    pub operator_key_id: KeyId,
    pub operator_signature: Signature,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_signatures: Vec<WitnessSignature>,
}

pub struct KeyLogCheckpointExpectation<'a> {
    pub log_id: &'a LogId,
    pub sequence: u64,
    pub tree_size: u64,
    pub root: &'a Hash,
    pub previous_checkpoint_hash: Option<&'a Hash>,
    pub last_issued_at: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedKeyLogCheckpointWire {
    body: KeyLogCheckpointBody,
    operator_key_id: KeyId,
    operator_signature: Signature,
    #[serde(default, deserialize_with = "deserialize_witness_items")]
    witness_signatures: Vec<WitnessSignature>,
}

impl<'de> Deserialize<'de> for SignedKeyLogCheckpoint {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let JsonObject(wire) = JsonObject::<SignedKeyLogCheckpointWire>::deserialize(deserializer)?;
        if validate_witness_order(&wire.witness_signatures).is_err() {
            return Err(serde::de::Error::custom(
                "witness signatures must be unique and sorted by witness identifier",
            ));
        }
        Ok(Self {
            body: wire.body,
            operator_key_id: wire.operator_key_id,
            operator_signature: wire.operator_signature,
            witness_signatures: wire.witness_signatures,
        })
    }
}

fn validate_witness_order(signatures: &[WitnessSignature]) -> Result<()> {
    if signatures
        .array_windows::<2>()
        .any(|[left, right]| left.witness_id >= right.witness_id)
    {
        // Preserve duplicate diagnostics for nonadjacent repeats such as A,B,A.
        let mut ids = BTreeSet::new();
        if signatures.iter().any(|item| !ids.insert(&item.witness_id)) {
            return Err(KeyringError::DuplicateIdentifier);
        }
        return Err(KeyringError::InvalidWitnessActivation);
    }
    Ok(())
}

fn deserialize_witness_items<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct WitnessVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for WitnessVisitor<T> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 64 witness entries")
        }

        fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if sequence
                .size_hint()
                .is_some_and(|size| size > MAX_WITNESS_SIGNATURES)
            {
                return Err(serde::de::Error::custom("witness entry count exceeds 64"));
            }
            let capacity = sequence
                .size_hint()
                .unwrap_or(0)
                .min(MAX_WITNESS_SIGNATURES);
            let mut signatures = Vec::with_capacity(capacity);
            while let Some(signature) = sequence.next_element()? {
                if signatures.len() == MAX_WITNESS_SIGNATURES {
                    return Err(serde::de::Error::custom("witness entry count exceeds 64"));
                }
                signatures.push(signature);
            }
            Ok(signatures)
        }
    }

    deserializer.deserialize_seq(WitnessVisitor(PhantomData))
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct WitnessStatement {
    schema: &'static str,
    checkpoint_hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyActivationCommitBody {
    pub schema: String,
    pub log_id: LogId,
    pub event_id: crate::EventId,
    pub checkpoint_hash: Hash,
    pub checkpoint_sequence: u64,
    pub tree_size: u64,
    pub root_hash: Hash,
    pub event_leaf_hash: Hash,
    /// Ordered witness identities. Their signatures are carried on the envelope.
    pub witness_ids: Vec<WitnessId>,
    pub committed_at: u64,
    pub signing_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignedKeyActivationCommit {
    pub body: KeyActivationCommitBody,
    pub operator_key_id: KeyId,
    pub operator_signature: Signature,
    pub witness_signatures: Vec<WitnessSignature>,
}

impl SignedKeyLogCheckpoint {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        crate::from_bounded_json(bytes)
    }

    /// `operator` must be bound to [`AuthorityRole::KeyLogOperator`].
    pub fn sign(body: KeyLogCheckpointBody, operator: &RoleSigner) -> Result<Self> {
        body.validate_shape()?;
        let outcome = sign_role_value(
            operator,
            AuthorityRole::KeyLogOperator,
            KEY_LOG_CHECKPOINT_SCHEMA,
            &body,
        )?;
        Ok(Self {
            body,
            operator_key_id: outcome.public_key.id(),
            operator_signature: outcome.signature,
            witness_signatures: Vec::new(),
        })
    }

    pub fn canonical_body_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json_bytes(&self.body)?)
    }

    /// Stable identity of a checkpoint. Neither a fresh operator signature
    /// nor additional witness signatures change the head it identifies.
    pub fn checkpoint_hash(&self) -> Result<Hash> {
        domain_hash(CHECKPOINT_BODY_HASH_DOMAIN, &self.canonical_body_bytes()?)
    }

    /// The 152-byte signing wrapper of the checkpoint body under
    /// `chio.key-log.checkpoint.v1`: what a seal over this head signs.
    pub fn seal_wrapper(&self) -> Result<SigningWrapper> {
        self.body.validate_shape()?;
        Ok(SigningWrapper::new(
            KEY_LOG_CHECKPOINT_SCHEMA,
            &CanonicalBytes::from_serializable(&self.body)?,
        )?)
    }

    pub fn verify_operator(&self, operator_key: &PublicKey) -> Result<()> {
        self.body.validate_shape()?;
        if operator_key.id() != self.operator_key_id {
            return Err(KeyringError::InvalidSignature);
        }
        verify_role_value(
            AuthorityRole::KeyLogOperator,
            operator_key,
            KEY_LOG_CHECKPOINT_SCHEMA,
            &self.body,
            &self.operator_signature,
        )
    }

    pub fn verify_witnesses(
        &self,
        witness_keys: &BTreeMap<WitnessId, PublicKey>,
    ) -> Result<BTreeSet<WitnessId>> {
        let verified = self.verify_witness_signatures(witness_keys)?;
        let threshold = witness_keys
            .len()
            .checked_div(2)
            .and_then(|half| half.checked_add(1))
            .ok_or(KeyringError::NumericRange)?;
        if verified.len() < threshold {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(verified)
    }

    pub(crate) fn check_witness_order(&self) -> Result<()> {
        if self.witness_signatures.len() > MAX_WITNESS_SIGNATURES {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        validate_witness_order(&self.witness_signatures)
    }

    pub fn verify_witness_signatures(
        &self,
        witness_keys: &BTreeMap<WitnessId, PublicKey>,
    ) -> Result<BTreeSet<WitnessId>> {
        if witness_keys.is_empty()
            || witness_keys.len() > MAX_WITNESS_SIGNATURES
            || self.witness_signatures.len() > witness_keys.len()
            || self.witness_signatures.len() > MAX_WITNESS_SIGNATURES
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        self.check_witness_order()?;
        let statement = witness_statement(self)?;
        let mut verified = BTreeSet::new();
        for witness in &self.witness_signatures {
            verified.insert(witness.witness_id.clone());
            let key = witness_keys
                .get(&witness.witness_id)
                .ok_or(KeyringError::InvalidSignature)?;
            verify_role_value(
                AuthorityRole::KeyLogWitness,
                key,
                KEY_LOG_WITNESS_STATEMENT_SCHEMA,
                &statement,
                &witness.signature,
            )
            .map_err(|_| KeyringError::InvalidSignature)?;
        }
        Ok(verified)
    }

    pub fn validate(&self, expected: KeyLogCheckpointExpectation<'_>) -> Result<()> {
        self.body.validate_shape()?;
        if &self.body.log_id != expected.log_id {
            return Err(KeyringError::IdentityMismatch);
        }
        if self.body.checkpoint_sequence != expected.sequence {
            return Err(KeyringError::InvalidCheckpoint(
                "checkpoint sequence mismatch",
            ));
        }
        // A signed fork can be retained as evidence even when its position
        // cannot be admitted as a head of this log.
        let position = crate::LogPosition::including_sequence(self.body.checkpoint_sequence)?;
        if self.body.tree_size != position.tree_size() || self.body.tree_size != expected.tree_size
        {
            return Err(KeyringError::InvalidCheckpoint("tree size mismatch"));
        }
        if &self.body.root_hash != expected.root {
            return Err(KeyringError::InvalidCheckpoint("root hash mismatch"));
        }
        if self.body.previous_checkpoint_hash.as_ref() != expected.previous_checkpoint_hash {
            return Err(KeyringError::InvalidCheckpoint(
                "checkpoint predecessor mismatch",
            ));
        }
        if expected
            .last_issued_at
            .is_some_and(|last| self.body.issued_at < last)
        {
            return Err(KeyringError::InvalidTimeOrdering);
        }
        Ok(())
    }
}

impl KeyActivationCommitBody {
    fn validate_witness_ids(&self) -> Result<()> {
        if self.schema != KEY_ACTIVATION_COMMIT_SCHEMA
            || !(1..=MAX_WITNESS_SIGNATURES).contains(&self.witness_ids.len())
            || !self.witness_ids.is_sorted_by(|a, b| a < b)
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(())
    }

    fn validate_witness_slots(&self, signatures: &[WitnessSignature]) -> Result<()> {
        self.validate_witness_ids()?;
        if signatures.len() != self.witness_ids.len()
            || self
                .witness_ids
                .iter()
                .ne(signatures.iter().map(|slot| &slot.witness_id))
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(())
    }
}

impl SignedKeyActivationCommit {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        crate::from_bounded_json(bytes)
    }

    /// `operator` must be bound to [`AuthorityRole::KeyLogOperator`].
    pub fn sign(
        body: KeyActivationCommitBody,
        witness_signatures: Vec<WitnessSignature>,
        operator: &RoleSigner,
    ) -> Result<Self> {
        body.validate_witness_slots(&witness_signatures)?;
        let outcome = sign_role_value(
            operator,
            AuthorityRole::KeyLogOperator,
            KEY_ACTIVATION_COMMIT_SCHEMA,
            &body,
        )?;
        Ok(Self {
            body,
            operator_key_id: outcome.public_key.id(),
            witness_signatures,
            operator_signature: outcome.signature,
        })
    }

    /// Authenticate the operator and exact witness roster. The history
    /// verifier also checks every witness signature against the independently
    /// configured keys and requires a quorum for this checkpoint.
    pub fn verify_operator(&self, operator_key: &PublicKey) -> Result<()> {
        self.body.validate_witness_slots(&self.witness_signatures)?;
        if operator_key.id() != self.operator_key_id
            || verify_role_value(
                AuthorityRole::KeyLogOperator,
                operator_key,
                KEY_ACTIVATION_COMMIT_SCHEMA,
                &self.body,
                &self.operator_signature,
            )
            .is_err()
        {
            return Err(KeyringError::InvalidWitnessActivation);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json_bytes(self)?)
    }
}

impl WitnessSignature {
    pub fn sign(
        checkpoint: &SignedKeyLogCheckpoint,
        witness_id: WitnessId,
        witness: &RoleSigner,
    ) -> Result<Self> {
        let outcome = sign_role_value(
            witness,
            AuthorityRole::KeyLogWitness,
            KEY_LOG_WITNESS_STATEMENT_SCHEMA,
            &witness_statement(checkpoint)?,
        )?;
        Ok(Self {
            witness_id,
            signature: outcome.signature,
        })
    }

    pub fn verify(
        &self,
        checkpoint: &SignedKeyLogCheckpoint,
        witness_key: &PublicKey,
    ) -> Result<()> {
        verify_role_value(
            AuthorityRole::KeyLogWitness,
            witness_key,
            KEY_LOG_WITNESS_STATEMENT_SCHEMA,
            &witness_statement(checkpoint)?,
            &self.signature,
        )
        .map_err(|_| KeyringError::InvalidSignature)
    }
}

fn witness_statement(checkpoint: &SignedKeyLogCheckpoint) -> Result<WitnessStatement> {
    checkpoint.body.validate_shape()?;
    Ok(WitnessStatement {
        schema: KEY_LOG_WITNESS_STATEMENT_SCHEMA,
        checkpoint_hash: checkpoint.checkpoint_hash()?,
    })
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> Result<Hash> {
    let capacity = domain
        .len()
        .checked_add(bytes.len())
        .ok_or(KeyringError::NumericRange)?;
    let mut input = Vec::with_capacity(capacity);
    input.extend_from_slice(domain);
    input.extend_from_slice(bytes);
    Ok(sha256(&input))
}
