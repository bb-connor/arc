//! Decode only named records. Check witness bounds while reading arrays,
//! then require exact ordered agreement between the body and envelope.
use chio_core_types::canonical::JsonObject;
use chio_core_types::{Hash, KeyId, Signature};
use serde::{de::Error as _, Deserialize, Deserializer};

use super::{
    deserialize_witness_items, KeyActivationCommitBody, KeyLogCheckpointBody,
    SignedKeyActivationCommit, WitnessSignature,
};
use crate::{LogId, WitnessId};

fn predecessor<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Hash>, D::Error> {
    Hash::deserialize(d).map(Some)
}

impl<'de> Deserialize<'de> for KeyLogCheckpointBody {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            log_id: LogId,
            checkpoint_sequence: u64,
            tree_size: u64,
            root_hash: Hash,
            #[serde(default, deserialize_with = "predecessor")]
            previous_checkpoint_hash: Option<Hash>,
            issued_at: u64,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(d)?;
        Ok(Self {
            schema: wire.schema,
            log_id: wire.log_id,
            checkpoint_sequence: wire.checkpoint_sequence,
            tree_size: wire.tree_size,
            root_hash: wire.root_hash,
            previous_checkpoint_hash: wire.previous_checkpoint_hash,
            issued_at: wire.issued_at,
        })
    }
}

impl<'de> Deserialize<'de> for WitnessSignature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            witness_id: WitnessId,
            signature: Signature,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(d)?;
        Ok(Self {
            witness_id: wire.witness_id,
            signature: wire.signature,
        })
    }
}

impl<'de> Deserialize<'de> for KeyActivationCommitBody {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            log_id: LogId,
            event_id: crate::EventId,
            checkpoint_hash: Hash,
            checkpoint_sequence: u64,
            tree_size: u64,
            root_hash: Hash,
            event_leaf_hash: Hash,
            #[serde(deserialize_with = "deserialize_witness_items")]
            witness_ids: Vec<WitnessId>,
            committed_at: u64,
            signing_epoch: u64,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(d)?;
        let body = Self {
            schema: wire.schema,
            log_id: wire.log_id,
            event_id: wire.event_id,
            checkpoint_hash: wire.checkpoint_hash,
            checkpoint_sequence: wire.checkpoint_sequence,
            tree_size: wire.tree_size,
            root_hash: wire.root_hash,
            event_leaf_hash: wire.event_leaf_hash,
            witness_ids: wire.witness_ids,
            committed_at: wire.committed_at,
            signing_epoch: wire.signing_epoch,
        };
        body.validate_witness_ids().map_err(D::Error::custom)?;
        Ok(body)
    }
}

impl<'de> Deserialize<'de> for SignedKeyActivationCommit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            body: KeyActivationCommitBody,
            operator_key_id: KeyId,
            operator_signature: Signature,
            #[serde(deserialize_with = "deserialize_witness_items")]
            witness_signatures: Vec<WitnessSignature>,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(d)?;
        wire.body
            .validate_witness_slots(&wire.witness_signatures)
            .map_err(D::Error::custom)?;
        Ok(Self {
            body: wire.body,
            operator_key_id: wire.operator_key_id,
            operator_signature: wire.operator_signature,
            witness_signatures: wire.witness_signatures,
        })
    }
}
