//! A receipt, its unsigned body and the input to its ID share the same
//! flat fields. Decode them from maps only, preserving duplicate fields for
//! Serde to reject. Each projection requires exactly its own envelope fields.
use alloc::string::String;
use alloc::vec::Vec;
use serde::{de::Error as _, Deserialize, Deserializer};

use crate::canonical::JsonObject;
use crate::crypto::{KeyId, Signature};

use super::{
    ActorRef, BoundaryClass, ChioReceipt, ChioReceiptBody, ChioReceiptIdInput, Decision,
    GuardEvidence, ObservationOutcome, ReceiptKind, RedactionMode, ToolCallAction, ToolOrigin,
    TrustLevel,
};

// Only omission represents absence. In particular, an explicit null subject
// cannot be interpreted as a signed receipt without a subject. Opaque JSON
// metadata can itself be null, which is preserved as Some(Value::Null).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(default, deserialize_with = "present")]
    id: Option<String>,
    timestamp: u64,
    capability_id: String,
    tool_server: String,
    tool_name: String,
    action: JsonObject<ToolCallAction>,
    #[serde(default, deserialize_with = "present")]
    decision: Option<JsonObject<Decision>>,
    receipt_kind: ReceiptKind,
    boundary_class: BoundaryClass,
    #[serde(default, deserialize_with = "present")]
    observation_outcome: Option<ObservationOutcome>,
    tool_origin: ToolOrigin,
    redaction_mode: RedactionMode,
    #[serde(default)]
    actor_chain: Vec<JsonObject<ActorRef>>,
    content_hash: String,
    policy_hash: String,
    #[serde(default)]
    evidence: Vec<JsonObject<GuardEvidence>>,
    #[serde(default, deserialize_with = "present")]
    metadata: Option<serde_json::Value>,
    trust_level: TrustLevel,
    #[serde(default, deserialize_with = "present")]
    tenant_id: Option<String>,
    signer: KeyId,
    #[serde(default, deserialize_with = "present")]
    subject: Option<KeyId>,
    #[serde(default, deserialize_with = "present")]
    signature: Option<Signature>,
}

impl Wire {
    fn into_input(self) -> ChioReceiptIdInput {
        ChioReceiptIdInput {
            timestamp: self.timestamp,
            capability_id: self.capability_id,
            tool_server: self.tool_server,
            tool_name: self.tool_name,
            action: self.action.0,
            decision: self.decision.map(|record| record.0),
            receipt_kind: self.receipt_kind,
            boundary_class: self.boundary_class,
            observation_outcome: self.observation_outcome,
            tool_origin: self.tool_origin,
            redaction_mode: self.redaction_mode,
            actor_chain: self.actor_chain.into_iter().map(|actor| actor.0).collect(),
            content_hash: self.content_hash,
            policy_hash: self.policy_hash,
            evidence: self.evidence.into_iter().map(|item| item.0).collect(),
            metadata: self.metadata,
            trust_level: self.trust_level,
            tenant_id: self.tenant_id,
            signer: self.signer,
            subject: self.subject,
        }
    }

    fn into_body<E: serde::de::Error>(mut self) -> Result<ChioReceiptBody, E> {
        let id = self.id.take().ok_or_else(|| E::missing_field("id"))?;
        let fields = self.into_input();
        Ok(ChioReceiptBody {
            id,
            timestamp: fields.timestamp,
            capability_id: fields.capability_id,
            tool_server: fields.tool_server,
            tool_name: fields.tool_name,
            action: fields.action,
            decision: fields.decision,
            receipt_kind: fields.receipt_kind,
            boundary_class: fields.boundary_class,
            observation_outcome: fields.observation_outcome,
            tool_origin: fields.tool_origin,
            redaction_mode: fields.redaction_mode,
            actor_chain: fields.actor_chain,
            content_hash: fields.content_hash,
            policy_hash: fields.policy_hash,
            evidence: fields.evidence,
            metadata: fields.metadata,
            trust_level: fields.trust_level,
            tenant_id: fields.tenant_id,
            signer: fields.signer,
            subject: fields.subject,
        })
    }
}

impl<'de> Deserialize<'de> for ChioReceipt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let JsonObject(mut wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        let signature = wire
            .signature
            .take()
            .ok_or_else(|| D::Error::missing_field("signature"))?;
        Ok(Self::from_signed_body(wire.into_body()?, signature))
    }
}

impl<'de> Deserialize<'de> for ChioReceiptBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        if wire.signature.is_some() {
            return Err(D::Error::custom(
                "unknown field `signature` in unsigned receipt body",
            ));
        }
        wire.into_body()
    }
}

impl<'de> Deserialize<'de> for ChioReceiptIdInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        if wire.id.is_some() {
            return Err(D::Error::custom("unknown field `id` in receipt ID input"));
        }
        if wire.signature.is_some() {
            return Err(D::Error::custom(
                "unknown field `signature` in receipt ID input",
            ));
        }
        Ok(wire.into_input())
    }
}
