# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 28dafc82905b67c0796a4f638524e9db4fc4433633719df474c8815bf1748061
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class Action(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    parameter_hash: str
    parameters: Any


class ActorChainItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actor_id: str
    actor_kind: str | None = None


class Decision(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    guard: str | None = None
    reason: str | None = None
    verdict: str


class EvidenceItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    details: str | None = None
    guard_name: str
    verdict: bool


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action: Action
    actor_chain: list[ActorChainItem] | None = None
    boundary_class: str
    capability_id: str
    content_hash: str
    decision: Decision | None = None
    evidence: list[EvidenceItem] | None = None
    metadata: Any | None = None
    observation_outcome: str | None = None
    policy_hash: str
    receipt_kind: str
    redaction_mode: str
    signer: str
    subject: str | None = None
    tenant_id: str | None = None
    timestamp: int
    tool_name: str
    tool_origin: str
    tool_server: str
    trust_level: str


class ChioReceiptV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    id: str
