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

from pydantic import BaseModel, ConfigDict, Field


class Parameters(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allocation_envelope_sha256: str | None = None
    allocation_id: str | None = None
    amount_units: str | None = None
    currency: str | None = None
    durable_admission_operation_id: str | None = None
    kind: str | None = None
    occurred_at_unix_ms: str | None = None
    path: str | None = None
    purchase_id: str | None = None
    remaining_after_units: str | None = None
    reserved_after_units: str | None = None
    schema_: str | None = Field(None, alias="schema")
    spent_after_units: str | None = None
    state: str | None = None
    tenant_id: str | None = None


class Action(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    parameter_hash: str
    parameters: Parameters


class Decision(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    verdict: str


class FindingPoolMutation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allocation_envelope_sha256: str
    allocation_id: str
    amount_units: str
    currency: str
    durable_admission_operation_id: str | None = None
    kind: str
    occurred_at_unix_ms: str
    purchase_id: str
    remaining_after_units: str
    reserved_after_units: str
    schema_: str = Field(..., alias="schema")
    spent_after_units: str
    state: str
    tenant_id: str | None = None


class Metadata(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    chio_receipt_signing_nonce: str
    finding_pool_mutation: FindingPoolMutation | None = None


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    action: Action
    boundary_class: str
    capability_id: str
    content_hash: str
    decision: Decision
    metadata: Metadata
    policy_hash: str
    receipt_kind: str
    redaction_mode: str
    signer: str
    tenant_id: str | None = None
    timestamp: int
    tool_name: str
    tool_origin: str
    tool_server: str
    trust_level: str


class ChioFindingPoolMutationReceiptV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    id: str
