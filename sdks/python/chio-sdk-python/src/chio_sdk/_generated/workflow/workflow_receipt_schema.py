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

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Outcome(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    status: str


class Cost(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class Step(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allowed: bool
    bilateral_dsse_sha256: str
    consistency_anchor: str
    cost: Cost
    destructive: bool | None = None
    duration_ms: int
    governance_receipt_id: str | None = None
    outcome: str
    output_hash: str
    parent_receipt_sha256: str | None = None
    server_id: str
    step_index: int
    tool_name: str
    tool_receipt_id: str


class TotalCost(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class ChioWorkflowReceiptSignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    agent_id: str
    capability_id: str
    completed_at: int
    duration_ms: int
    id: str
    kernel_key: str
    outcome: Outcome
    schema_: Literal["chio.workflow-receipt.v1"] = Field(..., alias="schema")
    session_id: str
    skill_id: str
    skill_version: str
    started_at: int
    steps: list[Step]
    total_cost: TotalCost
