# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: eb4e63f29f81a04b91a564af27228dd6205b93b62bdb5a0bc0891a5329b32603
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Delta(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    automated_value: str
    description: str
    field: str
    manual_value: str


class ChioAutonomousComparisonReportSignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    comparison_id: str
    deltas: list[Delta]
    disposition: str
    generated_at: int
    manual_decision_ref: str
    note: str
    pricing_decision_ref: str
    schema_: Literal["chio.autonomous-comparison-report.v1"] = Field(
        ..., alias="schema"
    )
