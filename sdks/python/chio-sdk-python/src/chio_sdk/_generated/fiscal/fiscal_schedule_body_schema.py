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


class Ceiling(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class Params(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    ceilings: list[Ceiling]
    kind: str


class ChioFiscalScheduleV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    charterId: str
    charterRef: str
    domain: str
    issuedAt: int
    issuedBy: str
    params: Params
    scheduleId: str
    schema_: Literal["chio.fiscal.schedule.v1"] = Field(..., alias="schema")
    sequence: int
    supersedesScheduleId: str | None = None
    validFrom: int
    validUntil: int
