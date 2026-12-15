# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: a37c616ad09316caf35377097cdd9705220756297115c39756a145679101d7d5
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Target(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    predecessorCharterRef: str | None = None
    scheduleId: str | None = None
    successorCharterRef: str | None = None
    successorSchedules: list[str] | None = None
    supersedesScheduleId: str | None = None


class ChioFiscalActivationV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    activatedAt: int
    activationId: str
    activationNotBefore: int
    admissionId: str
    admissionRef: str
    approvalSetDigest: str
    charterId: str
    charterRef: str
    issuedBy: str
    proposalId: str
    proposalRef: str
    schema_: Literal["chio.fiscal.activation.v1"] = Field(..., alias="schema")
    target: Target
