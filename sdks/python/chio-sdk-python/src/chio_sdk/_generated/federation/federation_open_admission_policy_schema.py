# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 5876feceb7fe70926a36c32819eafca5ce52ffec0bcb1807ebd2f4034fd1ad84
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class FeeScheduleRef(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    artifactId: str
    kind: str
    operatorId: str
    schema_: str = Field(..., alias="schema")
    sha256: str
    uri: str


class GoverningCharterRef(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    artifactId: str
    kind: str
    operatorId: str
    schema_: str = Field(..., alias="schema")
    sha256: str
    uri: str


class MinimumBondAmount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class StakeRequirement(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    admissionClass: str
    governanceCaseRequired: bool
    minimumBondAmount: MinimumBondAmount
    requiredBondClass: str
    slashable: bool


class ChioFederationOpenAdmissionPolicySignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allowedAdmissionClasses: list[str]
    explicitLocalReviewRequired: bool
    feeScheduleRef: FeeScheduleRef
    governingCharterRef: GoverningCharterRef
    governingOperatorId: str
    issuedAt: int
    namespace: str
    note: str
    policyId: str
    schema_: Literal["chio.federation-open-admission-policy.v1"] = Field(
        ..., alias="schema"
    )
    stakeRequirements: list[StakeRequirement]
    visibilityOnlyWithoutActivation: bool
