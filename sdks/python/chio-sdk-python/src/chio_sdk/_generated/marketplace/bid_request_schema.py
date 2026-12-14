# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: fb0611717f2ad2aeff942f9d1c86a3b150706318d21cab316babc3a8de369b56
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class MaxPricePerCall(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class RequestedScope(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    capabilityScopePrefix: str
    maxInvocations: int
    serverId: str
    toolName: str


class ChioMarketplaceBidRequestSignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    agentId: str
    issuedAt: int
    listingId: str
    maxPricePerCall: MaxPricePerCall
    payoutDestination: str | None = None
    requestedScope: RequestedScope
    schema_: Literal["chio.marketplace.bid-request.v1"] = Field(..., alias="schema")
    windowSeconds: int
