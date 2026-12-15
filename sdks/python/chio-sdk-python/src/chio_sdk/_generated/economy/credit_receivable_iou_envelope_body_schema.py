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


class Amount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class ChioCreditReceivableIouEnvelopeV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    amount: Amount
    capabilityId: str
    creditAuthorityDigest: str
    currentDispositionDigest: str
    debtorId: str
    dueAtUnixMs: int
    facilityId: str
    iouId: str
    issuedAtUnixMs: int
    issuerId: str
    issuerKeyEpoch: int
    obligationAtomDigest: str
    obligationId: str
    operationId: str
    originalCreditorId: str
    originalSettlementDestinationRef: str
    payeeBindingDigest: str
    receiptContentHash: str
    receiptDigest: str
    receiptId: str
    receiptPolicyHash: str
    receiptTimestampUnixSeconds: int
    schema_: Literal["chio.credit.receivable-iou-envelope.v1"] = Field(
        ..., alias="schema"
    )
    tenantId: str
    toolName: str
    toolServer: str
