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

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AbsentRequestKey(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    requestId: str
    requestNamespaceDigest: str


class AbsentResourceKey(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    resourceFamily: str
    resourceId: str
    scopeId: str


class Quorum(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actionDigest: str
    authorizationId: str
    authorizationSlotId: str
    signerSetDigest: str


class ResourceKey(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    resourceFamily: str
    resourceId: str
    scopeId: str


class StoreFence(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    lease_id: str
    owner_epoch: int
    store_uuid: str


class AdmissionHandoff(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    lifecycleFence: int
    operationVersion: int
    state: str
    storeFence: StoreFence


class Disposition(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    round_id: str


class EscrowReference(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    chainId: str
    escrowContract: str
    escrowId: str


class IntentProgressItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    activeEffectSlotId: str | None = None
    ambiguityCount: int
    attemptCount: int
    completedEffectSlotId: str | None = None
    intentDigest: str
    intentId: str
    noEffectCount: int
    reconciliationChainDigest: str | None = None
    reconciliationCount: int


class LastTransition(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_digest: str
    kind: str
    round_id: str


class Request(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    requestBindingDigest: str
    requestId: str
    requestNamespaceDigest: str


class Target(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    qualificationDigest: str
    targetId: str
    targetKeyEpoch: int


class Value(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    cancellation: str


class Proof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    storage: str
    value: Value


class Result(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    storage: str
    value: Any


class Terminal(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str | None = None
    outcome: str
    proof: Proof | None = None
    proof_digest: str | None = None
    proof_id: str | None = None
    result: Result | None = None
    result_digest: str | None = None
    result_id: str | None = None


class Value1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actionDigest: str | None = None
    admissionHandoff: AdmissionHandoff | None = None
    anchorId: str | None = None
    atomDigest: str | None = None
    channelId: str | None = None
    disposition: Disposition | None = None
    effectKind: str | None = None
    escrowReference: EscrowReference | None = None
    fence: int | None = None
    finalizationDigest: str | None = None
    firstDispatchOperationId: str | None = None
    governanceScopeId: str | None = None
    idempotencyKey: str | None = None
    inputManifestDigest: str | None = None
    intentProgress: list[IntentProgressItem] | None = None
    lastTransition: LastTransition | None = None
    lastTransitionDigest: str | None = None
    latestSequence: int | None = None
    latestStateDigest: str | None = None
    lifecycleFence: int | None = None
    liveReservationId: str | None = None
    namespace: str | None = None
    obligationId: str | None = None
    openDigest: str | None = None
    operationId: str | None = None
    outputManifestDigest: str | None = None
    parametersDigest: str | None = None
    participantAcceptanceCount: int | None = None
    participantAcceptanceRoot: str | None = None
    request: Request | None = None
    reservationCount: int | None = None
    reservationRoot: str | None = None
    resourceHeadDigest: str | None = None
    resourceId: str | None = None
    resourceKey: ResourceKey | None = None
    resourceVersion: int | None = None
    roundCoreDigest: str | None = None
    roundId: str | None = None
    rowVersion: int | None = None
    schema_: str | None = Field(None, alias="schema")
    slotId: str | None = None
    state: str | None = None
    stateVersion: int | None = None
    status: str | None = None
    target: Target | None = None
    terminal: Terminal | None = None
    version: int | None = None


class State(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    storage: str
    value: Value1


class TerminalResult(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    result: Result
    resultDigest: str
    resultId: str


class Head(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    anchorId: str
    effectIdempotencyKey: str | None = None
    headVersion: int
    lifecycleFence: int
    lifecycleState: str
    namespace: str
    operationId: str | None = None
    predecessorDigest: str | None = None
    quorum: Quorum | None = None
    resourceKey: ResourceKey
    resourceVersion: int
    schema_: str = Field(..., alias="schema")
    state: State
    stateDigest: str
    terminalResult: TerminalResult | None = None
    trustedClockHighWater: int


class RequestReplay(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    effectSlotIds: list[str]
    operationId: str
    request: Request


class ChioEconomyAnchorViewV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    absentRequestKeys: list[AbsentRequestKey]
    absentResourceKeys: list[AbsentResourceKey]
    anchorId: str
    checkpointDigest: str
    checkpointSequence: int
    heads: list[Head]
    headsRoot: str
    namespace: str
    observedAt: int
    requestReplays: list[RequestReplay]
    requestReplaysRoot: str
    schema_: Literal["chio.economy.anchor-view.v1"] = Field(..., alias="schema")
    signerKeyEpoch: int
    signerKeyId: str
