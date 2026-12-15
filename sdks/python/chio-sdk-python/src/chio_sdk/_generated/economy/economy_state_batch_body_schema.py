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


class Request(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    requestBindingDigest: str
    requestId: str
    requestNamespaceDigest: str


class ResourceKey(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    resourceFamily: str
    resourceId: str
    scopeId: str


class Target(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    qualificationDigest: str
    targetId: str
    targetKeyEpoch: int


class EffectSlot(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actionDigest: str
    admissionHandoff: AdmissionHandoff
    anchorId: str
    effectKind: str
    idempotencyKey: str
    namespace: str
    operationId: str
    parametersDigest: str
    request: Request
    resourceHeadDigest: str
    resourceKey: ResourceKey
    schema_: str = Field(..., alias="schema")
    slotId: str
    state: str
    target: Target


class RequestReplay(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    effectSlotIds: list[str]
    operationId: str
    request: Request


class Quorum(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actionDigest: str
    authorizationId: str
    authorizationSlotId: str
    signerSetDigest: str


class AdmissionHandoff2(BaseModel):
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
    satisfaction_digest: str | None = None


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
    satisfaction_digest: str | None = None


class Value(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    cancellation: str | None = None
    notAccepted: bool | None = None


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


class Value3(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    abortDigest: str | None = None
    actionDigest: str | None = None
    admissionHandoff: AdmissionHandoff2 | None = None
    anchorId: str | None = None
    atomDigest: str | None = None
    disposition: Disposition | None = None
    effectKind: str | None = None
    fence: int | None = None
    finalizationDigest: str | None = None
    firstDispatchOperationId: str | None = None
    governanceScopeId: str | None = None
    idempotencyKey: str | None = None
    inputManifestDigest: str | None = None
    intentProgress: list[IntentProgressItem] | None = None
    lastTransition: LastTransition | None = None
    lastTransitionDigest: str | None = None
    lifecycleFence: int | None = None
    namespace: str | None = None
    obligationId: str | None = None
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
    target: Target | None = None
    terminal: Terminal | None = None
    version: int | None = None


class State(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    storage: str
    value: Value3


class NextHead(BaseModel):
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
    trustedClockHighWater: int


class Authorization(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    mode: str


class PreparedEffect(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    actionDigest: str
    authorization: Authorization
    effectSlotDigest: str
    effectSlotId: str
    operationId: str


class Transition(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    expectedHeadDigest: str | None = None
    nextHead: NextHead
    preparedEffect: PreparedEffect | None = None
    resourceKey: ResourceKey
    transitionProofDigest: str


class ChioEconomyStateBatchV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    anchorId: str
    batchId: str
    checkpointSequence: int
    effectSlots: list[EffectSlot]
    expectedHeadsRoot: str
    issuedAt: int
    namespace: str
    nextHeadsRoot: str
    operationId: str | None = None
    previousCheckpointDigest: str | None = None
    requestReplays: list[RequestReplay]
    schema_: Literal["chio.economy.state-batch.v1"] = Field(..., alias="schema")
    signerKeyEpoch: int
    signerKeyId: str
    transitions: list[Transition]
