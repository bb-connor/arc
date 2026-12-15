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


class IndexProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    auditPath: list[str]
    leafIndex: int
    treeSize: int


class QueryKey(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    artifactId: str
    occurredAt: int
    sourceFamily: str
    subject: str


class Leaf(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    index: int
    queryKey: QueryKey
    sourceArtifactDigest: str


class LeafProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    indexProof: IndexProof
    leaf: Leaf


class LowerBoundary(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    leafProof: LeafProof | None = None


class Leaf5(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    index: int
    queryKey: QueryKey
    sourceArtifactDigest: str


class LeafProof3(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    indexProof: IndexProof
    leaf: Leaf5


class UpperBoundary(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    leafProof: LeafProof3 | None = None


class Window(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    endsAt: int
    startsAt: int


class ChioFincredSourceCheckpointV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    checkpointAuthorityEpoch: int
    checkpointAuthorityKey: str
    checkpointSequence: int
    cutoff: int
    expiresAt: int
    indexRoot: str
    indexSize: int
    issuedAt: int
    lowerBoundary: LowerBoundary
    rangeRoot: str
    schema_: Literal["chio.fincred.source-checkpoint.v1"] = Field(..., alias="schema")
    sourceId: str
    storeGeneration: int
    upperBoundary: UpperBoundary
    window: Window
