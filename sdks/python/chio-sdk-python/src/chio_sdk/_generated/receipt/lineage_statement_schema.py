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

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, conint, constr


class RelationKind(Enum):
    local_child = "local_child"
    continued = "continued"
    finding_memory_write_to_delivery = "finding_memory_write_to_delivery"


class EvidenceClass(Enum):
    asserted = "asserted"
    observed = "observed"
    verified = "verified"


class SessionAnchorReference(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    sessionAnchorId: constr(min_length=1)
    sessionAnchorHash: constr(min_length=1)


class ChioReceiptLineageStatement(BaseModel):
    """
    Signed pairwise receipt lineage statement. Multi-parent lineage views are derived aggregates over these signed parent-child statements.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.receipt_lineage_statement.v1"] = Field(..., alias="schema")
    id: constr(min_length=1)
    parentReceiptId: constr(min_length=1)
    childReceiptId: constr(min_length=1)
    parentRequestId: constr(min_length=1)
    childRequestId: constr(min_length=1)
    parentSessionAnchor: SessionAnchorReference
    childSessionAnchor: SessionAnchorReference
    relationKind: RelationKind
    evidenceClass: EvidenceClass
    continuationTokenId: constr(min_length=1) | None = None
    issuedAt: conint(ge=0)
    kernelKey: constr(
        pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460
    )
    signature: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )
