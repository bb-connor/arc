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

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, conint, constr


class Action(Enum):
    delegate = "delegate"
    revoke = "revoke"


class KeyClass(Enum):
    checkpoint_seal = "checkpoint_seal"
    release_seal = "release_seal"


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.seal.key-delegation.v1"] = Field(..., alias="schema")
    action: Action
    delegation_body_digest: constr(pattern=r"^0x[0-9a-f]{64}$") | None = None
    key_class: KeyClass
    seal_key: constr(
        pattern=r"^rpk1\.[A-Za-z0-9_-]*[AQgw]$", min_length=91, max_length=91
    )
    scopes: list[str]
    log_id: constr(pattern=r"^0x[0-9a-f]{64}$") | None = None
    effective_position: conint(ge=1, le=9007199254740991) | None = None
    issued_at: conint(ge=0, le=9007199254740991)


class ChioSealKeyDelegationV1SealedStatement(BaseModel):
    """
    A cold-root SLH-DSA-SHA2-256s seal over the signing wrapper of a seal-key delegation or revocation body. A checkpoint_seal statement names one key log and the first log position it covers; a release_seal statement names neither. A revoke carries delegation_body_digest, the 0x-prefixed SHA-256 of the granting statement's signing wrapper. The seal is not a role signature: the cold root has no role.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    seal: constr(
        pattern=r"^rsig1\.[A-Za-z0-9_-]*[AEIMQUYcgkosw048]$",
        min_length=39729,
        max_length=39729,
    )
