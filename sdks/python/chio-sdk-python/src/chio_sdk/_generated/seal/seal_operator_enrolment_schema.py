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


class Action(Enum):
    enrol = "enrol"
    revoke = "revoke"


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.seal.operator-enrolment.v1"] = Field(..., alias="schema")
    action: Action
    log_id: constr(pattern=r"^0x[0-9a-f]{64}$")
    operator_key: constr(
        pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460
    )
    issued_at: conint(ge=0, le=9007199254740991)


class ChioSealOperatorEnrolmentV1SealedStatement(BaseModel):
    """
    A cold-root SLH-DSA-SHA2-256s seal over the signing wrapper of an operator-key enrolment or revocation body. It enrols, out of log, the bootstrap key (KeyLogPolicy.bootstrap_key, binding key_log_bootstrap) for one derived key-log id: 0x and lowercase hex SHA-256("chio.key-log.log-id.v1" || 0x00 || canonical Genesis body without log_id). It is not the KeyLogOperator checkpoint key. It has no tree position and creates no log leaf. The seal is not a role signature: the cold root has no role.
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
