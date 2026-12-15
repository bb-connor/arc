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

from chio_sdk._manifest_wire import SecurityWireModel as BaseModel

from pydantic import ConfigDict, RootModel, conint, constr


class Decision(Enum):
    approved = "approved"
    denied = "denied"


class GovernedApprovalPublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class GovernedApprovalSignature(
    RootModel[
        constr(
            pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
        )
    ]
):
    root: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )


class ChioGovernedApprovalToken(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    id: constr(min_length=1)
    approver: GovernedApprovalPublicKey
    subject: GovernedApprovalPublicKey
    governed_intent_hash: constr(pattern=r"^[0-9a-f]{64}$")
    request_id: constr(min_length=1)
    threshold_proposal_hash: constr(pattern=r"^[0-9a-f]{64}$") | None = None
    issued_at: conint(strict=True, ge=0)
    expires_at: conint(strict=True, ge=0)
    decision: Decision
    signature: GovernedApprovalSignature
