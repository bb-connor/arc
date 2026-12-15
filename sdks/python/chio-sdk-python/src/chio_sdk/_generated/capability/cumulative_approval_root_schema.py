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

from typing import Literal

from chio_sdk._manifest_wire import SecurityWireModel as BaseModel

from pydantic import ConfigDict, Field, RootModel, conint, constr


class CumulativeRootMonetaryAmount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    units: conint(strict=True, ge=0)
    currency: constr(min_length=1)


class CumulativeRootPublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class CumulativeRootSignature(
    RootModel[
        constr(
            pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
        )
    ]
):
    root: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.cumulative-approval-root.v1"] = Field(..., alias="schema")
    signer_key_epoch: conint(strict=True, ge=0)
    root_capability_id: constr(min_length=1)
    root_capability_hash: constr(pattern=r"^[0-9a-f]{64}$")
    root_issuer: CumulativeRootPublicKey
    root_subject: CumulativeRootPublicKey
    root_scope_hash: constr(pattern=r"^[0-9a-f]{64}$")
    root_grant_hash: constr(pattern=r"^[0-9a-f]{64}$")
    approval_budget_id: constr(min_length=1)
    approval_budget_epoch: conint(strict=True, ge=0)
    threshold: CumulativeRootMonetaryAmount
    root_expires_at: conint(strict=True, ge=0)


class ChioCumulativeApprovalRootBinding(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    signature: CumulativeRootSignature
