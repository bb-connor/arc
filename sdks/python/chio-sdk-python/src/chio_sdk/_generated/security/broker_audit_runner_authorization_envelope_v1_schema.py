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

from pydantic import BaseModel, ConfigDict, RootModel, constr

from . import broker_audit_runner_authorization_body_v1_schema


class PublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class Signature(
    RootModel[
        constr(
            pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
        )
    ]
):
    root: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )


class ChioSignedBrokerAuditRunnerAuthorizationV1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: (
        broker_audit_runner_authorization_body_v1_schema.ChioBrokerAuditRunnerAuthorizationBodyV1
    )
    signer: PublicKey
    signature: Signature
