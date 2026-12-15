# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 5876feceb7fe70926a36c32819eafca5ce52ffec0bcb1807ebd2f4034fd1ad84
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, RootModel, constr

from . import key_log_event_body_v1_schema


class Hash(RootModel[constr(pattern=r"^0x[0-9a-f]{64}$")]):
    root: constr(pattern=r"^0x[0-9a-f]{64}$")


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


class KeyLogIdentifier(
    RootModel[constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)]
):
    root: constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)


class KeyAuthorization(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    key_id: Hash
    signature: Signature


class RecoveryAuthorization(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authorizer_id: KeyLogIdentifier
    signature: Signature


class Authorizations(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bootstrap: KeyAuthorization | None = None
    old_key: KeyAuthorization | None = None
    new_key: KeyAuthorization | None = None
    recovery: list[RecoveryAuthorization] | None = Field(None, max_length=64)


class ChioSignedKeyLogEventEnvelopeV1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: key_log_event_body_v1_schema.ChioKeyLogEventBodyV1
    authorizations: Authorizations
