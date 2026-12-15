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

from pydantic import BaseModel, ConfigDict, Field, RootModel, constr

from . import key_log_checkpoint_body_v1_schema, key_log_witness_signature_v1_schema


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


class ChioSignedKeyLogCheckpointEnvelopeV1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: key_log_checkpoint_body_v1_schema.ChioKeyLogCheckpointBodyV1
    operator_key_id: constr(pattern=r"^0x[0-9a-f]{64}$")
    operator_signature: Signature
    witness_signatures: (
        list[key_log_witness_signature_v1_schema.ChioKeyLogWitnessSignatureV1] | None
    ) = Field(None, max_length=64)
