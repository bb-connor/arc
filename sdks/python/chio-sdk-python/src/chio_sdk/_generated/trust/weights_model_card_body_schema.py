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

from pydantic import BaseModel, ConfigDict


class ChioWeightsModelCardV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allowed_capability_set: list[str]
    banned_tools: list[str]
    card_version: str
    expires_at: str
    issued_at: str
    issuer: str
    training_data_class: str
    weights_hash: str
