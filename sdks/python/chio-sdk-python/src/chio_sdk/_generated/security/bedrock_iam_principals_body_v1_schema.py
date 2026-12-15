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

from pydantic import BaseModel, ConfigDict, Field, constr


class Mapping(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    match: constr(pattern=r"\S")
    owner: constr(pattern=r"\S")
    notes: str | None = None


class ChioBedrockIamPrincipalsBodyV1(BaseModel):
    """
    IamPrincipalsConfig: the operator's mapping from Bedrock IAM caller identities to Chio principal owners. Unmatched callers are denied.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    config_version: Literal[1]
    default_action: Literal["deny"]
    mapping: list[Mapping] = Field(..., min_length=1)
