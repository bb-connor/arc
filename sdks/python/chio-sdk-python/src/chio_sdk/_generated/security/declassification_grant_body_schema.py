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

from pydantic import BaseModel, ConfigDict, Field


class Owners(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    owner_a: list[str] | None = Field(None, alias="owner-a")


class TargetLabel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    compartments: list[str]
    kind: str
    owners: Owners


class ChioDeclassificationGrantV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    agent_id: str
    authority_key_id: str
    capability_id: str
    destination_id: str
    domain_version: int
    expires_at_unix_seconds: int
    grant_id: str
    issued_at_unix_seconds: int
    purpose: str
    request_hash: list[int]
    session_id: str
    source_label_hash: list[int]
    subject_id: str
    target_label: TargetLabel
    tenant_id: str
    tool_name: str
