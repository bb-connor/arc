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

from pydantic import BaseModel, ConfigDict, Field


class Checks(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    allowed_mediated_receipt_limit: str
    required_guards: str
    tenant: str
    tool_targets: str


class Coverage(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str


class ChioComplianceCertificateSignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    all_signatures_valid: bool
    anomalies: list[str]
    budget_compliant: bool
    chain_continuous: bool
    checks: Checks
    compliance_profile_digest: str
    coverage: Coverage
    first_receipt_at: int
    guards_compliant: bool
    invocation_count: int
    issued_at: int
    last_receipt_at: int
    receipt_count: int
    receipt_set_digest: str
    receipt_signer: str
    schema_: Literal["chio.compliance.certificate.v1"] = Field(..., alias="schema")
    scope_compliant: bool
    session_id: str
