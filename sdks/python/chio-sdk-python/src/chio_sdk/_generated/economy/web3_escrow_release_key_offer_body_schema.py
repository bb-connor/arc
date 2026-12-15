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

from pydantic import BaseModel, ConfigDict, Field


class ChioWeb3EscrowReleaseKeyOfferV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    beneficiary: str
    capability_id: str
    chain_id: str
    deadline: int
    depositor: str
    derivation_nonce: str
    escrow_contract: str
    issued_at: int
    max_amount: str
    operator_key_id: str
    release_key: str
    release_key_identifier: str
    schema_: str = Field(..., alias="schema")
    token: str
